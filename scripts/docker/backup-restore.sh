#!/usr/bin/env bash
# RC-14 (launch-safety spec O8): backup and restore in the image.
#   1. serve on a named volume, and the account made with the setup code from
#      its log (S1);
#   2. a backup beside it, and a restore onto it refused while it runs;
#   3. a second serve on the same volume, refused by the lock;
#   4. a restore into a fresh volume, and one into a volume with a file in it,
#      which is refused and leaves the file;
#   5. serve on the restored volume: /healthz answers, and /api/v1/auth/state
#      shows the account;
#   6. the modes, read through a helper container that mounts each volume:
#      files 0600, directories 0700.
#
# usage: scripts/docker/backup-restore.sh [image]
# The image is the first argument, else $AW_IMAGE, else amberwall:ci, which
# the CI docker job loads. Every container and volume it makes is named with
# $AW_PREFIX (default aw-rc14-), and it removes those, by name, and nothing
# else. The helper image is $AW_HELPER_IMAGE (default busybox:1.37).
set -euo pipefail
# Every reader in a pipe reads its input to the end: under pipefail, one
# that stops early (head -n 1, grep -q, awk's exit) can kill the command
# still writing to it with SIGPIPE, and fail the run with exit 141.

IMAGE="${1:-${AW_IMAGE:-amberwall:ci}}"
P="${AW_PREFIX:-aw-rc14-}"
HELPER="${AW_HELPER_IMAGE:-busybox:1.37}"
SRC="${P}src" DST="${P}dst" FULL="${P}full"
WORK="$(mktemp -d)"

cleanup() {
  docker rm -f "${P}serve" "${P}second" "${P}restored" >/dev/null 2>&1 || true
  docker volume rm "$SRC" "$DST" "$FULL" >/dev/null 2>&1 || true
  rm -f "$WORK/backup.tar" "$WORK/backup.err" "$WORK/out" "$WORK/err"
  rmdir "$WORK"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# volume makes a named volume. The image's /data is owned by the server's
# own user (docs spec DL1), so a fresh volume takes that ownership when it is
# first mounted — this is the test of that: no chown helper any more.
volume() {
  docker volume create "$1" >/dev/null
}

# serve starts serve on a volume, publishes 8443 on a free loopback port, and
# prints the base URL once /healthz answers.
serve() {
  docker run -d --name "$1" -v "$2:/data" -e AW_SYSLOG_LISTEN=off -p 127.0.0.1::8443 "$IMAGE" >/dev/null
  local base
  base="https://127.0.0.1:$(docker port "$1" 8443/tcp | sed -n '1{s/.*://;p;}')"
  for _ in $(seq 1 60); do
    if curl -skf "$base/healthz" >/dev/null; then
      echo "$base"
      return 0
    fi
    sleep 1
  done
  docker logs "$1" >&2
  fail "serve on $2 did not answer /healthz within 60 seconds"
}

# modes fails unless every file on the volume is 0600 and every directory
# 0700, the volume's own root included.
modes() {
  local wrong
  wrong="$(docker run --rm -v "$1:/data" "$HELPER" find /data \( -type f ! -perm 600 \) -o \( -type d ! -perm 700 \))"
  [ -z "$wrong" ] || fail "$2: these are not 0600 files and 0700 directories: $wrong"
}

echo "== 1. serve on $SRC, and the account"
volume "$SRC"
BASE="$(serve "${P}serve" "$SRC")"
CODE=""
for _ in $(seq 1 30); do
  CODE="$(docker logs "${P}serve" 2>&1 | awk '!found && /enter this setup code:/ { getline; gsub(/ /, ""); print; found = 1 }')"
  [ -n "$CODE" ] && break
  sleep 1
done
[ -n "$CODE" ] || fail "no setup code in serve's log"
curl -skf -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"rc14\",\"password\":\"a-long-password-for-rc14\",\"setupCode\":\"$CODE\"}" \
  "$BASE/api/v1/auth/setup" >/dev/null || fail "setup with the code from the log was refused"
curl -skf "$BASE/api/v1/auth/state" | grep '"setupDone":true' >/dev/null || fail "no account after setup"

echo "== 2. a backup beside it"
docker exec "${P}serve" /amberwalld backup >"$WORK/backup.tar" 2>"$WORK/backup.err" ||
  fail "backup beside serve: $(cat "$WORK/backup.err")"
[ "$(tail -n 1 "$WORK/backup.err")" = "This backup is not encrypted. It holds the passwords and key Amberwall uses to sign in to your router. Keep it somewhere only you can read, away from this computer, and treat it like a password." ] ||
  fail "the backup's standard error does not end with the warning: $(cat "$WORK/backup.err")"
MEMBERS="$(tar -tf "$WORK/backup.tar" | tr '\n' ' ')"
[ "$MEMBERS" = "MANIFEST.json amberwall.db master.key tls/cert.pem tls/key.pem " ] ||
  fail "the backup holds $MEMBERS"
if docker run --rm -i -v "$SRC:/data" "$IMAGE" restore <"$WORK/backup.tar" >"$WORK/out" 2>"$WORK/err"; then
  fail "a restore onto the volume serve is using went ahead"
fi
[ "$(cat "$WORK/err")" = "Amberwall is running. Stop it first." ] || fail "restore beside serve said: $(cat "$WORK/err")"

echo "== 3. a second serve on $SRC"
docker run -d --name "${P}second" -v "$SRC:/data" -e AW_SYSLOG_LISTEN=off "$IMAGE" >/dev/null
STATUS="$(timeout 30 docker wait "${P}second")" || fail "a second serve on $SRC was still running after 30 seconds"
[ "$STATUS" = 1 ] || fail "the second serve exited $STATUS, want 1"
docker logs "${P}second" 2>&1 | grep -x "Another Amberwall is already using /data. Stop it first." >/dev/null ||
  fail "the second serve did not refuse in the spec's words: $(docker logs "${P}second" 2>&1)"
modes "$SRC" "$SRC, beside serve"

echo "== 4. a restore into $DST, and one into $FULL"
volume "$DST"
docker run --rm -i -v "$DST:/data" "$IMAGE" restore <"$WORK/backup.tar" >"$WORK/out" 2>"$WORK/err" ||
  fail "restore into a fresh volume: $(cat "$WORK/err")"
grep -qx 'Restored the backup from [0-9-]* (Amberwall [^ ]*)\. Start Amberwall\.' "$WORK/out" ||
  fail "restore said: $(cat "$WORK/out")"
modes "$DST" "$DST, restored"
volume "$FULL"
# The image mounts first, so the fresh volume takes /data's ownership from
# it (docs spec DL1); the helper then writes as that same user, and the test
# stays about the file, not the permissions.
docker run --rm -v "$FULL:/data" "$IMAGE" version >/dev/null
docker run --rm -u 65532:65532 -v "$FULL:/data" "$HELPER" sh -c 'echo notes >/data/notes.txt'
if docker run --rm -i -v "$FULL:/data" "$IMAGE" restore <"$WORK/backup.tar" >"$WORK/out" 2>"$WORK/err"; then
  fail "a restore into a volume with a file in it went ahead"
fi
[ "$(cat "$WORK/err")" = "Restore only writes into an empty data directory, and /data has files in it. Move them somewhere safe, then run restore again." ] ||
  fail "restore into a volume with a file said: $(cat "$WORK/err")"
LEFT="$(docker run --rm -v "$FULL:/data" "$HELPER" ls -A /data | tr '\n' ' ')"
[ "$LEFT" = "amberwall.lock notes.txt " ] || fail "the refused restore left $LEFT"

echo "== 5. serve on $DST"
BASE2="$(serve "${P}restored" "$DST")"
curl -skf "$BASE2/api/v1/auth/state" | grep '"setupDone":true' >/dev/null || fail "the restored Amberwall has no account"

echo "RC-14 passed: backup, restore, the lock and the modes in $IMAGE"
