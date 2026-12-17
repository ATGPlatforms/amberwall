#!/usr/bin/env bash
# The hardened-compose smoke test (docs spec DL4, ⚑7): the shipped compose
# file, run with an override that renames the container, project and volume
# (prefix aw-smoke-) and moves the ports to free loopback ones, so the test
# never meets a real Amberwall on this host and removes only what it made.
#
# usage: scripts/docker/smoke.sh [image]
# The image is the first argument, else $AW_IMAGE, else amberwall:dev. It
# waits for the health status healthy, runs a backup inside the container
# (pre-checking RC-35's question of whether SQLite needs more than /tmp),
# checks the image's labels and licence texts (DL1), and brings everything
# down with -v on exit.
set -euo pipefail

IMAGE="${1:-${AW_IMAGE:-amberwall:dev}}"
P="aw-smoke"
WORK="$(mktemp -d)"

cleanup() {
  docker compose -p "$P" down -v >/dev/null 2>&1 || true
  # The /data probe creates ${P}-mode before it copies from it; a failing
  # copy exited past the probe's own rm and leaked the container (the
  # ledger's T8 leak). Cleanup removes it by name.
  docker rm -f "${P}-mode" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# A free loopback port for the override to publish on.
freeport() {
  python3 - <<'EOF'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
EOF
}

ENVFILE="$WORK/.env"
OVERRIDE="$WORK/override.yml"
cat >"$ENVFILE" <<EOF
AW_BIND_ADDR=127.0.0.1
TZ=UTC
EOF
HTTP_PORT="$(freeport)"
SYSLOG_PORT="$(freeport)"
cat >"$OVERRIDE" <<EOF
services:
  amberwall:
    image: $IMAGE
    container_name: ${P}-amberwall
    ports: !override
      - "127.0.0.1:${HTTP_PORT}:8443"
      - "127.0.0.1:${SYSLOG_PORT}:5514/udp"
volumes:
  amberwall-data:
    name: ${P}-data
EOF

PUBLISHED="$(docker compose -p "$P" -f deploy/compose/docker-compose.yml --env-file "$ENVFILE" -f "$OVERRIDE" config --format json |
  python3 -c 'import json,sys; c=json.load(sys.stdin); print(" ".join(sorted(f"{p["host_ip"]}:{p["published"]}" for s in c["services"].values() for p in s.get("ports", []))))')"
# Both sides sorted: the two ports are random, and an unsorted comparison
# fails whenever the syslog port lands numerically before the HTTP one (the
# full-gate run caught exactly that).
WANT="$(printf '%s\n127.0.0.1:%s\n127.0.0.1:%s\n' "" "$HTTP_PORT" "$SYSLOG_PORT" | sed -n '2,3p' | sort | tr '\n' ' ' | sed 's/ $//')"
# The override REPLACES the ports (Compose merges a plain ports: list, which
# would publish on the household's real 8443): the rendered config must show
# exactly the two free loopback ports above, and nothing else.
[ "$PUBLISHED" = "$WANT" ] || fail "the override did not replace the ports: published $PUBLISHED, want $WANT"

# The override must rename what compose creates: the shipped file now fixes
# its volume's name, so a dropped rename in this heredoc would aim the run
# below — and its down -v — at a household's real amberwall-data (the final
# review's F7).
RENDERED="$(docker compose -p "$P" -f deploy/compose/docker-compose.yml --env-file "$ENVFILE" -f "$OVERRIDE" config --format json |
  python3 -c 'import json,sys; c=json.load(sys.stdin); print(c["services"]["amberwall"].get("container_name",""), list(c["volumes"].values())[0]["name"])')"
read -r CONTAINER_NAME VOLUME_NAME <<EOF
$RENDERED
EOF
[ "$VOLUME_NAME" = "${P}-data" ] || fail "the rendered volume is $VOLUME_NAME, want ${P}-data — a dropped rename aims this run at the household's volume"
[ "$CONTAINER_NAME" = "${P}-amberwall" ] || fail "the rendered container is $CONTAINER_NAME, want ${P}-amberwall"

echo "== up (image $IMAGE)"
docker compose -p "$P" -f deploy/compose/docker-compose.yml --env-file "$ENVFILE" -f "$OVERRIDE" up -d >/dev/null

echo "== waiting for healthy"
STATUS=""
for _ in $(seq 1 90); do
  STATUS="$(docker inspect "${P}-amberwall" --format '{{.State.Health.Status}}' 2>/dev/null || echo starting)"
  [ "$STATUS" = healthy ] && break
  sleep 1
done
[ "$STATUS" = healthy ] || {
  docker logs "${P}-amberwall" >&2 || true
  fail "the container did not become healthy within 90 seconds (last: $STATUS)"
}

echo "== a backup inside the container"
docker exec "${P}-amberwall" /amberwalld backup >"$WORK/backup.tar" 2>"$WORK/backup.err" ||
  fail "backup inside the container: $(cat "$WORK/backup.err")"
tar -tf "$WORK/backup.tar" | grep -Fx 'amberwall.db' >/dev/null || fail "the backup's tar does not list the database (RC-35)"

echo "== the image's labels and licence texts"
VERSION_LABEL="$(docker inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')"
LICENSES_LABEL="$(docker inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.licenses"}}')"
[ -n "$VERSION_LABEL" ] || fail "the image carries no org.opencontainers.image.version label"
[ "$LICENSES_LABEL" = "AGPL-3.0-or-later" ] || fail "the image's licenses label is $LICENSES_LABEL"
docker cp "${P}-amberwall:/usr/share/doc/amberwall/LICENSE" "$WORK/LICENSE" >/dev/null ||
  fail "LICENSE is not at /usr/share/doc/amberwall/"
grep -q 'GNU AFFERO GENERAL PUBLIC LICENSE' "$WORK/LICENSE" || fail "the copied LICENSE is not the AGPL"

echo "== /data in the image: mode 0700 (the owner is RC-14's own check)"
docker create --name "${P}-mode" "$IMAGE" >/dev/null
docker cp "${P}-mode:/data" "$WORK/data" >/dev/null 2>&1 || fail "/data is not in the image"
docker rm -f "${P}-mode" >/dev/null
DATA_MODE="$(stat -c '%a' "$WORK/data")"
[ "$DATA_MODE" = "700" ] || fail "the image's /data is mode $DATA_MODE, want 700 (docs spec DL1)"

echo "smoke passed: healthy, backup, labels and licence texts in $IMAGE"
