#!/usr/bin/env bash
# Boots a RouterOS CHR for integration tests. Usage: run.sh start|stop|status
set -euo pipefail
# CHR_VERSION is the RouterOS the CHR boots: scripts/chr/VERSION, the one
# place CI's version is written (launch-safety spec T11), unless the caller
# sets it. routeros.TestedVersion equals the file
# (TestTestedVersionIsTheCHRsVersion).
CHR_VERSION="${CHR_VERSION:-$(cat "$(dirname "$0")/VERSION")}"
# CHR_SSH_PORT / CHR_HTTP_PORT / CHR_REST_PORT: host ports the CHR's ssh
# (22), http (80) and REST/https (443) are forwarded to. Override any of
# them when the default collides with something else already bound on the
# host (e.g. CHR_HTTP_PORT=18080 when 8080 is taken). Defaults must stay
# 2222/8080/8443: CI and the integration tests' AW_CHR_SSH/AW_CHR_HOST
# defaults (127.0.0.1:2222, 127.0.0.1:8443) assume them.
CHR_SSH_PORT="${CHR_SSH_PORT:-2222}"
CHR_HTTP_PORT="${CHR_HTTP_PORT:-8080}"
CHR_REST_PORT="${CHR_REST_PORT:-8443}"
DIR="$(cd "$(dirname "$0")" && pwd)/images"
IMG="$DIR/chr-$CHR_VERSION.img"
WORK="$DIR/work-$CHR_VERSION.qcow2"
PID="$DIR/chr.pid"
SOCK="$DIR/console.sock"
mkdir -p "$DIR"

download() {
  [ -f "$IMG" ] && return
  echo "downloading CHR $CHR_VERSION"
  curl -fsSL "https://download.mikrotik.com/routeros/$CHR_VERSION/chr-$CHR_VERSION.img.zip" -o "$IMG.zip"
  unzip -o -q "$IMG.zip" -d "$DIR" && rm "$IMG.zip"
}

start() {
  download
  rm -f "$WORK" "$SOCK"
  # A new CHR has nothing on it, so any claim that "the CHR is managed" is
  # about a guest that no longer exists. Both readers of this file act on it
  # — make integration-managed runs against the guest it describes, and
  # internal/takeover/integration_test.go's freshCHR skips outright — so a
  # stale one left in /tmp by a previous run would silently skip the whole
  # take-over phase against a router that had never been taken over.
  rm -f "${AW_CHR_ENV_FILE:-/tmp/aw-chr-managed.env}"
  qemu-img create -q -f qcow2 -b "$IMG" -F raw "$WORK"
  ACCEL=(-cpu qemu64)
  if [ -w /dev/kvm ] && [ "${CHR_ACCEL:-kvm}" != "tcg" ]; then ACCEL=(-enable-kvm -cpu host); fi
  qemu-system-x86_64 "${ACCEL[@]}" -m 1024 -smp 2 -display none -monitor none -daemonize -pidfile "$PID" \
    -serial "unix:$SOCK,server,nowait" \
    -drive "file=$WORK,if=virtio,format=qcow2" \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$CHR_SSH_PORT-:22,hostfwd=tcp:127.0.0.1:$CHR_HTTP_PORT-:80,hostfwd=tcp:127.0.0.1:$CHR_REST_PORT-:443" \
    -nic "user,model=virtio-net-pci,net=10.0.3.0/24"
  # The second NIC exists only so the guest has an ether2 for the rendered
  # bridge (the chr profile's LAN port, decision P16); nothing is forwarded to
  # it, so it is reachable only from inside the guest itself.
  echo "waiting for CHR ssh on 127.0.0.1:$CHR_SSH_PORT"
  # A bare TCP connect succeeds the instant QEMU's usermode network stack starts
  # (well before RouterOS has booted), so it is not a usable readiness signal: it
  # was observed to return true in well under a second, long before sshd inside
  # the guest is actually accepting connections. Read the first 4 bytes and match
  # the "SSH-" banner prefix instead, which only RouterOS's sshd itself can send.
  # The wait is bounded by elapsed wall-clock time (CHR_BOOT_TIMEOUT), not by an
  # iteration count: each failed probe now costs roughly "timeout 2" + "sleep 1"
  # (~3s) instead of the ~0s a bare connect used to cost, so a fixed iteration
  # count would silently redefine the ceiling — 180 iterations at ~3s each caps
  # out at ~540s, which came within 2% of the 534.7s TCG boot actually measured.
  CHR_BOOT_TIMEOUT="${CHR_BOOT_TIMEOUT:-900}"
  SECONDS=0
  while [ "$SECONDS" -lt "$CHR_BOOT_TIMEOUT" ]; do
    banner="$(timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/$CHR_SSH_PORT && head -c 4 <&3" 2>/dev/null || true)"
    if [ "$banner" = "SSH-" ]; then echo "CHR is up after ${SECONDS}s"; return; fi
    sleep 1
  done
  echo "CHR did not come up within ${CHR_BOOT_TIMEOUT}s" >&2; exit 1
}

stop() { [ -f "$PID" ] && kill "$(cat "$PID")" 2>/dev/null || true; rm -f "$PID"; }
status() { [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null && echo running || echo stopped; }

case "${1:-}" in start) start ;; stop) stop ;; status) status ;; *) echo "usage: $0 start|stop|status" >&2; exit 2 ;; esac
