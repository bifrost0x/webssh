#!/usr/bin/env bash
# Upgrade of a 3.3 installation to the image under test.
#
#   IMG=webssh:local tests/image/upgrade.sh
#
# The data volume is a DATA_DIR that the last Python release (3.3.1)
# wrote through its own CLI and interface (tests/golden/fixture/lab/
# datadir-browser.tar), laid out as the 3.3 image and its entrypoint leave
# a volume. The image under test starts on the same volumes, migrates and
# keeps the account, and every file of 3.3 stays as it was, which is what
# the way back to 3.3 relies on (the Go tests replay what 3.3 read on such
# a DATA_DIR, cmd/webssh TestBuildWayBackToPython). Only containers and
# volumes named webssh-upgrade-check* are created, and removed again.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

IMG=${IMG:-webssh:local}
FIXTURE=tests/golden/fixture/lab/datadir-browser
BUSYBOX=busybox:1.38-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6
P=webssh-upgrade-check
ADMIN=$(sed -n 's/^ *"username": "\(.*\)",$/\1/p' "$FIXTURE.json")
MOUNTS=(-v "$P-data:/app/data" -v "$P-recovery:/app/recovery")
ENVS=(-e BACKUP_TEMP_DIR=/app/recovery -e BACKUP_RECOVERY_DURABLE=true -e SESSION_COOKIE_SECURE=false)
pass=0 fail=0

ok()    { echo "PASS $*"; pass=$((pass + 1)); }
bad()   { echo "FAIL $*"; fail=$((fail + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

cleanup() {
  docker rm -f "$P-new" >/dev/null 2>&1
  docker volume rm -f "$P-data" "$P-recovery" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

wait_healthy() {
  local c=$1
  for _ in $(seq 120); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null)" = healthy ] && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] || return 1
    sleep 0.5
  done
  return 1
}

stop() {
  docker stop -t 40 "$1" >/dev/null && [ "$(docker inspect -f '{{.State.ExitCode}}' "$1")" = 0 ]
}

# A file listing of the 3.3 data with mode, owner, size and content digest.
# logs/ is left out: both releases append to the same security audit log.
listing() {
  docker run --rm -v "$P-data:/v:ro" "$BUSYBOX" sh -c \
    'cd /v && find . -path ./logs -prune -o -type f -print | sort | while read -r f; do
       printf "%s %s %s\n" "$(stat -c "%a %u:%g %s" "$f")" "$(sha256sum "$f" | cut -c1-64)" "$f"; done'
}

password="Upgrade-$RANDOM$RANDOM-$RANDOM$RANDOM"
echo "== 1 the data of the Python release"
# What the 3.3 image (Dockerfile, entrypoint.sh) gives its volumes: data,
# logs and keys 0700, recovery 0700 with its marker, all owned by the
# service account 1000:1000.
docker run --rm -i -v "$P-data:/v/data" -v "$P-recovery:/r" "$BUSYBOX" sh -euc '
  tar -xf - -C /v
  mkdir -p /v/data/logs /v/data/keys
  chmod 700 /v/data /v/data/logs /v/data/keys /r
  install -m 600 /dev/null /r/.webssh-volume
  chown -R 1000:1000 /v/data /r' <"$FIXTURE.tar"
check "the 3.3 data volume holds the account $ADMIN" bash -c \
  "[ -n \"\$1\" ] && docker run --rm -v $P-data:/d:ro $BUSYBOX grep -q -F \"\$1\" /d/app.db" _ "$ADMIN"
before=$(listing)

echo "== 2 the image under test starts on the same volumes"
docker run -d --name "$P-new" "${ENVS[@]}" "${MOUNTS[@]}" --health-interval 1s "$IMG" >/dev/null
check "the new image migrates and becomes healthy" wait_healthy "$P-new"
docker logs "$P-new" 2>&1 | grep -i -m 3 'migrat' || true
check "the new image stops with exit 0" stop "$P-new"
reset=$(printf '%s\n%s\n' "$password-new" "$password-new" |
  docker run --rm -i "${ENVS[@]}" "${MOUNTS[@]}" "$IMG" reset-password --username "$ADMIN" 2>&1); reset_code=$?
printf 'x\nx\n' | docker run --rm -i "${ENVS[@]}" "${MOUNTS[@]}" "$IMG" reset-password --username nobody_here >/dev/null 2>&1; unknown_code=$?
echo "$reset" | tail -1
check "the migrated administrator exists in the new release, an unknown name does not" \
  bash -c "[ $reset_code -eq 0 ] && [ $unknown_code -ne 0 ]"
check "data and recovery stay 0700 and owned by 1000:1000" bash -c \
  "[ \"\$(docker run --rm -v $P-data:/d:ro -v $P-recovery:/r:ro $BUSYBOX stat -c '%a %u:%g' /d /r | tr '\\n' ' ')\" = '700 1000:1000 700 1000:1000 ' ]"
after=$(listing)
# Every file of 3.3 is still there with the same mode, owner and content;
# files the new release adds do not matter here.
check "the files of 3.3 are unchanged after the migration" bash -c \
  "[ -n \"\$1\" ] && ! grep -v -x -F -f <(printf '%s\n' \"\$2\") <<<\"\$1\"" _ "$before" "$after"

echo "== summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
