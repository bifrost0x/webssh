#!/usr/bin/env bash
# Upgrade to the image under test and back to the previous release on the
# same data volume, twice, with real data and real automation runs.
#
#   IMG=webssh:local [OLD_IMG=...] tests/image/rollback.sh
#
# The previous release must start on the data the candidate wrote and work
# with it (ADR 0012): an image-only return, no restore of a backup. The
# rounds:
#   1 the previous release: accounts, a saved host with a saved password,
#     a trusted host key, a run, a schedule;
#   2 the candidate: everything is there, a run in the new mode (a
#     detached job), the host marked "runs WebSSH", a long step that is
#     still on the host when the container stops;
#   3 the previous release again: it starts, shows hosts, runs and the
#     schedule, keeps the mark through its own edit of the host and runs
#     automation; its offline backup of that data restores with itself;
#   4 the candidate again: the mark and the facts of the detached run are
#     kept, the job left on the host is collected.
# The target is the lab image tests/lab/images/ssh-sudo. Only containers,
# volumes and the network named $P* are created, and removed again.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

IMG=${IMG:-webssh:local}
# The release before the candidate, by digest (3.4.2).
OLD_IMG=${OLD_IMG:-ghcr.io/bifrost0x/webssh:3.4.2@sha256:e8074b1b5516d3de53f0d246b868093472569219b535f4daf07e3c06f317529f}
TARGET_IMG=${TARGET_IMG:-webssh-rollback-target:local}
BUSYBOX=busybox:1.38-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6
P=${P:-rb-rollback}
NET=$P-net
WORK=
MOUNTS=(-v "$P-data:/app/data" -v "$P-recovery:/app/recovery")
ENVS=(-e DEPLOYMENT_PROFILE=homelab -e SESSION_COOKIE_SECURE=false -e AUTOMATION_ENABLED=true -e TRUSTED_PROXIES=1
      -e BACKUP_TEMP_DIR=/app/recovery -e BACKUP_RECOVERY_DURABLE=true)
ADMIN=rbadmin
OTHER=rbother
password="Rollback-$RANDOM$RANDOM-$RANDOM$RANDOM"
target_password="Target-$RANDOM$RANDOM-$RANDOM$RANDOM"
pass=0 fail=0

ok()    { echo "PASS $*"; pass=$((pass + 1)); }
bad()   { echo "FAIL $*"; fail=$((fail + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

cleanup() {
  docker rm -f "$P-web" "$P-target" >/dev/null 2>&1
  docker volume rm -f "$P-data" "$P-recovery" "$P-copy-data" "$P-copy-recovery" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  [ -n "$WORK" ] && rm -rf "$WORK"
}
trap cleanup EXIT
cleanup
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rb-rollback.XXXXXX")
STATE=$WORK/state.json

wait_healthy() {
  local c=$1
  for _ in $(seq 180); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null)" = healthy ] && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] || return 1
    sleep 0.5
  done
  return 1
}

cli() { docker run --rm -i --network none "${ENVS[@]}" "${MOUNTS[@]}" "$1" "${@:2}"; }

# start IMAGE: the server on the data volume, reachable on a loopback port.
start() {
  docker rm -f "$P-web" >/dev/null 2>&1
  docker run -d --name "$P-web" --network "$NET" "${ENVS[@]}" "${MOUNTS[@]}" -p 127.0.0.1::5000 \
    --health-interval 1s "$1" >/dev/null || return 1
  wait_healthy "$P-web" || { docker logs "$P-web" 2>&1 | tail -20; return 1; }
  BASE="http://$(docker port "$P-web" 5000/tcp | head -1)"
}

stop() {
  docker stop -t 40 "$P-web" >/dev/null && [ "$(docker inspect -f '{{.State.ExitCode}}' "$P-web")" = 0 ]
}

drive() {
  BASE=$BASE ADMIN=$ADMIN PASSWORD=$password TARGET_HOST=$P-target TARGET_USER=sudouser \
    TARGET_PASSWORD=$target_password TARGET_KEY=$target_key node tests/image/rollback/drive.mjs "$1" "$STATE"
}

# phase NAME: the driver's checks count like the ones of this script.
phase() {
  local out code
  out=$(drive "$1" 2>&1); code=$?
  echo "$out"
  pass=$((pass + $(grep -c '^PASS' <<<"$out")))
  fail=$((fail + $(grep -c '^FAIL' <<<"$out")))
  [ $code -eq 0 ] || [ "$(grep -c '^FAIL' <<<"$out")" -gt 0 ] || bad "$1: the driver ended with $code"
}

docker image inspect "$OLD_IMG" >/dev/null 2>&1 || docker pull -q "$OLD_IMG" >/dev/null || { echo "cannot pull $OLD_IMG"; exit 1; }
docker build -q -t "$TARGET_IMG" tests/lab/images/ssh-sudo >/dev/null || { echo "cannot build the target image"; exit 1; }
docker network create "$NET" >/dev/null || exit 1
mkdir -p "$WORK/secrets" && printf '%s\n' "$target_password" >"$WORK/secrets/ssh-sudouser" && chmod -R a+rX "$WORK"
docker run -d --name "$P-target" --network "$NET" --init -v "$WORK/secrets:/lab/secrets:ro" "$TARGET_IMG" >/dev/null || exit 1
for _ in $(seq 60); do docker exec "$P-target" test -f /etc/ssh/keys/ssh_host_ed25519_key.pub 2>/dev/null && break; sleep 0.5; done
target_key=$(docker exec "$P-target" cut -d' ' -f1,2 /etc/ssh/keys/ssh_host_ed25519_key.pub)
check "the SSH target runs" test -n "$target_key"

echo "== 1 the previous release ($OLD_IMG)"
secret() { printf '%s\n%s\n' "$1" "$1"; }
secret "$password" | cli "$OLD_IMG" create-admin --username "$ADMIN" >/dev/null 2>&1
secret "$password-other" | cli "$OLD_IMG" create-admin --username "$OTHER" >/dev/null 2>&1
check "the previous release starts healthy" start "$OLD_IMG"
phase seed
check "the previous release stops with exit 0" stop

echo "== 2 the candidate ($IMG)"
check "the candidate starts healthy on the data of the previous release" start "$IMG"
phase upgrade
# The shutdown leaves the long step running on the host.
check "the candidate stops with exit 0 while a job runs on the host" stop
check "the job is still on the host after the stop" bash -c \
  "docker exec '$P-target' sh -c 'ls /home/sudouser/.local/state/webssh-jobs | grep -q webssh-job-'"

echo "== 3 back to the previous release ($OLD_IMG)"
check "the previous release starts healthy on the data of the candidate" start "$OLD_IMG"
phase rollback
check "the previous release stops with exit 0" stop
check "the second account still exists for the previous release" bash -c \
  "printf '%s\n%s\n' x-$password x-$password | docker run --rm -i --network none ${ENVS[*]} ${MOUNTS[*]} $OLD_IMG reset-password --username $OTHER >/dev/null 2>&1"
# The offline backup is a portable export without saved passwords, so it
# runs on a copy of the volumes: the rounds go on with the data as it is.
docker run --rm -v "$P-data:/from:ro" -v "$P-copy-data:/to" -v "$P-recovery:/rfrom:ro" -v "$P-copy-recovery:/rto" "$BUSYBOX" \
  sh -c 'cp -a /from/. /to/ && cp -a /rfrom/. /rto/' || bad "copy of the data volume"
COPY=(-v "$P-copy-data:/app/data" -v "$P-copy-recovery:/app/recovery")
backup_out=$(docker run --rm --network none "${ENVS[@]}" "${COPY[@]}" "$OLD_IMG" backup create --confirm-offline 2>&1); backup_code=$?
archive=$(sed -n 's/^Backup created and verified: \(.*\) (.*/\1/p' <<<"$backup_out")
restore_out=$(docker run --rm --network none "${ENVS[@]}" "${COPY[@]}" "$OLD_IMG" backup restore "$archive" --confirm-offline 2>&1); restore_code=$?
echo "$backup_out" | head -1; echo "$restore_out" | tail -1
check "an offline backup of the previous release on this data restores with the previous release" bash -c \
  "[ $backup_code -eq 0 ] && [ -n '$archive' ] && [ $restore_code -eq 0 ]"

echo "== 4 the candidate again ($IMG)"
check "the candidate starts healthy again" start "$IMG"
phase again
check "the candidate stops with exit 0" stop

echo "== summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
