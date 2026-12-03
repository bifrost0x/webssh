#!/usr/bin/env bash
# Upgrade to the image under test and back to the previous release on the
# same data volume, twice, with real data and real automation runs.
#
#   IMG=webssh:local [OLD_IMG=...] tests/image/rollback.sh
#
# The previous release must start on the data the candidate wrote and work
# with it (ADR 0012): an image-only return, no restore of a backup. The
# rounds:
#   1 the previous release: two accounts, each with a saved host and a
#     saved password, a trusted host key, runs, a schedule;
#   2 the candidate: everything is there, a run in the new mode (a
#     detached job), the host marked "runs WebSSH", a due schedule that it
#     runs, a web backup, and a long step of each account that is still on
#     the host when the container stops; its offline and its web backup
#     restore with the previous release (on copies of the volumes), which
#     then starts on them;
#   3 the previous release again: it starts, shows hosts, runs and
#     schedules, collects the steps left on the host (with
#     EXPECT_OLD_COLLECTS=0, for a release before 3.4.3, it may record them
#     as interrupted instead), keeps the mark through its own edit of the
#     host, exports the hosts, runs the due schedule and automation, deletes
#     runs (also the one left on the host); with detached steps it also
#     stops while a step of its own runs on the host and, after a restart,
#     deletes that run while the job is open (EXPECT_OLD_DELETES_OPEN=1,
#     3.4.3) or is refused with run_active (3.4.4 and later); its offline
#     backup of that
#     data restores with itself, and it starts on the result;
#   4 the candidate again: the mark is kept, it runs the due schedule, the
#     job of the second account is collected, the job of the previous
#     release whose run was deleted is collected, removed from the host and
#     audited (with EXPECT_OLD_COLLECTS=0: the job of the deleted run,
#     unless the previous release collected it); a job whose run was kept
#     is collected with that run, and nothing is audited without a run.
# The target is the lab image tests/lab/images/ssh-sudo. Only containers,
# volumes and the network named $P* are created, and removed again.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

IMG=${IMG:-webssh:local}
# The newest published release before the candidate, by digest (3.5.0).
OLD_IMG=${OLD_IMG:-ghcr.io/bifrost0x/webssh:3.5.0@sha256:d391f34704c24826fd323b5c082abf13f720b3178decfeba73a0de884d9ae9a2}
# 1: the previous release has detached steps (3.4.3 and later) and must
# collect the jobs the candidate left; 0 for an older one.
EXPECT_OLD_COLLECTS=${EXPECT_OLD_COLLECTS:-1}
# 1: the previous release deletes a run while its job is open on the host
# (3.4.3); 0 when it refuses with run_active (3.4.4 and later).
EXPECT_OLD_DELETES_OPEN=${EXPECT_OLD_DELETES_OPEN:-0}
TARGET_IMG=${TARGET_IMG:-webssh-rollback-target:local}
BUSYBOX=busybox:1.38-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6
P=${P:-rb-rollback}
NET=$P-net
WORK=
# volumes NAME: the data and recovery volumes the next container uses.
volumes() { MOUNTS=(-v "$1-data:/app/data" -v "$1-recovery:/app/recovery"); }
volumes "$P"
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
  docker volume rm -f "$P-data" "$P-recovery" "$P-a-data" "$P-a-recovery" "$P-b-data" "$P-b-recovery" \
    "$P-c-data" "$P-c-recovery" >/dev/null 2>&1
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
# A free host port is picked by Docker; rootless Docker can hand out one
# that is still taken (EADDRINUSE), so the run is tried a second time.
start() {
  local try
  for try in 1 2; do
    docker rm -f "$P-web" >/dev/null 2>&1
    docker run -d --name "$P-web" --network "$NET" "${ENVS[@]}" "${MOUNTS[@]}" -p 127.0.0.1::5000 \
      --health-interval 1s "$1" >/dev/null && break
    [ "$try" = 2 ] && return 1
    sleep 1
  done
  wait_healthy "$P-web" || { docker logs "$P-web" 2>&1 | tail -20; return 1; }
  BASE="http://$(docker port "$P-web" 5000/tcp | head -1)"
}

stop() {
  docker stop -t 40 "$P-web" >/dev/null && [ "$(docker inspect -f '{{.State.ExitCode}}' "$P-web")" = 0 ]
}

# drive PHASE [other]: the driver as the administrator or the second account.
drive() {
  local user=$ADMIN pw=$password
  [ "${2:-}" = other ] && user=$OTHER pw=$password-other
  EXPECT_OLD_COLLECTS=$EXPECT_OLD_COLLECTS EXPECT_OLD_DELETES_OPEN=$EXPECT_OLD_DELETES_OPEN BASE=$BASE ADMIN=$user PASSWORD=$pw TARGET_HOST=$P-target TARGET_USER=sudouser BACKUP_FILE=$WORK/web-backup.tar \
    TARGET_PASSWORD=$target_password TARGET_KEY=$target_key node tests/image/rollback/drive.mjs "$1" "$STATE"
}

# phase NAME [other]: the driver's checks count like the ones of this script.
phase() {
  local out code
  out=$(drive "$@" 2>&1); code=$?
  echo "$out"
  pass=$((pass + $(grep -c '^PASS' <<<"$out")))
  fail=$((fail + $(grep -c '^FAIL' <<<"$out")))
  [ $code -eq 0 ] || [ "$(grep -c '^FAIL' <<<"$out")" -gt 0 ] || bad "$1: the driver ended with $code"
}

# copy FROM TO: a copy of the data and recovery volumes of a stopped server.
# The copy leaves out the open jobs (go/automation-jobs.db, which backups
# leave out as well): it reaches the same SSH target, and a release with
# detached steps would collect and remove the jobs of the original.
copy() {
  docker volume rm -f "$2-data" "$2-recovery" >/dev/null 2>&1
  docker run --rm -v "$1-data:/from:ro" -v "$2-data:/to" -v "$1-recovery:/rfrom:ro" -v "$2-recovery:/rto" "$BUSYBOX" \
    sh -c 'cp -a /from/. /to/ && cp -a /rfrom/. /rto/ && rm -f /to/go/automation-jobs.db /to/go/automation-jobs.db-*'
}

# left_collected: the previous release collected the step the candidate
# left on the host, so no job was open when it deleted that run.
left_collected() {
  node -e 'const s = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); process.exit(s[process.argv[2]]?.leftCollected ? 0 : 1)' \
    "$STATE" "$ADMIN"
}

# offline_restore NAME CREATE_IMG: an offline backup of CREATE_IMG on the
# volumes NAME, restored there by the previous release. A backup is a
# portable export without saved passwords, so this runs on copies.
offline_restore() {
  local out code archive
  volumes "$1"
  out=$(cli "$2" backup create --confirm-offline 2>&1); code=$?
  archive=$(sed -n 's/^Backup created and verified: \(.*\) (.*/\1/p' <<<"$out")
  echo "$out" | head -1
  [ $code -eq 0 ] && [ -n "$archive" ] || return 1
  out=$(cli "$OLD_IMG" backup restore "$archive" --confirm-offline 2>&1); code=$?
  echo "$out" | tail -1
  [ $code -eq 0 ]
}

# restart_after_restore: the server stops itself to activate a restore;
# it is started again.
restart_after_restore() {
  for _ in $(seq 120); do
    [ "$(docker inspect -f '{{.State.Running}}' "$P-web" 2>/dev/null)" = true ] || break
    sleep 0.5
  done
  docker start "$P-web" >/dev/null && wait_healthy "$P-web" &&
    BASE="http://$(docker port "$P-web" 5000/tcp | head -1)"
}

audited() {
  docker run --rm -v "$P-data:/d:ro" "$BUSYBOX" sh -c "grep -rqs '$1' /d/logs"
}
not_audited() { ! audited "$1"; }

jobs_on_host() {
  docker exec "$P-target" sh -c 'ls ~sudouser/.local/state/webssh-jobs 2>/dev/null | grep -c webssh-job-'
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
phase seed-other other
check "the previous release stops with exit 0" stop

echo "== 2 the candidate ($IMG)"
check "the candidate starts healthy on the data of the previous release" start "$IMG"
phase upgrade
phase upgrade-other other
# The shutdown leaves the long steps running on the host.
check "the candidate stops with exit 0 while jobs run on the host" stop
check "the jobs are still on the host after the stop" bash -c \
  "[ \"\$(docker exec '$P-target' sh -c 'ls ~sudouser/.local/state/webssh-jobs | grep -c webssh-job-')\" -ge 2 ]"

echo "== 2a backups of the candidate restored by the previous release"
copy "$P" "$P-a" || bad "copy of the volumes"
check "an offline backup of the candidate restores with the previous release" offline_restore "$P-a" "$IMG"
check "the previous release starts on the restored offline backup" start "$OLD_IMG"
phase restored
check "the previous release stops with exit 0" stop
copy "$P" "$P-b" || bad "copy of the volumes"
volumes "$P-b"
check "the previous release starts on a copy of the data of the candidate" start "$OLD_IMG"
phase web-restore
check "the previous release comes back after the web restore" restart_after_restore
EXPECT_RESTORE=1 phase restored
check "the previous release stops with exit 0" stop
docker volume rm -f "$P-a-data" "$P-a-recovery" "$P-b-data" "$P-b-recovery" >/dev/null 2>&1
volumes "$P"

echo "== 3 back to the previous release ($OLD_IMG)"
check "the previous release starts healthy on the data of the candidate" start "$OLD_IMG"
phase rollback
phase rollback-other other
if [ "$EXPECT_OLD_COLLECTS" = 1 ]; then
  check "nothing is left on the host before the previous release leaves a job" test "$(jobs_on_host)" = 0
  phase hold
  check "the previous release stops with exit 0 while its job runs on the host" stop
  check "the job of the previous release is still on the host" test "$(jobs_on_host)" -ge 1
  check "the previous release starts healthy again" start "$OLD_IMG"
  phase hold-delete
fi
check "the previous release stops with exit 0" stop
if [ "$EXPECT_OLD_COLLECTS" = 1 ]; then
  [ "$EXPECT_OLD_DELETES_OPEN" = 1 ] &&
    check "the job of the deleted run is still open when the previous release stops" test "$(jobs_on_host)" -ge 1
  check "no outcome without a run is audited before the candidate returns" not_audited AUTOMATION_STEP_COLLECTED_WITHOUT_RUN
fi
check "the second account still exists for the previous release" bash -c \
  "printf '%s\n%s\n' $password-other $password-other | docker run --rm -i --network none ${ENVS[*]} ${MOUNTS[*]} $OLD_IMG reset-password --username $OTHER >/dev/null 2>&1"
copy "$P" "$P-c" || bad "copy of the volumes"
check "an offline backup of the previous release on this data restores with the previous release" offline_restore "$P-c" "$OLD_IMG"
check "the previous release starts on its restored backup" start "$OLD_IMG"
phase restored
check "the previous release stops with exit 0" stop
docker volume rm -f "$P-c-data" "$P-c-recovery" >/dev/null 2>&1
volumes "$P"

echo "== 4 the candidate again ($IMG)"
check "the candidate starts healthy again" start "$IMG"
phase again
phase again-other other
check "the job the previous release left is removed from the host" bash -c \
  "for _ in \$(seq 180); do [ \"\$(docker exec '$P-target' sh -c 'ls ~sudouser/.local/state/webssh-jobs | grep -c webssh-job-')\" = 0 ] && exit 0; sleep 1; done; exit 1"
check "the candidate stops with exit 0" stop
if [ "$EXPECT_OLD_COLLECTS" = 1 ] && [ "$EXPECT_OLD_DELETES_OPEN" = 0 ]; then
  check "no outcome without a run is audited, the run was kept" not_audited AUTOMATION_STEP_COLLECTED_WITHOUT_RUN
elif [ "$EXPECT_OLD_COLLECTS" = 1 ]; then
  check "the candidate audits the outcome of the job whose run the previous release deleted" audited AUTOMATION_STEP_COLLECTED_WITHOUT_RUN
elif left_collected; then
  ok "the previous release collected the step of the deleted run, nothing is left to audit"
else
  check "the outcome without its run is audited" audited AUTOMATION_STEP_COLLECTED_WITHOUT_RUN
fi

echo "== summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
