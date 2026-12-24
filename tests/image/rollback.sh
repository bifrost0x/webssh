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
#     then starts on them; on a copy it requires the post-quantum key
#     exchange globally and for the saved host and refuses the classical
#     target, the previous release keeps both through its own edit and
#     refuses the target as well, and the candidate refuses it again;
#   3 the previous release again: it starts, shows hosts, runs and
#     schedules, collects the steps left on the host, keeps the mark
#     through its own edit of the host, exports the hosts, runs the due
#     schedule and automation, deletes runs (also the one left on the
#     host); it also stops while a step of its own runs on the host and,
#     after a restart, is refused with run_active when it deletes that run
#     while the job is open; its offline backup of that data restores with
#     itself, and it starts on the result;
#   4 the candidate again: the mark is kept, it runs the due schedule, the
#     job of the second account is collected, the job of the previous
#     release whose run was kept is collected with that run and removed
#     from the host, and nothing is audited without a run.
# A local directory source is configured throughout: the candidate writes
# its instance marker into DATA_DIR/go with a new token at every start, the
# previous release starts with the marker in place, and the administration
# page shows the source ready in both.
# The administrator also saves a custom theme with the candidate: the
# previous release keeps it in use and can change other settings, and the
# candidate shows it again. The same holds for the remembered answer for
# closing a tmux tab. A built-in theme chosen in one release stays in the
# other; Glass Ops chosen in 3.5.8 is not moved to the default theme again.
# A host shared with the second account stays shared through the previous
# release and through a backup.
# The target is the lab image tests/lab/images/ssh-sudo. Only containers,
# volumes and the network named $P* are created, and removed again.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

IMG=${IMG:-webssh:local}
# The newest published release before the candidate, by digest (3.6.2).
# The checks assume a release with detached steps that keeps a run while
# its job is open (3.4.4 and later).
OLD_IMG=${OLD_IMG:-ghcr.io/bifrost0x/webssh:3.6.2@sha256:156bfaf98ec997c055a091af1dd49634d4cadc3d58d99040929b821750c99335}
TARGET_IMG=${TARGET_IMG:-webssh-rollback-target:local}
BUSYBOX=busybox:1.38-musl@sha256:d08c8fa1bd2ff48a2e28bab531d5076edf66eed42730a526557206210ebe529c
P=${P:-rb-rollback}
NET=$P-net
WORK=
# volumes NAME: the data and recovery volumes the next container uses.
# The local source and its configuration are the same for all of them.
volumes() {
  MOUNTS=(-v "$1-data:/app/data" -v "$1-recovery:/app/recovery" -v "$P-share:/srv/share:ro"
          -v "$WORK/local:/srv/config:ro")
}
ENVS=(-e DEPLOYMENT_PROFILE=homelab -e SESSION_COOKIE_SECURE=false -e AUTOMATION_ENABLED=true -e TRUSTED_PROXIES=1
      -e BACKUP_TEMP_DIR=/app/recovery -e BACKUP_RECOVERY_DURABLE=true -e LOCAL_SOURCES_FILE=/srv/config/sources.json)
ADMIN=rbadmin
OTHER=rbother
password="Rollback-$RANDOM$RANDOM-$RANDOM$RANDOM"
target_password="Target-$RANDOM$RANDOM-$RANDOM$RANDOM"
pass=0 fail=0

ok()    { echo "PASS $*"; pass=$((pass + 1)); }
bad()   { echo "FAIL $*"; fail=$((fail + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

cleanup() {
  docker rm -f "$P-web" "$P-target" "$P-copy-web" "$P-copy-target" >/dev/null 2>&1
  docker volume rm -f "$P-data" "$P-recovery" "$P-a-data" "$P-a-recovery" "$P-b-data" "$P-b-recovery" \
    "$P-c-data" "$P-c-recovery" "$P-share" "$P-keys" >/dev/null 2>&1
  docker network rm "$P-net" "$P-copy-net" >/dev/null 2>&1
  [ -n "$WORK" ] && rm -rf "$WORK"
}
trap cleanup EXIT
cleanup
# The server container the functions below work on.
WEB=$P-web
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rb-rollback.XXXXXX")
STATE=$WORK/state.json
volumes "$P"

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
    docker rm -f "$WEB" >/dev/null 2>&1
    docker run -d --name "$WEB" --network "$NET" "${ENVS[@]}" "${MOUNTS[@]}" -p 127.0.0.1::5000 \
      --health-interval 1s "$1" >/dev/null && break
    [ "$try" = 2 ] && return 1
    sleep 1
  done
  wait_healthy "$WEB" || { docker logs "$WEB" 2>&1 | tail -20; return 1; }
  BASE="http://$(docker port "$WEB" 5000/tcp | head -1)"
}

stop() {
  docker stop -t 40 "$WEB" >/dev/null && [ "$(docker inspect -f '{{.State.ExitCode}}' "$WEB")" = 0 ]
}

# drive PHASE [other]: the driver as the administrator or the second account.
drive() {
  local user=$ADMIN pw=$password
  [ "${2:-}" = other ] && user=$OTHER pw=$password-other
  BASE=$BASE ADMIN=$user PASSWORD=$pw TARGET_HOST=$P-target TARGET_USER=sudouser SHARE_WITH=$OTHER BACKUP_FILE=$WORK/web-backup.tar \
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
    [ "$(docker inspect -f '{{.State.Running}}' "$WEB" 2>/dev/null)" = true ] || break
    sleep 0.5
  done
  docker start "$WEB" >/dev/null && wait_healthy "$WEB" &&
    BASE="http://$(docker port "$WEB" 5000/tcp | head -1)"
}

audited() {
  docker run --rm -v "$P-data:/d:ro" "$BUSYBOX" sh -c "grep -rqs '$1' /d/logs"
}
not_audited() { ! audited "$1"; }

# token: the instance marker of DATA_DIR (in its go folder), if it is a
# 64-byte file.
token() {
  docker run --rm -v "$P-data:/d:ro" "$BUSYBOX" sh -c \
    'f=/d/go/.webssh-instance; [ -f "$f" ] && [ "$(wc -c <"$f")" -eq 64 ] && cat "$f"'
}

jobs_on_host() {
  docker exec "$P-target" sh -c 'ls ~sudouser/.local/state/webssh-jobs 2>/dev/null | grep -c webssh-job-'
}

# jobs_ended: the runner of every job has written its exit status.
jobs_ended() {
  docker exec "$P-target" sh -c 'for _ in $(seq 60); do
    open=; for job in ~sudouser/.local/state/webssh-jobs/webssh-job-*/; do [ -e "$job/rc" ] || open=1; done
    [ -z "$open" ] && exit 0; sleep 1; done; ls -l ~sudouser/.local/state/webssh-jobs/*; exit 1'
}

docker image inspect "$OLD_IMG" >/dev/null 2>&1 || docker pull -q "$OLD_IMG" >/dev/null || { echo "cannot pull $OLD_IMG"; exit 1; }
docker build -q -t "$TARGET_IMG" tests/lab/images/ssh-sudo >/dev/null || { echo "cannot build the target image"; exit 1; }
docker network create "$P-net" >/dev/null && docker network create "$P-copy-net" >/dev/null || exit 1
docker run --rm -v "$P-share:/s" "$BUSYBOX" sh -c 'mkdir -p /s/docs && touch /s/.webssh-source && echo shared >/s/docs/readme.txt' || exit 1
mkdir -p "$WORK/local" &&
  printf '{"sources": [{"id": "share", "name": "Share", "path": "/srv/share", "users": ["%s"]}]}\n' "$ADMIN" \
    >"$WORK/local/sources.json"
mkdir -p "$WORK/secrets" && printf '%s\n' "$target_password" >"$WORK/secrets/ssh-sudouser" && chmod -R a+rX,go-w "$WORK"
docker run -d --name "$P-target" --network "$NET" --init -v "$P-keys:/etc/ssh/keys" -v "$WORK/secrets:/lab/secrets:ro" \
  "$TARGET_IMG" >/dev/null || exit 1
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
first_token=$(token)
check "the candidate writes the instance marker into DATA_DIR" test -n "$first_token"
phase local-source
phase theme-save
phase upgrade
phase upgrade-other other
# The shutdown leaves the long steps running on the host.
check "the candidate stops with exit 0 while jobs run on the host" stop
check "the jobs are still on the host after the stop" bash -c \
  "[ \"\$(docker exec '$P-target' sh -c 'ls ~sudouser/.local/state/webssh-jobs | grep -c webssh-job-')\" -ge 2 ]"

# Section 2a works on copies of the volumes, so it runs beside rounds 3 and
# 4, with a server, a network and a copy of the driver's state of its own.
# Its target has the name and the host key of the other one: the schedule of
# the copies would leave jobs where rounds 3 and 4 count them. Its output and
# its checks are added when it has ended.
copies() {
  echo "== 2a backups of the candidate restored by the previous release"
  check "an offline backup of the candidate restores with the previous release" offline_restore "$P-a" "$IMG"
  check "the previous release starts on the restored offline backup" start "$OLD_IMG"
  phase restored
  check "the previous release stops with exit 0" stop
  check "the candidate starts on the restored offline backup" start "$IMG"
  phase theme-again
  check "the candidate stops with exit 0" stop
  volumes "$P-b"
  check "the candidate starts on a copy of its data" start "$IMG"
  phase pq-save
  check "the candidate stops with exit 0" stop
  check "the previous release starts on a copy of the data of the candidate" start "$OLD_IMG"
  phase pq-back
  check "the previous release stops with exit 0" stop
  check "the candidate starts on the data the previous release changed" start "$IMG"
  phase pq-again
  check "the candidate stops with exit 0" stop
  check "the previous release starts again on the copy" start "$OLD_IMG"
  phase web-restore
  check "the previous release comes back after the web restore" restart_after_restore
  EXPECT_RESTORE=1 phase restored
  check "the previous release stops with exit 0" stop
  echo "== 2a summary: $pass passed, $fail failed"
}
copy "$P" "$P-a" || bad "copy of the volumes"
copy "$P" "$P-b" || bad "copy of the volumes"
cp "$STATE" "$STATE.copies"
docker run -d --name "$P-copy-target" --network "$P-copy-net" --network-alias "$P-target" --init \
  -v "$P-keys:/etc/ssh/keys" -v "$WORK/secrets:/lab/secrets:ro" "$TARGET_IMG" >/dev/null || exit 1
(trap - EXIT; pass=0 fail=0 WEB=$P-copy-web NET=$P-copy-net STATE=$STATE.copies; copies) >"$WORK/copies.log" 2>&1 &
copies_pid=$!

echo "== 3 back to the previous release ($OLD_IMG)"
check "the previous release starts healthy on the data of the candidate" start "$OLD_IMG"
phase local-source
phase theme-back
phase rollback
phase rollback-other other
check "nothing is left on the host before the previous release leaves a job" test "$(jobs_on_host)" = 0
phase hold
check "the previous release stops with exit 0 while its job runs on the host" stop
check "the job of the previous release is still on the host" test "$(jobs_on_host)" -ge 1
check "the previous release starts healthy again" start "$OLD_IMG"
phase hold-delete
check "the previous release stops with exit 0" stop
check "no outcome without a run is audited before the candidate returns" not_audited AUTOMATION_STEP_COLLECTED_WITHOUT_RUN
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
# The candidate collects a finished job when it starts, and one that still
# runs only two minutes later.
check "the held step has ended on the host" jobs_ended
check "the candidate starts healthy again" start "$IMG"
again_token=$(token)
check "the candidate writes the marker again at its next start" test -n "$again_token"
check "the token of the marker is new" test "$again_token" != "$first_token"
phase local-source
phase theme-again
phase again
phase again-other other
check "the job the previous release left is removed from the host" bash -c \
  "for _ in \$(seq 180); do [ \"\$(docker exec '$P-target' sh -c 'ls ~sudouser/.local/state/webssh-jobs | grep -c webssh-job-')\" = 0 ] && exit 0; sleep 1; done; exit 1"
check "the candidate stops with exit 0" stop
check "no outcome without a run is audited, the run was kept" not_audited AUTOMATION_STEP_COLLECTED_WITHOUT_RUN

wait "$copies_pid"
cat "$WORK/copies.log"
if grep -q '^== 2a summary: ' "$WORK/copies.log"; then
  pass=$((pass + $(grep -c '^PASS' "$WORK/copies.log")))
  fail=$((fail + $(grep -c '^FAIL' "$WORK/copies.log")))
else
  bad "section 2a ended early"
fi

echo "== summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
