#!/usr/bin/env bash
# Container checks for the image of the root Dockerfile.
#
#   tests/image/check.sh            build both targets, then check
#   BUILD=0 tests/image/check.sh    check existing webssh:local and :local-debug
#   TRIVY=1 tests/image/check.sh    also scan the release image with Trivy
#   IMG, DEBUG_IMG                   image names (default webssh:local and
#                                    webssh:local-debug)
#   REVISION=<commit>                also require this revision label
#
# Every run uses the restrictions of docker-compose.hardened.yml. The debug
# image (the same image plus BusyBox) inspects files the release image has
# no tools for. Section 7 starts the Compose files of 3.3
# (tests/image/compose-3.3, unchanged from the last Python release) and
# those of this release against this image; sections 8 and 9 check the
# production profile, offline backup and restore under the restrictions,
# /app/recovery and the Unraid template. Only containers, volumes and
# Compose projects named webssh-go-check* are created, and removed again.
set -uo pipefail
cd "$(dirname "$0")/../.."

IMG=${IMG:-webssh:local}
DEBUG_IMG=${DEBUG_IMG:-webssh:local-debug}
VERSION=${VERSION:-$(sed -n 's/^ARG VERSION=//p' Dockerfile | sort -u)}
BUSYBOX=busybox:1.38-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6
# Trivy does not recognise BusyBox in the debug image, so its version is
# checked here. Raise it together with the busybox stage of the Dockerfile.
BUSYBOX_MIN=1.38.0
TRIVY_IMG=aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c
P=webssh-go-check
HARD=(--read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 512 --memory 2g
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777)
pass=0 fail=0
BIND=""
OVERRIDE=""
UNRAID_VOLUMES=""

ok()    { echo "PASS $*"; pass=$((pass + 1)); }
bad()   { echo "FAIL $*"; fail=$((fail + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

compose() { docker compose -p "$P" --project-directory . "$@"; }

cleanup() {
  docker rm -f "$P-run" "$P-port" "$P-u99" "$P-u99b" "$P-tz" "$P-prod" "$P-unraid" >/dev/null 2>&1
  if [ -n "$OVERRIDE" ] && [ -f "$OVERRIDE" ]; then
    for dir in . tests/image/compose-3.3; do
      compose -f "$dir/docker-compose.yml" -f "$dir/docker-compose.hardened.yml" -f "$dir/docker-compose.ldap.yml" \
        -f "$OVERRIDE" --profile ldap-tools down -v --remove-orphans >/dev/null 2>&1
    done
    rm -f "$OVERRIDE"
  fi
  docker volume rm -f "$P-data" "$P-data99" "$P-pdata" "$P-prec" >/dev/null 2>&1
  for v in $UNRAID_VOLUMES; do docker volume rm -f "$v" >/dev/null 2>&1; done
  if [ -n "$BIND" ] && [ -d "$BIND" ]; then
    # The bind directory belongs to 99:100 inside the user namespace; remove
    # its content from a container, then the now empty directory.
    docker run --rm -v "$BIND:/v" "$BUSYBOX" rm -rf /v/data >/dev/null 2>&1
    rmdir "$BIND"
  fi
}
trap cleanup EXIT
cleanup

if [ "${BUILD:-1}" = 1 ]; then
  rev=$(git rev-parse HEAD)
  docker build -q --target release --build-arg VERSION="$VERSION" --build-arg VCS_REF="$rev" -t "$IMG" . >/dev/null || exit 1
  docker build -q --target debug --build-arg VERSION="$VERSION" --build-arg VCS_REF="$rev" -t "$DEBUG_IMG" . >/dev/null || exit 1
fi

wait_healthy() {
  local c=$1 i st
  for i in $(seq 60); do
    st=$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null)
    [ "$st" = healthy ] && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] || return 1
    sleep 0.5
  done
  return 1
}

# Runs a BusyBox command on the data volume with the same restrictions.
inspect_volume() { docker run --rm "${HARD[@]}" -v "$1:/app/data" --entrypoint /bin/sh "$DEBUG_IMG" -c "$2"; }

echo "== 1 image configuration"
cfg=$(docker image inspect "$IMG" -f '{{.Config.User}}|{{json .Config.Entrypoint}}|{{json .Config.Cmd}}|{{json .Config.Healthcheck}}|{{.Config.WorkingDir}}|{{json .Config.ExposedPorts}}|{{json .Config.Volumes}}')
echo "$cfg"
# The timing equals the HEALTHCHECK of the Python image (30s, 5s, 10s, 3).
check "user 1000:1000, exec-form healthcheck with the Python timing, serve on 0.0.0.0:5000, port and volume as before" \
  test "$cfg" = '1000:1000|["/app/webssh"]|["serve","--bind","0.0.0.0:5000"]|{"Test":["CMD","/app/webssh","healthcheck"],"Interval":30000000000,"Timeout":5000000000,"StartPeriod":10000000000,"Retries":3}|/app|{"5000/tcp":{}}|{"/app/data":{}}'
desc=$(docker image inspect "$IMG" -f '{{index .Config.Labels "org.opencontainers.image.description"}} {{index .Config.Labels "org.opencontainers.image.version"}}')
echo "$desc"
check "labels carry no preview marker" bash -c "! grep -qiE 'preview|-m[0-9]' <<<\"\$1\"" _ "$desc"
shell_out=$(docker run --rm --entrypoint /bin/sh "$IMG" -c true 2>&1); shell_code=$?
check "release image has no shell: /bin/sh refuses commands" bash -c "[ $shell_code -eq 2 ] && grep -q 'has no shell' <<<\"\$1\"" _ "$shell_out"

echo "== 2 default user, hardened, named volume"
docker run -d --name "$P-run" "${HARD[@]}" --health-interval 1s -v "$P-data:/app/data" "$IMG" >/dev/null
check "healthy via 'webssh healthcheck' without a shell" wait_healthy "$P-run"
# A separate container publishes the port: with rootless Docker, restarting
# a container with an ephemeral host port can fail in RootlessKit's port
# allocation ("address already in use"), which says nothing about the image.
hostport=""
for _ in 1 2 3; do
  docker rm -f "$P-port" >/dev/null 2>&1
  if docker run -d --name "$P-port" "${HARD[@]}" -p 127.0.0.1::5000 "$IMG" >/dev/null; then
    hostport=$(docker port "$P-port" 5000/tcp | head -1)
    break
  fi
done
check "/ready answers 200 from the host" bash -c "wait_() { for _ in \$(seq 40); do curl -sf -o /dev/null 'http://$hostport/ready' && return 0; sleep 0.25; done; return 1; }; wait_"
code_of() { curl -s -o /dev/null -w '%{http_code}' "http://$hostport$1"; }
assets_ok() {
  [ "$(code_of /static/images/theme-backgrounds/carbon-glass.webp)" = 200 ] &&
  [ "$(code_of /static/vendor/terminal-fonts/NerdSymbols-Regular.woff2)" = 200 ]
}
check "theme backgrounds and terminal fonts are served" assets_ok
docker rm -f "$P-port" >/dev/null
pid=$(docker inspect -f '{{.State.Pid}}' "$P-run")
grep -E '^(Uid|Gid|CapEff|CapBnd|NoNewPrivs)' "/proc/$pid/status"
check "PID 1 is the binary, no capabilities, no_new_privs" bash -c "
  [ \"\$(tr '\0' ' ' < /proc/$pid/cmdline)\" = '/app/webssh serve --bind 0.0.0.0:5000 ' ] &&
  grep -q '^CapEff:[[:space:]]*0000000000000000' /proc/$pid/status &&
  grep -q '^CapBnd:[[:space:]]*0000000000000000' /proc/$pid/status &&
  grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$pid/status"
host_uid=$(awk -v id=1000 '$1 <= id && id < $1 + $3 { print $2 + id - $1 }' "/proc/$pid/uid_map")
check "process runs as container uid 1000" bash -c "awk '/^Uid/ { exit !(\$2 == $host_uid) }' /proc/$pid/status"
check "root file system is read-only, /app/data and /tmp are writable" \
  inspect_volume "$P-data" '! touch /app/x 2>/dev/null && ! touch /etc/x 2>/dev/null && touch /app/data/.w /tmp/.w && rm /app/data/.w'
check "/app/data, logs and keys are 0700 and owned by 1000:1000" \
  inspect_volume "$P-data" 'for d in /app/data /app/data/logs /app/data/keys; do [ "$(stat -c "%a %u:%g" $d)" = "700 1000:1000" ] || exit 1; done'
check "binary root-owned 0555, entrypoint.sh and python link to it, CA bundle and notices present" \
  inspect_volume "$P-data" '[ "$(stat -c "%a %u:%g" /app/webssh)" = "555 0:0" ] && [ "$(readlink /app/entrypoint.sh)" = webssh ] && [ "$(readlink /usr/local/bin/python)" = /app/webssh ] && [ "$(readlink /usr/local/bin/python3)" = /app/webssh ] && [ "$(grep -c "BEGIN CERTIFICATE" /etc/ssl/certs/ca-certificates.crt)" -gt 100 ] && grep -q "pkg/sftp" /app/THIRD-PARTY-NOTICES && [ -s /app/LICENSE ] && [ -s /app/NOTICE ]'
check "/run/webssh-auth is 0700 and owned by 1000:1000, so a new LDAP secret volume is seeded for the service" \
  inspect_volume "$P-data" '[ "$(stat -c "%a %u:%g" /run/webssh-auth)" = "700 1000:1000" ]'
check "the debug image has a real shell" bash -c "[ \"\$(docker run --rm --entrypoint /bin/sh '$DEBUG_IMG' -c 'echo ok')\" = ok ]"
bb_version=$(docker run --rm --entrypoint /bin/busybox "$DEBUG_IMG" 2>&1 | sed -n '1s/^BusyBox v\([0-9.]*\).*/\1/p')
echo "BusyBox $bb_version"
check "the debug image carries BusyBox $BUSYBOX_MIN or newer" \
  bash -c "[ -n \"\$1\" ] && [ \"\$(printf '%s\n' \"\$2\" \"\$1\" | sort -V | head -1)\" = \"\$2\" ]" _ "$bb_version" "$BUSYBOX_MIN"

echo "== 3 graceful shutdown as PID 1"
start=$(date +%s%N)
docker stop -t 10 "$P-run" >/dev/null
ms=$(( ($(date +%s%N) - start) / 1000000 ))
code=$(docker inspect -f '{{.State.ExitCode}}' "$P-run")
echo "docker stop took ${ms} ms, exit code $code"
check "SIGTERM stops within 2 s with exit 0 and logs shutdown complete" bash -c \
  "[ $ms -lt 2000 ] && [ $code -eq 0 ] && docker logs '$P-run' 2>&1 | grep -q 'shutdown complete'"
docker start "$P-run" >/dev/null || docker inspect -f '{{.State.Error}}' "$P-run"
check "restart on the same volume becomes healthy" wait_healthy "$P-run"
docker kill -s INT "$P-run" >/dev/null
for _ in $(seq 20); do [ "$(docker inspect -f '{{.State.Running}}' "$P-run")" = false ] && break; sleep 0.25; done
check "SIGINT also exits 0" test "$(docker inspect -f '{{.State.Running}} {{.State.ExitCode}}' "$P-run")" = "false 0"
docker rm -f "$P-run" >/dev/null

echo "== 4 --user 99:100 (Unraid)"
docker run -d --name "$P-u99" "${HARD[@]}" --user 99:100 -v "$P-data99:/app/data" "$IMG" >/dev/null
for _ in $(seq 20); do [ "$(docker inspect -f '{{.State.Running}}' "$P-u99")" = false ] && break; sleep 0.25; done
docker logs "$P-u99" 2>&1 | tail -1
check "fresh named volume (seeded 1000:1000) refuses with the chown hint" bash -c \
  "[ \"\$(docker inspect -f '{{.State.ExitCode}}' '$P-u99')\" = 1 ] && docker logs '$P-u99' 2>&1 | grep -q 'chown -R 99:100 <host directory>'"
docker rm -f "$P-u99" >/dev/null
# Unraid bind-mounts appdata folders it created for 99:100; Docker never
# seeds a bind mount from the image.
BIND=$(mktemp -d "${TMPDIR:-/tmp}/webssh-go-check.XXXXXX")
docker run --rm -v "$BIND:/v" "$BUSYBOX" sh -c 'mkdir /v/data && chown 99:100 /v/data && chmod 755 /v/data'
docker run -d --name "$P-u99b" "${HARD[@]}" --health-interval 1s --user 99:100 -v "$BIND/data:/app/data" "$IMG" >/dev/null
check "99:100 with a 99:100-owned bind mount becomes healthy, mode 0700" bash -c \
  "wait_() { for _ in \$(seq 60); do [ \"\$(docker inspect -f '{{.State.Health.Status}}' '$P-u99b')\" = healthy ] && return 0; sleep 0.5; done; return 1; }; wait_ &&
   docker logs '$P-u99b' 2>&1 | grep -q 'access=\"mode=0700 runtime_user=99:100\"'"
docker rm -f "$P-u99b" >/dev/null

echo "== 5 time zones (no zoneinfo in the image)"
tz_log() {
  docker run -d --name "$P-tz" "${HARD[@]}" -e TZ="$1" "$IMG" >/dev/null
  for _ in $(seq 40); do docker logs "$P-tz" 2>&1 | grep -q 'msg=ready' && break; sleep 0.25; done
  docker logs "$P-tz" 2>&1
  docker rm -f "$P-tz" >/dev/null
}
berlin=$(tz_log Europe/Berlin)
invalid=$(tz_log Invalid/Zone)
echo "$invalid" | grep 'time zone' || true
check "Europe/Berlin loads from the embedded database, local times carry +01:00/+02:00, Invalid/Zone is reported" bash -c \
  "! grep -q 'time zone not applied' <<<\"\$1\" && grep -q 'time=[0-9T:.-]*+0[12]:00' <<<\"\$1\" && grep -q 'time zone not applied' <<<\"\$2\"" _ "$berlin" "$invalid"

echo "== 6 command forms"
out=$(docker run --rm "${HARD[@]}" --entrypoint /app/entrypoint.sh "$IMG" flask --app start:app create-admin --username check 2>&1); code=$?
echo "$out (exit $code)"
other=$(docker run --rm "${HARD[@]}" --entrypoint /app/entrypoint.sh "$IMG" sh -c id 2>&1); other_code=$?
check "/app/entrypoint.sh takes the flask form and refuses any other argv" bash -c \
  "[ $code -ne 0 ] && grep -q 'create-admin' <<<\"\$1\" && [ $other_code -eq 2 ] && grep -q 'no shell' <<<\"\$2\"" _ "$out" "$other"
version=$(docker run --rm "${HARD[@]}" "$IMG" version)
label=$(docker image inspect "$IMG" -f '{{index .Config.Labels "org.opencontainers.image.revision"}}')
echo "version: $version, revision label: $label"
check "version reports the release version and the revision of the label" bash -c \
  "[[ \"\$1\" == \"\$3\"* ]] && { [ \"\$2\" = unknown ] || [ \"\$1\" = \"\$3 (\${2:0:7})\" ]; }" _ "$version" "$label" "$VERSION"
if [ -n "${REVISION:-}" ]; then
  check "the revision label is $REVISION" test "$label" = "$REVISION"
fi

echo "== 7 Compose files of 3.3 (tests/image/compose-3.3) and of this release"
# Only the image, the container name, the published port and the health
# check interval are overridden. The 3.3 files keep their own health check
# (CMD-SHELL with python) and run ldap-tools as python
# /app/deployment/ldap_secret_cli.py; the files of this release rely on
# the image's health check and run "webssh ldap-secret".
OVERRIDE=$(mktemp "${TMPDIR:-/tmp}/webssh-go-check.XXXXXX.yml")
cat >"$OVERRIDE" <<YAML
services:
  webssh:
    image: $IMG
    container_name: $P-compose
    ports: !reset []
    healthcheck:
      interval: 1s
  ldap-tools:
    image: $IMG
YAML
compose_set() {
  local dir=$1 label=$2 want_kind=$3 test_kind set_out set_code status_out mode
  local base=(-f "$dir/docker-compose.yml" -f "$dir/docker-compose.hardened.yml" -f "$OVERRIDE")
  compose "${base[@]}" up -d --quiet-pull webssh >/dev/null 2>&1 || compose "${base[@]}" logs webssh 2>&1 | tail -5
  test_kind=$(docker inspect -f '{{if .Config.Healthcheck}}{{index .Config.Healthcheck.Test 0}}{{end}}' "$P-compose" 2>/dev/null)
  check "$label: docker-compose.yml with docker-compose.hardened.yml becomes healthy through the $want_kind health check" \
    bash -c "[ '$test_kind' = '$want_kind' ] && wait_() { for _ in \$(seq 60); do [ \"\$(docker inspect -f '{{.State.Health.Status}}' '$P-compose')\" = healthy ] && return 0; sleep 0.5; done; return 1; }; wait_"
  if [ "$label" = 3.3 ]; then
    # The exec-form health checks of docker-compose.yml before 3.3.
    local py_ready="import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.getenv('PORT', '5000') + '/ready', timeout=2).read(1)"
    local py_tcp="import socket; s=socket.create_connection(('127.0.0.1', 5000), 2); s.close()"
    check "3.3: the older exec-form health checks (python -c ...) pass through PATH" bash -c \
      "docker exec '$P-compose' python -c \"\$1\" && docker exec '$P-compose' python -c \"\$2\"" _ "$py_ready" "$py_tcp"
    check "3.3: other python programs and shell commands are refused" bash -c \
      "! docker exec '$P-compose' python -c 'print(1)' 2>/dev/null && ! docker exec '$P-compose' sh -c 'id' 2>/dev/null"
  fi
  compose "${base[@]}" down -v >/dev/null 2>&1
  local ldap=(-f "$dir/docker-compose.yml" -f "$dir/docker-compose.ldap.yml" -f "$OVERRIDE" --profile ldap-tools)
  set_out=$(printf 'synthetic-%s\n' "$RANDOM$RANDOM" | compose "${ldap[@]}" run --rm -T ldap-tools set-password --stdin 2>&1); set_code=$?
  status_out=$(compose "${ldap[@]}" run --rm -T ldap-tools status 2>&1)
  echo "$set_out" | tail -1; echo "$status_out" | grep ldap_
  mode=$(docker run --rm -v "${P}_webssh_auth_secrets:/v:ro" "$BUSYBOX" stat -c '%a %u:%g' /v /v/ldap_bind_password 2>&1 | tr '\n' ' ')
  echo "secret volume: $mode"
  check "$label: ldap-tools of docker-compose.ldap.yml stores the secret on a fresh volume (0700/0600, 1000:1000)" bash -c \
    "[ $set_code -eq 0 ] && grep -q 'stored securely' <<<\"\$1\" && grep -q 'ldap_bind_password: present' <<<\"\$2\" && [ \"\$3\" = '700 1000:1000 600 1000:1000 ' ]" _ "$set_out" "$status_out" "$mode"
  compose "${ldap[@]}" down -v --remove-orphans >/dev/null 2>&1
}
compose_set tests/image/compose-3.3 3.3 CMD-SHELL
compose_set . 3.4 CMD

echo "== 8 production profile, offline backup and restore under the restrictions"
# The settings of a public deployment (docker-compose.production.yml).
PROD=(-e DEPLOYMENT_PROFILE=production -e CORS_ORIGINS=https://localhost -e ALLOW_CORS_WILDCARD=false
      -e SESSION_COOKIE_SECURE=true -e REGISTRATION_ENABLED=false -e BOOTSTRAP_REGISTRATION_ENABLED=false
      -e BLOCK_INTERNAL_SSH=true -e TRUSTED_PROXIES=1 -e BACKUP_TEMP_DIR=/app/recovery -e BACKUP_RECOVERY_DURABLE=true)
PMOUNTS=(-v "$P-pdata:/app/data" -v "$P-prec:/app/recovery")
cli() { docker run --rm -i "${HARD[@]}" "${PROD[@]}" "${PMOUNTS[@]}" "$IMG" "$@"; }
# The CLI asks for the password and its confirmation on stdin.
secret() { local pw="Synthetic-$RANDOM$RANDOM-$RANDOM$RANDOM"; printf '%s\n%s\n' "$pw" "$pw"; }
docker run -d --name "$P-prod" "${HARD[@]}" "${PROD[@]}" "${PMOUNTS[@]}" --health-interval 1s "$IMG" >/dev/null
check "the production profile starts healthy with read-only root, no capabilities and a recovery volume" wait_healthy "$P-prod"
check "/app/data is 0700 and owned by 1000:1000, the generated secret key has at least 64 characters" \
  inspect_volume "$P-pdata" '[ "$(stat -c "%a %u:%g" /app/data)" = "700 1000:1000" ] && [ "$(wc -c < /app/data/secret_key)" -ge 64 ]'
check "the recovery volume is 0700 and owned by 1000:1000 at run time" bash -c \
  "[ \"\$(docker run --rm ${HARD[*]} -v $P-prec:/app/recovery --entrypoint /bin/sh $DEBUG_IMG -c 'stat -c \"%a %u:%g\" /app/recovery')\" = '700 1000:1000' ]"
online=$(cli backup create --confirm-offline 2>&1); online_code=$?
echo "$online" | tail -1
check "backup create refuses while the server runs" bash -c "[ $online_code -ne 0 ] && grep -qi 'stop every webssh' <<<\"\$1\"" _ "$online"
docker stop -t 10 "$P-prod" >/dev/null
check "the production container stops with exit 0" test "$(docker inspect -f '{{.State.ExitCode}}' "$P-prod")" = 0
before=$(secret | cli create-admin --username before 2>&1); before_code=$?
backup_out=$(cli backup create --confirm-offline 2>&1); backup_code=$?
echo "$backup_out" | head -1
archive=$(sed -n 's/^Backup created and verified: \(.*\) (.*/\1/p' <<<"$backup_out")
# Since 3.5.3 an archive WebSSH names itself lies in DATA_DIR/backups, out
# of reach of a local source over the parent of DATA_DIR.
check "the offline CLI backup with its default destination lands in the data volume and verifies" bash -c \
  "[ $before_code -eq 0 ] && [ $backup_code -eq 0 ] && [[ \"\$1\" == /app/data/backups/* ]] &&
   docker run --rm ${HARD[*]} ${PROD[*]} ${PMOUNTS[*]} $IMG backup verify \"\$1\" >/dev/null" _ "$archive"
after=$(secret | cli create-admin --username after 2>&1); after_code=$?
restore_out=$(cli backup restore "$archive" --confirm-offline 2>&1); restore_code=$?
echo "$restore_out" | tail -1
gone=$(secret | cli reset-password --username after 2>&1); gone_code=$?
kept=$(secret | cli reset-password --username before 2>&1); kept_code=$?
check "the offline restore under the restrictions brings back the state of the backup" bash -c \
  "[ $after_code -eq 0 ] && [ $restore_code -eq 0 ] && [ $gone_code -ne 0 ] && [ $kept_code -eq 0 ]"
docker start "$P-prod" >/dev/null
check "the restored data starts healthy again and stops with exit 0" bash -c \
  "wait_() { for _ in \$(seq 60); do [ \"\$(docker inspect -f '{{.State.Health.Status}}' '$P-prod')\" = healthy ] && return 0; sleep 0.5; done; return 1; }; wait_ &&
   docker stop -t 10 '$P-prod' >/dev/null && [ \"\$(docker inspect -f '{{.State.ExitCode}}' '$P-prod')\" = 0 ]"
docker rm -f "$P-prod" >/dev/null

echo "== 9 Unraid template (unraid/webssh.xml)"
# Starts what the shipped template describes: its ExtraParams, its
# variables with their defaults and its container paths, each on an empty
# mount root that Unraid creates as nobody:users with mode 0777.
extra=$(sed -n 's:.*<ExtraParams>\(.*\)</ExtraParams>.*:\1:p' unraid/webssh.xml)
read -r -a EXTRA <<<"$extra"
mapfile -t TVARS < <(sed -n 's/.*<Config [^>]*Target="\([A-Z0-9_]*\)" Default="\([^"]*\)"[^>]*Type="Variable".*/\1=\2/p' unraid/webssh.xml)
mapfile -t TPATHS < <(sed -n 's/.*<Config [^>]*Target="\(\/[^"]*\)"[^>]*Type="Path".*/\1/p' unraid/webssh.xml)
echo "ExtraParams: $extra; paths: ${TPATHS[*]}; variables: ${#TVARS[@]}"
check "the template switches only the identity, restrictions and stop timeout and persists data and recovery" bash -c \
  "[[ \"\$1\" =~ ^--user\ [1-9][0-9]*:[1-9][0-9]*\ --cap-drop\ ALL\ --security-opt\ no-new-privileges:true\ --stop-timeout\ [1-9][0-9]*\$ ]] &&
   printf '%s\\n' \"\${@:2}\" | grep -qx /app/data && printf '%s\\n' \"\${@:2}\" | grep -qx /app/recovery" _ "$extra" "${TPATHS[@]}"
ident=${EXTRA[1]}
UMOUNTS=() TENV=()
for target in "${TPATHS[@]}"; do
  v="$P-unraid$(tr / - <<<"$target")"
  UNRAID_VOLUMES="$UNRAID_VOLUMES $v"
  docker volume create "$v" >/dev/null
  docker run --rm -v "$v:/v" "$BUSYBOX" sh -c "chown $ident /v && chmod 0777 /v"
  UMOUNTS+=(--mount "type=volume,source=$v,target=$target,volume-nocopy=true")
done
for kv in "${TVARS[@]}"; do TENV+=(-e "$kv"); done
docker run -d --name "$P-unraid" "${EXTRA[@]}" "${TENV[@]}" "${UMOUNTS[@]}" --health-interval 1s "$IMG" >/dev/null
check "the template's container becomes healthy as ${ident}" wait_healthy "$P-unraid"
upid=$(docker inspect -f '{{.State.Pid}}' "$P-unraid")
uhost=$(awk -v id="${ident%%:*}" '$1 <= id && id < $1 + $3 { print $2 + id - $1 }' "/proc/$upid/uid_map")
check "it runs as the template's user without capabilities" bash -c "
  awk '/^Uid/ { exit !(\$2 == $uhost) }' /proc/$upid/status &&
  grep -q '^CapEff:[[:space:]]*0000000000000000' /proc/$upid/status && grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$upid/status"
check "data and recovery become 0700 and owned by ${ident}" bash -c \
  "[ \"\$(docker run --rm --volumes-from $P-unraid --user $ident --entrypoint /bin/sh $DEBUG_IMG -c 'stat -c \"%a %u:%g\" /app/data /app/recovery' | tr '\\n' ' ')\" = '700 $ident 700 $ident ' ]"
docker stop -t 10 "$P-unraid" >/dev/null
check "the template's container stops with exit 0" test "$(docker inspect -f '{{.State.ExitCode}}' "$P-unraid")" = 0
docker rm -f "$P-unraid" >/dev/null

if [ "${TRIVY:-0}" = 1 ]; then
  echo "== 10 Trivy"
  TAR=$(mktemp "${TMPDIR:-/tmp}/webssh-go-check.XXXXXX.tar")
  docker save -o "$TAR" "$IMG"
  check "Trivy: no vulnerabilities, secrets or misconfigurations in the release image" \
    docker run --rm -v "$TAR:/image.tar:ro" "$TRIVY_IMG" image --quiet --exit-code 1 \
      --scanners vuln,secret,misconfig --input /image.tar
  rm -f "$TAR"
fi

echo "== summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
