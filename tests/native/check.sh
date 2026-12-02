#!/usr/bin/env bash
# The release binary as a native service: installed as the guide
# docs/wiki/Install-in-LXC-Incus-Proxmox.md describes it, under
# deploy/systemd/webssh.service in a container with systemd as PID 1.
#
#   scripts/build-release-binaries.sh 3.5.0 && tests/native/check.sh
#
# DIST names the directory with the archives (default dist); the archive
# of this machine's architecture is installed, with the systemd files it
# carries. The checks: the archive carries deploy/systemd unchanged, the
# unit file verifies, the service starts as the webssh account in its sandbox and
# becomes ready, create-admin works through systemd-run, a browser-like
# client signs in, opens an SSH terminal and creates a file over SFTP with
# mode 0600 on a separate OpenSSH server, the service survives a restart
# and a crash, stops with SIGTERM and exit 0, the sandbox options take
# effect in the process (not only in systemd-analyze security, which rates
# the unit at most MAX_EXPOSURE), and with the drop-in that LXC images
# install for every service, the optional sandbox drop-in restores them. Needs Docker that can run systemd
# in a container (rootful, or rootless with cgroup v2) and Node.js. Only
# containers and the network named $P* are created, and removed again.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

DIST=${DIST:-dist}
IMG=${IMG:-webssh-native-test:local}
P=${P:-webssh-native}
NET=$P-net
MAX_EXPOSURE=${MAX_EXPOSURE:-1.5}
PUBLIC_HOST=webssh.test
ADMIN=nativeadmin
WORK=
pass=0 fail=0

ok()    { echo "PASS $*"; pass=$((pass + 1)); }
bad()   { echo "FAIL $*"; fail=$((fail + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

cleanup() {
  docker rm -f "$P-sys" "$P-target" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  [ -n "$WORK" ] && rm -rf "$WORK"
}
trap cleanup EXIT
cleanup

case $(uname -m) in
x86_64) arch=amd64 ;;
aarch64) arch=arm64 ;;
*) echo "unsupported architecture $(uname -m)"; exit 1 ;;
esac
archives=("$DIST"/webssh-*-linux-"$arch".tar.gz)
if [ "${#archives[@]}" != 1 ] || [ ! -f "${archives[0]}" ]; then
  echo "expected exactly one $DIST/webssh-<version>-linux-$arch.tar.gz"; exit 1
fi
archive=$(basename "${archives[0]}")
pkg=${archive%.tar.gz}
dist=$(cd "$DIST" && pwd)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/webssh-native.XXXXXX")
password="Native-$RANDOM$RANDOM-$RANDOM$RANDOM"
target_password="Target-$RANDOM$RANDOM-$RANDOM$RANDOM"
printf '%s\n' "$target_password" >"$WORK/secret"
chmod 0644 "$WORK/secret"

docker build -q -t "$IMG" tests/native >/dev/null || { echo "cannot build $IMG"; exit 1; }
docker network create "$NET" >/dev/null || exit 1
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$NET")
gateway=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$NET")

# The SSH and SFTP target.
docker run -d --name "$P-target" --network "$NET" -v "$WORK/secret:/secret:ro" \
  --entrypoint /usr/local/bin/native-sshd "$IMG" >/dev/null || exit 1
for _ in $(seq 60); do docker exec "$P-target" test -f /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null && break; sleep 0.5; done
fingerprint=$(docker exec "$P-target" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2)
target_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$P-target")
check "the SSH target runs" test -n "$fingerprint" -a -n "$target_ip"

# The system with systemd. --privileged gives systemd a writable cgroup
# tree, as an LXC container has; the service itself runs unprivileged in
# its own sandbox.
docker run -d --name "$P-sys" --network "$NET" --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock -p 127.0.0.1::5000 \
  -v "$dist:/dist:ro" "$IMG" >/dev/null || exit 1
sys() { docker exec "$P-sys" "$@"; }
for _ in $(seq 120); do
  state=$(sys systemctl is-system-running 2>/dev/null)
  case $state in running|degraded) break ;; esac
  sleep 0.5
done
check "systemd runs in the container" test "$state" = running

echo "== installation as the guide describes it ($archive)"
mkdir "$WORK/archive"
tar -xzf "$dist/$archive" -C "$WORK/archive"
check "the archive carries deploy/systemd unchanged" diff -r deploy/systemd "$WORK/archive/$pkg/systemd"
# The steps of the guide, section "Install", without the download.
sys sh -euc "
  cd /root && tar -xzf /dist/$archive
  cd $pkg
  install -m 0755 webssh /usr/local/bin/webssh
  /usr/local/bin/webssh version
  useradd --system --user-group --home-dir /var/lib/webssh --no-create-home --shell /usr/sbin/nologin webssh
  install -d -m 0755 /etc/webssh
  install -m 0600 systemd/webssh.env.example /etc/webssh/webssh.env
  install -m 0644 systemd/webssh.service /etc/systemd/system/webssh.service
" || bad "the installation steps"
# Test only: the client reaches the service through the published port,
# from the gateway of the network, and the target is on that network.
sys sed -i \
  -e 's|^HOST=.*|HOST=0.0.0.0|' \
  -e "s|^CORS_ORIGINS=.*|CORS_ORIGINS=https://$PUBLIC_HOST|" \
  -e "s|^ALLOWED_HOSTS=.*|ALLOWED_HOSTS=$PUBLIC_HOST|" \
  -e "s|^TRUSTED_PROXY_CIDRS=.*|TRUSTED_PROXY_CIDRS=$gateway/32|" \
  -e "s|^SSH_ALLOWED_INTERNAL_NETWORKS=.*|SSH_ALLOWED_INTERNAL_NETWORKS=$subnet|" \
  /etc/webssh/webssh.env
check "the environment file stays root-owned with mode 0600" test "$(sys stat -c '%a %U' /etc/webssh/webssh.env)" = "600 root"
verify=$(sys systemd-analyze verify /etc/systemd/system/webssh.service 2>&1)
[ -z "$verify" ] || echo "$verify"
check "the unit file verifies without remarks" test -z "$verify"

ready() {
  for _ in $(seq 120); do
    sys webssh healthcheck >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  sys journalctl -u webssh --no-pager -n 30
  return 1
}
main_pid() { sys systemctl show -p MainPID --value webssh; }
# mount_opts PID PATH: the mount options and the file system options of the
# topmost mount at PATH in the mount namespace of PID.
mount_opts() {
  sys awk -v m="$2" '$5 == m { split($0, s, " - "); last = $6 " " s[2] } END { print last }' "/proc/$1/mountinfo"
}
# sandbox_applies LABEL: the options that LXC images switch off take effect
# in the running service, as systemd reports them and as the process sees
# its mounts.
sandbox_applies() {
  local p show
  p=$(main_pid)
  show=$(sys systemctl show -p NoNewPrivileges -p ProtectProc \
    -p ProtectKernelTunables -p ProtectControlGroups webssh | sort | tr '\n' ' ')
  check "$1: the unit keeps the sandbox options" test "$show" = \
    "NoNewPrivileges=yes ProtectControlGroups=yes ProtectKernelTunables=yes ProtectProc=invisible "
  check "$1: /proc hides the processes of other accounts" \
    grep -Eq '(^|,)hidepid=(invisible|4)(,|$)' <<<"$(mount_opts "$p" /proc | tr ' ' ',')"
  # Automation recognises its own host by the boot id.
  check "$1: the service reads the boot id" sys nsenter -t "$p" -m sh -c \
    'grep -Eqx "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" /proc/sys/kernel/random/boot_id'
  # Seen from the mount namespace of the service. The mount flags count,
  # not access(2), which root of a rootless container fails anyway.
  check "$1: /proc/sys is read-only" sys nsenter -t "$p" -m sh -c \
    'findmnt -n -o OPTIONS -T /proc/sys/kernel | grep -Eq "^ro(,|$)"'
  check "$1: the cgroup tree is read-only" sys nsenter -t "$p" -m sh -c \
    'findmnt -n -o OPTIONS -T /sys/fs/cgroup | grep -Eq "^ro(,|$)"'
}

sys systemctl daemon-reload
check "the service starts" sys systemctl enable --now webssh
check "the service becomes ready" ready
pid=$(main_pid)
check "the service runs as the webssh account" test "$(sys ps -o user= -p "$pid" | tr -d ' ')" = webssh
status=$(sys cat "/proc/$pid/status")
check "no new privileges" grep -qx 'NoNewPrivs:[[:space:]]*1' <<<"$status"
check "a seccomp filter applies" grep -qx 'Seccomp:[[:space:]]*2' <<<"$status"
check "no effective or bounding capabilities" bash -c \
  "grep -qx 'CapEff:[[:space:]]*0*' <<<'$status' && grep -qx 'CapBnd:[[:space:]]*0*' <<<'$status'"
check "DATA_DIR belongs to webssh with mode 0700" test "$(sys stat -c '%a %U' /var/lib/webssh)" = "700 webssh"
check "BACKUP_TEMP_DIR belongs to webssh with mode 0700" test "$(sys stat -c '%a %U' /var/lib/webssh-recovery)" = "700 webssh"
check "the generated secret_key has mode 0600" test "$(sys stat -c '%a %U' /var/lib/webssh/secret_key)" = "600 webssh"
check "the service has its own mount namespace" test "$(sys readlink "/proc/$pid/ns/mnt")" != "$(sys readlink /proc/1/ns/mnt)"
check "home directories are hidden from the service" sys grep -q ' /home ' "/proc/$pid/mountinfo"
sandbox_applies "the shipped unit"

echo "== administration through systemd-run"
check "create-admin as the service account" bash -c "printf '%s\n%s\n' '$password' '$password' | docker exec -i '$P-sys' \
  systemd-run --pipe --wait --collect --quiet -p User=webssh -p Group=webssh -p UMask=0077 \
  -p EnvironmentFile=/etc/webssh/webssh.env /usr/local/bin/webssh create-admin --username $ADMIN"
check "no file in DATA_DIR belongs to another account" test -z "$(sys find /var/lib/webssh /var/lib/webssh-recovery ! -user webssh)"

BASE="http://$(docker port "$P-sys" 5000/tcp | head -1)"
# drive EXPECT_PROMPT FILE: the driver's checks count like the ones of
# this script.
drive() {
  local out code
  out=$(BASE=$BASE PUBLIC_HOST=$PUBLIC_HOST ADMIN=$ADMIN PASSWORD=$password TARGET_HOST=$target_ip \
    TARGET_USER=nativeuser TARGET_PASSWORD=$target_password TARGET_FINGERPRINT=$fingerprint \
    EXPECT_PROMPT=$1 FILE_NAME=$2 node tests/native/drive.mjs 2>&1); code=$?
  echo "$out"
  pass=$((pass + $(grep -c '^PASS' <<<"$out")))
  fail=$((fail + $(grep -c '^FAIL' <<<"$out")))
  [ $code -eq 0 ] || [ "$(grep -c '^FAIL' <<<"$out")" -gt 0 ] || bad "the driver ended with $code"
  check "$2 has mode 0600 on the target" test "$(docker exec "$P-target" sh -c "stat -c '%a %U' ~nativeuser/$2" 2>&1)" = "600 nativeuser"
}

echo "== sign-in, SSH terminal and SFTP"
drive 1 native-first.txt

echo "== restart"
check "the service restarts" sys systemctl restart webssh
check "the service is ready after the restart" ready
check "the restart started a new process" test "$(main_pid)" != "$pid"
# The trusted host key was kept, so no prompt appears.
drive 0 native-restarted.txt

echo "== crash"
pid=$(main_pid)
sys systemctl kill --signal=SIGKILL webssh
sleep 7
check "systemd starts the service again after a crash" ready
check "the crash started a new process" test "$(main_pid)" != "$pid"

echo "== stop with SIGTERM"
check "the service stops" sys systemctl stop webssh
check "the stop was clean (exit 0, no SIGKILL)" test "$(sys systemctl show -p Result -p ExecMainStatus --value webssh | tr '\n' ' ')" = "success 0 "
check "the server shut down gracefully" bash -c "docker exec '$P-sys' journalctl -u webssh --no-pager -o cat | grep -q 'shutdown complete'"
check "nothing listens after the stop" bash -c "! docker exec '$P-sys' webssh healthcheck >/dev/null 2>&1"

echo "== offline backup as the guide describes it"
out=$(sys systemd-run --pipe --wait --collect --quiet -p User=webssh -p Group=webssh -p UMask=0077 \
  -p EnvironmentFile=/etc/webssh/webssh.env /usr/local/bin/webssh backup create --confirm-offline 2>&1)
echo "$out" | head -3
backup=$(sed -n 's/^Backup created and verified: \(.*\) (.*/\1/p' <<<"$out")
check "the backup lands below BACKUP_TEMP_DIR" test -n "$backup" -a "${backup#/var/lib/webssh-recovery/}" != "$backup"
check "the backup belongs to webssh with mode 0600" test "$(sys stat -c '%a %U' "$backup" 2>&1)" = "600 webssh"

echo "== systemd-analyze security"
security=$(sys systemd-analyze security --no-pager webssh.service)
echo "$security" | grep -v '✓'
exposure=$(sed -n 's/.*Overall exposure level for webssh.service: \([0-9.]*\).*/\1/p' <<<"$security")
check "the exposure level $exposure is at most $MAX_EXPOSURE" awk -v e="$exposure" -v m="$MAX_EXPOSURE" 'BEGIN { exit !(e != "" && e + 0 <= m + 0) }'

echo "== the drop-in of LXC images and the optional sandbox drop-in"
# The images of the images: remote (distrobuilder) generate this drop-in
# for every service (/etc/systemd/system-generators/lxc).
sys sh -euc '
  mkdir -p /run/systemd/system/service.d
  printf "%s\n" "[Service]" ProcSubset=all ProtectProc=default ProtectControlGroups=no \
    ProtectKernelTunables=no NoNewPrivileges=no LoadCredential= \
    >/run/systemd/system/service.d/zzz-lxc-service.conf
  systemctl daemon-reload
  systemctl start webssh
'
check "the service starts with the drop-in of LXC images" ready
check "the drop-in of LXC images switches the options off" test \
  "$(sys systemctl show -p NoNewPrivileges -p ProtectProc --value webssh | tr '\n' ' ')" = "no default "
sys sh -euc "
  install -d -m 0755 /etc/systemd/system/webssh.service.d
  install -m 0644 /root/$pkg/systemd/webssh.service.d/zzzz-webssh-sandbox.conf /etc/systemd/system/webssh.service.d/
  systemctl daemon-reload
  systemctl restart webssh
"
check "the service is ready with the sandbox drop-in" ready
sandbox_applies "the sandbox drop-in after the LXC drop-in"

echo "== summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
