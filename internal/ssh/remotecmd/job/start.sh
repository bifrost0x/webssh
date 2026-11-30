# start: hand the step's command ($cmd) to a runner that is not part of
# the SSH session. Arguments: job name, mode (shell: the login shell of
# the account; sudo: sudo -n -- sh -c), mechanism, timeout and grace in
# seconds. The answer is one line: "started <mechanism>", "unavailable"
# (nothing was started) or "refused <status>" (sudo refused; its message
# is on stderr). $root is the program sudo runs for a system unit. Jobs
# are kept only where no other account can replace the directories
# (private). The
# answer waits until the runner has written its pid (at most ten seconds),
# so the runner is in its own session before the exec request ends.
name=$1 mode=$2 mech=$3 t=$4 g=$5
um=$(umask)
umask 077
d="$base/$name"
mkdir -p "$base" 2>/dev/null && chmod 700 "$base" 2>/dev/null && private || {
	say unavailable
	exit 0
}
mkdir "$d" 2>/dev/null || {
	say exists
	exit 0
}
# The files a runner as root writes are created here, by the account,
# so that the account can read them when it collects the job.
for f in out err rc pid cpid timedout t1 t2; do : >"$d/$f"; done
if ! mkfifo "$d/o.p" "$d/e.p" 2>/dev/null; then
	rm -rf -- "$d"
	say unavailable
	exit 0
fi
printf '%s' "$cmd" >"$d/cmd"
printf '%s\n' "${SHELL:-/bin/sh}" >"$d/shell"
printf '%s\n' "$PATH" >"$d/path"
printf '%s\n' "$PWD" >"$d/cwd"
printf '%s\n' "$um" >"$d/umask"
printf '%s %s\n' "$t" "$g" >"$d/limits"
cat /proc/sys/kernel/random/boot_id >"$d/boot"
date +%s >"$d/t0"
cat >"$d/run" <<'WEBSSH_JOB_RUNNER'
RUNNER
WEBSSH_JOB_RUNNER
started() {
	say started "$1"
	exit 0
}
ready() {
	i=0
	while [ ! -s "$d/pid" ] && [ "$i" -lt 50 ]; do
		nap
		i=$((i + 1))
	done
}
case $mech in
systemd)
	printf 'systemd\n' >"$d/mech"
	sudo -n -- sh -c "$root" webssh-job "$d" "$name" "$g"
	rc=$?
	case $rc in
	0)
		ready
		started systemd
		;;
	97) ;;
	96)
		rm -rf -- "$d"
		say unavailable
		exit 0
		;;
	*)
		say refused "$rc"
		exit 0
		;;
	esac
	;;
systemd-user)
	XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
	export XDG_RUNTIME_DIR
	printf 'systemd-user\n' >"$d/mech"
	if systemd-run --user --quiet --collect --unit="$name" --description='WebSSH automation step' \
		-p KillMode=mixed -p TimeoutStopSec="${g}s" /bin/sh "$d/run" "$d" shell >/dev/null 2>&1; then
		ready
		started systemd-user
	fi
	;;
esac
printf 'setsid\n' >"$d/mech"
setsid /bin/sh "$d/run" "$d" "$mode" </dev/null >/dev/null 2>&1 &
ready
started setsid
