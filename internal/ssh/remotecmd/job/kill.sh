# kill: end the job in directory $1 (run by cancel.sh, as root for a sudo
# step). Arguments: directory, grace in seconds, unit name, mechanism.
# Signals go only to a job of this boot whose runner still runs and only
# to the session the runner started: after a restart of the host or the
# death of the runner, the recorded pids may name other processes.
d=$1 g=$2 n=$3 m=$4
sig() { kill -s "$1" -- "-$2" 2>/dev/null || kill -s "$1" "-$2" 2>/dev/null; }
ended() { [ -n "$(cat "$d/rc" 2>/dev/null)" ]; }
ours() {
	[ "$(cat "$d/boot" 2>/dev/null)" = "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" ] && alive "$d" && ! ended
}
# step reports whether $c is still the step the runner started: a child
# of the runner that leads its own session. Once the step itself is gone,
# its pid cannot be reused while processes of its group remain.
step() {
	ours || return 1
	[ -e "/proc/$c" ] || return 0
	# shellcheck disable=SC2046
	set -- $(sed 's/.*) //' "/proc/$c/stat" 2>/dev/null)
	[ "${2:-}" = "$(cat "$d/pid" 2>/dev/null)" ] && [ "${4:-}" = "$c" ]
}
if ours; then
	# The runner writes the step's pid right after the start.
	i=0
	while :; do
		c=$(cat "$d/cpid" 2>/dev/null)
		case $c in '' | *[!0-9]*) ;; *) break ;; esac
		[ "$i" -lt 25 ] && ours || break
		nap
		i=$((i + 1))
	done
	case $c in
	'' | *[!0-9]*)
		p=$(cat "$d/pid" 2>/dev/null)
		ours && kill -TERM "$p" 2>/dev/null
		;;
	*)
		if step; then
			# The runner waits for what the step left once it sees this.
			printf '1\n' >"$d/stop" 2>/dev/null
			sig TERM "$c"
			end=$(($(date +%s) + g))
			while ! ended && [ "$(date +%s)" -lt "$end" ]; do nap; done
			step && sig KILL "$c"
		fi
		;;
	esac
fi
case $m in
systemd) systemctl stop "$n.service" >/dev/null 2>&1 ;;
systemd-user) systemctl --user stop "$n.service" >/dev/null 2>&1 ;;
esac
exit 0
