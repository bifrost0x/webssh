d=$1 mode=$2
mkdir "$d/lock" 2>/dev/null || exit 0
umask 077
printf '%s\n' "$$" >"$d/pid"
read -r t g <"$d/limits"
cap() { head -c 131073; cat >/dev/null; }
cap <"$d/o.p" >"$d/out" &
a=$!
cap <"$d/e.p" >"$d/err" &
b=$!
x=$(cat "$d/cmd")
# The command is not kept on the host longer than needed.
rm -f -- "$d/cmd"
cd -- "$(cat "$d/cwd")" 2>/dev/null || cd /
umask "$(cat "$d/umask")"
# The step's start and end on the host clock: the run time of a step
# collected long after its end. Where date lacks %N, collect.sh keeps the
# whole seconds.
date +%s.%N >"$d/t1" 2>/dev/null
case $mode in
shell)
	PATH=$(cat "$d/path")
	export PATH
	setsid "$(cat "$d/shell")" -c "$x" </dev/null >"$d/o.p" 2>"$d/e.p" &
	;;
sudo) setsid sudo -n -- sh -c "$x" </dev/null >"$d/o.p" 2>"$d/e.p" & ;;
*) setsid sh -c "$x" </dev/null >"$d/o.p" 2>"$d/e.p" & ;;
esac
c=$!
umask 077
printf '%s\n' "$c" >"$d/cpid"
# k signals process group $2. The step of a sudo step runs as root: the
# account cannot signal it, so the signal goes through sudo as well.
# Only the group: once the group is gone, the pid may name another
# process (kill.sh holds to the same rule).
k='kill -s "$1" -- "-$2" 2>/dev/null || kill -s "$1" "-$2" 2>/dev/null'
sig() {
	if [ "$mode" = sudo ]; then
		sudo -n -- sh -c "$k" webssh-job "$1" "$2" </dev/null >/dev/null 2>&1
	else
		sh -c "$k" webssh-job "$1" "$2"
	fi
}
stopping=
trap 'stopping=1; sig TERM "$c"' TERM INT HUP
# The watchdog ends the step at its time limit: SIGTERM, SIGKILL after the
# grace. It runs in its own session, so the runner can end it with all it
# started.
setsid sh -c 'mode=$5 k=$6
sig() {
	if [ "$mode" = sudo ]; then
		sudo -n -- sh -c "$k" webssh-job "$1" "$2" </dev/null >/dev/null 2>&1
	else
		sh -c "$k" webssh-job "$1" "$2"
	fi
}
sleep "$1"; printf "1\n" >"$2/timedout"; sig TERM "$3"; sleep "$4"; sig KILL "$3"' \
	webssh-job "$t" "$d" "$c" "$g" "$mode" "$k" </dev/null >/dev/null 2>&1 &
w=$!
while :; do
	wait "$c"
	rc=$?
	# A trapped signal ends the wait early. The account cannot signal a
	# step that runs as root, so /proc tells whether it still runs.
	kill -0 "$c" 2>/dev/null || [ -d "/proc/$c" ] || break
done
date +%s.%N >"$d/t2" 2>/dev/null
# After a stop or the time limit, the step's shell may have ended while
# processes it started ignore SIGTERM. The runner stays until the step's
# process group is gone and ends what is left after the grace, so the
# exit status is written only once nothing of the step runs.
members() {
	cat /proc/[0-9]*/stat 2>/dev/null | awk -v c="$c" '{ sub(/.*\) /, ""); if ($3 == c) f = 1 } END { exit !f }'
}
if [ -n "$stopping" ] || [ -s "$d/timedout" ] || [ -e "$d/stop" ]; then
	end=$(($(date +%s) + g)) killed=
	while members; do
		if [ "$(date +%s)" -ge "$end" ]; then
			[ -n "$killed" ] && break
			sig KILL "$c"
			killed=1 end=$(($(date +%s) + 5))
		fi
		sleep 0.2 2>/dev/null || sleep 1
	done
fi
kill -s TERM -- "-$w" 2>/dev/null || kill -s TERM "-$w" 2>/dev/null || kill -s TERM "$w" 2>/dev/null
(
	sleep 2
	kill "$a" "$b" 2>/dev/null
) </dev/null >/dev/null 2>&1 &
wait "$a"
wait "$b"
printf '%s\n' "$rc" >"$d/rc"
