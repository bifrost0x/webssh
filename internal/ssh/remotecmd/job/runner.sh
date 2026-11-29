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
k='kill -s "$1" -- "-$2" 2>/dev/null || kill -s "$1" "-$2" 2>/dev/null || kill -s "$1" "$2" 2>/dev/null'
sig() {
	if [ "$mode" = sudo ]; then
		sudo -n -- sh -c "$k" webssh-job "$1" "$2" </dev/null >/dev/null 2>&1
	else
		sh -c "$k" webssh-job "$1" "$2"
	fi
}
trap 'sig TERM "$c"' TERM INT HUP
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
kill -s TERM -- "-$w" 2>/dev/null || kill -s TERM "-$w" 2>/dev/null || kill -s TERM "$w" 2>/dev/null
(
	sleep 2
	kill "$a" "$b" 2>/dev/null
) </dev/null >/dev/null 2>&1 &
wait "$a"
wait "$b"
printf '%s\n' "$rc" >"$d/rc"
