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
sig() {
	kill -s "$1" -- "-$2" 2>/dev/null || kill -s "$1" "-$2" 2>/dev/null || kill -s "$1" "$2" 2>/dev/null
}
trap 'sig TERM "$c"' TERM INT HUP
setsid sh -c 'sig() { kill -s "$1" -- "-$2" 2>/dev/null || kill -s "$1" "-$2" 2>/dev/null || kill -s "$1" "$2" 2>/dev/null; }
sleep "$1"; printf "1\n" >"$2/timedout"; sig TERM "$3"; sleep "$4"; sig KILL "$3"' \
	webssh-job "$t" "$d" "$c" "$g" </dev/null >/dev/null 2>&1 &
w=$!
while :; do
	wait "$c"
	rc=$?
	kill -0 "$c" 2>/dev/null || break
done
sig TERM "$w"
(
	sleep 2
	kill "$a" "$b" 2>/dev/null
) </dev/null >/dev/null 2>&1 &
wait "$a"
wait "$b"
printf '%s\n' "$rc" >"$d/rc"
