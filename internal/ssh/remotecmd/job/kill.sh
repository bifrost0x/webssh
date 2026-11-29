d=$1 c=$2 g=$3 n=$4 m=$5
sig() {
	kill -s "$1" -- "-$2" 2>/dev/null || kill -s "$1" "-$2" 2>/dev/null || kill -s "$1" "$2" 2>/dev/null
}
ended() { [ -n "$(cat "$d/rc" 2>/dev/null)" ]; }
if [ "$c" != - ] && ! ended; then
	sig TERM "$c"
	end=$(($(date +%s) + g))
	while ! ended && [ "$(date +%s)" -lt "$end" ]; do sleep 0.2 2>/dev/null || sleep 1; done
	ended || sig KILL "$c"
elif [ "$c" = - ]; then
	p=$(cat "$d/pid" 2>/dev/null)
	case $p in '' | *[!0-9]*) ;; *) kill -TERM "$p" 2>/dev/null ;; esac
fi
case $m in
systemd) systemctl stop "$n.service" >/dev/null 2>&1 ;;
systemd-user) systemctl --user stop "$n.service" >/dev/null 2>&1 ;;
esac
exit 0
