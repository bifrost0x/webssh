# cancel: end a job the user stopped. Arguments: job name, mechanism,
# grace in seconds, 1 for a sudo step. SIGTERM goes to the step's process
# group, SIGKILL after the grace; a unit is stopped as well. $kill runs as
# root for a sudo step.
d="$base/$1"
[ -d "$d" ] || exit 0
c=$(cat "$d/cpid" 2>/dev/null)
case $c in '' | *[!0-9]*) c=- ;; esac
if [ "$4" = 1 ]; then
	sudo -n -- sh -c "$kill" webssh-job "$d" "$c" "$3" "$1" "$2"
else
	XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
	export XDG_RUNTIME_DIR
	sh -c "$kill" webssh-job "$d" "$c" "$3" "$1" "$2"
fi
