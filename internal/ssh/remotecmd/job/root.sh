# root: run by "sudo -n -- sh -c" for a sudo step on a host with systemd:
# the runner becomes a transient system unit. 97 means systemd could not
# start it and the caller falls back to setsid.
command -v systemd-run >/dev/null 2>&1 || exit 97
systemd-run --quiet --collect --unit="$2" --description='WebSSH automation step' \
	-p KillMode=mixed -p TimeoutStopSec="${3}s" /bin/sh "$1/run" "$1" root >/dev/null 2>&1 || exit 97
exit 0
