# probe: which mechanism can run a step detached from the SSH session, for
# a plain and for a sudo step, and whether this host runs this WebSSH.
# Arguments: boot id, container id, pid, start time of WebSSH ("-" when
# unknown). It also removes finished or lost jobs older than seven days.
# Nothing of a step runs here.
have() { command -v "$1" >/dev/null 2>&1; }
user=none root=none
if [ -n "${HOME:-}" ] && [ -r /proc/self/cmdline ] && [ -r /proc/sys/kernel/random/boot_id ] &&
	have setsid && have mkfifo && head -c 1 </dev/null >/dev/null 2>&1 &&
	mkdir -p "$base" 2>/dev/null && chmod 700 "$base" 2>/dev/null && [ -w "$base" ] && private; then
	user=setsid root=setsid
	if [ -d /run/systemd/system ] && have systemd-run && have systemctl; then
		root=systemd
		me=$(id -un 2>/dev/null) && [ -e "/var/lib/systemd/linger/$me" ] && user=systemd-user
	fi
	boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
	find "$base" -mindepth 1 -maxdepth 1 -type d -name 'webssh-job-*' -mtime +7 2>/dev/null |
		while IFS= read -r old; do
			if [ -n "$(cat "$old/rc" 2>/dev/null)" ] || [ "$(cat "$old/boot" 2>/dev/null)" != "$boot" ] || ! alive "$old"; then
				rm -rf -- "$old"
			fi
		done
fi
self=no
b=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
if [ "$1" != - ] && [ "$b" = "$1" ]; then
	if [ "$2" != - ]; then
		# The id goes to grep on stdin, not in its arguments, which other
		# accounts can read.
		grep -qsF -f /dev/stdin /proc/[0-9]*/cgroup 2>/dev/null <<WEBSSH_SELF && self=yes
$2
WEBSSH_SELF
	elif [ "$3" != - ]; then
		st=$(sed 's/.*) //' "/proc/$3/stat" 2>/dev/null | cut -d' ' -f20)
		[ -n "$st" ] && [ "$st" = "$4" ] && self=yes
	fi
fi
say probe "$user" "$root" "$self"
