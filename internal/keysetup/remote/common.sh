umask 077
say() { printf 'webssh-key %s\n' "$*"; exit 0; }
home=${HOME:-}
[ -n "$home" ] && [ -d "$home" ] || say missing
dir=$home/.ssh
# Dropbear of OpenWrt keeps the keys of root in its own directory.
if [ "$server" = dropbear ] && [ -f /etc/openwrt_release ] && [ -d /etc/dropbear ] && [ "$(id -u)" = 0 ]; then
	dir=/etc/dropbear
fi
file=$dir/authorized_keys

# drop removes the line WebSSH added and leaves every other one alone. The
# new content replaces the file in one step, so a lost connection never
# leaves half of it.
drop() {
	real=$file
	if [ -L "$file" ]; then real=$(readlink -f "$file") || return 1; fi
	[ -f "$real" ] || return 0
	new=$real.webssh.$$
	cp -p "$real" "$new" 2>/dev/null || [ -f "$new" ] || return 1
	grep -vxF -e "$line" "$real" >"$new"
	# A full disk must not cost the account its other keys.
	rest=$(($(wc -l <"$real") - $(grep -cxF -e "$line" "$real")))
	if [ "$(($(wc -l <"$new")))" != "$rest" ] || ! mv -f "$new" "$real"; then
		rm -f "$new"
		return 1
	fi
	label
	! grep -qxF -e "$line" "$real"
}

label() {
	if command -v restorecon >/dev/null 2>&1; then restorecon "$dir" "$file" >/dev/null 2>&1; fi
	return 0
}
