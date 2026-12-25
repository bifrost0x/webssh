exec 2>/dev/null
# sshd ignores keys below a directory others may write to.
loose=no
case $(ls -ldL "$home") in
?????w* | ????????w*) loose=yes ;;
esac
if [ ! -d "$dir" ]; then mkdir "$dir" || say missing; fi
if [ -f "$file" ] && grep -F -e "$blob" "$file" | grep -qv '^[[:space:]]*#'; then
	say present "$loose"
fi
# File systems without permissions refuse chmod; the check with the key
# decides.
chmod go-w "$dir"
if [ -s "$file" ] && [ -n "$(tail -c 1 "$file")" ]; then
	printf '\n' >>"$file" || say missing
fi
if ! printf '%s\n' "$line" >>"$file" || ! grep -qxF -e "$line" "$file"; then
	drop
	say missing
fi
chmod go-w "$file"
label
say added "$loose"
