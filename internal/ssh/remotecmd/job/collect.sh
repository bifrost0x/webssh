# collect: the state of a job, waiting up to $2 seconds for it to end.
# The answer is one line "<state> <exit status|-> <timed out 0|1>
# <stdout bytes> <stderr bytes> <mechanism|-> <start|-> <end|->", then
# the job's stdout; its stderr goes to stderr. Start and end are the
# step's on the host clock (seconds, with a fraction where date has %N). States: done, lost (the
# runner ended without a status, or the host restarted), unstarted (the
# runner never started; this answer makes sure it never will), running,
# missing (no such job).
d="$base/$1"
[ -d "$d" ] || {
	say missing
	exit 0
}
end=$(($(date +%s) + $2))
st=done
while :; do
	rc=$(cat "$d/rc" 2>/dev/null)
	case $rc in '' | *[!0-9]*) rc= ;; *) break ;; esac
	if [ "$(cat "$d/boot" 2>/dev/null)" != "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" ]; then
		st=lost
		break
	fi
	alive "$d"
	a=$?
	if [ "$a" -eq 2 ]; then
		t0=$(cat "$d/t0" 2>/dev/null)
		case $t0 in '' | *[!0-9]*) t0=0 ;; esac
		if [ $(($(date +%s) - t0)) -gt 60 ]; then
			# The runner takes the lock first: whoever creates it wins.
			if mkdir "$d/lock" 2>/dev/null; then
				st=unstarted
				break
			fi
			a=1
		fi
	fi
	if [ "$a" -eq 1 ]; then
		rc=$(cat "$d/rc" 2>/dev/null)
		case $rc in '' | *[!0-9]*) rc= st=lost ;; esac
		break
	fi
	if [ "$(date +%s)" -ge "$end" ]; then
		say running
		exit 0
	fi
	nap
done
to=0
[ "$(cat "$d/timedout" 2>/dev/null)" = 1 ] && to=1
o=$(wc -c <"$d/out" 2>/dev/null) || o=0
e=$(wc -c <"$d/err" 2>/dev/null) || e=0
m=$(cat "$d/mech" 2>/dev/null)
case $m in systemd | systemd-user | setsid) ;; *) m=- ;; esac
# stamp prints a stamp of the runner as seconds with the digits of the
# fraction, if any (at most nine). date without %N leaves the fraction
# empty (BusyBox: "123.") or prints it as text ("123.%N", "123.N"): the
# whole seconds count then.
stamp() {
	v=$(cat "$d/$1" 2>/dev/null)
	s=${v%%.*} f=
	[ "$s" = "$v" ] || f=${v#*.}
	case $s in '' | *[!0-9]*)
		printf '%s' -
		return
		;;
	esac
	case $f in
	'' | *[!0-9]*) printf '%s' "$s" ;;
	*) printf '%s.%.9s' "$s" "$f" ;;
	esac
}
say "$st" "${rc:--}" "$to" $((o)) $((e)) "$m" "$(stamp t1)" "$(stamp t2)"
cat "$d/out" 2>/dev/null
cat "$d/err" >&2 2>/dev/null
exit 0
