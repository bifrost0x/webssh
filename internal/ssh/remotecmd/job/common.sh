# Shared by every job program. The programs run under sh as the account
# WebSSH signs in with; a job lives in its own directory below base, named
# webssh-job-..., private to the account.
base="${HOME:-/nonexistent}/.local/state/webssh-jobs"
say() { printf 'webssh-job %s\n' "$*"; }
nap() { sleep 0.2 2>/dev/null || sleep 1; }
# alive reports whether the runner of job directory $1 still runs: its pid
# file names a process whose command line holds the directory. 2 means the
# runner has not written its pid yet.
alive() {
	p=$(cat "$1/pid" 2>/dev/null)
	case $p in '' | *[!0-9]*) return 2 ;; esac
	[ -r "/proc/$p/cmdline" ] && tr '\0' '\n' <"/proc/$p/cmdline" 2>/dev/null | grep -qxF -- "$1"
}
