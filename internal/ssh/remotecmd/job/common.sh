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
# owned reports whether $1 is a directory, not a symbolic link, that
# belongs to this account or to root and that no other account can write
# to. Group write is accepted for the account's own primary group only.
owned() {
	[ -d "$1" ] && [ ! -L "$1" ] || return 1
	# shellcheck disable=SC2046
	set -- $(ls -ldn -- "$1" 2>/dev/null)
	case $3 in "$(id -u)" | 0) ;; *) return 1 ;; esac
	case $1 in
	????????w*) return 1 ;;
	?????w*) [ "$4" = "$(id -g)" ] || return 1 ;;
	esac
}
# private reports whether base and the directories above it up to the
# home directory are safe to keep jobs in: nobody else can replace them.
private() {
	for x in "$HOME" "$HOME/.local" "$HOME/.local/state" "$base"; do
		owned "$x" || return 1
	done
}
