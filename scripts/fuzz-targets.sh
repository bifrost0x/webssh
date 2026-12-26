#!/bin/sh
# Fuzzes every fuzz target of the Go code for a fixed time each. The pull
# request checks only replay the committed inputs; Go fuzzes one target per
# invocation, so this walks them one after the other.
#
#   scripts/fuzz-targets.sh [seconds per target]
#
# A failing target leaves its input under testdata/fuzz of its package and
# the run goes on, so one night reports every failure.
set -eu

seconds="${1:-20}"
root="$(cd "$(dirname "$0")/.." && pwd)"
failed=""

for module in . third_party/go-smb2; do
	cd "$root/$module"
	# On its own, so a package that does not compile ends the run.
	list="$(go test -list '^Fuzz' ./...)"
	targets="$(printf '%s\n' "$list" | awk '/^Fuzz/ {names[++n] = $1} /^ok/ {for (i = 1; i <= n; i++) print $2, names[i]; n = 0}')"
	[ -n "$targets" ] || { echo "no fuzz targets found in $module" >&2; exit 1; }
	while read -r package name; do
		echo "fuzzing $package $name"
		go test -run '^$' -fuzz "^$name\$" -fuzztime "${seconds}s" "$package" || failed="$failed $package.$name"
	done <<EOF
$targets
EOF
done

if [ -n "$failed" ]; then
	echo "failed:$failed" >&2
	exit 1
fi
