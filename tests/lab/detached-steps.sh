#!/usr/bin/env bash
# Detached automation steps against the lab's ssh-modern (Alpine, BusyBox
# sh and date) and ssh-legacy (Debian, dash) with fresh secrets: the job
# programs must run, stamp and be collected with the tools of both. Only
# these two servers are started, in a compose project of their own, and
# removed again; a lab started by up.sh is not touched as long as the
# ports differ (set LAB_PORT_SSH_MODERN and LAB_PORT_SSH_LEGACY) and the
# lab directory is a copy (the runtime directory of a running lab is
# refused). CI runs it for every change.
set -euo pipefail

lab_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$lab_dir/../.." && pwd)"
runtime="$lab_dir/runtime"
project="${LAB_PROJECT:-webssh-lab-detached}"
export LAB_RUNTIME_HOST="$runtime"
storage="$(mktemp -d)"
export LAB_WINDOWS_STORAGE="$storage"

compose() {
    docker compose -p "$project" --project-directory "$lab_dir" -f "$lab_dir/compose.yml" \
        --env-file "$lab_dir/lab.env" "$@"
}

if [ -e "$runtime" ]; then
    echo "detached-steps: $runtime exists; a lab may be running there" >&2
    exit 1
fi
cleanup() {
    compose --profile init down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1 || true
    rm -rf -- "$runtime" "$storage" 2>/dev/null || true
}
trap cleanup EXIT
install -d -m 0700 "$runtime"

compose --profile init build lab-init lab-init-legacy ssh-modern
compose run --rm lab-init >/dev/null
compose run --rm lab-init-legacy >/dev/null
compose up -d --wait --wait-timeout 180 ssh-modern ssh-legacy

cd "$repo"
WEBSSH_LAB_JSON="$runtime/lab.json" go test -tags lab -count=1 -run '^TestLabDetachedSteps$' -v ./internal/automation/
