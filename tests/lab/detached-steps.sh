#!/usr/bin/env bash
# Detached automation steps against the lab's ssh-modern (Alpine, BusyBox
# sh and date) and ssh-legacy (Debian, dash) with fresh secrets: the job
# programs must run, stamp and be collected with the tools of both. Only
# these two servers are started, in a compose project of their own with
# its own subnets (LAB_SUBNET_FRONT and LAB_SUBNET_INNER), and removed
# again. Beside a lab started by up.sh it needs other host ports (set
# LAB_PORT_SSH_MODERN and LAB_PORT_SSH_LEGACY) and another checkout: the
# runtime directory of a running lab is refused. CI runs it for every
# change.
set -euo pipefail

lab_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$lab_dir/../.." && pwd)"
runtime="$lab_dir/runtime"
project="${LAB_PROJECT:-webssh-lab-detached}"
export LAB_RUNTIME_HOST="$runtime"
# Docker refuses a second network on a subnet in use, so a lab started
# by up.sh (172.31.240.0/24 and 172.31.241.0/24) can keep running.
export LAB_SUBNET_FRONT="${LAB_SUBNET_FRONT:-172.31.250.0/24}"
export LAB_SUBNET_INNER="${LAB_SUBNET_INNER:-172.31.251.0/24}"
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
# With rootful Docker (CI) the generators write the runtime as root and
# the test cannot read it; hand it to the user running the test. Rootless
# Docker already maps root in the container to that user.
if [ ! -r "$runtime/lab.json" ]; then
    compose run --rm --no-deps --entrypoint chown lab-init -R "$(id -u):$(id -g)" /lab-runtime
fi

cd "$repo"
WEBSSH_LAB_JSON="$runtime/lab.json" go test -tags lab -count=1 -run '^TestLabDetachedSteps$' -v ./internal/automation/
