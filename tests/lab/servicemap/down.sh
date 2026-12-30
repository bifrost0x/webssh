#!/usr/bin/env bash
# Removes the test servers with their data and the password.
set -euo pipefail
cd "$(dirname "$0")"
docker compose --profile webssh down -v
rm -rf runtime
