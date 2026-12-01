#!/bin/sh
# Copy static/ into internal/httpapi/webassets so the Go build can embed
# it. Run from anywhere; the copy is replaced as a whole, so files removed
# from static/ do not linger. The README of the theme backgrounds is
# authoring documentation and is left out. Everything staged is served
# without sign-in, so stray secrets, databases, logs, backups and editor
# files of a working copy are left out at any depth, with the same
# denylist as .dockerignore. Development builds may use -tags devfs
# instead, which reads static/ directly.
set -eu

cd -- "$(dirname -- "$0")/.."

if [ ! -d static ]; then
    echo "stage-webassets: static/ not found" >&2
    exit 1
fi

rm -rf internal/httpapi/webassets
mkdir -p internal/httpapi/webassets
cp -R static/. internal/httpapi/webassets/
rm -f internal/httpapi/webassets/images/theme-backgrounds/README.md
find internal/httpapi/webassets \( -name .env -o -name '.env.*' -o -name .git -o -name .ssh \
    -o -name secrets -o -name secret_key -o -name known_hosts \
    -o -name 'id_rsa*' -o -name 'id_dsa*' -o -name 'id_ecdsa*' -o -name 'id_ed25519*' \
    -o -name '*.db' -o -name '*.db-*' -o -name '*.sqlite*' \
    -o -name '*.pem' -o -name '*.key' -o -name '*.p12' -o -name '*.pfx' -o -name '*.ppk' -o -name '*.kdbx' \
    -o -name '*.log' -o -name '*.bak' -o -name '*.backup' -o -name '*.orig' -o -name '*.tmp' \
    -o -name '*.swp' -o -name '*.swo' -o -name '*~' -o -name .DS_Store -o -name Thumbs.db \
    -o -name __pycache__ \) -prune -exec rm -rf {} +
