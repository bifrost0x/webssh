#!/bin/sh
# Copy static/ into internal/httpapi/webassets so the Go build can embed
# it. Run from anywhere; the copy is replaced as a whole, so files removed
# from static/ do not linger. The README of the theme backgrounds is
# authoring documentation and is left out. Everything staged is served
# without sign-in, so stray secrets, databases, logs, backups, data
# directories, notes, agent and editor files of a working copy are left
# out at any depth, with the same denylist as .dockerignore. The asset
# index (internal/httpapi/page_assets_filter.go) applies an allowlist on
# top. Development builds may use -tags devfs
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
    -o -name __pycache__ -o -name '*.py[cod]' -o -name data -o -name instance \
    -o -name plans -o -name reviews -o -name review-artifacts -o -name qa-artifacts \
    -o -name node_modules -o -name graphify-out -o -name test-results -o -name htmlcov \
    -o -name '.*' \) -prune -exec rm -rf {} +
# Markdown is documentation (notes, agent files), except the license
# notices next to vendored assets (THIRD-PARTY-NOTICES).
find internal/httpapi/webassets -type f -name '*.md' \
    ! -path internal/httpapi/webassets/vendor/UI-FONTS.md \
    ! -path internal/httpapi/webassets/vendor/terminal-fonts/README.md \
    ! -path 'internal/httpapi/webassets/vendor/terminal-fonts/licenses/*' \
    ! -path 'internal/httpapi/webassets/icons/*/LICENSE.md' \
    -exec rm -f {} +
rm -f internal/httpapi/webassets/images/theme-backgrounds/*.png
