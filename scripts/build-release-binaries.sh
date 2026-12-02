#!/bin/sh
# Builds the release binaries for Linux (amd64, arm64) from a clean checkout:
#
#   scripts/build-release-binaries.sh 3.4.0
#
# Writes dist/webssh-<version>-linux-<arch>.tar.gz, each with the binary,
# LICENSE, NOTICE, THIRD-PARTY-NOTICES and the systemd files of
# deploy/systemd (unit, example environment file, optional drop-in), and
# dist/SHA256SUMS. The systemd files ship in the archive so that SHA256SUMS
# and the build provenance also cover the sandbox they define. The binary
# carries the version and the full commit id (internal/buildinfo); the
# archives are reproducible: same commit and toolchain, same bytes. The
# build runs in an export of HEAD (git archive), so untracked, ignored or
# modified files of the checkout never reach the binary. GOWORK=off keeps a
# go.work in the export or in a parent directory (the temporary directory)
# from replacing the modules go.sum pins.
# Windows and macOS have no release binaries (decision of 27.11.2026).
set -eu

cd -- "$(dirname -- "$0")/.."
export GOWORK=off

version=${1:-}
if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'; then
    echo "usage: $0 <version>, for example 3.4.0 or 3.4.0-rc.1" >&2
    exit 2
fi
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "build-release-binaries: the checkout has uncommitted changes" >&2
    exit 1
fi
revision=$(git rev-parse HEAD)
epoch=$(git log -1 --format=%ct HEAD)
go=${GO:-go}
pkg=github.com/bifrost0x/webssh/internal/buildinfo

dist=$(pwd)/dist
rm -rf "$dist"
mkdir -p "$dist"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=$work/src
mkdir "$src"
git archive --format=tar "$revision" | tar -x -C "$src"
"$src/scripts/stage-webassets.sh"

for arch in amd64 arm64; do
    name=webssh-$version-linux-$arch
    mkdir "$work/$name"
    (cd "$src" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOFLAGS=-mod=readonly "$go" build \
        -trimpath -buildvcs=false \
        -ldflags "-s -w -buildid= -X $pkg.version=$version -X $pkg.revision=$revision" \
        -o "$work/$name/webssh" ./cmd/webssh)
    cp "$src/LICENSE" "$src/NOTICE" "$src/THIRD-PARTY-NOTICES" "$work/$name/"
    mkdir -p "$work/$name/systemd/webssh.service.d"
    cp "$src/deploy/systemd/webssh.service" "$src/deploy/systemd/webssh.env.example" "$work/$name/systemd/"
    cp "$src/deploy/systemd/webssh.service.d/zzzz-webssh-sandbox.conf" "$work/$name/systemd/webssh.service.d/"
    chmod 0755 "$work/$name" "$work/$name/systemd" "$work/$name/systemd/webssh.service.d" "$work/$name/webssh"
    chmod 0644 "$work/$name/LICENSE" "$work/$name/NOTICE" "$work/$name/THIRD-PARTY-NOTICES" \
        "$work/$name/systemd/webssh.service" "$work/$name/systemd/webssh.env.example" \
        "$work/$name/systemd/webssh.service.d/zzzz-webssh-sandbox.conf"
    tar -C "$work" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
        --format=gnu -cf - "$name" | gzip -n -9 >"$dist/$name.tar.gz"
done

# The binary for this machine must report the version and the revision.
host=$(uname -m)
case $host in
x86_64) host=amd64 ;;
aarch64) host=arm64 ;;
esac
if [ -x "$work/webssh-$version-linux-$host/webssh" ]; then
    got=$("$work/webssh-$version-linux-$host/webssh" version)
    short=$(printf '%.7s' "$revision")
    if [ "$got" != "$version ($short)" ]; then
        echo "build-release-binaries: version reports \"$got\", want \"$version ($short)\"" >&2
        exit 1
    fi
fi

(cd "$dist" && sha256sum -- *.tar.gz >SHA256SUMS)
cat "$dist/SHA256SUMS"
