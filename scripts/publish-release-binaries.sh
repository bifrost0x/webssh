#!/bin/sh
# Attaches the archives of scripts/build-release-binaries.sh to the GitHub
# release of a tag (docker-publish.yml, job release-binaries):
#
#   GH_TOKEN=... scripts/publish-release-binaries.sh v3.5.0 dist
#
# Without a release for the tag, a draft is created with the release notes
# of docs/releases/v<version>.md and gets the archives and SHA256SUMS; the
# maintainer reviews and publishes it, so nothing is published by this
# script. An existing draft gets them as well. Releases of this repository
# are immutable once published, so a published release that lacks them
# fails the job. Assets are never replaced: on a
# rerun, assets that are already attached must have the same SHA-256 as
# the new build (the archives are reproducible), otherwise the script
# fails and leaves the release as it is.
set -eu

tag=${1:?usage: $0 <tag> <dist directory>}
dist=${2:?usage: $0 <tag> <dist directory>}
version=${tag#v}
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}
notes=$(pwd)/docs/releases/v$version.md

cd -- "$dist"
(sha256sum --check --strict --quiet SHA256SUMS)
assets=$(awk '{ print $2 }' SHA256SUMS)
for name in $assets; do
    case $name in
    "webssh-$version-linux-amd64.tar.gz" | "webssh-$version-linux-arm64.tar.gz") ;;
    *)
        echo "publish-release-binaries: unexpected asset $name" >&2
        exit 1
        ;;
    esac
done

# Only a release that does not exist is created; any other error of the
# lookup stops the script, so a rerun never adds a second draft.
if ! lookup=$(gh release view "$tag" -R "$repo" --json tagName 2>&1); then
    if [ "$lookup" != "release not found" ]; then
        echo "publish-release-binaries: $lookup" >&2
        exit 1
    fi
    if [ ! -f "$notes" ]; then
        echo "publish-release-binaries: $notes is missing" >&2
        exit 1
    fi
    gh release create "$tag" -R "$repo" --draft --verify-tag \
        --title "WebSSH $version" --notes-file "$notes"
    echo "Created draft release $tag; publish it after review."
fi

existing=$(gh release view "$tag" -R "$repo" --json assets --jq '.assets[].name')
# A published immutable release accepts no further assets; publish the
# draft only after this job attached them.
state=$(gh release view "$tag" -R "$repo" --json isDraft,isImmutable --jq '"\(.isDraft) \(.isImmutable)"')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for name in $assets SHA256SUMS; do
    if printf '%s\n' "$existing" | grep -qxF "$name"; then
        gh release download "$tag" -R "$repo" --pattern "$name" --dir "$work"
        if ! cmp -s "$name" "$work/$name"; then
            echo "publish-release-binaries: $name is already attached with different content" >&2
            exit 1
        fi
        echo "$name is already attached with the same content"
    elif [ "$state" = "false true" ]; then
        echo "publish-release-binaries: $tag is published and immutable, $name cannot be attached" >&2
        exit 1
    else
        # SHA256SUMS comes last, so a release that lists it has every archive.
        gh release upload "$tag" -R "$repo" "$name"
        echo "Attached $name"
    fi
done
