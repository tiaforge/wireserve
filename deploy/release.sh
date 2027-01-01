#!/usr/bin/env bash
# Makes the release commit: sets the version in Cargo.toml, Cargo.lock and
# the download commands of the README and docs, and commits it as
# "Release <version>". It pushes and tags nothing.
#
#   deploy/release.sh 1.0.0-beta.1
#
# The Release workflow (.github/workflows/release.yml) runs it: start a
# release there, not here. See docs/releasing.md.

set -euo pipefail
cd "$(dirname "$0")/.."   # repo root

version=${1:-}
semver='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
if ! [[ $version =~ $semver ]]; then
    echo "usage: $0 <version>   e.g. $0 1.0.0-beta.1 (semver, no leading v)" >&2
    exit 2
fi
[ -z "$(git status --porcelain)" ] || { echo "the working tree has changes; commit or stash them first" >&2; exit 1; }

current=$(sed -n '/^\[workspace.package\]/,/^\[/ s/^version = "\(.*\)"$/\1/p' Cargo.toml)
if [ "$current" != "$version" ]; then
    sed -i '/^\[workspace.package\]/,/^\[/ s/^version = ".*"$/version = "'"$version"'"/' Cargo.toml
    # Brings Cargo.lock's entries for the workspace's own crates along, and
    # no other.
    cargo update --workspace --quiet
fi
# The download commands in the README and docs name the version.
sed -i "s/^VERSION=.*/VERSION=$version/" README.md docs/*.md
if [ -n "$(git status --porcelain)" ]; then
    git commit --quiet -m "Release $version" Cargo.toml Cargo.lock README.md docs/
    echo "committed: Release $version ($current -> $version)"
else
    echo "already at $version; nothing to commit"
fi
