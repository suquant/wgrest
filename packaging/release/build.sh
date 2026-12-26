#!/usr/bin/env bash
# build.sh DIST [--partial]: the files of a release in DIST, which has to be empty or absent.
# Needs Linux on x86_64 and docker. Without --partial a tree that lacks a part is refused; with
# it what is there is built and the rest is named.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd -P)
[ $# -ge 1 ] || { echo "usage: build.sh DIST [--partial]" >&2; exit 2; }
mkdir -p "$1"
dist=$(cd "$1" && pwd -P)
shift
work=$root/target/release-build
mkdir -p "$work/home"

image=wgrest-release:$(sha256sum "$root/packaging/release/Dockerfile" | cut -c1-12)
docker image inspect "$image" >/dev/null 2>&1 ||
    docker build -t "$image" - <"$root/packaging/release/Dockerfile"

# The folders keep their names inside, so that a build from another folder is a real test.
xtask() {
    local mounts=(-v "$root:$root")
    case $dist/ in "$root"/*) ;; *) mounts+=(-v "$dist:$dist") ;; esac
    docker run --rm --user "$(id -u):$(id -g)" "${mounts[@]}" -w "$root" \
        -e HOME="$work/home" -e CARGO_HOME="$work/cargo-home" -e CARGO_TARGET_DIR="$work/cargo" \
        "$image" cargo run --locked -q -p xtask -- release "$@"
}

xtask build "$dist" "$@"
# The feed is made from the binaries, by the script of its own folder.
if [ -f "$root/packaging/openwrt/feed.sh" ]; then
    bash "$root/packaging/openwrt/feed.sh" "$dist/bin" "$dist"
fi
xtask manifest "$dist" "$@"
