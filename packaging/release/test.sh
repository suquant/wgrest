#!/usr/bin/env bash
# `just check-release`, on Linux on x86_64 with docker and qemu-user: the tests of the readers
# and of signing, every target built for real from two folders with equal bytes, and every
# binary started once. It takes long: two full builds from nothing.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd -P)
fail() {
    echo "FAIL: $*" >&2
    exit 1
}
for tool in docker qemu-aarch64 qemu-arm qemu-riscv64 qemu-mips qemu-mipsel; do
    command -v "$tool" >/dev/null || fail "needs $tool (apt-get install qemu-user)"
done

cargo test --locked -q -p xtask

work=${CARGO_TARGET_DIR:-$root/target}/release-check
trap 'rm -rf "$work"' EXIT
rm -rf "$work"
one=$work/one
two=$work/another/folder/with/a/longer/name
for copy in "$one" "$two"; do
    mkdir -p "$copy"
    tar -C "$root" --exclude=./target --exclude=./ui/node_modules --exclude=./ui/.next \
        --exclude=./ui/out --exclude=./dist -cf - . | tar -C "$copy" -xf -
    bash "$copy/packaging/release/build.sh" "$copy/dist" --partial | tee "$copy/build.log"
    # Gigabytes each; only the files and the log are looked at again.
    rm -rf "$copy/target" "$copy/ui/node_modules"
done
diff -r "$one/dist" "$two/dist" || fail "two builds of one tree are not byte-equal"
echo "two folders, byte-equal: $(cd "$one/dist" && find . -type f | wc -l) files"

dist=$one/dist
# What both builds would hold alike: the folder above them, that of the toolchain, whose standard
# library is built too, and the kernel of this machine.
for ours in "$work" /toolchains/ "$(uname -r)"; do
    ! grep -rlaF -- "$ours" "$dist" || fail "the files above name $ours"
done
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n1)
for binary in "$dist"/bin/*; do
    case ${binary##*-} in
        x86_64 | i686) run=() ;;
        aarch64) run=(qemu-aarch64) ;;
        armv7) run=(qemu-arm) ;;
        armv6) run=(qemu-arm -cpu arm1176) ;;
        riscv64) run=(qemu-riscv64) ;;
        mips) run=(qemu-mips) ;;
        mipsel) run=(qemu-mipsel) ;;
        *) fail "no way to run $binary" ;;
    esac
    status=0
    said=$(timeout 60 "${run[@]+"${run[@]}"}" "$binary" --version 2>&1) || status=$?
    [ "$status $said" = "0 wgrest $version" ] ||
        fail "${binary##*/} --version: status $status: $said"
    echo "start ${binary##*/}: $said"
done

# While a part is missing a real release is refused before anything is built.
if grep -qx placeholder "$root/packaging/release/present.pub"; then
    said=$(bash "$one/packaging/release/build.sh" "$work/real" 2>&1) &&
        fail "a release with a placeholder key was made"
    case $said in
        *"no release can be made"*present.pub*) ;;
        *) fail "a release was refused for another reason: $said" ;;
    esac
fi
# Named by the build, and judged here so that the rest has run.
if grep '^over budget.json' "$one/build.log"; then
    fail "a binary is over its budget"
fi
echo "check-release: ok"
