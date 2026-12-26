#!/usr/bin/env bash
# feed.sh BIN_DIR OUT_DIR: from the binaries wgrest-openwrt-<arch> in BIN_DIR, the OpenWrt
# packages in OUT_DIR (.ipk for opkg, .apk for apk) with their lists Packages.gz and
# packages.adb, all in one folder. The same input gives the same bytes, on every machine: the
# files are written inside a container pinned by digest, by its tar and gzip and by the apk of
# OpenWrt's pinned image builder. Neither list is signed here: `cargo xtask release sign` does
# that on a person's machine. Needs Linux on x86_64, docker, curl and zstd; no root.
set -euo pipefail
export LC_ALL=C

[ $# = 2 ] || { echo "usage: feed.sh <bin dir> <out dir>" >&2; exit 2; }
bin=$(cd "$1" && pwd -P)
mkdir -p "$2"
out=$(cd "$2" && pwd -P)
here=$(cd "$(dirname "$0")" && pwd -P)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$here/../../Cargo.toml" | head -n1)
# A pre-release sorts before the release in both package managers.
ipk_version=$(echo "$version" | sed 's/-/~/')-r1
apk_version=$(echo "$version" | sed 's/-\([a-z]*\)\.\{0,1\}\([0-9]*\)/_\1\2/')-r1

most=$(sed -n 's/.*"router_package_bytes": \([0-9]*\).*/\1/p' "$here/../../budget.json")

# The CPU names of OpenWrt that each binary runs on. The armv6 one has no floating point unit
# to need, so it is also the one for the ARMv7 routers without one.
names() {
    case $1 in
        x86_64) echo x86_64 ;;
        aarch64) echo aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76 ;;
        armv7) echo arm_cortex-a5_vfpv4 arm_cortex-a7_neon-vfpv4 arm_cortex-a7_vfpv4 \
            arm_cortex-a8_vfpv3 arm_cortex-a9_neon arm_cortex-a9_vfpv3-d16 arm_cortex-a15_neon-vfpv4 ;;
        armv6) echo arm_arm1176jzf-s_vfp arm_cortex-a7 arm_cortex-a9 ;;
        mips) echo mips_24kc ;;
        mipsel) echo mipsel_24kc mipsel_74kc ;;
    esac
}

# apk packages are made by OpenWrt's own apk, out of its image builder.
cache=${WGREST_FEED_CACHE:-$HOME/.cache/wgrest-feed}
builder=openwrt-imagebuilder-25.12.7-x86-64.Linux-x86_64
sum=84464235e60b2da69131508881e353946ec9d4d9c2003cd5bad32094c69e271c
image=debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
apk=$cache/$builder/staging_dir/host/bin/apk

# Outside the container: the pinned download, then this script again inside it.
if [ "${WGREST_FEED_INSIDE:-}" != 1 ]; then
    if [ ! -x "$apk" ]; then
        mkdir -p "$cache"
        curl -fsSL --proto '=https' -o "$cache/$builder.tar.zst" \
            "https://downloads.openwrt.org/releases/25.12.7/targets/x86/64/$builder.tar.zst"
        echo "$sum  $cache/$builder.tar.zst" | sha256sum -c --status >/dev/null 2>&1 ||
            { echo "feed.sh: $builder is not the pinned file" >&2; exit 1; }
        tar --zstd -xf "$cache/$builder.tar.zst" -C "$cache" "$builder/staging_dir/host"
        rm "$cache/$builder.tar.zst"
    fi
    root=$(cd "$here/../.." && pwd -P)
    exec docker run --rm --network none --user "$(id -u):$(id -g)" \
        -e WGREST_FEED_INSIDE=1 -e WGREST_FEED_CACHE=/cache \
        -v "$root/packaging:/src/packaging:ro" -v "$root/Cargo.toml:/src/Cargo.toml:ro" \
        -v "$root/budget.json:/src/budget.json:ro" -v "$cache:/cache:ro" \
        -v "$bin:/binaries:ro" -v "$out:/feed" \
        "$image" bash /src/packaging/openwrt/feed.sh /binaries /feed
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# apk names the owner of a file from the passwd of its root: there the builder is root.
mkdir -p "$work/ids/etc"
echo "root:x:$(id -u):$(id -g)::/:/bin/false" >"$work/ids/etc/passwd"
echo "root:x:$(id -g):" >"$work/ids/etc/group"

stamp() { find "$@" -exec touch -h -d @0 {} +; }
pack() { # pack DIR FILE: a tar.gz with nothing of this machine in it
    tar -C "$1" --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - . |
        gzip -9 -n >"$2"
}

: >"$work/Packages"
apks=()
for binary in "$bin"/wgrest-openwrt-*; do
    [ -f "$binary" ] || { echo "feed.sh: no wgrest-openwrt-<arch> in $bin" >&2; exit 1; }
    arches=$(names "${binary##*-}")
    [ -n "$arches" ] || { echo "feed.sh: no OpenWrt name for ${binary##*/}" >&2; exit 1; }

    files=$work/files
    rm -rf "$files"
    install -d -m 755 "$files" "$files/usr" "$files/usr/bin" "$files/etc" "$files/etc/init.d" \
        "$files/lib" "$files/lib/upgrade" "$files/lib/upgrade/keep.d"
    install -m 755 "$binary" "$files/usr/bin/wgrest"
    install -m 755 "$here/wgrest.init" "$files/etc/init.d/wgrest"
    install -m 644 "$here/keep" "$files/lib/upgrade/keep.d/wgrest"
    stamp "$files"
    size=$(du -sb "$files/usr/bin/wgrest" | cut -f1)

    for arch in $arches; do
        rm -rf "$work/ipk" "$work/control"
        install -d -m 755 "$work/ipk" "$work/control"
        printf '%s\n' "Package: wgrest" "Version: $ipk_version" \
            "Depends: libc, kmod-wireguard, wireguard-tools" "Section: net" \
            "License: Apache-2.0" "Architecture: $arch" "Installed-Size: $size" \
            "Description: Web control for WireGuard" >"$work/control/control"
        install -m 755 "$here/postinst" "$here/prerm" "$work/control/"
        pack "$work/control" "$work/ipk/control.tar.gz"
        pack "$files" "$work/ipk/data.tar.gz"
        echo 2.0 >"$work/ipk/debian-binary"
        ipk=wgrest_${ipk_version}_$arch.ipk
        pack "$work/ipk" "$out/$ipk"
        packed=$(stat -c %s "$out/$ipk")
        # A router keeps its files compressed, so the package says what they take of its flash.
        [ "$packed" -le "$most" ] || { echo "feed.sh: $ipk has $packed bytes, over budget.json's $most" >&2; exit 1; }
        {
            sed '/^Description:/d' "$work/control/control"
            echo "Filename: $ipk"
            echo "Size: $packed"
            echo "SHA256sum: $(sha256sum "$out/$ipk" | cut -d' ' -f1)"
            echo "Description: Web control for WireGuard"
            echo
        } >>"$work/Packages"

        package=$out/wgrest_${apk_version}_$arch.apk
        "$apk" --root "$work/ids" mkpkg \
            --info name:wgrest --info "version:$apk_version" --info "arch:$arch" \
            --info license:Apache-2.0 --info "description:Web control for WireGuard" \
            --info "depends:kmod-wireguard wireguard-tools" \
            --script "post-install:$here/postinst" --script "post-upgrade:$here/postinst" \
            --script "pre-deinstall:$here/prerm" \
            --files "$files" --output "$package"
        apks+=("${package##*/}")
    done
done

gzip -9 -n -c "$work/Packages" >"$out/Packages.gz"
# shellcheck disable=SC2016 # apk fills these in, from its index
(cd "$out" && "$apk" mkndx --allow-untrusted --pkgname-spec '${name}_${version}_${arch}.apk' \
    --compression none --output packages.adb "${apks[@]}" >/dev/null)
echo "feed.sh: ${#apks[@]} CPU names in $out"
