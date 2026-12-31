#!/usr/bin/env bash
# What wgrest does on a router, on OpenWrt 24.10 and 25.12 as x86 machines, and the builds for
# 32-bit MIPS of both byte orders. Needs Linux, root, and qemu (system and user), musl-tools, zstd and python3; /dev/kvm
# makes it fast. zig and the nightly toolchain for MIPS are fetched, pinned.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
# shellcheck source=../lib.sh
. "$here/../lib.sh"
# shellcheck source=vm.sh
. "$here/vm.sh"
# shellcheck source=keeper.sh
. "$here/keeper.sh"
target=${CARGO_TARGET_DIR:-$root/target}/openwrt
NIGHTLY=nightly-2026-09-02
ZIG=zig-x86_64-linux-0.14.1
FEED_PORT=18099
NODE=node:22@sha256:9e8b1147e80ab337b0f2f41bfac690fea276ca07260da6131096cee403152d63

for tool in qemu-system-x86_64 qemu-mips qemu-mipsel musl-gcc zstd python3 curl rustup wg jq docker openssl; do
    command -v "$tool" >/dev/null || { echo "openwrt rows: $tool is not there" >&2; exit 1; }
done

work=$(mktemp -d /tmp/wgrest-openwrt.XXXXXX)
server=
echo_server=
finish() {
    stream_stop
    for v in "${VERSIONS[@]}"; do client_down "$v"; done
    halt "$work"
    ip addr del "$ECHO/32" dev lo 2>/dev/null || true
    ip addr del "$ECHO6/128" dev lo 2>/dev/null || true
    [ -z "$echo_server" ] || kill "$echo_server" 2>/dev/null || true
    [ -z "$server" ] || kill "$server" 2>/dev/null || true
    rm -rf "$work"
}
trap finish EXIT

passed=0
failed=0

# row NAME COMMAND...: the command in a shell that stops at the first error.
row() {
    local name=$1 status
    shift
    set +e
    (
        set -e
        "$@"
    ) >"$work/row.log" 2>&1
    status=$?
    set -e
    if [ "$status" = 0 ]; then
        echo "ok: $name"
        passed=$((passed + 1))
    else
        echo "FAILED: $name"
        tail -n 40 "$work/row.log" | sed 's/^/    /'
        failed=$((failed + 1))
    fi
}

# --- the builds ---------------------------------------------------------------------------

zig() {
    local dir=$CACHE/$ZIG
    if [ ! -x "$dir/zig" ]; then
        mkdir -p "$CACHE"
        curl -fsSL --proto '=https' --retry 5 --retry-all-errors -o "$CACHE/$ZIG.tar.xz" "https://ziglang.org/download/0.14.1/$ZIG.tar.xz"
        echo "24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c  $CACHE/$ZIG.tar.xz" |
            sha256sum -c --status
        tar -xf "$CACHE/$ZIG.tar.xz" -C "$CACHE"
    fi
    echo "$dir/zig"
}

# build TRIPLE ZIG_TARGET: the program as xtask/src/release/build.rs builds it for a router,
# which is what the package and its size limit are about. MIPS has no compiled standard library,
# so it takes the dated nightly.
build() {
    local cc=$work/cc-$1 under=${1//-/_} upper toolchain=() flags
    upper=$(echo "$under" | tr '[:lower:]' '[:upper:]')
    flags="-Clink-self-contained=no -Cforce-unwind-tables=no"
    local ring=()
    if [ "${1%%-*}" = mips ] || [ "${1%%-*}" = mipsel ]; then
        toolchain=("+$NIGHTLY")
        ring=(--config profile.release.package.ring.opt-level=2)
        flags+=" -Zlocation-detail=none -Zfmt-debug=shallow"
    fi
    # The `cc` crate and rustc add flags that zig does not take.
    cat >"$cc" <<WRAPPER
#!/bin/sh
n=\$#; i=0
while [ \$i -lt \$n ]; do a=\$1; shift; i=\$((i+1))
case \$a in --target=*) ;; *) set -- "\$@" "\$a" ;; esac; done
exec $(zig) cc -target $2 "\$@"
WRAPPER
    chmod +x "$cc"
    env RUSTC_BOOTSTRAP=1 "CC_$under=$cc" "CARGO_TARGET_${upper}_LINKER=$cc" RUSTFLAGS="$flags" \
        cargo "${toolchain[@]+"${toolchain[@]}"}" build --locked --release -p wgrest \
        --no-default-features --target "$1" --target-dir "$target" \
        -Zbuild-std=std,panic_abort -Zbuild-std-features=optimize_for_size "${ring[@]+"${ring[@]}"}"
    cp "$target/$1/release/wgrest" "$work/bin/wgrest-openwrt-${1%%-*}"
}

starts_under() {
    local said
    said=$(timeout 60 "qemu-$1" "$work/bin/wgrest-openwrt-$1" --version)
    [ "${said%% *}" = wgrest ] || return 1
    # The package manager does these two, and the program says how.
    said=$(timeout 60 "qemu-$1" "$work/bin/wgrest-openwrt-$1" upgrade || true)
    [[ $said = *"opkg upgrade wgrest"* ]]
}

rustup target add x86_64-unknown-linux-musl >/dev/null 2>&1
rustup component add rust-src >/dev/null 2>&1
grep -q "^$NIGHTLY" <<<"$(rustup toolchain list)" ||
    rustup toolchain install "$NIGHTLY" --profile minimal --no-self-update -c rust-src >/dev/null
mkdir -p "$work/bin" "$work/feed"
cd "$root"
# The page goes into the program, as into a release's.
[ -f ui/out/index.html ] || docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$root:/w" \
    -w /w/ui "$NODE" sh -c 'npm ci --no-audit --no-fund >/dev/null && npm run build >/dev/null'
build x86_64-unknown-linux-musl x86_64-linux-musl
# The stand-in for the engine's text socket, to run on the router.
cargo build --locked --release -p wgrest-doubles --bin text-engine \
    --target x86_64-unknown-linux-musl --target-dir "$target"
text_engine=$target/x86_64-unknown-linux-musl/release/text-engine
# The tests of the host, to run on the router.
tests=$(cargo test --locked -p wgrest-host --lib --no-run --target x86_64-unknown-linux-musl \
    --target-dir "$target" --message-format=json |
    python3 -c 'import json,sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable"):
        print(m["executable"])')

row "a 32-bit big-endian build compiles" build mips-unknown-linux-musl mips-linux-musleabi
row "it starts under qemu-user (mips)" starts_under mips
row "a 32-bit little-endian build compiles" build mipsel-unknown-linux-musl mipsel-linux-musleabi
row "it starts under qemu-user (mipsel)" starts_under mipsel

# --- the feed -----------------------------------------------------------------------------

feed_is_the_same_twice() {
    "$root/packaging/openwrt/feed.sh" "$work/bin" "$work/feed"
    sleep 1
    touch "$work"/bin/*
    "$root/packaging/openwrt/feed.sh" "$work/bin" "$work/again"
    diff -r "$work/feed" "$work/again"
    for arch in x86_64 mips_24kc mipsel_24kc; do
        ls "$work"/feed/wgrest_*_"$arch".ipk "$work"/feed/wgrest_*_"$arch".apk
        zcat "$work/feed/Packages.gz" | grep -x "Architecture: $arch"
    done
    test -s "$work/feed/packages.adb"
    # One program under two CPU names takes the same room.
    [ "$(zcat "$work/feed/Packages.gz" | grep -A9 '^Architecture: mipsel' | grep '^Installed-Size' | uniq | wc -l)" = 1 ]
}
row "feed.sh writes the same feed twice from the same binaries" feed_is_the_same_twice

# newer: the x86_64 package once more under a later version, for the row of the upgrade.
newer() {
    local tree=$work/later
    mkdir -p "$tree" "$work/bin-x86"
    cp -r "$root/packaging" "$root/budget.json" "$tree/"
    sed '0,/^version = .*/s//version = "3.9.9"/' "$root/Cargo.toml" >"$tree/Cargo.toml"
    cp "$work/bin/wgrest-openwrt-x86_64" "$work/bin-x86/"
    "$tree/packaging/openwrt/feed.sh" "$work/bin-x86" "$work/newer"
}
row "feed.sh packs a later version" newer

# The limit of budget.json is a check: with a lower one, the same binaries make no feed.
too_big_is_refused() {
    local tree=$work/small said
    mkdir -p "$tree/packaging"
    cp -r "$root/packaging/openwrt" "$root/packaging/release" "$tree/packaging/"
    cp "$root/Cargo.toml" "$tree/"
    sed 's/"router_package_bytes": [0-9]*/"router_package_bytes": 1000000/' "$root/budget.json" >"$tree/budget.json"
    said=$("$tree/packaging/openwrt/feed.sh" "$work/bin" "$work/refused" 2>&1) && return 1
    echo "$said"
    grep -q "over budget.json's 1000000" <<<"$said"
}
row "feed.sh refuses a package over the size limit" too_big_is_refused

# The feed signed as a release signs it, by `cargo xtask release sign`, in a copy of the tree
# that holds keys made for this run. The files that are not the feed's are stand-ins.
sign_the_feed() {
    local tree=$work/signing dist=$work/dist keys=$work/keys name
    mkdir -p "$tree" "$dist" "$keys" "$work"/feed/{changed,unsigned,swapped}
    cp "$work/feed/Packages.gz" "$work/feed/packages.adb" "$work/feed/unsigned/"
    tar -C "$root" --exclude=./target --exclude=./ui/node_modules --exclude=./ui/.next -cf - . |
        tar -C "$tree" -xf -
    for name in present next; do
        openssl genpkey -algorithm ed25519 -out "$keys/$name.key"
        openssl pkey -in "$keys/$name.key" -pubout -out "$tree/packaging/release/$name.pub"
    done
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$keys/feed.key"
    openssl pkey -in "$keys/feed.key" -pubout -out "$tree/packaging/release/feed.pub"
    cp "$work"/feed/*.ipk "$work"/feed/*.apk "$work/feed/Packages.gz" "$work/feed/packages.adb" "$dist/"
    local version
    version=$(sed -n '0,/^version = /s/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")
    for name in x86_64 i686 aarch64 armv7 armv6 riscv64; do
        echo stand-in >"$dist/wgrest-$version-linux-$name.tar.gz"
    done
    echo stand-in >"$dist/wgrest-sbom.cdx.json"
    sed -e "s|@KEY_NOW@|$(sed -n 2p "$tree/packaging/release/present.pub" | sed s/MCowBQYDK2VwAyEA//)|" \
        -e "s|@KEY_NEXT@|$(sed -n 2p "$tree/packaging/release/next.pub" | sed s/MCowBQYDK2VwAyEA//)|" \
        -e "s|^\(RELEASE=.*\)/latest/download$|\1/download/v$version|" \
        "$root/packaging/install.sh" >"$dist/install.sh"
    (
        cd "$tree"
        CARGO_TARGET_DIR=$target/signing cargo run --locked -q -p xtask -- release manifest "$dist"
        CARGO_TARGET_DIR=$target/signing cargo run --locked -q -p xtask -- release sign "$dist" \
            "$keys/present.key" "$keys/feed.key"
    )
    cp "$dist/Packages.sig" "$dist/packages.adb" "$dist/wgrest-usign.pub" "$dist/wgrest-apk.pem" "$work/feed/"
    # The signed lists beside another package under the listed name.
    cp "$work"/feed/Packages.{gz,sig} "$work/feed/packages.adb" "$work/feed/swapped/"
    for name in ipk apk; do
        cp "$work"/newer/*_x86_64.$name "$work/feed/swapped/$(basename "$work"/feed/*_x86_64.$name)"
    done
    # The same signatures beside lists that were changed afterwards.
    cp "$work/feed/Packages.sig" "$work/feed/changed/"
    zcat "$work/feed/Packages.gz" | sed 's/^Description: Web/Description: web/' |
        gzip -9 -n >"$work/feed/changed/Packages.gz"
    python3 -c '
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[data.index(b"wgrest")] ^= 1
open(sys.argv[2], "wb").write(data)
' "$work/feed/packages.adb" "$work/feed/changed/packages.adb"
}
row "the feed is signed as a release signs it" sign_the_feed

row "the cut test on UciStore" cargo test --locked -p wgrest-host --lib \
    store_uci::tests::a_save_that_is_cut

python3 -m http.server "$FEED_PORT" --bind 127.0.0.1 --directory "$work/feed" >"$work/http.log" 2>&1 &
server=$!

# --- the routers --------------------------------------------------------------------------

feed_url="http://10.0.2.2:$FEED_PORT"

# trust VERSION: the key that the feed publishes, where the package manager looks for it.
trust() {
    case $1 in
        24.10*) on "$1" "wget -q -O /tmp/usign.pub $feed_url/wgrest-usign.pub &&
            cp /tmp/usign.pub /etc/opkg/keys/\$(head -n1 /tmp/usign.pub | sed 's/.* //')" ;;
        *) on "$1" "wget -q -O /etc/apk/keys/wgrest-apk.pem $feed_url/wgrest-apk.pem" ;;
    esac
}

# install_wgrest VERSION: wgrest from our feed, its needs from OpenWrt's. Both package managers
# check the feed's signature. The lists are asked for again when OpenWrt's server drops one.
install_wgrest() {
    # shellcheck disable=SC2016  # The router counts.
    local again='n=$((n + 1)); [ $n -lt 5 ] || exit 1; sleep 10'
    trust "$1"
    case $1 in
        24.10*) on "$1" "{ grep -q wgrest /etc/opkg/customfeeds.conf ||
                echo 'src/gz wgrest $feed_url' >>/etc/opkg/customfeeds.conf; } &&
            n=0 && until opkg update; do $again; done && opkg install wgrest" ;;
        *) on "$1" "n=0; until apk update >/dev/null; do $again; done
            apk add --repository $feed_url/packages.adb wgrest" ;;
    esac
}

# With our key trusted, nothing is installed from a list that was changed by one byte after it was
# signed, from one that nobody signed, or from a signed list whose package is another.
strangers_are_refused() {
    local folder
    trust "$1"
    for folder in changed unsigned swapped; do
        case $1 in
            24.10*) on "$1" "cp /etc/opkg/customfeeds.conf /tmp/feeds
                echo 'src/gz stranger $feed_url/$folder' >/etc/opkg/customfeeds.conf
                opkg update; opkg install wgrest; cp /tmp/feeds /etc/opkg/customfeeds.conf" ;;
            *) on "$1" "apk add --repository $feed_url/$folder/packages.adb wgrest; true" ;;
        esac
        on "$1" 'test ! -e /usr/bin/wgrest'
    done
}

installed() {
    install_wgrest "$1"
    on "$1" 'test -x /usr/bin/wgrest && test -x /usr/bin/wg && /etc/init.d/wgrest enabled &&
        grep -x /etc/wgrest/ /lib/upgrade/keep.d/wgrest && grep -q ^wgrest: /etc/passwd'
}

# The rows of the store look at it alone: no keeper changes the machine beside it.
alone() { on "$1" '/etc/init.d/wgrest stop && /etc/init.d/wgrest disable'; }

# netifd reads which protocols there are when it starts.
new_netifd() {
    on "$1" '/etc/init.d/network restart >/dev/null 2>&1'
    sleep 5
    answers "$1"
}

# lab VERSION NAME: one test of the host's lab files, on the router.
lab() {
    local said
    on "$1" 'test -x /tmp/wgrest-tests' || to "$1" "$tests" /tmp/wgrest-tests
    said=$(on "$1" "/tmp/wgrest-tests --ignored --exact $2 --nocapture 2>&1") || { echo "$said"; return 1; }
    echo "$said"
    grep -q "test result: ok. 1 passed" <<<"$said"
}

taken_up() {
    lab "$1" store_uci::lab::lab_adds_what_a_router_holds
    sleep 8
    on "$1" 'set -e
        wg show wgrest_wg0 listen-port
        nft list chain inet fw4 input_wan | grep -q "wgrest_wg0"
        nft list table inet fw4 | grep -q "iifname \"wgrest_wg0\""
        ifstatus wgrest_wg1 | grep -q "\"proto\": \"none\""
        ! ip link show wgrest_wg1'
}

index() { on "$1" 'cat /sys/class/net/wgrest_wg0/ifindex'; }

interface_stays() {
    local before
    # netifd takes the edit of the row before; that may start the interface anew.
    on "$1" 'ubus call network reload'
    sleep 5
    before=$(index "$1")
    lab "$1" store_uci::lab::lab_leaves_an_unsaved_edit_alone
    on "$1" 'ubus call network reload && fw4 -q reload'
    sleep 5
    [ "$(index "$1")" = "$before" ]
}

refused_while_luci_waits() {
    local session
    session=$(on "$1" "ubus call session login '{\"username\":\"root\",\"password\":\"\"}' | jsonfilter -e @.ubus_rpc_session")
    on "$1" "ubus call uci set '{\"ubus_rpc_session\":\"$session\",\"config\":\"network\",\"section\":\"globals\",\"values\":{\"packet_steering\":\"1\"}}' &&
        ubus -t 40 call uci apply '{\"ubus_rpc_session\":\"$session\",\"rollback\":true,\"timeout\":90}' &&
        ls /var/run/rpcd/snapshot-files | grep -q ."
    lab "$1" store_uci::lab::lab_is_refused_while_luci_can_undo
    on "$1" "ubus -t 40 call uci rollback '{\"ubus_rpc_session\":\"$session\"}'"
}

peers() { on "$1" 'wg show wgrest_wg0 peers | sort'; }

restart() {
    on "$1" 'reboot' || true
    sleep 10
    answers "$1"
    sleep 10
}

across_a_reboot() {
    restart "$1"
    [ "$(peers "$1" | wc -l)" = 2 ]
    on "$1" 'ifstatus wgrest_wg1 | grep -q "\"proto\": \"none\"" && ! ip link show wgrest_wg1'
    lab "$1" store_uci::lab::lab_reads_what_was_saved
}

# The released image with the two packages wgrest needs in it, made by OpenWrt's image builder.
firmware() {
    local v=$1 name=openwrt-imagebuilder-$1-x86-64.Linux-x86_64 sum made
    case $v in
        24.10.8) sum=1b0511a92126ed97550d91295459f8869962f9b7c31dd3d0c7cda75c75825741 ;;
        25.12.7) sum=84464235e60b2da69131508881e353946ec9d4d9c2003cd5bad32094c69e271c ;;
    esac
    made=$CACHE/$name/bin/targets/x86/64/openwrt-$v-x86-64-generic-ext4-combined.img.gz
    if [ ! -f "$made" ]; then
        local packed
        packed=$(fetch "$v/targets/x86/64/$name.tar.zst" "$sum")
        rm -rf "${CACHE:?}/$name"
        tar --zstd -xf "$packed" -C "$CACHE"
        make -C "$CACHE/$name" image PROFILE=generic PACKAGES="kmod-wireguard wireguard-tools" >&2
    fi
    echo "$made"
}

ip addr replace "$ECHO/32" dev lo
ip addr replace "$ECHO6/128" dev lo
python3 -c '
import select, socket, sys
port, all = int(sys.argv[1]), []
for family, here in zip((socket.AF_INET, socket.AF_INET6), sys.argv[2:]):
    all.append(socket.socket(family, socket.SOCK_DGRAM))
    all[-1].bind((here, port))
while True:
    for s in select.select(all, [], [])[0]:
        said, who = s.recvfrom(64)
        s.sendto(said, who)
' "$ECHO_PORT" "$ECHO" "$ECHO6" &
echo_server=$!

# machine VERSION: a new one, or a failed row.
machine() {
    halt "$work"
    boot "$1" "$work" >"$work/row.log" 2>&1 && return 0
    row "$1: the machine starts" false
    return 1
}

for v in "${VERSIONS[@]}"; do
    # The store alone, then on a new machine the whole program.
    if machine "$v"; then
        row "$v: a list or a package that is not as it was signed is refused" strangers_are_refused "$v"
        row "$v: the package installs from the feed, with what it needs" installed "$v"
        row "$v: the keeper is switched off for the rows of the store" alone "$v"
        row "$v: netifd learns the protocol" new_netifd "$v"
        row "$v: what the store writes, netifd, fw4 and uci take up" taken_up "$v"
        row "$v: an edit made with uci is seen by the store and read" \
            lab "$v" store_uci::lab::lab_sees_an_edit_of_somebody_else
        row "$v: a new device leaves the interface running, another's unsaved edit stays unsaved" \
            interface_stays "$v"
        row "$v: a write is refused by the store while LuCI's undo clock runs" refused_while_luci_waits "$v"
        row "$v: after a reboot the devices are there, the fvpnq network has proto none" across_a_reboot "$v"
        row "$v: procd runs an engine and never gives it up" \
            lab "$v" supervise_procd::lab::lab_runs_an_engine_under_procd
    fi
    if machine "$v"; then
        keeper_rows "$v"
    fi
    client_down "$v"
    halt "$work"
done

echo "openwrt: $passed passed, $failed failed"
[ "$failed" = 0 ]
