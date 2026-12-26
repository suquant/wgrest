#!/bin/sh
# The installer of wgrest for a Linux server with systemd. Run it as root:
#
#   curl -fsSL https://github.com/suquant/wgrest/releases/latest/download/install.sh | sh
#
# It asks nothing. If something is missing it says what, and writes nothing; only the package
# nftables, which Debian's images lack, it adds itself. Everything is in functions and starts on the
# last line, so a download that was cut off does nothing.
set -eu

# Where a release lies; a release build puts its own address here. Set here and nowhere else: the
# environment cannot point it elsewhere.
RELEASE=https://github.com/suquant/wgrest/releases/latest/download
PROTOCOLS='=https'
# The Ed25519 public keys that sign releases, the present one and the next, each the base64 of
# its 32 bytes. A release build fills them in; with a placeholder this script does nothing.
KEY_NOW='@KEY_NOW@'
KEY_NEXT='@KEY_NEXT@'

LIB=/usr/local/lib/wgrest
BIN=/usr/local/bin/wgrest
UNITS=/etc/systemd/system
ETC=/etc/wgrest
# There while an install or an uninstall is not finished: the next run of this script goes on.
UNFINISHED=$LIB/unfinished
# Kilobytes that must be free for the download and for what is installed.
NEEDED_KB=65536
WORK=

refuse() {
    echo "wgrest was not installed: $*" >&2
    exit 1
}

have() {
    command -v "$1" >/dev/null 2>&1
}

check_keys() {
    for key in "$KEY_NOW" "$KEY_NEXT"; do
        case $key in
            *@* | '') refuse "this copy of the installer holds no release key; take install.sh from a release." ;;
        esac
    done
}

check_system() {
    [ "$(id -u)" = 0 ] || refuse "run this as root."
    [ "$(uname -s)" = Linux ] || refuse "it runs on Linux only."
    case $(uname -m) in
        x86_64) ARCH=x86_64 ;;
        i?86) ARCH=i686 ;;
        aarch64 | arm64) ARCH=aarch64 ;;
        armv7* | armv8*) ARCH=armv7 ;;
        armv6*) ARCH=armv6 ;;
        riscv64) ARCH=riscv64 ;;
        *) refuse "there is no build for a $(uname -m) processor." ;;
    esac
    if [ ! -d /run/systemd/system ] || ! have systemctl; then
        refuse "this machine does not run systemd (Alpine and other OpenRC systems too); use the container, see https://github.com/suquant/wgrest."
    fi
    # A package that is removed and not purged still owns the unit, the settings and the user of
    # that name: its purge would take ours.
    [ ! -e /var/lib/dpkg/info/wgrest.list ] ||
        refuse "the package of an older wgrest is here; keep a copy of /etc/wgrest, then run: apt purge wgrest"
    case $(grep '^wgrest:' /etc/passwd) in
        '' | *:/var/lib/wgrest:*) ;;
        *) refuse "a user named wgrest is here already, and the web part needs that name for itself; rename the user and run this again." ;;
    esac
    [ ! -e "$UNFINISHED" ] || return 0
    [ ! -e "$LIB/bin/wgrest" ] || refuse "wgrest is here already; to upgrade run: wgrest upgrade."
    for older in "$BIN" "$UNITS/wgrest.service" /lib/systemd/system/wgrest.service /usr/lib/systemd/system/wgrest.service; do
        if [ -e "$older" ] || [ -L "$older" ]; then
            refuse "an older wgrest is here; stop and remove it, $older too, and run this again."
        fi
    done
}

check_tools() {
    for tool in curl sha256sum tar gzip mktemp awk sed df useradd; do
        have "$tool" || refuse "the program $tool is missing; install it and run this again."
    done
    have nft || have apt-get || have dnf ||
        refuse "the program nft is missing; install the package nftables and run this again."
}

check_kernel() {
    [ -d /sys/module/wireguard ] || modprobe -n wireguard >/dev/null 2>&1 ||
        refuse "the kernel has no WireGuard module; update the kernel or ask your provider for one that has it."
    [ -c /dev/net/tun ] || modprobe -n tun >/dev/null 2>&1 ||
        refuse "there is no /dev/net/tun; switch TUN/TAP on in your provider's panel."
    forwarding=/proc/sys/net/ipv4/ip_forward
    [ "$(cat "$forwarding")" = 1 ] || [ -w "$forwarding" ] ||
        refuse "forwarding is off and cannot be switched on here; set net.ipv4.ip_forward=1 on the host."
}

check_rules() {
    # Without these sets there is no lock on devices of an exit. Nothing is loaded.
    echo 'table inet wgrest { set s { type ipv4_addr . ifname; flags interval; }; }' | nft -c -f - >/dev/null 2>&1 ||
        refuse "nft or the kernel is too old for the rules (nft 0.9.4 and Linux 5.6 are needed); upgrade the system and run this again."
}

# port_free PORT_IN_HEX FILE...: nothing listens on this port.
port_free() {
    port=$1
    shift
    for table in "$@"; do
        [ -r "$table" ] || continue
        awk -v port=":$port" \
            'NR > 1 && substr($2, length($2) - 4) == port && $4 == "0A" { found = 1 }
             END { exit found }' "$table" || return 1
    done
}

# The dashboard takes TCP 443, or 444 where another program has 443. A WireGuard that runs here
# already is left alone: a network of wgrest's own gets the next free UDP port.
check_ports() {
    MOVED=
    PAGE_PORT=$(sed -n 's/^# Listen = .*:\([0-9][0-9]*\)$/\1/p' "$ETC/wgrest.conf" 2>/dev/null) || :
    [ -z "$PAGE_PORT" ] || return 0
    PAGE_PORT=443
    # After a run that stopped half way it is wgrest that has the port.
    systemctl is-active --quiet wgrest.service 2>/dev/null && return
    port_free 01BB /proc/net/tcp /proc/net/tcp6 && return
    port_free 01BC /proc/net/tcp /proc/net/tcp6 ||
        refuse "other programs listen on TCP ports 443 and 444; stop one and run this again."
    PAGE_PORT=444
    MOVED=yes
}

# The free kilobytes where this folder is or would be.
free_kb() {
    at=$1
    while [ ! -d "$at" ]; do at=$(dirname "$at"); done
    df -Pk "$at" | awk 'NR == 2 { print $4 }'
}

check_space() {
    for at in "${TMPDIR:-/tmp}" "$LIB" /var/lib/wgrest; do
        [ "$(free_kb "$at")" -ge "$NEEDED_KB" ] ||
            refuse "less than $((NEEDED_KB / 1024)) MB are free at $at; free some space and run this again."
    done
}

# get NAME LIMIT: one file of the release into the work folder. Before 8.4 curl holds the limit
# only against a length that is told, so the shell holds it too. A server that falls silent for
# 30 s is given up.
get() {
    (
        trap '' XFSZ
        ulimit -f $(($2 / 512))
        exec curl -fsSL --proto "$PROTOCOLS" --proto-redir "$PROTOCOLS" --max-filesize "$2" \
            --connect-timeout 30 --speed-time 30 -o "$WORK/$1" "$RELEASE/$1"
    ) || refuse "the download of $1 failed."
}

can_verify() {
    have openssl &&
        openssl pkeyutl -help 2>&1 | grep -q rawin &&
        openssl genpkey -algorithm ed25519 >/dev/null 2>&1
}

# Whether one of the two keys signed the list.
signed() {
    sed -n 's/.*"sig"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9+\/=]*\)".*/\1/p' "$WORK/release.json.sig" |
        openssl base64 -d -A >"$WORK/signature" 2>/dev/null || return 1
    for key in "$KEY_NOW" "$KEY_NEXT"; do
        # The fixed DER head of an Ed25519 public key, in base64, and the key.
        printf '%s\n' '-----BEGIN PUBLIC KEY-----' "MCowBQYDK2VwAyEA$key" '-----END PUBLIC KEY-----' >"$WORK/key.pem"
        if openssl pkeyutl -verify -pubin -inkey "$WORK/key.pem" -rawin \
            -in "$WORK/release.json" -sigfile "$WORK/signature" >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}

# field PATTERN: what stands in the row of this machine.
field() {
    printf '%s' "$ROW" | sed -n "s/.*$1.*/\1/p"
}

fetch() {
    WORK=$(mktemp -d)
    trap 'rm -rf "$WORK"' EXIT
    trap 'exit 1' HUP INT TERM
    get release.json 65536
    get release.json.sig 4096
    checked=yes
    if can_verify; then
        signed || refuse "the release list is not signed by a release key of wgrest."
    else
        checked=no
    fi
    # The list without its spaces; the row of this machine holds one object, `files`.
    ROW=$(tr -d ' \t\r\n' <"$WORK/release.json" |
        sed -n "s/.*\"$ARCH\":{\"tar\":{\"current\":{\([^{}]*{[^{}]*}[^{}]*\)}.*/\1/p")
    [ -n "$ROW" ] || refuse "this release has no build for $ARCH."
    VERSION=$(field '"version":"\([0-9][0-9.]*\)"')
    [ -n "$VERSION" ] || refuse "the release list cannot be read."
    NAME=wgrest-$VERSION-linux-$ARCH
    hash=$(field "\"$NAME.tar.gz\":\"\([0-9a-f]\{64\}\)\"")
    size=$(field '"size":\([0-9][0-9]*\)')
    if [ -z "$hash" ] || [ -z "$size" ]; then
        refuse "the release list cannot be read."
    fi
    if [ "$checked" = no ]; then
        echo "signature not checked, hash only: openssl here cannot check Ed25519."
        echo "sha256 of $NAME.tar.gz: $hash"
        echo "Compare it with the one at https://github.com/suquant/wgrest/releases."
    fi
    get "$NAME.tar.gz" 33554432
    [ "$(wc -c <"$WORK/$NAME.tar.gz")" -eq "$size" ] ||
        refuse "the downloaded file does not have the size in the release list."
    printf '%s  %s\n' "$hash" "$WORK/$NAME.tar.gz" | sha256sum -c >/dev/null 2>&1 ||
        refuse "the downloaded file does not have the hash in the release list."
    tar -xzf "$WORK/$NAME.tar.gz" -C "$WORK" || refuse "the downloaded file cannot be unpacked."
    [ -f "$WORK/$NAME/wgrest" ] || refuse "the downloaded file holds no program."
}

# apt WORDS...: apt-get, again for two minutes while another one holds one of its locks, as at a
# first boot. It can wait by itself for that of dpkg only, not for those of its lists and archives.
apt() {
    tries=24
    until LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get "$@" >"$WORK/apt" 2>&1; do
        tries=$((tries - 1))
        if [ "$tries" = 0 ] || ! grep -q '^E: Could not get lock' "$WORK/apt"; then
            cat "$WORK/apt"
            return 1
        fi
        sleep 5
    done
}

# The last thing before wgrest itself, when all else is there and checked. This script may be the
# input of the shell, so the package manager gets none.
add_nft() {
    echo "Adding this system's package nftables, which wgrest needs."
    # shellcheck disable=SC2015
    if have apt-get; then
        apt -qq update && apt -qqy --no-install-recommends install nftables
    else
        dnf -qy install nftables
    fi </dev/null >"$WORK/added" 2>&1 && have nft || {
        tail -n 3 "$WORK/added" >&2
        refuse "the package nftables could not be added; install it and run this again."
    }
}

place() {
    echo "Adding wgrest $VERSION: the program $BIN, the service wgrest with its timer and rescue"
    echo "unit, the user wgrest. It uses one nft table, switches forwarding on, and listens on"
    echo "TCP $PAGE_PORT and a UDP port for WireGuard."
    umask 022
    mkdir -p "$LIB/bin" "$UNITS"
    : >"$UNFINISHED"
    id wgrest >/dev/null 2>&1 ||
        useradd --system --no-create-home --home-dir /var/lib/wgrest --shell /bin/false wgrest
    cp "$WORK/release.json" "$WORK/release.json.sig" "$LIB/"
    for unit in "$WORK/$NAME/systemd/"*; do
        cp "$unit" "$UNITS/"
        chmod 0644 "$UNITS/${unit##*/}"
    done
    cp "$WORK/$NAME/wgrest" "$LIB/bin/.wgrest.new"
    chmod 0755 "$LIB/bin/.wgrest.new"
    mv "$LIB/bin/.wgrest.new" "$LIB/bin/wgrest"
    mkdir -p "${BIN%/*}"
    ln -sf "$LIB/bin/wgrest" "$BIN"
}

# Before the first start: what an older wgrest left, and the page's port if 443 is taken.
settings() {
    conf=$ETC/wgrest.conf
    # 2.x wrote TOML here, under the same name.
    if [ -f "$conf" ] && ! grep -q '^\[' "$conf" && grep -q '^[a-z][a-z-]*[[:space:]]*=' "$conf"; then
        mv "$conf" "$conf.2x"
        echo "$conf was wgrest 2.x's and is not read: it is kept as $conf.2x."
    fi
    [ -n "$MOVED" ] || return 0
    echo "Another program listens on TCP 443, so the dashboard is on TCP $PAGE_PORT."
    if [ ! -f "$conf" ]; then
        mkdir -p "$ETC"
        chmod 0700 "$ETC"
        printf '[Server]\n# Listen = [::]:%s\n' "$PAGE_PORT" >"$conf"
        chmod 0600 "$conf"
    else
        echo "Set it in $conf, under [Server]: # Listen = [::]:$PAGE_PORT"
    fi
}

start() {
    failed="wgrest is in place but does not start; see: journalctl -u wgrest"
    if ! systemctl daemon-reload ||
        ! systemctl enable --quiet wgrest.service wgrest-net.service wgrest-net.timer wgrest-rescue.service ||
        ! systemctl restart wgrest.service wgrest-net.timer; then
        echo "$failed" >&2
        exit 1
    fi
    "$BIN" init </dev/null || echo "The first network is not made yet; run: wgrest init"
    # What is not a terminal may be a log that others read, as cloud-init's.
    if ! [ -t 1 ] || ! "$BIN" setup-link </dev/null; then
        echo "For the first login run: wgrest setup-link"
    fi
    sync
    rm "$UNFINISHED"
}

main() {
    check_keys
    check_system
    check_tools
    check_kernel
    check_ports
    check_space
    if have nft; then check_rules; fi
    fetch
    if ! have nft; then add_nft && check_rules; fi
    place
    settings
    start
}

main "$@"
