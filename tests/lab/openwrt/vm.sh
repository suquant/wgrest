# OpenWrt x86 machines for run.sh: the released images, pinned by SHA-256, each booted on a copy
# of its own with QEMU's user network. Sourced; nothing of it listens off this host.
# shellcheck shell=bash

CACHE=${WGREST_OWRT_CACHE:-$HOME/.cache/wgrest-owrt}
VERSIONS=(24.10.8 25.12.7)

# fetch PATH SHA256: a file of downloads.openwrt.org, kept in the cache.
fetch() {
    local file=$CACHE/${1##*/}
    # Some sha256sum say what they could not read although asked to be quiet.
    if ! echo "$2  $file" | sha256sum -c --status >/dev/null 2>&1; then
        mkdir -p "$CACHE"
        # A connection that the server drops is no fault of what is tested.
        curl -fsSL --proto '=https' --retry 5 --retry-all-errors -o "$file" \
            "https://downloads.openwrt.org/releases/$1"
        echo "$2  $file" | sha256sum -c --status >/dev/null 2>&1 || { echo "$1: not the pinned file" >&2; return 1; }
    fi
    echo "$file"
}

image() {
    case $1 in
        24.10.8) fetch 24.10.8/targets/x86/64/openwrt-24.10.8-x86-64-generic-ext4-combined.img.gz \
            23872c64fdb66d0765e0d17f71453a66e7a91e9ecb10606d5f738e6d166e14ae ;;
        25.12.7) fetch 25.12.7/targets/x86/64/openwrt-25.12.7-x86-64-generic-ext4-combined.img.gz \
            968ef1e1c9aaa312048a13f175c9fe98de758b304fffa08cb9e61e182fca4821 ;;
    esac
}

# The ports of this host for a machine: ssh and the page reach it on its LAN, the VPN on its
# uplink.
port() { case $1 in 24.10.8) echo 22410 ;; 25.12.7) echo 22512 ;; esac; }
web_port() { echo $(($(port "$1") + 1000)); }
vpn_port() { echo $(($(port "$1") + 2000)); }
# The page's port asked from the uplink's side, where the router must not answer.
outside_port() { echo $(($(port "$1") + 3000)); }

# on VERSION COMMAND...: a command on the machine of that version.
on() {
    local v=$1
    shift
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o ConnectTimeout=5 -p "$(port "$v")" root@127.0.0.1 "$@"
}

# to VERSION FILE PATH: a file onto the machine; dropbear has no sftp.
to() { on "$1" "cat >'$3' && chmod +x '$3'" <"$2"; }

answers() {
    local i
    for i in $(seq 60); do
        on "$1" true 2>/dev/null && return 0
        sleep 3
    done
    echo "$1: the machine does not answer (tried $i times)" >&2
    return 1
}

# boot VERSION DIR: a new machine from the released image.
boot() {
    local v=$1 dir=$2 gz
    gz=$(image "$v") || return
    # The image has a few bytes behind the gzip stream, which gzip calls a warning.
    gzip -dc "$gz" >"$dir/$v.img" 2>/dev/null || [ $? = 2 ] || return
    # The first network card is the router's LAN (192.168.1.1), the second its uplink, where
    # this host is 10.0.2.2. Every frame of the uplink is written to $v.pcap.
    local lan="user,id=lan,net=192.168.1.0/24,host=192.168.1.2,restrict=on"
    lan+=",hostfwd=tcp:127.0.0.1:$(port "$v")-192.168.1.1:22"
    lan+=",hostfwd=tcp:127.0.0.1:$(web_port "$v")-192.168.1.1:8080"
    qemu-system-x86_64 -machine accel=kvm:tcg -m 512 -smp 1 -display none -daemonize \
        -pidfile "$dir/$v.pid" -serial "file:$dir/$v.serial" \
        -drive "file=$dir/$v.img,format=raw,if=virtio" \
        -netdev "$lan" -device virtio-net-pci,netdev=lan \
        -netdev "user,id=wan,hostfwd=udp:127.0.0.1:$(vpn_port "$v")-:51820,hostfwd=tcp:127.0.0.1:$(outside_port "$v")-:8080" \
        -device virtio-net-pci,netdev=wan \
        -object "filter-dump,id=uplink,netdev=wan,file=$dir/$v.pcap" || return
    answers "$v" || return
    # The uplink takes its address a moment after the LAN answers.
    local i
    for i in $(seq 60); do
        on "$v" "nslookup downloads.openwrt.org >/dev/null 2>&1" && return 0
        sleep 1
    done
    echo "$v: the machine reaches nothing by its uplink" >&2
    return 1
}

# halt DIR: only the machines started here.
halt() {
    local pid
    for pid in "$1"/*.pid; do
        [ -f "$pid" ] && kill "$(cat "$pid")" 2>/dev/null
        rm -f "$pid"
    done
    return 0
}
