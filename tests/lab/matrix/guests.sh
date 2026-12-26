# The guests of matrix.sh: official cloud images pinned by their published sums, machines inside
# a network namespace of their own, the release they install and the internet beside them.
# Nothing of the host's network, firewall or clock is touched. Sourced.
# shellcheck shell=bash

CACHE=${WGREST_MATRIX_CACHE:-$HOME/.cache/wgrest-matrix}
NS=wgm
GW=198.51.100.1
SITE=203.0.113.80
SITE6=2001:db8:80::80
# Where only a device goes: what the server sends there comes from a device.
ONLY=203.0.113.81
ONLY6=2001:db8:80::81

declare -A IMAGE=(
    [debian13]="https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2 95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42"
    [ubuntu2404]="https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2"
    [fedora45]="https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2 50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0"
    [ubuntu2404arm]="https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-arm64.img ea34206e23c020547e9545654f3ac9369bfd6e02b5d29e0686b143a14cbe73a7"
)
# Guests and the last part of their addresses.
declare -A HOST=([srv]=10 [dev]=20 [idle]=30 [arm]=40)

image() {
    local url sum file tool=sha256sum
    read -r url sum <<<"${IMAGE[$1]}"
    [ ${#sum} = 64 ] || tool=sha512sum
    file=$CACHE/${url##*/}
    if [ ! -f "$file" ]; then
        mkdir -p "$CACHE"
        curl -fsSL --proto '=https' -o "$file.part" "$url"
        echo "$sum  $file.part" | "$tool" -c --status || fail "$1: not the pinned image"
        mv "$file.part" "$file"
    fi
    echo "$file"
}

netns() { ip netns exec "$NS" "$@"; }

# daemon NAME COMMAND...: started in the namespace, its PID in a file of the work folder.
daemon() {
    local name=$1
    shift
    setsid nohup ip netns exec "$NS" "$@" >"$W/$name.log" 2>&1 </dev/null &
    echo $! >"$W/$name.pid"
}

net_up() {
    local resolver a n
    ip netns add "$NS"
    netns ip link set lo up
    netns ip link add br0 type bridge
    netns ip addr add "$GW/24" dev br0
    netns ip -6 addr add 2001:db8:77::1/64 dev br0 nodad
    netns ip link set br0 up
    netns ip link add site type dummy
    netns ip link set site up
    for a in "$SITE" "$ONLY"; do netns ip addr add "$a/32" dev site; done
    for a in "$SITE6" "$ONLY6"; do netns ip -6 addr add "$a/128" dev site nodad; done
    netns sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    # pasta carries what the guests ask of the real internet, without a change on this host.
    # A copy, because a distribution's AppArmor profile for pasta does not let it into a
    # namespace that has a name.
    cp "$(command -v pasta)" "$W/pasta"
    setsid "$W/pasta" --foreground --config-net -4 --runas 0 -t none -u none -T none -U none --netns "/run/netns/$NS" >"$W/pasta.log" 2>&1 </dev/null &
    echo $! >"$W/pasta.pid"
    wait_for 10 netns ip route get 1.1.1.1 >/dev/null
    netns nft -f - <<NFT
table ip m {
    chain out { type nat hook postrouting priority srcnat; oifname != "br0" oifname != "lo" masquerade; }
    chain fw { type filter hook forward priority 0; udp dport 123 drop; }
}
NFT
    resolver=$(awk '$1 == "nameserver" && $2 !~ /^127/ && $2 !~ /:/ { print $2; exit }' \
        /run/systemd/resolve/resolv.conf /etc/resolv.conf 2>/dev/null)
    local hosts=()
    for n in "${HOST[@]}"; do hosts+=("--dhcp-host=52:54:00:77:00:$n,198.51.100.$n"); done
    daemon dnsmasq dnsmasq --keep-in-foreground --conf-file=/dev/null --user=root --interface=br0 \
        --bind-interfaces --no-resolv --server="${resolver:-1.1.1.1}" --dhcp-authoritative \
        --dhcp-leasefile="$W/leases" --dhcp-range=198.51.100.100,198.51.100.200,12h \
        --dhcp-range=2001:db8:77::,ra-only --enable-ra "${hosts[@]}"
    daemon site python3 -c '
import http.server, socket
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        s.send_response(200); s.end_headers()
        s.wfile.write((s.client_address[0].removeprefix("::ffff:") + "\n").encode())
class S(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
    def server_bind(s):
        s.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); super().server_bind()
S(("::", 80), H).serve_forever()'
    daemon release python3 -m http.server 8000 --bind "$GW" -d "$W/release"
}

# Only what was started here, by the PIDs that were written down.
net_down() {
    local f
    for f in "$W"/*.pid "$W"/*.qemu; do
        [ -f "$f" ] || continue
        kill -9 "$(cat "$f")" 2>/dev/null || true
        rm -f "$f"
    done
    ip netns del "$NS" 2>/dev/null || true
}

# --- machines ------------------------------------------------------------------------------

# make_guest NAME BASE [PACKAGES] [MEMORY]: a new disk on BASE (an image's name or a disk).
make_guest() {
    local name=$1 base=$2 packages=${3:-} memory=${4:-768}
    stop_guest "$name"
    [ -f "$base" ] || base=$(image "$base")
    rm -f "$W/$name.qcow2"
    qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$W/$name.qcow2" 12G
    cat >"$W/$name.user" <<YAML
#cloud-config
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys: ["$(cat "$W/key.pub")"]
YAML
    [ -z "$packages" ] || printf 'package_update: true\npackages: [%s]\n' "$packages" >>"$W/$name.user"
    printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$name" "$RANDOM" "$name" >"$W/$name.meta"
    cloud-localds "$W/$name.seed" "$W/$name.user" "$W/$name.meta"
    echo "$memory" >"$W/$name.memory"
    ip -n "$NS" link show "t-$name" >/dev/null 2>&1 || {
        netns ip tuntap add dev "t-$name" mode tap
        netns ip link set "t-$name" master br0 up
    }
}

# start_guest NAME [RTC]: powers it on; RTC is the date its clock starts with.
start_guest() {
    local name=$1 memory n=${HOST[$1]} rtc=() machine
    memory=$(cat "$W/$name.memory")
    [ -z "${2:-}" ] || rtc=(-rtc "base=$2")
    if [ "$name" = arm ]; then
        machine=(qemu-system-aarch64 -machine virt -cpu cortex-a72 -accel tcg,thread=multi
            -bios /usr/share/AAVMF/AAVMF_CODE.no-secboot.fd)
    else
        machine=(qemu-system-x86_64 -machine accel=kvm -cpu host)
    fi
    netns "${machine[@]}" -smp 2 -m "$memory" -display none -daemonize \
        -pidfile "$W/$name.qemu" -serial "file:$W/$name.serial" "${rtc[@]}" \
        -drive "file=$W/$name.qcow2,if=virtio" -drive "file=$W/$name.seed,format=raw,if=virtio,readonly=on" \
        -netdev "tap,id=n0,ifname=t-$name,script=no,downscript=no" \
        -device "virtio-net-pci,netdev=n0,mac=52:54:00:77:00:$n"
}

# A zombie with threads still ending holds the lock of its disk.
gone_pid() {
    [ ! -d "/proc/$1" ] || { grep -q '^State:.*Z' "/proc/$1/status" 2>/dev/null && [ "$(ls "/proc/$1/task" | wc -l)" -le 1 ]; }
}

# stop_guest NAME: the power is cut.
stop_guest() {
    [ -f "$W/$1.qemu" ] || return 0
    local pid
    pid=$(cat "$W/$1.qemu")
    kill -9 "$pid" 2>/dev/null || true
    wait_for 30 gone_pid "$pid"
    rm -f "$W/$1.qemu"
}

# shut_down NAME: in order, so that its disk can carry others.
shut_down() {
    local pid
    pid=$(cat "$W/$1.qemu")
    on "root@$1" 'systemctl poweroff' || true
    wait_for 300 gone_pid "$pid"
    rm -f "$W/$1.qemu"
}

answers() { on "root@$1" true 2>/dev/null; }

# up NAME [SECONDS]: started and through its first boot.
up() {
    start_guest "$1"
    wait_for "${2:-300}" answers "$1"
    # The image's own new host keys are not on its disk yet: a power cut now would leave them empty,
    # and no row gets in by ssh any more.
    on "root@$1" 'cloud-init status --wait >/dev/null || [ $? = 2 ]; r=$?; sync; exit $r'
}

ssh_setup() {
    local name
    ssh-keygen -q -t ed25519 -N '' -f "$W/key"
    for name in "${!HOST[@]}"; do
        printf 'Host %s\n HostName 198.51.100.%s\n' "$name" "${HOST[$name]}"
    done >"$W/ssh_config"
    cat >>"$W/ssh_config" <<CFG
Host *
 User root
 IdentityFile $W/key
 ProxyCommand ip netns exec $NS nc %h %p
 StrictHostKeyChecking no
 UserKnownHostsFile /dev/null
 LogLevel ERROR
 ServerAliveInterval 5
 ServerAliveCountMax 6
CFG
    SSH="ssh -F $W/ssh_config"
}

# --- the release under test ------------------------------------------------------------------

# The program built from a copy of the tree that holds keys made for this run: 3.0.0, a later
# good 3.0.1 and a 3.0.2 that reads the state and whose service then never says that it is ready.
release_up() {
    local version key
    COPY=$TARGET/matrix-tree
    mkdir -p "$W/bin" "$W/release/good" "$W/release/broken" "$W/keys"
    for key in now next; do openssl genpkey -algorithm ed25519 -out "$W/keys/$key.pem" 2>/dev/null; done
    rm -rf "$COPY"
    mkdir -p "$COPY"
    tar -C "$ROOT" --exclude=./target --exclude=./ui/node_modules --exclude=./ui/.next --exclude=./dist -cf - . |
        tar -C "$COPY" -xf -
    openssl pkey -in "$W/keys/now.pem" -pubout -out "$COPY/packaging/release/present.pub"
    openssl pkey -in "$W/keys/next.pem" -pubout -out "$COPY/packaging/release/next.pub"
    for version in 3.0.1 3.0.0; do
        build "$version" x86_64
    done
    printf '#!/bin/sh\n[ "$1" != check-state ] || exec /usr/local/lib/wgrest/bin/wgrest check-state\n[ "$1" != keep ] || exec sleep 600\nexit 1\n' >"$W/bin/3.0.2-x86_64"
    release "$W/release" 3.0.0 x86_64
    release "$W/release/good" 3.0.1 x86_64
    release "$W/release/broken" 3.0.2 x86_64
    sed -e "s|^RELEASE=.*|RELEASE=http://$GW:8000|" -e "s|^PROTOCOLS=.*|PROTOCOLS='=http'|" \
        -e "s|@KEY_NOW@|$(public now)|" -e "s|@KEY_NEXT@|$(public next)|" \
        "$ROOT/packaging/install.sh" >"$W/release/install.sh"
    LINE="curl -fsSL http://$GW:8000/install.sh | sh"
}
public() { openssl pkey -in "$W/keys/$1.pem" -pubout -outform DER | tail -c 32 | base64; }

# build VERSION ARCH
build() {
    local triple=$2-unknown-linux-musl env=()
    if [ "$2" = aarch64 ]; then
        command -v aarch64-linux-gnu-gcc >/dev/null || fail "no aarch64-linux-gnu-gcc to build with"
        env=(CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar
            CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld)
    fi
    sed -i "s/^version = \"[0-9.]*\"$/version = \"$1\"/" "$COPY/Cargo.toml"
    (cd "$COPY" && env "${env[@]}" CARGO_TARGET_DIR="$TARGET/matrix" cargo build --release -q -p wgrest --target "$triple")
    cp "$TARGET/matrix/$triple/release/wgrest" "$W/bin/$1-$2"
}

# release FOLDER VERSION ARCH: the archive, its list and the signature, as a release has them.
release() {
    local folder=$1 version=$2 arch=$3 name major minor patch
    name=wgrest-$version-linux-$arch
    IFS=. read -r major minor patch <<<"$version"
    mkdir -p "$folder/$name/systemd"
    install -m 0755 "$W/bin/$version-$arch" "$folder/$name/wgrest"
    cp "$ROOT"/packaging/systemd/* "$folder/$name/systemd/"
    tar -czf "$folder/$name.tar.gz" -C "$folder" "$name"
    rm -rf "${folder:?}/$name"
    cat >"$folder/release.json" <<JSON
{
  "seq": $((major * 1000000 + minor * 1000 + patch)),
  "version": "$version",
  "packages": {
    "$arch": {"tar": {"current": {"version": "$version",
      "size": $(stat -c %s "$folder/$name.tar.gz"),
      "files": {"$name.tar.gz": "$(sha256sum "$folder/$name.tar.gz" | cut -d' ' -f1)"}}}}
  },
  "files": {}
}
JSON
    openssl pkeyutl -sign -inkey "$W/keys/now.pem" -rawin -in "$folder/release.json" -out "$folder/signature"
    printf '{"sig": "%s"}\n' "$(base64 -w0 "$folder/signature")" >"$folder/release.json.sig"
    rm "$folder/signature"
}
