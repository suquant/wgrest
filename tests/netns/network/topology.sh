# Shared by the network tests. Source it first, from a script that is run as a program.
# Builds the drive (the ignored test that runs this package's calls), then isolates as lib.sh does.
#
#             up: the uplink's router, the internet, a LAN host and a public neighbour
#   d2 -wg0-  server  -up0-  up
#   d3 -wg0-          -wgx7101- x1   a provider's WireGuard server
#   d4 -wg0-          -fvpn0- x2     the ForestVPN exit, and app devices behind it
# shellcheck shell=bash
set -euo pipefail
NETNS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

if [ -z "${WGREST_DRIVE:-}" ]; then
    built=$(cargo test --locked --workspace --features wgrest-core/openapi --no-run \
        --message-format=json --manifest-path "$NETNS_DIR/../../Cargo.toml")
    WGREST_DRIVE=$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "wgrest_host"
        and .profile.test and .executable) | .executable' <<<"$built" | head -n1)
    [ -x "$WGREST_DRIVE" ] || { echo "no drive was built" >&2; exit 1; }
    export WGREST_DRIVE
fi

. "$NETNS_DIR/lib.sh"
# (`wg` is confined by AppArmor on some systems: it opens no file of ours, so keys go through a pipe.)
# The links that /sys shows are those of this namespace.
mount -t sysfs sysfs /sys

SCENE=
# drive COMMAND...: run this package's call on the state in $SCENE; its lines, without the harness's.
drive() {
    local out
    out=$(WGREST_SCENE=$SCENE WGREST_CMD="$*" "$WGREST_DRIVE" --ignored --exact \
        net::tests::drive::drive --nocapture 2>&1) || fail "drive $*: $out"
    sed -n 's/^.*OUT //p' <<<"$out"
}

# serve NS ADDRESS:53: a resolver there that answers everything.
serve() {
    WGREST_CMD="serve $2" ip netns exec "$1" "$WGREST_DRIVE" --ignored --exact \
        net::tests::drive::drive >"$T/serve-$1-${2//[^0-9a-z]/_}.log" 2>&1 &
}

# listen PORT: the server takes connections there, in both families.
listen() {
    WGREST_CMD="listen [::]:$1" "$WGREST_DRIVE" --ignored --exact net::tests::drive::drive >"$T/listen-$1.log" 2>&1 &
}

# connects NS ADDRESS PORT
connects() { ip netns exec "$1" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; }

# box NAME: a container behind a bridge of this server.
box() {
    netns "$1"
    ip link add docker0 type bridge
    ip link set docker0 up
    ip link add in0 type veth peer name p0 netns "$1"
    ip link set in0 master docker0 up
    ip -n "$1" link set p0 up
    address 172.17.0.1/16 docker0
    address fd17::1/64 docker0
    address 172.17.0.2/16 p0 "$1"
    address fd17::2/64 p0 "$1"
    ip -n "$1" route add default via 172.17.0.1
    ip -n "$1" -6 route add default via fd17::1
}

# watch NS: note the sources of the pings and the destinations of the questions that arrive.
watch() {
    ip netns exec "$1" nft -f - <<'NFT'
table inet seen {
  set from4 { type ipv4_addr; flags dynamic; }; set from6 { type ipv6_addr; flags dynamic; }
  set asked { type ipv4_addr; flags dynamic; }
  chain in { type filter hook prerouting priority -300; policy accept;
    icmp type echo-request add @from4 { ip saddr }
    icmpv6 type echo-request add @from6 { ip6 saddr }
    meta nfproto ipv4 udp dport 53 add @asked { ip daddr }
  }
}
NFT
}

# seen NS SET: what arrived there since `forget`, sorted, on one line.
seen() {
    ip netns exec "$1" nft -j list set inet seen "$2" |
        jq -r '[.nftables[].set.elem // [] | .[]] | sort | join(" ")'
}

forget() {
    local ns set
    for ns in up x1 x2; do
        for set in from4 from6 asked; do
            ip netns exec "$ns" nft flush set inet seen "$set"
        done
    done
}

# at NS: where an echo request arrived, as "up=SOURCE x1=SOURCE x2=SOURCE" with the empty left out.
arrivals() {
    local ns found out=
    for ns in up x1 x2; do
        found="$(seen "$ns" from4)$(seen "$ns" from6)"
        [ -z "$found" ] || out+="$ns=$found "
    done
    echo "${out% }"
}

# send FROM_NS [-I SOURCE] ADDRESS: one ping; then `arrivals` says where it came.
send() {
    local ns=$1
    shift
    forget
    ip netns exec "$ns" ping -c1 -W1 "$@" >/dev/null 2>&1
}

# pass NAME EXPECTED_ARRIVAL_PATTERN NS [-I SOURCE] ADDRESS: answered, and arrived there only.
pass() {
    local name=$1 want=$2 got
    shift 2
    send "$@" || { send "$@" || fail "$name: no answer ($(arrivals))"; }
    got=$(arrivals)
    # shellcheck disable=SC2254
    case $got in $want) echo "ok   $name: $got" ;; *) fail "$name: arrived '$got', not '$want'" ;; esac
}

# blocked NAME NS [-I SOURCE] ADDRESS: no answer, and it arrived nowhere.
blocked() {
    local name=$1 got
    shift
    ! send "$@" || fail "$name: answered"
    got=$(arrivals)
    [ -z "$got" ] || fail "$name: arrived $got"
    echo "ok   $name: blocked"
}

address() {
    local nodad=
    [[ $1 != *:* ]] || nodad=nodad
    ip ${3:+-n $3} addr add "$1" dev "$2" $nodad
}

# No wait for duplicate address detection: a link-local address that is still tentative cannot
# ask for a neighbour.
quick() { sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0; }
machine() {
    netns "$1"
    ip netns exec "$1" bash -c "$(declare -f quick); quick"
}

topology() {
    umask 077
    local n
    quick
    machine up
    link up0 up
    for n in 192.168.1.2/24 203.0.113.2/24 2001:db8:1::2/64; do address "$n" up0; done
    for n in 192.168.1.1/24 192.168.1.50/24 203.0.113.50/24 2001:db8:1::1/64; do address "$n" p0 up; done
    for n in 8.8.8.8/32 9.9.9.9/32 169.254.169.254/32 2001:db8::8/128 fd00:ec2::254/128 1.1.1.1/32 2001:db8::1111/128; do address "$n" lo up; done
    ip route add default via 192.168.1.1
    ip -6 route add default via 2001:db8:1::1
    ip route add 169.254.0.0/16 via 192.168.1.1
    ip -6 route add fd00:ec2::254/128 via 2001:db8:1::1
    ip -n up route add 10.86.12.0/24 via 192.168.1.2
    ip -n up route add 100.80.0.0/12 via 192.168.1.2
    ip -n up route add 192.168.50.0/24 via 192.168.1.2
    ip -n up -6 route add fd4c:91e2:77a0::/64 via 2001:db8:1::2
    ip -n up -6 route add fd32:8e7a:a6e0::/48 via 2001:db8:1::2
    watch up

    # The provider's server, behind a real tunnel.
    machine x1
    link wire1 x1
    address 10.201.1.1/24 wire1
    address 10.201.1.2/24 p0 x1
    wg genkey >"$T/exit.key"
    wg genkey >"$T/ours.key"
    ip -n x1 link add wg1 type wireguard
    local ours
    ours=$(wg pubkey <"$T/ours.key")
    cat "$T/exit.key" |
        ip netns exec x1 wg set wg1 listen-port 51820 private-key /dev/stdin \
        peer "$ours" allowed-ips 10.64.99.2/32,fc00:bbbb::2/128
    ip -n x1 link set wg1 up
    for n in 10.64.0.1/32 8.8.8.8/32 198.51.100.1/32 2001:db8::8/128; do address "$n" lo x1; done
    ip -n x1 route add 10.64.99.2/32 dev wg1
    ip -n x1 -6 route add fc00:bbbb::2/128 dev wg1
    watch x1
    exit_up

    machine x2
    fake_fvpn0 x2
    address fd6f:58bc:68f8::7/128 fvpn0
    address fd32:8e7a:a6e0::9/128 fvpn0
    for n in 100.99.1.1/32 fd32:8e7a:a6e0::5/128 fd99::1/128; do address "$n" p0 x2; done
    for n in 8.8.8.8/32 100.64.0.53/32; do address "$n" lo x2; done
    # On the wire itself, so that it answers for it: `fvpn0` here is a veth, which asks first.
    address 2001:db8::8/128 p0 x2
    ip -n x2 -6 route add fd6f:58bc:68f8::7/128 dev p0
    ip -n x2 -6 route add fd32:8e7a:a6e0::9/128 dev p0
    ip -n x2 -6 route add default via fd6f:58bc:68f8::7 dev p0 onlink
    ip -6 route add fd32:8e7a:a6e0::/48 dev fvpn0
    ip route add 100.99.1.1/32 dev fvpn0
    ip -6 route add fd99::1/128 dev fvpn0
    # The real `fvpn0` is a tunnel and asks nobody for a neighbour. This one is a veth, and our
    # table drops whatever starts on an exit, the questions for neighbours too.
    local here there
    here=$(cat /sys/class/net/fvpn0/address)
    there=$(ip -n x2 -j link show p0 | jq -r '.[0].address')
    for n in 2001:db8::8 fd32:8e7a:a6e0::5 fd99::1; do
        ip -6 neigh replace "$n" lladdr "$there" dev fvpn0 nud permanent
    done
    for n in fd6f:58bc:68f8::7 fd32:8e7a:a6e0::9; do
        ip -n x2 -6 neigh replace "$n" lladdr "$here" dev p0 nud permanent
    done
    watch x2

    for n in 2 3 4; do
        machine "d$n"
        link "w$n" "d$n"
        address "10.200.$n.1/24" "w$n"
        address "10.200.$n.2/24" p0 "d$n"
        wg genkey >"$T/d$n.key"
    done
}

# The server's interface to the provider, as the engine would configure it.
exit_up() {
    ip link add wgx7101 type wireguard
    local theirs
    theirs=$(wg pubkey <"$T/exit.key")
    cat "$T/ours.key" |
        wg set wgx7101 private-key /dev/stdin peer "$theirs" \
        endpoint 10.201.1.2:51820 allowed-ips 0.0.0.0/0,::/0
}

# wg0's key and devices, as the engine would set them.
engine() {
    local n
    cat "$T/server.key" |
        wg set wg0 listen-port 51820 private-key /dev/stdin
    for n in 2 3 4; do
        wg set wg0 peer "$(wg pubkey <"$T/d$n.key")" allowed-ips "10.86.12.$n/32,fd4c:91e2:77a0::$n/128"
    done
}

# After `drive up` made wg0: the engine's part, and the stock clients.
devices() {
    local n server
    wg genkey >"$T/server.key"
    server=$(wg pubkey <"$T/server.key")
    engine
    for n in 2 3 4; do
        ip -n "d$n" link add wg1 type wireguard
        cat "$T/d$n.key" |
            ip netns exec "d$n" wg set wg1 private-key /dev/stdin peer "$server" \
            endpoint "10.200.$n.1:51820" allowed-ips 0.0.0.0/0,::/0
        address "10.86.12.$n/24" wg1 "d$n"
        address "fd4c:91e2:77a0::$n/64" wg1 "d$n"
        ip -n "d$n" link set wg1 up
        ip -n "d$n" route add default dev wg1
        ip -n "d$n" -6 route add default dev wg1
    done
}

# The worked example: .2 Direct, .3 through the provider's file, .4 through ForestVPN.
NET='net wg0 10.86.12.1/24 fd4c:91e2:77a0::1/64 51820'
EXITS='exit 7101 provider 10.64.0.1 10.64.99.2/32 fc00:bbbb::2/128
exit forestvpn
dns 9.9.9.9'
EXAMPLE="$NET
dev 2 direct
dev 3 7101
dev 4 forestvpn
$EXITS"
