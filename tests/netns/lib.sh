# Shared by the namespace tests. Source it first, from a script that is run as a program:
#   . "$(dirname "$0")/lib.sh"
# The script then runs as root in its own mount, network and process namespaces. Its network is
# "the server"; nothing it does is seen outside, and nothing is left behind.
# shellcheck shell=bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

fail() {
    echo "FAIL: $*" >&2
    [ -z "${LOG:-}" ] || [ ! -f "$LOG" ] || tail -n 30 "$LOG" >&2
    exit 1
}

[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || fail "needs Linux and root"

if [ -z "${WGREST_ISOLATED:-}" ]; then
    # Built here, where there is a network to fetch from.
    if [ -z "${WGREST_BIN:-}" ]; then
        cargo build --locked --manifest-path "$ROOT/Cargo.toml" -p wgrest
        WGREST_BIN=${CARGO_TARGET_DIR:-$ROOT/target}/debug/wgrest
    fi
    export WGREST_BIN
    # The mounts below need a folder to stand on. One that is not there is made in the real
    # file system, so it is taken away again, if it is still empty.
    made=()
    for dir in /etc/wireguard /etc/wgrest /var/lib/wgrest; do
        [ -e "$dir" ] || made+=("$dir")
    done
    status=0
    WGREST_ISOLATED=1 unshare --mount --net --pid --fork --mount-proc --kill-child "$0" "$@" || status=$?
    [ ${#made[@]} = 0 ] || rmdir "${made[@]}" 2>/dev/null || true
    exit "$status"
fi

# Private copies of every place wgrest writes to.
mount -t tmpfs tmpfs /run
for dir in /etc/wireguard /etc/wgrest /var/lib/wgrest; do
    mkdir -p "$dir"
    mount -t tmpfs tmpfs "$dir"
done
T=/run/test # a script's own files
mkdir -p "$T"
if ! id wgrest >/dev/null 2>&1; then
    cp /etc/passwd /etc/group "$T/"
    number=900 # one that no user and no group here has
    while getent passwd "$number" >/dev/null || getent group "$number" >/dev/null; do number=$((number + 1)); done
    echo "wgrest:x:$number:$number::/nonexistent:/usr/sbin/nologin" >>"$T/passwd"
    echo "wgrest:x:$number:" >>"$T/group"
    mount --bind "$T/passwd" /etc/passwd
    mount --bind "$T/group" /etc/group
fi
ip link set lo up

# What a script started is asked to end, and waited for, so that a coverage build writes its counts.
# (Whatever stays is killed with the namespace.)
ended() {
    kill $(jobs -p) 2>/dev/null || true
    wait || true
}
trap ended EXIT

# netns NAME: another machine.
netns() {
    ip netns add "$1"
    ip -n "$1" link set lo up
}

# link IF NS: a wire from here (IF) to that machine (p0), both up.
link() {
    ip link add "$1" type veth peer name p0 netns "$2"
    ip link set "$1" up
    ip -n "$2" link set p0 up
}

# COMMAND | has PATTERN: like grep -q, which must not stand behind a pipe here: it goes at the first
# match, the command may then die of the closed pipe, and with pipefail what is there is "not there".
has() {
    local all
    all=$(cat)
    [ -n "$all" ] && grep -q "$@" <<<"$all"
}

# wait_for SECONDS COMMAND...: until it succeeds.
wait_for() {
    local end=$((SECONDS + $1))
    shift
    until "$@"; do
        [ "$SECONDS" -lt "$end" ] || fail "not in time: $*"
        sleep 0.1
    done
}

# wg_client NS FILE: a stock WireGuard interface wg1 from a device's file, key filled in: its
# keys, peers, addresses and MTU. Routes are the caller's; DNS is left alone.
wg_client() {
    ip link add wg1 type wireguard
    ip link set wg1 netns "$1"
    sed -E '/^(Address|DNS|MTU) *=/d' "$2" | ip netns exec "$1" wg setconf wg1 /dev/stdin
    local address
    for address in $(sed -n 's/^Address *= *//p' "$2" | tr ',' ' '); do
        ip -n "$1" addr add "$address" dev wg1 nodad
    done
    ip -n "$1" link set wg1 mtu "$(sed -n 's/^MTU *= *//p' "$2" | grep . || echo 1420)" up
}

# fake_fvpn0 NS: fvpn0 here as `fv` would leave it, the device network's address first and the
# exit session's second; in NS an app device (100.80.1.5) and what the exit reaches (9.9.9.9).
fake_fvpn0() {
    link fvpn0 "$1"
    ip addr add 100.80.0.9/32 dev fvpn0
    ip addr add 100.64.9.7/32 dev fvpn0
    ip -n "$1" addr add 100.80.1.5/32 dev p0
    ip -n "$1" addr add 9.9.9.9/32 dev lo
    ip -n "$1" route add 100.80.0.9/32 dev p0
    ip -n "$1" route add 100.64.9.7/32 dev p0
    ip -n "$1" route add default via 100.80.0.9 dev p0 src 100.80.1.5
    ip route add 100.80.0.0/12 dev fvpn0 src 100.80.0.9
}
