#!/usr/bin/env bash
# Each fault of the check, planted alone, gives its own words and no other; a whole server gives
# none. (A kernel without WireGuard and a clock that is not set cannot be planted here: they are
# unit tests of the check.)
. "$(dirname "$0")/network/topology.sh"

topology
SCENE=$EXAMPLE
drive up
devices
serve up 9.9.9.9:53
serve x1 10.64.0.1:53
serve x2 100.64.0.53:53
sleep 0.5

# A packet from a device, so that the port has seen one.
packet() { ip netns exec d2 ping -c1 -W2 8.8.8.8 >/dev/null 2>&1 || true; }
# The codes of every step that is not fine, one per line, "-" for none.
found() {
    drive check "$@" | jq -r 'select(.result == "broken" or .result == "warn") | .code' |
        sort -u | tr '\n' ' ' | sed 's/ $//'
}
says() {
    local name=$1 want=$2 got
    shift 2
    got=$(found "$@")
    [ "$got" = "$want" ] || fail "$name: said '$got', not '$want': $(drive check "$@")"
    echo "ok   $name: ${got:-nothing}"
}
whole() {
    drive up
    packet
}

packet
says "a whole server" ""
says "a whole server, for one device" "" 3
nft delete table inet wgrest
drive up
says "a table loaded anew, whose counts start again" ""

ip link set wg0 down
says "the engine stopped" engine_stopped
drive check | has '"not_reached"' || fail "what is behind a broken step is not marked"
ip link set wg0 up
whole

ip link set wg0 down
ip link set wg0 name wg9
WGREST_CMD="serve 0.0.0.0:51820" "$WGREST_DRIVE" --ignored --exact net::tests::drive::drive >/dev/null 2>&1 &
holder=$!
sleep 0.5
says "another program has the port" port_taken
kill "$holder"
wait "$holder" || true
ip link set wg9 name wg0
ip link set wg0 up
wg set wg0 listen-port 51999
WGREST_CMD="serve 0.0.0.0:51820" "$WGREST_DRIVE" --ignored --exact net::tests::drive::drive >/dev/null 2>&1 &
holder=$!
sleep 0.5
says "another program has the port of a network that is up" port_taken
kill "$holder"
wait "$holder" || true
wg set wg0 listen-port 51820
whole

# Devices that were never here: no packet and no handshake.
for n in 2 3 4; do
    ip -n "d$n" link del wg1
    wg set wg0 peer "$(wg pubkey <"$T/d$n.key")" remove
done
nft delete table inet wgrest
drive up
says "no packet has arrived" no_packets
ip addr del 192.168.1.2/24 dev up0
address 100.70.0.2/24 up0
address 100.70.0.1/24 p0 up
ip route replace default via 100.70.0.1
says "a shared address of the provider" no_public_address
ip addr del 100.70.0.2/24 dev up0
address 192.168.1.2/24 up0
ip route replace default via 192.168.1.1
ip route replace 169.254.0.0/16 via 192.168.1.1
# A packet that is counted and then dropped by somebody's table for incoming packets.
nft -f - <<'NFT'
table inet mine { chain in { type filter hook input priority 0; policy drop; iifname "lo" accept; ct state established accept; }; }
NFT
devices
packet
says "another table drops what comes in" dropped_by
scene=$SCENE SCENE=
says "another table drops what comes in, and there is no network yet" dropped_by
SCENE=$scene
nft add rule inet mine in udp dport 51820 accept
sleep 5 # after which a client tries again
whole
says "another table lets our port in" ""
nft delete table inet mine

sysctl -qw net.ipv4.ip_forward=0
says "forwarding off" forwarding_off
drive fix forwarding
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "forwarding was not repaired"
says "forwarding repaired" ""

iptables -N DOCKER-USER
iptables -A FORWARD -j DOCKER-USER
says "Docker found forwarding on and drops nothing" ""
iptables -P FORWARD DROP
says "Docker is in the way" dropped_by
iptables -P FORWARD ACCEPT
iptables -D FORWARD -j DOCKER-USER
iptables -X DOCKER-USER

nft flush chain inet wgrest nat
says "the NAT rule is gone" nat_missing
drive fix nat
# The table was loaded anew, and its count with it.
packet
says "the NAT rule repaired" ""
nft flush chain inet wgrest dns
says "the rewrite of the devices' questions is gone" nat_missing
drive fix nat
packet
says "the rewrite repaired" ""

address 10.86.0.5/16 up0
says "the LAN has the network's addresses" address_clash
ip addr del 10.86.0.5/16 dev up0
SCENE=${EXAMPLE/dev 2 direct/dev 2 direct site=192.168.1.0\/24}
says "the LAN has the addresses of a site" address_clash
SCENE=$EXAMPLE
ip route add 10.0.0.0/8 via 192.168.1.1
says "a wide route of the LAN takes nothing from us" ""
ip route del 10.0.0.0/8

ip rule del pref 7001 from 10.86.12.3
says "the rule that leads to an exit is gone" kept_removing
says "the same, for its device" kept_removing 3
says "the same, for a device on another exit" "" 4
drive up
ip -6 rule del pref 7001 from fd4c:91e2:77a0::3
says "the IPv6 rule that leads to an exit is gone" kept_removing 3
drive up
ip route del default
says "the server has no internet" server_offline 2
ip route add default via 192.168.1.1

ip -n x1 link set wg1 down
says "an exit is silent" exit_no_answer
says "an exit is silent, for its device" exit_no_answer 3
says "a device on another exit" "" 4
ip -n x1 link set wg1 up
ip -n x1 route replace 10.64.99.2/32 dev wg1
# Both ends notice the lost session by themselves, within some seconds.
wait_for 30 ip netns exec d3 ping -c1 -W1 8.8.8.8 >/dev/null

SCENE=${EXAMPLE/dev 2 direct/dev 2 direct dns=192.0.2.53}
drive up
packet
says "a resolver that does not answer" dns_no_answer 2
SCENE=${EXAMPLE/dev 3 7101/dev 3 7101 dns=192.0.2.53}
drive up
says "a resolver that does not answer behind an exit that does" dns_no_answer 3
SCENE=${EXAMPLE/dev 3 7101/dev 3 7101 dns=192.168.1.53}
drive up
address 192.168.1.53/24 p0 up
serve up 192.168.1.53:53
sleep 0.5
says "a resolver on the LAN for a device on an exit" "" 3
SCENE=${EXAMPLE/10.64.0.1/-}
drive up
address 9.9.9.9/32 lo x1
serve x1 9.9.9.9:53
sleep 0.5
says "an exit whose file names no resolver" "" 3
SCENE=$EXAMPLE
whole

ip netns exec x1 nft -f - <<'NFT'
table inet small {
  chain in { type filter hook input priority 0; policy accept; icmp type echo-request ip length > 1300 drop; }
}
NFT
says "large packets get lost" large_packets_lost 3
drive check 3 | grep '"large_packets_lost"' | has '"bytes":1300' || fail "the largest size: $(drive check 3)"
ip netns exec x1 nft delete table inet small
says "whole again" ""

# The rules that shut a device out are no fault, and a real one is still named.
SCENE=${EXAMPLE/dev 3 7101/dev 3 7101 paused}
drive up
packet
says "a paused device" ""
says "a paused device, asked about" "" 3
ip rule del pref 7001 from 10.86.12.4
says "a lost rule beside a paused device" kept_removing 4
SCENE=$EXAMPLE
whole

# The check with its own facts, and the events.
got=$(drive run)
! grep -v '"clock"' <<<"$got" | grep -v '"result":"fine"' || fail "the check with its own facts: $got"
echo "ok   the check with its own facts: $(wc -l <<<"$got") lines"
drive wake >"$T/woken" &
woken=$!
sleep 1
nft delete table inet wgrest
wait "$woken"
grep -q 'Ok(Deleted)' "$T/woken" || fail "a deleted table wakes nobody: $(cat "$T/woken")"
echo "ok   a deleted table: $(cat "$T/woken")"
echo PASS
