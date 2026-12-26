#!/usr/bin/env bash
# What a lost lock, a lost exit and a device that should be gone may send: nothing by the uplink.
# Each with a control that sees the leak, so that a silent test cannot pass.
. "$(dirname "$0")/network/topology.sh"

topology
box box
SCENE=$EXAMPLE
drive up
devices
listen 443
listen 22
sleep 0.5
both() { # both NAME FUNCTION NS: IPv4 and IPv6 to the internet
    "$2" "$1" "${@:3}" 8.8.8.8
    "$2" "$1, IPv6" "${@:3}" 2001:db8::8
}
no_rules() { ip rule del protocol 119 2>/dev/null && no_rules || { ip -6 rule del protocol 119 2>/dev/null && no_rules; } || true; }
no_table() { nft delete table inet wgrest; }
# Nothing reached the router, wherever else it went.
contained() {
    local name=$1 ns=$2
    shift 2
    send "$ns" "$@" || true
    [[ $(arrivals) != *up=* ]] || fail "$name: it left by the uplink ($(arrivals))"
    echo "ok   $name: not by the uplink"
}
# Replies may not come back without masquerade; what counts is what reached the router.
leaks() {
    local name=$1 ns=$2
    shift 2
    send "$ns" "$@" || true
    [[ $(arrivals) == *up=* ]] || fail "control, $name: the leak was not seen ($(arrivals))"
    echo "ok   control, $name: $(arrivals)"
}

pass "start: .3 by its exit" "x1=10.64.99.2" d3 8.8.8.8
# A device has no way to it until it has sent something.
pass "start: .2 by the uplink" "up=*" d2 8.8.8.8

# The page and SSH, at the server's address in the tunnel and on the LAN.
SERVER='10.86.12.1 fd4c:91e2:77a0::1 192.168.1.2 2001:db8:1::2'
# Everything a device could reach: the internet, the LAN, another device, the page and SSH.
nothing() { # nothing NAME NS
    both "$1" blocked "$2"
    blocked "$1, the LAN" "$2" 192.168.1.50
    blocked "$1, the LAN, IPv6" "$2" 2001:db8:1::1
    blocked "$1, another device" "$2" 10.86.12.2
    blocked "$1, another device, IPv6" "$2" fd4c:91e2:77a0::2
    local at port
    for at in $SERVER; do
        blocked "$1, the server at $at" "$2" "$at"
        for port in 443 22; do
            ! connects "$2" "$at" "$port" || fail "$1: connected to $at port $port"
        done
    done
    echo "ok   $1: neither the page nor SSH"
}
# What an admitted device reaches.
everything() { # everything NAME NS [SOURCE]
    local from=(${3:+-I "$3"}) at
    for at in 192.168.1.50 10.86.12.2 10.86.12.1; do
        send "$2" "${from[@]}" "$at" || fail "$1: no answer from $at"
    done
    [ -n "${3-}" ] || for at in $SERVER; do
        connects "$2" "$at" 443 && connects "$2" "$at" 22 || fail "$1: no connection to $at"
    done
    echo "ok   $1: the LAN, another device and the server"
}
everything "an admitted device" d3

# Each lock removed alone.
no_rules
both "rules gone, .3" blocked d3
both "rules gone, .4" blocked d4
drive up
no_table
# Without the table nothing is masqueraded, so no answer comes back; the routes still lead to
# the exit, and nothing shows at the router.
sent() { cat "/sys/class/net/$1/statistics/tx_packets"; }
for way in "3 wgx7101" "4 fvpn0"; do
    read -r n interface <<<"$way"
    before=$(sent "$interface")
    both "table gone, .$n" contained "d$n"
    [ "$(sent "$interface")" -gt "$before" ] || fail "table gone, .$n did not take its exit"
done
# What an exit answers then comes to the server itself, which knows nothing of it and says so. By
# the uplink that would name what the device talks to.
ip netns exec up nft add rule inet seen in ip saddr '{ 10.64.99.2, 100.64.9.7 }' counter
ip netns exec up nft add rule inet seen in ip6 saddr '{ fc00:bbbb::2, fd6f:58bc:68f8::7 }' counter
told() { ip netns exec up nft -j list chain inet seen in | jq '[.nftables[].rule.expr[]?.counter.packets // empty] | add'; }
answers() {
    local way
    for way in "x1 8.8.8.8 10.64.99.2" "x2 8.8.8.8 100.64.9.7" "x1 2001:db8::8 fc00:bbbb::2" "x2 2001:db8::8 fd6f:58bc:68f8::7"; do
        read -r ns from to <<<"$way"
        ip netns exec "$ns" python3 -c '
import socket, sys
try: socket.create_connection((sys.argv[2], 9), 1, (sys.argv[1], 0))
except OSError: pass' "$from" "$to"
    done
}
answers
[ "$(told)" = 0 ] || fail "table gone: $(told) packets with an exit's address left by the uplink"
echo "ok   table gone, an exit's late answers: nothing by the uplink"
while ip rule del pref 7002 2>/dev/null; do :; done
while ip -6 rule del pref 7002 2>/dev/null; do :; done
answers
[ "$(told)" -ge 4 ] || fail "control: only $(told) of 4 were seen"
drive up

# A question that began meanwhile is not turned to the exit's resolver afterwards, for as long as the
# device keeps its port. One that runs on the server, for the server, does not get it.
python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 53))
while True: s.recvfrom(100); open(sys.argv[1], "a").write("asked ")' "$T/asked" &
ask() {
    : >"$T/asked"
    ip netns exec d3 python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 5354))
s.sendto(b"question", ("10.86.12.1", 53))'
    sleep 0.3
}
sleep 0.3
# Another's NAT, as with containers, goes on while our table is gone.
others() {
    nft add table inet others
    nft add chain inet others nat '{ type nat hook prerouting priority -100; }'
    nft add rule inet others nat ct state new counter
}
others
no_table
ask
[ -s "$T/asked" ] || fail "control: the server's resolver sees nothing"
drive up
ask
[ ! -s "$T/asked" ] || fail "the server's own resolver was asked for .3"
nft flush chain inet wgrest arrived
ask
[ -s "$T/asked" ] || fail "control: without the guard the server's resolver should be asked"
kill $!
nft delete table inet others
drive up
echo "ok   a question that began while the table was gone: not to the server's own resolver"

# A device that is paused, removed or has another address, while its key stays in the engine.
for change in "dev 3 7101 paused" "" "dev 3 7101 at=30"; do
    SCENE="$NET
dev 2 direct
$change
dev 4 forestvpn
$EXITS"
    drive up
    nothing "'${change:-removed}' with its key still there" d3
    nft flush chain inet wgrest guard
    nft flush chain inet wgrest arrived
    both "'${change:-removed}' without the guard" leaks d3
    send d3 192.168.1.50 || fail "control: without the guard the LAN should answer"
    send d3 10.86.12.2 || fail "control: without the guard another device should answer"
    connects d3 10.86.12.1 22 || fail "control: without the guard SSH should answer"
    drive up
    both "'${change:-removed}', guard put back" blocked d3
done
# A network without any device, the keys still in the engine. The text loads twice.
SCENE="$NET
$EXITS"
drive up
drive nft >"$T/empty.nft"
nft -f "$T/empty.nft" && nft -f "$T/empty.nft" || fail "the text without a device does not load twice"
drive up
nothing "a network without any device" d3
SCENE=$EXAMPLE
drive up

# An adopted device whose file says 0.0.0.0/0 and names no address of its own: by WireGuard's
# rule each address that is nobody else's is its own. Not that of a paused device.
wg set wg0 peer "$(wg pubkey <"$T/d3.key")" allowed-ips 0.0.0.0/0,::/0
SCENE="$NET
dev 2 direct
dev 3 7101 bare site=0.0.0.0/0 site=::/0
dev 4 forestvpn paused
$EXITS"
drive up
everything "an adopted device that names no address" d3
send d3 fd4c:91e2:77a0::2 || fail "an adopted device that names no address, IPv6: no answer"
nothing "paused beside it" d4
engine
SCENE=$EXAMPLE
drive up

# The metadata service, the neighbour with a public address, the LAN host.
blocked "the metadata service" d2 169.254.169.254
blocked "the metadata service, IPv6" d2 fd00:ec2::254
pass "a public neighbour, Direct" "up=*" d2 203.0.113.50
blocked "a public neighbour, a device on an exit" d3 203.0.113.50
pass "a LAN host answers a device on an exit" "up=192.168.1.2" d3 192.168.1.50

# A wide private route does not catch the question to the exit's resolver.
ip route add 10.0.0.0/8 via 192.168.1.1
drive up
pass "the exit's resolver is asked through the exit" "x1=10.64.99.2" d3 10.64.0.1
ip rule del pref 6999 from 10.86.12.3
blocked "without rule 6999 the guard holds it" d3 10.64.0.1
SCENE=${EXAMPLE/ 51820/ 51820 routed}
drive up
pass "the same with a routed LAN" "x1=10.64.99.2" d3 10.64.0.1
pass "a routed LAN sees the device's own address" "up=10.86.12.3" d3 192.168.1.50
SCENE=$EXAMPLE
ip route del 10.0.0.0/8
drive up

# The LAN behind a site leaves by the site's exit. An adopted device has a second address, in the
# network's range or not.
behind='192.168.50.0/24 fd50::/64 10.86.12.30/32 10.9.9.9/32'
wg set wg0 peer "$(wg pubkey <"$T/d3.key")" \
    allowed-ips "10.86.12.3/32,fd4c:91e2:77a0::3/128,${behind// /,}"
for n in 192.168.50.1/32 fd50::1/128 10.86.12.30/32 10.9.9.9/32; do address "$n" lo d3; done
ip -n up -6 route add fd50::/64 via 2001:db8:1::2
SITE="${EXAMPLE/dev 3 7101/dev 3 7101 $(printf 'site=%s ' $behind)}"
SCENE=$SITE
drive up
no_rules
contained "the site's LAN, rules gone" d4 192.168.50.9
drive up
pass "the LAN behind a site by the site's exit" "x1=10.64.99.2" d3 -I 192.168.50.1 8.8.8.8
for from in 192.168.50.1 10.86.12.30 10.9.9.9; do
    everything "behind a site or a second address, $from" d3 "$from"
done
send d3 -I fd50::1 fd4c:91e2:77a0::2 || fail "the site's LAN, IPv6: no answer from a device"

# A machine on the uplink's network with a route opens nothing; a container's bridge does.
for at in 10.86.12.2 fd4c:91e2:77a0::2 192.168.50.1 fd50::1; do
    blocked "the uplink's network to $at" up "$at"
done
# An admin's own port forward to a device goes on: the server itself has sent it there.
nft -f - <<'NFT'
table inet theirs {
  chain in { type nat hook prerouting priority -100; policy accept;
    iifname "up0" ip daddr 203.0.113.2 meta l4proto icmp dnat ip to 10.86.12.2
    iifname "up0" ip6 daddr 2001:db8:1::2 icmpv6 type echo-request dnat ip6 to fd4c:91e2:77a0::2
  }
}
NFT
watch d2
for way in "203.0.113.2 from4" "2001:db8:1::2 from6"; do
    read -r at family <<<"$way"
    send up "$at" || fail "a port forward at $at: no answer"
    [ -n "$(seen d2 "$family")" ] || fail "a port forward at $at: it did not reach the device"
    echo "ok   an admin's port forward at $at reaches the device"
done
nft delete table inet theirs
for at in 10.86.12.2 fd4c:91e2:77a0::2 192.168.50.1 fd50::1; do
    send box "$at" || fail "a container to $at: no answer"
    echo "ok   a container reaches $at"
done
SCENE=${SITE/ 51820/ 51820 routed}
drive up
for at in 10.86.12.2 fd4c:91e2:77a0::2 192.168.50.1; do
    send up "$at" || fail "a routed LAN does not reach $at"
    echo "ok   a routed LAN reaches $at"
done
SCENE=$EXAMPLE
drive up

# Changes while the device sends, a hundred times a second: not one packet by the uplink.
wg set wg0 peer "$(wg pubkey <"$T/d3.key")" allowed-ips 10.86.12.3/32,fd4c:91e2:77a0::3/128,10.86.12.30/32
forget
pings=()
for to in 8.8.8.8 2001:db8::8; do
    ip netns exec d3 ping -i 0.01 "$to" >/dev/null 2>&1 &
    pings+=($!)
done
for change in "dev 3 forestvpn" "dev 3 7101" "dev 3 forestvpn paused" "dev 3 7101" "" "dev 3 7101 at=30" "dev 3 7101"; do
    SCENE="$NET
dev 2 direct
$change
dev 4 forestvpn
$EXITS"
    drive up
done
sleep 0.3
got=$(arrivals)
[[ $got == *x1=* && $got == *x2=* ]] || fail "the device did not use both exits: $got"
[[ $got != *up=* ]] || fail "a change let a packet out by the uplink: $got"
echo "ok   changes under traffic: $got"
no_rules
no_table
forget
sleep 0.3
[[ $(arrivals) == *up=* ]] || fail "control: without locks the same traffic should be seen"
# As after a reboot: nothing of ours is there, but another program has forwarding on already.
drive clean
ip link del wg0
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
forget
drive up
engine
# A client gives its old session up after 15 seconds; then its packets come in again.
met() { [ "$(wg show wg0 latest-handshakes | awk '$2 > 0' | grep -cF "$(wg pubkey <"$T/d3.key")")" = 1 ]; }
wait_for 40 met
sleep 1
[[ $(arrivals) != *up=* ]] || fail "a packet left by the uplink after the start: $(arrivals)"
kill "${pings[@]}"
wait_for 40 ip netns exec d2 ping -c1 -W1 8.8.8.8 >/dev/null
pass "after the start, Direct goes on" "up=192.168.1.2" d2 8.8.8.8
ip link del wgx7101
exit_up
drive up
wait_for 40 ip netns exec d3 ping -c1 -W1 8.8.8.8 >/dev/null
pass "after the start, .3 by its exit" "x1=10.64.99.2" d3 8.8.8.8

# An answer that comes when the device's interface or its key is gone. Neither it nor an error about
# it leaves by the uplink: both name what the device talks to.
late() { # late COMMAND...: how many of them arrive at the uplink's router
    local ns answering=()
    ip netns exec up nft -f - <<'NFT'
table inet late
delete table inet late
table inet late { chain in { type filter hook prerouting priority -300; policy accept;
  iifname "p0" ip saddr 8.8.8.8 counter
  iifname "p0" ip6 saddr 2001:db8::8 counter
  iifname "p0" icmp type destination-unreachable counter
  iifname "p0" icmpv6 type destination-unreachable counter
  }
}
NFT
    # .2 too: once the uplink's router is known, an error does not wait for its address and come late.
    for ns in d2 d3 d4; do wait_for 40 ip netns exec "$ns" ping -c1 -W1 8.8.8.8 >/dev/null; done
    for ns in x1 x2; do
        ip netns exec "$ns" python3 -c '
import socket, time
both = [socket.socket(f, socket.SOCK_DGRAM) for f in (socket.AF_INET, socket.AF_INET6)]
for s, at in zip(both, ("8.8.8.8", "2001:db8::8")):
    s.bind((at, 5353)); s.settimeout(5)
asked = [(s, s.recvfrom(100)[1]) for s in both]
time.sleep(1)
for s, to in asked * 3: s.sendto(b"late", to)' &
        answering+=($!)
    done
    sleep 0.5
    for ns in d3 d4; do
        ip netns exec "$ns" python3 -c '
import socket
for f, at in ((socket.AF_INET, "8.8.8.8"), (socket.AF_INET6, "2001:db8::8")):
    socket.socket(f, socket.SOCK_DGRAM).sendto(b"asked", (at, 5353))'
    done
    sleep 0.3
    "$@"
    wait "${answering[@]}" || fail "the exits were not asked"
    sleep 0.3
    ip netns exec up nft -j list chain inet late in | jq '[.nftables[].rule.expr[]?.counter.packets // empty] | add'
}
no_keys() { for n in 3 4; do wg set wg0 peer "$(wg pubkey <"$T/d$n.key")" remove; done; }
no_wg0() { ip link del wg0; }
others # still turns an answer to its device while our table is gone
no_wg0_no_table() { no_table; no_wg0; }
open_locks() {
    nft flush chain inet wgrest guard
    nft flush chain inet wgrest said
    while ip rule del pref 7002 2>/dev/null; do :; done
    while ip -6 rule del pref 7002 2>/dev/null; do :; done
}
for gone in no_keys no_wg0 no_wg0_no_table; do
    n=$(late "$gone")
    [ "$n" = 0 ] || fail "$gone: $n answers or errors about them left by the uplink"
    echo "ok   $gone: no late answer and no error about one by the uplink"
    drive up
    engine
    without() { open_locks; "$gone"; }
    n=$(late without)
    [ "$n" -gt 0 ] || fail "control, $gone: nothing was seen"
    echo "ok   control, $gone: $n seen"
    nft delete table inet wgrest 2>/dev/null || true
    drive up
    engine
done
nft delete table inet others
wait_for 40 ip netns exec d2 ping -c1 -W1 8.8.8.8 >/dev/null

# The exits are cut: interface gone, or down.
ip link del wgx7101
ip link set fvpn0 down
both "exit cut, .3" blocked d3
both "exit cut, .4" blocked d4
pass "exit cut, Direct goes on" "up=*" d2 8.8.8.8
ip rule save >"$T/rules4" && ip -6 rule save >"$T/rules6"
no_rules
both "exit cut and rules gone, .3" blocked d3
# The rules back as they were; restore adds the three that every machine has once more.
ip rule restore <"$T/rules4" && ip -6 rule restore <"$T/rules6"
no_table
both "exit cut and table gone, .3" blocked d3
# Both locks gone: now it does leak, and the test sees it.
no_rules
both "exit cut, both locks gone" leaks d3
echo PASS
