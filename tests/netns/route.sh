#!/usr/bin/env bash
# The worked example with real tunnels: three devices leave by three ways and show three
# addresses; each asks its exit's resolver; the table is repaired; with the apps on every row of
# their table holds in both families; after `clean` the machine is as before.
. "$(dirname "$0")/network/topology.sh"

topology
rules() { nft -s list ruleset; ip rule; ip -6 rule; ip route show table all proto 119; ip -6 route show table all proto 119; }
rules >"$T/before"
sysctl -qw net.ipv6.conf.up0.accept_ra=1 net.ipv6.conf.w2.accept_ra=0

# As on many rented servers: IPv6 is off for every interface that is made from now on.
sysctl -qw net.ipv6.conf.default.disable_ipv6=1
SCENE=$EXAMPLE
drive up
sysctl -qw net.ipv6.conf.default.disable_ipv6=0
devices

[ "$(cat /proc/sys/net/ipv6/conf/up0/accept_ra)" = 2 ] || fail "accept_ra of the uplink"
[ "$(cat /proc/sys/net/ipv6/conf/w2/accept_ra)" = 0 ] || fail "an accept_ra of 0 was changed"
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "forwarding is off"

drive nft >"$T/text.nft"
nft -f "$T/text.nft" && nft -f "$T/text.nft" || fail "the text does not load twice"
drive up

# Three devices, three addresses.
pass "Direct leaves by the uplink" "up=192.168.1.2" d2 8.8.8.8
pass "the file's exit" "x1=10.64.99.2" d3 8.8.8.8
pass "the ForestVPN exit" "x2=100.80.0.9" d4 8.8.8.8
pass "Direct, IPv6" "up=2001:db8:1::2" d2 2001:db8::8
pass "the file's exit, IPv6" "x1=fc00:bbbb::2" d3 2001:db8::8
pass "the ForestVPN exit, IPv6" "x2=*" d4 2001:db8::8

# A question to the server's address arrives at the resolver of the device's exit.
asked() {
    forget
    ip netns exec "$1" bash -c 'echo q >/dev/udp/10.86.12.1/53'
    sleep 0.3
    [ "$(seen "$2" asked)" = "$3" ] || fail "$1 asked '$(seen "$2" asked)' at $2, not $3"
    echo "ok   $1 asks $3 behind $2"
}
asked d2 up 9.9.9.9
asked d3 x1 10.64.0.1
asked d4 x2 100.64.0.53
[ -z "$(seen up asked)" ] || fail "an exit's question went out by the uplink"

[[ $(drive arrived) == *'"wg0"'* ]] || fail "arrived names no network"
[[ $(drive arrived) != *': 0}'* ]] || fail "no packet was counted"

# The server's own traffic keeps its way.
forget
ping -c1 -W1 8.8.8.8 >/dev/null && ping -c1 -W1 2001:db8::8 >/dev/null || fail "the server lost its own way"
[[ $(arrivals) == up=* && $(arrivals) != *x* ]] || fail "the server's own traffic: $(arrivals)"

# As in a container: settings that are right already are no fault where none can be written.
sysctl -qw net.ipv6.conf.up0.accept_ra=1
mount --bind /proc/sys /proc/sys
mount -o remount,bind,ro /proc/sys
drive up
umount /proc/sys
drive up
[ "$(cat /proc/sys/net/ipv6/conf/up0/accept_ra)" = 2 ] || fail "accept_ra of the uplink, later"

# A question of a device whose exit names no resolver never goes to the LAN's.
SCENE=${EXAMPLE/10.64.0.1/-}
SCENE=${SCENE/dns 9.9.9.9/dns 192.168.1.53}
drive up
asked d3 x1 9.9.9.9
[ -z "$(seen up asked)" ] || fail "the question went to the LAN"
SCENE=$EXAMPLE
drive up

# A chain that somebody empties between the load and the look at what was loaded.
mkdir "$T/beside"
cat >"$T/beside/nft" <<NFT
#!/bin/sh
$(command -v nft) "\$@" || exit
[ "\$1" != -f ] || $(command -v nft) flush chain inet wgrest guard
NFT
chmod 755 "$T/beside/nft"
nft delete table inet wgrest
PATH=$T/beside:$PATH drive up
drive up
nft list chain inet wgrest guard | has drop || fail "a table that was changed while it was loaded passes for whole"

nft flush chain inet wgrest guard
drive up
nft list chain inet wgrest guard | has '@pass4' || fail "the guard was not put back"
echo "ok   a flushed guard is put back"

# Default routes that name no interface: over two lines, and one that lets nothing out.
ip route replace default nexthop via 192.168.1.1 dev up0 nexthop via 10.200.2.2 dev w2
ip -6 route add unreachable default metric 4294967295
drive up
pass "a default route over two lines, .3 by its exit" "x1=10.64.99.2" d3 8.8.8.8
nft list chain inet wgrest guard | has -E 'iifname \{ "(up0", "w2|w2", "up0)" \} oifname "wg0"' ||
    fail "one of the two lines is not held as an uplink"
ip route replace default via 192.168.1.1
ip -6 route del unreachable default metric 4294967295
drive up

# A kernel started with ipv6.disable=1 has no /proc/sys/net/ipv6: the plan of IPv6 = off.
mkdir "$T/ipv4"
mount --bind /proc/sys/net/ipv4 "$T/ipv4"
mount -t tmpfs tmpfs /proc/sys/net
mkdir /proc/sys/net/ipv4
mount --move "$T/ipv4" /proc/sys/net/ipv4
drive up
! drive nft | has fd4c || fail "without IPv6 the table still names it"
ours6() { ip -6 rule | has -E '^(6999|700[0-2]):'; }
! ours6 || fail "without IPv6 there are rules of it: $(ip -6 rule)"
pass "without IPv6 Direct goes on" "up=192.168.1.2" d2 8.8.8.8
pass "without IPv6 the file's exit goes on" "x1=10.64.99.2" d3 8.8.8.8
serve x1 10.64.0.1:53
sleep 0.5
drive check 3 >"$T/checked"
grep -q '"forwarding".*"fine"' "$T/checked" && ! grep -q '"broken"' "$T/checked" ||
    fail "without IPv6 the check says: $(cat "$T/checked")"
umount -R /proc/sys/net
drive up
ours6 || fail "IPv6 did not come back"

# The apps switch. Each row of its table, in both families.
box box
ip route add 198.51.100.0/24 dev wgx7101
drive up
nft -s list table inet wgrest >"$T/off.nft"

SCENE="$EXAMPLE
apps on"
drive up
A4='-I 100.80.1.5'
A6='-I fd32:8e7a:a6e0::5'
pass "app device to the internet" "up=100.80.1.5" x2 $A4 1.1.1.1
pass "app device to the internet, IPv6" "up=fd32:8e7a:a6e0::5" x2 $A6 2001:db8::1111
pass "app device to the LAN" "up=100.80.1.5" x2 $A4 192.168.1.50
pass "app device to the LAN, IPv6" "up=fd32:8e7a:a6e0::5" x2 $A6 2001:db8:1::1
blocked "app device to this server" x2 $A4 192.168.1.2
blocked "app device to this server, IPv6" x2 $A6 2001:db8:1::2
blocked "app device to the page's address" x2 $A4 10.86.12.1
blocked "app device to the page's address, IPv6" x2 $A6 fd4c:91e2:77a0::1
blocked "app device to a WireGuard device" x2 $A4 10.86.12.2
blocked "app device to a WireGuard device, IPv6" x2 $A6 fd4c:91e2:77a0::2
blocked "app device to a container" x2 $A4 172.17.0.2
blocked "app device to a container, IPv6" x2 $A6 fd17::2
blocked "app device to another exit" x2 $A4 198.51.100.1
blocked "app device to the metadata service" x2 $A4 169.254.169.254
blocked "app device to the metadata service, IPv6" x2 $A6 fd00:ec2::254
blocked "another source behind fvpn0" x2 -I 100.99.1.1 1.1.1.1
blocked "another source behind fvpn0, IPv6" x2 -I fd99::1 2001:db8::1111
blocked "a WireGuard device to an app device" d2 100.80.1.5
blocked "a WireGuard device to an app device, IPv6" d2 fd32:8e7a:a6e0::5
blocked "the uplink to an app device" up 100.80.1.5
blocked "the uplink to an app device, IPv6" up fd32:8e7a:a6e0::5
pass "on the ForestVPN exit: the address outside the device network" "x2=100.64.9.7" d4 9.9.9.9
pass "the same, IPv6" "x2=fd6f:58bc:68f8::7" d4 2001:db8::8
# The controls: without the snat line the wrong address arrives, without the guard anybody does.
nft -a list chain inet wgrest nat | sed -n 's/.*snat ip to.*# handle //p' |
    xargs -I{} nft delete rule inet wgrest nat handle {}
ip netns exec d4 ping -c1 -W1 9.9.9.9 >/dev/null 2>&1 || true
nft flush chain inet wgrest guard
send x2 $A4 10.86.12.2 || fail "control: without the guard the app device should reach a device"
echo "ok   control: without the guard it gets through"
forget
ip netns exec d4 ping -c1 -W1 9.9.9.9 >/dev/null 2>&1 || true
[ "$(seen x2 from4)" != 100.64.9.7 ] || fail "control: without snat the address should differ"

SCENE=$EXAMPLE
drive up
diff <(nft -s list table inet wgrest) "$T/off.nft" || fail "off is not as before"
echo "ok   the switch off gives the table of before"

drive clean
ip route del 198.51.100.0/24 2>/dev/null || true
ip link del docker0
ip link del wg0 # the keeper removes its networks
diff "$T/before" <(rules) || fail "clean left something"
[ -z "$(ls -A /run/wgrest)" ] || fail "clean left $(ls /run/wgrest)"
! ip link show wgx7101 >/dev/null 2>&1 || fail "the exit's interface stayed"
echo "ok   after clean the ruleset is that of before"
echo PASS
