#!/usr/bin/env bash
# The keeper on a real kernel with a real web child and the shell's socket: web serves over
# HTTPS from its own folder; a provider's file is an exit that carries a device, is asked, lets
# the device leave directly while it is silent and takes it back; a risky change undoes itself;
# the check runs and repairs; an edit from outside waits; a restart loses nothing; a web that
# hangs is replaced; "only through the VPN" shuts the other addresses; a network moves to the
# other engine and back.
if [ -z "${WGREST_ISOLATED:-}" ]; then
    # Built here, where there is a network to fetch from.
    TEXT_ENGINE=$(cargo build --locked --manifest-path "$(dirname "$0")/../../Cargo.toml" -p wgrest-doubles \
        --bin text-engine --message-format=json | jq -r 'select(.executable != null) | .executable')
    export TEXT_ENGINE
fi
. "$(dirname "$0")/lib.sh"
umask 022
LOG=$T/keep.log
# What /sys says of interfaces is of the namespace that mounted it: this one's, as on a server.
mount -t sysfs sysfs /sys
token=wgr_contract-test-token-not-a-secret
url=https://127.0.0.1:8443

netns phone
link wire phone
ip addr add 10.200.0.1/24 dev wire
ip -n phone addr add 10.200.0.2/24 dev p0

# The provider: a WireGuard server with a resolver behind it, which is also the server's way out.
# (Not 192.0.2.0/24: the check asks the kernel for the route to an address of it.)
netns prov
link uplink prov
ip addr add 198.51.100.1/24 dev uplink
ip -n prov addr add 198.51.100.7/24 dev p0
ip route add default via 198.51.100.7
(umask 077; wg genkey >"$T/provider.key"; wg genkey >"$T/tunnel.key")
ip -n prov link add wgp type wireguard
# Through a pipe: some systems do not let `wg` open a file of ours.
cat "$T/provider.key" | ip netns exec prov wg set wgp listen-port 51820 private-key /dev/stdin \
    peer "$(wg pubkey <"$T/tunnel.key")" allowed-ips 10.64.0.2/32
ip -n prov addr add 10.64.0.1/32 dev wgp
ip -n prov addr add 9.9.9.9/32 dev lo
ip -n prov link set wgp up
ip -n prov route add 10.64.0.2/32 dev wgp

resolver() {
    ip netns exec prov python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.64.0.1", 53))
while True:
    q, a = s.recvfrom(512)
    s.sendto(q[:2] + b"\x81\x80" + q[4:], a)
' &
    dns=$!
}
resolver

cat >/etc/wireguard/wg0.conf <<CONF
[Interface]
# Adopted = none
PrivateKey = $(wg genkey)
Address = 10.86.12.1/24
ListenPort = 51820
CONF
cat >/etc/wgrest/wgrest.conf <<CONF
[Server]
# Address = 10.200.0.1
# Listen = [::]:8443

[Token]
# Name = test
# Kind = all
# Hash = $(printf %s "$token" | sha256sum | cut -c1-64)
# Made = 1800000000
CONF
chmod 600 /etc/wireguard/wg0.conf /etc/wgrest/wgrest.conf

healthy() { [ "$(curl -sk -m 2 -o /dev/null -w '%{http_code}' $url/healthz)" = 204 ]; }
start() {
    NOTIFY_SOCKET=$T/notify "$WGREST_BIN" keep >>"$LOG" 2>&1 &
    keep=$!
    wait_for 15 healthy
}
# api METHOD ROUTE [BODY]
api() {
    curl -sk --fail-with-body -m 10 -X "$1" "$url/api/v1$2" -H "Origin: $url" -H 'Content-Type: application/json' \
        -H 'If-Match: *' -H "Authorization: Bearer $token" ${3:+-d "$3"}
}
# shell MESSAGE: one line on the shell's socket, as root sends it.
shell() {
    python3 -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect("/run/wgrest/keeper.sock")
s.sendall(json.dumps({"id": 1, "do": json.loads(sys.argv[1])}).encode() + b"\n")
print(s.makefile().readline(), end="")
' "$1"
}
# is FILTER: the live document says so.
is() { api GET /live | jq -e "$1" >/dev/null; }
# systemd, as far as it listens for a sign of life.
python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(sys.argv[1] + "/notify")
while True:
    open(sys.argv[1] + "/told", "ab").write(s.recv(100) + b"\n")
' "$T" &
wait_for 5 test -S "$T/notify"
start
wait_for 5 grep -q '^WATCHDOG=1$' "$T/told"

# The door of web: its folder, what only it writes, and the names' resolvers.
[ "$(stat -c '%U:%G %a' /var/lib/wgrest/web)" = "root:wgrest 750" ] || fail "web's folder"
for own in tls incoming; do
    [ "$(stat -c %U "/var/lib/wgrest/web/$own")" = wgrest ] || fail "web/$own"
done
[ -f /var/lib/wgrest/web/etc/resolv.conf ] || [ ! -f /etc/resolv.conf ] || fail "no resolv.conf"
[ "$(stat -c %a /run/wgrest/keeper.sock)" = 600 ] || fail "mode of keeper.sock"
open=$(find /run/wgrest /etc/wgrest /etc/wireguard /var/lib/wgrest -path /var/lib/wgrest/web -prune -o -type f -perm /077 -print)
[ -z "$open" ] || fail "not root's alone: $open"

(umask 077; wg genkey >"$T/phone.key")
answer=$(api POST /devices "{\"name\":\"phone\",\"public_key\":\"$(wg pubkey <"$T/phone.key")\"}") || fail "add a device"
id=$(echo "$answer" | jq -r .device.device.id)
echo "$answer" | jq -r .device.file | sed "s|<private key>|$(cat "$T/phone.key")|" >"$T/phone.conf"
# A phone that says nothing by itself.
sed -i '/^PersistentKeepalive/d' "$T/phone.conf"
wg_client phone "$T/phone.conf"
ip -n phone route add default dev wg1
ip netns exec phone ping -c 2 -W 2 10.86.12.1 || fail "no ping through the tunnel"

# The exit.
file="[Interface]\nPrivateKey = $(cat "$T/tunnel.key")\nAddress = 10.64.0.2/32\nDNS = 10.64.0.1\n[Peer]\nPublicKey = $(wg pubkey <"$T/provider.key")\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n"
answer=$(api POST /exits "{\"name\":\"provider\",\"file\":\"$file\",\"when_down\":\"direct\",\"devices\":[\"$id\"]}") ||
    fail "add the exit: $answer"
echo "$answer" | jq -e '.faults == []' >/dev/null || fail "the exit: $answer"
wg show wgx7101 peers | has . || fail "no provider on wgx7101"
ip rule | has 'from 10.86.12.2 iif wg0 lookup 7101' || fail "no rule for the device: $(ip rule)"
wait_for 30 is '.exits["7101"].state == "open"'
ip netns exec phone ping -c 3 -W 2 9.9.9.9 || fail "nothing through the exit"
leads_to_exit() { ip rule | has 'from 10.86.12.2 iif wg0 lookup 7101'; }
away() { ! leads_to_exit; }

kill "$dns"
wait "$dns" || true
wait_for 90 is '.exits["7101"].state == "no_answer"'
wait_for 10 away
nft list set inet wgrest direct4 | has 10.86.12.2 || fail "not direct while the exit is silent"
resolver
wait_for 40 is '.exits["7101"].state == "open"'
wait_for 100 leads_to_exit

# The check, on the shell's socket.
shell '{"check": {}}' | jq -e '.reply.check.running' >/dev/null || fail "check"
done_checking() { is '.check.running == false'; }
wait_for 60 done_checking
is '[.check.steps[] | select(.step == "engine" and .result == "fine")] | length == 1' ||
    fail "engine step: $(api GET /live | jq -c .check)"
is '[.check.steps[] | select(.step == "exit" and .result == "fine")] | length == 1' || fail "exit step: $(api GET /live | jq -c .check.steps)"
report=$(shell '{"read": "report"}' | jq -r .reply.doc.report)
echo "$report" | has '^exit: fine' || fail "report: $report"
echo "$report" | has -E '10\.|phone|wg0' && fail "a name or address in the report"
echo 0 >/proc/sys/net/ipv4/ip_forward
shell '{"fix": {"step": "forwarding"}}' | jq -e .reply.written >/dev/null || fail "fix"
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "forwarding stayed off"
shell '{"fix": {"step": "nat"}}' | jq -e .reply.written >/dev/null || fail "fix nat"

# Another firewall that drops: asked for, its rules are added.
iptables -P FORWARD DROP
iptables -N DOCKER-USER
iptables -I FORWARD -j DOCKER-USER
shell '{"fix": {"step": "other_firewalls"}}' | jq -e .reply.written >/dev/null || fail "other firewalls"
iptables -S DOCKER-USER | has wgrest || fail "no rule of ours beside Docker's"

# A risky change that nobody keeps is undone.
api PATCH /networks/wg0 '{"port": 51999}' | jq -e .confirm.id >/dev/null || fail "no confirm"
[ "$(wg show wg0 listen-port)" = 51999 ] || fail "not applied"
grep -q 'ListenPort = 51820' /etc/wireguard/wg0.conf || fail "saved before it was kept"
# The phone, which sends no keepalive, hears the new port and from then on sends to it.
[ "$(ip netns exec phone wg show wg1 persistent-keepalive | cut -f2)" = off ] || fail "the phone keeps alive"
ping -c 1 -W 2 10.86.12.2 >/dev/null || fail "no ping to the phone from the new port"
heard_from() { ip netns exec phone wg show wg1 endpoints | has ":$1\$"; }
wait_for 5 heard_from 51999
back() { [ "$(wg show wg0 listen-port)" = 51820 ]; }
wait_for 75 back
# Nothing is done on the phone, and it is not stuck with a port where nobody listens.
wait_for 5 heard_from 51820
ip netns exec phone ping -c 1 -W 2 10.86.12.1 >/dev/null || fail "the phone is cut off after the undo"

# An edit from outside is shown, then applied.
sed -i 's/^# Name = phone$/# Name = telephone/' /etc/wireguard/wg0.conf
wait_for 15 is '.changed | length == 1'
seen=$(api GET /files/wg0 | jq -r .seen)
api POST /files/wg0/apply "{\"seen\":\"$seen\"}" >/dev/null || fail "apply"
is '.changed == []' || fail "still changed"

# A restart, also after kill -9, leaves the exit as it is.
for signal in TERM KILL; do
    kill -"$signal" "$keep"
    wait "$keep" || true
    start
    leads_to_exit || fail "the rule went at a restart ($signal)"
    ip netns exec phone ping -c 2 -W 2 9.9.9.9 || fail "nothing through the exit after $signal"
done

# While the device sends, and one thing after the other changes, breaks and is mended, not one
# packet of it comes by the wire itself. In the end it is sent directly, to see that it counts.
api PATCH /exits/7101 '{"when_down":"block"}' >/dev/null || fail "block"
ip netns exec prov nft 'add table ip seen; add chain ip seen bare { type filter hook prerouting priority -300; };
    add rule ip seen bare iifname "p0" ip daddr 9.9.9.9 counter'
bare() { ip netns exec prov nft list chain ip seen bare | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
through() { ip netns exec phone ping -c 1 -W 1 9.9.9.9 >/dev/null; }
ip netns exec phone ping -i 0.01 9.9.9.9 >/dev/null 2>&1 &
sender=$!
for round in 1 2 3; do
    nft delete table inet wgrest
    wait_for 5 nft list table inet wgrest >/dev/null
    ip rule del pref 7001
    wait_for 5 leads_to_exit
    ip link del wgx7101
    wait_for 20 through
    answer=$(api POST "/devices/$id/pause?confirm=now") || fail "pause: $answer"
    ! through || fail "a paused device gets through"
    answer=$(api POST "/devices/$id/resume") || fail "resume: $answer"
    api PATCH "/devices/$id" "{\"name\":\"phone $round\"}" >/dev/null || fail "edit"
    kill -KILL "$keep"
    wait "$keep" || true
    start
    wait_for 20 through
done
[ "$(bare)" = 0 ] || fail "$(bare) packets of a device on an exit left by the uplink"
api PATCH "/devices/$id" '{"exit":"direct"}' >/dev/null || fail "direct"
sent_bare() { [ "$(bare)" -gt 0 ]; }
wait_for 10 sent_bare
kill "$sender"

# A web that hangs: it still holds its sockets, and nothing it serves answers.
web() { pgrep -P "$keep" -f ' web$'; }
hung=$(web)
kill -STOP "$hung"
another() { [ "$(web)" != "$hung" ] && healthy; }
wait_for 45 another

# More slow work at once than there is room for is turned away.
busy=$(python3 -c '
import json, socket
s = socket.socket(socket.AF_UNIX)
s.settimeout(60)
s.connect("/run/wgrest/keeper.sock")
for n in range(24):
    s.sendall(json.dumps({"id": n, "do": {"backup": {"passphrase": "a long passphrase"}}}).encode() + b"\n")
f = s.makefile()
print(sum("slow_down" in f.readline() for n in range(24)))
')
[ "$busy" -ge 8 ] && [ "$busy" -le 16 ] || fail "$busy of 24 backups were turned away"

# Only through the VPN: the request comes that way, and once it is kept the wire is shut.
inside() {
    ip netns exec phone curl -sk --fail-with-body -m 10 "https://10.86.12.1:8443/api/v1$1" -H "Origin: https://10.86.12.1:8443" \
        -H 'Content-Type: application/json' -H 'If-Match: *' -H "Authorization: Bearer $token" "${@:2}"
}
ip -n phone route replace 10.200.0.1/32 dev p0
outside() { [ "$(ip netns exec phone curl -sk -m 2 -o /dev/null -w '%{http_code}' https://10.200.0.1:8443/healthz)" = 204 ]; }
inside_only() { ! outside && inside /state >/dev/null && healthy; }
outside || fail "not reachable by the wire"
confirm=$(inside /settings -X PATCH -d '{"reachable":"vpn"}' | jq -r .confirm.id)
inside /confirm -X POST -d "{\"id\":$confirm}" >/dev/null || fail "keep: through the VPN only"
wait_for 20 inside_only
confirm=$(api PATCH /settings '{"reachable":"anywhere"}' | jq -r .confirm.id)
api POST /confirm "{\"id\":$confirm}" >/dev/null || fail "keep: from anywhere"
wait_for 20 outside
is '.faults == []' || fail "faults: $(api GET /live | jq -c .faults)"

# Another name of the page: until it is kept the page answers under both.
answers_to() { [ "$(curl -sk -m 2 -o /dev/null -w '%{http_code}' --resolve "$1:8443:127.0.0.1" "https://$1:8443/healthz")" = 204 ]; }
api PATCH /settings '{"address":"old.example.net"}' >/dev/null || fail "a name"
wait_for 5 answers_to old.example.net
confirm=$(api PATCH /settings '{"address":"new.example.net"}' | jq -r .confirm.id)
wait_for 5 answers_to new.example.net
answers_to old.example.net || fail "the page is closed to who asked for the change"
api POST /confirm "{\"id\":$confirm}" >/dev/null || fail "keep: another name"
only_new() { answers_to new.example.net && ! answers_to old.example.net; }
wait_for 5 only_new

# Behind a proxy the page is plain HTTP, which strangers never get, also not while it waits.
certificate() { shell "{\"change\": {\"change\": {\"edit_settings\": {\"etag\": \"*\", \"edit\": {\"certificate\": $1}}}}}" | jq .reply.written.confirm.id; }
plain() { [ "$("${@:2}" curl -s -m 2 -o /dev/null -w '%{http_code}' "http://$1:8443/healthz")" = 204 ]; }
confirm=$(certificate '{"off": "proxy.example.net"}')
wait_for 10 plain 127.0.0.1
! plain 10.200.0.1 ip netns exec phone || fail "plain HTTP to strangers"
shell "{\"confirm\": {\"id\": $confirm}}" | jq -e .reply.written >/dev/null || fail "keep: behind a proxy"
confirm=$(certificate '"own"')
wait_for 10 healthy
api POST /confirm "{\"id\":$confirm}" >/dev/null || fail "keep: the own certificate"
wait_for 10 outside
[ "$(grep -c 'in use' "$LOG")" -lt 20 ] || fail "the log grows while a port is taken"

# Without a dashboard there is none, and the tunnel stays.
sed -i 's/^\[Server\]$/[Server]\n# Web = off/' /etc/wgrest/wgrest.conf
no_web() { ! web >/dev/null && ! healthy; }
wait_for 15 no_web
ip netns exec phone ping -c 1 -W 2 10.86.12.1 || fail "no tunnel without a dashboard"
sed -i '/^# Web = off$/d' /etc/wgrest/wgrest.conf
wait_for 30 healthy

# The network moves to the other engine, of which the first keeps no interface, and back.
mkdir -p /var/lib/wgrest/engine/1.0.0
echo 1.0.0 >/var/lib/wgrest/engine/installed
cat >/var/lib/wgrest/engine/1.0.0/fv <<FV
#!/bin/bash
# fv run --iface NAME --config FILE, or fv up --iface NAME ...
exec 2>>"$LOG"
if [ "\$1" = up ]; then
    # As \`fv\` does it: the interface is there before it is connected, down and without an address,
    # and the socket answers meanwhile. Then it comes up with its address.
    ip link add "\$3" type dummy || exit 1
    mkdir -p /run/forestvpn
    python3 - <<'PY' &
import os, socket
path = "/run/forestvpn/fvpn0.ctl"
if os.path.exists(path):
    os.remove(path)
s = socket.socket(socket.AF_UNIX)
s.bind(path)
s.listen()
while True:
    c, _ = s.accept()
    c.recv(4096)
    c.sendall(b'{"ok":true,"data":{"v":1,"state":"connecting","location":{"chosen":"smart"},"plan":{"tier":"free"}}}\\n')
    c.close()
PY
    trap 'kill \$!; ip link del "\$3"; exit' TERM
    while [ ! -e "$T/connect" ]; do sleep 0.2; done
    ip addr add 100.64.9.7/32 dev "\$3"
    ip link set "\$3" up
    wait
fi
ip tuntap add dev "\$3" mode tun || exit 1
mkdir -p /run/forestvpn
rm -f "/run/forestvpn/\$3.sock"
"$TEXT_ENGINE" "/run/forestvpn/\$3.sock" &
trap 'kill \$!; ip link del "\$3"; exit' TERM
wait
FV
chmod 755 /var/lib/wgrest/engine/1.0.0/fv
engine() {
    local answer
    answer=$(api PATCH /networks/wg0 "{\"engine\":\"$1\"}") || fail "engine $1: $answer"
    api POST /confirm "{\"id\":$(echo "$answer" | jq .confirm.id)}" >/dev/null || fail "keep the engine $1"
}
runs_on_tun() { ip -d link show wg0 | has ' tun ' && is '.faults == []'; }
engine fvpnq
wait_for 20 runs_on_tun
engine wireguard
wait_for 20 is '.faults == []'
[ ! -e /run/wgrest/fv/wg0.conf ] || fail "the engine file with the network's key stayed"
wg show wg0 peers | has . || fail "no device after the engine moved back"
# The phone's session went with the old interface; it asks for a new one by itself.
pings() { ip netns exec phone ping -c 1 -W 1 10.86.12.1 >/dev/null; }
wait_for 30 pings

api DELETE /exits/7101 >/dev/null || fail "remove the exit"
! ip link show wgx7101 >/dev/null 2>&1 || fail "the exit's interface stayed"
! leads_to_exit || fail "its rule stayed"

# The ForestVPN exit is taken on while its interface is down; the route comes when it is up.
answer=$(api POST /exits/forestvpn "{\"location\":\"smart\",\"when_down\":\"block\",\"devices\":[\"$id\"],\"spend_connection\":true}") ||
    fail "add the ForestVPN exit: $answer"
wait_for 10 ip link show fvpn0
ip route show table 7100 | has '^unreachable default' || fail "nothing holds the exit's table: $(ip route show table 7100)"
answer=$(api PATCH "/devices/$id" '{"name":"phone while connecting"}') || fail "a change while the exit connects: $answer"
echo "$answer" | jq -e '.faults == []' >/dev/null || fail "while the exit connects: $answer"
is '.faults == []' || fail "faults while the exit connects: $(api GET /live | jq -c .faults)"
touch "$T/connect"
routed() { ip route show table 7100 | has '^default dev fvpn0'; }
wait_for 20 routed
echo "keeper: ok"
