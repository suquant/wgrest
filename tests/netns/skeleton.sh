#!/usr/bin/env bash
# One device goes the whole way: keep -> web (no rights) -> one POST -> wg0.conf and the kernel ->
# a stock client pings; and `keep` restarts, also after `kill -9`, under a running ping with nothing lost.
. "$(dirname "$0")/lib.sh"
umask 022
LOG=$T/keep.log
token=wgr_contract-test-token-not-a-secret
url=http://127.0.0.1:8080

netns phone
link wire phone
ip addr add 10.200.0.1/24 dev wire
ip -n phone addr add 10.200.0.2/24 dev p0

server_key=$(wg genkey)
cat >/etc/wireguard/wg0.conf <<CONF
# written by hand
[Interface]
# Adopted = none
PrivateKey = $server_key
Address = 10.86.12.1/24, fd4c:91e2:77a0::1/64
ListenPort = 51820
CONF
cat >/etc/wgrest/wgrest.conf <<CONF
[Server]
# Address = 10.200.0.1
# Certificate = off vpn.example.net
# Listen = [::]:8080

[Token]
# Name = test
# Kind = all
# Hash = $(printf %s "$token" | sha256sum | cut -c1-64)
# Made = 1800000000
CONF
chmod 600 /etc/wireguard/wg0.conf /etc/wgrest/wgrest.conf
cp /etc/wireguard/wg0.conf "$T/wg0.before"

healthy() { [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' $url/healthz)" = 204 ]; }
start() {
    "$WGREST_BIN" keep >>"$LOG" 2>&1 &
    keep=$!
    wait_for 10 healthy
}
start

web=$(pgrep -P "$keep")
[ "$(ps -o user= -p "$web")" = wgrest ] || fail "web runs as root"
grep -q '^CapEff:.0000000000000000' "/proc/$web/status" || fail "web has capabilities"
ss -Hltn 'sport = :8080' | awk '{print $4}' | has -vE '^(127\.0\.0\.1|\[::1\]):' && fail "listens beyond loopback"

(umask 077; wg genkey >"$T/phone.key")
public=$(wg pubkey <"$T/phone.key")
answer=$(curl -sf -m 10 $url/api/v1/devices -H "Origin: $url" -H 'Content-Type: application/json' \
    -H "Authorization: Bearer $token" -d "{\"name\":\"phone\",\"public_key\":\"$public\"}") || fail "POST"

head -n "$(wc -l <"$T/wg0.before")" /etc/wireguard/wg0.conf | cmp - "$T/wg0.before" || fail "old lines changed"
grep -q "$public" /etc/wireguard/wg0.conf || fail "not in wg0.conf"
[ "$(stat -c %a /etc/wireguard/wg0.conf)" = 600 ] || fail "mode of wg0.conf"
wg show wg0 allowed-ips | has "$public.*10.86.12.2/32" || fail "not in the kernel"

# The phone: the file as the server printed it, with its own key in the gap.
echo "$answer" | jq -r .device.file | sed "s|<private key>|$(cat "$T/phone.key")|" >"$T/phone.conf"
wg_client phone "$T/phone.conf"
ip -n phone route add 10.86.12.0/24 dev wg1
ip -n phone route add fd4c:91e2:77a0::/64 dev wg1
ip netns exec phone ping -c 3 -W 2 10.86.12.1 || fail "no ping through the tunnel"
ip netns exec phone ping -c 2 -W 2 fd4c:91e2:77a0::1 || fail "no IPv6 ping through the tunnel"

# Restart keep under a running ping, once asked to end and once killed: the tunnel stays, nothing
# is lost. The ping has to outlive the new start, or a cut after it would go unseen.
received() { wg show wg0 transfer | awk '{print $2}'; }
for signal in TERM KILL; do
    ip netns exec phone ping -i 0.05 -c 200 10.86.12.1 >"$T/ping.log" &
    ping=$!
    sleep 1
    before=$(received)
    kill -"$signal" "$keep"
    wait "$keep" || true
    start
    kill -0 "$ping" 2>/dev/null || fail "the ping ended before keep was back ($signal)"
    wait $ping || true
    echo "restart of keep after $signal: $(grep transmitted "$T/ping.log")"
    grep -q ' 0% packet loss' "$T/ping.log" || fail "packets lost"
    # A device that was removed and put again would count from zero. (The handshake time is no
    # sign: over a veth the phone's own retry timer fires now and then, 5 s after a handshake
    # that worked.)
    [ "$before" -gt 0 ] && [ "$(received)" -gt "$before" ] || fail "the device was made anew"
done
[ "$(pgrep -cf 'wgrest web$')" = 1 ] || fail "an old web stayed"
echo PASS
