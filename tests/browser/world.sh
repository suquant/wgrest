#!/usr/bin/env bash
# One machine for one run of the page: this namespace is the server; the browser sits in `desk`,
# `client` is a device on a wire to the server, `inet` is the internet, whose web server says who asked, and `prov` is a
# provider's WireGuard server behind it. Run by run.sh.
. "$(dirname "$0")/../netns/lib.sh"
umask 022
LOG=$T/keep.log
mount -t sysfs sysfs /sys

# The person's own computer, where the browser runs. A browser drops its requests when its
# machine's interfaces change, and the server's change all the time; this one's never do.
# Without IPv6: its link-local address is settled a second or two after the wire is up, which is
# such a change in the middle of the first page.
netns desk
ip netns exec desk sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
link office desk
ip addr add 10.201.0.1/24 dev office
ip -n desk addr add 10.201.0.2/24 dev p0
ip -n desk route add default via 10.201.0.1
# This namespace by a name, so that the browser's side can plant a fault on the server.
ip netns attach server $$

netns client
link wire client
ip addr add 10.200.0.1/24 dev wire
ip -n client addr add 10.200.0.2/24 dev p0

netns inet
link uplink inet
ip addr add 198.51.100.1/24 dev uplink
ip -n inet addr add 198.51.100.7/24 dev p0
ip route add default via 198.51.100.7
ip -n inet addr add 203.0.113.80/32 dev lo
netns prov
ip link add pv netns inet type veth peer name p0 netns prov
ip -n inet addr add 198.18.0.1/24 dev pv
ip -n inet link set pv up
ip -n prov addr add 198.18.0.7/24 dev p0
ip -n prov link set p0 up
ip -n prov route add default via 198.18.0.1
ip netns exec inet sysctl -qw net.ipv4.ip_forward=1

# Who asked, and at /big three megabytes, so that there is traffic to show.
cat >"$T/internet.py" <<'PY'
import http.server
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"x" * 3_000_000 if self.path == "/big" else self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
http.server.ThreadingHTTPServer(("203.0.113.80", 80), Page).serve_forever()
PY
ip netns exec inet python3 "$T/internet.py" &

# The provider: it shares its own address, and its resolver answers everything.
(umask 077; wg genkey >"$T/provider.key"; wg genkey >"$T/tunnel.key")
ip -n prov link add wgp type wireguard
cat "$T/provider.key" | ip netns exec prov wg set wgp listen-port 51820 private-key /dev/stdin \
    peer "$(wg pubkey <"$T/tunnel.key")" allowed-ips 10.64.0.2/32
ip -n prov addr add 10.64.0.1/32 dev wgp
ip -n prov link set wgp up
ip -n prov route add 10.64.0.2/32 dev wgp
ip netns exec prov sysctl -qw net.ipv4.ip_forward=1
ip netns exec prov nft -f - <<'NFT'
table ip nat {
    chain post {
        type nat hook postrouting priority 100
        oifname "p0" masquerade
    }
}
NFT
ip netns exec prov python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.64.0.1", 53))
while True:
    q, a = s.recvfrom(512)
    s.sendto(q[:2] + b"\x81\x80" + q[4:], a)
' &
printf '[Interface]\nPrivateKey = %s\nAddress = 10.64.0.2/32\nDNS = 10.64.0.1\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.18.0.7:51820\n' \
    "$(cat "$T/tunnel.key")" "$(wg pubkey <"$T/provider.key")" >"$T/provider.conf"

# What stands for resolvconf while the device comes up (ui/tests/browser/machine.ts).
printf '#!/bin/sh\ncat >/dev/null\n' >"$T/resolvconf"
chmod 755 "$T/resolvconf"

if [ "$KIND" = plain ]; then
    # A port of its own, so that the address is typed as on a router: http, and no TLS at all.
    printf '[Server]\n# Listen = [::]:8080\n' >/etc/wgrest/wgrest.conf
    chmod 600 /etc/wgrest/wgrest.conf
fi

# As the service manager does it: a keeper that ends is started again.
(
    while true; do
        "$WGREST_BIN" keep >>"$LOG" 2>&1 &
        echo $! >"$T/keep.pid"
        wait $! || true
        sleep 6
    done
) &
loop=$!
# The loop is ended first, or it would start a keeper again while the rest is taken down.
trap 'kill "$loop" 2>/dev/null || true; kill "$(cat "$T/keep.pid")" 2>/dev/null || true; ended' EXIT
wait_for 30 test -S /run/wgrest/keeper.sock
WGREST_ADDRESS=10.200.0.1 WGREST_RANGE=10.86.12.0/24 "$WGREST_BIN" init || fail "init"
link_=$("$WGREST_BIN" setup-link --admin rosa | grep -o 'https\?://[^ ]*/welcome#.*') || fail "setup-link"

cd "$ROOT/ui"
status=0
T=$T LINK=$link_ ip netns exec desk npx playwright test -c tests/browser/playwright.config.ts --output "${WGREST_BROWSER_OUT:-$T}/$KIND-$WIDTH" "$KIND.spec" "$@" || status=$?
[ "$status" = 0 ] || tail -n 30 "$LOG" >&2
exit "$status"
