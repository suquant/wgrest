# The rows of the whole program on a router: the package's keeper and web, a WireGuard client
# that connects from the uplink's side, and what leaves by the uplink, read from its capture.
# Sourced by run.sh.
# shellcheck shell=bash

TOKEN=wgr_lab-token-not-a-secret
# A server of the internet, beyond the router's gateway: an address of documentation that this
# host holds, which the machine's network brings here. (The gateway itself, 10.0.2.2, lies on
# the uplink's own network, which a device on an exit reaches as a LAN.)
ECHO=192.0.2.80
ECHO6=2001:db8::80
ECHO_PORT=18100
NET=wgrest_wg0
ENGINE=/usr/lib/wgrest/engine/1.0.0

url() { echo "http://127.0.0.1:$(web_port "$1")"; }

# api VERSION METHOD ROUTE [BODY]
api() {
    local u
    u=$(url "$1")
    curl -sS --fail-with-body -m 20 -X "$2" "$u/api/v1$3" -H "Origin: $u" \
        -H 'Content-Type: application/json' -H 'If-Match: *' -H "Authorization: Bearer $TOKEN" \
        ${4:+-d "$4"}
}

# says VERSION ROUTE FILTER: the document says so.
says() { api "$1" GET "$2" | jq -e "$3" >/dev/null; }

# refused VERSION CODE METHOD ROUTE [BODY]: answered with exactly this code.
refused() {
    local v=$1 code=$2 said
    shift 2
    if said=$(api "$v" "$@"); then
        echo "not refused: $said"
        return 1
    fi
    echo "$said"
    echo "$said" | jq -e --arg c "$code" '.code == $c' >/dev/null
}

# same VERSION BEFORE COMMAND: the command says what BEFORE holds.
same() { diff <(echo "$2") <(echo "$(on "$1" "$3")"); }

# wait_until SECONDS COMMAND...
wait_until() {
    local end=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || { echo "not in time: $*"; return 1; }
        sleep 0.3
    done
}

# not COMMAND...: the command fails. A shell that stops at errors passes over a plain `! command`.
not() { ! "$@"; }

healthy() { [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' "$(url "$1")/healthz")" = 204 ]; }

# --- the client, outside the router's uplink ----------------------------------------------

client() {
    local v=$1
    shift
    ip netns exec "wgr-$v" "$@"
}

client_down() {
    ip netns del "wgr-$1" 2>/dev/null || true
    rm -rf "/etc/netns/wgr-$1"
}

# client_up VERSION: from $work/VERSION.conf and .key. The socket of the tunnel stays on this
# host, which reaches the router's uplink; only the tunnel itself is in the namespace.
client_up() {
    local v=$1 ns=wgr-$1 address address6
    client_down "$v"
    ip netns add "$ns"
    ip -n "$ns" link set lo up
    ip link add wgc type wireguard
    ip link set wgc netns "$ns"
    sed -e "s|<private key>|$(cat "$work/$v.key")|" \
        -e "s|^Endpoint = .*|Endpoint = 127.0.0.1:$(vpn_port "$v")|" \
        -e '/^Address\|^DNS\|^MTU/d' "$work/$v.conf" |
        client "$v" wg setconf wgc /dev/stdin
    address=$(sed -n 's/^Address = \([^,]*\),.*/\1/p' "$work/$v.conf")
    address6=$(sed -n 's/^Address = [^,]*, *//p' "$work/$v.conf")
    ip -n "$ns" addr add "$address" dev wgc
    ip -n "$ns" addr add "$address6" dev wgc nodad
    ip -n "$ns" link set wgc mtu 1416 up
    ip -n "$ns" route add default dev wgc
    ip -n "$ns" -6 route add default dev wgc
    mkdir -p "/etc/netns/$ns"
    sed -n 's/^DNS = \([^,]*\).*/nameserver \1/p' "$work/$v.conf" >"/etc/netns/$ns/resolv.conf"
}

reaches() { client "$1" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
s.sendto(b"hi", (sys.argv[1], int(sys.argv[2])))
assert s.recv(9) == b"hi"
' "$ECHO" "$ECHO_PORT"; }

# stream VERSION: one connection of each family (one source port) that sends for as long as it
# lives, 20 times a second; $work/stream.got holds how many answers came.
stream() {
    client "$1" python3 -c '
import socket, sys, time
port = int(sys.argv[3])
def one(family, here, there):
    s = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((here, 40000))
    s.setblocking(False)
    return s, (there, port)
all = [one(socket.AF_INET, "0.0.0.0", sys.argv[1]), one(socket.AF_INET6, "::", sys.argv[2])]
got, said = 0, None
while True:
    for s, to in all:
        for what in (lambda: s.sendto(b"x", to), lambda: s.recv(9)):
            try:
                got += isinstance(what(), bytes)
            except OSError:
                pass
    # Written only when it grew: a reader would find the file empty now and then.
    if got != said:
        open(sys.argv[4], "w").write(str(got))
        said = got
    time.sleep(0.05)
' "$ECHO" "$ECHO6" "$ECHO_PORT" "$work/stream.got" &
    echo $! >"$work/stream.pid"
}

# A row runs in a shell of its own, so the number is kept in a file.
stream_stop() {
    [ ! -f "$work/stream.pid" ] || kill "$(cat "$work/stream.pid")" 2>/dev/null || true
    rm -f "$work/stream.pid"
}

mark() { stat -c %s "$work/$1.pcap"; }

# left VERSION MARK: how many packets of the stream left by the uplink since the mark, in IPv4
# and in IPv6.
left() {
    python3 -c '
import socket, struct, sys
four = socket.inet_aton(sys.argv[4])
six = socket.inet_pton(socket.AF_INET6, sys.argv[5])
data = open(sys.argv[1], "rb").read()
at, port, count = int(sys.argv[2]), int(sys.argv[3]), [0, 0]
while at + 16 <= len(data):
    size = struct.unpack_from("<I", data, at + 8)[0]
    frame = data[at + 16:at + 16 + size]
    at += 16 + size
    if frame[12:14] == b"\x08\x00" and frame[23] == 17 and frame[30:34] == four:
        udp = 14 + (frame[14] & 15) * 4
        count[0] += struct.unpack_from(">H", frame, udp + 2)[0] == port
    if frame[12:14] == b"\x86\xdd" and frame[20] == 17 and frame[38:54] == six:
        count[1] += struct.unpack_from(">H", frame, 56)[0] == port
print(*count)
' "$work/$1.pcap" "$2" "$ECHO_PORT" "$ECHO" "$ECHO6"
}

# flows VERSION: the stream runs, leaves by the uplink in both families and, with offloading on,
# was offloaded.
flows() {
    local v=$1 since four six
    since=$(mark "$v")
    sleep 3
    read -r four six <<<"$(left "$v" "$since")"
    echo "packets by the uplink in 3 s: $four in IPv4, $six in IPv6"
    [ "$four" -gt 10 ]
    [ "$six" -gt 10 ]
    if [ "$(on "$v" 'uci get firewall.@defaults[0].flow_offloading')" = 1 ]; then
        on "$v" "grep 'dport=$ECHO_PORT .*OFFLOAD' /proc/net/nf_conntrack"
    fi
}

# silent VERSION: not one packet of the stream by the uplink from now on, and no answer back.
silent() {
    local v=$1 since got
    since=$(mark "$v")
    sleep 1
    got=$(cat "$work/stream.got")
    sleep 3
    echo "packets by the uplink since the change: $(left "$v" "$since"), answers: $got then $(cat "$work/stream.got")"
    [ "$(left "$v" "$since")" = "0 0" ] && [ "$(cat "$work/stream.got")" = "$got" ]
}

# --- the rows -----------------------------------------------------------------------------

add_device() {
    local v=$1 public said
    [ -f "$work/$v.key" ] || (umask 077; wg genkey >"$work/$v.key")
    public=$(wg pubkey <"$work/$v.key")
    said=$(api "$v" POST "/devices?confirm=now" "{\"name\":\"phone\",\"public_key\":\"$public\"}")
    echo "$said"
    echo "$said" | jq -r .device.device.id >"$work/$v.id"
    echo "$said" | jq -r .device.file >"$work/$v.conf"
}

device_id() { cat "$work/$1.id"; }

serves() {
    local v=$1 pid
    install_wgrest "$v"
    new_netifd "$v"
    wait_until 30 healthy "$v"
    [ "$(curl -s -L -m 5 -o /dev/null -w '%{http_code}' "$(url "$v")/")" = 200 ]
    pid=$(on "$v" 'pgrep -f "^/usr/bin/wgrest keep"')
    sleep 30
    [ "$(on "$v" 'pgrep -f "^/usr/bin/wgrest keep"')" = "$pid" ]
    healthy "$v"
    # Never from the uplink.
    not curl -s -m 3 -o /dev/null "http://127.0.0.1:$(outside_port "$v")/healthz"
    # A token in the settings, as `uci` would write it, is how the rows below log in.
    on "$v" "printf '\nconfig token\n\toption wgrest_name lab\n\toption wgrest_kind all\n\toption wgrest_hash $(printf %s "$TOKEN" | sha256sum | cut -c1-64)\n\toption wgrest_made 1800000000\n' >>/etc/config/wgrest"
    wait_until 10 says "$v" /state '.tokens | length == 1'
}

connects() {
    local v=$1
    api "$v" PATCH "/settings?confirm=now" '{"address":"127.0.0.1"}'
    api "$v" POST "/networks?confirm=now" '{}'
    add_device "$v"
    client_up "$v"
    wait_until 20 reaches "$v"
    client "$v" ping -c 2 -W 2 "$(sed -n 's/^DNS = \([^,]*\).*/\1/p' "$work/$v.conf")"
    # The name is asked through the tunnel of the router, the page fetched through its uplink.
    client "$v" curl -sS -m 20 -o /dev/null http://downloads.openwrt.org/
    # The router's own resolver answers: it alone knows this name.
    on "$v" 'echo "192.168.1.9 printer.lan" >>/etc/hosts && /etc/init.d/dnsmasq restart'
    wait_until 10 client "$v" python3 -c 'import socket; assert socket.gethostbyname("printer.lan") == "192.168.1.9"'
}

browsing_changes_nothing() {
    local v=$1 before route
    before=$(on "$v" 'uci export')
    # A router has no file of a network to show: UCI holds it.
    for route in /state /live /log /files /engine "/devices/$(device_id "$v")/file" \
        "/devices/$(device_id "$v")/traffic"; do
        api "$v" GET "$route" >/dev/null || { echo "$route"; return 1; }
    done
    curl -sS -m 5 -o /dev/null -L "$(url "$v")/"
    curl -sS -m 5 -o /dev/null "$(url "$v")/login"
    api "$v" POST /check '{}'
    wait_until 60 says "$v" /live '.check.running == false'
    api "$v" GET /check >/dev/null
    api "$v" GET /check/report >/dev/null
    sleep 6
    same "$v" "$before" 'uci export'
}

# luci VERSION JSON: one `ubus call uci` of a session of LuCI, which `session` holds.
luci() { on "$1" "ubus -t 40 call uci $2 '{\"ubus_rpc_session\":\"$session\"$3}'"; }

luci_session() {
    session=$(on "$1" "ubus call session login '{\"username\":\"root\",\"password\":\"\"}' | jsonfilter -e @.ubus_rpc_session")
}

device_section() {
    on "$1" "uci show network | sed -n 's/^network\.\(.*\)=wireguard_$NET\$/\1/p' | head -n1"
}

luci_is_seen() {
    local v=$1 section start
    section=$(device_section "$v")
    luci_session "$v"
    luci "$v" set ",\"config\":\"network\",\"section\":\"$section\",\"values\":{\"description\":\"telephone\"}"
    # Save and apply, then the page confirms.
    luci "$v" apply ',"rollback":true,"timeout":30'
    start=$SECONDS
    luci "$v" confirm ''
    # It looks every 5 s, and the answer takes its time too.
    wait_until 7 says "$v" /state '.devices[0].name == "telephone"'
    echo "seen after $((SECONDS - start)) s"
}

# The port rule follows an edit of LuCI too, or no device gets in at the new port.
luci_port_is_opened() {
    local v=$1 port
    luci_session "$v"
    for port in 51999 51820; do
        luci "$v" set ",\"config\":\"network\",\"section\":\"$NET\",\"values\":{\"listen_port\":\"$port\"}"
        luci "$v" apply ',"rollback":true,"timeout":30'
        luci "$v" confirm ''
        wait_until 15 on "$v" "nft list chain inet fw4 input_wan | grep -q 'dport $port .*accept'"
        wait_until 15 on "$v" "[ \"\$(wg show $NET listen-port)\" = $port ]"
    done
    wait_until 30 reaches "$v"
}

# One wrong line, by LuCI or an editor, cuts nobody.
wrong_line_cuts_nobody() {
    local v=$1 section
    section=$(device_section "$v")
    on "$v" "cp /etc/config/network /tmp/network && cp /etc/config/wgrest /tmp/wgrest &&
        uci set network.$section.public_key=wrong && uci commit network && echo 'option \"' >>/etc/config/wgrest"
    sleep 8
    reaches "$v"
    says "$v" /state '.devices | length == 1'
    refused "$v" changed_on_disk PATCH "/devices/$(device_id "$v")?confirm=now" '{"note":"over it"}'
    on "$v" 'cat /tmp/network >/etc/config/network; cat /tmp/wgrest >/etc/config/wgrest'
    wait_until 20 api "$v" PATCH "/devices/$(device_id "$v")?confirm=now" '{"note":"mended"}'
    reaches "$v"
}

# Somebody's `uci commit` ten times a second, and the page writes: both keep what they wrote.
commits_lose_nothing() {
    local v=$1 n
    on "$v" 'cat >/tmp/commits && uci set network.other=interface && uci set network.other.proto=none &&
        uci commit network && rm -f /tmp/lost && (sh /tmp/commits >/dev/null 2>&1 </dev/null &)' <<'COMMITS'
n=0
while [ $n -lt 300 ] && [ ! -e /tmp/enough ]; do
    n=$((n + 1))
    uci set network.other.n=$n
    uci commit network
    ucode -e 'sleep(100)'
    [ "$(uci get network.other.n)" = $n ] || echo "$n" >>/tmp/lost
done
COMMITS
    for n in $(seq 30); do
        api "$v" PATCH "/devices/$(device_id "$v")?confirm=now" "{\"note\":\"n$n\"}" >/dev/null
        says "$v" /state ".devices[0].note == \"n$n\"" || { echo "write $n of the page is lost"; return 1; }
    done
    on "$v" 'touch /tmp/enough; sleep 1; rm /tmp/enough; [ ! -e /tmp/lost ] || { cat /tmp/lost; exit 1; }
        uci delete network.other && uci commit network'
}

luci_clock_runs() {
    local v=$1
    luci_session "$v"
    luci "$v" set ',"config":"network","section":"globals","values":{"packet_steering":"1"}'
    luci "$v" apply ',"rollback":true,"timeout":90'
    refused "$v" change_pending PATCH "/devices/$(device_id "$v")?confirm=now" '{"note":"while LuCI waits"}'
    luci "$v" rollback ''
    wait_until 30 api "$v" PATCH "/devices/$(device_id "$v")?confirm=now" '{"note":"after it"}'
}

bad_rule_is_undone() {
    local v=$1 before said
    before=$(on "$v" 'uci export firewall')
    said=$(api "$v" PATCH "/networks/$NET" '{"port":51999}')
    echo "$said" | jq -e .confirm.id
    [ "$(on "$v" "uci get firewall.${NET}_port.dest_port")" = 51999 ]
    not reaches "$v"
    sleep 65
    same "$v" "$before" 'uci export firewall'
    [ "$(on "$v" "wg show $NET listen-port")" = 51820 ]
    wait_until 30 reaches "$v"
    # And when the keeper dies while it waits, the next one takes it back.
    api "$v" PATCH "/networks/$NET" '{"port":51999}' | jq -e .confirm.id
    on "$v" 'kill -9 $(pgrep -f "^/usr/bin/wgrest keep")'
    wait_until 40 healthy "$v"
    wait_until 30 reaches "$v"
    same "$v" "$before" 'uci export firewall'
}

# offloading VERSION 0|1. A router sends IPv6 of a device on only if its uplink takes every
# source, which is not what OpenWrt starts with.
offloading() {
    local v=$1
    on "$v" "uci set firewall.@defaults[0].flow_offloading=$2 &&
        uci set firewall.@defaults[0].flow_offloading_hw=$2 && uci commit firewall && fw4 reload
        uci set network.wan6.sourcefilter=0 && uci commit network && ubus call network reload"
    [ "$(on "$v" 'nft list table inet fw4 | grep -c "flowtable ft"')" = "$2" ]
    wait_until 30 on "$v" 'ip -6 route | grep -q "^default via"'
    wait_until 30 reaches "$v"
}

dead_exit_sends_nothing() {
    local v=$1 section address
    section=$(device_section "$v")
    # A router takes no new exit from a file; one may come with a backup of a server. Its
    # provider here never answers.
    on "$v" "mkdir -p /etc/wgrest/exits && printf '[Interface]\n# Name = gone\nPrivateKey = $(wg genkey)\nAddress = 10.64.0.2/32\n[Peer]\nPublicKey = $(wg genkey | wg pubkey)\nAllowedIPs = 0.0.0.0/0\nEndpoint = 10.0.2.2:18999\n' >/etc/wgrest/exits/7101.conf"
    stream "$v"
    flows "$v"
    on "$v" "uci set network.$section.wgrest_exit=7101 && uci commit network"
    address=$(sed -n 's/^Address = \([^,/]*\).*/\1/p' "$work/$v.conf")
    wait_until 20 on "$v" "ip rule | grep -q 'from $address iif $NET lookup 7101'"
    silent "$v"
}

dead_exit_off_again() {
    local v=$1
    stream_stop
    on "$v" "uci delete network.$(device_section "$v").wgrest_exit && uci commit network && rm /etc/wgrest/exits/7101.conf && /etc/init.d/wgrest restart"
    wait_until 40 healthy "$v"
    wait_until 30 reaches "$v"
}

pause_cuts_at_once() {
    local v=$1
    stream "$v"
    flows "$v"
    api "$v" POST "/devices/$(device_id "$v")/pause?confirm=now"
    silent "$v"
    stream_stop
    api "$v" POST "/devices/$(device_id "$v")/resume?confirm=now"
    wait_until 30 reaches "$v"
}

removal_cuts_at_once() {
    local v=$1
    stream "$v"
    flows "$v"
    api "$v" DELETE "/devices/$(device_id "$v")?confirm=now"
    silent "$v"
    stream_stop
    [ -z "$(on "$v" "wg show $NET peers")" ]
    rm "$work/$v.key"
    add_device "$v"
    client_up "$v"
    wait_until 30 reaches "$v"
}

# A stand-in for the engine: `fv run` makes an interface and serves the text socket.
engine_double() {
    local v=$1
    on "$v" "mkdir -p $ENGINE && printf '1.0.0\n\n' >${ENGINE%/*}/installed"
    to "$v" "$text_engine" "$ENGINE/text-engine"
    cat >"$work/fv" <<FV
#!/bin/sh
ip link show \$3 >/dev/null 2>&1 || ip link add \$3 type bridge
mkdir -p /var/run/forestvpn && rm -f /var/run/forestvpn/\$3.sock
exec $ENGINE/text-engine /var/run/forestvpn/\$3.sock
FV
    to "$v" "$work/fv" "$ENGINE/fv"
}

engine_runs() {
    local v=$1
    wait_until 40 on "$v" "pgrep -f 'text-engine /var/run/forestvpn/wgrest_wg1.sock'"
    on "$v" 'set -e
        [ "$(uci get network.wgrest_wg1.proto)" = none ]
        ubus call service list | grep -q "\"wgrest-fv-wgrest_wg1\""
        ip addr show wgrest_wg1 | grep "inet "
        # Not a kernel interface of WireGuard, neither ours nor netifd'"'"'s.
        ! wg show wgrest_wg1 2>/dev/null'
    # The keeper wrote the device to the socket and read it back: no fault is left.
    wait_until 40 says "$v" /live '.faults == []'
}

fvpnq_network() {
    local v=$1
    engine_double "$v"
    api "$v" POST "/networks?confirm=now" '{"engine":"fvpnq"}' | jq -e '.network.name == "wgrest_wg1"'
    api "$v" POST "/devices?confirm=now" \
        "{\"name\":\"laptop\",\"network\":\"wgrest_wg1\",\"public_key\":\"$(wg genkey | wg pubkey)\"}"
    engine_runs "$v"
}

not_on_a_router() {
    local v=$1
    refused "$v" package_owns_routing POST "/exits/forestvpn?confirm=now" \
        '{"location":"de","when_down":"block","devices":[],"spend_connection":true}'
    refused "$v" package_owns_routing POST "/exits/forestvpn/apps?confirm=now" '{"spend_connection":true}'
    refused "$v" engine_unavailable POST "/exits?confirm=now" \
        '{"name":"provider","file":"[Interface]","when_down":"block","devices":[]}'
    for verb in "forestvpn de --yes" pair link; do
        on "$v" "wgrest exit $verb 2>&1 </dev/null; true" | grep -x "ForestVPN is not available on this router yet."
    done
    on "$v" 'wgrest setup-link' | grep "http://"
    says "$v" /state '.apps.possible == false and .exits == []'
}

# Notes at boot whether the locks stand at the moment the first network appears.
watch_the_boot() {
    on "$1" 'cat >/etc/init.d/lab-watch && chmod +x /etc/init.d/lab-watch && /etc/init.d/lab-watch enable' <<WATCH
#!/bin/sh /etc/rc.common
START=11
start() {
	(until [ -e /sys/class/net/$NET ]; do :; done
	nft list table inet wgrest >/dev/null 2>&1 && echo shut >/tmp/boot || echo open >/tmp/boot) >/dev/null 2>&1 &
}
WATCH
}

comes_back() {
    local v=$1
    watch_the_boot "$v"
    restart "$v"
    [ "$(on "$v" 'cat /tmp/boot')" = shut ]
    wait_until 60 healthy "$v"
    wait_until 40 reaches "$v"
    engine_runs "$v"
}

# What the two processes hold at rest and what the package takes of the flash.
measured() {
    local v=$1
    sleep 10
    on "$v" 'for p in $(pgrep -f "^/usr/bin/wgrest"); do
            echo "$(tr "\0" " " </proc/$p/cmdline): $(grep -E "^(VmRSS|RssAnon)" /proc/$p/status | tr -s "\t\n" " ")"
        done
        ls -l /usr/bin/wgrest | awk "{print \"program on disk: \" \$5 \" bytes\"}"
        gzip -9 -c /usr/bin/wgrest | wc -c | awk "{print \"program compressed (what squashfs or jffs2 hold, about): \" \$1 \" bytes\"}"'
}

# by_file VERSION FOLDER: the package of a feed, installed as a file.
by_file() {
    local file
    case $1 in 24.10*) file=$(ls "$2"/*_x86_64.ipk) ;; *) file=$(ls "$2"/*_x86_64.apk) ;; esac
    to "$1" "$file" "/tmp/${file##*/}"
    case $1 in
        24.10*) on "$1" "opkg install /tmp/${file##*/}" ;;
        *) on "$1" "apk add --allow-untrusted /tmp/${file##*/}" ;;
    esac
}

upgrade_cuts_nobody() {
    local v=$1 before engine
    before=$(on "$v" 'uci export')
    engine=$(on "$v" 'pgrep -f text-engine')
    client "$v" ping -i 0.2 -w 20 "$(sed -n 's/^DNS = \([^,]*\).*/\1/p' "$work/$v.conf")" >"$work/$v.ping" &
    by_file "$v" "$work/newer"
    wait $! || true
    tail -n 2 "$work/$v.ping"
    grep -q ' 0% packet loss' "$work/$v.ping"
    wait_until 30 healthy "$v"
    [ "$(on "$v" 'pgrep -f text-engine')" = "$engine" ]
    on "$v" '/etc/init.d/wgrest enabled'
    same "$v" "$before" 'uci export'
}

# What is left is what UCI says, which netifd and fw4 go on with.
removal_leaves_the_router() {
    local v=$1 before
    before=$(on "$v" 'uci export')
    case $v in 24.10*) on "$v" 'opkg remove wgrest' ;; *) on "$v" 'apk del wgrest' ;; esac
    not on "$v" 'pgrep -f "^/usr/bin/wgrest"'
    not on "$v" "pgrep -f '^$ENGINE/text-engine'"
    not on "$v" 'nft list table inet wgrest 2>/dev/null'
    not on "$v" 'ls /etc/rc.d/*wgrest /var/run/wgrest 2>/dev/null | grep .'
    on "$v" 'nft list chain inet fw4 input_wan >/dev/null'
    same "$v" "$before" 'uci export'
    reaches "$v"
    # The uplink has no way in to the LAN side, as before.
    not curl -s -m 3 -o /dev/null "http://127.0.0.1:$(outside_port "$v")/"
    install_wgrest "$v"
    new_netifd "$v"
    wait_until 40 healthy "$v"
    wait_until 40 reaches "$v"
}

firmware_update_keeps_devices() {
    local v=$1 image before
    image=$(firmware "$v")
    before=$(api "$v" GET /state | jq -c '[.devices[].name]')
    to "$v" "$image" /tmp/firmware.img.gz
    on "$v" 'sysupgrade /tmp/firmware.img.gz' || true
    sleep 30
    answers "$v"
    sleep 10
    on "$v" 'test ! -e /usr/bin/wgrest'
    # netifd brings the network up from UCI without wgrest.
    wait_until 40 reaches "$v"
    install_wgrest "$v"
    wait_until 40 healthy "$v"
    [ "$(api "$v" GET /state | jq -c '[.devices[].name]')" = "$before" ]
    wait_until 40 reaches "$v"
}

keeper_rows() {
    local v=$1
    row "$v: the package installs, the service stays up and the page answers on the LAN" serves "$v"
    row "$v: a WireGuard client connects through the router and reaches the internet" connects "$v"
    row "$v: uci export is equal after browsing" browsing_changes_nothing "$v"
    row "$v: a LuCI edit is seen at the next look" luci_is_seen "$v"
    row "$v: a port changed in LuCI is opened in the firewall" luci_port_is_opened "$v"
    row "$v: one wrong line in UCI cuts nobody" wrong_line_cuts_nobody "$v"
    row "$v: uci commits while the page writes, and neither loses an edit" commits_lose_nothing "$v"
    row "$v: a write is refused while LuCI's undo clock runs" luci_clock_runs "$v"
    row "$v: a firewall change that cuts is undone after 60 s, also when the keeper dies" bad_rule_is_undone "$v"
    local flow
    for flow in 1 0; do
        row "$v: flow offloading is set to $flow" offloading "$v" $flow
        row "$v: offloading $flow: a device on a dead exit sends nothing by the uplink" dead_exit_sends_nothing "$v"
        stream_stop
        row "$v: offloading $flow: the exit is off again" dead_exit_off_again "$v"
        row "$v: offloading $flow: a pause cuts a device at once" pause_cuts_at_once "$v"
        stream_stop
        row "$v: offloading $flow: removing cuts a device at once" removal_cuts_at_once "$v"
        stream_stop
    done
    row "$v: a router is offered no exit and nothing of ForestVPN" not_on_a_router "$v"
    measured "$v" 2>&1 | sed "s/^/measured $v: /"
    row "$v: an fvpnq network runs under procd with proto none" fvpnq_network "$v"
    measured "$v" 2>&1 | sed "s/^/measured $v with an fvpnq network: /"
    row "$v: after a reboot the locks stand first, the page answers, the device connects and fvpnq runs" comes_back "$v"
    row "$v: an upgrade of the package cuts nobody" upgrade_cuts_nobody "$v"
    row "$v: removing the package leaves UCI, the VPN and the router's own firewall" removal_leaves_the_router "$v"
    row "$v: devices are intact after a firmware update with the two packages in the image and wgrest installed again" \
        firmware_update_keeps_devices "$v"
}
