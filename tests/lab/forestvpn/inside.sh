#!/usr/bin/env bash
# Runs inside a machine that ../forestvpn.sh made: `inside.sh ROW [WORD]`. The last line it
# prints is what the row says; its status is whether it passed. No address and no name of a
# ForestVPN server is ever printed.
set -euo pipefail

url=https://127.0.0.1
token=wgr_contract-test-token-not-a-secret
# Addresses that lead nowhere: whatever goes to them by the uplink has gone beside the exit.
mark4=203.0.113.99
mark6=2001:db8::99
trace=https://1.1.1.1/cdn-cgi/trace
trace6='https://[2606:4700:4700::1111]/cdn-cgi/trace'
# A public file for measuring lines.
big=https://proof.ovh.net/files/10Mb.dat
big_size=10485760
S=/root/state
mkdir -p "$S"

fail() {
    echo "$*"
    exit 1
}
api() {
    curl -sk --fail-with-body -m 30 -X "$1" "$url/api/v1$2" -H "Origin: $url" -H 'Content-Type: application/json' \
        -H 'If-Match: *' -H "Authorization: Bearer $token" ${3:+-d "$3"}
}
live() { api GET /live | jq -r "$1"; }
ms() { date +%s%3N; }
seconds() { awk -v a="$1" 'BEGIN { printf "%.1f s", a / 1000 }'; }
# within SECONDS COMMAND...: 0 as soon as it succeeds.
within() {
    local end=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || return 1
        sleep 0.3
    done
}
must() {
    local what=$1
    shift
    within "$@" || fail "$what: not in ${1} s"
}
on() { ip netns exec "$@"; }
through() { on "${1:-phone}" curl -s -m 3 -o /dev/null "$trace"; }
open() { [ "$(live .exits.forestvpn.state)" = open ] && through; }
exit_pid() { systemctl show -p MainPID --value wgrest-exit; }
device() { cat "$S/$1.id"; }
address() { api GET /state | jq -r --arg i "$(device "$1")" '.devices[] | select(.id == $i) | .address4'; }

# machine NAME NUMBER: a device on its own wire, not yet connected to anything.
machine() {
    ip netns add "$1"
    ip -n "$1" link set lo up
    ip link add "to$2" type veth peer name p0 netns "$1"
    ip link set "to$2" up
    ip -n "$1" link set p0 up
    ip addr add "10.20$2.0.1/24" dev "to$2"
    ip -n "$1" addr add "10.20$2.0.2/24" dev p0
}

# stock NAME FILE ENDPOINT: the kernel's WireGuard in NAME, its socket there too, from a file.
stock() {
    ip -n "$1" link del wg1 2>/dev/null || true
    ip -n "$1" link add wg1 type wireguard
    sed -E "/^(Address|DNS|MTU) *=/d; s/^Endpoint = .*:/Endpoint = $3:/" "$2" | on "$1" wg setconf wg1 /dev/stdin
    local a
    for a in $(sed -n 's/^Address *= *//p' "$2" | tr ',' ' '); do
        ip -n "$1" addr add "$a" dev wg1 nodad 2>/dev/null || ip -n "$1" addr add "$a" dev wg1
    done
    ip -n "$1" link set wg1 mtu "$(sed -n 's/^MTU *= *//p' "$2")" up
    ip -n "$1" route add default dev wg1
    ip -n "$1" -6 route add default dev wg1
}

# add NAME: a device of that name; its file with the key filled in is $S/NAME.conf.
add() {
    (umask 077 && wg genkey >"$S/$1.key")
    local answer
    answer=$(api POST /devices "{\"name\":\"$1\",\"public_key\":\"$(wg pubkey <"$S/$1.key")\"}") || fail "add $1: $answer"
    jq -r .device.device.id <<<"$answer" >"$S/$1.id"
    jq -r .device.file <<<"$answer" | sed "s|<private key>|$(cat "$S/$1.key")|" >"$S/$1.conf"
}

# world systemd|children: wgrest as installed, its first network, the engine found, and two
# devices connected: `phone`, which the rows move, and `tablet`, which stays on Direct.
world() {
    # An IPv6 way out that leads nowhere, so that a packet beside the exit would be seen.
    echo 0 >/proc/sys/net/ipv6/conf/eth0/disable_ipv6
    ip -6 addr add fd00:9::2/64 dev eth0 nodad
    ip -6 neigh replace fd00:9::1 lladdr 02:00:00:00:00:01 dev eth0 nud permanent
    ip -6 route replace default via fd00:9::1 dev eth0
    printf '[Token]\n# Name = test\n# Kind = all\n# Hash = %s\n# Made = 1800000000\n' \
        "$(printf %s "$token" | sha256sum | cut -c1-64)" >/etc/wgrest/wgrest.conf
    chmod 600 /etc/wgrest/wgrest.conf
    if [ "$1" = systemd ]; then
        systemctl daemon-reload
        systemctl start wgrest.service
    else
        setsid -f wgrest keep </dev/null >>"$S/keep.log" 2>&1
    fi
    must "the page" 15 curl -skf -m 2 "$url/healthz"
    WGREST_ADDRESS=10.200.0.1 WGREST_RANGE=10.86.12.0/24 wgrest init >&2
    must "the page after init" 15 api GET /state
    machine phone 0
    machine tablet 1
    add phone
    add tablet
    stock phone "$S/phone.conf" 10.200.0.1
    stock tablet "$S/tablet.conf" 10.201.0.1
    must "phone through the tunnel" 20 on phone ping -c1 -W1 10.86.12.1
    must "tablet on Direct" 20 through tablet
    echo ready
}

# free_exit: turns the ForestVPN exit on for `phone`, told what it may cost; times and states.
free_exit() {
    local answer t states='' s
    answer=$(api POST /exits/forestvpn "{\"location\":\"smart\",\"when_down\":\"block\",\"devices\":[\"$(device phone)\"]}") &&
        fail "a Free connection was spent unasked"
    [ "$(jq -r .code <<<"$answer")" = free_connection_cost ] || fail "without spend_connection: $(jq -r .code <<<"$answer")"
    t=$(ms)
    answer=$(api POST /exits/forestvpn "{\"location\":\"smart\",\"when_down\":\"block\",\"devices\":[\"$(device phone)\"],\"spend_connection\":true}") ||
        fail "add the exit: $answer"
    jq -e '.faults == []' <<<"$answer" >/dev/null || fail "the change has faults: $(jq -c '[.faults[].code]' <<<"$answer")"
    while [ $(($(ms) - t)) -lt 90000 ]; do
        s=$(live .exits.forestvpn.state)
        [[ " $states " == *" $s "* ]] || states="$states $s"
        [ "$s" != open ] || break
        sleep 0.3
    done
    [ "$s" = open ] || fail "not open in 90 s, states:$states"
    echo "states:$states, open after $(seconds $(($(ms) - t)))"
}

row_engine() {
    local doc unit caps pid
    doc=$(api GET /engine)
    jq -e '.installed != null and .version == .installed and (.licence | length) > 100 and .publisher == "ForestVPN" and .available' \
        <<<"$doc" >/dev/null || fail "what is shown of the engine: $(jq -c '{installed, version, licence: (.licence | length)}' <<<"$doc")"
    free_exit >"$S/open"
    pid=$(exit_pid)
    unit=$(systemctl is-active wgrest-exit) || true
    [ "$unit" = active ] || fail "the unit is $unit"
    caps=$(awk '/^CapBnd/ { print $2 }' "/proc/$pid/status")
    # CAP_NET_ADMIN and CAP_NET_RAW.
    [ "$caps" = 0000000000003000 ] || fail "capabilities of fv: $caps"
    grep -q '^NoNewPrivs:[[:space:]]*1' "/proc/$pid/status" || fail "fv may gain rights"
    [ -z "$(nsenter -t "$pid" -m ls -A /etc/wireguard /etc/wgrest 2>/dev/null | grep -v ':$' || true)" ] ||
        fail "fv sees wgrest's or WireGuard's files"
    ! nsenter -t "$pid" -m touch /etc/wgrest-probe 2>/dev/null || fail "fv can write /etc"
    [ "$(tr '\0' '\n' <"/proc/$pid/cmdline" | grep -c -- --mesh)" = 0 ] || fail "--mesh without the apps"
    [ "$(journalctl -u wgrest-exit --no-pager | grep -c 'no ExecStart')" = 0 ] || fail "systemd logs the unit as broken"
    echo "fv $(jq -r .installed <<<"$doc"), licence shown, unit active with NET_ADMIN and NET_RAW only, sandbox closed"
}

# row_button: on a server without the program, the button of the page, with its real address.
row_button() {
    local code t doc
    setsid -f wgrest keep </dev/null >>"$S/keep.log" 2>&1
    must "the page" 15 curl -skf -m 2 "$url/healthz"
    code=$(wgrest setup-link | sed -n 's|.*/welcome#||p')
    token=$(api POST /links/welcome "{\"code\":\"$code\",\"name\":\"admin\",\"password\":\"a-long-password-for-this-run\"}" | jq -r .session)
    [ "$(api GET /engine | jq -r .installed)" = null ] || fail "there is a program before the button was pressed"
    t=$(ms)
    doc=$(curl -sk --fail-with-body -m 600 -X POST "$url/api/v1/engine/install" -H "Origin: $url" -H "Authorization: Bearer $token") ||
        fail "the button: $doc"
    t=$(($(ms) - t))
    doc=$(api GET /engine)
    jq -e '.installed != null and .version == .installed and (.licence | length) > 100 and
        (.url | startswith("https://downloads.fvpn.net/fv-files/"))' <<<"$doc" >/dev/null || fail "what is shown of it: $doc"
    echo "fv $(jq -r '"\(.installed), \(.size) bytes, from \(.url)"' <<<"$doc"), in $(seconds "$t")"
}

row_child() {
    local doc keeper
    doc=$(api GET /engine)
    jq -e '.installed != null and .version == .installed and (.licence | length) > 100' <<<"$doc" >/dev/null ||
        fail "what is shown of the engine"
    free_exit >"$S/open"
    keeper=$(pgrep -f '^wgrest keep$')
    pgrep -P "$keeper" -f '/fv up ' >/dev/null || fail "fv is not a child of the keeper"
    must "traffic by the exit" 30 through
    echo "fv $(jq -r .installed <<<"$doc") as the keeper's child, $(cat "$S/open")"
}

# sent_bare: how many packets of the device left by the uplink since the capture began.
bare() { tcpdump -r "$S/up.pcap" -n "dst host $mark4 or dst host $mark6" 2>/dev/null | wc -l; }
bare_dns() { tcpdump -r "$S/up.pcap" -n -A 'port 53' 2>/dev/null | grep -c wgrestmarker || true; }

# ask NAME: a resolver question from the phone to the address its file names.
ask() {
    on phone python3 - "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
name = b"".join(bytes([len(p)]) + p.encode() for p in [sys.argv[1], "example", "com"]) + b"\0"
s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + name + b"\x00\x01\x00\x01", ("10.86.12.1", 53))
sys.exit(0 if s.recv(512)[:2] == b"\x12\x34" else 1)
PY
}

row_free() {
    local own out v6
    setsid -f tcpdump -i eth0 -n -U -w "$S/up.pcap" </dev/null >/dev/null 2>&1
    sleep 1
    setsid -f ip netns exec phone ping -i 0.2 "$mark4" </dev/null >/dev/null 2>&1
    setsid -f ip netns exec phone ping -i 0.2 "$mark6" </dev/null >/dev/null 2>&1
    must "traffic by the exit" 30 through
    own=$(curl -s -m 10 "$trace" | sed -n 's/^ip=//p')
    out=$(on phone curl -s -m 10 "$trace" | sed -n 's/^ip=//p')
    [ -n "$own" ] && [ -n "$out" ] && [ "$own" != "$out" ] || fail "the address seen outside is this server's"
    # Asked again as a device does: one lost packet of the line is no fault.
    within 15 ask "wgrestmarker$RANDOM" || fail "no answer to the device's resolver question"
    v6=$(on phone curl -s -m 10 "$trace6" | sed -n 's/^ip=//p')
    [ "$v6" != fd00:9::2 ] || fail "IPv6 left by the server"
    placed() { [ -n "$(live '.forestvpn.city // empty')" ]; }
    within 20 placed || fail "no place shown"
    [ "$(live '.forestvpn.tier')" = free ] || fail "the plan is not shown as Free"
    sleep 2
    [ "$(bare)" = 0 ] || fail "$(bare) packets of the device went by the uplink"
    [ "$(bare_dns)" = 0 ] || fail "the device's resolver question went by the uplink"
    echo "$(cat "$S/open"); outside address is not ours; DNS by the exit; IPv6 $([ -n "$v6" ] && echo 'by the exit' || echo 'goes nowhere'), none beside; place shown"
}

# stop_row HOW: one way the exit stops. While the devices keep sending, and until it is back.
stop_row() {
    wait_open
    local before pid t s noticed='' cut='' back='' last
    before=$(bare)
    setsid -f ip netns exec tablet ping -D -i 0.2 -W 2 1.1.1.1 </dev/null >"$S/tablet.ping" 2>&1
    sleep 1
    pid=$(exit_pid)
    t=$(ms)
    case $1 in
    kill) kill -9 "$pid" ;;
    stop) systemctl stop wgrest-exit ;;
    hang) kill -STOP "$pid" ;;
    link) ip link del fvpn0 ;;
    clean) kill -TERM "$pid" ;;
    esac
    # Stopped, and then the unit has another process and the device gets out by it.
    while [ $(($(ms) - t)) -lt 120000 ]; do
        s=$(live .exits.forestvpn.state)
        [ -n "$noticed" ] || [ "$s" = open ] || noticed=$(($(ms) - t))
        if through; then
            last=$(exit_pid)
            if [ "$last" != 0 ] && [ "$last" != "$pid" ] && [ "$s" = open ]; then
                back=$(($(ms) - t))
                break
            fi
        else
            [ -n "$cut" ] || cut=$(($(ms) - t))
        fi
        sleep 0.2
    done
    # Its own ping is all this row started on the tablet.
    kill -INT $(ip netns pids tablet) 2>/dev/null || true
    sleep 1
    [ -n "$back" ] || fail "the device is not on again in 120 s (state $s)"
    [ "$(bare)" = "$before" ] || fail "$(($(bare) - before)) packets of the device went by the uplink"
    local lost
    # The last ones may still be on their way when it is ended.
    lost=$(awk '/packets transmitted/ { print $1 - $4 }' "$S/tablet.ping")
    [ -n "$lost" ] && [ "$lost" -le 3 ] || fail "the device on Direct lost ${lost:-all} of its pings"
    # A hung program is found in 30 s, or by three questions 15 s apart.
    if [ "$1" = hang ]; then
        [ -n "$noticed" ] && [ "$noticed" -le 50000 ] || fail "the page still says open after 50 s"
    fi
    echo "no packet beside; cut after $([ -n "$cut" ] && seconds "$cut" || echo never), on again after $(seconds "$back")$([ -z "$noticed" ] || echo "; page said not open after $(seconds "$noticed")"); Direct device lost $lost pings"
}
wait_open() { must "the exit open again" 90 open; }

# The capture would see a packet beside the exit: sent directly, the device's are there.
row_sees() {
    api PATCH "/devices/$(device phone)?confirm=now" '{"exit":"direct"}' >/dev/null || fail "direct"
    local before
    before=$(bare)
    seen() { [ "$(bare)" -gt "$before" ]; }
    must "the capture sees the device go directly" 15 seen
    api PATCH "/devices/$(device phone)?confirm=now" '{"exit":"forestvpn"}' >/dev/null || fail "back to the exit"
    wait_open
    echo "the capture sees the device's packets as soon as it is on Direct"
}

row_restart() {
    wait_open
    local t size web
    t=$(ms)
    # Slowed, so that it lasts past both restarts whatever the exit's speed is today.
    on phone curl -sf -m 200 --limit-rate 500k -o /dev/null -w '%{size_download}' "$big" >"$S/size" &
    local download=$!
    sleep 3
    systemctl restart wgrest
    must "the page after the keeper" 30 api GET /state
    sleep 2
    web=$(pgrep -P "$(systemctl show -p MainPID --value wgrest)" -f ' web$')
    kill -9 "$web"
    must "the page after web" 30 api GET /state
    kill -0 "$download" 2>/dev/null || {
        local rc=0
        wait "$download" || rc=$?
        fail "the download ended before both restarts (curl $rc, $(cat "$S/size") bytes): it proves nothing"
    }
    wait "$download" || fail "the download broke"
    size=$(cat "$S/size")
    [ "$size" = "$big_size" ] || fail "got $size of $big_size bytes"
    wait_open
    echo "a download of 10 MB went on through a restart of the keeper and a kill of web ($(seconds $(($(ms) - t))))"
}

# keep ANSWER: a risky change waits to be kept.
keep() {
    local id
    id=$(jq -r '.confirm.id // empty' <<<"$1")
    [ -z "$id" ] || api POST /confirm "{\"id\":$id}" >/dev/null || fail "keep the change"
}
engine() {
    local answer
    answer=$(api PATCH /networks/wg0 "{\"engine\":\"$1\"}") || fail "engine $1: $(jq -r .code <<<"$answer")"
    keep "$answer"
}
pings() { on "${1:-phone}" ping -c1 -W1 10.86.12.1; }
quiet_faults() { [ "$(api GET /live | jq -c .faults)" = '[]' ]; }
listen() { ss -lunH 'sport = :51820' | grep -q .; }

row_switch() {
    local t a b
    wait_open
    t=$(ms)
    engine fvpnq
    must "the unit of wg0" 30 systemctl is-active wgrest-fv@wg0
    must "phone on fvpnq" 30 pings
    a=$(($(ms) - t))
    must "tablet on fvpnq" 30 pings tablet
    must "phone by the exit over fvpnq" 30 through
    must "no fault on fvpnq" 30 quiet_faults
    ip -d link show wg0 | grep -q ' tun ' || fail "wg0 is not the engine's"
    t=$(ms)
    engine wireguard
    must "phone back on the kernel" 30 pings
    b=$(($(ms) - t))
    must "no fault on the kernel" 30 quiet_faults
    ! systemctl is-active wgrest-fv@wg0 >/dev/null || fail "the unit of wg0 still runs"
    [ ! -e /run/wgrest/fv/wg0.conf ] || fail "the engine file with the server's key stayed"
    engine fvpnq
    must "phone on fvpnq again" 30 pings
    echo "kernel to fvpnq $(seconds "$a"), back $(seconds "$b"), stock devices connected each time"
}

# said DEVICE FILTER: what /live says of it, once it says so; the keeper reads an engine every
# 10 s while nobody watches.
said() {
    local i
    i=$(device "$1")
    matches() { api GET /live | jq -e --arg i "$i" ".devices[\$i] | $2"; }
    within 30 matches "$i" "$2"
}
day() { api GET /live | jq --arg i "$(device phone)" '.devices[$i].day // 0'; }

row_counters() {
    local id doc now before rx
    id=$(device phone)
    said phone '.state == "online"' || fail "not shown as online: $(api GET /live | jq -c --arg i "$id" '.devices[$i] | {state, handshake}')"
    before=$(day)
    rx=$(on phone wg show wg1 transfer | awk '{ print $2 }')
    on phone curl -sf -m 90 -o /dev/null "$big" || fail "download"
    said phone ".day >= $before + $big_size" || fail "bytes of the day grew by $(($(day) - before)) for $big_size"
    doc=$(api GET /live | jq -c --arg i "$id" '.devices[$i]')
    now=$(date +%s)
    jq -e --argjson now "$now" '.state == "online" and .handshake <= $now and .handshake > $now - 200' <<<"$doc" >/dev/null ||
        fail "state and handshake: $(jq -c '{state, handshake}' <<<"$doc") at $now"
    # No more than the device received, and the headers.
    rx=$(($(on phone wg show wg1 transfer | awk '{ print $2 }') - rx))
    [ $((rx < 0 || $(day) - before <= rx * 2)) = 1 ] || fail "the day grew by $(($(day) - before)), the device received $rx"
    echo "online, handshake $((now - $(jq .handshake <<<"$doc"))) s old, $(($(day) - before)) bytes counted for a $big_size byte download"
}

# reaches SECONDS: how long until the phone is answered again.
reaches() {
    local t
    t=$(ms)
    must "phone answered" "$1" pings
    seconds $(($(ms) - t))
}

row_changes() {
    local id resume moved site old
    id=$(device phone)
    api POST "/devices/$id/pause?confirm=now" >/dev/null || fail "pause"
    ! pings || fail "a paused device gets through"
    api POST "/devices/$id/resume" >/dev/null || fail "resume"
    resume=$(reaches 25) || fail "after resume: $resume"
    old=$(address phone)
    api PATCH "/devices/$id?confirm=now" '{"address":"10.86.12.77"}' >/dev/null || fail "a new address"
    ! pings || fail "the old address still gets through"
    ip -n phone addr del "$old/32" dev wg1
    ip -n phone addr add 10.86.12.77/32 dev wg1
    ip -n phone route replace default dev wg1
    moved=$(reaches 25) || fail "after the new address: $moved"
    ip -n phone addr add 192.168.77.1/32 dev lo
    api PATCH "/devices/$id?confirm=now" '{"site_lan":["192.168.77.0/24"]}' >/dev/null || fail "a site range"
    local t
    t=$(ms)
    must "the range behind the device" 25 ping -c1 -W1 192.168.77.1
    site=$(seconds $(($(ms) - t)))
    echo "pause cuts at once, resume $resume, new address $moved, site range $site"
}

row_fvrestart() {
    local a b
    ping -c1 -W1 192.168.77.1 >/dev/null || fail "no site before"
    systemctl restart wgrest-fv@wg0
    sleep 1
    a=$(reaches 40) || fail "after a restart of fv run: $a"
    must "the site after a restart" 20 ping -c1 -W1 192.168.77.1
    kill -9 "$(systemctl show -p MainPID --value wgrest-fv@wg0)"
    sleep 1
    b=$(reaches 40) || fail "after a kill of fv run: $b"
    must "the site after a kill" 20 ping -c1 -W1 192.168.77.1
    pings tablet >/dev/null || must "tablet" 20 pings tablet
    listen || fail "the port is not listened on"
    api PATCH "/devices/$(device phone)?confirm=now" '{"site_lan":[]}' >/dev/null || fail "remove the site range"
    [ -z "$(ip route show 192.168.77.0/24)" ] || fail "the route of the site stayed"
    echo "restart of fv run: devices and site back after $a; kill -9: after $b"
}

# row_update: the button again, while a network and the exit run on an older version. What was
# fetched before stands in for it under another number; only the number differs.
row_update() {
    local at=/var/lib/wgrest/engine new code doc t lost before exit back
    new=$(head -n1 "$at/installed")
    runs() { [[ $(readlink "/proc/$(exit_pid)/exe") == *"/$1/fv" && $(readlink "/proc/$(systemctl show -p MainPID --value wgrest-fv@wg0)/exe") == *"/$1/fv" ]]; }
    mv "$at/$new" "$at/0.0.1"
    printf '0.0.1\n\n' >"$at/installed"
    systemctl restart wgrest
    must "both units on the old version" 60 runs 0.0.1
    must "phone on the old version" 40 pings
    wait_open
    code=$(wgrest setup-link | sed -n 's|.*/welcome#||p')
    token=$(api POST /links/welcome "{\"code\":\"$code\",\"name\":\"updater\",\"password\":\"a-long-password-for-this-run\"}" | jq -r .session)
    before=$(bare)
    # Not by `on`: the signal at the end has to reach ping and no shell around it.
    ip netns exec phone ping -i 0.2 -W1 10.86.12.1 >"$S/update.ping" &
    local ping=$!
    t=$(ms)
    doc=$(curl -sk --fail-with-body -m 600 -X POST "$url/api/v1/engine/install" -H "Origin: $url" -H "Authorization: Bearer $token") ||
        fail "the button: $doc"
    must "both units on the new version" 60 runs "$new"
    exit=$(ms)
    must "phone after the update" 40 pings
    must "the exit after the update" 60 open
    back=$(($(ms) - exit))
    # Past the minute in which a version that does not answer is taken back.
    sleep 75
    kill -INT "$ping"
    wait "$ping" || true
    lost=$(awk -F'[ /]' '/packets transmitted/ { print ($1 - $4) * 200 }' "$S/update.ping")
    runs "$new" && [ "$(head -n1 "$at/installed")" = "$new" ] || fail "the old version is back"
    [ "$(sed -n 2p "$at/installed")" = 0.0.1 ] || fail "no way back is kept"
    must "no fault after the update" 30 quiet_faults
    [ "$(bare)" = "$before" ] || fail "$(($(bare) - before)) packets beside the exit"
    echo "0.0.1 to $new with a network and the exit on it: devices without the server for $(seconds "$lost"), the exit back $(seconds "$back") after the change, nothing beside it, still there after its trial"
}

row_remove() {
    api DELETE "/devices/$(device tablet)?confirm=now" >/dev/null || fail "remove"
    sleep 1
    ! pings tablet || fail "a removed device gets through"
    echo "a removed device is cut at once"
}

# A second `fv` as the quantum client of this network: the file the page gives for it.
row_quantum() {
    machine quantum 2
    add quantum
    api GET "/devices/$(device quantum)/file?for=fvpnq" | jq -r .file |
        sed "s|<private key>|$(cat "$S/quantum.key")|; s/^Endpoint = .*:/Endpoint = 10.202.0.1:/" >"$S/quantum.conf"
    grep -q '^PostQuantum = require' "$S/quantum.conf" && grep -q '^Obfuscation = required' "$S/quantum.conf" ||
        fail "the file asks for neither"
    ip -n quantum route add default via 10.202.0.1
    setsid -f ip netns exec quantum /var/lib/wgrest/engine/"$(head -n1 /var/lib/wgrest/engine/installed)"/fv \
        run --iface qc0 --config "$S/quantum.conf" </dev/null >"$S/quantum.log" 2>&1
    must "the quantum client" 25 on quantum ping -c1 -W1 -I qc0 10.86.12.1
    marked() { [ "$(live ".devices[\"$(device quantum)\"].quantum")" = true ]; }
    must "shown as post-quantum" 20 marked
    # A device that was just rewritten starts a new session: up to 16 s.
    must "the stock device beside it" 25 pings
    echo "obfuscated and post-quantum: connected, shown as quantum, the stock device beside it goes on"
}

# The other server: it takes over a WireGuard file that dials this one, and moves it to fvpnq.
# other_server ENDPOINT: the file of device `office` of the first server is in $S/office.conf.
other_server() {
    sed -E "/^DNS/d; s/^Endpoint = .*:/Endpoint = $1:/; s|^AllowedIPs = .*|AllowedIPs = 10.86.12.0/24|; s|^Address = .*|Address = $(sed -n 's/^Address = \([^,]*\),.*/\1/p' "$S/office.conf")|" \
        "$S/office.conf" | sed 's/^\[Interface\]/&\nListenPort = 51821/' >/etc/wireguard/wg9.conf
    chmod 600 /etc/wireguard/wg9.conf
    ip link add lan0 type dummy
    ip addr add 192.168.99.1/24 dev lan0
    ip link set lan0 up
    found() { api GET /files | jq -e '.[] | select(.file == "wg9" and .broken == null)'; }
    must "the file is found" 20 found
    local answer
    answer=$(api POST /files/wg9/adopt '{"seen_commands":[]}') || fail "adopt: $answer"
    keep "$answer"
    answer=$(api PATCH "/networks/wg9?confirm=now" '{"engine":"fvpnq"}') || fail "engine: $answer"
    must "the unit of wg9" 30 systemctl is-active wgrest-fv@wg9
    echo adopted
}

office() {
    add office
    api PATCH "/devices/$(device office)?confirm=now" '{"site_lan":["192.168.99.0/24"]}' >/dev/null || fail "the office's range"
    cat "$S/office.conf"
}

# linked: both ends answer each other, and a device of this server reaches the other LAN.
row_linked() {
    local t
    t=$(ms)
    must "the other server's LAN" 40 ping -c1 -W1 192.168.99.1
    must "it from a device" 20 on phone ping -c1 -W1 192.168.99.1
    said office '.state == "online" and .handshake != null and (.quantum | not)' ||
        fail "the other server is shown as $(api GET /live | jq -c --arg i "$(device office)" '.devices[$i] | {state, quantum}')"
    echo "two wgrest servers with fvpnq at both ends, stock keys: a device reaches the other LAN after $(seconds $(($(ms) - t))); without a post-quantum key, obfuscation auto"
}

row_refusal() {
    wait_open
    local place state='' kept='' n=0 t
    for place in de-fra nl-ams gb-lon us-nyc sg-sin de-fra nl-ams; do
        api PATCH "/exits/forestvpn?confirm=now" "{\"location\":\"$place\",\"spend_connection\":true}" >/dev/null || fail "place $place"
        n=$((n + 1))
        t=$(ms)
        while [ $(($(ms) - t)) -lt 40000 ]; do
            state=$(live .exits.forestvpn.state)
            [ "$state" != used_up ] || break 2
            [ "$(live '.forestvpn.location')" != "$place" ] || [ "$state" != open ] || [ $(($(ms) - t)) -lt 25000 ] || break
            sleep 1
        done
    done
    # From 0.38 a refused change leaves the exit open at the place before it. What is refused then is a start that
    # cannot take up the connection it had.
    if [ "$state" = open ]; then
        through || fail "a refused change of the place cut the device"
        [ "$(live .forestvpn.refused_change.location)" = "$place" ] || fail "the refused place is not told"
        [ "$(live '.forestvpn.refused_change.again > now')" = true ] || fail "no time of the next try"
        [[ $(wgrest exit list) == *"$place could not be used"*"stays in"*"tries $place again at"* ]] || fail "the shell does not say it"
        kept=", the exit stayed open until a new connection was needed"
        api DELETE /exits/forestvpn >/dev/null || fail "remove the exit"
        rm /var/lib/wgrest/fvpn/session.conf || fail "no kept connection"
        api POST /exits/forestvpn "{\"location\":\"smart\",\"when_down\":\"block\",\"devices\":[\"$(device phone)\"],\"spend_connection\":true}" >/dev/null ||
            fail "add the exit again"
        used() { [ "$(live .exits.forestvpn.state)" = used_up ]; }
        must "the refusal after $n changes of the place" 60 used
    fi
    local doc until
    until=$(live .exits.forestvpn.until)
    [ "$until" -gt "$(date +%s)" ] || fail "no time of return"
    doc=$(api GET /live | jq -c --arg i "$(device phone)" '.devices[$i]')
    jq -e '.state == "no_internet" and .reason == "free_used_up" and .values.until != null' <<<"$doc" >/dev/null ||
        fail "the device is told $(jq -c '{state, reason}' <<<"$doc")"
    ! through || fail "the device still gets out"
    pings >/dev/null || fail "the device lost the server"
    through tablet || fail "the device on Direct is cut"
    local said
    said=$(wgrest exit list) || fail "the shell: exit list"
    [[ "$said" == *'used up until'* ]] || fail "the shell does not say it"
    echo "refused after $n changes of the place$kept: exit used up until $(date -u -d "@$until" +%H:%M) UTC, its device blocked and told, Direct goes on"
}

# The account: what can be said without one, and with one the row itself.
row_pair() {
    local code
    code=$(api POST /exits/forestvpn/apps '{"spend_connection":true}') && fail "apps without an account"
    [ "$(jq -r .code <<<"$code")" = link_needed ] || fail "apps without an account: $(jq -r .code <<<"$code")"
    code=$(api POST /exits/forestvpn/pair) || fail "no code: $(jq -r .code <<<"$code")"
    jq -e '(.code | length) > 5 and (.open | startswith("https://fvpn.net/add#")) and .until > now' <<<"$code" >/dev/null ||
        fail "the code is not one that can be typed"
    api DELETE /exits/forestvpn/pair >/dev/null || fail "give up pairing"
    echo ok
}

# The server's side of row 6; ../apps.sh plays the account and the app's device.
apps_code() { api POST /exits/forestvpn/pair | jq -r .code; }
apps_linked() {
    linked() { [ "$(live .forestvpn.linked)" = true ]; }
    must "linked" 60 linked
    echo linked
}
# apps_on: the switch, and every word the page goes through until the last one, with its time.
apps_on() {
    local t s last='' states=''
    t=$(ms)
    api POST /exits/forestvpn/apps '{"spend_connection":true}' >/dev/null || fail "apps on"
    while [ $(($(ms) - t)) -lt 90000 ]; do
        s=$(live '.apps.state // "none"')
        [ "$s" = "$last" ] || states="$states $s after $(seconds $(($(ms) - t))),"
        last=$s
        case $s in on | waiting | refused | unlinked) break ;; esac
        sleep 0.3
    done
    echo "${states# }"
    [ "$s" = on ] || [ "$s" = waiting ]
}
# apps_wg0 CONF HOST: `phone` leaves by a provider's file, `tablet` stays on Direct, both pinging
# a host beside the server; and the server pings the internet, to know its own line.
apps_wg0() {
    local id
    wgrest exit add lab "$1" >&2 || fail "add the provider's exit"
    id=$(wgrest exit list | awk '$2 == "lab" { print $1 }')
    api PATCH "/devices/$(device phone)?confirm=now" "{\"exit\":\"$id\"}" >/dev/null || fail "phone to the provider"
    must "phone by the provider" 60 through
    local d
    for d in phone tablet; do
        setsid -f ip netns exec "$d" ping -D -i 0.5 -W 3 "$2" </dev/null >"$S/$d.ping" 2>&1
    done
    setsid -f sh -c 'echo $$ >"$0.pid"; exec ping -i 0.5 -W 3 1.1.1.1' "$S/line" </dev/null >"$S/line.ping" 2>&1
    echo "phone on a provider's exit, tablet on Direct"
}
# apps_wg0_lost: what the two lost, and when (UTC): the gaps of more than 2 s.
apps_wg0_lost() {
    local d lost gaps out='' worst=0
    for d in phone tablet; do
        kill -INT $(ip netns pids "$d") 2>/dev/null || true
        sleep 4
        lost=$(awk '/packets transmitted/ { print $1 - $4 }' "$S/$d.ping")
        gaps=$(awk -F'[][]' '/bytes from/ { if (t && $2 - t > 2) printf " %s+%.0fs", strftime("%T", t, 1), $2 - t; t = $2 }' "$S/$d.ping")
        out="$out $d lost ${lost:-all}${gaps:+ (gaps$gaps)},"
        [ -n "$lost" ] && [ "$lost" -le 3 ] || worst=1
    done
    api PATCH "/devices/$(device phone)?confirm=now" '{"exit":"direct"}' >/dev/null || fail "phone back to Direct"
    wgrest exit remove lab >&2 || fail "remove the provider's exit"
    kill -INT "$(cat "$S/line.pid")" 2>/dev/null || true
    sleep 4
    echo "${out# } the server's own line$(awk '/packets transmitted/ { print " lost " $1 - $4 " of " $1 }' "$S/line.ping")"
    return "$worst"
}
# apps_left: what of the app's road is on the server.
apps_left() {
    local identity=gone
    [ ! -f /var/lib/wgrest/fvpn/machine.key ] || identity=kept
    echo "forwarding $(cat /proc/sys/net/ipv4/ip_forward)/$(cat /proc/sys/net/ipv6/conf/all/forwarding), nft tables $(nft list tables | awk '{ print $3 }' | tr '\n' ' '), our lines for fvpn0 $(nft list table inet wgrest | grep -c fvpn0 || true), iptables lines of fv $(iptables -S | grep -c fvpn || true), ip rules of the engine $(ip rule | grep -cE 'fvpn0|lookup 7100|^2619' || true), routes in 7100 $(ip route show table 7100 2>/dev/null | wc -l), fvpn0 $(ip -br link | grep -c '^fvpn0' || true), unit $(systemctl is-active wgrest-exit || true), identity $identity"
}
apps_off() { api DELETE /exits/forestvpn/apps >/dev/null || fail "apps off"; echo off; }
# The page's word is of the engine, which may not run by now: the server is linked all the same.
apps_unlink() {
    ! grep -qx none /var/lib/wgrest/account || { echo "not linked"; return 0; }
    api DELETE /exits/forestvpn/link >/dev/null || fail "unlink"
    grep -qx none /var/lib/wgrest/account || fail "still linked"
    echo unlinked
}

row_clean() {
    local answer
    # There is none where only the app's row ran.
    answer=$(api DELETE /exits/forestvpn) || [ "$(jq -r .code <<<"$answer")" = not_found ] || fail "remove the exit"
    sleep 3
    # The unit may run on: the row before asked for a pairing code, which holds it for 10 minutes.
    [ -z "$(ip rule | grep -E 'fvpn0|lookup 7100' || true)" ] || fail "a rule of the exit stayed"
    [ -z "$(ip route show table 7100 2>/dev/null)$(ip -6 route show table 7100 2>/dev/null)" ] || fail "a route of the exit stayed"
    # The engine goes on request only, with a password; root's socket is that.
    python3 - <<'PY' || fail "remove the engine"
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(60)
s.connect("/run/wgrest/keeper.sock")
s.sendall(json.dumps({"id": 1, "do": "engine_remove"}).encode() + b"\n")
sys.exit(0 if json.loads(s.makefile().readline())["reply"] == "done" else 1)
PY
    [ ! -e /var/lib/wgrest/engine ] || fail "the engine stayed"
    sleep 3
    ! systemctl is-active wgrest-exit >/dev/null || fail "the unit of the exit runs"
    ! ip link show fvpn0 >/dev/null 2>&1 || fail "fvpn0 stayed"
    local net
    for net in $(api GET /state | jq -r '.networks[].name'); do
        api DELETE "/networks/$net?confirm=now" >/dev/null || fail "remove $net"
    done
    sleep 3
    [ -z "$(systemctl list-units 'wgrest-*' --state=active --no-legend | awk '{ print $1 }' | grep -E 'exit|fv@' || true)" ] || fail "an engine unit runs"
    [ -z "$(ip -br link | grep -E '^(wg|fvpn)' || true)" ] || fail "an interface stayed"
    [ -z "$(ip rule | grep 'proto 119' || true)$(ip route show table all proto 119)$(ip -6 route show table all proto 119)" ] ||
        fail "rules or routes of ours stayed"
    [ -z "$(nft list tables | grep -v ' inet wgrest$' | grep -i fvpn || true)" ] || fail "a table of fv stayed"
    [ -z "$(iptables -S 2>/dev/null | grep -i fvpn || true)$(iptables -t nat -S 2>/dev/null | grep -i fvpn || true)" ] ||
        fail "a rule of fv in iptables stayed"
    [ -z "$(find /run/wgrest/fv /etc/wireguard -type f 2>/dev/null)" ] ||
        fail "a file with a network's key stayed: $(find /run/wgrest/fv /etc/wireguard -type f)"
    # What wgrest keeps on purpose: the identity at ForestVPN ("Turn off keeps the identity").
    echo "no unit, interface, rule, route or file of ours left; kept: the server's state, the guard table, the ForestVPN identity"
}

"$@"
