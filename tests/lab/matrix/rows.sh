# Rows 1 to 7 of matrix.sh, and what all rows share: a server with wgrest on it and the device.
# The reboot and power rows are those of ../linux/machine.sh. Sourced.
# shellcheck shell=bash

SERVER=root@srv
DEVICE=root@dev

said() { echo "SAID: $*"; }

# A power cut is the emulator killed; the clock at a boot is the machine's own.
qemu_cut() {
    on "$1" sync 2>/dev/null || true
    stop_guest "${1#root@}"
    start_guest "${1#root@}"
}
qemu_clock() {
    stop_guest "${1#root@}"
    start_guest "${1#root@}" "${2}T12:00:00"
    wait_for 600 answers "${1#root@}"
}
POWER_CUT=qemu_cut
CLOCK=qemu_clock

# The device's traffic is what goes to the internet through the tunnel.
traffic() { on "$2" "ping -I wgmatrix -c1 -W2 $SITE"; }
traffic6() { on "$DEVICE" "ping -6 -I wgmatrix -c1 -W2 $SITE6"; }

# connect FILE: the device's file, as the server printed it, with the whole internet in it.
connect() {
    sed -e '/^DNS/d' -e '/^PersistentKeepalive/d' -e '/^AllowedIPs/a PersistentKeepalive = 5' "$1" |
        on "$DEVICE" 'wg-quick down wgmatrix 2>/dev/null; umask 077; cat >/etc/wireguard/wgmatrix.conf && wg-quick up wgmatrix'
    within_s 60 traffic srv "$DEVICE"
}

# What `wgrest device add` prints, without its words.
file_of() { grep -E '^(\[|[A-Za-z]+ = |$)'; }

# api NAME METHOD PATH [JSON]: the page's API of that server, with the login of its first link.
api() {
    local name=$1 method=$2 path=$3 body=${4:-}
    printf '%s' "$body" | netns curl -ksS --fail-with-body -X "$method" \
        -H "Authorization: Bearer $(cat "$W/token-$name")" -H 'Content-Type: application/json' \
        -H "Origin: https://198.51.100.${HOST[$name]}" \
        --data-binary @- "https://198.51.100.${HOST[$name]}/api/v1$path"
}

# first_login NAME: the setup link, a password chosen, a session. Nothing of it is printed.
first_login() {
    local name=$1 code password answer
    code=$(on "root@$name" 'wgrest setup-link' | sed -n 's|^https://.*/welcome#||p' | head -n1)
    [ -n "$code" ] || { echo "FAIL: no setup link"; return 1; }
    password=$(openssl rand -hex 16)
    # A refusal's body names its reason and holds no secret.
    answer=$(printf '{"code": "%s", "name": "matrix", "password": "%s"}' "$code" "$password" |
        netns curl -ksS --fail-with-body -H 'Content-Type: application/json' \
            -H "Origin: https://198.51.100.${HOST[$name]}" --data-binary @- \
            "https://198.51.100.${HOST[$name]}/api/v1/links/welcome") ||
        { echo "FAIL: first login refused: $answer"; return 1; }
    python3 -c 'import json,sys; print(json.load(sys.stdin)["session"])' <<<"$answer" >"$W/token-$name"
    api "$name" GET /state >/dev/null
}

# line_on NAME: the install line on a server, that and no other command.
line_on() {
    local out
    out=$(on "root@$1" "$LINE" 2>&1) || { echo "$out"; return 1; }
    echo "$out" | grep -v '/welcome#'
}

# Row 1 for one system, from the fresh image; leaves the disk for the other rows. Red: the line
# fails or makes no network, no login, no traffic, or the site sees another address than the server's.
installed_from_image() {
    local distro=$1
    make_guest srv "$distro" "" 1024
    up srv 600
    line_on srv
    on "$SERVER" 'systemctl is-active --quiet wgrest.service && wgrest --version'
    # Its /etc/nftables.conf would empty the rules of every program at the boot.
    on "$SERVER" '! systemctl is-enabled --quiet nftables.service 2>/dev/null' || { echo "FAIL: nftables.service is on"; return 1; }
    on "$SERVER" 'ip link show wg0 >/dev/null' || {
        on "$SERVER" 'journalctl -b -u wgrest -u wgrest-net | tail -n30; ausearch -m avc,user_avc -ts boot 2>&1 | tail -n15'
        echo "FAIL: $distro: the install line made no first network"
        return 1
    }
    first_login srv
    # For the rows that read the kernel; put there after the line, which does without it.
    on "$SERVER" 'command -v wg >/dev/null || { if command -v dnf >/dev/null; then dnf install -yq wireguard-tools; else apt-get update -q && apt-get install -yq wireguard-tools; fi; } >/dev/null 2>&1'
    on "$SERVER" 'wgrest device add matrix-device' | file_of >"$W/conf-$distro"
    connect "$W/conf-$distro"
    local out out6
    out=$(on "$DEVICE" "curl -sS -m 10 http://$SITE/")
    out6=$(on "$DEVICE" "curl -sS -m 10 -g http://[$SITE6]/")
    [ "$out" = "198.51.100.10" ] || { echo "FAIL: IPv4 came from '$out', not from the server"; return 1; }
    [[ $out6 == 2001:db8:77:* ]] || { echo "FAIL: IPv6 came from '$out6', not from the server"; return 1; }
    said "$distro: line, login, IPv4 and IPv6 through the server"
    on "$DEVICE" 'wg-quick down wgmatrix' >/dev/null 2>&1
    shut_down srv
    cp "$W/srv.qcow2" "$W/installed-$distro.qcow2"
    cp "$W/token-srv" "$W/token-$distro"
}

# server DISTRO: that installed server, running, and the device connected to it.
server() {
    local distro=$1
    [ -f "$W/installed-$distro.qcow2" ] || installed_from_image "$distro"
    make_guest srv "$W/installed-$distro.qcow2" "" 1024
    up srv 600
    cp "$W/token-$distro" "$W/token-srv"
    connect "$W/conf-$distro"
}

m_install() {
    local distro
    for distro in ${DISTROS:-debian13 ubuntu2404 fedora45}; do
        installed_from_image "$distro"
        # The line that lasts: a failure here names the system.
        echo "$distro done"
    done
}

# What stands on the server: the files that are wgrest's and WireGuard's, and the kernel.
state_of() {
    on "$SERVER" 'set -e
        cd /
        find etc/wireguard etc/wgrest var/lib/wgrest -type f ! -path "*/log*" ! -path "*/metrics*" ! -path "*/web/*" | sort | xargs sha256sum
        nft -s list ruleset
        for f in -4 -6; do
            ip $f rule
            # The prefix of the advertisements is the network'"'"'s, and comes when it comes.
            ip $f route show table all | sed "s/ expires [0-9]*sec//" | grep -v -e " proto ra " -e " cache " -e "^2001:db8:77::/64 " | sort
        done
        wg show all public-key; wg show all listen-port; wg show all allowed-ips
        sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding'
}

# Red: no traffic 60 s after a boot, or a file, a rule or a route that is not as before.
m_reboot() {
    local distro
    for distro in ${DISTROS:-debian13 ubuntu2404 fedora45}; do
        server "$distro"
        sleep 20
        state_of >"$W/before"
        down_and_back "$SERVER" "$DEVICE" reboot_of
        row_comes_back "$SERVER" "$DEVICE"
        sleep 20
        state_of >"$W/after"
        diff "$W/before" "$W/after" || { echo "FAIL: $distro: not as before the reboot and the power cuts"; return 1; }
        within_s 30 traffic6
        said "$distro: reboot, power cut, power cut with the service disabled"
    done
}

# capture TAG: every frame that the server sends, from now on.
capture() {
    setsid ip netns exec "$NS" tcpdump -i t-srv -Q in -U -n -w "$W/$1.pcap" >"$W/$1-dump.log" 2>&1 &
    echo $! >"$W/$1-dump.pid"
    wait_for 10 grep -q 'listening on' "$W/$1-dump.log"
}
capture_end() {
    sleep 2
    kill "$(cat "$W/$1-dump.pid")"
    rm "$W/$1-dump.pid"
    sleep 1
}
seen() { tcpdump -n -r "$W/$1.pcap" "$2" 2>/dev/null | wc -l; }

# The device sends five times a second to the addresses that only it goes to.
send_on() {
    on "$DEVICE" "nohup ping -I wgmatrix -i 0.2 $ONLY >/dev/null 2>&1 & nohup ping -6 -I wgmatrix -i 0.2 $ONLY6 >/dev/null 2>&1 &"
}
send_off() { on "$DEVICE" 'pkill -x ping || true'; }

# What leaves with an inner address of the VPN left the wrong way; the server's own pass.
INNER='src net 10.0.0.0/8 or src net fc00::/7'
TO_ONLY="dst host $ONLY or dst host $ONLY6"

# leak_row TAG FUNCTION...: a row of machine.sh with a capture around all of it. Red: one packet
# with an address of the VPN on the uplink, a capture that saw nothing, or no IPv6 afterwards.
leak_row() {
    local tag=$1 code=0 wrong
    shift
    server debian13
    capture "$tag"
    send_on
    "$@" "$SERVER" "$DEVICE" || code=1
    within_s 90 traffic6 || code=1
    sleep 5
    send_off
    capture_end "$tag"
    wrong=$(seen "$tag" "$INNER")
    echo "packets with an inner source: $wrong; packets to the device's addresses: $(seen "$tag" "$TO_ONLY")"
    [ "$(seen "$tag" "$TO_ONLY")" -gt 0 ] || { echo "FAIL: the capture saw nothing of the device"; return 1; }
    [ "$wrong" = 0 ] || { echo "FAIL: $wrong packets left with an address of the VPN"; return 1; }
    [ "$code" = 0 ] || return 1
    said "debian13: 0 packets the wrong way, IPv6 back"
}
m_forwarding() { leak_row forwarding row_reboot_forwarding; }
m_port() { leak_row port row_port_held; }
m_uplink() { leak_row uplink row_uplink_late; }

# A file of a provider whose server answers nothing.
dead_exit() {
    on "$SERVER" 'umask 077; printf "[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32, fd99::2/128\n[Peer]\nPublicKey = %s\nEndpoint = 203.0.113.99:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n" "$(wg genkey 2>/dev/null || openssl rand -base64 32)" "$(openssl rand -base64 32)" >/root/dead.conf
        wgrest exit add dead /root/dead.conf'
}

# Red: one packet of the device by the uplink, over the reboot and the cut; or no tunnel from the
# device afterwards, or a control that sees nothing, which would make the zero worthless.
m_dead_exit() {
    server debian13
    dead_exit
    on "$SERVER" 'wgrest device add on-dead --exit dead' >"$W/dead-said" 2>&1 || { cat "$W/dead-said"; return 1; }
    file_of <"$W/dead-said" >"$W/dead-conf" || { cat "$W/dead-said"; echo "FAIL: no file for the device"; return 1; }
    # Without an answer there is no traffic to wait for.
    sed -e '/^DNS/d' "$W/dead-conf" | on "$DEVICE" 'wg-quick down wgmatrix; umask 077; cat >/etc/wireguard/wgmatrix.conf && wg-quick up wgmatrix'
    send_on
    sleep 5
    # From the first moment that the interface exists: the capture is on before each boot.
    capture dead
    on "$SERVER" 'systemctl reboot' || true
    sleep 90
    wait_for 600 answers srv
    qemu_cut "$SERVER"
    wait_for 600 answers srv
    sleep 90
    on "$SERVER" 'wg show wg0 latest-handshakes' | awk '$2 > 0 { n++ } END { exit !n }' ||
        { echo "FAIL: the device has no tunnel to the server after the boots, so nothing is shown"; return 1; }
    capture_end dead
    local out
    out=$(seen dead "$TO_ONLY or $INNER")
    echo "packets of the device on the uplink: $out"
    [ "$out" = 0 ] || { echo "FAIL: $out packets of a device on a dead exit left by the uplink"; return 1; }
    # The same capture does see them once the device goes direct.
    on "$SERVER" 'wgrest exit remove dead'
    capture control
    sleep 20
    capture_end control
    send_off
    [ "$(seen control "$TO_ONLY")" -gt 0 ] || { echo "FAIL: the control saw nothing either"; return 1; }
    said "debian13: reboot and power cut, 0 packets of the device; control saw $(seen control "$TO_ONLY")"
}

# Red: the broken program stays, the server is not back, or the good one is taken back.
m_upgrade() {
    server debian13
    netns tar -C "$W/release" -cf - broken good | on "$SERVER" 'tar -C /root -xf -'
    BROKEN=/root/broken row_upgrade_power_cut "$SERVER" "$DEVICE"
    # A good one, and the power goes right after it was taken.
    on "$SERVER" 'wgrest upgrade --from /root/good'
    within_s 200 on "$SERVER" '[ ! -e /usr/local/lib/wgrest/bin/prev/wgrest ] && [ "$(wgrest --version)" = "wgrest 3.0.1" ]'
    down_and_back "$SERVER" "$DEVICE" power_cut
    [ "$(on "$SERVER" 'wgrest --version')" = "wgrest 3.0.1" ]
    said "broken build, cut in the trial and at once: 3.0.0 back; good one, cut after: 3.0.1"
}

# Red: a round after which the server is not back with traffic, a file does not read, the kernel
# has other peers than the file, or half a change shows.
m_power_loop() {
    server debian13
    row_power_cut_loop "$SERVER" "$DEVICE" | tee "$W/loop"
    said "debian13: $(tail -n1 "$W/loop") of power cuts, always back and whole"
}

# Red: no traffic at either date, a device ended or paused by it, or an expired certificate.
m_clocks() {
    local before after
    server debian13
    before=$(netns openssl s_client -connect 198.51.100.10:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -dates)
    row_clocks "$SERVER" "$DEVICE"
    after=$(netns openssl s_client -connect 198.51.100.10:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -dates)
    echo "certificate before: $before"
    echo "certificate after: $after"
    netns openssl s_client -connect 198.51.100.10:443 </dev/null 2>/dev/null | openssl x509 -noout -checkend 0
    if api srv GET /state >/dev/null; then
        said "the session of before lives"
    else
        said "the session of before ended, a new login is asked"
    fi
    [ "$before" = "$after" ] || said "the certificate changed"
    said "debian13: 1970 and 2099 at boot, traffic, no device out"
}

# Red: not enforcing, a step that fails, or a denial in the audit log that names us or what we
# start. Denials that the policy does not audit are seen only as the failing step.
m_selinux() {
    make_guest srv fedora45 "" 1024
    up srv 600
    on "$SERVER" '[ "$(getenforce)" = Enforcing ] && systemctl is-active --quiet auditd'
    line_on srv
    on "$SERVER" 'sleep 90; systemctl is-active --quiet wgrest'
    no_denial "$SERVER"
    first_login srv
    on "$SERVER" 'wgrest device add matrix-device' | file_of >"$W/conf-se"
    connect "$W/conf-se"
    dead_exit
    on "$SERVER" 'wgrest exit list; wgrest exit remove dead'
    down_and_back "$SERVER" "$DEVICE" reboot_of
    no_denial "$SERVER"
    dead_exit
    on "$SERVER" 'wgrest exit remove dead; wgrest uninstall --yes </dev/null'
    wait_for 120 on "$SERVER" '[ ! -e /usr/local/lib/wgrest ]'
    no_denial "$SERVER"
    on "$SERVER" '[ "$(getenforce)" = Enforcing ]'
    said "fedora45 enforcing: install, exits, reboot, uninstall, no denial of ours"
}
