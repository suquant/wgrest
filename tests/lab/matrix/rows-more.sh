# Rows 8 to 10 of matrix.sh: taking over a network made by hand, other people's VPNs, aarch64
# and the idle day. Sourced.
# shellcheck shell=bash

# The script under `runcmd: - |` of a cloud-init file.
runcmd_of() {
    awk 'on && /^    |^$/ { print substr($0, 5); next } on { exit } /^  - \|$/ { on = 1 }' "$1"
}

# wg0's rules in both families, however they are spelled.
rules_of() {
    on "$SERVER" 'for t in iptables ip6tables; do echo "== $t"; $t -S FORWARD; $t -t nat -S POSTROUTING; done; echo "== nft"; nft -s list table inet wgrest'
}
# No rule of the hand-made file stands twice in its family.
doubled() { rules_of | awk '/^==/ { family = $2 } /^-A / { print family, $0 }' | sort | uniq -d; }

phone_works() {
    on "$DEVICE" "ping -I phone1 -c1 -W2 $SITE && ping -6 -I phone1 -c1 -W2 $SITE6 &&
        ping -I phone1 -c1 -W2 10.8.0.1 && ping -6 -I phone1 -c1 -W2 fd42:42:42::1"
}

# Red: phone1.conf offered or started, a rule lost or doubled, the phone without traffic over a
# family, wg-quick@wg0 still bringing wg0 up, another key or port, no connection after the reboot.
m_takeover() {
    local file=${WGREST_TAKEOVER:-$CACHE/takeover.yaml} seen commands wg0 names
    [ -f "$file" ] || { echo "FAIL: no start file of a hand-made wg0: set WGREST_TAKEOVER"; return 1; }
    echo "start file: $(sha256sum "$file")"
    make_guest srv ubuntu2404 "" 1024
    up srv 600
    # Its one question to the outside, the server's public address, is answered by the guest's.
    runcmd_of "$file" | on "$SERVER" 'cat >/root/start.sh; SERVER=198.51.100.10 bash /root/start.sh >/root/start.log 2>&1' ||
        { on "$SERVER" 'tail -5 /root/start.log'; return 1; }
    on "$SERVER" 'cat /etc/wireguard/phone1.conf' | sed -e '/^DNS/d' |
        on "$DEVICE" 'wg-quick down wgmatrix 2>/dev/null; umask 077; cat >/etc/wireguard/phone1.conf && wg-quick up phone1'
    within_s 60 phone_works
    on "$DEVICE" "nohup ping -I phone1 -i 0.2 $SITE >/root/kept.log 2>&1 &"

    line_on srv
    first_login srv
    api srv GET /files | tee "$W/found"
    echo
    names=$(python3 -c 'import json,sys; print(" ".join(sorted(f["file"] for f in json.load(sys.stdin) if not f["ours"])))' <"$W/found")
    # Recorded, and the other points are still walked: the row is red at its end.
    local offered=
    [ "$names" = wg0 ] || { offered=$names; echo "FAIL: offered as networks: $names (wg0 alone is one)"; }
    [ "$(api srv GET /state | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["networks"]))')" = 0 ] ||
        { echo "FAIL: a second network was made beside wg0"; return 1; }
    on "$SERVER" '! wg show phone1 2>/dev/null && ! systemctl is-active --quiet wg-quick@phone1'
    seen=$(api srv GET /files/wg0)
    commands=$(python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({"seen_commands": d["commands"]}))' <<<"$seen")
    wg0=$(on "$SERVER" 'wg show wg0 public-key')
    api srv POST /files/wg0/adopt "$commands"
    echo
    sleep 20
    phone_works
    echo "rules after the takeover:"
    rules_of
    [ -z "$(doubled)" ] || { echo "FAIL: doubled rules: $(doubled)"; return 1; }
    on "$DEVICE" 'pkill -INT -x ping; sleep 1; tail -3 /root/kept.log' | tee "$W/kept"
    grep -q ' 0% packet loss' "$W/kept" || said "lost over the takeover: $(grep -o '[0-9.]*% packet loss' "$W/kept")"
    added_after_takeover || return 1
    on "$SERVER" 'systemctl is-enabled wg-quick@wg0 || true; wg show wg0 listen-port; wg show wg0 preshared-keys | cut -f2 | grep -vc none'

    on "$SERVER" 'systemctl reboot' || true
    sleep 15
    wait_for 600 answers srv
    # The phone is as it was: no new code, not even a new start of it.
    within_s 90 phone_works
    on "$SERVER" "set -e
        ! systemctl is-enabled --quiet wg-quick@wg0
        ! systemctl is-active --quiet wg-quick@wg0
        [ \"\$(wg show wg0 public-key)\" = '$wg0' ]
        [ \"\$(wg show wg0 listen-port)\" = 51820 ]
        [ \"\$(wg show wg0 preshared-keys | grep -vc '(none)')\" = 1 ]
        ! wg show phone1 2>/dev/null"
    echo "rules after the reboot:"
    rules_of
    [ -z "$(doubled)" ] || { echo "FAIL: doubled rules after the reboot: $(doubled)"; return 1; }
    on "$DEVICE" 'wg-quick down phone1' >/dev/null 2>&1
    [ -z "$offered" ] || { echo "FAIL: all but point 1 hold; offered as networks: $offered"; return 1; }
    said "ubuntu2404: wg0 taken over in the page's API, all five points"
}

# A device added after the takeover lies in wg0 and connects over UDP 51820.
added_after_takeover() {
    local key public made
    key=$(on "$DEVICE" 'wg genkey')
    public=$(on "$DEVICE" "echo '$key' | wg pubkey")
    made=$(api srv POST /devices "{\"name\":\"laptop\",\"public_key\":\"$public\"}") || return 1
    python3 -c 'import json,sys; print("\n".join(l for l in json.load(sys.stdin)["device"]["file"].splitlines() if not l.startswith("DNS")).replace("<private key>", sys.argv[1]))' \
        "$key" <<<"$made" | on "$DEVICE" 'wg-quick down phone1 >/dev/null 2>&1; umask 077; cat >/etc/wireguard/after1.conf &&
        grep -q "^Endpoint = .*:51820$" /etc/wireguard/after1.conf && wg-quick up after1 >/dev/null 2>&1' || return 1
    on "$SERVER" "grep -qF '$public' /etc/wireguard/wg0.conf" || { echo "FAIL: the new device is not in wg0"; return 1; }
    within_s 30 on "$DEVICE" 'ping -I after1 -c1 -W2 10.8.0.1' || return 1
    on "$DEVICE" 'wg-quick down after1 && wg-quick up phone1' >/dev/null 2>&1
}

# A server that another tool made stays as it is, and wgrest says what it found. Red: neither
# tool installs, or one of them no longer runs after the line.
m_neighbours() {
    make_guest srv ubuntu2404 "" 1536
    up srv 600
    on "$SERVER" 'set -e
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -q >/dev/null && apt-get install -yq docker.io curl git >/dev/null
        useradd -m pi
        curl -fsSL https://install.pivpn.io >/root/pivpn.sh
        printf "%s\n" USING_UFW=0 pivpnforceipv6=0 IPv4dev=enp0s2 install_user=pi install_home=/home/pi VPN=wireguard \
            pivpnPORT=51820 pivpnDNS1=1.1.1.1 pivpnHOST=198.51.100.10 UNATTUPG=0 >/root/pivpn.vars
        sed -i "s/^IPv4dev=.*/IPv4dev=$(ip -4 route show default | awk "{print \$5; exit}")/" /root/pivpn.vars' ||
        { echo "FAIL: the guest could not be prepared"; return 1; }
    local pivpn=yes easy=yes
    on "$SERVER" 'timeout 900 bash /root/pivpn.sh --unattended /root/pivpn.vars >/root/pivpn.log 2>&1 && [ -f /etc/wireguard/wg0.conf ]' ||
        { pivpn=no; on "$SERVER" 'tail -20 /root/pivpn.log'; }
    on "$SERVER" 'docker run -d --name wg-easy --restart unless-stopped --cap-add NET_ADMIN --cap-add SYS_MODULE \
            --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.src_valid_mark=1 \
            -e INIT_ENABLED=true -e INIT_USERNAME=matrix -e INIT_PASSWORD="$(openssl rand -hex 16)" \
            -e INIT_HOST=198.51.100.10 -e INIT_PORT=51821 -e INSECURE=true -e DISABLE_IPV6=true \
            -v wg-easy:/etc/wireguard -v /lib/modules:/lib/modules:ro -p 51821:51820/udp -p 51831:51821/tcp \
            ghcr.io/wg-easy/wg-easy:15 >/dev/null && sleep 40 && docker exec wg-easy wg show wg0 public-key >/dev/null' ||
        { easy=no; on "$SERVER" 'docker logs --tail 20 wg-easy 2>&1 || true'; }
    echo "installed without questions: PiVPN $pivpn, wg-easy $easy"
    [ "$pivpn$easy" != nono ] || { echo "FAIL: neither installs without questions"; return 1; }
    local theirs='cat /etc/wireguard/*.conf 2>/dev/null | sha256sum; wg show all listen-port; docker exec wg-easy wg show all public-key 2>/dev/null; iptables -S | grep -v -i wgrest; iptables -t nat -S'
    on "$SERVER" "$theirs" >"$W/theirs"
    line_on srv | tee "$W/said"
    sleep 30
    first_login srv
    api srv GET /files
    echo
    on "$SERVER" 'wgrest check || true; wgrest device; wg show all listen-port'
    on "$SERVER" "$theirs" | grep -v '^wg[0-9]*.51822$' >"$W/theirs-after" || true
    diff <(grep -v -E 'wgrest|^wg[1-9]' "$W/theirs") <(grep -v -E 'wgrest|^wg[1-9]' "$W/theirs-after") ||
        echo "note: the lines above differ; docker's own chains may have grown by our tagged rules"
    [ "$pivpn" = no ] || on "$SERVER" 'wg show wg0 listen-port | grep -qx 51820 && systemctl is-active --quiet wg-quick@wg0'
    [ "$easy" = no ] || on "$SERVER" 'docker exec wg-easy wg show wg0 public-key >/dev/null'
    said "ubuntu2404: PiVPN $pivpn, wg-easy $easy; left running; said: $(grep -i -m3 -E 'wireguard|port|wg0' "$W/said" | paste -sd' ' -)"
}

# Red: the line fails on arm64, or no traffic after the install or after the reboot.
m_arm() {
    build 3.0.0 aarch64
    release "$W/release/arm" 3.0.0 aarch64
    cp "$W/release/install.sh" "$W/release/arm/"
    LINE="curl -fsSL http://$GW:8000/arm/install.sh | sed 's|:8000\$|:8000/arm|' | sh"
    make_guest arm ubuntu2404arm "" 1024
    up arm 1800
    on root@arm '[ "$(uname -m)" = aarch64 ]'
    line_on arm
    within_s 600 on root@arm 'systemctl is-active --quiet wgrest.service'
    on root@arm 'wgrest device add matrix-device' >"$W/arm-said" 2>&1 || { cat "$W/arm-said"; echo "FAIL: no device on arm64"; return 1; }
    file_of <"$W/arm-said" >"$W/conf-arm" || { cat "$W/arm-said"; echo "FAIL: no file for the device"; return 1; }
    connect "$W/conf-arm"
    on root@arm 'systemctl reboot' || true
    sleep 60
    wait_for 1800 answers arm
    within_s 300 traffic arm "$DEVICE"
    said "ubuntu2404 arm64 under full emulation: install, connect, reboot, connect; traffic $(on root@arm 'cut -d. -f1 /proc/uptime') s after boot"
    on "$DEVICE" 'wg-quick down wgmatrix' >/dev/null 2>&1
    stop_guest arm
}

# The memory of every process of wgrest in kB, in all and each by itself, and the processor time of its units.
usage() {
    on root@idle 'for p in $(pgrep -x wgrest); do
            echo "$(tr "\0" " " </proc/$p/cmdline | cut -d" " -f2) $(cat /proc/$p/smaps_rollup | tr "\n" " ")"
        done | awk "{ for (i = 2; i < NF; i++) { if (\$i == \"Pss:\") p = \$(i + 1); if (\$i == \"Pss_Anon:\") a = \$(i + 1); if (\$i == \"Pss_File:\") f = \$(i + 1) }
            s += p; each = each \" \" \$1 \"=\" p \"(anon \" a \", file \" f \")\" } END { print \"pss_kB=\" s each }"
        systemctl show -p CPUUsageNSec --value wgrest.service | sed s/^/cpu_ns=/'
}

# A server of its own, idle for DURATION. Red: one packet leaves it, its ssh, address
# configuration, neighbour discovery and the kernel's reports of its multicast groups left out.
m_idle() {
    local start end
    make_guest idle debian13 "" 640
    up idle 600
    # What the system itself asks now and then is switched off, so that what is counted is ours.
    on root@idle 'systemctl disable --now --quiet systemd-timesyncd apt-daily.timer apt-daily-upgrade.timer fstrim.timer apt-listchanges.timer 2>/dev/null; true'
    line_on idle
    sleep 120
    start=$(usage)
    echo "at the start: $start"
    setsid ip netns exec "$NS" tcpdump -i t-idle -Q in -U -n -w "$W/idle.pcap" \
        'not arp and not icmp6 and not (udp and (port 67 or port 547)) and not (tcp src port 22) and not ip6 dst ff02::16' >"$W/idle-dump.log" 2>&1 &
    echo $! >"$W/idle-dump.pid"
    # What it used is told also when the row is red.
    local red=0
    DURATION=${DURATION:-6h} row_idle_day root@idle || red=1
    end=$(usage)
    kill "$(cat "$W/idle-dump.pid")"
    sleep 1
    echo "at the end: $end"
    local packets
    packets=$(tcpdump -n -r "$W/idle.pcap" 2>/dev/null | tee "$W/idle.txt" | wc -l)
    head -20 "$W/idle.txt"
    [ "$packets" = 0 ] || { echo "FAIL: $packets packets left the idle server"; return 1; }
    [ "$red" = 0 ] || { echo "FAIL: the idle server started a connection"; return 1; }
    said "debian13 idle ${DURATION:-6h}: no request; $(paste -sd' ' <<<"$start") -> $(paste -sd' ' <<<"$end")"
    stop_guest idle
}
