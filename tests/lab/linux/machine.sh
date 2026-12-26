# The rows that need a machine that really boots: run them on a throwaway server over ssh, from
# the matrix or by hand. They reboot it, cut its power and set its clock. They refuse a container.
#
#   source tests/lab/linux/machine.sh
#   SSH='ssh -i key' row_reboot_forwarding root@server root@device
#
# SERVER has wgrest installed. DEVICE is another machine with WireGuard's tools; `row_connect
# SERVER DEVICE` makes it a device first. Each function returns 0 when its row holds.
# shellcheck shell=bash

MACHINE_ROWS=(
    "row_comes_back:power cut, traffic within 60 s of boot, also with wgrest.service disabled"
    "row_reboot_forwarding:reboot with forwarding already on"
    "row_port_held:reboot with a port held for 30 s"
    "row_uplink_late:reboot with an uplink that comes 60 s late: nothing leaks, IPv6 back"
    "row_upgrade_power_cut:a broken build goes back after a power cut, traffic included"
    "row_power_cut_loop:power cut in a loop of changes, 200 rounds"
    "row_clocks:clocks of 1970 and 2099"
    "row_selinux:install with SELinux enforcing"
    "row_idle_day:24 h of an idle install starts no request"
)

on() {
    local host=$1
    shift
    # shellcheck disable=SC2086
    ${SSH:-ssh} -o ConnectTimeout=5 -o BatchMode=yes "$host" "$@"
}

# within_s SECONDS COMMAND...
within_s() {
    local end=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || { echo "not in $((SECONDS - end + $1)) s: $*" >&2; return 1; }
        sleep 1
    done
}

real_machine() {
    if on "$1" 'systemd-detect-virt --container --quiet'; then
        echo "$1 is a container: this row reboots and would take its host down." >&2
        return 1
    fi
}

# The device's way to the server, inside the tunnel.
row_connect() {
    local server=$1 device=$2 inside
    inside=$(on "$server" "sed -n 's|^Address = \([0-9.]*\)/.*|\1|p' /etc/wireguard/wg0.conf | head -n1") || return 1
    on "$server" 'wgrest device add matrix-device' | grep -E '^(\[|[A-Za-z]+ = |$)' |
        sed -e '/^DNS/d' -e '/^PersistentKeepalive/d' -e "s|^AllowedIPs = .*|AllowedIPs = $inside/32|" -e "/^AllowedIPs/a PersistentKeepalive = 5" |
        on "$device" 'umask 077; cat >/etc/wireguard/wgmatrix.conf && { wg-quick down wgmatrix 2>/dev/null; wg-quick up wgmatrix; }' ||
        return 1
    within_s 20 traffic "$server" "$device"
}

traffic() {
    local inside
    inside=$(on "$2" "sed -n 's|^AllowedIPs = \([0-9.]*\)/32|\1|p' /etc/wireguard/wgmatrix.conf") || return 1
    on "$2" "ping -c1 -W2 $inside"
}

boot_id() {
    on "$1" 'cat /proc/sys/kernel/random/boot_id'
}

# Cuts the power: no unmount, no stop of any unit. POWER_CUT names a function that does it from
# outside the machine, as the matrix does by killing QEMU.
power_cut() {
    if [ -n "${POWER_CUT:-}" ]; then
        "$POWER_CUT" "$1"
        return
    fi
    on "$1" 'sync; echo 1 >/proc/sys/kernel/sysrq; (sleep 1; echo b >/proc/sysrq-trigger) >/dev/null 2>&1 &' || true
}

# down_and_back SERVER DEVICE COMMAND SECONDS: COMMAND takes the server down; after the new boot
# the device passes traffic within SECONDS.
down_and_back() {
    local server=$1 device=$2 before
    real_machine "$server" || return 1
    before=$(boot_id "$server") || return 1
    "$3" "$server"
    within_s 900 new_boot "$server" "$before" || return 1
    within_s "${4:-60}" traffic "$server" "$device" || return 1
    # The limit counts from the boot, not from the moment ssh answered.
    local up
    up=$(on "$server" 'cut -d. -f1 /proc/uptime') || return 1
    echo "traffic $up s after the boot"
    [ "$up" -le "${4:-60}" ]
}
new_boot() {
    local now
    now=$(boot_id "$1") && [ "$now" != "$2" ]
}
reboot_of() {
    on "$1" 'systemctl reboot' || true
}

row_comes_back() {
    down_and_back "$1" "$2" power_cut || return 1
    on "$1" 'systemctl disable --quiet wgrest.service' || return 1
    down_and_back "$1" "$2" power_cut
    local code=$?
    on "$1" 'systemctl enable --quiet --now wgrest.service'
    return $code
}

row_reboot_forwarding() {
    on "$1" 'echo net.ipv4.ip_forward=1 >/etc/sysctl.d/99-matrix.conf' || return 1
    down_and_back "$1" "$2" reboot_of && on "$1" '[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]'
    local code=$?
    on "$1" 'rm -f /etc/sysctl.d/99-matrix.conf'
    return $code
}

row_port_held() {
    on "$1" 'cat >/etc/systemd/system/matrix-hold.service <<UNIT
[Unit]
DefaultDependencies=no
Before=wgrest.service wgrest-net.service
[Service]
ExecStart=/usr/bin/python3 -c "import socket,time; s=socket.socket(type=2); s.bind((\"\",51820)); time.sleep(30)"
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable --quiet matrix-hold.service' || return 1
    down_and_back "$1" "$2" reboot_of 90
    local code=$?
    on "$1" 'systemctl disable --quiet matrix-hold.service; rm -f /etc/systemd/system/matrix-hold.service'
    return $code
}

# The uplink is set up 60 s after boot. A capture on the uplink's far side is the matrix's.
row_uplink_late() {
    on "$1" 'mkdir -p /etc/systemd/system/systemd-networkd.service.d &&
        printf "[Service]\nExecStartPre=/bin/sleep 60\n" >/etc/systemd/system/systemd-networkd.service.d/matrix.conf' || return 1
    down_and_back "$1" "$2" reboot_of 180 &&
        within_s 60 on "$1" 'ip -6 route show default | grep -q . || ! ip -6 addr show scope global | grep -q .'
    local code=$?
    on "$1" 'rm -rf /etc/systemd/system/systemd-networkd.service.d'
    return $code
}

# A broken build on trial: the power goes out in the middle of the 90 s, and right after the new
# program is in place. SERVER holds that release in the folder BROKEN, as `wgrest upgrade --from`
# takes it; its program must not be the installed one, and must not fail before the cut.
row_upgrade_power_cut() {
    local server=$1 device=$2 delay version
    version=$(on "$server" 'wgrest --version') || return 1
    for delay in 30 0; do
        # In a unit of its own: it waits out the trial, and the power goes while it does.
        on "$server" "systemd-run --quiet --collect wgrest upgrade --from ${BROKEN:-/root/broken}" || return 1
        within_s 60 on "$server" '[ -e /usr/local/lib/wgrest/bin/prev/wgrest ] && ! cmp -s /usr/local/lib/wgrest/bin/wgrest /usr/local/lib/wgrest/bin/prev/wgrest' || return 1
        sleep "$delay"
        down_and_back "$server" "$device" power_cut || return 1
        on "$server" '[ ! -e /usr/local/lib/wgrest/bin/prev/wgrest ]' || return 1
        [ "$(on "$server" 'wgrest --version')" = "$version" ] || { echo "not $version again" >&2; return 1; }
        echo "power cut $delay s into the trial: $version is back"
    done
}

# What holds after any cut: the file reads, the kernel has its peers, at most one device of the
# loop is there, and no file was found broken.
whole() {
    on "$1" 'set -e
        wg-quick strip wg0 >/dev/null
        list=$(wgrest device)
        [ "$(grep -c " cut-" <<<"$list" || true)" -le 1 ]
        for _ in $(seq 30); do
            [ "$(grep -c "^PublicKey" /etc/wireguard/wg0.conf)" != "$(wg show wg0 peers | wc -l)" ] || break
            sleep 1
        done
        [ "$(grep -c "^PublicKey" /etc/wireguard/wg0.conf)" = "$(wg show wg0 peers | wc -l)" ]
        log=$(journalctl -b -u wgrest -u wgrest-net)
        ! grep -q file_invalid <<<"$log" || exit 1'
}

row_power_cut_loop() {
    local server=$1 round end=$((SECONDS + ${MOST_SECONDS:-14400}))
    real_machine "$server" || return 1
    for round in $(seq 1 "${ROUNDS:-200}"); do
        [ "$SECONDS" -lt "$end" ] || break
        on "$server" "for n in \$(wgrest device | grep -o ' cut-[0-9-]*'); do wgrest device remove \$n >/dev/null; done
            (for i in \$(seq 500); do wgrest device add cut-$round-\$i; wgrest device remove cut-$round-\$i; done) >/dev/null 2>&1 &
            sleep \$((RANDOM % 5)).\$((RANDOM % 10))" || return 1
        down_and_back "$server" "$2" power_cut || { echo "round $round: not back" >&2; return 1; }
        whole "$server" || { echo "round $round: a broken state" >&2; return 1; }
        echo "round $round ok"
    done
    echo "$round rounds"
}

# Each of the two clocks, from the boot on: CLOCK names a function that boots SERVER with its
# clock at a date; without it the clock is set and the service started again. A device that ends
# in ten days stays while the clock cannot be trusted.
row_clocks() {
    local when code=0
    real_machine "$1" || return 1
    on "$1" "wgrest device add ends-soon --ends $(date -d '+10 days' +%F) >/dev/null" || return 1
    for when in '1970-01-02' '2099-01-01'; do
        on "$1" 'systemctl disable --quiet systemd-timesyncd chronyd 2>/dev/null; true'
        [ -z "${CLOCK:-}" ] || "$CLOCK" "$1" "$when" || code=1
        on "$1" "date -s $when >/dev/null && systemctl restart wgrest" || code=1
        on "$2" "wg-quick down wgmatrix; wg-quick up wgmatrix" >/dev/null 2>&1
        within_s 60 traffic "$1" "$2" || { echo "no traffic at $when" >&2; code=1; }
        on "$1" "wgrest device; date" || code=1
        on "$1" '! wgrest device | grep -E " (ends-soon|matrix-device) .*(Ended|Paused)"' ||
            { echo "a device is out at $when" >&2; code=1; }
    done
    on "$1" "date -s @$(date +%s) >/dev/null && systemctl restart wgrest" || code=1
    on "$2" "wg-quick down wgmatrix; wg-quick up wgmatrix" >/dev/null 2>&1
    within_s 60 traffic "$1" "$2" || code=1
    on "$1" 'systemctl enable --quiet --now systemd-timesyncd 2>/dev/null || systemctl enable --quiet --now chronyd 2>/dev/null; true'
    return $code
}

# On a Fedora or RHEL server without wgrest; LINE is the install line or that of a test release.
row_selinux() {
    on "$1" '[ "$(getenforce)" = Enforcing ]' || { echo "SELinux is not enforcing on $1" >&2; return 1; }
    on "$1" "${LINE:-curl -fsSL https://github.com/suquant/wgrest/releases/latest/download/install.sh | sh}" || return 1
    on "$1" 'sleep 90; systemctl is-active --quiet wgrest' && no_denial "$1"
}

# No denial in the audit log names us or a program that we start.
no_denial() {
    on "$1" 'all=$(ausearch -m avc,user_avc -ts boot 2>&1) || grep -q "no matches" <<<"$all" || { echo "$all"; exit 1; }
        ! grep -E "wgrest|wireguard|comm=\"(wg|nft|ip|iptables[^\"]*)\"|wg[0-9]\.conf" <<<"$all" || exit 1'
}

# Counts the connections that the server starts in DURATION (default 24h), its ssh left out.
row_idle_day() {
    on "$1" 'nft add table inet matrix && nft add chain inet matrix out "{ type filter hook output priority 0; }" &&
        nft add rule inet matrix out ct state new oifname != lo udp dport != { 67, 123, 546, 547 } counter comment requests &&
        nft add rule inet matrix out ct state new oifname != lo tcp flags syn counter comment requests' || return 1
    sleep "${DURATION:-24h}"
    on "$1" 'nft list table inet matrix; ! nft list table inet matrix | grep requests | grep -qv "packets 0 "'
    local code=$?
    on "$1" 'nft delete table inet matrix'
    return $code
}
