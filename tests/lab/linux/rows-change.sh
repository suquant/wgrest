# Upgrades, the watchdog, the way out over SSH, and changes that could cut their maker off.
# shellcheck shell=bash

# --- upgrade: a good one and a broken one under a running ping ----------------------------------
boot up
client c-up
install_on up
phone c-up up phone
wait_for 30 loads c-up
server=$(inside up)
ping_on c-up "$server"
ping_on c-up "$SITE"
version() {
    within up 'wgrest --version'
}
within up 'wgrest upgrade --from /work/r301' >"$WORK/said" 2>&1 || fail "upgrade: $(cat "$WORK/said")"
grep -q 'wgrest 3.0.1 runs now' "$WORK/said" && [ "$(version)" = 'wgrest 3.0.1' ] ||
    fail "upgrade: $(cat "$WORK/said")"
within up '[ ! -e /usr/local/lib/wgrest/bin/prev/wgrest ] && [ ! -e /usr/local/lib/wgrest/new ] &&
    grep -q "\"seq\": 3000001" /usr/local/lib/wgrest/release.json && wg show wg0 >/dev/null' ||
    fail "upgrade: what is left"
ok "upgrade puts a newer signed release in place and watches it"

# refuses_upgrade ROW FOLDER WORDS
refuses_upgrade() {
    ! within up "wgrest upgrade --from /work/$2" >"$WORK/said" 2>&1 && grep -qF -- "$3" "$WORK/said" &&
        [ "$(version)" = 'wgrest 3.0.1' ] || fail "$1: $(cat "$WORK/said")"
    ok "$1"
}
refuses_upgrade "upgrade refuses an equal release" r301 'no newer release'
refuses_upgrade "upgrade refuses a lower release" good 'no newer release'
refuses_upgrade "upgrade refuses a list signed by another key" r302-other 'not signed by a release key'
refuses_upgrade "upgrade refuses a changed archive" r302-changed 'not the one of the release list'

! within up 'wgrest upgrade --from /work/r302' >"$WORK/said" 2>&1 || fail "a broken build was kept: $(cat "$WORK/said")"
grep -q 'did not start' "$WORK/said" && [ "$(version)" = 'wgrest 3.0.1' ] ||
    fail "a broken build: $(cat "$WORK/said")"
within up '[ ! -e /usr/local/lib/wgrest/bin/prev/wgrest ]' || fail "a broken build: what is left"
# The restart of the old one is not waited for.
wait_for 30 within up 'systemctl is-active --quiet wgrest' 
ping_end c-up "$server"
ping_end c-up "$SITE"
ok "a broken build goes back under a running ping with 0 lost"

pid=$(within up 'systemctl show -p MainPID --value wgrest')
ping_on c-up "$SITE"
within up "kill -STOP $pid"
restarted() {
    within up "systemctl is-active --quiet wgrest && [ \"\$(systemctl show -p MainPID --value wgrest)\" != $pid ]"
}
wait_for 120 restarted
ping_end c-up "$SITE"
ok "a keeper that hangs is replaced by the watchdog, 0 lost"

# --- somebody deletes the rules, or switches forwarding off ----------------------------------------
within up 'nft delete table inet wgrest && sysctl -qw net.ipv4.ip_forward=0'
repaired() {
    within up 'nft list table inet wgrest >/dev/null && [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]'
}
wait_for 90 repaired
wait_for 30 loads c-up
ok "deleted rules and switched-off forwarding are put back"

# --- a port changed from inside the tunnel comes back by itself ---------------------------------
within up 'mkdir -p /run/sshd /root/.ssh && ssh-keygen -A >/dev/null && /usr/sbin/sshd' || fail "sshd"
within c-up 'ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519' || fail "ssh key"
within c-up 'cat /root/.ssh/id_ed25519.pub' | docker exec -i "$TAG-up" sh -c 'cat >>/root/.ssh/authorized_keys'
# over_ssh CLIENT ADDRESS COMMAND
over_ssh() {
    within "$1" "timeout 60 ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 root@$2 '$3'"
}
over_ssh c-up "$server" 'wgrest network set wg0 --port 51999' >"$WORK/said" 2>&1 || true
within up 'wg show wg0 listen-port' | has -x 51999 || grep -q 'wgrest confirm' "$WORK/said" ||
    fail "port change: $(cat "$WORK/said")"
old_port() {
    [ "$(within up 'wg show wg0 listen-port')" = 51820 ]
}
wait_for 90 old_port
# A device that took the new port from the server's packets keeps it until the server says
# something from the old one, or the person switches the VPN off and on.
within c-up 'wg-quick down wg0 && wg-quick up wg0' >/dev/null 2>&1 || fail "dial again"
for _ in $(seq 40); do pings c-up "$server" && break; sleep 2; done
pings c-up "$server" ||
    fail "after the port came back: $(within c-up 'wg show') / $(within up 'wg show; wgrest device; journalctl -u wgrest --no-pager | tail -n 5')"
ok "a port changed from inside the tunnel comes back by itself"

# --- uninstall over SSH through the tunnel ------------------------------------------------------
boot gone
client c-gone
# The internet of this server: its default route leads to a machine that holds an address which
# lies on no network of the server.
docker run -d --name "$TAG-world" --privileged --network "$NEAR" "$TAG-host" sleep infinity >/dev/null
within world 'ip addr add 198.51.100.1/32 dev lo'
within gone "ip route replace default via $(ip_of world "$NEAR")"
within gone 'nft add table inet mine && nft add chain inet mine c && nft add rule inet mine c counter comment keep'
snapshot gone >"$WORK/before-gone"
install_on gone
phone c-gone gone admin
server=$(inside gone)
wait_for 30 pings c-gone "$server"

# A provider: a WireGuard server elsewhere that answers one question of a resolver.
docker run -d --name "$TAG-provider" --privileged --network "$NEAR" "$TAG-host" sleep infinity >/dev/null
server_key=$(within provider 'wg genkey')
provider_key=$(within provider 'wg genkey')
server_public=$(echo "$server_key" | docker exec -i "$TAG-provider" wg pubkey)
provider_public=$(echo "$provider_key" | docker exec -i "$TAG-provider" wg pubkey)
within provider "ip link add wg0 type wireguard && echo '$provider_key' >/etc/wireguard/key &&
    wg set wg0 listen-port 51820 private-key /etc/wireguard/key peer $server_public allowed-ips 10.99.0.2/32 &&
    ip addr add 10.99.0.1/24 dev wg0 && ip link set wg0 up"
cat >"$WORK/dns.py" <<'PY'
from socket import AF_INET, SOCK_DGRAM, socket
s = socket(AF_INET, SOCK_DGRAM)
s.bind(("10.99.0.1", 53))
while True:
    question, who = s.recvfrom(512)
    s.sendto(question[:2] + b"\x81\x80" + question[4:], who)
PY
docker cp "$WORK/dns.py" "$TAG-provider:/tmp/dns.py"
docker exec -d "$TAG-provider" python3 /tmp/dns.py
printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\nDNS = 10.99.0.1\nPostUp = touch /root/ran\n[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = 0.0.0.0/0\n' \
    "$server_key" "$provider_public" "$(ip_of provider "$NEAR")" >"$WORK/provider.conf"
docker cp "$WORK/provider.conf" "$TAG-gone:/root/provider.conf"
within gone 'wgrest exit add home /root/provider.conf' >"$WORK/said" 2>&1 || fail "exit add: $(cat "$WORK/said")"
within gone '[ ! -e /root/ran ] && ! grep -rq PostUp /etc/wgrest/exits' || fail "PostUp of an exit was kept or run"
ok "the PostUp line of a provider's file is neither kept nor run"
exit_says() {
    within gone 'wgrest exit' | has "home  $1"
}
# An exit is watched once a device leaves through it.
client c-away
phone c-away gone away --exit "$(within gone 'wgrest exit' | awk '$2 == "home" { print $1 }')"
wait_for 60 exit_says answers
wait_for 30 pings c-away 10.99.0.1
ok "a device leaves through an exit of a provider's file"

# The provider still answers WireGuard, and drops the rest.
within provider 'nft add table inet cut && nft add chain inet cut in "{ type filter hook input priority 0; }" &&
    nft add rule inet cut in udp dport 53 drop'
wait_for 120 exit_says 'The exit does not answer'
# The way that a direct device takes; one of an exit that is down must not take it.
pings c-gone 198.51.100.1 || fail "a direct device has no way out"
! pings c-away 198.51.100.1 || fail "a device of an exit that is down leaves from the server"
within provider 'wg show wg0 latest-handshakes' | has -E '[1-9][0-9]{8,}$' || fail "no handshake with the provider"
ok "a provider that answers WireGuard and drops the rest is down, and nothing of its device leaks"

! within gone 'echo n | wgrest uninstall' >"$WORK/said" 2>&1 || fail "uninstall went on after no"
grep -q 'Switched off.*away' "$WORK/said" && grep -q 'Nothing was changed' "$WORK/said" &&
    within gone 'systemctl is-active --quiet wgrest && [ -e /usr/local/bin/wgrest ]' ||
    fail "uninstall after no: $(cat "$WORK/said")"
ok "uninstall asks before devices of an exit lose it, and no changes nothing"

within gone 'mkdir -p /run/sshd /root/.ssh && ssh-keygen -A >/dev/null && /usr/sbin/sshd' || fail "sshd"
within c-gone 'ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519' || fail "ssh key"
within c-gone 'cat /root/.ssh/id_ed25519.pub' | docker exec -i "$TAG-gone" sh -c 'cat >>/root/.ssh/authorized_keys'
# The tunnel goes away under the login, which therefore hears nothing more.
over_ssh c-gone "$server" 'wgrest uninstall --yes' >"$WORK/said" 2>&1 || true
removed() {
    within gone '[ ! -e /usr/local/bin/wgrest ] && ! systemctl is-active --quiet remove-wgrest'
}
wait_for 60 removed
grep -q 'This login comes through wg0' "$WORK/said" || fail "uninstall over SSH: $(cat "$WORK/said")"
same gone "$WORK/before-gone"
within gone 'grep -q "^#~ # State = paused" /etc/wireguard/wg0.conf' || fail "the device of the exit is not switched off"
within gone 'cat /run/wgrest-uninstall.log' | has 'wgrest is removed' || fail "uninstall over SSH did not finish"
ok "uninstall over SSH through the tunnel finishes and gives back the first ruleset"
within gone 'systemctl enable --quiet --now wg-quick@wg0' || fail "wg-quick@wg0"
wait_for 40 pings c-gone "$server"
over_ssh c-gone "$server" true || fail "no SSH through wg-quick's tunnel"
! pings c-away "$server" || fail "the switched-off device connects"
ok "wg-quick@ then connects the same phone, and not the switched-off one"
gone up && gone c-up && gone gone && gone c-gone && gone c-away && gone provider && gone world
