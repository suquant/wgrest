# The rows that a container with systemd shows. run.sh sources this: it has the release folders,
# `ok`, `image` and `machine`.
# shellcheck shell=bash

# Two networks: `near` with the clients and the server's uplink, and `far`, which a client
# reaches only through the server.
NEAR=$TAG-near
FAR=$TAG-far
docker network create "$NEAR" >/dev/null
docker network create --internal "$FAR" >/dev/null
docker run -d --name "$TAG-site" --network "$FAR" "$TAG-host" \
    sh -c 'mkdir /site && echo through-the-tunnel >/site/marker && exec python3 -m http.server 8000 -d /site' >/dev/null

ip_of() {
    docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$TAG-$1"
}
SITE=$(ip_of site "$FAR")

within() {
    local name=$TAG-$1
    shift
    docker exec "$name" bash -c "$*"
}

# boot NAME [IMAGE]: a machine with systemd.
boot() {
    machine "$1"
    docker run -d --name "$TAG-$1" --hostname "$1" --privileged --cgroupns=private --tmpfs /run \
        --tmpfs /run/lock -v "$WORK/m-$1:/work" --network "$NEAR" "$TAG-${2:-host}" >/dev/null
    docker network connect "$FAR" "$TAG-$1"
    wait_for 90 booted "$1"
    # A server is not a container: wgrest would leave its ufw and firewalld to a host.
    within "$1" 'rm -f /.dockerenv' 
}
booted() {
    within "$1" 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"'
}
# paste MACHINE SHELL RELEASE
paste() {
    within "$1" "RELEASE=$3; . /work/serve.sh; curl -fsSL http://127.0.0.1:8000/install.sh | $2" 2>&1
}
# install MACHINE: the server's address is known to `init`, then the line.
install_on() {
    within "$1" "mkdir -p /etc/wgrest && printf '[Server]\n# Address = %s\n' $(ip_of "$1" "$NEAR") >/etc/wgrest/setup.conf"
    paste "$1" sh good >"$WORK/said-$1" || fail "install on $1: $(cat "$WORK/said-$1")"
}
gone() {
    docker rm -f -v "$TAG-$1" >/dev/null
}

# client NAME: a machine that dials in, with the stock tools.
client() {
    docker run -d --name "$TAG-$1" --privileged --network "$NEAR" \
        --sysctl net.ipv6.conf.all.disable_ipv6=0 "$TAG-host" sleep infinity >/dev/null
}
# dial CLIENT FILE: brings the device's file up with wg-quick. It names no resolver here.
dial() {
    docker cp "$2" "$TAG-$1:/etc/wireguard/wg0.conf"
    within "$1" 'sed -i "/^DNS/d" /etc/wireguard/wg0.conf && wg-quick up wg0' >/dev/null 2>&1 ||
        fail "$1 cannot bring up $(cat "$2")"
}
# phone CLIENT MACHINE DEVICE [option of `device add`...]
phone() {
    local client=$1 machine=$2 device=$3
    shift 3
    within "$machine" "wgrest device add $device $*" >"$WORK/added" 2>&1 || fail "device add: $(cat "$WORK/added")"
    grep -E '^(\[|[A-Za-z]+ = |$)' "$WORK/added" >"$WORK/$device.conf"
    dial "$client" "$WORK/$device.conf"
}
# inside MACHINE: the server's address in its tunnel.
inside() {
    within "$1" "sed -n 's|^Address = \([0-9.]*\)/.*|\1|p' /etc/wireguard/wg0.conf | head -n1"
}
# loads CLIENT: a page that lies behind the server.
loads() {
    [ "$(within "$1" "curl -fsS -m 5 http://$SITE:8000/marker" 2>/dev/null)" = through-the-tunnel ]
}
pings() {
    within "$1" "ping -c1 -W2 $2" >/dev/null 2>&1
}
# snapshot MACHINE: what stands in the kernel that is not the machine's own links.
snapshot() {
    within "$1" 'nft -s list ruleset; ip -4 rule; ip -6 rule; ip -4 route show table all; ip -br link show type wireguard'
}
# same MACHINE BEFORE: the kernel is as it was.
same() {
    snapshot "$1" >"$WORK/after"
    diff "$2" "$WORK/after" || fail "$1: the kernel is not as before"
}
# ping_on CLIENT ADDRESS: five a second until ping_end.
ping_on() {
    within "$1" "nohup ping -i 0.2 $2 >/tmp/ping-$2 2>&1 &"
}
# ping_end CLIENT ADDRESS: none may have been lost.
ping_end() {
    within "$1" "pkill -INT -f 'ping -i 0.2 $2'; sleep 1; cat /tmp/ping-$2" >"$WORK/ping" || true
    grep -qE ' 0% packet loss' "$WORK/ping" || fail "ping lost packets: $(tail -n 3 "$WORK/ping")"
}

# --- every system of the list: the line, a phone, a second init, the way out -------------------
declare -A KEYS
# distro NAME BASE
distro() {
    local name=$1 m=m-$1 c=c-$1 key units
    image "$name" "$2"
    boot "$m" "$name"
    client "$c"
    within "$m" 'nft add table inet mine && nft add chain inet mine c && nft add rule inet mine c counter comment keep'
    snapshot "$m" >"$WORK/before-$name"
    install_on "$m"
    within "$m" 'systemctl is-active --quiet wgrest.service wgrest-net.timer &&
        systemctl is-enabled --quiet wgrest.service wgrest-net.service wgrest-net.timer wgrest-rescue.service &&
        [ "$(systemctl show -p Type --value wgrest)" = notify ] &&
        [ "$(systemctl show -p WatchdogUSec --value wgrest)" = 1min ] && id wgrest >/dev/null' ||
        fail "$name: after install: $(cat "$WORK/said-$m")"
    phone "$c" "$m" phone
    wait_for 30 loads "$c"
    ok "$name: the line installs, a stock client loads a page behind the server"

    key=$(within "$m" 'cat /etc/wireguard/wg0.conf | sha256sum')
    within "$m" 'wgrest init' >"$WORK/said" 2>&1 || fail "$name: init again: $(cat "$WORK/said")"
    [ ! -s "$WORK/said" ] && [ "$key" = "$(within "$m" 'cat /etc/wireguard/wg0.conf | sha256sum')" ] ||
        fail "$name: a second init changed something: $(cat "$WORK/said")"
    ok "$name: init twice changes nothing"
    KEYS[$name]=$(within "$m" 'sed -n "s/^PrivateKey = //p" /etc/wireguard/wg0.conf')

    within "$m" 'wgrest uninstall --yes </dev/null' >"$WORK/said" 2>&1 || fail "$name: uninstall: $(cat "$WORK/said")"
    grep -q 'wgrest is removed' "$WORK/said" || fail "$name: uninstall: $(cat "$WORK/said")"
    same "$m" "$WORK/before-$name"
    within "$m" '[ ! -e /usr/local/bin/wgrest ] && [ ! -d /usr/local/lib/wgrest ] && [ ! -d /var/lib/wgrest ] &&
        ! ls /etc/systemd/system/wgrest* 2>/dev/null && ! id wgrest 2>/dev/null &&
        [ -f /etc/wireguard/wg0.conf ]' || fail "$name: uninstall left something or took the file"
    ok "$name: uninstall gives back the first ruleset and leaves the files"

    within "$m" 'systemctl enable --quiet --now wg-quick@wg0' || fail "$name: wg-quick@wg0"
    wait_for 40 pings "$c" "$(inside "$m")"
    ok "$name: after uninstall wg-quick@ connects the same phone"
    gone "$m"
    gone "$c"
}
for system in ${SYSTEMS:-debian:12 debian:13 ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 fedora:latest}; do
    distro "$(tr -d ':.' <<<"$system")" "$system"
done
[ "$(printf '%s\n' "${KEYS[@]}" | sort -u | grep -c .)" = "${#KEYS[@]}" ] || fail "two machines have one key"
ok "two machines made from one image have different keys"

# --- the installer in the shells, and what a second run does ------------------------------------
n=0
for shell in dash bash 'busybox sh'; do
    n=$((n + 1))
    boot "s$n"
    paste "s$n" "$shell" good >"$WORK/said" || fail "install with $shell: $(cat "$WORK/said")"
    within "s$n" 'systemctl is-active --quiet wgrest.service && wgrest about-data >/dev/null' ||
        fail "after install with $shell: $(cat "$WORK/said")"
    ok "the line installs and the service runs ($shell)"
done
within s1 'sh /work/disk.sh >/tmp/before'
code=0
paste s1 sh good >"$WORK/said" || code=$?
[ "$code" != 0 ] && grep -q 'here already' "$WORK/said" &&
    within s1 'sh /work/disk.sh >/tmp/after; diff <(grep -v -e "^/var/log" -e "^/var/lib/systemd" /tmp/before) <(grep -v -e "^/var/log" -e "^/var/lib/systemd" /tmp/after)' >>"$WORK/said" ||
    fail "a second run: $(cat "$WORK/said")"
ok "a second run refuses and changes nothing"

# The power is lost while an upgrade is on trial: the running program is the new, broken one.
within s1 'cd /usr/local/lib/wgrest/bin && mkdir prev && cp wgrest prev/wgrest && echo broken >new && chmod 0755 new && mv new wgrest'
docker restart "$TAG-s1" >/dev/null
wait_for 60 within s1 'systemctl is-active --quiet wgrest.service 2>/dev/null'
within s1 '[ ! -e /usr/local/lib/wgrest/bin/prev/wgrest ] && wgrest about-data >/dev/null' ||
    fail "the rescue unit did not put the program back"
ok "after a power cut in an upgrade the rescue unit puts the old program back"
gone s1 && gone s2 && gone s3

boot next
paste next sh next >"$WORK/said" || fail "the next key: $(cat "$WORK/said")"
ok "a release signed by the next key installs"
gone next
boot plain
within plain 'rm "$(command -v openssl)"'
paste plain sh good >"$WORK/said" || fail "without openssl: $(cat "$WORK/said")"
grep -q 'signature not checked, hash only' "$WORK/said" && grep -qE 'sha256 of .*: [0-9a-f]{64}' "$WORK/said" &&
    grep -q '/releases' "$WORK/said" || fail "without openssl: $(cat "$WORK/said")"
ok "without openssl it says that only the hash was checked, and prints it"
gone plain

# shellcheck source=rows-change.sh
source "$HERE/rows-change.sh"
# shellcheck source=rows-beside.sh
source "$HERE/rows-beside.sh"
# shellcheck source=rows-half.sh
source "$HERE/rows-half.sh"
