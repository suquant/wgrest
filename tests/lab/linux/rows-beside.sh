# wgrest beside what a server has already, the firewalls and network managers of others, secrets,
# the image, and what an install takes.
# shellcheck shell=bash

# --- port 443 taken, WireGuard running already, the settings of 2.x --------------------------------
boot had
client c-had
server_key=$(within had 'wg genkey')
phone_key=$(within c-had 'wg genkey')
server_public=$(echo "$server_key" | docker exec -i "$TAG-had" wg pubkey)
phone_public=$(echo "$phone_key" | docker exec -i "$TAG-c-had" wg pubkey)
within had "printf '# the home server\n[Interface]\nPrivateKey = %s\nAddress = 10.7.0.1/24\nListenPort = 51820\n\n# Client: Rosa phone (1)\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.2/32\n' \
    '$server_key' '$phone_public' >/etc/wireguard/wg0.conf && systemctl enable --quiet --now wg-quick@wg0"
printf '[Interface]\nPrivateKey = %s\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = 10.7.0.0/24\nPersistentKeepalive = 5\n' \
    "$phone_key" "$server_public" "$(ip_of had "$NEAR")" >"$WORK/had.conf"
dial c-had "$WORK/had.conf"
wait_for 20 pings c-had 10.7.0.1
within had 'systemd-run --quiet --unit=other443 python3 -c "import socket,time; s=socket.socket(); s.bind((\"\",443)); s.listen(); time.sleep(3600)" &&
    mkdir -p /etc/wgrest && printf "listen = \"127.0.0.1:8000\"\nconfig-dir = [\"/etc/wireguard\"]\n" >/etc/wgrest/wgrest.conf'
toml=$(within had 'sha256sum </etc/wgrest/wgrest.conf')
paste had sh good >"$WORK/said" || fail "install beside WireGuard: $(cat "$WORK/said")"
grep -q 'wgrest 2.x' "$WORK/said" && [ "$toml" = "$(within had 'sha256sum </etc/wgrest/wgrest.conf.2x')" ] ||
    fail "the settings of 2.x: $(cat "$WORK/said")"
ok "an old TOML wgrest.conf is kept aside, unread, and named"
grep -q 'the dashboard is on TCP 444' "$WORK/said" && within had 'wgrest setup-link | grep -q :444/' &&
    within had 'curl -ksf -o /dev/null https://127.0.0.1:444/' || fail "port 444: $(cat "$WORK/said")"
ok "TCP 443 taken: the dashboard is on 444 and the installer says so"
grep -q 'made no second network' "$WORK/said" && grep -q 'wgrest network adopt' "$WORK/said" &&
    [ -z "$(within had 'wgrest network')" ] && pings c-had 10.7.0.1 || fail "beside WireGuard: $(cat "$WORK/said")"
ok "with WireGuard running already: no second network is made, and it is left alone"
within had 'echo y | wgrest network adopt wg0' >"$WORK/said" 2>&1 || fail "adopt: $(cat "$WORK/said")"
within had '! systemctl is-enabled --quiet wg-quick@wg0' && wait_for 20 pings c-had 10.7.0.1 ||
    fail "after adopt: $(cat "$WORK/said")"
ok "the running network is then adopted and its phone stays connected"
within had 'grep -q "^# the home server" /etc/wireguard/wg0.conf && wgrest device | grep -q "Rosa phone"' ||
    fail "adopt lost the comments"
ok "adopting keeps the comments and takes the names from them"
# A test's network has private addresses only, so nobody has said yet where devices reach it.
within had "WGREST_ADDRESS=$(ip_of had "$NEAR") wgrest init" >"$WORK/said" 2>&1 || fail "address: $(cat "$WORK/said")"
client c-new
key=$(within had 'wg genkey')
public=$(echo "$key" | docker exec -i "$TAG-had" wg pubkey)
within had "wgrest device add Laptop --public-key '$public'" >"$WORK/said" 2>&1 || fail "a device after adopt: $(cat "$WORK/said")"
within had 'wgrest device file Laptop' | sed "s|<private key>|$key|" >"$WORK/new.conf"
grep -q '^Endpoint = .*:51820$' "$WORK/new.conf" && within had "grep -qF '$public' /etc/wireguard/wg0.conf" ||
    fail "the new device is not in wg0 on UDP 51820"
dial c-new "$WORK/new.conf"
wait_for 20 pings c-new 10.7.0.1
ok "a device added after the takeover lies in wg0 and connects over UDP 51820"
gone c-new
within had 'printf "[Interface]\nPrivateKey = %s\nListenPort = 51950\nSaveConfig = true\n" "$(wg genkey)" >/etc/wireguard/wg5.conf'
! within had 'echo y | wgrest network adopt wg5' >"$WORK/said" 2>&1 && grep -q 'Line 4' "$WORK/said" &&
    within had '! grep -q Adopted /etc/wireguard/wg5.conf' || fail "SaveConfig: $(cat "$WORK/said")"
ok "a file with SaveConfig = true is not taken over"
within had 'wgrest uninstall --yes </dev/null' >"$WORK/said" 2>&1 || fail "uninstall: $(cat "$WORK/said")"
within had 'systemctl is-enabled --quiet wg-quick@wg0 && systemctl is-active --quiet wg-quick@wg0' ||
    fail "uninstall did not switch wg-quick back on: $(cat "$WORK/said")"
wait_for 40 pings c-had 10.7.0.1
ok "uninstall starts wg-quick@ again for the adopted file, and the phone pings"
gone had && gone c-had

# --- a file that routes everything, adopted over SSH ---------------------------------------------
boot all
client c-all
install_on all
within all 'mkdir -p /run/sshd /root/.ssh && ssh-keygen -A >/dev/null && /usr/sbin/sshd &&
    printf "[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51900\nTable = off\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n" \
    "$(wg genkey)" "$(wg genkey | wg pubkey)" >/etc/wireguard/wg7.conf && wg-quick up wg7' >/dev/null 2>&1 || fail "wg7"
within c-all 'ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519' || fail "ssh key"
within c-all 'cat /root/.ssh/id_ed25519.pub' | docker exec -i "$TAG-all" sh -c 'cat >>/root/.ssh/authorized_keys'
out=$(within all 'ip -4 route get 192.0.2.1')
over_ssh c-all "$(ip_of all "$NEAR")" 'echo y | wgrest network adopt wg7' >"$WORK/said" 2>&1 ||
    fail "adopt over SSH: $(cat "$WORK/said")"
sleep 5
over_ssh c-all "$(ip_of all "$NEAR")" true || fail "SSH is cut after adopting"
[ "$out" = "$(within all 'ip -4 route get 192.0.2.1')" ] || fail "the server's own way out changed"
ok "a file with 0.0.0.0/0 adopted over SSH leaves the login and the server's routes alone"
gone all && gone c-all

# --- a preset password, the API, and secrets that the terminal does not show ----------------------
boot api
client c-api
address=$(ip_of api "$NEAR")
within api "umask 077; mkdir -p /etc/wgrest && printf '[Server]\n# Address = %s\n[Admin]\nName = rosa\nPassword = preset-password-of-rosa\n' $address >/etc/wgrest/setup.conf"
paste api sh good >"$WORK/said" || fail "preset: $(cat "$WORK/said")"
within api '! grep -q preset-password /etc/wgrest/setup.conf && grep -q "^Name = rosa" /etc/wgrest/setup.conf &&
    ! grep -rq preset-password /etc /var/lib/wgrest /var/log && ! journalctl --no-pager | grep -q preset-password' ||
    fail "the preset password is still on the disk or in a log"
S=https://$address
# api CLIENT PATH BODY [header]
post() {
    within "$1" "curl -ks -m 20 $S/api/v1/$2 -H 'Origin: $S' -H 'Content-Type: application/json' ${4:+-H '$4'} -d '$3'"
}
post c-api login '{"name":"rosa","password":"preset-password-of-rosa"}' >"$WORK/said"
grep -q '"session"' "$WORK/said" && fail "a preset password opens a session: $(cat "$WORK/said")"
code=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("code") or d.get("choose") or "")' "$WORK/said")
[ -n "$code" ] || fail "preset login: $(cat "$WORK/said")"
ok "a preset password reaches the keeper, leaves the file, and has to be replaced"

within api 'wgrest setup-link --admin rosa' >"$WORK/said" 2>&1 || fail "setup-link: $(cat "$WORK/said")"
code=$(sed -n 's|.*/welcome#||p' "$WORK/said")
post c-api links/welcome "{\"code\":\"$code\",\"name\":\"rosa\",\"password\":\"a-long-password-of-rosa\"}" >"$WORK/said"
session=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["session"])' "$WORK/said") ||
    fail "welcome: $(cat "$WORK/said")"
key=$(within c-api 'wg genkey')
public=$(echo "$key" | docker exec -i "$TAG-c-api" wg pubkey)
post c-api devices "{\"name\":\"phone\",\"public_key\":\"$public\"}" "Authorization: Bearer $session" >"$WORK/said"
python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["device"]["file"].replace("<private key>", sys.argv[2]))' \
    "$WORK/said" "$key" >"$WORK/api.conf" || fail "device over the API: $(cat "$WORK/said")"
dial c-api "$WORK/api.conf"
wait_for 30 loads c-api
ok "first run: the line, a device through the API, a stock client loads a page"

cat >"$WORK/typed.py" <<'PY'
# typed.py SECRET COMMAND...: types the secret when the command asks, on a terminal of its own.
import os, pty, select, sys, time

pid, terminal = pty.fork()
if pid == 0:
    os.execvp(sys.argv[2], sys.argv[2:])
seen, typed = b"", False
while True:
    ready, _, _ = select.select([terminal], [], [], 30)
    if not ready:
        break
    try:
        got = os.read(terminal, 4096)
    except OSError:
        break
    if not got:
        break
    seen += got
    if not typed and b":" in seen:
        time.sleep(0.5)
        os.write(terminal, sys.argv[1].encode() + b"\n")
        typed = True
sys.stdout.buffer.write(seen)
PY
docker cp "$WORK/typed.py" "$TAG-api:/root/typed.py"
# unseen ROW WORDS COMMAND
unseen() {
    within api "python3 /root/typed.py hush-hush-hush-42 $3" >"$WORK/said" 2>&1 || true
    grep -qF -- "$2" "$WORK/said" && ! grep -q hush-hush "$WORK/said" || fail "$1: $(cat "$WORK/said")"
    ok "$1"
}
unseen "backup does not show the passphrase as it is typed" "Saved to" "wgrest backup --out /root/b"
unseen "restore does not show the passphrase as it is typed" "Restored" "wgrest restore /root/b --yes"
unseen "exit link does not show the account number as it is typed" "Account number" "wgrest exit link"

# The calls of docs/rest-api.md as they are written there: its own certificate, a token, a network.
within c-api "openssl s_client -connect $address:443 </dev/null 2>/dev/null | openssl x509 > wgrest.pem &&
    openssl x509 -in wgrest.pem -noout -fingerprint -sha256" >"$WORK/said" || fail "s_client"
within api 'wgrest setup-link' | has -F "$(sed 's/.*=//' "$WORK/said")" || fail "the fingerprint differs"
pin=$(within c-api 'openssl x509 -in wgrest.pem -pubkey -noout | openssl pkey -pubin -outform DER |
    openssl dgst -sha256 -binary | base64')
doc="curl -k --pinnedpubkey sha256//$pin -sS -m 20 -H 'Origin: $S' -H 'Content-Type: application/json'"
! within c-api "curl -k --pinnedpubkey sha256//$(printf x | base64) -sS -m 20 $S/" >/dev/null 2>&1 || fail "a wrong pin is taken"
within c-api "$doc $S/api/v1/login -d '{\"name\":\"rosa\",\"password\":\"a-long-password-of-rosa\"}'" >"$WORK/said" ||
    fail "the pinned certificate is refused: $(cat "$WORK/said")"
session=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["session"])' "$WORK/said")
within c-api "$doc -H 'Authorization: Bearer $session' $S/api/v1/tokens -d '{\"name\":\"scripts\",\"kind\":\"all\"}'" >"$WORK/said"
token=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"]["token"])' "$WORK/said") ||
    fail "token: $(cat "$WORK/said")"
within c-api "$doc -H 'Authorization: Bearer $token' $S/api/v1/networks -d '{\"title\":\"Guests\"}'" >"$WORK/said"
within api 'wgrest network' | has 'wg1.*UDP 51821' || fail "a new network: $(cat "$WORK/said")"
ok "rest-api.md: the own certificate pinned in curl, a token after a login, a network that gets free ones"
within api 'wgrest network set wg0 --mtu 1280 --yes && wgrest device file phone' >"$WORK/said" 2>&1 &&
    grep -q '^MTU = 1280' "$WORK/said" || fail "mtu: $(cat "$WORK/said")"
ok "network set --mtu: accepted, and the device's new file has it"
pings c-api "$SITE"
traffic_known() {
    within c-api "$doc -H 'Authorization: Bearer $token' $S/api/v1/state" >"$WORK/said"
    id=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["devices"][0]["id"])' "$WORK/said")
    within c-api "$doc -H 'Authorization: Bearer $token' $S/api/v1/devices/$id/traffic" | has -E '[1-9][0-9]+'
}
wait_for 90 traffic_known
ok "the traffic of a device is there on a real server"
! within api 'wgrest exit forestvpn smart --yes' >"$WORK/said" 2>&1 || fail "forestvpn without the program"
ok "exit forestvpn without the program says one sentence: $(cat "$WORK/said")"

# Nothing is asked of anybody while nobody does anything.
( source "$HERE/machine.sh"
  on() { docker exec "$TAG-$1" sh -c "$2"; }
  DURATION=60 row_idle_day api ) >"$WORK/said" 2>&1 || fail "idle: $(cat "$WORK/said")"
ok "a minute of an idle install starts no request"
( source "$HERE/machine.sh"
  on() { docker exec -i "$TAG-$1" sh -c "$2"; }
  ! real_machine api && row_connect api c-api ) >"$WORK/said" 2>&1 || fail "machine.sh: $(cat "$WORK/said")"
ok "machine.sh refuses a container, and connects a device over its own way"

# What an idle install takes, with one device connected.
# holds KEY BYTES WHAT: at most what budget.json says.
holds() {
    echo "measured: $3 $(($2 / 1000)) kB"
    [ "$2" -gt 0 ] && [ "$2" -le "$(jq ".$1" "$ROOT/budget.json")" ] || fail "$3: $2 bytes, over budget.json's $1"
    ok "$3 is within its budget"
}
kb=$(within api 'sleep 20; for p in $(pgrep -x wgrest); do awk "/^Pss:/ { print \$2 }" /proc/$p/smaps_rollup; done' |
    awk '{ kb += $1 } END { print kb + 0 }')
holds idle_memory_bytes $((kb * 1024)) "RAM of wgrest (PSS of all its processes)"
within api 'printf "measured: program %s kB, state and web folder %s kB\n" \
    "$(du -sk /usr/local/lib/wgrest | cut -f1)" "$(du -skc /var/lib/wgrest /etc/wgrest /etc/wireguard | tail -n1 | cut -f1)"'
echo "measured: archive $(($(stat -c %s "$WORK/good/wgrest-3.0.0-linux-$(uname -m).tar.gz") / 1024)) kB, $(uname -m), release build"
gone api && gone c-api

# --- other firewalls and network managers ---------------------------------------------------------
# beside NAME IMAGE SETUP LIST: they are on before the install; what they drop gets through after
# it, the dashboard too, and uninstall leaves their rules as they were. LIST prints their rules.
beside() {
    local name=$1 m=m-$1 c=c-$1 list=$4
    boot "$m" "$2"
    client "$c"
    within "$m" "$3" >"$WORK/said" 2>&1 || fail "$name: setup: $(cat "$WORK/said")"
    within "$m" "$list" >"$WORK/rules-$name"
    install_on "$m"
    # What the installer says to type, if it says anything: the dashboard from outside.
    grep '^firewall-cmd .*--add-port=443/tcp' "$WORK/said-$m" >"$WORK/typed-$name" || true
    [ ! -s "$WORK/typed-$name" ] || within "$m" "$(cat "$WORK/typed-$name")" >/dev/null ||
        fail "$name: the commands the installer says"
    phone "$c" "$m" phone
    wait_for 40 loads "$c"
    wait_for 20 within "$c" "curl -ksf -m 5 -o /dev/null https://$(ip_of "$m" "$NEAR")/"
    ok "$name: the device gets through and the dashboard answers"
}
# unbeside NAME LIST
unbeside() {
    local m=m-$1
    within "$m" 'wgrest uninstall --yes </dev/null' >"$WORK/said" 2>&1 || fail "$1: uninstall: $(cat "$WORK/said")"
    within "$m" "$2" >"$WORK/after"
    diff "$WORK/rules-$1" "$WORK/after" || fail "$1: uninstall left its rules or took others"
    ok "$1: uninstall leaves their rules as they were"
    gone "$m"
    gone "c-$1"
}

image ufw ubuntu:26.04 ufw
rules='ufw status; iptables -S DOCKER-USER 2>/dev/null; true'
beside ufw ufw 'ufw default deny incoming && ufw default deny routed && ufw allow 22/tcp && ufw --force enable' "$rules"
grep -q 'ufw route allow in on wg0 comment wgrest' "$WORK/said-m-ufw" || fail "ufw: the rules were not said: $(cat "$WORK/said-m-ufw")"
ok "ufw: init said the rules before they were added"
unbeside ufw "$rules"

# ufw is switched on after the install: the check names it, and its fix lets the device through.
boot late ufw
client c-late
install_on late
phone c-late late phone
wait_for 30 loads c-late
within late 'ufw allow 22/tcp && ufw default deny routed && ufw --force enable' >/dev/null
! loads c-late || fail "late ufw: nothing was dropped"
within late 'wgrest check' >"$WORK/said" 2>&1 && fail "late ufw: the check is content: $(cat "$WORK/said")"
grep -q ufw "$WORK/said" || fail "late ufw: $(cat "$WORK/said")"
within late 'wgrest setup-link' >"$WORK/said" 2>&1 || fail "setup-link: $(cat "$WORK/said")"
code=$(sed -n 's|.*/welcome#||p' "$WORK/said")
name=$(within late "sed -n 's/^# Name = //p' /etc/wgrest/wgrest.conf | head -n1")
L=https://127.0.0.1
call="curl -ks -m 20 -H 'Origin: $L' -H 'Content-Type: application/json'"
within late "$call $L/api/v1/links/welcome -d '{\"code\":\"$code\",\"name\":\"${name:-admin}\",\"password\":\"a-long-password-to-fix\"}'" >"$WORK/said"
session=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["session"])' "$WORK/said") ||
    fail "welcome: $(cat "$WORK/said")"
within late "$call -H 'Authorization: Bearer $session' $L/api/v1/check/fix -d '{\"step\":\"other_firewalls\"}'" >"$WORK/said"
wait_for 40 loads c-late
ok "a firewall that comes later is named by the check, and its fix lets the device through"
gone late && gone c-late

image firewalld fedora:latest firewalld
rules='firewall-cmd --list-all'
# The cards are bound to the zone, as NetworkManager binds them on a server that has it.
beside firewalld firewalld 'systemctl enable --now firewalld && sleep 3 &&
    firewall-cmd --zone=public --add-interface=eth0 --add-interface=eth1' "$rules"
grep -q -- '--add-port=443/tcp' "$WORK/typed-firewalld" || fail "firewalld: no command for the dashboard"
# What the admin typed is the admin's own.
within m-firewalld 'firewall-cmd --zone=public --remove-port=443/tcp' >/dev/null
unbeside firewalld "$rules"

image docker debian:13 docker.io
rules='iptables -S DOCKER-USER; iptables -S FORWARD | head -n1'
beside docker docker 'mkdir -p /etc/docker && echo "{\"storage-driver\": \"vfs\"}" >/etc/docker/daemon.json &&
    systemctl restart docker && iptables -P FORWARD DROP && iptables -S DOCKER-USER' "$rules"
within m-docker 'systemctl restart docker'
wait_for 60 loads c-docker
ok "docker: the device gets through again after Docker restarts"
unbeside docker "$rules"

beside networkd host 'systemctl enable --now systemd-networkd' 'true'
within m-networkd 'systemctl restart systemd-networkd'
wait_for 40 loads c-networkd
ok "networkd: the device gets through after systemd-networkd restarts"
unbeside networkd true

image nm debian:13 network-manager
beside nm nm 'systemctl enable --now NetworkManager' 'true'
within m-nm 'systemctl restart NetworkManager'
wait_for 40 loads c-nm
ok "NetworkManager: the device gets through after it restarts"
unbeside nm true

# --- the image, as README starts it ---------------------------------------------------------------
mkdir "$WORK/image"
cp "$ROOT"/packaging/image/{Dockerfile,entrypoint.sh,compose.yaml} "$WORK/image/"
cp "$WORK/bin/3.0.0" "$WORK/image/wgrest"
docker build -q -t "$TAG-image" "$WORK/image" >/dev/null
docker create --name "$TAG-files" "$TAG-image" >/dev/null
holds image_gzip_bytes "$(docker export "$TAG-files" | gzip | wc -c)" "the image, compressed"
gone files
# Only the image's name differs, and nothing is published on this host.
printf 'services:\n  wgrest:\n    image: %s\n    ports: !reset []\n' "$TAG-image" >"$WORK/image/test.yaml"
compose() {
    docker run --rm -i -v /var/run/docker.sock:/var/run/docker.sock -v "$WORK/image:/wgrest:ro" docker:cli \
        compose -p "$TAG" -f /wgrest/compose.yaml -f /wgrest/test.yaml "$@"
}
compose up -d >"$WORK/said" 2>&1 || fail "compose up: $(cat "$WORK/said")"
box=$(compose ps -q wgrest)
docker network connect "$NEAR" "$box"
docker network connect "$FAR" "$box"
box_has_network() {
    compose exec -T wgrest wgrest network 2>/dev/null | has wg0
}
wait_for 30 box_has_network
ok "image: a new volume gets its first network at the start"
address=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NEAR\").IPAddress}}" "$box")
compose exec -T -e WGREST_ADDRESS="$address" wgrest wgrest init >"$WORK/said" 2>&1 || fail "exec init: $(cat "$WORK/said")"
compose exec -T wgrest wgrest setup-link >"$WORK/said" 2>&1 && grep -q "$address/welcome#" "$WORK/said" ||
    fail "exec setup-link: $(cat "$WORK/said")"
ok "image: docker compose exec init and setup-link work as README says"
client c-box
compose exec -T wgrest wgrest device add phone >"$WORK/added" 2>&1 || fail "device add: $(cat "$WORK/added")"
grep -E '^(\[|[A-Za-z]+ = |$)' "$WORK/added" >"$WORK/box.conf"
dial c-box "$WORK/box.conf"
wait_for 30 loads c-box
ok "image on Alpine carries a device"
S=https://$address
code=$(compose exec -T wgrest wgrest setup-link | sed -n 's|.*/welcome#||p')
post c-box links/welcome "{\"code\":\"$code\",\"name\":\"admin\",\"password\":\"a-long-password-of-the-image\"}" >"$WORK/said"
grep -q '"session"' "$WORK/said" || fail "image welcome: $(cat "$WORK/said")"
compose exec -T wgrest wgrest network remove wg0 --yes >"$WORK/said" 2>&1 || fail "network remove: $(cat "$WORK/said")"
compose restart >/dev/null 2>&1
keeper_is_back() { compose exec -T wgrest wgrest network >"$WORK/said" 2>&1; }
wait_for 30 keeper_is_back
sleep 5 # the time in which init would have made one
keeper_is_back && ! grep -q wg0 "$WORK/said" || fail "a removed network came back: $(cat "$WORK/said")"
ok "image: a network that the admin removed stays removed after a restart"
compose stop >/dev/null 2>&1
compose run --rm -T wgrest uninstall --yes >"$WORK/said" 2>&1 || fail "compose uninstall: $(cat "$WORK/said")"
grep -q 'wgrest is removed' "$WORK/said" || fail "compose uninstall: $(cat "$WORK/said")"
compose down -v >/dev/null 2>&1
ok "image: stop, run uninstall, down"

# A password in the environment, for those who have no shell there. It is made for this run, so
# that finding it anywhere means that it leaked.
first=first-$(openssl rand -hex 12)
printf 'services:\n  wgrest:\n    environment:\n      WGREST_PASSWORD: %s\n' "$first" >"$WORK/image/password.yaml"
with() { compose -f /wgrest/password.yaml "$@"; }
# started: up, and on the network of the client.
started() {
    with up -d >"$WORK/said" 2>&1 || fail "compose up: $(cat "$WORK/said")"
    box=$(compose ps -q wgrest)
    docker network connect "$NEAR" "$box" 2>/dev/null || true
    address=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NEAR\").IPAddress}}" "$box")
    S=https://$address
}
# enter PASSWORD: what a login with it is answered.
enter() { post c-box login "{\"name\":\"admin\",\"password\":\"$1\"}" >"$WORK/said"; }
chooses() { enter "$1" && grep -q '"choose"' "$WORK/said"; }
# hidden: the password is in no file of the volume, not in the log, and not in the environment
# of wgrest.
hidden() {
    compose logs wgrest >"$WORK/log" 2>&1
    ! grep -qF "$first" "$WORK/log" || fail "the password is in the log"
    # Privileged: the environment of the web process is another user's.
    compose exec -T --privileged wgrest sh -c '! grep -rqF "$1" /data &&
        for p in 1 $(pidof wgrest); do tr "\0" "\n" </proc/$p/environ || exit 1; done >/tmp/env &&
        grep -q ^PATH= /tmp/env && ! grep -q WGREST_PASSWORD /tmp/env' sh "$first" ||
        fail "the password is in a file or in the environment of wgrest"
}
started
# Nobody has logged in yet. A day later the next start gives it another 24 hours.
preset() {
    compose exec -T wgrest sh -c 'grep "^# Setup = preset until" /data/wgrest/wgrest.conf | grep -vq "until 2020"'
}
wait_for 30 preset
sleep 1 # `init` has it in its environment, and ends right after that
hidden
compose stop >/dev/null 2>&1
with run --rm -T --entrypoint sed wgrest -i 's/^# Setup = preset until .*/# Setup = preset until 2020-01-01T00:00:00Z/' \
    /data/wgrest/wgrest.conf >"$WORK/said" 2>&1 || fail "the time in the file: $(cat "$WORK/said")"
started
wait_for 30 preset
wait_for 30 chooses "$first"
# Who closes the page there has no password yet: the next start lets them begin again.
enter "$first" && grep -q '"login_wrong"' "$WORK/said" || fail "the first password counts twice: $(cat "$WORK/said")"
compose restart >/dev/null 2>&1
wait_for 30 chooses "$first"
ok "image: WGREST_PASSWORD asks for a new password, also a day later or after a login that stopped, and is kept nowhere"
code=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["choose"])' "$WORK/said")
own=a-long-password-of-the-page
post c-box links/welcome "{\"code\":\"$code\",\"name\":\"admin\",\"password\":\"$own\"}" >"$WORK/said"
grep -q '"session"' "$WORK/said" || fail "password welcome: $(cat "$WORK/said")"
with exec -T wgrest wgrest init >"$WORK/said" 2>&1 || fail "exec init with the variable set: $(cat "$WORK/said")"
compose restart >/dev/null 2>&1
wait_for 30 keeper_is_back
sleep 5 # the time in which init would have preset it again
enter "$first" && grep -q '"login_wrong"' "$WORK/said" || fail "the first password still counts: $(cat "$WORK/said")"
enter "$own" && grep -q '"session"' "$WORK/said" || fail "the own password: $(cat "$WORK/said")"
hidden
ok "image: a password of one's own stays over a restart, and WGREST_PASSWORD counts no more"
compose down -v >/dev/null 2>&1
# One that is too short is said in the log, and the container makes its network as without it.
printf 'services:\n  wgrest:\n    environment:\n      WGREST_PASSWORD: too-short\n' >"$WORK/image/password.yaml"
started
wait_for 30 box_has_network
said_short() { compose logs wgrest >"$WORK/log" 2>&1; grep -q 'Use at least 12 characters' "$WORK/log"; }
wait_for 30 said_short
! grep -q too-short "$WORK/log" || fail "the password is in the log: $(cat "$WORK/log")"
ok "image: a WGREST_PASSWORD that is too short is not taken and the log says why"
compose down -v >/dev/null 2>&1

# A preset password of the file alone does not bring a removed network back.
printf 'services:\n  wgrest: {}\n' >"$WORK/image/password.yaml"
with run --rm -T --entrypoint sh wgrest -c 'umask 077; mkdir -p /data/wgrest
    printf "[Admin]\nPassword = a-preset-of-the-file\n" >/data/wgrest/setup.conf' >"$WORK/said" 2>&1 || fail "setup.conf: $(cat "$WORK/said")"
started
wait_for 30 preset
forgotten() { compose exec -T wgrest sh -c '! grep -q "^Password" /data/wgrest/setup.conf'; }
wait_for 30 forgotten
compose exec -T wgrest wgrest network remove wg0 --yes >"$WORK/said" 2>&1 || fail "network remove: $(cat "$WORK/said")"
compose restart >/dev/null 2>&1
wait_for 30 keeper_is_back
sleep 5 # the time in which init would have made one
keeper_is_back && ! grep -q wg0 "$WORK/said" || fail "a removed network came back: $(cat "$WORK/said")"
ok "image: with a preset password in the file alone, a removed network stays removed"
compose down -v >/dev/null 2>&1
gone c-box
