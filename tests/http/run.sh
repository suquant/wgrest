#!/usr/bin/env bash
# Every route of the API, whole: curl -> `wgrest web` -> fake-keeper. With root on Linux web runs
# as it does on a server: as the user wgrest, locked into its folder, in namespaces of its own;
# and its certificates are tried against a local test authority (Pebble, needs Docker).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
linux_root=
[ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ] || linux_root=yes

acme() {
    local name=web-acme-$$ folder image=ghcr.io/letsencrypt/pebble:latest
    folder=$(mktemp -d)
    docker run -d --rm --name "$name" --network host -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
        "$image" >/dev/null
    local status=0
    docker cp "$name:/test/certs/pebble.minica.pem" "$folder/root.pem" &&
        for _ in $(seq 100); do
            curl -s -m 2 --cacert "$folder/root.pem" -o /dev/null https://localhost:14000/dir && break
            sleep 0.1
        done &&
        ACME_TEST_DIRECTORY=https://localhost:14000/dir ACME_TEST_ROOT=$folder/root.pem \
            timeout 300 cargo test --locked -p wgrest-web --features wgrest-core/openapi -- --ignored acme ||
        status=$?
    [ "$status" = 0 ] || docker logs "$name" 2>&1 | tail -n 40
    docker stop "$name" >/dev/null
    rm -rf "$folder"
    return "$status"
}

if [ -z "${WGREST_ISOLATED:-}" ]; then
    cargo build --locked --manifest-path "$ROOT/Cargo.toml" -p wgrest -p wgrest-doubles
    export WGREST_BIN=$TARGET/debug/wgrest
    if [ -n "$linux_root" ]; then acme; else echo "test authority skipped: it needs Linux, root and Docker"; fi
fi
if [ -n "$linux_root" ]; then
    . "$ROOT/tests/netns/lib.sh"
    web_root=/var/lib/wgrest/web
    mkdir -p "$web_root/tls" "$web_root/incoming"
    chmod 750 "$web_root"
    chgrp wgrest "$web_root"
    chown wgrest:wgrest "$web_root/tls" "$web_root/incoming"
else
    fail() {
        echo "FAIL: $*" >&2
        exit 1
    }
    T=$(mktemp -d)
    web_root=$T
    trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$T"' EXIT
fi
FAKE=$(dirname "$WGREST_BIN")/fake-keeper
LOG=$T/web.log
url=http://127.0.0.1:18080
token=wgr_contract-test-token-not-a-secret
metrics_token=wgr_contract-metrics-token-not-a-secret
phone_a=J5lQOTrINoHqX87PtidpqUnh4mu934C3cTQHbpeT23A=
phone_b=ERqKQ6kqnv72ZXswKQubsucA/pp+bUguNPG4ERBDI0g=

keeper=
start() { # flags of fake-keeper
    [ -z "$keeper" ] || { kill "$keeper" && wait "$keeper" || true; pkill_web; }
    (cd "$web_root" && exec "$FAKE" --listen 127.0.0.1:18080 "$@" -- "$WGREST_BIN" web) >>"$LOG" 2>&1 &
    keeper=$!
    local n=0
    until curl -sf -m 2 -o /dev/null $url/healthz; do
        [ $((n += 1)) -lt 100 ] || fail "web did not start"
        sleep 0.1
    done
}
# fake-keeper ends its child itself; one that was killed leaves it to see the socket close.
pkill_web() {
    local n=0
    while curl -s -m 1 -o /dev/null $url/healthz; do
        [ $((n += 1)) -lt 100 ] || fail "the old web stayed"
        sleep 0.1
    done
}

# ask METHOD PATH [curl args]: sets status, head, body.
ask() {
    local method=$1 path=$2
    shift 2
    status=$(curl -s -m 20 -X "$method" -D "$T/head" -o "$T/body" -w '%{http_code}' "$@" "$url$path") || true
    head=$(tr -d '\r' <"$T/head")
    body=$(tr -d '\0' <"$T/body")
}
# as AUTH METHOD PATH [BODY] [curl args]: with the login, the page's Origin and a JSON body.
as() {
    local auth=$1 method=$2 path=$3
    shift 3
    local args=(-H "Origin: $url" -H "Authorization: Bearer $auth")
    if [ $# -gt 0 ] && [ "${1:0:1}" != - ]; then
        args+=(-H 'Content-Type: application/json' --data-binary "$1")
        shift
    fi
    ask "$method" "$path" "${args[@]}" "$@"
}
tok() { as "$token" "$@"; }
ses() { as fake-session "$@"; }
# want STATUS [TEXT]
want() {
    [ "$status" = "$1" ] && case $body in *"${2:-}"*) true ;; *) false ;; esac ||
        fail "line ${BASH_LINENO[0]}: wanted $1 ${2:-}, got $status $body"
}
header() { grep -qi "^$1" <<<"$head" || fail "line ${BASH_LINENO[0]}: no header $1 in $head"; }
match='-H'
etag() { printf 'If-Match: %s' "$1"; }

start --apps_possible --engine --linked --changed

# Web has nothing of the server's: not its user, not one of its files.
if [ -n "$linux_root" ]; then
    web=$(pgrep -P "$keeper")
    [ "$(ps -o user= -p "$web")" = wgrest ] || fail "web runs as $(ps -o user= -p "$web")"
    [ "$(readlink "/proc/$web/root")" = "$web_root" ] || fail "web is not locked into its folder"
    [ "$(readlink "/proc/$web/cwd")" = "$web_root" ] || fail "web stands outside its folder"
    grep -q '^CapEff:.0000000000000000' "/proc/$web/status" || fail "web has capabilities"
    [ ! -e "/proc/$web/root/etc/wgrest" ] && [ ! -e "/proc/$web/root/etc/wireguard" ] || fail "web sees state"
fi

# Every route of the document: no login and a wrong one are 401, a write from elsewhere is 400,
# a foreign name is 421.
routes=$(jq -r '.paths | to_entries[] | .key as $p | .value | to_entries[]
    | "\(.key | ascii_upcase) \($p) \(.value.security == [] )"' "$ROOT/api/openapi.json")
count=0
while read -r method path open; do
    path=${path//exits\/\{id\}/exits/7101}
    path=${path//\{id\}/k7m2q9x4}
    path=${path//\{name\}/wg0}
    count=$((count + 1))
    ask "$method" "$path" -H 'Host: evil.example'
    want 421
    [ "$method" = GET ] || {
        ask "$method" "$path" -H 'Origin: http://127.0.0.1:81' -H "Authorization: Bearer $token"
        want 400 origin
    }
    [ "$open" = false ] || continue
    ask "$method" "$path" -H "Origin: $url"
    want 401 login_needed
    args=(-H "Origin: $url" -H 'Authorization: Bearer wgr_wrong' -H 'If-Match: *'
        -H 'Content-Type: application/json')
    case "$method $path" in
    "POST /api/v1/devices") data='{"name":"a","link":true}' ;;
    "PATCH /api/v1/exits/forestvpn" | "PATCH /api/v1/exits/"*) data='{}' ;;
    "PATCH "*) data='{}' ;;
    "POST /api/v1/confirm") data='{"id":1}' ;;
    "POST /api/v1/check") data='{}' ;;
    "POST /api/v1/check/fix") data='{"step":"nat"}' ;;
    "POST /api/v1/devices/"*/replace) data='{"link":true}' ;;
    "POST /api/v1/networks") data='{}' ;;
    "POST /api/v1/files/"*/adopt) data='{"seen_commands":[]}' ;;
    "POST /api/v1/files/"*) data="{\"seen\":\"$(printf '0%.0s' $(seq 64))\"}" ;;
    "POST /api/v1/exits") data='{"name":"p","file":"x","when_down":"block","devices":[]}' ;;
    "POST /api/v1/exits/forestvpn") data='{"location":"smart","when_down":"block","devices":[]}' ;;
    "POST /api/v1/exits/forestvpn/link") data='{"account":"0000"}' ;;
    "POST /api/v1/exits/forestvpn/apps") data='{}' ;;
    "POST /api/v1/certificate") data='{"name":"vpn.example.net"}' ;;
    "PUT /api/v1/password") data='{"current":"a","new":"b"}' ;;
    "PUT /api/v1/two-step") data='{"secret":"JBSWY3DPEHPK3PXP","code":"1"}' ;;
    "DELETE /api/v1/two-step") data='{"code":"1"}' ;;
    "POST /api/v1/admins") data='{"name":"eve"}' ;;
    "POST /api/v1/tokens") data='{"name":"t","kind":"all"}' ;;
    "POST /api/v1/backup") data='{"passphrase":"a long passphrase"}' ;;
    "POST /api/v1/restore") data='{"file":"x"}' ;;
    *) data= ;;
    esac
    [ -z "$data" ] || args+=(--data-binary "$data")
    # The certificate needs port 443, which is refused before anybody is asked.
    [ "$path" != /api/v1/certificate ] || continue
    ask "$method" "$path" "${args[@]}"
    want 401 login_needed
done <<<"$routes"
[ "$count" -ge 69 ] || fail "only $count routes"

# Without login.
ask GET /healthz
want 204
ask GET /api/v1/nothing
want 404 not_found
header "content-security-policy: default-src 'none'"
header 'x-content-type-options: nosniff'
header 'referrer-policy: no-referrer'
header 'cache-control: no-store'
post() { ask POST "$1" -H "Origin: $url" -H 'Content-Type: application/json' --data-binary "$2"; }
post /api/v1/login '{"name":"rosa","password":"wrong password!"}'
want 401 login_wrong
post /api/v1/login '{"name":"rosa","password":"contract-password","admin":true}'
want 400 bad_request
ask POST /api/v1/login -H "Origin: $url" --data-binary '{}'
want 400 bad_request
post /api/v1/login "{\"name\":\"$(printf 'a%.0s' $(seq 70000))\"}"
want 413 too_large
post /api/v1/login '{"name":"rosa","password":"contract-password"}'
want 200 '"session":"fake-session"'
case $body in *cookie*) fail "a script sees the page cookie" ;; esac
header 'set-cookie: __Host-page=fake-cookie; Path=/; .*HttpOnly; SameSite=Strict; Secure'
# The page cookie opens no route.
ask GET /api/v1/state -H 'Cookie: __Host-page=fake-cookie'
want 401
post /api/v1/links/open '{"code":"gone"}'
want 410 link_gone
post /api/v1/links/open '{"code":"fake-welcome"}'
want 200 '"kind":"welcome"'
post /api/v1/links/welcome '{"code":"fake-welcome","name":"eve","password":"short"}'
want 422 password_short
post /api/v1/links/welcome '{"code":"fake-welcome","name":"eve","password":"a long password"}'
want 200 '"session"'
header 'set-cookie: __Host-page='
tok POST /api/v1/devices '{"name":"guest","link":true}'
want 200 '"link":"'
code=$(jq -r .device.link <<<"$body")
post /api/v1/links/use "{\"code\":\"$code\",\"public_key\":\"nonsense\"}"
want 422 key_invalid
post /api/v1/links/use "{\"code\":\"$code\",\"public_key\":\"$phone_b\"}"
want 200 '<private key>'
watch=$(jq -r .watch <<<"$body")
post /api/v1/links/watch "{\"watch\":\"$watch\"}"
want 200 '"waiting"'
post /api/v1/links/watch '{"watch":"gone"}'
want 410 link_gone

# Documents.
tok GET /api/v1/state
want 200 '"revision"'
header 'etag: "'
tag=$(sed -n 's/^etag: //Ip' <<<"$head")
tok GET /api/v1/state -H "If-None-Match: $tag"
want 304
tok GET /api/v1/live
want 200 '"devices"'
tag=$(sed -n 's/^etag: //Ip' <<<"$head")
tok GET /api/v1/live -H "If-None-Match: $tag"
want 304
ask GET /api/v1/events -H "Authorization: Bearer $token" -m 2
want 200 'data: {"revision"'
header 'content-type: text/event-stream'
tok GET /api/v1/log
want 200 '"action"'
ask GET /metrics -H "Authorization: Bearer $metrics_token"
want 200 'wgrest_devices'
header 'content-type: text/plain'
tok GET /metrics
want 401 login_needed

# Devices and people.
add="{\"name\":\"phone\",\"public_key\":\"$phone_a\"}"
tok POST /api/v1/devices "$add"
want 200 '"file":"'
id=$(jq -r .device.device.id <<<"$body")
tok POST /api/v1/devices "$add"
want 409
tok POST /api/v1/devices '{"name":"a","link":true,"admin":true}'
want 400 '"field":"admin"'
tok POST /api/v1/devices '{"name":"","link":true}'
want 422 name_empty
tok POST /api/v1/devices '{"name":"a","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}'
want 422 key_invalid
tok POST /api/v1/devices '{'
want 400 bad_request
tok PATCH "/api/v1/devices/$id" '{"name":"renamed"}'
want 428 etag_needed
tok PATCH "/api/v1/devices/$id" '{"name":"renamed"}' $match "$(etag ffffffffffffffff)"
want 412 changed_meanwhile
tok PATCH "/api/v1/devices/$id" '{"name":"renamed"}' $match "$(etag '*')"
want 200 renamed
tok PATCH "/api/v1/devices/$id" '{"nmae":"x"}' $match "$(etag '*')"
want 400 bad_request
tok PATCH /api/v1/devices/NO '{}' $match "$(etag '*')"
want 404 not_found
tok GET "/api/v1/devices/$id/traffic"
want 200 '"down"'
tok GET "/api/v1/devices/$id/file"
want 200 '<private key>'
tok GET "/api/v1/devices/$id/file?for=fvpnq"
want 200 '<private key>'
tok GET "/api/v1/devices/$id/file?for=other"
want 400 '"field":"for"'
for verb in pause resume; do
    tok POST "/api/v1/devices/$id/$verb"
    want 200 revision
done
tok POST "/api/v1/devices/$id/replace" '{"link":true,"public_key":null,"x":1}'
want 400 '"field":"x"'
tok POST "/api/v1/devices/$id/replace" '{}'
want 422 key_invalid
tok POST "/api/v1/devices/$id/replace" '{"link":true}'
want 200 '"link":"'
tok POST "/api/v1/devices/$id/link"
want 200 '"link":"'
tok DELETE "/api/v1/devices/$id/link"
want 200 revision
tok DELETE "/api/v1/devices/$id"
want 200 revision
tok DELETE "/api/v1/devices/$id"
want 404 not_found
for verb in pause resume; do
    tok POST "/api/v1/people/Rosa/$verb"
    want 200 revision
done
tok DELETE /api/v1/people/Rosa
want 200 revision

# Networks and files.
tok POST /api/v1/networks '{}'
want 200 '"network"'
net=$(jq -r .network.name <<<"$body")
tok POST /api/v1/networks '{"prot":1}'
want 400
tok PATCH "/api/v1/networks/$net" '{"title":"Guests"}'
want 428
tok PATCH "/api/v1/networks/$net" '{"title":"Guests"}' $match "$(etag '*')"
want 200 Guests
for verb in stop start; do
    tok POST "/api/v1/networks/$net/$verb"
    want 200 revision
done
tok GET /api/v1/networks/wg0/file
want 200 '[Interface]'
header 'content-type: text/plain'
tok DELETE "/api/v1/networks/$net"
want 200 revision
tok GET /api/v1/files
want 200 '"wg1"'
tok GET /api/v1/files/wg9
want 404 not_found
tok GET /api/v1/files/wg1
want 200 PostUp
tok POST /api/v1/files/wg1/adopt '{"seen_commands":[]}'
want 412 changed_meanwhile
tok POST /api/v1/files/wg1/adopt '{"seen_commands":["PostUp = iptables -A FORWARD"]}'
want 200 '"network"'
tok GET /api/v1/files/wg0
seen=$(jq -r .seen <<<"$body")
zero=$(printf '0%.0s' $(seq 64))
tok POST /api/v1/files/wg0/apply "{\"seen\":\"$zero\"}"
want 412
tok POST /api/v1/files/wg0/apply "{\"seen\":\"$seen\"}"
want 200 '"network"'
start --apps_possible --engine --linked --changed
tok GET /api/v1/files/wg0
tok POST /api/v1/files/wg0/undo "{\"seen\":\"$(jq -r .seen <<<"$body")\"}"
want 200 '"network"'

# The restarted keeper has forgotten the session.
post /api/v1/login '{"name":"rosa","password":"contract-password"}'
want 200

# Exits.
conf='[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = '$phone_b'\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n'
exit_body="{\"name\":\"provider\",\"file\":\"$conf\",\"when_down\":\"block\",\"devices\":[]}"
tok POST /api/v1/exits "$exit_body"
want 200 provider
exit_id=$(jq -r .exit.exit.id <<<"$body")
# A file may be larger than other bodies, up to 256 KiB.
printf '{"name":"big","file":"%s","when_down":"block","devices":[]}' "$(head -c 300000 /dev/zero | tr '\0' a)" >"$T/big.json"
tok POST /api/v1/exits "@$T/big.json"
want 413 too_large
tok PATCH "/api/v1/exits/$exit_id" '{"when_down":"direct"}'
want 428
tok PATCH "/api/v1/exits/$exit_id" '{"when_down":"direct"}' $match "$(etag '*')"
want 200 direct
tok DELETE "/api/v1/exits/$exit_id"
want 200 revision
tok POST /api/v1/exits/forestvpn '{"location":"smart","when_down":"block","devices":[]}'
want 200 '"exit"'
tok PATCH /api/v1/exits/forestvpn '{"location":"sg-sin"}' $match "$(etag '*')"
want 200 '"exit"'
tok DELETE /api/v1/exits/forestvpn
want 200 revision
tok GET /api/v1/exits/forestvpn/locations
want 200 Singapore
tok POST /api/v1/exits/forestvpn/pair
want 200 '"code"'
tok DELETE /api/v1/exits/forestvpn/pair
want 204
tok POST /api/v1/exits/forestvpn/link '{"account":"0000"}'
want 200 revision
tok POST /api/v1/exits/forestvpn/apps '{"spend_connection":true}'
want 200 '"apps"'
tok GET /api/v1/state
want 200 '"on":true'
tok DELETE /api/v1/exits/forestvpn/apps
want 200 revision
tok DELETE /api/v1/exits/forestvpn/link
want 200 revision

# The engine: an upload goes into web's folder, at most 32 MiB of it.
tok GET /api/v1/engine
want 200 publisher
if [ "$(id -u)" = 0 ]; then
    # Nothing is uploaded, so it goes to fetch the files; here no name can be found.
    mkdir -p "$web_root/etc"
    echo 'nameserver 127.0.0.1' >"$web_root/etc/resolv.conf"
    ses POST /api/v1/engine/install
    want 503 download_failed
    [ -z "$(ls "$web_root/incoming")" ] || fail "a failed download left something"
fi
ses PUT '/api/v1/engine/file?name=other' --data-binary x
want 400 '"field":"name"'
for name in manifest signature archive; do
    ses PUT "/api/v1/engine/file?name=$name" --data-binary "the $name" -H 'Content-Type: application/octet-stream'
    want 204
done
[ "$(cat "$web_root/incoming/release.json")" = "the manifest" ] || fail "not stored"
head -c $((33 * 1024 * 1024)) /dev/zero >"$T/huge"
ses PUT '/api/v1/engine/file?name=archive' --data-binary "@$T/huge"
want 413 too_large
[ "$(cat "$web_root/incoming/engine.tar.gz")" = "the archive" ] || fail "a refused upload replaced a file"
parts() { find "$web_root/incoming" -name '*.part' | wc -l; }
[ "$(parts)" -eq 0 ] || fail "a part stayed"
# Uploads that are broken off leave nothing, and wait for each other.
slow=()
for _ in 1 2 3; do
    curl -s -m 3 --limit-rate 1M -X PUT -H "Origin: $url" -H 'Authorization: Bearer fake-session' \
        --data-binary "@$T/huge" "$url/api/v1/engine/file?name=archive" >/dev/null &
    slow+=($!)
done
sleep 2
[ "$(parts)" -eq 1 ] || fail "$(parts) uploads at once"
for one in "${slow[@]}"; do wait "$one" || true; done
sleep 0.5
[ "$(parts)" -eq 0 ] || fail "a broken upload stayed"
ses PUT '/api/v1/engine/file?name=archive' --data-binary 'the archive'
want 204
tok POST /api/v1/engine/install
want 403 password_again
ses POST /api/v1/engine/install
want 204
ses DELETE /api/v1/engine
want 204

# The check, settings, login, admins, tokens.
tok GET /api/v1/check
want 404 not_found
tok POST /api/v1/check '{}'
want 200 '"steps"'
tok POST /api/v1/check '{"device":"k7m2q9x4"}'
want 200 '"device"'
tok GET /api/v1/check
want 200 '"steps"'
tok POST /api/v1/check/fix '{"step":"nat"}'
want 200 revision
tok POST /api/v1/check/fix '{"step":"everything"}'
want 400
tok GET /api/v1/check/report
want 200 'engine: fine'
header 'content-type: text/plain'
tok PATCH /api/v1/settings '{"ipv6":false}'
want 428
tok PATCH /api/v1/settings '{"ipv6":false}' $match "$(etag '*')"
want 200 '"ipv6":false'
# Let's Encrypt asks on port 443 only, and a proxy holds the certificate here anyway.
tok POST /api/v1/certificate '{"name":"vpn.example.net"}'
want 422 certificate_port
tok POST /api/v1/certificate '{}'
want 400
ses PUT /api/v1/password '{"current":"wrong password!","new":"another password"}'
want 401 login_wrong
ses PUT /api/v1/password '{"current":"contract-password","new":"short"}'
want 422 password_short
ses PUT /api/v1/password '{"current":"contract-password","new":"another password"}'
want 204
ses PUT /api/v1/two-step '{"secret":"JBSWY3DPEHPK3PXP","code":"000000"}'
want 401 code_wrong
ses PUT /api/v1/two-step '{"secret":"JBSWY3DPEHPK3PXP","code":"123456"}'
want 204
ses DELETE /api/v1/two-step '{"code":"123456"}'
want 204
ses POST /api/v1/admins '{"name":"ann"}'
want 200 '"link"'
ses DELETE /api/v1/admins/ann
want 200 revision
ses DELETE /api/v1/admins/rosa
want 409 last_admin
ses POST /api/v1/tokens '{"name":"grafana","kind":"metrics"}'
want 200 '"token"'
ses DELETE /api/v1/tokens/grafana
want 200 revision

# Backup, restore with its clock, confirm on a newer connection.
tok POST /api/v1/backup '{"passphrase":"a long passphrase"}'
want 403 password_again
ses POST /api/v1/backup '{"passphrase":"short"}'
want 422 password_short
ses POST /api/v1/backup '{}'
want 400 bad_request
ses POST /api/v1/backup '{"passphrase":"a long passphrase"}'
want 200 '"fake-backup"'
ses POST /api/v1/restore '{"passphrase":"a long passphrase","file":"rubbish"}'
want 422 backup_damaged
ses POST /api/v1/restore '{"passphrase":"a long passphrase","file":"fake-backup"}'
want 200 '"confirm":{"id"'
confirm=$(jq -r .confirm.id <<<"$body")
tok POST /api/v1/devices '{"name":"late","link":true}'
want 409 change_pending
tok POST /api/v1/confirm "{\"id\":$confirm}"
want 200 '"confirm":null'
tok POST /api/v1/confirm "{\"id\":$confirm}"
want 410 confirm_gone
# A token keeps a risky change at once when it says so.
tok PATCH '/api/v1/networks/wg0?confirm=now' '{"port":51999}' $match "$(etag '*')"
want 200 '"confirm":null'
ses POST /api/v1/logout
want 204
header 'set-cookie: __Host-page=; .*Max-Age=0'
ses GET /api/v1/state
want 401

# Without what a call needs, and with a write that fails.
start
tok POST /api/v1/exits/forestvpn/apps '{}'
want 422 engine_unavailable
tok GET /api/v1/exits/forestvpn/locations
want 409 engine_missing
start --refuse disk_full
tok POST /api/v1/devices/k7m2q9x4/pause
want 503 disk_full

# Nothing that anybody gets names the product. The page's files come compressed.
public=$(cat "$ROOT/ui/out/public.json" 2>/dev/null || echo '[]')
for path in / /login /nothing /healthz /api/v1/state /_next/static/x.js $(jq -r '.[] | "/" + ltrimstr("/")' <<<"$public"); do
    ask GET "$path" --compressed
    grep -qi wgrest "$T/head" "$T/body" && fail "$path names the product"
done

# Nor does the log hold what was typed, or a login.
grep -Eq 'contract-password|a long pass|fake-(session|cookie|welcome)|wgr_' "$LOG" && fail "a secret is in the log"
echo PASS
