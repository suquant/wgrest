# How each program is installed (its own compose file, at its release tag; wgrest's is the one in
# packaging/image), where its pages are, and how ten devices are added through its own API. Devices go to $SITE, cookies to $RUN.
# shellcheck shell=bash disable=SC2034,SC2154

PASSWORD='bench-only-Password-2026'
TOKEN=bench0only0api0token0000000000000

tagged() { # repository tag path file
    curl -fsSL --retry 3 --max-time 60 "https://raw.githubusercontent.com/$1/$2/$3" -o "$4"
}

# api METHOD URL [BODY [CURL-OPTIONS...]]: with the cookies and the login of this run.
api() {
    curl -fsS --max-time 30 -X "$1" -b "$RUN/cookies" -c "$RUN/cookies" "${LOGIN[@]}" \
        -H 'Content-Type: application/json' ${3:+-d "$3"} "${@:4}" "$SITE$2"
}

# wgrest: packaging/image/compose.yaml with the image built here; HTTPS with its own certificate,
# as it ships.
wgrest_port=443
wgrest_scheme=https
wgrest_files() { # settings of the first start...
    cp "$ROOT/packaging/image/compose.yaml" "$RUN/compose.yml"
    printf 'services:\n  wgrest:\n    image: %s\n' "$OURS" >"$RUN/override.yml"
    [ $# = 0 ] || printf '    environment: ["%s"]\n' "$@" >>"$RUN/override.yml"
}
# What docs/install.md says after `docker compose up -d`: `wgrest init`, here with the name the
# panel is opened by (and, for the 1,000 devices, a range that holds them), then the first admin
# by the link of `wgrest setup-link`. SESSION stays in this shell and is printed nowhere.
wgrest_prepare() { # settings of init...
    local setting settings=() link
    for setting in "WGREST_ADDRESS=$NAME" "$@"; do settings+=(-e "$setting"); done
    compose exec -T "${settings[@]}" wgrest wgrest init >&2
    link=$(compose exec -T wgrest wgrest setup-link | grep -o 'welcome#[^[:space:]]*')
    # curl leaves the default port out of Host, and Origin has to say the same.
    LOGIN=(-k -H "Origin: https://127.0.0.1")
    SESSION=$(api POST /api/v1/links/welcome \
        "{\"code\":\"${link#welcome#}\",\"name\":\"admin\",\"password\":\"$PASSWORD\"}" | jq -r .session)
    LOGIN+=(-H "Authorization: Bearer $SESSION")
}
# The device makes its private key and sends the public one; any 32 bytes stand for it here.
wgrest_body() { # name
    printf '{"name":"%s","public_key":"%s"}' "$1" "$(head -c 32 /dev/urandom | base64)"
}
wgrest_devices() {
    local i
    for i in $(seq "$DEVICES"); do
        api POST /api/v1/devices "$(wgrest_body "d$i")" >/dev/null
    done
}

# wg-easy: docker-compose.yml of the tag; the setup wizard is answered by its INIT_ variables.
wg_easy_port=51821
wg_easy_files() {
    tagged wg-easy/wg-easy "$WG_EASY_TAG" docker-compose.yml "$RUN/compose.yml"
    cat >"$RUN/override.yml" <<YML
services:
  wg-easy:
    image: $WG_EASY
    environment:
      - INIT_ENABLED=true
      - INIT_USERNAME=admin
      - INIT_PASSWORD=$PASSWORD
      - INIT_HOST=vpn.example.com
      - INIT_PORT=51820
YML
}
wg_easy_devices() {
    LOGIN=(-u "admin:$PASSWORD")
    for i in $(seq "$DEVICES"); do
        api POST /api/client "{\"name\":\"d$i\",\"expiresAt\":null}" >/dev/null
    done
}

# WGDashboard: docker/compose.yaml of the tag; its default login, wg0 switched on.
wgdashboard_port=10086
wgdashboard_files() {
    tagged WGDashboard/WGDashboard "$WGD_TAG" docker/compose.yaml "$RUN/compose.yml"
    printf 'services:\n  wgdashboard:\n    image: %s\n' "$WGD" >"$RUN/override.yml"
}
# Its API answers 200 also for a refusal: the word is in "status".
wgd_api() {
    local answer
    answer=$(api "$@")
    jq -e .status >/dev/null <<<"$answer" || fail "$2 refused: $(jq -r .message <<<"$answer")"
}
wgdashboard_devices() {
    LOGIN=()
    wgd_api POST /api/authenticate '{"username":"admin","password":"admin","totp":""}'
    wgd_api GET '/api/toggleWireguardConfiguration?configurationName=wg0'
    wgd_api POST /api/addPeers/wg0 "{\"bulkAdd\":true,\"bulkAddAmount\":$DEVICES}"
}

# wg-portal: the compose file of its Docker page for interfaces inside the container; the API
# token is its documented setting.
wg_portal_port=8888
wg_portal_files() {
    cat >"$RUN/compose.yml" <<YML
services:
  wg-portal:
    image: $WGP
    container_name: wg-portal
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    ports:
      - "51820:51820/udp"
      - "8888:8888/tcp"
    sysctls:
      - net.ipv4.conf.all.src_valid_mark=1
    volumes:
      - ./wg/data:/app/data
      - ./wg/config:/app/config
YML
    # The API refuses the default password, as the dashboard asks to change it. Its documentation
    # asks for the address it is opened by: with the default, localhost, the page of any other
    # browser calls an API that is not there.
    printf 'services:\n  wg-portal:\n    environment:\n      - WG_PORTAL_CORE_ADMIN_PASSWORD=%s\n      - WG_PORTAL_CORE_ADMIN_API_TOKEN=%s\n      - WG_PORTAL_WEB_EXTERNAL_URL=%s\n' \
        "$PASSWORD" "$TOKEN" "http://$NAME:$wg_portal_port" >"$RUN/override.yml"
}
wg_portal_devices() {
    LOGIN=(-u "admin@wgportal.local:$TOKEN")
    local interface name
    interface=$(api GET /api/v1/interface/prepare)
    name=$(jq -r .Identifier <<<"$interface")
    api POST /api/v1/interface/new "$interface" >/dev/null
    for _ in $(seq "$DEVICES"); do
        api POST /api/v1/peer/new "$(api GET "/api/v1/peer/prepare/$name")" >/dev/null
    done
}

# wireguard-ui: examples/docker-compose/linuxserver.yml of the tag; its default login, then
# "Apply Config".
wireguard_ui_port=5000
wireguard_ui_files() {
    tagged ngoduykhanh/wireguard-ui "$WGUI_TAG" examples/docker-compose/linuxserver.yml "$RUN/compose.yml"
    printf 'services:\n  wireguard:\n    image: %s\n  wireguard-ui:\n    image: %s\n' \
        "$LSIO" "$WGUI" >"$RUN/override.yml"
}
wgui_login() {
    api POST /login '{"username":"admin","password":"admin","rememberMe":false}' >/dev/null
}
wireguard_ui_devices() {
    LOGIN=()
    wgui_login
    # A first start of v0.6.2 refuses the session it has just made. Its user takes the two
    # containers down and up again, and so do we, once; the files stay.
    if [ "$(curl -s -m 30 -o /dev/null -w '%{http_code}' -b "$RUN/cookies" "$SITE/api/clients")" != 200 ]; then
        compose down >&2
        compose up -d >&2
        wait_for 120 answers
        sleep 5
        wgui_login
        note restarted wireguard-ui 1
    fi
    local address
    for i in $(seq "$DEVICES"); do
        address=$(api GET /api/suggest-client-ips | jq -c .)
        api POST /new-client "{\"name\":\"d$i\",\"allocated_ips\":$address,\"allowed_ips\":[\"0.0.0.0/0\"],\"extra_allowed_ips\":[],\"use_server_dns\":true,\"enabled\":true,\"public_key\":\"\",\"preshared_key\":\"\"}" >/dev/null
    done
    api POST /api/apply-wg-config '{}' >/dev/null
}
