# A proxy in a container of its own beside the image: nginx, Caddy and Traefik, each set up as
# docs/install.md says, with a certificate of the test. run.sh sources this after the image is built.
# shellcheck shell=bash

PX=$TAG-proxy
NET=172.31.233
BOX=$NET.2 FRONT=$NET.3
docker network create --subnet "$NET.0/24" "$PX" >/dev/null

mkdir "$WORK/proxy"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=dash.example.net \
    -keyout "$WORK/proxy/key.pem" -out "$WORK/proxy/cert.pem" 2>/dev/null
cat >"$WORK/proxy/nginx.conf" <<CONF
server {
    listen 443 ssl;
    server_name dash.example.net;
    ssl_certificate /c/cert.pem;
    ssl_certificate_key /c/key.pem;
    client_max_body_size 32m;
    location / {
        proxy_pass https://$BOX;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Forwarded-For \$remote_addr;
    }
    location = /api/v1/events {
        proxy_pass https://$BOX;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
CONF
cat >"$WORK/proxy/Caddyfile" <<CONF
dash.example.net {
    tls /c/cert.pem /c/key.pem
    reverse_proxy https://$BOX {
        header_up Host {hostport}
        transport http {
            tls_insecure_skip_verify
        }
    }
}
CONF
cat >"$WORK/proxy/traefik.yml" <<CONF
http:
  routers:
    wgrest:
      rule: Host(\`dash.example.net\`)
      service: wgrest
      tls: {}
  services:
    wgrest:
      loadBalancer:
        serversTransport: wgrest
        servers:
          - url: https://$BOX
  serversTransports:
    wgrest:
      insecureSkipVerify: true
tls:
  certificates:
    - certFile: /c/cert.pem
      keyFile: /c/key.pem
CONF

docker run -d --name "$PX-box" --network "$PX" --ip "$BOX" --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
    -e WGREST_ADDRESS="$BOX" -e WGREST_PROXY="dash.example.net $FRONT" -v "$PX-data:/data" "$TAG-image" >/dev/null
for n in 1 2 3; do
    docker run -d --name "$PX-c$n" --network "$PX" --ip "$NET.1$n" "$TAG-host" sleep 3600 >/dev/null
done
set_up() { docker exec "$PX-box" wgrest setup-link >"$WORK/said" 2>&1 && grep -q 'dash.example.net/welcome#' "$WORK/said"; }
wait_for 30 set_up
ok "proxy: WGREST_PROXY sets it at the first start, and the setup link names the proxy"

# call CLIENT PATH [curl words...]: through the proxy, as a browser has it.
call() {
    local from=$1 path=$2
    shift 2
    docker exec "$PX-$from" curl -ks -m 20 --resolve "dash.example.net:443:$FRONT" \
        -H 'Origin: https://dash.example.net' -H 'Content-Type: application/json' \
        "https://dash.example.net/api/v1/$path" "$@"
}
login() {
    call "$1" login -d "{\"name\":\"admin\",\"password\":\"$2\"}"
}
GOOD=a-long-password-behind-a-proxy

# front NAME IMAGE CONFIG-AT WORDS...
front() {
    local name=$1 image=$2 at=$3
    shift 3
    docker rm -f "$PX-front" >/dev/null 2>&1 || true
    hub docker pull -q "$image"
    docker run -d --name "$PX-front" --network "$PX" --ip "$FRONT" -v "$WORK/proxy:/c:ro" \
        -v "$WORK/proxy/$name:$at:ro" "$image" "$@" >/dev/null
    wait_for 30 call c1 login -o /dev/null
}
# works NAME: a login and the stream of events come through.
works() {
    local session
    login c2 "$GOOD" >"$WORK/said" || true
    session=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["session"])' "$WORK/said") ||
        fail "$1: login: $(cat "$WORK/said")"
    # The stream does not end: curl is stopped after three seconds, with what came by then.
    call c2 events -m 3 -N -H "Authorization: Bearer $session" >"$WORK/said" || true
    grep -q '^data:' "$WORK/said" || fail "$1: no event within 3 s: $(cat "$WORK/said")"
    ok "$1: a login and an event within 3 s come through"
}

front nginx.conf nginx:alpine /etc/nginx/conf.d/default.conf
code=$(sed -n 's|.*/welcome#||p' "$WORK/said")
code=${code:-$(docker exec "$PX-box" wgrest setup-link | sed -n 's|.*/welcome#||p')}
call c2 links/welcome -d "{\"code\":\"$code\",\"name\":\"admin\",\"password\":\"$GOOD\"}" >"$WORK/said"
grep -q '"session"' "$WORK/said" || fail "proxy: welcome: $(cat "$WORK/said")"
works nginx
# A backup and an app's archive are larger than what nginx takes by itself.
size=$(docker exec "$PX-c2" sh -c 'head -c 2000000 /dev/zero >/tmp/big && curl -ks -m 20 -o /dev/null -w "%{http_code}" \
    --resolve "dash.example.net:443:'"$FRONT"'" -H "Origin: https://dash.example.net" -H "Content-Type: application/json" \
    --data-binary @/tmp/big https://dash.example.net/api/v1/restore')
[ "$size" != 413 ] || fail "nginx: a body of 2 MB does not get through"

for _ in $(seq 10); do login c1 wrong-password-guessed; echo; done >"$WORK/said"
has slow_down <"$WORK/said" || fail "a guesser is not slowed: $(cat "$WORK/said")"
login c2 "$GOOD" >"$WORK/said"
grep -q '"session"' "$WORK/said" || fail "one guesser slows another client: $(cat "$WORK/said")"
ok "proxy: ten wrong logins of one client do not slow another"

# Straight to wgrest, with another client's address or a new one claimed each time.
for n in $(seq 10); do
    docker exec "$PX-c3" curl -ks -m 20 -H "Origin: https://$BOX" -H 'Content-Type: application/json' \
        -H "X-Forwarded-For: 198.51.100.$n" "https://$BOX/api/v1/login" -d '{"name":"admin","password":"wrong-password-guessed"}'
    echo
done >"$WORK/said"
has slow_down <"$WORK/said" || fail "a forged address is believed: $(cat "$WORK/said")"
ok "proxy: who goes straight to wgrest is counted by their own address, whatever they claim"

front Caddyfile caddy:alpine /etc/caddy/Caddyfile
works Caddy
front traefik.yml traefik:v3 /etc/traefik/dynamic.yml \
    --entrypoints.websecure.address=:443 --providers.file.filename=/etc/traefik/dynamic.yml
works Traefik

docker rm -f -v "$PX-front" "$PX-box" "$PX-c1" "$PX-c2" "$PX-c3" >/dev/null
docker volume rm "$PX-data" >/dev/null
docker network rm "$PX" >/dev/null
