#!/usr/bin/env bash
# "Download and verify", whole, on a machine that is a container, against a stand-in for the
# publisher with a key and a certificate authority made for this run. Needs Linux, root, docker.
# ENGINE_RELEASE=DIR ENGINE_KEY=PEM: a published set (DIR/fv-files) in place of the one made here.
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
TARGET=${CARGO_TARGET_DIR:-$ROOT/target} W=$(mktemp -d) TAG=wgrest-engine-$$
COPY=$TARGET/engine-tree TRIPLE=$(uname -m)-unknown-linux-musl ARCH=$(uname -m)
trap '[ -n "${KEEP:-}" ] || { docker rm -f -v "$TAG-s" "$TAG-d" >/dev/null 2>&1; docker network rm "$TAG" >/dev/null; rm -rf "$W" "$COPY"; }' EXIT
ssl() { openssl "$@" 2>/dev/null; }
cert() { # NAME: an authority NAME and its certificate for the publisher and its first copy
    ssl req -x509 -newkey ed25519 -nodes -days 2 -subj "/CN=$1" -keyout "$W/$1.ca.key" -out "$W/$1.ca"
    ssl req -newkey ed25519 -nodes -subj /CN=downloads.fvpn.net -keyout "$W/srv/$1.key" -out "$W/$1.csr"
    ssl x509 -req -in "$W/$1.csr" -CA "$W/$1.ca" -CAkey "$W/$1.ca.key" -CAcreateserial -days 2 -out "$W/srv/$1.crt" \
        -extfile <(echo subjectAltName=DNS:downloads.fvpn.net,DNS:s3.eu-central-1.amazonaws.com)
}
sign() { # FOLDER KEY
    ssl pkeyutl -sign -inkey "$2" -rawin -in "$1/release.json" -out "$W/sig"
    printf '{"sig": "%s"}\n' "$(base64 -w0 "$W/sig")" >"$1/release.json.sig"
}
release() { # FOLDER VERSION SEQ: a set of one machine, its program a script
    local name=fv-$2-linux-$ARCH out=$1/fv-files
    mkdir -p "$W/in/$name" "$out/latest" "$out/$2"
    printf '#!/bin/sh\necho fv %s\n' "$2" >"$W/in/$name/fv" && chmod 755 "$W/in/$name/fv"
    { echo "a licence for the test"; head -c 100000 /dev/urandom | base64; } >"$W/in/$name/LICENSE"
    tar -czf "$out/$2/$name.tar.gz" -C "$W/in" "$name"
    jq -n --argjson s "$3" --arg v "$2" --arg a "$ARCH" --arg n "$name.tar.gz" --argjson z "$(stat -c %s "$out/$2/$name.tar.gz")" \
        --arg h "$(sha256sum "$out/$2/$name.tar.gz" | cut -d' ' -f1)" \
        '{seq: $s, packages: {($a): {tar: {current: {version: $v, files: {($n): $h}, path: "fv-files/\($v)/\($n)", size: $z}}}}}' >"$out/latest/release.json"
    sign "$out/latest" "$W/key.pem"
}
mkdir -p "$W/srv"
if [ -n "${ENGINE_KEY:-}" ]; then cp "$ENGINE_KEY" "$W/key.pem"; else ssl genpkey -algorithm ed25519 -out "$W/key.pem"; fi
ssl genpkey -algorithm ed25519 -out "$W/other.pem"; cert test; cert other
if [ -n "${ENGINE_RELEASE:-}" ]; then cp -r "$ENGINE_RELEASE" "$W/srv/good"; else release "$W/srv/good" 1.0.0 1; fi
release "$W/srv/newer" 99.0.0 99
variant() { rm -rf "$W/srv/$1"; cp -r "$W/srv/good" "$W/srv/$1"; L=$W/srv/$1/fv-files/latest; }
LIST=$W/srv/good/fv-files/latest/release.json
VERSION=$(jq -r ".packages.$ARCH.tar.current.version" "$LIST") ARCHIVE=$(jq -r ".packages.$ARCH.tar.current.path" "$LIST")
variant key; sign "$L" "$W/other.pem"
variant list; sed -i 's/"seq": */&1/' "$L/release.json"
variant path; sed -i 's|"fv-files/|"ops/|' "$L/release.json"; sign "$L" "$W/key.pem"
variant archive; printf '\xff\xfe' | dd of="$W/srv/archive/$ARCHIVE" bs=1 seek=100 conv=notrunc status=none
variant large; echo more >>"$W/srv/large/$ARCHIVE"

# The program: a copy of the tree with this run's key and authority in place of the real ones.
mkdir -p "$COPY" && tar -C "$ROOT" --exclude=./target --exclude=./ui/node_modules --exclude=./ui/.next -cf - . | tar -C "$COPY" -xf -
ssl x509 -in "$W/test.ca" -outform DER -out "$COPY/ca.der"
ssl pkey -in "$W/key.pem" -pubout -outform DER | tail -c 32 >"$COPY/key.raw"
python3 -I - "$COPY" <<'PY'
import pathlib, re, sys
tree = pathlib.Path(sys.argv[1])
def put(file, pattern, new):
    text, n = re.subn(pattern, lambda _: new, (tree / file).read_text(), flags=re.S)
    assert n == 1, file
    (tree / file).write_text(text)
put("crates/host/src/install.rs", r"const KEY: \[u8; 32\] = \[.*?\];", "const KEY: [u8; 32] = *include_bytes!(\"%s/key.raw\");" % tree)
put("crates/web/src/fetch.rs", r"    RootCertStore \{\n.*?\n    \}\n\}", "    let mut r = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.into() };\n"
    "    let _ = r.add(include_bytes!(\"%s/ca.der\").to_vec().into());\n    r\n}" % tree)
PY
(cd "$COPY" && CARGO_TARGET_DIR=$TARGET/engine cargo build -q --locked -p wgrest --target "$TRIPLE")

# The publisher's stand-in: /srv/mode says which set it serves and how it misbehaves.
cat >"$W/srv/serve.py" <<'PY'
import http.server, pathlib, ssl, time
def mode(): return pathlib.Path("/srv/mode").read_text().split()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        which, how = mode()
        s.path = s.path.removeprefix("/fvpn-downloads")
        open("/srv/log", "a").write(s.headers["Host"] + s.path + "\n")
        if how == "blocked" and s.headers["Host"] == "downloads.fvpn.net": time.sleep(60); return
        big = s.path.endswith(".gz")
        if how == "404" or (how == "redirect"):
            s.send_response(404 if how == "404" else 302); s.send_header("Location", "http://downloads.fvpn.net" + s.path); s.end_headers(); return
        data = pathlib.Path("/srv", which, s.path[1:]).read_bytes()
        s.send_response(200)
        if not (big and how == "endless"): s.send_header("Content-Length", str(len(data)))
        s.end_headers()
        if big and how == "endless":
            while True: s.wfile.write(bytes(65536))
        if big and how == "silent": s.wfile.write(data[:len(data) // 2]); s.wfile.flush(); time.sleep(60); return
        for i in range(16):
            n = len(data) // 16 + 1
            s.wfile.write(data[i * n:(i + 1) * n]); s.wfile.flush(); time.sleep(0.5 if big and how == "slow" else 0)
class S(http.server.ThreadingHTTPServer):
    def get_request(s):
        sock, at = s.socket.accept()
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        who = "other" if mode()[1] == "ca" else "test"
        c.load_cert_chain("/srv/%s.crt" % who, "/srv/%s.key" % who)
        return c.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), at
    def handle_error(s, *a): pass
S(("", 443), H).serve_forever()
PY
echo "good ok" >"$W/srv/mode"; : >"$W/srv/log"
docker build -q -t wgrest-engine-host "$ROOT/tests/lab/linux" >/dev/null
# Without a way out: the third place, which is not played here, must not be the real one.
docker network create --internal "$TAG" >/dev/null
docker run -d --name "$TAG-d" --network "$TAG" --network-alias downloads.fvpn.net --network-alias s3.eu-central-1.amazonaws.com -v "$W/srv:/srv" wgrest-engine-host python3 /srv/serve.py >/dev/null
docker run -d --name "$TAG-s" --network "$TAG" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock wgrest-engine-host >/dev/null
in_s() { docker exec "$TAG-s" bash -c "$*"; }
booted() { in_s 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"'; }
wait_for 90 booted
in_s 'mkdir -p /usr/local/lib/wgrest/bin && useradd --system --no-create-home --home-dir /var/lib/wgrest wgrest'
docker cp "$TARGET/engine/$TRIPLE/debug/wgrest" "$TAG-s:/usr/local/lib/wgrest/bin/wgrest"
docker cp "$ROOT/packaging/systemd/." "$TAG-s:/etc/systemd/system/"
in_s 'ln -s /usr/local/lib/wgrest/bin/wgrest /usr/local/bin/wgrest && systemctl daemon-reload && systemctl enable -q --now wgrest && sleep 2 && { wgrest init </dev/null >/dev/null || true; }'
# shellcheck source=engine-rows.sh
source "$ROOT/tests/lab/engine-rows.sh"
