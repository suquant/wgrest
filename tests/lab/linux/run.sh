#!/usr/bin/env bash
# The rows of Linux: the installer, the units and the image, on machines that are containers, so
# that nothing of the host is installed, rebooted or filtered. Needs Linux, root and docker.
# shellcheck source=../lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

for tool in docker musl-gcc cargo wg jq openssl python3 curl; do
    command -v "$tool" >/dev/null || fail "needs $tool"
done

HERE=$ROOT/tests/lab/linux
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
LINE='curl -fsSL https://github.com/suquant/wgrest/releases/latest/download/install.sh | sh'
TAG=wgrest-p9-$$
WORK=$(mktemp -d "${TMPDIR:-/tmp}/wgrest-p9.XXXXXX")
passed=0

cleanup() {
    docker ps -aq --filter "name=$TAG" | xargs -r docker rm -f -v >/dev/null
    docker network ls -q --filter "name=$TAG" | xargs -r docker network rm >/dev/null
    docker volume ls -q --filter "name=$TAG" | xargs -r docker volume rm -f >/dev/null
    docker images -q --filter "reference=$TAG-*" | xargs -r docker rmi -f >/dev/null 2>&1 || true
    rm -rf "$WORK" "$TARGET/p9-tree"
}
# KEEP=1 leaves the machines of a failed run to be looked at.
trap '[ -n "${KEEP:-}" ] || cleanup' EXIT

ok() {
    passed=$((passed + 1))
    echo "ok: $1"
}

# hub COMMAND...: once more after half a minute, because the registry has its bad moments.
hub() { "$@" >/dev/null || { sleep 30 && "$@" >/dev/null; }; }
# image NAME BASE [EXTRA]
image() {
    hub docker build -q -t "$TAG-$1" --build-arg BASE="$2" --build-arg EXTRA="${3:-}" "$HERE"
}
image host ubuntu:26.04

# --- what is under test ---------------------------------------------------------------------
# The program as it is shipped, static and built for release, from a copy of the tree that holds
# the keys of this run; and a later version of it for the upgrades.
modprobe wireguard

# --- a signed release for the tests, with keys made for them --------------------------------
for key in now next other; do
    openssl genpkey -algorithm ed25519 -out "$WORK/$key.pem" 2>/dev/null
done
public() {
    openssl pkey -in "$WORK/$1.pem" -pubout -outform DER | tail -c 32 | base64
}

COPY=$TARGET/p9-tree
rm -rf "$COPY"
mkdir -p "$COPY" "$WORK/bin"
tar -C "$ROOT" --exclude=./target --exclude=./ui/node_modules --exclude=./ui/.next \
    --exclude=./dist -cf - . | tar -C "$COPY" -xf -
openssl pkey -in "$WORK/now.pem" -pubout -out "$COPY/packaging/release/present.pub"
openssl pkey -in "$WORK/next.pem" -pubout -out "$COPY/packaging/release/next.pub"
# build VERSION
build() {
    sed -i "s/^version = \"[0-9.]*\"$/version = \"$1\"/" "$COPY/Cargo.toml"
    (cd "$COPY" && CARGO_TARGET_DIR="$TARGET/p9" cargo build --release -q -p wgrest \
        --target "$(uname -m)-unknown-linux-musl")
    cp "$TARGET/p9/$(uname -m)-unknown-linux-musl/release/wgrest" "$WORK/bin/$1"
}
build 3.0.1
build 3.0.0
# A build that reads the state like the installed one and then does not start.
cat >"$WORK/bin/3.0.2" <<'SH'
#!/bin/sh
[ "$1" != check-state ] || exec /usr/local/lib/wgrest/bin/wgrest check-state
exit 1
SH

# release FOLDER KEY VERSION: the archive, its list and the signature, as a release has them.
release() {
    local folder=$1 version=$3 name major minor patch
    name=wgrest-$version-linux-$(uname -m)
    IFS=. read -r major minor patch <<<"$version"
    mkdir -p "$folder/$name/systemd"
    install -m 0755 "$WORK/bin/$version" "$folder/$name/wgrest"
    cp "$ROOT"/packaging/systemd/* "$folder/$name/systemd/"
    tar -czf "$folder/$name.tar.gz" -C "$folder" "$name"
    rm -rf "${folder:?}/$name"
    cat >"$folder/release.json" <<JSON
{
  "seq": $((major * 1000000 + minor * 1000 + patch)),
  "version": "$version",
  "packages": {
    "$(uname -m)": {"tar": {"current": {"version": "$version",
      "size": $(stat -c %s "$folder/$name.tar.gz"),
      "files": {"$name.tar.gz": "$(sha256sum "$folder/$name.tar.gz" | cut -d' ' -f1)"}}}}
  },
  "files": {}
}
JSON
    openssl pkeyutl -sign -inkey "$WORK/$2.pem" -rawin -in "$folder/release.json" -out "$folder/signature"
    printf '{"sig": "%s"}\n' "$(base64 -w0 "$folder/signature")" >"$folder/release.json.sig"
    rm "$folder/signature"
}
release "$WORK/good" now 3.0.0
release "$WORK/next" next 3.0.0
release "$WORK/other" other 3.0.0
release "$WORK/changed" now 3.0.0
printf x >>"$WORK/changed/wgrest-3.0.0-linux-$(uname -m).tar.gz"
release "$WORK/r301" now 3.0.1
release "$WORK/r302" now 3.0.2
release "$WORK/r302-other" other 3.0.2
release "$WORK/r302-changed" now 3.0.2
printf x >>"$WORK/r302-changed/wgrest-3.0.2-linux-$(uname -m).tar.gz"

# The installer with the address and the keys of the tests in place of its own.
sed -e "s|^RELEASE=.*|RELEASE=http://127.0.0.1:8000|" -e "s|^PROTOCOLS=.*|PROTOCOLS='=http'|" \
    -e "s|@KEY_NOW@|$(public now)|" -e "s|@KEY_NEXT@|$(public next)|" \
    "$ROOT/packaging/install.sh" >"$WORK/install.sh"
cp "$ROOT/packaging/install.sh" "$WORK/shipped.sh"

# Inside a machine: serve a release, note the disk, paste the line, note the disk again.
cat >"$WORK/serve.sh" <<'SH'
cp "/work/${SCRIPT:-install.sh}" "/work/$RELEASE/install.sh" 2>/dev/null || true
PYTHONDONTWRITEBYTECODE=1 python3 -m http.server 8000 --bind 127.0.0.1 -d "/work/$RELEASE" >/tmp/http.log 2>&1 &
for _ in $(seq 100); do curl -fs http://127.0.0.1:8000/ >/dev/null && break; sleep 0.1; done
SH
cat >"$WORK/disk.sh" <<'SH'
# Every file of the machine with its size and time; what the test itself makes is left out.
find / /usr/local -xdev \( -path /tmp -o -path /run -o -path /proc -o -path /sys -o -path /dev -o -path /work \) \
    -prune -o ! -type d -printf '%p %s %T@\n' | sort -u
SH
cat >"$WORK/refuse.sh" <<'SH'
mkdir -p /run/systemd/system
if [ -n "${SETUP:-}" ]; then eval "$SETUP"; fi
. /work/serve.sh
sh /work/disk.sh >/tmp/before
code=0
curl -fsSL http://127.0.0.1:8000/install.sh | ${SHELL_UNDER_TEST:-sh} >/tmp/said 2>&1 || code=$?
sh /work/disk.sh >/tmp/after
cat /tmp/said
[ "$code" != 0 ] || { echo "it did not refuse"; exit 1; }
[ "$(grep -c . /tmp/said)" = 1 ] || { echo "not one sentence"; exit 1; }
diff /tmp/before /tmp/after || { echo "the disk changed"; exit 1; }
[ -z "$(find /tmp -maxdepth 1 -name 'tmp.*')" ] || { echo "a work folder was left"; exit 1; }
SH
chmod -R a+rX "$WORK"

# machine NAME: a folder of its own for one machine, mounted as /work.
machine() {
    mkdir "$WORK/m-$1"
    cp -r "$WORK"/good "$WORK"/next "$WORK"/other "$WORK"/changed "$WORK"/r3* "$WORK"/*.sh "$WORK/m-$1/"
    chmod -R a+rwX "$WORK/m-$1"
}

# refuses ROW WORDS [docker option...]
refuses() {
    local row=$1 words=$2
    shift 2
    rm -rf "$WORK/m-refused"
    machine refused
    docker run --rm --name "$TAG-refuse" --cap-add NET_ADMIN -v "$WORK/m-refused:/work" -e RELEASE=good "$@" "$TAG-host" \
        bash /work/refuse.sh >"$WORK/said" 2>&1 || fail "$row: $(cat "$WORK/said")"
    grep -qF -- "$words" "$WORK/said" || fail "$row: $(cat "$WORK/said")"
    ok "$row"
}

tun=(--device /dev/net/tun)
for shell in dash bash 'busybox sh'; do
    refuses "not root is refused ($shell)" "run this as root" "${tun[@]}" --user 1000 -e SHELL_UNDER_TEST="$shell" -e SETUP=true
done
refuses "the script as it lies in the repository has no keys and does nothing" "holds no release key" \
    "${tun[@]}" -e SCRIPT=shipped.sh
mkdir -p "$WORK/nothing"
refuses "a missing module: one sentence, disk unchanged" "no WireGuard module" \
    "${tun[@]}" -v "$WORK/nothing:/sys/module:ro"
refuses "no /dev/net/tun: one sentence, disk unchanged" "no /dev/net/tun"
refuses "no space: one sentence, disk unchanged" "are free at" "${tun[@]}" --tmpfs /usr/local:size=1m
refuses "no nft and nothing to add it with: one sentence, disk unchanged" "nftables" "${tun[@]}" \
    -e 'SETUP=rm "$(command -v nft)" "$(command -v apt-get)"'
refuses "an nft that cannot load the rules: one sentence, disk unchanged" "too old for the rules" "${tun[@]}" \
    -e 'SETUP=printf "#!/bin/sh\nexit 1\n" >"$(command -v nft)"'
refuses "TCP 443 and 444 taken: one sentence, disk unchanged" "443 and 444" "${tun[@]}" \
    -e 'SETUP=python3 -c "import socket,time; a=socket.socket(); a.bind((\"\",443)); a.listen(); b=socket.socket(); b.bind((\"\",444)); b.listen(); time.sleep(60)" & sleep 1'
refuses "a list signed by another key: nothing installed" "not signed by a release key" \
    "${tun[@]}" -e RELEASE=other
refuses "a changed archive: nothing installed" "does not have the size" "${tun[@]}" -e RELEASE=changed

# OpenRC: a real Alpine, whose sh is BusyBox.
code=0
hub docker pull -q alpine:3.22
docker run --rm --name "$TAG-alpine" -v "$WORK/install.sh:/install.sh:ro" alpine:3.22 \
    sh -c 'cat /install.sh | sh' >"$WORK/said" 2>&1 || code=$?
[ "$code" != 0 ] && grep -q 'use the container' "$WORK/said" && [ "$(grep -c . "$WORK/said")" = 1 ] ||
    fail "OpenRC: $(cat "$WORK/said")"
ok "OpenRC (Alpine, BusyBox sh): one sentence that names the container"

# A download cut off at any line does nothing.
machine cut
docker run --rm --name "$TAG-cut" -v "$WORK/m-cut:/work:ro" "${tun[@]}" "$TAG-host" bash -c '
    mkdir -p /run/systemd/system
    sh /work/disk.sh >/tmp/before
    lines=$(wc -l </work/install.sh)
    for n in $(seq 1 $((lines - 1))); do head -n "$n" /work/install.sh | timeout 10 sh >/dev/null 2>&1; done
    head -c "$(($(wc -c </work/install.sh) - 6))" /work/install.sh | sh >/dev/null 2>&1
    sh /work/disk.sh >/tmp/after
    diff /tmp/before /tmp/after' >"$WORK/said" 2>&1 || fail "a cut download: $(cat "$WORK/said")"
ok "a cut download does nothing, at every line"

# --- machines with systemd ------------------------------------------------------------------
# shellcheck source=rows.sh
source "$HERE/rows.sh"
# shellcheck source=rows-proxy.sh
source "$HERE/rows-proxy.sh"
# shellcheck source=rows-dies.sh
source "$HERE/rows-dies.sh"

grep -qxF "$LINE" "$ROOT/packaging/host-kit/first-boot.sh" &&
    grep -qxF "  - $LINE" "$ROOT/packaging/host-kit/cloud-init.yaml" &&
    grep -qxF "$LINE" "$ROOT/README.md" || fail "the line of the install differs"
ok "README and host kit carry the install line word for word"

# --- rows that no container can show -------------------------------------------------------
# tests/lab/linux/machine.sh has a function for each, which needs only ssh to the machine.
# shellcheck source=machine.sh
source "$HERE/machine.sh"
for row in "${MACHINE_ROWS[@]}"; do
    echo "waits for a machine: ${row%%:*} (${row#*:})"
done
for row in "a real ForestVPN exit" "an app-side fv uses this server, its UDP port open and closed" \
    "the engine cannot open one of its paths"; do
    echo "waits for ForestVPN's engine: $row"
done
echo "linux: $passed rows passed, ${#MACHINE_ROWS[@]} wait for a machine, 3 for the engine"
