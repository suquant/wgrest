#!/usr/bin/env bash
# wgrest with ForestVPN's real engine, on a throwaway Linux with root and Docker:
#
#   WGREST_FV=published tests/lab/forestvpn.sh      the one that the page's button fetches
#   WGREST_FV=/path/to/fv tests/lab/forestvpn.sh    one that is not published
#
# It dials the real ForestVPN network without an account, which has a few connections a day.
# Each server is a container with a way out by NAT, so nothing of the host's network is
# touched. One line for each row: PASS, FAIL or "waits: <what>"; status 1 if any failed.
#
# An engine of this machine is put where an install puts it; nothing about what wgrest accepts
# as a download is changed. Its licence is the file of WGREST_FV_LICENSE, or LICENSE beside it.
#
# WGREST_FV_IDENTITY  a folder that keeps the server's identity at ForestVPN between runs
# WGREST_FV_CLAIM     a command that claims the linking code in $CODE on a test account;
# WGREST_FV_APP       and a folder with the `fv` identity of a device of that account
#                     (machine.key, state.json), which is the app's device; without both the
#                     rows that need an account wait. The identity runs in one container here
#                     and must run nowhere else meanwhile.
# WGREST_FV_ONLY=apps only row 6 and what it needs
# WGREST_FV_ONLY=update  only the update of a published engine, and what it needs
# WGREST_BIN          a built wgrest; else it is built here
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FV=${WGREST_FV:?"set WGREST_FV to published, or to the path of an fv"}
[ "$(id -u)" = 0 ] && command -v docker >/dev/null || { echo "FAIL: needs root and Docker" >&2; exit 1; }

if [ -z "${WGREST_BIN:-}" ]; then
    cargo build --locked --manifest-path "$ROOT/Cargo.toml" -p wgrest
    WGREST_BIN=${CARGO_TARGET_DIR:-$ROOT/target}/debug/wgrest
fi

# The same system as this one, so that the program built here runs there.
base=$(. /etc/os-release && echo "$ID:$VERSION_ID")
image=wgrest-lab-fv:${base//:/-}
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" - >/dev/null <<DOCKER
FROM $base
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq systemd systemd-sysv systemd-resolved dbus \
    iproute2 nftables iptables wireguard-tools curl ca-certificates jq python3 tcpdump iputils-ping procps >/dev/null
RUN useradd --system --no-create-home wgrest
DOCKER

work=$(mktemp -d)
a=wgrest-fv-a b=wgrest-fv-b c=wgrest-fv-c
# The app's device, a host of the server's network and a provider of WireGuard.
p=wgrest-fv-p l=wgrest-fv-l q=wgrest-fv-q far=wgrest-fv-far
gone() {
    # The account gets its place back however the run ends.
    docker exec "$a" bash /opt/lab/inside.sh apps_unlink >>"${LOG:-/dev/null}" 2>&1 || true
    docker rm -f "$a" "$b" "$c" "$p" "$l" "$q" >/dev/null 2>&1 || true
    docker network rm "$far" >/dev/null 2>&1 || true
}
trap 'gone; rm -rf "$work"' EXIT
gone

# server NAME COMMAND...: a container with wgrest and the engine in it.
server() {
    local name=$1
    shift
    docker run -d --name "$name" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
        --sysctl net.ipv6.conf.all.disable_ipv6=0 "$image" "$@" >/dev/null
    docker exec "$name" mkdir -p /var/lib/wgrest /etc/wgrest /etc/wireguard /opt/lab
    docker cp -q "$WGREST_BIN" "$name:/usr/local/bin/wgrest"
    docker cp -q "$engine" "$name:/var/lib/wgrest/engine"
    docker cp -q "$ROOT/tests/lab/forestvpn/inside.sh" "$name:/opt/lab/inside.sh"
    local unit
    for unit in "$ROOT"/packaging/systemd/wgrest*; do docker cp -q "$unit" "$name:/etc/systemd/system/"; done
    docker exec "$name" chown -R root:root /var/lib/wgrest /usr/local/bin/wgrest /etc/systemd/system
}

LOG=${WGREST_FV_LOG:-/tmp/wgrest-forestvpn.log}
: >"$LOG"
chmod 600 "$LOG"
failed=0
inside() {
    local name=$1
    shift
    timeout 600 docker exec "$name" bash /opt/lab/inside.sh "$@" 2>>"$LOG"
}
# row NUMBER NAME CONTAINER ROW [WORD]
row() {
    local number=$1 what=$2 out
    shift 2
    if out=$(inside "$@"); then
        echo "PASS $number $what: $(tail -n1 <<<"$out")"
    else
        echo "FAIL $number $what: $(tail -n1 <<<"$out")"
        failed=1
    fi
}
# A world that does not come up ends the run: nothing after it would mean anything.
world() {
    local out
    out=$(inside "$1" world "$2") || { echo "FAIL $3: $(tail -n1 <<<"$out")"; exit 1; }
}

# What an install leaves in the engine's folder.
engine=$work/engine
placed() {
    local licence=${WGREST_FV_LICENSE:-$(dirname "$FV")/LICENSE} version size sum
    [ -x "$FV" ] && [ -f "$licence" ] || { echo "FAIL: no engine or no licence file"; exit 1; }
    version=$("$FV" --version | awk '{ print $2 }')
    mkdir -p "$engine/$version"
    cp "$FV" "$engine/$version/fv"
    cp "$licence" "$engine/$version/LICENSE"
    size=$(stat -c %s "$FV")
    sum=$(sha256sum "$FV" | cut -c1-64)
    # Not signed: only what `incoming/` holds is checked, and nothing is put there.
    printf '{"seq":1,"packages":{"%s":{"tar":{"current":{"version":"%s","size":%s,"files":{"fv-%s-linux-%s.tar.gz":"%s"}}}}}}\n' \
        "$(uname -m)" "$version" "$size" "$version" "$(uname -m)" "$sum" >"$engine/$version/release.json"
    printf '%s\n\n' "$version" >"$engine/installed"
    chmod -R go-rwx "$engine"
    chmod 755 "$engine/$version/fv"
}
# One server presses the button; what it was given is what the others get.
fetched() {
    mkdir "$work/none"
    engine=$work/none server "$c" sleep infinity
    row 0 "the program by the page's button" "$c" row_button
    [ "$failed" = 0 ] || exit 1
    docker cp -q "$c:/var/lib/wgrest/engine" "$engine"
    docker rm -f "$c" >/dev/null
}
if [ "$FV" = published ]; then fetched; else placed; fi

only=${WGREST_FV_ONLY:-}
if [ -z "$only" ]; then
    # The server without a service manager first, with an identity of its own: its free
    # connections are used up by the row of the refusal.
    server "$c" sleep infinity
    world "$c" children "1 engine as a child"
    row 1 "engine as a child of the keeper (no systemd)" "$c" row_child
    row 2 "the refusal when nothing is left" "$c" row_refusal
    docker rm -f "$c" >/dev/null
fi

server "$a" /sbin/init
if [ -n "${WGREST_FV_IDENTITY:-}" ] && [ -f "$WGREST_FV_IDENTITY/machine.key" ]; then
    docker cp -q "$WGREST_FV_IDENTITY" "$a:/var/lib/wgrest/fvpn"
    docker exec "$a" chown -R root:root /var/lib/wgrest/fvpn
fi
world "$a" systemd "1 engine under systemd"
if [ "$only" = update ]; then
    row 1 "engine under systemd" "$a" row_engine
    row 2 "free exit without an account" "$a" row_free
    row 5 "fvpnq: kernel to fvpnq and back" "$a" row_switch
    row 5 "fvpnq and the exit: an update by the button" "$a" row_update
    exit "$failed"
fi
if [ -z "$only" ]; then
    row 1 "engine under systemd" "$a" row_engine
    row 2 "free exit without an account" "$a" row_free
    row 3 "exit stops: kill -9" "$a" stop_row kill
    row 3 "exit stops: unit stopped" "$a" stop_row stop
    row 3 "exit stops: socket hung (SIGSTOP)" "$a" stop_row hang
    row 3 "exit stops: interface deleted" "$a" stop_row link
    row 3 "exit stops: clean stop" "$a" stop_row clean
    row 3 "the capture can see a leak" "$a" row_sees
    row 4 "restart of the keeper and of web under a download" "$a" row_restart
    row 5 "fvpnq: kernel to fvpnq and back" "$a" row_switch
    row 5 "fvpnq: counters and handshake" "$a" row_counters
    row 5 "fvpnq: pause, address, site range" "$a" row_changes
    row 5 "fvpnq: restart of fv run" "$a" row_fvrestart
    [ "$FV" != published ] || row 5 "fvpnq and the exit: an update by the button" "$a" row_update
    row 5 "fvpnq: a quantum client" "$a" row_quantum

    server "$b" /sbin/init
    docker exec "$b" sh -c 'printf "[Token]\n# Name = test\n# Kind = all\n# Hash = %s\n# Made = 1800000000\n" "$(printf %s wgr_contract-test-token-not-a-secret | sha256sum | cut -c1-64)" >/etc/wgrest/wgrest.conf; chmod 600 /etc/wgrest/wgrest.conf; systemctl daemon-reload; systemctl start wgrest; for i in $(seq 50); do curl -skf -m 2 https://127.0.0.1/healthz && exit 0; sleep 0.3; done; exit 1'
    first=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$a")
    if inside "$a" office >"$work/office" && docker exec -i "$b" sh -c 'mkdir -p /root/state && sed -n "/^\[Interface\]/,\$p" >/root/state/office.conf' <"$work/office" &&
        inside "$b" other_server "$first" >>"$LOG"; then
        row 5 "fvpnq: two servers" "$a" row_linked
    else
        echo "FAIL 5 fvpnq: two servers: the second server did not take the file"
        failed=1
    fi
    docker rm -f "$b" >/dev/null
    row 5 "fvpnq: a removed device" "$a" row_remove
fi

if inside "$a" row_pair >/dev/null; then
    if [ -n "${WGREST_FV_CLAIM:-}" ] && [ -f "${WGREST_FV_APP:-}/machine.key" ]; then
        # shellcheck source=forestvpn/apps.sh
        . "$ROOT/tests/lab/forestvpn/apps.sh"
    else
        echo "waits: 6 used from the ForestVPN app: a test account to link this server to (WGREST_FV_CLAIM) and a device of it (WGREST_FV_APP); without them checked: apps refused as link_needed, a pairing code is given and given up"
    fi
else
    echo "FAIL 6 pairing without an account: $(inside "$a" row_pair | tail -n1)"
    failed=1
fi

if [ -n "${WGREST_FV_IDENTITY:-}" ]; then
    (umask 077 && docker cp -q "$a:/var/lib/wgrest/fvpn" "$work/identity") &&
        rm -rf "$WGREST_FV_IDENTITY" && mv "$work/identity" "$WGREST_FV_IDENTITY"
fi
row 7 "clean-up" "$a" row_clean
exit "$failed"
