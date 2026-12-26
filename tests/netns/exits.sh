#!/usr/bin/env bash
# The exits on a real Linux: the two units of ForestVPN's engine as they are shipped, with a
# probe in its place, and, in a namespace, the putting back of its firewall accepts.
set -euo pipefail

if [ -z "${WGREST_ISOLATED:-}" ]; then
    ROOT=$(cd "$(dirname "$0")/../.." && pwd)
    [ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] && [ -d /run/systemd/system ] ||
        { echo "FAIL: needs Linux with systemd and root" >&2; exit 1; }
    cd "$ROOT"
    cargo test --locked -q -p wgrest-core provider
    HOST_TESTS=$(cargo test --locked -p wgrest-host --lib --no-run --message-format=json |
        jq -r 'select(.profile.test == true and .executable != null) | .executable')
    export HOST_TESTS

    units="wgrest-exit.service wgrest-fv@.service"
    for unit in $units; do
        for dir in /etc/systemd/system /usr/lib/systemd/system /run/systemd/system; do
            [ ! -e "$dir/$unit" ] || { echo "FAIL: $dir/$unit is there already" >&2; exit 1; }
        done
    done
    # What is not there is made for the test, and taken away again.
    made=()
    for path in /etc/wireguard /etc/wgrest /var/lib/wgrest /run/wgrest /run/forestvpn /run/xtables.lock; do
        [ -e "$path" ] || made+=("$path")
    done
    secrets="/etc/wireguard/wgrest-test /etc/wgrest/wgrest-test /var/lib/wgrest/wgrest-test
        /var/lib/wgrest/web/wgrest-test /var/lib/wgrest/fvpn/wgrest-test /run/wgrest/wgrest-test /run/wgrest/fv/wgt1.conf"
    link=""
    off_the_machine() {
        systemctl stop wgrest-exit.service wgrest-fv@wgt0.service 2>/dev/null || true
        for unit in $units; do rm -f "/run/systemd/system/$unit"; done
        rm -rf /run/systemd/system/wgrest-exit.service.d /run/systemd/system/wgrest-fv@wgt0.service.d
        systemctl daemon-reload
        systemctl reset-failed wgrest-exit.service wgrest-fv@wgt0.service 2>/dev/null || true
        [ -z "$link" ] || ip link del fvpn0 2>/dev/null || true
        # shellcheck disable=SC2086
        rm -rf $secrets /etc/wgrest-probe /var/lib/wgrest/engine/wgrest-test /run/wgrest/fv/wgt0.conf /run/forestvpn/probe.*
        rmdir /var/lib/wgrest/engine /var/lib/wgrest/web /var/lib/wgrest/fvpn /run/wgrest/fv 2>/dev/null || true
        [ ${#made[@]} = 0 ] || rm -rf "${made[@]}"
    }
    trap off_the_machine EXIT

    mkdir -p /etc/wireguard /etc/wgrest /var/lib/wgrest/web /var/lib/wgrest/fvpn /var/lib/wgrest/engine/wgrest-test /run/wgrest/fv
    for file in $secrets; do echo secret >"$file"; done
    : >/run/wgrest/fv/wgt0.conf
    cp packaging/systemd/wgrest-exit.service "packaging/systemd/wgrest-fv@.service" /run/systemd/system/

    # The server's own resolver settings can be changed from outside the units, so that a
    # refusal inside them is the sandbox's work.
    ip link add fvpn0 type dummy
    link=made
    ip link set fvpn0 up
    resolvectl dns fvpn0 192.0.2.1 || { echo "FAIL: resolvectl does not work here" >&2; exit 1; }
    resolvectl revert fvpn0
    before=$(resolvectl dns | grep -v fvpn0)

    export WGREST_PROBE=/var/lib/wgrest/engine/wgrest-test/fv
    cat >"$WGREST_PROBE" <<'PROBE'
#!/usr/bin/python3
# Stands where the engine stands and says what it can open.
import os, signal, socket, subprocess, sys, time

what = sys.argv[1]
out = "/run/forestvpn/probe." + what
if what == "port":
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).bind(("127.0.0.1", int(sys.argv[2])))
    found = []
elif what == "deaf":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    found = []
else:
    found = []
    mine = "/run/wgrest/fv/wgt0.conf" if what == "run" else None
    # The identity at ForestVPN is for the exit's unit alone.
    for path in (["/var/lib/wgrest/fvpn/wgrest-test"] if mine else []) + ["/etc/wireguard/wgrest-test", "/etc/wgrest/wgrest-test", "/var/lib/wgrest/wgrest-test",
                 "/var/lib/wgrest/web/wgrest-test", "/run/wgrest/wgrest-test", "/run/wgrest/fv/wgt1.conf"]:
        try:
            open(path).read()
            found.append(path)
        except OSError:
            pass
    for path, kind in [("/run/dbus/system_bus_socket", socket.SOCK_STREAM),
                       ("/run/systemd/private", socket.SOCK_STREAM),
                       ("/run/systemd/resolve/io.systemd.Resolve", socket.SOCK_STREAM)]:
        try:
            socket.socket(socket.AF_UNIX, kind).connect(path)
            found.append(path)
        except OSError:
            pass
    if subprocess.run(["resolvectl", "dns", "fvpn0", "192.0.2.1"], capture_output=True).returncode == 0:
        found.append("resolvectl")
    for path in ["/etc/wgrest-probe", "/var/lib/wgrest/engine/wgrest-test/new"]:
        try:
            open(path, "w").close()
            found.append("wrote " + path)
        except OSError:
            pass
    # What it does need.
    needed = ["/dev/net/tun"] + ([mine] if mine else [])
    for path in needed:
        if not os.path.exists(path):
            found.append("missing " + path)
with open(out, "w") as f:
    f.write("".join(line + "\n" for line in found) + "done\n")
time.sleep(1000)
PROBE
    chmod 755 "$WGREST_PROBE"
    timeout 300 "$HOST_TESTS" --ignored --exact supervise::lab::the_shipped_units_see_only_their_own_and_never_give_up
    # Whoever may open this file can hold up every iptables of the machine.
    [[ " ${made[*]} " != *" /run/xtables.lock "* ]] || [ "$(stat -c %a /run/xtables.lock)" = 600 ] ||
        { echo "FAIL: others can open /run/xtables.lock" >&2; exit 1; }
    [ "$(resolvectl dns | grep -v fvpn0)" = "$before" ] || { echo "FAIL: the server's resolvers changed" >&2; exit 1; }
    off_the_machine
    trap - EXIT
fi

. "$(dirname "$0")/lib.sh"

timeout 120 "$HOST_TESTS" --ignored --exact forestvpn::mesh::tests::netns_accepts_are_missing_only_where_the_engine_puts_them
timeout 120 "$HOST_TESTS" --ignored --exact forestvpn::mesh::tests::netns_accepts_that_were_deleted_are_back_within_one_run_and_forwarding_stays_on
echo "exits: ok"
