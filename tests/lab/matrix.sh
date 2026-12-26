#!/usr/bin/env bash
# The rows that need machines which really boot: servers from official cloud images, a device
# with stock WireGuard, and an "internet" beside them where the packets of the server are
# captured. Needs Linux, root, KVM, the system emulators, cloud-localds, pasta, dnsmasq, tcpdump.
#
#   tests/lab/matrix.sh             every row
#   tests/lab/matrix.sh install     the named ones
#
# One line for each row; the log of each is in the folder that the first line names.
# WGREST_TAKEOVER: a cloud-init file that makes a wg0 by hand, for the row `takeover`.
# DURATION (6h), ROUNDS (200): of the rows `idle` and `power-loop`. KEEP=1 leaves the machines.
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

HERE=$ROOT/tests/lab
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
W=$(mktemp -d /var/tmp/wgrest-matrix.XXXXXX)
LOGS=${WGREST_MATRIX_LOGS:-$HOME/wgrest-matrix-logs/$(date +%Y%m%d-%H%M%S)}
mkdir -p "$LOGS"

# shellcheck source=matrix/guests.sh
source "$HERE/matrix/guests.sh"
# shellcheck source=linux/machine.sh
source "$HERE/linux/machine.sh"
# shellcheck source=matrix/rows.sh
source "$HERE/matrix/rows.sh"
# shellcheck source=matrix/rows-more.sh
source "$HERE/matrix/rows-more.sh"

ROWS=(install reboot forwarding port uplink dead-exit upgrade power-loop clocks selinux takeover neighbours arm idle)
asked=("$@")
[ ${#asked[@]} != 0 ] || asked=("${ROWS[@]}")
for row in "${asked[@]}"; do
    [[ " ${ROWS[*]} " == *" $row "* ]] || fail "no row $row; the rows are: ${ROWS[*]}"
done

cleanup() {
    [ -n "${KEEP:-}" ] && return
    [ ! -f "$W/idle.row" ] || kill "$(cat "$W/idle.row")" 2>/dev/null || true
    net_down
    cp "$W"/*.serial "$W"/*.pcap "$W"/*.log "$LOGS/" 2>/dev/null || true
    rm -rf "$W" "$TARGET/matrix-tree"
}
trap cleanup EXIT
! ip netns list | has -E "^$NS( |$)" || fail "the namespace $NS is there: another run, or one that was killed"

echo "logs: $LOGS"
ssh_setup
release_up
net_up
make_guest dev debian13 wireguard-tools 384
up dev 600

failed=0
# line ROW SECONDS CODE: what the run says of it.
line() {
    local row=$1 took=$2 code=$3 said
    if [ "$code" = 0 ]; then
        printf 'ok      %-11s %5ss  %s\n' "$row" "$took" "$(sed -n 's/^SAID: //p' "$LOGS/$row.log" | paste -sd';' -)"
    else
        said=$(grep -E '^(FAIL|not in)|no traffic|denial|broken' "$LOGS/$row.log" | tail -n1 || true)
        printf 'FAILED  %-11s %5ss  %s\n' "$row" "$took" "${said:-$(tail -n1 "$LOGS/$row.log" | cut -c1-200)}"
        failed=$((failed + 1))
    fi | tee -a "$LOGS/result"
}

# row NAME: in a shell of its own, so that its failure ends only it.
row() {
    local name=$1 start=$SECONDS code
    set +e
    (
        set -euo pipefail
        "m_${name//-/_}"
    ) >"$LOGS/$name.log" 2>&1
    code=$?
    set -e
    line "$name" $((SECONDS - start)) "$code"
}

# The idle row has a server of its own and runs beside the others, from the start.
if [[ " ${asked[*]} " == *" idle "* ]]; then
    row idle &
    echo $! >"$W/idle.row"
fi
for name in "${asked[@]}"; do
    [ "$name" = idle ] || row "$name"
    stop_guest srv
done
if [ -f "$W/idle.row" ]; then
    wait "$(cat "$W/idle.row")"
    rm "$W/idle.row"
fi
failed=$(grep -c '^FAILED' "$LOGS/result" || true)
echo "matrix: $failed FAILED of ${#asked[@]} rows"
[ "$failed" = 0 ]
