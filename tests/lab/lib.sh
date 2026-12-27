# Shared by the tests that need whole machines (tests/lab/linux, tests/lab/openwrt). They run on
# the throwaway host of `just lab`, which they may change; each cleans up what it made.
# shellcheck shell=bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# COMMAND | has PATTERN, never `| grep -q`: see tests/netns/lib.sh.
has() {
    local all
    all=$(cat)
    [ -n "$all" ] && grep -q "$@" <<<"$all"
}

# unbroken FILE: every ping of it was answered. Only the last may still have been on its way when
# ping was ended, which counts that one as lost.
unbroken() {
    awk '/ icmp_seq=/ && !/DUP!/ { sub(/.* icmp_seq=/, ""); if ($1 != ++n) { print "no answer to ping " n; bad = 1; n = $1 } }
        / packets transmitted/ { sent = $1 }
        END { if (!n || sent > n + 1) { print "the last answer is to ping " n + 0 " of " sent; bad = 1 }; exit bad }' "$1"
}

[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || fail "needs Linux and root"

# wait_for SECONDS COMMAND...: until it succeeds.
wait_for() {
    local end=$((SECONDS + $1))
    shift
    until "$@"; do
        [ "$SECONDS" -lt "$end" ] || fail "not in time: $*"
        sleep 1
    done
}
