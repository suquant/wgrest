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
