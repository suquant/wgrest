#!/usr/bin/env bash
# The page in a real browser against the real program: `wgrest keep` and `web` on a real kernel,
# a stock `wg-quick` as the device, and a second machine as the internet. Needs Linux and root,
# Node, wireguard-tools, nft and Playwright's Chromium (`npx playwright install --with-deps`).
# Words after the name go to Playwright.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}
(cd "$root/ui" && npm ci --no-audit --no-fund && npm run build && npx playwright install chromium >/dev/null)
cargo build --locked --manifest-path "$root/Cargo.toml" -p wgrest
# As a router has it: no TLS, plain HTTP. The build of the file above is kept beside it.
CARGO_TARGET_DIR="$target/plain" cargo build --locked --manifest-path "$root/Cargo.toml" -p wgrest --no-default-features
status=0
# One machine each: a width and a scheme, then plain HTTP at both widths.
for world in "full 375 dark" "full 1280 light" "plain 375 light" "plain 1280 light"; do
    read -r kind width scheme <<<"$world"
    bin=$target/debug/wgrest
    [ "$kind" = full ] || bin=$target/plain/debug/wgrest
    echo "== $kind, $width px, $scheme"
    KIND=$kind WIDTH=$width SCHEME=$scheme WGREST_BIN=$bin timeout 900 "$root/tests/browser/world.sh" "$@" || status=1
done
exit "$status"
