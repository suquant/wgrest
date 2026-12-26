#!/usr/bin/env bash
# Both engines and the netlink calls against a real kernel with a stock phone, and the figures
# for 1,000 devices.

# Built here, where there is a network to fetch from. The figures are a release build's, which
# is not measured for coverage.
figures() (
    for name in $(compgen -e | grep -E 'LLVM|RUSTFLAGS|RUSTC_'); do unset "$name"; done
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$(dirname "$0")/../../target}/figures" \
        cargo test --locked --offline --release --manifest-path "$(dirname "$0")/../../Cargo.toml" \
        -p wgrest-host --lib "$@"
)
if [ -z "${WGREST_ISOLATED:-}" ]; then
    cargo fetch --locked -q --manifest-path "$(dirname "$0")/../../Cargo.toml"
    figures --no-run
    cargo test --locked --manifest-path "$(dirname "$0")/../../Cargo.toml" -p wgrest-host --lib --no-run
fi

. "$(dirname "$0")/lib.sh"

netns phone
link wire phone
ip addr add 10.200.0.1/24 dev wire
ip -n phone addr add 10.200.0.2/24 dev p0

SERVER_KEY=$(wg genkey)
phone_key=$(wg genkey)
PHONE_PUBLIC=$(wg pubkey <<<"$phone_key")
export SERVER_KEY PHONE_PUBLIC
# A stock client, which only ever dials.
cat >"$T/phone.conf" <<CONF
[Interface]
PrivateKey = $phone_key
Address = 10.86.12.2/32

[Peer]
PublicKey = $(wg pubkey <<<"$SERVER_KEY")
AllowedIPs = 10.86.12.1/32
Endpoint = 10.200.0.1:51820
CONF
wg_client phone "$T/phone.conf"
ip -n phone route add 10.86.12.1/32 dev wg1

cargo test --locked --offline --manifest-path "$ROOT/Cargo.toml" -p wgrest-host --lib -- \
    --ignored --test-threads=1 kernel_
figures -- --ignored --test-threads=1 --nocapture budget_
echo PASS
