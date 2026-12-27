#!/bin/sh
# Makes the folders of a new volume, then becomes wgrest with the given words; the keeper is
# followed by `wgrest init`.
set -eu
mkdir -p /data/wireguard /data/wgrest /data/lib
chmod 0700 /data/wireguard /data/wgrest
if [ "${1:-}" = keep ]; then
    # It waits for the keeper and makes the first network. Not once an admin has a password of
    # their own, that is one that is not preset: a network removed since then would come back.
    # For preset ones only WGREST_PASSWORD asks for it again: it renews theirs.
    passwords=$(grep -cs '^# Password = ' /data/wgrest/wgrest.conf || true)
    preset=$(grep -cs '^# Setup = preset ' /data/wgrest/wgrest.conf || true)
    if [ "$passwords" = "$preset" ] && { [ "${passwords:-0}" = 0 ] || [ -n "${WGREST_PASSWORD:-}" ]; }; then
        /usr/local/bin/wgrest init &
    fi
    # The keeper and the page do not have it.
    unset WGREST_PASSWORD
fi
exec /usr/local/bin/wgrest "$@"
