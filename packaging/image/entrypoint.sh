#!/bin/sh
# Makes the folders of a new volume, then becomes wgrest with the given words; the keeper is
# followed by `wgrest init`.
set -eu
mkdir -p /data/wireguard /data/wgrest /data/lib
chmod 0700 /data/wireguard /data/wgrest
if [ "${1:-}" = keep ]; then
    # It waits for the keeper and makes the first network. Not once an admin has a password: a
    # network removed since then would come back.
    grep -qs '^# Password = ' /data/wgrest/wgrest.conf || /usr/local/bin/wgrest init &
fi
exec /usr/local/bin/wgrest "$@"
