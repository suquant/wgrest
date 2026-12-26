#!/usr/bin/env bash
# Makes the three keys of the releases, once: the present and the next key that sign the list, and
# the one for the index that apk reads.
#
#     bash packaging/release/keys.sh ~/wgrest-keys
#
# Each key asks for a passphrase of its own, twice, and once more for its public half. The private
# halves stay in that folder, which must lie outside every clone; the public ones go to
# packaging/release/, to be committed. After a mistyped passphrase run it again: it goes on where it
# stopped, and never writes over a key.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
stop() { echo "keys.sh: $*" >&2; exit 1; }
[ $# = 1 ] || stop "name the folder for the private keys, outside of this clone"

for openssl in "${OPENSSL:-}" openssl /opt/homebrew/bin/openssl /usr/local/opt/openssl@3/bin/openssl ''; do
    [ -z "$openssl" ] || ! "$openssl" version 2>/dev/null | grep '^OpenSSL [3-9]' >/dev/null || break
done
[ -n "$openssl" ] || stop "needs OpenSSL 3 (macOS: brew install openssl)"

umask 077
mkdir -p "$1"
folder=$(cd "$1" && pwd -P)
! git -C "$folder" rev-parse --show-toplevel >/dev/null 2>&1 || stop "$folder lies in a clone; a private key never does"
for name in present next feed; do
    case $name in
    present) echo "1 of 3: the key that signs the releases" ;;
    next) echo "2 of 3: its successor, for the day when the first one is lost" ;;
    feed) echo "3 of 3: the key for the package index of OpenWrt 25.12" ;;
    esac
    kind=(-algorithm ed25519)
    [ $name != feed ] || kind=(-algorithm EC -pkeyopt ec_paramgen_curve:prime256v1)
    key=$folder/wgrest-$name.key
    if [ ! -s "$key" ]; then
        "$openssl" genpkey "${kind[@]}" -aes-256-cbc -out "$key.new"
        mv "$key.new" "$key"
    fi
    if [ ! -s "$folder/$name.pub" ]; then
        echo "The same passphrase again, to take the public half out:"
        "$openssl" pkey -in "$key" -pubout -out "$folder/$name.pub.new"
        mv "$folder/$name.pub.new" "$folder/$name.pub"
    fi
done
# All three or none.
for name in present next feed; do
    cp "$folder/$name.pub" "$here/$name.pub"
    chmod 644 "$here/$name.pub"
done
cat <<END

Done. The private keys are in $folder
Copy that folder to a second place, offline, and keep the passphrases apart from it.
The public halves are in packaging/release/: commit present.pub, next.pub and feed.pub.
END
