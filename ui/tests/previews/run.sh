#!/usr/bin/env bash
# Makes every picture in docs/img/ again, from the built page against tests/fake-api.ts.
# Needs Linux, Node, and root once if a package is missing. Arguments go to charts.ts.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=../docs/img
for pair in optipng:optipng img2webp:webp /usr/share/fonts/truetype/inter/InterVariable.ttf:fonts-inter; do
    command -v "${pair%:*}" >/dev/null || [ -e "${pair%:*}" ] || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pair#*:}" >/dev/null
done

export NEXT_TELEMETRY_DISABLED=1 PORT="${PREVIEW_PORT:-8791}" TZ=UTC
npm ci --no-audit --no-fund >/dev/null
npm run types >/dev/null
npm run build >/dev/null
npx playwright install chromium >/dev/null

tmp=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server" 2>/dev/null || true; rm -rf "$tmp"' EXIT
node --experimental-strip-types tests/fake-api.ts &
server=$!
timeout 30 bash -c "until curl -so /dev/null http://127.0.0.1:$PORT/login/; do sleep 0.2; done"
kill -0 "$server"

mkdir -p "$out"
rm -f "$out"/*.png "$out"/*.webp "$out"/*.svg
FONTCONFIG_FILE="$PWD/tests/previews/fonts.conf" timeout 600 node --experimental-strip-types tests/previews/shoot.ts "$out" "$tmp"

# The film is lossless as long as it fits; flat pages compress well. Three rounds, then it rests.
for scheme in light dark; do
    # shellcheck disable=SC2046 # one argument per word, and the paths have no spaces
    img2webp -loop 3 -lossless -q 100 -m 6 $(cat "$tmp/$scheme.list") -o "$out/first-device-$scheme.webp" >/dev/null
done
optipng -quiet -o4 -strip all "$out"/*.png

# Until every figure is measured the charts are drafts, and say so. charts.ts alone refuses.
if [ $# -eq 0 ] && grep -qE '^\|.*\| (waits|failed)|they are not final' ../docs/benchmarks.md; then
    set -- --draft
fi
node --experimental-strip-types tests/previews/charts.ts "$@"

limit() { [ "$(stat -c %s "$1")" -le "$2" ] || { echo "$1: $(stat -c %s "$1") bytes, over $2" >&2; exit 1; }; }
for f in "$out"/hero-*.png; do limit "$f" 400000; done
for f in "$out"/first-device-*.webp; do limit "$f" 450000; done
for f in "$out"/first-device-still*.png; do limit "$f" 200000; done
for f in "$out"/check-*.png; do limit "$f" 120000; done
for f in "$out"/*.svg; do limit "$f" 8000; done
limit "$out/social.png" 300000
all=$(cat "$out"/* | wc -c)
[ "$all" -le 3000000 ] || { echo "docs/img: $all bytes, over 3000000" >&2; exit 1; }
(cd "$out" && sha256sum -- * && stat -c '%s %n' -- * && echo "$all bytes in all")
