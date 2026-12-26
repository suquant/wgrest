#!/usr/bin/env bash
# The page in a browser, against tests/fake-api.ts. Run by `just check-ui` after the build.
set -euo pipefail
cd "$(dirname "$0")/../.."
tls=$(mktemp -d)
trap 'rm -rf "$tls"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=127.0.0.1 -keyout "$tls/key.pem" -out "$tls/cert.pem" 2>/dev/null
npx playwright install chromium >/dev/null
TLS_KEY="$tls/key.pem" TLS_CERT="$tls/cert.pem" npx playwright test -c tests/e2e/playwright.config.ts --output "$tls/results" "$@"
