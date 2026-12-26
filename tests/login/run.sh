#!/usr/bin/env bash
# The files of docs/monitoring, read by the checkers that read them in real use. The unit tests
# of auth, log and metrics run with the coverage floor, right after this.
set -euo pipefail
cd "$(dirname "$0")/../../docs/monitoring"

PROMETHEUS=prom/prometheus:v3.5.0
if command -v promtool >/dev/null; then
    promtool check rules alerts.yml
else
    command -v docker >/dev/null || { echo "needs promtool or docker" >&2; exit 1; }
    timeout 600 docker run --rm -i --network none --entrypoint sh "$PROMETHEUS" \
        -c 'cat >/tmp/alerts.yml && promtool check rules /tmp/alerts.yml' <alerts.yml
fi

# A board that imports unedited names no data source of the machine it was made on.
jq -e '.title and (.panels | length > 0)
    and ([.. | objects | .datasource? // empty | .uid] | unique == ["${datasource}"])
    and ([.templating.list[] | select(.name == "datasource" and .type == "datasource")] | length == 1)' \
    grafana.json >/dev/null || { echo "grafana.json: not a board that imports as it is" >&2; exit 1; }
