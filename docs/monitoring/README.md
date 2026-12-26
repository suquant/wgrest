# Monitoring

`GET /metrics` gives Prometheus text. It takes a token of kind `metrics`, which opens nothing
else. Devices are named by their ids; no name and no address is in it.

```yaml
rule_files:
  - alerts.yml
scrape_configs:
  - job_name: wgrest
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/wgrest.token
    tls_config:
      # The server's own certificate, saved to a file; it names localhost, not your address.
      # With a trusted certificate leave tls_config out.
      ca_file: /etc/prometheus/wgrest.pem
      server_name: localhost
    static_configs:
      - targets: ["vpn.example.net:443"]
```

- `alerts.yml`: the alert rules. A server that is dead cannot send its own alarm, so
  Prometheus belongs on another machine.
- `grafana.json`: a board. In Grafana choose Dashboards, New, Import, and upload the file.
