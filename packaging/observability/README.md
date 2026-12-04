# Sentinel SIEM metrics: Prometheus + Grafana

`siem-server` can expose aggregate operational metrics for Prometheus. The endpoint contains counters and
gauges only: it never exports certificate identities, endpoint host names, event messages, configuration or
database credentials.

Network radar adds `sentinel_radar_*` counters and the **Sentinel · Network radar**
dashboard. Enable `radar` in the server profile and configure the VPP local exporter
as described in [NETWORK_RADAR.md](../../docs/NETWORK_RADAR.md). Packet/byte rates
are based on IPFIX arrival, not NIC line rate; decode/storage/drop counters describe
the receiver, not hardware drops. No IP labels are exported. `listening=1` alone
does not establish traffic visibility; inspect last-record age and persistence.

## 1. Enable the exporter

Add this object to the private server JSON and run `siem-server --config … --check-config` before restarting
the service:

```json
"metrics": {
  "enabled": true,
  "listen": "127.0.0.1",
  "port": 9108
}
```

Loopback is the safe/default topology: Prometheus runs on the main Sentinel computer and scrapes
`127.0.0.1:9108`. A non-loopback address is rejected unless `"allow_remote": true` is explicit. If remote
scraping is unavoidable, restrict TCP 9108 at the host firewall to the Prometheus address; the endpoint is
plain HTTP and has no authentication, so do not publish it to the LAN or Internet indiscriminately. PostgreSQL
must remain on loopback.

Read-only checks:

```sh
curl --fail --silent http://127.0.0.1:9108/metrics | grep '^sentinel_'
ss -ltn '( sport = :9108 )'
```

## 2. Configure Prometheus

Merge the `scrape_configs` job from `prometheus-sentinel.yml` into the host Prometheus configuration and copy
`sentinel-alerts.yml` to `/etc/prometheus/sentinel-alerts.yml`. Validate and reload using the commands supplied
by the Prometheus package on the target distribution. The provided file uses the static target
`127.0.0.1:9108` and job name `sentinel-siem`, which the dashboard and alert rules expect.

## 3. Provision Grafana

Copy the files while preserving their relative purpose:

- `grafana/provisioning/datasources/sentinel-prometheus.yml` → Grafana `provisioning/datasources/`;
- `grafana/provisioning/dashboards/sentinel.yml` → Grafana `provisioning/dashboards/`;
- `grafana/dashboards/sentinel-fleet.json` → `/var/lib/grafana/dashboards/sentinel/`.

The data source expects Prometheus at `http://127.0.0.1:9090`. Change only that URL if Grafana and Prometheus
are separated. Restart/reload Grafana, then open the **Sentinel SIEM** folder and dashboard
**Sentinel SIEM — Fleet overview**.

Grafana's own HTTP listener and authentication are separate administrative decisions. For LAN access, bind it
only to the main computer's stable LAN address, use authentication, and allow its port only from the trusted
subnet. Do not expose Prometheus, the Sentinel metrics endpoint, or PostgreSQL merely to make the dashboard
reachable.

