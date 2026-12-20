# API Layer Design

**Goal:** Add an API layer to ipv6-slaac-logger that enables ingestion into LibreNMS, NetBox, and
Nautobot; Prometheus-based monitoring and alerting; and Grafana display — without breaking the
existing collector architecture or adding mandatory runtime dependencies.

---

## Use cases

| Consumer | Mode | What it needs |
|---|---|---|
| LibreNMS | Pull (Prometheus scrape) | Operational counters: active bindings, nd/arp sightings, event rates, conflicts |
| NetBox / Nautobot (DNS-aware) | Push (webhook) | Real-time notification on `reg.add`, `reg.change`, `reg.expire`, `reg.silent` to trigger PTR create/delete |
| NetBox / Nautobot (IPAM-only) | Pull (REST poll) | Current binding snapshot: addr, mac, host, link, vlan, timestamps |
| Monitoring / alerting | Pull (Prometheus) | Counter thresholds → Alertmanager rules |
| Grafana display | Pull (REST) | Binding, sighting, event query by addr/mac/duid with time range |

Operator choice of push vs pull per destination is a first-class config concern. A site with no DNS
automation uses pull only. A site managing PTR records through Nautobot uses push (or both).

---

## Architecture

Three independent components added to the collector binary; all are off by default.

### 1. Prometheus metrics endpoint

A single HTTP handler at a configurable address. No authentication required when bound to loopback
(the default). Exposes the stats map as Prometheus text format, plus two gauges derived by querying
the store on each scrape: `active_bindings` and `live_sightings`.

**Live stats:** `run.go` constructs a `func() map[string]uint64` closure over `reg`, `tracker`,
`ramon`, and the per-sniffer slice, identical to the existing stats-event assembly. This closure is
passed into the metrics server at startup; no structural changes to the components are needed.

Port default: `127.0.0.1:9686` (matches RFC 9686, the registration protocol).

No new dependencies: the Prometheus text format is trivial to emit by hand (20 lines); `client_golang`
is not needed.

### 2. REST query API

An authenticated HTTP server reusing the existing `query.go` logic. All reads open a second
`store.OpenReadOnly` connection; this is safe alongside the collector's write connection under
SQLite WAL mode. The DB path (`filepath.Join(cfg.StateDir, "slaac-logger.db")`) is computed once in
`run.go` and passed to the API server as a string field — it does not reopen on every request.

**Authentication:** `Authorization: Bearer <token>` header; 401 with `WWW-Authenticate: Bearer` on
failure. Token is a plain string set in config. Optional TLS: same `tls_cert`/`tls_key` pattern as
the syslog TLS output. Warn on startup if the bind address is non-loopback and TLS is not configured.

Default bind: `127.0.0.1:8686` (off unless `[api]` block is present in config).

**Endpoints:**

```
GET /v1/bindings                 all current bindings  (new AllBindings store method)
GET /v1/bindings?addr=…          one binding by address
GET /v1/bindings?mac=…           bindings for a MAC
GET /v1/bindings?duid=…          bindings for a DUID
GET /v1/sightings                all live sightings, ND + ARP  (existing Sightings(ctx,false))
GET /v1/sightings?addr=…
GET /v1/sightings?mac=…
GET /v1/events?addr=…&from=…&to=…
GET /v1/events?mac=…&from=…&to=…
GET /v1/events?duid=…&from=…&to=…
GET /v1/events?limit=N           most recent N events, no field filter (default 100, max 1000)
GET /v1/hosts?addr=…             hosts view (binding + sighting correlation)
GET /v1/hosts?mac=…
GET /v1/status                   counters + uptime
```

**Unfiltered `/v1/events`:** returns the most recent N events ordered by descending timestamp.
`addr`/`mac`/`duid` filters and time-range filters each require the other and are validated before
the query; a bad address or unparseable time returns 400.

**`/v1/status` uptime:** `startTime = time.Now()` recorded in `run()` and passed to the status
handler; elapsed duration emitted alongside the counters snapshot.

All responses are JSON. Bindings and sightings use the existing `store.Binding` / `store.Sighting`
structs (already JSON-tagged). Events use the existing `event.Event` JSON.

For NetBox/Nautobot pull, a Nautobot Job or custom script calls `GET /v1/bindings` and upserts IP
Address records. No slaac-logger code is needed for the script side — it is an operator artefact.

### 3. Outbound webhooks

Event-driven push. When the recorder commits events, it also enqueues them onto a buffered channel.
One goroutine per `[[webhook]]` block drains the channel and POSTs each matching event as JSON to the
configured URL, with retries.

**Enqueue point:** `Recorder` gains an optional `Notify []chan<- event.Event` field (nil-safe,
mirrors the existing `Fallback []logger.Sink` pattern). After a successful `store.Commit`, each
event is sent non-blocking to every notify channel. One goroutine per `[[webhook]]` block drains
its channel and delivers. The registration path never blocks waiting for a webhook target.

**Payload:** the standard `event.Event` JSON (identical to the syslog CEE body) in the HTTP body,
`Content-Type: application/json`. No new schema.

NetBox/Nautobot webhook receivers pattern-match on the `event` field:
- `reg.add` → create IP Address record + PTR
- `reg.change` → update (new MAC, new host)
- `reg.expire` / `reg.silent` → mark inactive / delete PTR

**Authentication header:** configurable per block via `auth_header` (default `Token`), so the
outgoing header is `Authorization: Token <token>` — matching Nautobot/NetBox convention — while
other targets can set `auth_header = "Bearer"`. The REST API's inbound auth uses `Bearer`
throughout; these are independent.

**Retry:** exponential backoff, configurable max attempts (default 3). Failed events after all retries
are logged and discarded (no persistent queue — the store is the durable record).

**Overflow:** the channel is bounded (configurable depth, default 1000). If the target is unreachable
long enough for the channel to fill, new events are logged and dropped rather than blocking the
registration path.

---

## Configuration

```toml
# Prometheus metrics (optional; omit to disable)
[metrics]
addr = "127.0.0.1:9686"   # bind address

# REST API (optional; omit to disable)
[api]
addr     = "127.0.0.1:8686"
token    = "change-me"
# tls_cert = "/etc/slaac-logger/api.crt"
# tls_key  = "/etc/slaac-logger/api.key"

# Webhook destinations (zero or more; push model)
[[webhook]]
url         = "https://nautobot.example.net/api/extras/webhooks/receive/"
events      = ["reg.add", "reg.change", "reg.expire", "reg.silent"]
token       = "nautobot-api-token"
auth_header = "Token"      # Nautobot/NetBox convention; use "Bearer" for other targets
# timeout     = "10s"
# retry_max   = 3
# queue_depth = 1000
```

Multiple `[[webhook]]` blocks are supported: different destinations, different event filters. A site
with no DNS automation simply omits all `[[webhook]]` blocks and uses only the REST API for pull.

---

## Grafana integration

The REST API serves as the backend for the [Grafana JSON Datasource plugin](https://grafana.com/grafana/plugins/simpod-json-datasource/).
Grafana queries `/v1/bindings?mac=…` or `/v1/events?from=…&to=…` and renders tables and time-series.
Auth: Grafana's datasource credential store passes the `Authorization: Bearer` header.

No embedded UI code needed. Operators configure Grafana dashboards as desired.

---

## Security

- Metrics endpoint: loopback-only by default; no auth needed at that scope.
- REST API: bearer token; encourage TLS when exposed beyond loopback; warn on startup if bound to
  non-loopback without TLS.
- Webhooks: outbound only; operator configures the target's auth token. Webhook payloads contain the
  same data as syslog events (MAC, addr, host); treat the target URL with the same confidentiality
  as the syslog destination.
- Fix the relay `PeerAddr` rate-limit bypass (security scan Finding 1) before exposing the REST
  API beyond loopback — the API surface makes the registration path easier to probe.
- Add `AllBindings(ctx context.Context) ([]Binding, error)` to the store for the unfiltered
  `/v1/bindings` endpoint.

---

## Non-goals

- No NetBox/Nautobot client code in this repo — the integration script is an operator artefact.
- No persistent webhook queue — the store is the durable record; a restarted collector resumes from
  the current event stream.
- No SNMP MIB — Prometheus covers the monitoring use case without it.
- No push to LibreNMS — Prometheus scrape covers it.
- No embedded web UI — Grafana with JSON Datasource covers it.
