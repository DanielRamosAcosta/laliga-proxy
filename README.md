# laliga-proxy

> A conditional forward proxy that reroutes your traffic through a VPN **only while LaLiga is blocking Cloudflare IPs**, and goes straight the rest of the time.

During football broadcasts, Spanish ISPs block ranges of Cloudflare IPs to fight
piracy. The collateral damage is huge: perfectly legitimate services that happen
to sit behind Cloudflare (metadata APIs, indexers, container registries, random
websites…) become unreachable from Spain for a few hours.

If you run self-hosted apps (Sonarr, Radarr, Prowlarr, …), the usual workaround
is to point each app at a VPN proxy — but then **all** your traffic goes through
the VPN, which is slower, rate-limited and sometimes IP-banned by the very
services you want to reach.

`laliga-proxy` fixes that. Your apps point at it **once** and never change their
settings again:

```
             ┌──────────────── no block ───────────────►  direct to target
app ──proxy──┤
             └──────────────── block active ───────────►  upstream proxy (VPN)
```

* **No block?** Transparent passthrough — a plain TCP relay, negligible overhead.
* **Block active?** It chains to an upstream HTTP proxy (e.g. [gluetun](https://github.com/qdm12/gluetun)) so the request egresses through the VPN.

It decides which mode to use by watching [hayahora.futbol](https://hayahora.futbol/),
a community project that monitors the blocked Cloudflare IPs in real time.

## How detection works

hayahora.futbol doesn't know whether a match is on — it continuously probes a set
of Cloudflare IPs per ISP and records when they get blocked (`state: true`) and
unblocked (`state: false`). A block manifests as a large fraction of those IPs
being blocked.

`laliga-proxy` polls `https://hayahora.futbol/estado/data.json`, keeps only the
entries selected by the ISP / IP filters, computes the fraction of them whose
latest state is *blocked*, and compares it to a threshold.

Filtering matters: hayahora monitors thousands of IPs for every ISP, and during a
match only a small share of them (~10 %) gets blocked. Restrict the population to
the ISP you egress through and the ranges hosting the services you proxy, e.g.
`LALIGA_PROXY_HAYAHORA_ISPS=Vodafone` and
`LALIGA_PROXY_HAYAHORA_NETWORKS=188.114.96.0/23`. If no entry matches the filter,
the reading is always *clear* and a `filter_empty` warning is logged. To avoid flapping, the decision is debounced with **asymmetric
hysteresis**:

* switch **to the VPN quickly** (default: a single positive reading) — being late
  here means failed requests;
* switch **back to direct conservatively** (default: 3 consecutive clear
  readings) — being late here is harmless, the VPN path still works.

## How routing works

Each connection is routed **per destination**. The proxy reads the request
(`CONNECT host:port` or an absolute-form `GET http://…`), resolves the host and
sends it via the upstream only when **a block is active and at least one of the
host's addresses falls into `LALIGA_PROXY_HAYAHORA_NETWORKS`**. Everything else
goes direct, even during a match. With no networks configured, every destination
counts as affected (block active → everything via the upstream).

"At least one address" is deliberate: a direct dial walks the address list, so if
any of them sits in a blocked range the connection could land on it.

**Fallback:** when a direct destination fails to resolve, or the TCP connect is
refused or times out (`LALIGA_PROXY_DIRECT_CONNECT_TIMEOUT`), the connection is
transparently retried via the upstream — nothing has been sent to the client yet.
This covers blocked ranges you didn't list and blocks that start before the
detector notices them. It can't help once the connection is established: a reset
during the TLS handshake (SNI-based filtering) reaches the client as is.

**Circuit breaker:** paying that timeout on every new connection would be
wasteful, so the IPs that failed are remembered for `LALIGA_PROXY_FALLBACK_TTL`
(5 minutes by default). While an IP's circuit is open, any destination resolving
to it goes straight to the upstream — keyed by IP, since on Cloudflare many hosts
share addresses. When the TTL expires the next connection tries direct again: a
failure re-opens the circuit for another TTL, a success forgets the IP. Only a
dial where *every* address failed opens circuits, so an unreachable IPv6 followed
by a working IPv4 opens nothing. DNS failures and TLS resets are not remembered.

A connection keeps whichever route it was assigned when it was accepted. Apps
like the *arr suite open many short-lived connections, so a state change is
picked up almost immediately.

## Quick start

### Docker

```sh
docker run -d --name laliga-proxy \
  -p 8888:8888 -p 9090:9090 \
  -e LALIGA_PROXY_UPSTREAM=gluetun:8888 \
  ghcr.io/danielramosacosta/laliga-proxy:latest
```

Then set the HTTP proxy of each app to `http://<host>:8888`.

Images are published for `linux/amd64` and `linux/arm64` (works on a Raspberry Pi).

### Try it locally

```sh
# Always passthrough (no VPN), useful to sanity-check the proxy:
LALIGA_PROXY_DETECTOR=static-direct cargo run

# In another terminal:
curl -x http://127.0.0.1:8888 https://api.themoviedb.org/3/configuration
curl http://127.0.0.1:9090/status | jq
```

## Configuration

Everything is configured through environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `LALIGA_PROXY_LISTEN` | `0.0.0.0:8888` | Address the forward proxy listens on. |
| `LALIGA_PROXY_HEALTH_LISTEN` | `0.0.0.0:9090` | Address of the health/status endpoint. |
| `LALIGA_PROXY_UPSTREAM` | `gluetun.system.svc.cluster.local:8888` | Upstream HTTP proxy used while a block is active. |
| `LALIGA_PROXY_DETECTOR` | `hayahora-json` | `hayahora-json`, `static-direct` or `static-blocked`. |
| `LALIGA_PROXY_HAYAHORA_URL` | `https://hayahora.futbol/estado/data.json` | Signal source for the `hayahora-json` detector. |
| `LALIGA_PROXY_HAYAHORA_ISPS` | _(empty = all)_ | Comma-separated ISP names to consider (case-insensitive), e.g. `Vodafone`. |
| `LALIGA_PROXY_HAYAHORA_NETWORKS` | _(empty = all)_ | Comma-separated IPs or CIDRs (IPv4/IPv6), e.g. `188.114.96.0/23`. Selects the hayahora entries to consider **and** the destinations routed via the upstream during a block. |
| `LALIGA_PROXY_POLL_INTERVAL` | `30` | Seconds between polls. |
| `LALIGA_PROXY_BLOCK_THRESHOLD` | `0.5` | Fraction of the filtered IPs blocked (`0.0`–`1.0`) to consider a block active. |
| `LALIGA_PROXY_BLOCK_CONFIRM` | `1` | Consecutive positive readings required to switch to the VPN. |
| `LALIGA_PROXY_UNBLOCK_CONFIRM` | `3` | Consecutive clear readings required to switch back to direct. |
| `LALIGA_PROXY_DIRECT_CONNECT_TIMEOUT` | `5` | Seconds allowed to resolve, and then to connect to, a direct destination before falling back to the upstream. |
| `LALIGA_PROXY_FALLBACK_TTL` | `300` | Seconds an IP that failed a direct dial is routed via the upstream (circuit breaker). `0` disables it. |
| `LALIGA_PROXY_FAIL_MODE` | `keep` | What to assume if the signal is unreachable: `keep`, `direct` or `blocked`. |
| `LALIGA_PROXY_LOG_FORMAT` | `json` | `json` (structured, for Loki/ELK) or `pretty` (human readable). |
| `LALIGA_PROXY_LOG_LEVEL` | `info` | Log filter, e.g. `info` or `laliga_proxy=debug`. Falls back to `RUST_LOG`. |

## Endpoints

The health server (`:9090`) speaks plain HTTP:

* `GET /healthz` (`/livez`, `/readyz`) → `200 {"status":"ok"}` — for Kubernetes probes.
* `GET /status` → current routing state, counters and last poll result:

```json
{
  "blocked": false,
  "route": "direct",
  "total_connections": 128,
  "direct_connections": 128,
  "upstream_connections": 0,
  "fallback_connections": 0,
  "open_circuits": [],
  "poll": {
    "last_poll_ok": true,
    "last_blocked_ratio": 0.02,
    "last_update": "2026-11-03 19:28:05Z",
    "last_error": null
  }
}
```

`fallback_connections` counts the connections assigned `direct` that failed and
were retried via the upstream (they are included in `upstream_connections`).
`open_circuits` lists the IPs currently remembered by the circuit breaker, e.g.
`[{"ip": "104.21.76.112", "expires_in_secs": 287}]`.

* `GET /v1/route?host=<hostname>[&port=443]` → how the proxy would route a
  connection to that destination **right now**. Clients that can reach some hosts
  on their own (e.g. over HTTP/3) use it to decide whether to go direct or
  through this proxy without failing first.

```sh
curl -i 'http://<host>:9090/v1/route?host=dontorrent.bargains'
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: max-age=30
```

```json
{
  "host": "dontorrent.bargains",
  "port": 443,
  "addresses": ["188.114.96.5", "188.114.97.5", "2a06:98c1:3121::5", "2a06:98c1:3120::5"],
  "route": "upstream",
  "blocked": true,
  "matched_network": "188.114.96.0/23",
  "updated_at": "2026-12-13T13:25:49Z"
}
```

| Field | Meaning |
| --- | --- |
| `addresses` | What the proxy's own resolver returns for `host` (the same lookup used when routing). |
| `route` | `direct` or `upstream`: the decision the proxy makes for a new connection, computed by the same function. A `direct` connection may still fall back to the upstream if it fails to connect. |
| `blocked` | A block is active **and** at least one address is in a configured network (or no networks are configured), **or** one of the addresses has an open circuit (a recent direct dial failed), whatever hayahora says. |
| `matched_network` | The configured network containing one of the addresses, or `null`. Reported even without an active block. `blocked: true` with `matched_network: null` means the block was observed by the circuit breaker, not reported. |
| `updated_at` | ISO 8601 UTC timestamp of the hayahora data behind the decision, from the last **successful** poll. If later polls fail, the answer is still served with the current decision and this keeps the old timestamp, so clients can spot stale data. `null` in static modes or before the first poll. |

The port is echoed back but doesn't affect the decision (networks match IPs
only). `Cache-Control: max-age` equals `LALIGA_PROXY_POLL_INTERVAL` (300 in static
modes): the answer can't change faster than that.

Errors are JSON `{"error": …, "detail": …}`:

* `400` (`bad_request`): `host` is missing or isn't a bare hostname or IP literal
  (no schemes, ports, paths or junk such as `1.2.3.400`), or `port` is invalid.
* `502` (`dns`): the host can't be resolved (or resolution takes longer than 2 s).

## Logging

Logs are structured JSON by default, one event per line, with a stable `event`
field for easy querying. Useful events: `startup`, `state_change`, `poll_ok`,
`poll_error`, `route`, `fallback`, `circuit_open`, `circuit_closed`, `upstream_connect_error`. Example (pretty-printed):

```json
{"timestamp":"...","level":"INFO","event":"state_change","blocked":true,"route":"upstream","blocked_ratio":0.78,"message":"¡hay futbol! routing via upstream (gluetun)"}
```

In Loki you can, for instance, alert on `event="state_change"` or graph
`blocked_ratio` over time.

## Notes & limitations

* Primarily an HTTPS `CONNECT` tunnel proxy (the common case). Plain-HTTP
  absolute-form requests are forwarded too, one origin per connection.
* While a block is active the client stream is relayed verbatim to the upstream
  proxy, so whatever auth/behaviour the upstream supports is preserved.
* The upstream must be an **HTTP** proxy (gluetun's `HTTPPROXY=on`, Squid,
  tinyproxy, …), not SOCKS.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test            # unit tests + an end-to-end test that spawns the binary
```

## License

[MIT](./LICENSE)
