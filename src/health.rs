//! Tiny HTTP endpoint for Kubernetes probes, manual inspection and clients that
//! want to know ahead of time how a destination will be routed.
//!
//! * `GET /healthz` (`/livez`, `/readyz`) → `200 {"status":"ok"}`
//! * `GET /status` (or `/`) → `200` with the current routing state and counters
//! * `GET /v1/route?host=<hostname>[&port=443]` → how the proxy would route a
//!   connection to that destination right now (see [`route_endpoint`])
//!
//! Kept dependency-free on purpose — a few lines of raw HTTP are plenty.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::Config;
use crate::route::{self, Resolver, Route};
use crate::state::SharedState;

/// DNS budget for `/v1/route`: it answers a client that is about to connect,
/// so it must not hang on a slow resolver.
const ROUTE_DNS_TIMEOUT: Duration = Duration::from_secs(2);

pub async fn run(
    cfg: Arc<Config>,
    state: Arc<SharedState>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(&cfg.health_listen).await?;
    tracing::info!(event = "health_listening", addr = %cfg.health_listen, "health/status endpoint ready");

    loop {
        let (conn, _peer) = listener.accept().await?;
        let cfg = cfg.clone();
        let state = state.clone();
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let _ = serve(conn, &cfg, &state, resolver.as_ref()).await;
        });
    }
}

#[derive(Debug)]
pub(crate) struct Response {
    pub status: &'static str,
    pub body: String,
    pub cache_control: Option<String>,
}

impl Response {
    fn json(status: &'static str, body: String) -> Self {
        Self {
            status,
            body,
            cache_control: None,
        }
    }

    fn error(status: &'static str, error: &str, detail: &str) -> Self {
        Self::json(
            status,
            serde_json::json!({ "error": error, "detail": detail }).to_string(),
        )
    }
}

async fn serve(
    mut conn: TcpStream,
    cfg: &Config,
    state: &SharedState,
    resolver: &dyn Resolver,
) -> std::io::Result<()> {
    let mut buf = [0u8; 2048];
    let n = conn.read(&mut buf).await?;
    let request = String::from_utf8_lossy(&buf[..n]);
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let response = match path {
        "/healthz" | "/livez" | "/readyz" => {
            Response::json("200 OK", r#"{"status":"ok"}"#.to_string())
        }
        "/status" | "/" => {
            let snapshot = state.snapshot();
            let body = serde_json::to_string(&snapshot).unwrap_or_else(|_| "{}".to_string());
            Response::json("200 OK", body)
        }
        "/v1/route" => route_endpoint(query, cfg, state, resolver, ROUTE_DNS_TIMEOUT).await,
        _ => Response::json("404 Not Found", r#"{"error":"not found"}"#.to_string()),
    };

    let cache = response
        .cache_control
        .as_deref()
        .map(|v| format!("Cache-Control: {v}\r\n"))
        .unwrap_or_default();
    let raw = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{cache}Content-Length: {len}\r\nConnection: close\r\n\r\n{body}",
        status = response.status,
        len = response.body.len(),
        body = response.body,
    );
    conn.write_all(raw.as_bytes()).await?;
    conn.flush().await?;
    Ok(())
}

#[derive(Serialize)]
struct RouteAnswer {
    host: String,
    port: u16,
    addresses: Vec<String>,
    route: Route,
    blocked: bool,
    matched_network: Option<String>,
    updated_at: Option<String>,
}

/// `GET /v1/route?host=<hostname>[&port=443]`.
///
/// Resolves `host` with the proxy's own resolver and runs the same
/// [`route::decide`] the proxy uses for every connection. The port is echoed
/// back but doesn't change the decision (networks are matched on IP only).
pub(crate) async fn route_endpoint(
    query: &str,
    cfg: &Config,
    state: &SharedState,
    resolver: &dyn Resolver,
    dns_timeout: Duration,
) -> Response {
    let params = parse_query(query);
    let param = |key: &str| {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };

    let Some(raw_host) = param("host") else {
        return Response::error("400 Bad Request", "bad_request", "missing `host` parameter");
    };
    let host = match validate_host(raw_host) {
        Ok(host) => host,
        Err(detail) => return Response::error("400 Bad Request", "bad_request", detail),
    };
    let port = match param("port") {
        None => 443,
        Some(p) => match p.parse::<u16>() {
            Ok(p) if p != 0 => p,
            _ => {
                return Response::error(
                    "400 Bad Request",
                    "bad_request",
                    "`port` must be an integer in 1..=65535",
                )
            }
        },
    };

    let addrs = match route::resolve(resolver, &host, dns_timeout).await {
        Ok(addrs) => addrs,
        Err(e) => return Response::error("502 Bad Gateway", "dns", &e.to_string()),
    };
    let decision = route::decide_now(&addrs, cfg, state);

    let answer = RouteAnswer {
        host,
        port,
        addresses: addrs.iter().map(IpAddr::to_string).collect(),
        route: decision.route,
        blocked: decision.blocked,
        matched_network: decision.matched_network.map(|n| n.to_string()),
        updated_at: state.last_ok_update(),
    };
    Response {
        status: "200 OK",
        body: serde_json::to_string(&answer).unwrap_or_else(|_| "{}".to_string()),
        cache_control: Some(format!("max-age={}", cfg.route_max_age())),
    }
}

/// Accept a DNS hostname (RFC 1123 labels, optional trailing dot) or an IP
/// literal (`[v6]` brackets allowed). Rejects URLs, ports, paths, whitespace
/// and dotted-numeric garbage like `1.2.3.400`. Returns the normalized form.
fn validate_host(raw: &str) -> Result<String, &'static str> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = inner.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    let host = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("`host` must be a hostname of 1..=253 characters");
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !valid {
            return Err(
                "`host` must be a bare hostname (no scheme, port, path or invalid characters)",
            );
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("`host` is neither a valid IP address nor a hostname");
    }
    Ok(host)
}

/// Split a query string into decoded `(key, value)` pairs.
fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(b) => {
                        out.push(b);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{plan, Plan};
    use crate::route::tests::MockResolver;
    use crate::state::PollInfo;
    use serde_json::Value;

    const NET: &str = "188.114.96.0/23";

    fn resolver() -> MockResolver {
        MockResolver::with(&[
            ("dontorrent.bargains", &["188.114.96.5", "188.114.97.5"]),
            ("www.elitetorrent.com", &["104.21.40.10", "172.67.150.2"]),
            ("mixed.example", &["104.21.40.10", "188.114.97.9"]),
            ("v6.example", &["2606:4700::6810:1"]),
        ])
    }

    fn state(blocked: bool) -> SharedState {
        let s = SharedState::new();
        s.set_blocked(blocked);
        s.mark_poll_ok(Some("2026-12-13 13:03:39Z"));
        s
    }

    async fn query(
        q: &str,
        cfg: &Config,
        state: &SharedState,
        r: &MockResolver,
    ) -> (Response, Value) {
        let resp = route_endpoint(q, cfg, state, r, Duration::from_millis(100)).await;
        let json = serde_json::from_str(&resp.body).unwrap();
        (resp, json)
    }

    #[tokio::test]
    async fn blocked_network_with_active_block() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let (resp, v) = query("host=dontorrent.bargains", &cfg, &state(true), &resolver()).await;
        assert_eq!(resp.status, "200 OK");
        assert_eq!(
            v,
            serde_json::json!({
                "host": "dontorrent.bargains",
                "port": 443,
                "addresses": ["188.114.96.5", "188.114.97.5"],
                "route": "upstream",
                "blocked": true,
                "matched_network": "188.114.96.0/23",
                "updated_at": "2026-12-13T13:03:39Z",
            })
        );
    }

    #[tokio::test]
    async fn blocked_network_without_block() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let (_, v) = query(
            "host=dontorrent.bargains&port=8443",
            &cfg,
            &state(false),
            &resolver(),
        )
        .await;
        assert_eq!(v["route"], "direct");
        assert_eq!(v["blocked"], false);
        assert_eq!(v["port"], 8443);
        assert_eq!(v["matched_network"], "188.114.96.0/23");
    }

    #[tokio::test]
    async fn host_outside_networks_during_block_goes_direct() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let (_, v) = query("host=www.elitetorrent.com", &cfg, &state(true), &resolver()).await;
        assert_eq!(v["route"], "direct");
        assert_eq!(v["blocked"], false);
        assert_eq!(v["matched_network"], Value::Null);
    }

    #[tokio::test]
    async fn partially_matching_host_goes_upstream() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let (_, v) = query("host=mixed.example", &cfg, &state(true), &resolver()).await;
        assert_eq!(v["route"], "upstream");
        assert_eq!(v["blocked"], true);
        assert_eq!(
            v["addresses"],
            serde_json::json!(["104.21.40.10", "188.114.97.9"])
        );
    }

    #[tokio::test]
    async fn open_circuit_is_reported_as_blocked_upstream() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let s = state(false);
        s.breaker()
            .record_failure("172.67.150.2".parse().unwrap(), std::time::Instant::now());
        let (_, v) = query("host=www.elitetorrent.com", &cfg, &s, &resolver()).await;
        assert_eq!(v["route"], "upstream");
        assert_eq!(v["blocked"], true);
        assert_eq!(v["matched_network"], Value::Null);
        // Same seven fields as always.
        assert_eq!(v.as_object().unwrap().len(), 7);
    }

    #[tokio::test]
    async fn cache_control_follows_poll_interval() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let (resp, _) = query("host=dontorrent.bargains", &cfg, &state(true), &resolver()).await;
        assert_eq!(resp.cache_control.as_deref(), Some("max-age=30"));
    }

    #[tokio::test]
    async fn updated_at_is_last_ok_poll_even_after_a_failure() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let s = state(true);
        s.update_poll(PollInfo {
            last_poll_ok: false,
            last_error: Some("timeout".into()),
            ..PollInfo::default()
        });
        let (resp, v) = query("host=dontorrent.bargains", &cfg, &s, &resolver()).await;
        assert_eq!(resp.status, "200 OK");
        assert_eq!(v["route"], "upstream");
        assert_eq!(v["updated_at"], "2026-12-13T13:03:39Z");

        let fresh = SharedState::new();
        let (_, v) = query("host=dontorrent.bargains", &cfg, &fresh, &resolver()).await;
        assert_eq!(v["updated_at"], Value::Null);
    }

    #[tokio::test]
    async fn rejects_missing_or_invalid_host() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let s = state(true);
        for q in [
            "",
            "port=443",
            "host=",
            "host=https%3A%2F%2Fdontorrent.bargains",
            "host=https://dontorrent.bargains/",
            "host=dontorrent.bargains:443",
            "host=dontorrent.bargains/path",
            "host=dontorrent bargains",
            "host=-bad.example",
            "host=bad..example",
            "host=1.2.3.400",
            "host=1.2.3.4/32",
            "host=1.2.3.4%00",
            "host=dontorrent.bargains&port=0",
            "host=dontorrent.bargains&port=70000",
            "host=dontorrent.bargains&port=abc",
        ] {
            let (resp, v) = query(q, &cfg, &s, &resolver()).await;
            assert_eq!(resp.status, "400 Bad Request", "query {q:?}");
            assert_eq!(v["error"], "bad_request", "query {q:?}");
            assert!(resp.cache_control.is_none());
        }
    }

    #[tokio::test]
    async fn accepts_ip_literals_and_normalizes_hostnames() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let s = state(true);
        let (_, v) = query("host=188.114.96.5", &cfg, &s, &resolver()).await;
        assert_eq!(v["route"], "upstream");
        assert_eq!(v["addresses"], serde_json::json!(["188.114.96.5"]));
        let (_, v) = query("host=%5B2606:4700::1%5D", &cfg, &s, &resolver()).await;
        assert_eq!(v["host"], "2606:4700::1");
        let (_, v) = query("host=DonTorrent.Bargains.", &cfg, &s, &resolver()).await;
        assert_eq!(v["host"], "dontorrent.bargains");
        assert_eq!(v["route"], "upstream");
    }

    #[tokio::test]
    async fn dns_failure_is_502() {
        let cfg = Config::for_tests(NET, "127.0.0.1:1");
        let mut r = resolver();
        r.hang.push("slow.example".into());
        for host in ["nxdomain.example", "slow.example"] {
            let (resp, v) = query(&format!("host={host}"), &cfg, &state(true), &r).await;
            assert_eq!(resp.status, "502 Bad Gateway");
            assert_eq!(v["error"], "dns");
            assert!(v["detail"].as_str().is_some_and(|d| !d.is_empty()));
        }
    }

    /// The endpoint must always answer what the proxy actually does.
    #[tokio::test]
    async fn endpoint_agrees_with_proxy_routing() {
        let r = resolver();
        let hosts = [
            "dontorrent.bargains",
            "www.elitetorrent.com",
            "mixed.example",
            "v6.example",
            "188.114.97.1",
            "8.8.8.8",
        ];
        for networks in [NET, "", "104.21.0.0/16,2606:4700::/32"] {
            let cfg = Config::for_tests(networks, "127.0.0.1:1");
            for (blocked, tripped) in [(false, false), (true, false), (false, true), (true, true)] {
                let s = state(blocked);
                if tripped {
                    // A direct dial to elitetorrent's first IP failed recently.
                    s.breaker()
                        .record_failure("104.21.40.10".parse().unwrap(), std::time::Instant::now());
                }
                for host in hosts {
                    let (_, v) = query(&format!("host={host}&port=443"), &cfg, &s, &r).await;
                    let proxy = plan(host, 443, &cfg, &s, &r).await;
                    let ctx = format!(
                        "host={host} networks={networks:?} blocked={blocked} tripped={tripped}"
                    );
                    match proxy {
                        Plan::Upstream => assert_eq!(v["route"], "upstream", "{ctx}"),
                        Plan::Direct(addrs) => {
                            assert_eq!(v["route"], "direct", "{ctx}");
                            let ips: Vec<String> =
                                addrs.iter().map(|a| a.ip().to_string()).collect();
                            assert_eq!(v["addresses"], serde_json::json!(ips), "{ctx}");
                            assert!(addrs.iter().all(|a| a.port() == 443));
                        }
                        Plan::DnsFailed(e) => panic!("unexpected DNS failure for {ctx}: {e}"),
                    }
                }
            }
        }
    }

    #[test]
    fn decodes_queries() {
        assert_eq!(
            parse_query("host=a%2Eb&port=1&flag"),
            vec![
                ("host".into(), "a.b".into()),
                ("port".into(), "1".into()),
                ("flag".into(), "".into())
            ]
        );
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }
}
