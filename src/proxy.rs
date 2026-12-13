//! The forward proxy itself.
//!
//! Clients (the *arr apps) always point at this proxy. For each new connection
//! we read the request head (`CONNECT host:port` or an absolute-form request),
//! and pick a route with [`route::decide`] — the same function behind
//! `GET /v1/route`:
//!
//! * **upstream** (block active and the destination resolves into one of the
//!   configured networks — or no networks are configured) → dial the upstream
//!   HTTP proxy (gluetun) and relay the client stream verbatim, starting with
//!   the head we already read. gluetun speaks the HTTP-proxy protocol, so both
//!   `CONNECT` tunnels and absolute-form requests just work.
//! * **direct** → we act as the proxy ourselves: terminate `CONNECT` and dial
//!   the target directly, or forward an absolute-form HTTP request as origin
//!   form.
//!
//! **Fallback:** if a direct destination fails to resolve or to connect within
//! `LALIGA_PROXY_DIRECT_CONNECT_TIMEOUT`, the connection is handed to the
//! upstream instead. Nothing has been sent to the client yet at that point, so
//! the retry is transparent. This covers blocked ranges outside the configured
//! networks and blocks that start before the detector notices them.
//!
//! **Circuit breaker:** the addresses that failed are remembered for
//! `LALIGA_PROXY_FALLBACK_TTL` (see [`crate::breaker`]), so the following
//! connections to them go straight to the upstream instead of paying the
//! timeout again.
//!
//! A connection keeps whatever route it was assigned at accept time for its
//! whole lifetime; the *arr apps open many short-lived connections, so new
//! state is picked up almost immediately.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::Config;
use crate::route::{self, Resolver, Route};
use crate::state::SharedState;

const MAX_HEAD: usize = 64 * 1024;

pub async fn run(
    cfg: Arc<Config>,
    state: Arc<SharedState>,
    resolver: Arc<dyn Resolver>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(&cfg.listen).await?;
    tracing::info!(event = "listening", addr = %cfg.listen, "proxy accepting connections");

    loop {
        let (client, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(event = "accept_error", error = %e, "accept failed");
                continue;
            }
        };
        let cfg = cfg.clone();
        let state = state.clone();
        let resolver = resolver.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(client, peer, &cfg, &state, resolver.as_ref()).await {
                tracing::debug!(event = "conn_error", peer = %peer, error = %e, "connection closed with error");
            }
        });
    }
}

/// What the proxy will do with a destination, decided before dialing.
#[derive(Debug, PartialEq)]
pub(crate) enum Plan {
    Upstream,
    Direct(Vec<SocketAddr>),
    /// Resolution failed: hand it to the upstream, which resolves on its own.
    DnsFailed(String),
}

/// The routing plan for `host:port` given the current state. Shared logic with
/// `/v1/route` lives in [`route::decide`].
pub(crate) async fn plan(
    host: &str,
    port: u16,
    cfg: &Config,
    state: &SharedState,
    resolver: &dyn Resolver,
) -> Plan {
    if state.is_blocked() && cfg.networks().is_empty() {
        // decide() answers "upstream" for any address here; skip the lookup.
        return Plan::Upstream;
    }
    match route::resolve(resolver, host, cfg.direct_connect_timeout).await {
        Ok(addrs) => match route::decide_now(&addrs, cfg, state).route {
            Route::Upstream => Plan::Upstream,
            Route::Direct => Plan::Direct(
                addrs
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect(),
            ),
        },
        Err(e) => Plan::DnsFailed(e.to_string()),
    }
}

enum Kind {
    Connect,
    Absolute { path: String },
}

struct Request {
    method: String,
    kind: Kind,
    host: String,
    port: u16,
    /// Offset of the first byte after the request line.
    rest: usize,
}

fn parse_request(head: &[u8]) -> Option<Request> {
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&head[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let (kind, authority, default_port) = if method.eq_ignore_ascii_case("CONNECT") {
        (Kind::Connect, target.to_string(), 443)
    } else {
        let (authority, path) = split_absolute_uri(target)?;
        (Kind::Absolute { path }, authority, 80)
    };
    let (host, port) = route::split_host_port(&authority, default_port)?;
    Some(Request {
        method: method.to_string(),
        kind,
        host,
        port,
        rest: line_end + 2,
    })
}

async fn handle(
    mut client: TcpStream,
    peer: SocketAddr,
    cfg: &Config,
    state: &SharedState,
    resolver: &dyn Resolver,
) -> std::io::Result<()> {
    state.inc_total();
    let head = read_head(&mut client).await?;
    if head.is_empty() {
        return Ok(());
    }

    let Some(req) = parse_request(&head) else {
        if state.is_blocked() {
            // Unknown request shape: let the upstream deal with it, as always.
            return relay_upstream(&mut client, &head, peer, cfg, state).await;
        }
        state.inc_direct();
        tracing::debug!(
            event = "bad_request",
            peer = %peer,
            request_line = %String::from_utf8_lossy(head.split(|b| *b == b'\n').next().unwrap_or(&[])).trim_end(),
            "unsupported proxy request"
        );
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return Ok(());
    };

    let reason = match plan(&req.host, req.port, cfg, state, resolver).await {
        Plan::Upstream => return relay_upstream(&mut client, &head, peer, cfg, state).await,
        Plan::Direct(addrs) => match dial_direct(&addrs, cfg, state).await {
            Ok(server) => return serve_direct(client, server, &req, &head, peer, state).await,
            Err(e) => format!("connect: {e}"),
        },
        Plan::DnsFailed(e) => format!("dns: {e}"),
    };

    tracing::info!(
        event = "fallback",
        peer = %peer,
        target = %format_args!("{}:{}", req.host, req.port),
        reason = %reason,
        "direct route failed, retrying via upstream"
    );
    state.inc_fallback();
    relay_upstream(&mut client, &head, peer, cfg, state).await
}

/// Dial the addresses in order within `direct_connect_timeout` overall (like
/// `TcpStream::connect(&addrs[..])` under a timeout), feeding the breaker: a
/// success closes that IP's circuit; if every attempt fails, the circuits of
/// all the IPs actually tried are opened. A partial failure followed by a
/// success opens nothing — e.g. an unreachable IPv6 on a v4-only network.
async fn dial_direct(
    addrs: &[SocketAddr],
    cfg: &Config,
    state: &SharedState,
) -> std::io::Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + cfg.direct_connect_timeout;
    let mut tried = Vec::new();
    let mut last_err = None;
    for addr in addrs {
        tried.push(addr.ip());
        match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                if state.breaker().record_success(addr.ip()) {
                    tracing::info!(event = "circuit_closed", ip = %addr.ip(), "direct dial works again");
                }
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("timed out after {}s", cfg.direct_connect_timeout.as_secs()),
                ));
                break;
            }
        }
    }
    let now = std::time::Instant::now();
    for ip in tried {
        if state.breaker().record_failure(ip, now) {
            tracing::info!(
                event = "circuit_open",
                ip = %ip,
                ttl_secs = cfg.fallback_ttl.as_secs(),
                "direct dial failed, routing this IP via upstream for a while"
            );
        }
    }
    Err(last_err
        .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses")))
}

/// Relay the client stream to the configured upstream HTTP proxy, replaying
/// the bytes already read from the client first.
async fn relay_upstream(
    client: &mut TcpStream,
    already_read: &[u8],
    peer: SocketAddr,
    cfg: &Config,
    state: &SharedState,
) -> std::io::Result<()> {
    state.inc_upstream();
    let mut upstream = match TcpStream::connect(&cfg.upstream).await {
        Ok(stream) => stream,
        Err(e) => {
            tracing::error!(
                event = "upstream_connect_error",
                upstream = %cfg.upstream,
                peer = %peer,
                error = %e,
                "cannot reach upstream proxy"
            );
            return Err(e);
        }
    };
    tracing::debug!(
        event = "route",
        route = "upstream",
        peer = %peer,
        upstream = %cfg.upstream,
        "relaying raw proxy stream to upstream"
    );
    upstream.write_all(already_read).await?;
    tokio::io::copy_bidirectional(client, &mut upstream).await?;
    Ok(())
}

/// Act as the proxy ourselves over an already established server connection.
async fn serve_direct(
    mut client: TcpStream,
    mut server: TcpStream,
    req: &Request,
    head: &[u8],
    peer: SocketAddr,
    state: &SharedState,
) -> std::io::Result<()> {
    state.inc_direct();
    let target = format!("{}:{}", req.host, req.port);
    match &req.kind {
        Kind::Connect => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
            tracing::debug!(
                event = "route",
                route = "direct",
                method = "CONNECT",
                peer = %peer,
                target = %target,
                "tunnel established"
            );
            // Anything the client pipelined after the CONNECT head belongs to the tunnel.
            let head_end = head
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .unwrap_or(head.len());
            server.write_all(&head[head_end..]).await?;
        }
        Kind::Absolute { path } => {
            // Rewrite the request line from absolute form to origin form.
            let origin_line = format!("{} {} HTTP/1.1\r\n", req.method, path);
            server.write_all(origin_line.as_bytes()).await?;
            // Forward the remaining headers (and any body bytes already buffered).
            server.write_all(&head[req.rest..]).await?;
            tracing::debug!(
                event = "route",
                route = "direct",
                method = %req.method,
                peer = %peer,
                target = %target,
                "forwarding plain HTTP request"
            );
        }
    }
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

/// Read bytes until the end of the HTTP request head (`\r\n\r\n`). The returned
/// buffer may contain a few body bytes past the head if they arrived together.
async fn read_head(client: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > MAX_HEAD {
            return Err(invalid("request head too large"));
        }
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            // EOF before a complete head; let the caller treat it as empty.
            return Ok(buf);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

/// Split `http://host:port/path?x` into (`host:port`, `/path?x`).
fn split_absolute_uri(target: &str) -> Option<(String, String)> {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))?;
    match rest.find('/') {
        Some(idx) => Some((rest[..idx].to_string(), rest[idx..].to_string())),
        None => Some((rest.to_string(), "/".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_absolute_uri() {
        assert_eq!(
            split_absolute_uri("http://example.com/a/b?c=1"),
            Some(("example.com".to_string(), "/a/b?c=1".to_string()))
        );
        assert_eq!(
            split_absolute_uri("http://example.com:81"),
            Some(("example.com:81".to_string(), "/".to_string()))
        );
        assert_eq!(split_absolute_uri("/just/a/path"), None);
    }

    use crate::route::tests::MockResolver;

    /// Echo server; returns its address.
    async fn echo_server() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = c.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// Fake upstream proxy: answers CONNECT with a recognisable status line and
    /// then echoes. Proves the connection went through it.
    async fn fake_upstream() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                tokio::spawn(async move {
                    let head = read_head(&mut c).await.unwrap();
                    assert!(head.starts_with(b"CONNECT "));
                    c.write_all(b"HTTP/1.1 200 via-upstream\r\n\r\n")
                        .await
                        .unwrap();
                    let (mut r, mut w) = c.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// Run one CONNECT through `handle` and return the status line we got back
    /// (after checking the tunnel actually carries bytes).
    async fn connect_through(
        cfg: Config,
        blocked: bool,
        resolver: MockResolver,
        target: &str,
    ) -> String {
        let state = Arc::new(SharedState::new());
        state.set_blocked(blocked);
        connect_with(Arc::new(cfg), state, Arc::new(resolver), target).await
    }

    async fn connect_with(
        cfg: Arc<Config>,
        state: Arc<SharedState>,
        resolver: Arc<dyn Resolver>,
        target: &str,
    ) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (c, peer) = l.accept().await.unwrap();
            let _ = handle(c, peer, &cfg, &state, resolver.as_ref()).await;
        });

        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let head = read_head(&mut c).await.unwrap();
        let status = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        c.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        status
    }

    const DIRECT: &str = "HTTP/1.1 200 Connection established";
    const VIA_UPSTREAM: &str = "HTTP/1.1 200 via-upstream";

    #[tokio::test]
    async fn block_routes_only_matching_destinations_upstream() {
        let echo = echo_server().await;
        let up = fake_upstream().await.to_string();
        let r = || MockResolver::with(&[("site.test", &["127.0.0.1"])]);
        let target = format!("site.test:{}", echo.port());

        // Destination inside the blocked networks + block active -> upstream.
        let cfg = Config::for_tests("127.0.0.0/8", &up);
        assert_eq!(connect_through(cfg, true, r(), &target).await, VIA_UPSTREAM);
        // Same destination, no block -> direct.
        let cfg = Config::for_tests("127.0.0.0/8", &up);
        assert_eq!(connect_through(cfg, false, r(), &target).await, DIRECT);
        // Destination outside the networks, block active -> direct.
        let cfg = Config::for_tests("10.0.0.0/8", &up);
        assert_eq!(connect_through(cfg, true, r(), &target).await, DIRECT);
        // No networks configured + block -> everything upstream (old behaviour).
        let cfg = Config::for_tests("", &up);
        assert_eq!(connect_through(cfg, true, r(), &target).await, VIA_UPSTREAM);
    }

    #[tokio::test]
    async fn failed_direct_connect_falls_back_to_upstream() {
        let up = fake_upstream().await.to_string();
        // A port nobody listens on: connect is refused.
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let r = MockResolver::with(&[("down.test", &["127.0.0.1"])]);
        let cfg = Config::for_tests("10.0.0.0/8", &up);
        let status = connect_through(cfg, false, r, &format!("down.test:{closed}")).await;
        assert_eq!(status, VIA_UPSTREAM);
    }

    #[tokio::test]
    async fn failed_ip_is_remembered_and_skips_the_direct_dial() {
        let up = fake_upstream().await.to_string();
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cfg = Arc::new(Config::for_tests("10.0.0.0/8", &up));
        let state = Arc::new(SharedState::new());
        let resolver: Arc<dyn Resolver> = Arc::new(MockResolver::with(&[
            ("down.test", &["127.0.0.1"]),
            ("other.test", &["127.0.0.1"]),
        ]));
        let target = format!("down.test:{closed}");

        // 1st: direct dial fails -> fallback, and the circuit opens.
        let status = connect_with(cfg.clone(), state.clone(), resolver.clone(), &target).await;
        assert_eq!(status, VIA_UPSTREAM);
        assert_eq!(state.snapshot().fallback_connections, 1);
        assert_eq!(state.snapshot().open_circuits.len(), 1);

        // 2nd: planned upstream straight away, no new fallback.
        let status = connect_with(cfg.clone(), state.clone(), resolver.clone(), &target).await;
        assert_eq!(status, VIA_UPSTREAM);
        let snap = state.snapshot();
        assert_eq!(
            (snap.fallback_connections, snap.upstream_connections),
            (1, 2)
        );

        // Keyed by IP: another host on the same address is affected too.
        assert_eq!(
            plan("other.test", 443, &cfg, &state, resolver.as_ref()).await,
            Plan::Upstream
        );
    }

    #[tokio::test]
    async fn partial_failure_followed_by_success_opens_nothing() {
        let echo = echo_server().await;
        let up = fake_upstream().await.to_string();
        let cfg = Arc::new(Config::for_tests("10.0.0.0/8", &up));
        let state = Arc::new(SharedState::new());
        // Nothing listens on [::1]:<echo port>; 127.0.0.1 works.
        let resolver: Arc<dyn Resolver> =
            Arc::new(MockResolver::with(&[("dual.test", &["::1", "127.0.0.1"])]));
        let status = connect_with(
            cfg,
            state.clone(),
            resolver,
            &format!("dual.test:{}", echo.port()),
        )
        .await;
        assert_eq!(status, DIRECT);
        assert!(state.snapshot().open_circuits.is_empty());
    }

    #[tokio::test]
    async fn dns_failure_falls_back_to_upstream() {
        let up = fake_upstream().await.to_string();
        let cfg = Config::for_tests("10.0.0.0/8", &up);
        let status =
            connect_through(cfg, false, MockResolver::default(), "nxdomain.test:443").await;
        assert_eq!(status, VIA_UPSTREAM);
    }

    #[test]
    fn parses_connect_and_absolute_requests() {
        let r = parse_request(b"CONNECT example.com HTTP/1.1\r\n\r\n").unwrap();
        assert!(matches!(r.kind, Kind::Connect));
        assert_eq!((r.host.as_str(), r.port), ("example.com", 443));
        let r = parse_request(b"GET http://[::1]:81/x HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        assert_eq!((r.host.as_str(), r.port), ("::1", 81));
        assert!(matches!(r.kind, Kind::Absolute { ref path } if path == "/x"));
        assert!(parse_request(b"GET /relative HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request(b"\xff\xfe\r\n\r\n").is_none());
    }
}
