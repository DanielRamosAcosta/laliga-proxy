//! Per-destination routing decision, shared by the forward proxy (`:8888`) and
//! the `GET /v1/route` endpoint so both always agree.
//!
//! A destination goes via the upstream proxy when a block is active **and**
//! at least one of its resolved addresses falls into the configured networks
//! (`LALIGA_PROXY_HAYAHORA_NETWORKS`). With no networks configured every
//! destination is considered affected, which is the historical behaviour:
//! "block active → everything via upstream".
//!
//! Independently of hayahora, an address whose circuit is open (a recent direct
//! dial to it failed, see [`crate::breaker`]) also sends the destination via the
//! upstream, reported as `blocked`.
//!
//! "At least one address" is deliberate: a direct dial walks the address list in
//! resolver order, so if *any* of them sits in a blocked range the connection may
//! land on it. Sending the whole host through the upstream is the safe choice.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use serde::Serialize;

use crate::config::Config;
use crate::filter::Network;
use crate::state::SharedState;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    Direct,
    Upstream,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub route: Route,
    /// A block is active and this destination is affected by it, or one of its
    /// addresses has an open circuit.
    pub blocked: bool,
    /// Addresses (from `addrs`) whose circuit is open.
    pub open_circuits: Vec<IpAddr>,
    /// The configured network that contains one of the addresses (the first
    /// address, in resolver order, that matches any network). Reported even
    /// when no block is active, since it is a static property of the host.
    pub matched_network: Option<Network>,
}

/// The routing decision for a destination resolved to `addrs`, given the
/// configured networks, the hayahora block state and the addresses whose
/// circuit is open.
pub fn decide(
    addrs: &[IpAddr],
    networks: &[Network],
    block_active: bool,
    open_circuits: &[IpAddr],
) -> Decision {
    let matched_network = addrs
        .iter()
        .find_map(|ip| networks.iter().find(|net| net.contains(*ip)))
        .cloned();
    let affected = networks.is_empty() || matched_network.is_some();
    let open_circuits: Vec<IpAddr> = addrs
        .iter()
        .copied()
        .filter(|ip| open_circuits.contains(ip))
        .collect();
    let blocked = (block_active && affected) || !open_circuits.is_empty();
    Decision {
        route: if blocked {
            Route::Upstream
        } else {
            Route::Direct
        },
        blocked,
        open_circuits,
        matched_network,
    }
}

/// [`decide`] with the live inputs: what both the proxy and `/v1/route` call.
pub fn decide_now(addrs: &[IpAddr], cfg: &Config, state: &SharedState) -> Decision {
    let open = state.breaker().open_among(addrs, std::time::Instant::now());
    decide(addrs, cfg.networks(), state.is_blocked(), &open)
}

pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;

/// Hostname → addresses. Abstracted so tests can mock DNS.
pub trait Resolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a>;
}

/// The system resolver (getaddrinfo), what `TcpStream::connect("host:port")`
/// used before. IP literals are returned as-is.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            let mut addrs: Vec<IpAddr> = Vec::new();
            for sa in tokio::net::lookup_host((host, 0)).await? {
                if !addrs.contains(&sa.ip()) {
                    addrs.push(sa.ip());
                }
            }
            Ok(addrs)
        })
    }
}

/// Resolve `host` with a timeout. An empty answer is reported as an error.
pub async fn resolve(
    resolver: &dyn Resolver,
    host: &str,
    timeout: Duration,
) -> io::Result<Vec<IpAddr>> {
    match tokio::time::timeout(timeout, resolver.resolve(host)).await {
        Ok(Ok(addrs)) if addrs.is_empty() => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no addresses returned",
        )),
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("resolution timed out after {} ms", timeout.as_millis()),
        )),
    }
}

/// Split an authority (`host`, `host:port`, `[v6]`, `[v6]:port`) into a bare
/// host (brackets removed) and a port.
pub fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            // More than one colon without brackets: a bare IPv6 literal.
            Some((h, _)) if h.contains(':') => (authority, None),
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0)?,
        None => default_port,
    };
    Some((host.to_string(), port))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Mock DNS: unknown hosts fail with NotFound; `hang` never answers.
    #[derive(Default)]
    pub struct MockResolver {
        pub answers: HashMap<String, Vec<IpAddr>>,
        pub hang: Vec<String>,
    }

    impl MockResolver {
        pub fn with(entries: &[(&str, &[&str])]) -> Self {
            let mut answers = HashMap::new();
            for (host, ips) in entries {
                answers.insert(
                    host.to_string(),
                    ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                );
            }
            Self {
                answers,
                hang: Vec::new(),
            }
        }
    }

    impl Resolver for MockResolver {
        fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
            Box::pin(async move {
                if self.hang.iter().any(|h| h == host) {
                    std::future::pending::<()>().await;
                }
                if let Ok(ip) = host.parse::<IpAddr>() {
                    return Ok(vec![ip]);
                }
                self.answers.get(host).cloned().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, format!("NXDOMAIN {host}"))
                })
            })
        }
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    fn nets(list: &[&str]) -> Vec<Network> {
        list.iter().map(|n| Network::parse(n).unwrap()).collect()
    }

    #[test]
    fn blocked_network_and_active_block_goes_upstream() {
        let d = decide(
            &ips(&["188.114.96.5", "188.114.97.5"]),
            &nets(&["188.114.96.0/23"]),
            true,
            &[],
        );
        assert_eq!(d.route, Route::Upstream);
        assert!(d.blocked);
        assert_eq!(
            d.matched_network,
            Some(Network::parse("188.114.96.0/23").unwrap())
        );
    }

    #[test]
    fn blocked_network_without_block_goes_direct() {
        let d = decide(
            &ips(&["188.114.96.5"]),
            &nets(&["188.114.96.0/23"]),
            false,
            &[],
        );
        assert_eq!(d.route, Route::Direct);
        assert!(!d.blocked);
        // Still reported: it's a fact about the host, not about the block.
        assert_eq!(
            d.matched_network,
            Some(Network::parse("188.114.96.0/23").unwrap())
        );
    }

    #[test]
    fn outside_networks_goes_direct_even_during_block() {
        let d = decide(
            &ips(&["104.21.5.5", "172.67.1.1"]),
            &nets(&["188.114.96.0/23"]),
            true,
            &[],
        );
        assert_eq!(d.route, Route::Direct);
        assert!(!d.blocked);
        assert_eq!(d.matched_network, None);
    }

    #[test]
    fn any_matching_address_is_enough() {
        let d = decide(
            &ips(&["104.21.5.5", "188.114.97.5"]),
            &nets(&["10.0.0.0/8", "188.114.96.0/23"]),
            true,
            &[],
        );
        assert_eq!(d.route, Route::Upstream);
        assert_eq!(
            d.matched_network,
            Some(Network::parse("188.114.96.0/23").unwrap())
        );
    }

    #[test]
    fn no_networks_means_everything_is_affected() {
        let d = decide(&ips(&["8.8.8.8"]), &[], true, &[]);
        assert_eq!(d.route, Route::Upstream);
        assert!(d.blocked);
        assert_eq!(d.matched_network, None);
        assert_eq!(
            decide(&ips(&["8.8.8.8"]), &[], false, &[]).route,
            Route::Direct
        );
    }

    #[test]
    fn open_circuit_forces_upstream_without_a_block() {
        let d = decide(
            &ips(&["104.21.5.5", "172.67.1.1"]),
            &nets(&["188.114.96.0/23"]),
            false,
            &ips(&["172.67.1.1", "9.9.9.9"]),
        );
        assert_eq!(d.route, Route::Upstream);
        assert!(d.blocked);
        assert_eq!(d.matched_network, None);
        // Only addresses of this destination are reported.
        assert_eq!(d.open_circuits, ips(&["172.67.1.1"]));
    }

    #[test]
    fn open_circuit_of_another_host_is_ignored() {
        let d = decide(&ips(&["104.21.5.5"]), &[], false, &ips(&["9.9.9.9"]));
        assert_eq!(d.route, Route::Direct);
        assert!(!d.blocked);
    }

    #[test]
    fn splits_authorities() {
        assert_eq!(
            split_host_port("example.com", 443),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            split_host_port("example.com:8080", 443),
            Some(("example.com".into(), 8080))
        );
        assert_eq!(split_host_port("[::1]", 443), Some(("::1".into(), 443)));
        assert_eq!(split_host_port("[::1]:81", 443), Some(("::1".into(), 81)));
        assert_eq!(split_host_port("::1", 443), Some(("::1".into(), 443)));
        assert_eq!(split_host_port("example.com:0", 443), None);
        assert_eq!(split_host_port("example.com:x", 443), None);
        assert_eq!(split_host_port(":443", 443), None);
        assert_eq!(split_host_port("[::1]x", 443), None);
    }

    #[tokio::test]
    async fn resolve_times_out() {
        let mut r = MockResolver::default();
        r.hang.push("slow.example".into());
        let err = resolve(&r, "slow.example", Duration::from_millis(20))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn empty_answer_is_an_error() {
        let mut r = MockResolver::default();
        r.answers.insert("empty.example".into(), vec![]);
        assert!(resolve(&r, "empty.example", Duration::from_secs(1))
            .await
            .is_err());
    }
}
