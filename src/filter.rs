//! Selects which hayahora.futbol entries count towards the blocked ratio.
//!
//! hayahora.futbol publishes thousands of Cloudflare IPs for every Spanish ISP.
//! A given deployment only cares about the ISP it egresses through and, ideally,
//! the IP ranges that actually host the services it proxies.

use std::net::IpAddr;

use anyhow::{bail, Context, Result};

/// An IP network in CIDR notation (`188.114.96.0/23`). A bare IP is a /32 (or /128).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    addr: IpAddr,
    prefix: u8,
}

impl Network {
    pub fn parse(s: &str) -> Result<Self> {
        let (addr, prefix) = match s.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .parse()
            .with_context(|| format!("invalid IP address: {addr}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .parse::<u8>()
                .with_context(|| format!("invalid prefix length: {p}"))?,
            None => max,
        };
        if prefix > max {
            bail!("prefix length {prefix} out of range for {addr}");
        }
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                prefix_matches(u32::from(net).into(), u32::from(ip).into(), self.prefix, 32)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                prefix_matches(u128::from(net), u128::from(ip), self.prefix, 128)
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn prefix_matches(net: u128, ip: u128, prefix: u8, bits: u32) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = bits - u32::from(prefix);
    (net >> shift) == (ip >> shift)
}

/// Entries are kept when they match every non-empty criterion.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    /// ISP names, compared case-insensitively. Empty = any ISP.
    pub isps: Vec<String>,
    /// Networks the entry IP must fall into. Empty = any IP.
    pub networks: Vec<Network>,
}

impl Filter {
    pub fn parse(isps: &str, networks: &str) -> Result<Self> {
        Ok(Self {
            isps: split_list(isps).map(str::to_lowercase).collect(),
            networks: split_list(networks)
                .map(Network::parse)
                .collect::<Result<_>>()?,
        })
    }

    pub fn matches(&self, ip: Option<&str>, isp: Option<&str>) -> bool {
        let isp_ok =
            self.isps.is_empty() || isp.is_some_and(|isp| self.isps.contains(&isp.to_lowercase()));
        let ip_ok = self.networks.is_empty()
            || ip
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .is_some_and(|ip| self.networks.iter().any(|net| net.contains(ip)));
        isp_ok && ip_ok
    }
}

fn split_list(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').map(str::trim).filter(|item| !item.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_contains() {
        let net = Network::parse("188.114.96.0/23").unwrap();
        assert!(net.contains("188.114.96.5".parse().unwrap()));
        assert!(net.contains("188.114.97.255".parse().unwrap()));
        assert!(!net.contains("188.114.98.0".parse().unwrap()));
        assert!(!net.contains("2a06:98c1::1".parse().unwrap()));
    }

    #[test]
    fn displays_as_cidr() {
        assert_eq!(
            Network::parse("188.114.96.0/23").unwrap().to_string(),
            "188.114.96.0/23"
        );
        assert_eq!(Network::parse("1.2.3.4").unwrap().to_string(), "1.2.3.4/32");
        assert_eq!(
            Network::parse("2a06:98c1::/32").unwrap().to_string(),
            "2a06:98c1::/32"
        );
    }

    #[test]
    fn bare_ip_is_host_network() {
        let net = Network::parse("104.16.93.114").unwrap();
        assert!(net.contains("104.16.93.114".parse().unwrap()));
        assert!(!net.contains("104.16.93.115".parse().unwrap()));
    }

    #[test]
    fn ipv6_cidr() {
        let net = Network::parse("2a06:98c1::/32").unwrap();
        assert!(net.contains("2a06:98c1:3121::5".parse().unwrap()));
        assert!(!net.contains("2606:4700::1".parse().unwrap()));
    }

    #[test]
    fn rejects_invalid_networks() {
        assert!(Network::parse("188.114.96.0/33").is_err());
        assert!(Network::parse("not-an-ip").is_err());
        assert!(Network::parse("10.0.0.0/x").is_err());
    }

    #[test]
    fn empty_filter_matches_everything() {
        let f = Filter::parse("", " ").unwrap();
        assert!(f.matches(Some("1.2.3.4"), Some("DIGI")));
        assert!(f.matches(None, None));
    }

    #[test]
    fn isp_is_case_insensitive() {
        let f = Filter::parse("vodafone, Orange", "").unwrap();
        assert!(f.matches(Some("1.2.3.4"), Some("Vodafone")));
        assert!(f.matches(Some("1.2.3.4"), Some("ORANGE")));
        assert!(!f.matches(Some("1.2.3.4"), Some("DIGI")));
        assert!(!f.matches(Some("1.2.3.4"), None));
    }

    #[test]
    fn combines_isp_and_networks() {
        let f = Filter::parse("Vodafone", "188.114.96.0/23,104.16.0.0/16").unwrap();
        assert!(f.matches(Some("188.114.97.5"), Some("Vodafone")));
        assert!(f.matches(Some("104.16.93.114"), Some("Vodafone")));
        assert!(!f.matches(Some("188.114.97.5"), Some("DIGI")));
        assert!(!f.matches(Some("172.67.1.1"), Some("Vodafone")));
        assert!(!f.matches(Some("garbage"), Some("Vodafone")));
    }
}
