//! Circuit breaker for direct destinations.
//!
//! When a direct dial fails (an IP blocked but not covered by the configured
//! networks, or a block hayahora hasn't reported yet), the connection falls back
//! to the upstream — after paying the connect timeout. To avoid paying it again
//! on every new connection, the IPs that failed are remembered for a while:
//!
//! * **closed** (not in the map) → dial directly as usual;
//! * **open** (failed less than `ttl` ago) → [`crate::route::decide`] treats the
//!   IP as blocked and the connection goes straight to the upstream;
//! * **half-open** (entry expired) → the next connection dials directly again;
//!   a failure re-opens the circuit for a full `ttl`, a success forgets the IP.
//!
//! Keyed by IP rather than host: blocks are per IP, and on Cloudflare many hosts
//! share the same addresses.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;

/// Upper bound on remembered IPs, so a flood of failing destinations can't grow
/// the map without limit.
const MAX_ENTRIES: usize = 4096;

pub struct Breaker {
    ttl: Duration,
    open_until: Mutex<HashMap<IpAddr, Instant>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenCircuit {
    pub ip: IpAddr,
    pub expires_in_secs: u64,
}

impl Breaker {
    /// A zero `ttl` disables the breaker (nothing is ever remembered).
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            open_until: Mutex::new(HashMap::new()),
        }
    }

    /// The addresses in `addrs` whose circuit is currently open.
    pub fn open_among(&self, addrs: &[IpAddr], now: Instant) -> Vec<IpAddr> {
        let map = self.open_until.lock().unwrap();
        addrs
            .iter()
            .copied()
            .filter(|ip| map.get(ip).is_some_and(|until| now < *until))
            .collect()
    }

    /// Open (or re-open) the circuit for `ip`. Returns `true` if it was not
    /// already open, so callers can log transitions only.
    pub fn record_failure(&self, ip: IpAddr, now: Instant) -> bool {
        if self.ttl.is_zero() {
            return false;
        }
        let mut map = self.open_until.lock().unwrap();
        if map.len() >= MAX_ENTRIES && !map.contains_key(&ip) {
            map.retain(|_, until| now < *until);
            if map.len() >= MAX_ENTRIES {
                // Still full of live entries: evict the one closest to expiring.
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, until)| **until)
                    .map(|(ip, _)| *ip)
                {
                    map.remove(&oldest);
                }
            }
        }
        let was_open = map.get(&ip).is_some_and(|until| now < *until);
        map.insert(ip, now + self.ttl);
        !was_open
    }

    /// A direct dial to `ip` succeeded: close its circuit. Returns `true` if
    /// the IP was being remembered.
    pub fn record_success(&self, ip: IpAddr) -> bool {
        self.open_until.lock().unwrap().remove(&ip).is_some()
    }

    /// Currently open circuits, soonest to expire first (for `/status`).
    pub fn snapshot(&self, now: Instant) -> Vec<OpenCircuit> {
        let map = self.open_until.lock().unwrap();
        let mut open: Vec<OpenCircuit> = map
            .iter()
            .filter(|(_, until)| now < **until)
            .map(|(ip, until)| OpenCircuit {
                ip: *ip,
                expires_in_secs: until.duration_since(now).as_secs_f64().ceil() as u64,
            })
            .collect();
        open.sort_by_key(|c| (c.expires_in_secs, c.ip));
        open
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn closed_until_a_failure_is_recorded() {
        let b = Breaker::new(Duration::from_secs(300));
        let now = Instant::now();
        let addrs = [ip("104.21.1.1"), ip("172.67.1.1")];
        assert!(b.open_among(&addrs, now).is_empty());
        assert!(b.record_failure(ip("172.67.1.1"), now));
        assert_eq!(b.open_among(&addrs, now), vec![ip("172.67.1.1")]);
    }

    #[test]
    fn expires_after_ttl_and_reopens_on_new_failure() {
        let b = Breaker::new(Duration::from_secs(300));
        let t0 = Instant::now();
        let x = ip("104.21.1.1");
        assert!(b.record_failure(x, t0));
        // Repeated failure while open: not a transition.
        assert!(!b.record_failure(x, t0 + Duration::from_secs(10)));
        // Re-opening restarted the TTL from t0+10s.
        assert_eq!(b.open_among(&[x], t0 + Duration::from_secs(305)), vec![x]);
        // Half-open once expired...
        let later = t0 + Duration::from_secs(311);
        assert!(b.open_among(&[x], later).is_empty());
        // ...and a new failure is a transition again, with a fresh TTL.
        assert!(b.record_failure(x, later));
        assert_eq!(
            b.open_among(&[x], later + Duration::from_secs(299)),
            vec![x]
        );
    }

    #[test]
    fn success_closes_the_circuit() {
        let b = Breaker::new(Duration::from_secs(300));
        let now = Instant::now();
        let x = ip("104.21.1.1");
        b.record_failure(x, now);
        assert!(b.record_success(x));
        assert!(b.open_among(&[x], now).is_empty());
        assert!(!b.record_success(x));
    }

    #[test]
    fn zero_ttl_disables_the_breaker() {
        let b = Breaker::new(Duration::ZERO);
        let now = Instant::now();
        assert!(!b.record_failure(ip("1.2.3.4"), now));
        assert!(b.open_among(&[ip("1.2.3.4")], now).is_empty());
    }

    #[test]
    fn bounded_size() {
        let b = Breaker::new(Duration::from_secs(300));
        let now = Instant::now();
        for i in 0..(MAX_ENTRIES as u32 + 10) {
            b.record_failure(
                IpAddr::from(i.to_be_bytes()),
                now + Duration::from_millis(u64::from(i)),
            );
        }
        assert_eq!(b.open_until.lock().unwrap().len(), MAX_ENTRIES);
        // The newest one is kept.
        let last = IpAddr::from((MAX_ENTRIES as u32 + 9).to_be_bytes());
        assert_eq!(b.open_among(&[last], now).len(), 1);
    }

    #[test]
    fn snapshot_lists_live_entries() {
        let b = Breaker::new(Duration::from_secs(300));
        let t0 = Instant::now();
        let now = t0 + Duration::from_secs(400);
        b.record_failure(ip("2.2.2.2"), t0); // expired by `now`
        b.record_failure(ip("1.1.1.1"), now);
        assert_eq!(
            b.snapshot(now + Duration::from_millis(500)),
            vec![OpenCircuit {
                ip: ip("1.1.1.1"),
                expires_in_secs: 300
            }]
        );
    }
}
