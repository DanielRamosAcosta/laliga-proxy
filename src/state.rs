//! Shared runtime state: the current routing decision plus lightweight
//! counters, all cheap to read from every connection handler.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use crate::breaker::{Breaker, OpenCircuit};

use serde::Serialize;

/// Snapshot of the last detector poll, exposed on the status endpoint.
#[derive(Default, Clone, Serialize)]
pub struct PollInfo {
    pub last_poll_ok: bool,
    pub last_blocked_ratio: f64,
    pub last_update: Option<String>,
    pub last_error: Option<String>,
}

pub struct SharedState {
    blocked: AtomicBool,
    total_conns: AtomicU64,
    direct_conns: AtomicU64,
    upstream_conns: AtomicU64,
    fallback_conns: AtomicU64,
    poll: Mutex<PollInfo>,
    /// ISO 8601 UTC timestamp of the data from the last *successful* poll.
    /// Unlike `PollInfo::last_update` it survives failed polls.
    last_ok_update: Mutex<Option<String>>,
    breaker: Breaker,
}

impl SharedState {
    pub fn new() -> Self {
        Self::with_fallback_ttl(Duration::from_secs(300))
    }

    /// `ttl`: how long a failed direct IP is remembered (0 disables it).
    pub fn with_fallback_ttl(ttl: Duration) -> Self {
        Self {
            blocked: AtomicBool::new(false),
            total_conns: AtomicU64::new(0),
            direct_conns: AtomicU64::new(0),
            upstream_conns: AtomicU64::new(0),
            fallback_conns: AtomicU64::new(0),
            poll: Mutex::new(PollInfo::default()),
            last_ok_update: Mutex::new(None),
            breaker: Breaker::new(ttl),
        }
    }

    pub fn is_blocked(&self) -> bool {
        self.blocked.load(Ordering::Relaxed)
    }

    /// Set the routing state; returns `true` if the value actually changed.
    pub fn set_blocked(&self, value: bool) -> bool {
        self.blocked.swap(value, Ordering::Relaxed) != value
    }

    pub fn inc_total(&self) {
        self.total_conns.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_direct(&self) {
        self.direct_conns.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_upstream(&self) {
        self.upstream_conns.fetch_add(1, Ordering::Relaxed);
    }

    /// A direct dial failed and the connection was retried via the upstream.
    pub fn inc_fallback(&self) {
        self.fallback_conns.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a successful poll. `data_ts` is hayahora's `lastUpdate`
    /// (`2026-12-13 13:03:39Z`); without it, the local poll time is used.
    pub fn mark_poll_ok(&self, data_ts: Option<&str>) {
        let ts = data_ts
            .map(normalize_timestamp)
            .unwrap_or_else(|| iso8601_utc(SystemTime::now()));
        *self.last_ok_update.lock().unwrap() = Some(ts);
    }

    pub fn last_ok_update(&self) -> Option<String> {
        self.last_ok_update.lock().unwrap().clone()
    }

    pub fn breaker(&self) -> &Breaker {
        &self.breaker
    }

    pub fn last_blocked_ratio(&self) -> f64 {
        self.poll.lock().unwrap().last_blocked_ratio
    }

    pub fn update_poll(&self, info: PollInfo) {
        *self.poll.lock().unwrap() = info;
    }

    pub fn snapshot(&self) -> StatusSnapshot {
        let poll = self.poll.lock().unwrap().clone();
        let blocked = self.is_blocked();
        StatusSnapshot {
            blocked,
            route: if blocked { "upstream" } else { "direct" },
            total_connections: self.total_conns.load(Ordering::Relaxed),
            direct_connections: self.direct_conns.load(Ordering::Relaxed),
            upstream_connections: self.upstream_conns.load(Ordering::Relaxed),
            fallback_connections: self.fallback_conns.load(Ordering::Relaxed),
            open_circuits: self.breaker.snapshot(Instant::now()),
            poll,
        }
    }
}

impl Default for SharedState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Serialize)]
pub struct StatusSnapshot {
    pub blocked: bool,
    pub route: &'static str,
    pub total_connections: u64,
    pub direct_connections: u64,
    pub upstream_connections: u64,
    /// Subset of `upstream_connections` that were assigned `direct` but failed
    /// to connect and were retried via the upstream.
    pub fallback_connections: u64,
    /// IPs currently sent via the upstream because a direct dial failed.
    pub open_circuits: Vec<OpenCircuit>,
    pub poll: PollInfo,
}

/// hayahora uses `YYYY-MM-DD HH:MM:SSZ`; turn it into ISO 8601 (`T` separator).
/// Anything else is passed through untouched.
fn normalize_timestamp(ts: &str) -> String {
    let ts = ts.trim();
    let bytes = ts.as_bytes();
    if bytes.len() > 10 && bytes[10] == b' ' {
        format!("{}T{}", &ts[..10], &ts[11..])
    } else {
        ts.to_string()
    }
}

/// Format a `SystemTime` as `YYYY-MM-DDTHH:MM:SSZ` without pulling in chrono.
fn iso8601_utc(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes_hayahora_timestamps() {
        assert_eq!(
            normalize_timestamp("2026-12-13 13:03:39Z"),
            "2026-12-13T13:03:39Z"
        );
        assert_eq!(
            normalize_timestamp("2026-12-13T13:03:39Z"),
            "2026-12-13T13:03:39Z"
        );
    }

    #[test]
    fn formats_iso8601() {
        assert_eq!(iso8601_utc(SystemTime::UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_167_019);
        assert_eq!(iso8601_utc(t), "2026-12-13T13:03:39Z");
        let leap = SystemTime::UNIX_EPOCH + Duration::from_secs(1_709_208_000);
        assert_eq!(iso8601_utc(leap), "2024-02-29T12:00:00Z");
    }

    #[test]
    fn last_ok_update_survives_failed_polls() {
        let s = SharedState::new();
        assert_eq!(s.last_ok_update(), None);
        s.mark_poll_ok(Some("2026-12-13 13:03:39Z"));
        s.update_poll(PollInfo {
            last_poll_ok: false,
            ..PollInfo::default()
        });
        assert_eq!(s.last_ok_update().as_deref(), Some("2026-12-13T13:03:39Z"));
    }
}
