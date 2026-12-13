//! The detector decides whether LaLiga is currently blocking traffic.
//!
//! hayahora.futbol does not know whether football is on — it monitors a set of
//! Cloudflare IPs per ISP and records when they become blocked. A block
//! (i.e. "there is football") manifests as a large fraction of the relevant IPs
//! being blocked. We poll that signal, keep only the entries selected by the
//! configured [`Filter`] (ISP and/or IP ranges), apply a threshold, and debounce
//! the result with asymmetric hysteresis so we switch to the VPN quickly but
//! switch back conservatively.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::config::{Config, FailMode, HayahoraConfig, Mode};
use crate::filter::Filter;
use crate::state::{PollInfo, SharedState};

#[derive(Debug, Deserialize)]
pub struct HayahoraData {
    #[serde(rename = "lastUpdate")]
    pub last_update: Option<String>,
    #[serde(default)]
    pub data: Vec<IpEntry>,
}

#[derive(Debug, Deserialize)]
pub struct IpEntry {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub isp: Option<String>,
    #[serde(rename = "stateChanges", default)]
    pub state_changes: Vec<StateChange>,
}

#[derive(Debug, Deserialize)]
pub struct StateChange {
    /// `true` = IP blocked, `false` = reachable again.
    pub state: bool,
}

/// Blocked vs. total entries among those selected by the filter.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tally {
    pub blocked: u64,
    pub total: u64,
}

impl Tally {
    pub fn ratio(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.blocked as f64 / self.total as f64
        }
    }
}

/// Counts the filtered IPs and how many are currently blocked (latest state
/// change is `true`). IPs that were never blocked have no state changes and
/// count as reachable.
pub fn tally(data: &HayahoraData, filter: &Filter) -> Tally {
    let mut tally = Tally {
        blocked: 0,
        total: 0,
    };
    for entry in &data.data {
        if !filter.matches(entry.ip.as_deref(), entry.isp.as_deref()) {
            continue;
        }
        tally.total += 1;
        if entry.state_changes.last().is_some_and(|last| last.state) {
            tally.blocked += 1;
        }
    }
    tally
}

/// Asymmetric debounce: requires `block_confirm` consecutive positive readings
/// to flip on, and `unblock_confirm` consecutive negative readings to flip off.
pub struct Hysteresis {
    block_confirm: u32,
    unblock_confirm: u32,
    blocked: bool,
    run_blocked: u32,
    run_unblocked: u32,
}

impl Hysteresis {
    pub fn new(block_confirm: u32, unblock_confirm: u32) -> Self {
        Self {
            block_confirm: block_confirm.max(1),
            unblock_confirm: unblock_confirm.max(1),
            blocked: false,
            run_blocked: 0,
            run_unblocked: 0,
        }
    }

    /// Feed one instantaneous reading. Returns `Some(new_state)` only on an
    /// actual debounced transition, otherwise `None`.
    pub fn observe(&mut self, reading_blocked: bool) -> Option<bool> {
        if reading_blocked {
            self.run_blocked = self.run_blocked.saturating_add(1);
            self.run_unblocked = 0;
        } else {
            self.run_unblocked = self.run_unblocked.saturating_add(1);
            self.run_blocked = 0;
        }

        let transition =
            if !self.blocked && reading_blocked && self.run_blocked >= self.block_confirm {
                Some(true)
            } else if self.blocked && !reading_blocked && self.run_unblocked >= self.unblock_confirm
            {
                Some(false)
            } else {
                None
            };

        if let Some(value) = transition {
            self.blocked = value;
        }
        transition
    }

    #[cfg(test)]
    pub fn state(&self) -> bool {
        self.blocked
    }
}

pub async fn run(cfg: Arc<Config>, state: Arc<SharedState>) {
    match &cfg.mode {
        Mode::StaticDirect => {
            state.set_blocked(false);
            tracing::info!(
                event = "detector_static",
                mode = "static-direct",
                "static mode: always passthrough"
            );
        }
        Mode::StaticBlocked => {
            state.set_blocked(true);
            tracing::info!(
                event = "detector_static",
                mode = "static-blocked",
                "static mode: always via upstream"
            );
        }
        Mode::HayahoraJson(hc) => run_hayahora(hc.clone(), cfg.fail_mode, state).await,
    }
}

async fn run_hayahora(hc: HayahoraConfig, fail_mode: FailMode, state: Arc<SharedState>) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("laliga-proxy/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            tracing::error!(event = "detector_init_error", error = %e, "failed to build HTTP client");
            return;
        }
    };

    let mut hyst = Hysteresis::new(hc.block_confirm, hc.unblock_confirm);
    let mut ticker = tokio::time::interval(hc.interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    tracing::info!(
        event = "detector_start",
        url = %hc.url,
        threshold = hc.threshold,
        isps = ?hc.filter.isps,
        networks = hc.filter.networks.len(),
        interval_secs = hc.interval.as_secs(),
        block_confirm = hc.block_confirm,
        unblock_confirm = hc.unblock_confirm,
        "hayahora detector running"
    );

    loop {
        ticker.tick().await;
        match poll_once(&client, &hc.url).await {
            Ok(data) => {
                let tally = tally(&data, &hc.filter);
                if tally.total == 0 {
                    tracing::warn!(
                        event = "filter_empty",
                        "no hayahora entries match the configured ISP/IP filter"
                    );
                }
                let ratio = tally.ratio();
                let reading = tally.total > 0 && ratio >= hc.threshold;
                tracing::debug!(
                    event = "poll_ok",
                    blocked = tally.blocked,
                    total = tally.total,
                    blocked_ratio = ratio,
                    reading_blocked = reading,
                    "hayahora poll"
                );
                state.mark_poll_ok(data.last_update.as_deref());
                state.update_poll(PollInfo {
                    last_poll_ok: true,
                    last_blocked_ratio: ratio,
                    last_update: data.last_update.clone(),
                    last_error: None,
                });
                if let Some(new_state) = hyst.observe(reading) {
                    state.set_blocked(new_state);
                    if new_state {
                        tracing::info!(
                            event = "state_change",
                            blocked = true,
                            route = "upstream",
                            blocked_ratio = ratio,
                            "¡hay futbol! routing via upstream (gluetun)"
                        );
                    } else {
                        tracing::info!(
                            event = "state_change",
                            blocked = false,
                            route = "direct",
                            blocked_ratio = ratio,
                            "se acabo el futbol — passthrough directo"
                        );
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    event = "poll_error",
                    error = %e,
                    fail_mode = ?fail_mode,
                    "hayahora poll failed"
                );
                state.update_poll(PollInfo {
                    last_poll_ok: false,
                    last_blocked_ratio: state.last_blocked_ratio(),
                    last_update: None,
                    last_error: Some(e.to_string()),
                });
                match fail_mode {
                    FailMode::Keep => {}
                    FailMode::Direct => {
                        if state.set_blocked(false) {
                            tracing::info!(
                                event = "state_change",
                                blocked = false,
                                reason = "fail_mode",
                                "poll failing: forcing direct"
                            );
                        }
                    }
                    FailMode::Blocked => {
                        if state.set_blocked(true) {
                            tracing::info!(
                                event = "state_change",
                                blocked = true,
                                reason = "fail_mode",
                                "poll failing: forcing upstream"
                            );
                        }
                    }
                }
            }
        }
    }
}

async fn poll_once(client: &reqwest::Client, url: &str) -> anyhow::Result<HayahoraData> {
    let resp = client.get(url).send().await?.error_for_status()?;
    Ok(resp.json::<HayahoraData>().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ip: &str, isp: &str, changes: &[bool]) -> IpEntry {
        IpEntry {
            ip: Some(ip.to_string()),
            isp: Some(isp.to_string()),
            state_changes: changes.iter().map(|s| StateChange { state: *s }).collect(),
        }
    }

    fn data(entries: Vec<IpEntry>) -> HayahoraData {
        HayahoraData {
            last_update: None,
            data: entries,
        }
    }

    #[test]
    fn latest_true_means_blocked() {
        // blocked then cleared, cleared then blocked again, never blocked
        let d = data(vec![
            entry("1.1.1.1", "DIGI", &[true, false]),
            entry("1.1.1.2", "DIGI", &[false, true]),
            entry("1.1.1.3", "DIGI", &[]),
        ]);
        let t = tally(&d, &Filter::default());
        assert_eq!(
            t,
            Tally {
                blocked: 1,
                total: 3
            }
        );
    }

    #[test]
    fn filter_restricts_the_population() {
        let d = data(vec![
            entry("188.114.96.5", "Vodafone", &[true]),
            entry("188.114.97.5", "Vodafone", &[true, false]),
            entry("188.114.96.5", "DIGI", &[true]),
            entry("104.16.93.114", "Vodafone", &[true]),
        ]);
        let f = Filter::parse("Vodafone", "188.114.96.0/23").unwrap();
        assert_eq!(
            tally(&d, &f),
            Tally {
                blocked: 1,
                total: 2
            }
        );
        assert!((tally(&d, &f).ratio() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn empty_population_ratio_is_zero() {
        let t = tally(&data(vec![]), &Filter::default());
        assert_eq!(t.ratio(), 0.0);
    }

    #[test]
    fn parses_real_shape() {
        let json = r#"{
            "lastUpdate": "2026-11-28 20:00:05Z",
            "data": [
                {"ip":"188.114.96.5","isp":"Vodafone","description":"Cloudflare",
                 "stateChanges":[{"timestamp":"2026-11-28 17:13:57Z","state":true}]},
                {"ip":"188.114.97.5","isp":"Vodafone","description":"Cloudflare",
                 "stateChanges":[{"timestamp":"t1","state":true},{"timestamp":"t2","state":false}]}
            ]
        }"#;
        let parsed: HayahoraData = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.last_update.as_deref(), Some("2026-11-28 20:00:05Z"));
        assert_eq!(
            tally(&parsed, &Filter::default()),
            Tally {
                blocked: 1,
                total: 2
            }
        );
    }

    #[test]
    fn hysteresis_fast_on_slow_off() {
        // block_confirm=1 (switch on immediately), unblock_confirm=3
        let mut h = Hysteresis::new(1, 3);
        assert_eq!(h.observe(true), Some(true));
        assert!(h.state());
        // one clear reading is not enough to switch back
        assert_eq!(h.observe(false), None);
        assert_eq!(h.observe(false), None);
        assert_eq!(h.observe(false), Some(false));
        assert!(!h.state());
    }

    #[test]
    fn hysteresis_requires_consecutive_readings() {
        let mut h = Hysteresis::new(2, 2);
        assert_eq!(h.observe(true), None); // 1 blocked
        assert_eq!(h.observe(false), None); // resets blocked run
        assert_eq!(h.observe(true), None); // 1 blocked again
        assert_eq!(h.observe(true), Some(true)); // 2 consecutive -> on
    }

    #[test]
    fn hysteresis_no_spurious_transitions() {
        let mut h = Hysteresis::new(1, 1);
        assert_eq!(h.observe(false), None); // already off
        assert_eq!(h.observe(true), Some(true));
        assert_eq!(h.observe(true), None); // already on
    }
}
