use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use crate::{
    model::{Defaults, InterfaceId, Rates, Snapshot},
    platform::NativeCollector,
    presentation, sample,
};

pub(super) struct Point {
    pub at: Instant,
    pub rate: Option<Rates>,
}

pub(super) struct Frame {
    pub snapshot: Snapshot,
    pub defaults: Defaults,
    pub routes: crate::model::RoutingTable,
    pub rates: BTreeMap<InterfaceId, Rates>,
    pub wifi_retry_rates: BTreeMap<InterfaceId, f64>,
    pub tcp_retransmit_rate: Option<f64>,
    pub at: Instant,
    pub histories: BTreeMap<InterfaceId, VecDeque<Point>>,
}

pub(super) type SampleResult = Result<Arc<Frame>, String>;

pub(super) struct Sampler {
    pub latest: Arc<Mutex<Option<SampleResult>>>,
    pub selected: Arc<Mutex<Option<InterfaceId>>>,
    stop: Arc<AtomicBool>,
}

impl Sampler {
    pub fn start() -> std::io::Result<Self> {
        let sampler = Self {
            latest: Arc::new(Mutex::new(None)),
            selected: Arc::new(Mutex::new(None)),
            stop: Arc::new(AtomicBool::new(false)),
        };
        let latest = sampler.latest.clone();
        let selected = sampler.selected.clone();
        let stop = sampler.stop.clone();
        thread::Builder::new()
            .name("ipnedir-sampler".into())
            .spawn(move || {
                let mut collector = NativeCollector;
                let mut before = None;
                let mut previous_tcp = None;
                let mut frame: Option<Arc<Frame>> = None;
                let mut deadline = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    let message = match collector.watch_snapshot() {
                        Ok(after) => {
                            let at = Instant::now();
                            let (defaults, routes) = collector.watch_routes();
                            let rates = before
                                .as_ref()
                                .map(|old| sample::combine(old, &after))
                                .unwrap_or_default();
                            let wifi_retry_rates =
                                before.as_ref().map_or_else(BTreeMap::new, |old| {
                                    let old: BTreeMap<_, _> = old
                                        .interfaces
                                        .iter()
                                        .filter_map(|item| Some((&item.id, item.wifi.as_ref()?)))
                                        .collect();
                                    after
                                        .interfaces
                                        .iter()
                                        .filter_map(|item| {
                                            let rate = wifi_retry_rate(
                                                old.get(&item.id)?,
                                                item.wifi.as_ref()?,
                                            )?;
                                            Some((item.id.clone(), rate))
                                        })
                                        .collect()
                                });
                            let tcp = tcp_sample();
                            let tcp_retransmit_rate =
                                previous_tcp
                                    .zip(tcp)
                                    .and_then(|((t0, before), (t1, after))| {
                                        events_per_second(t0, t1, before, after)
                                    });
                            previous_tcp = tcp;
                            before = Some(after.clone());
                            let mut rows = presentation::ordered(&after, &defaults);
                            let selected = selected.lock().unwrap().clone();
                            if let Some(index) = rows
                                .iter()
                                .position(|row| Some(&row.interface.id) == selected.as_ref())
                            {
                                let row = rows.remove(index);
                                rows.insert(0, row);
                            }
                            let histories = rows
                                .iter()
                                .take(512)
                                .map(|row| {
                                    let id = &row.interface.id;
                                    let mut history: VecDeque<_> = frame
                                        .as_ref()
                                        .and_then(|frame| frame.histories.get(id))
                                        .into_iter()
                                        .flatten()
                                        .filter(|point| {
                                            at.duration_since(point.at) < Duration::from_secs(60)
                                        })
                                        .map(|point| Point {
                                            at: point.at,
                                            rate: point.rate,
                                        })
                                        .collect();
                                    if history.len() == 60 {
                                        history.pop_front();
                                    }
                                    history.push_back(Point {
                                        at,
                                        rate: rates.get(id).copied(),
                                    });
                                    (id.clone(), history)
                                })
                                .collect();
                            let next = Arc::new(Frame {
                                snapshot: after,
                                defaults,
                                routes,
                                rates,
                                wifi_retry_rates,
                                tcp_retransmit_rate,
                                at,
                                histories,
                            });
                            frame = Some(next.clone());
                            Ok(next)
                        }
                        Err(error) => {
                            before = None;
                            previous_tcp = None;
                            Err(error.0)
                        }
                    };
                    let failed_initial_sample = frame.is_none() && message.is_err();
                    let replaced = latest.lock().unwrap().replace(message);
                    drop(replaced);
                    if failed_initial_sample {
                        break;
                    }
                    let now = Instant::now();
                    deadline += Duration::from_secs(1);
                    while deadline <= now {
                        deadline += Duration::from_secs(1);
                    }
                    thread::sleep(deadline.saturating_duration_since(now));
                }
            })?;
        Ok(sampler)
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn events_per_second(
    before_at: Instant,
    after_at: Instant,
    before: u64,
    after: u64,
) -> Option<f64> {
    let elapsed = after_at.checked_duration_since(before_at)?.as_secs_f64();
    (elapsed > 0.0).then_some(after.checked_sub(before)? as f64 / elapsed)
}

fn wifi_retry_rate(
    before: &crate::model::WifiStation,
    after: &crate::model::WifiStation,
) -> Option<f64> {
    if before.peer != after.peer
        || matches!(
            before.connected_seconds.zip(after.connected_seconds), Some((old, new)) if new < old
        )
    {
        return None;
    }
    events_per_second(
        before.at,
        after.at,
        before.tx_retries?.into(),
        after.tx_retries?.into(),
    )
}

#[cfg(target_os = "linux")]
fn tcp_sample() -> Option<(Instant, u64)> {
    use std::io::Read;

    let mut text = String::new();
    std::fs::File::open("/proc/net/snmp")
        .ok()?
        .take(64 * 1024)
        .read_to_string(&mut text)
        .ok()?;
    Some((Instant::now(), tcp_retransmits(&text)?))
}

#[cfg(target_os = "linux")]
fn tcp_retransmits(text: &str) -> Option<u64> {
    let mut lines = text.lines();
    let columns = lines.find_map(|line| line.strip_prefix("Tcp:"))?;
    let values = lines.next()?.strip_prefix("Tcp:")?;
    if columns.split_ascii_whitespace().count() != values.split_ascii_whitespace().count() {
        return None;
    }
    let index = columns
        .split_ascii_whitespace()
        .position(|field| field == "RetransSegs")?;
    values.split_ascii_whitespace().nth(index)?.parse().ok()
}

#[cfg(not(target_os = "linux"))]
fn tcp_sample() -> Option<(Instant, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::WifiStation;

    #[test]
    fn wifi_retry_delta_uses_elapsed_time_and_rejects_counter_resets_and_roaming() {
        let before = WifiStation {
            at: Instant::now(),
            peer: [1; 6],
            connected_seconds: Some(10),
            rssi_dbm: None,
            rx_bps: None,
            tx_bps: None,
            tx_retries: Some(20),
            tx_failed: None,
        };
        let mut after = before.clone();
        after.at += Duration::from_secs(2);
        after.tx_retries = Some(23);
        assert_eq!(wifi_retry_rate(&before, &after), Some(1.5));
        after.tx_retries = Some(19);
        assert_eq!(wifi_retry_rate(&before, &after), None);
        after.tx_retries = Some(23);
        after.connected_seconds = Some(1);
        assert_eq!(wifi_retry_rate(&before, &after), None);
        after.connected_seconds = Some(12);
        after.peer = [2; 6];
        assert_eq!(wifi_retry_rate(&before, &after), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_retransmits_is_keyed_by_column_and_distinguishes_missing_from_zero() {
        assert_eq!(
            tcp_retransmits("Ip: test\nTcp: MaxConn RetransSegs OutSegs\nTcp: -1 0 42\n"),
            Some(0)
        );
        assert_eq!(
            tcp_retransmits("Tcp: OutSegs RetransSegs\nTcp: 42 7\n"),
            Some(7)
        );
        assert_eq!(tcp_retransmits("Tcp: RetransSegs\nTcp: 9 2\n"), None);
        assert_eq!(tcp_retransmits("Tcp: OutSegs\nTcp: 42\n"), None);
    }
}
