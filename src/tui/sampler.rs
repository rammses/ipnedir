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
    platform::{Collector, NativeCollector},
    presentation, sample,
};

pub(super) struct Point {
    pub at: Instant,
    pub rate: Option<Rates>,
}

pub(super) struct Frame {
    pub snapshot: Snapshot,
    pub defaults: Defaults,
    pub rates: BTreeMap<InterfaceId, Rates>,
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
                let mut frame: Option<Arc<Frame>> = None;
                let mut deadline = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    let message = match collector.snapshot() {
                        Ok(after) => {
                            let at = Instant::now();
                            let defaults = collector.defaults();
                            let rates = before
                                .as_ref()
                                .map(|old| sample::combine(old, &after))
                                .unwrap_or_default();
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
                                rates,
                                at,
                                histories,
                            });
                            frame = Some(next.clone());
                            Ok(next)
                        }
                        Err(error) => {
                            before = None;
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
