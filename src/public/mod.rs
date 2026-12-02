use std::{
    net::IpAddr,
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::Instant,
};

use crate::model::{Family, PublicReport, PublicValue};

pub mod http;

pub type LookupFn = fn(Family) -> Option<IpAddr>;

/// Optional public lookups; draining ready values never waits for work to finish.
pub trait PublicSource {
    fn start(&mut self);
    fn take_ready(&mut self, cutoff: Instant) -> PublicReport;
}

struct Completion {
    family: Family,
    completed_at: Instant,
    value: Option<IpAddr>,
}

pub struct PublicWorkers {
    lookup: LookupFn,
    sender: Option<SyncSender<Completion>>,
    receiver: Receiver<Completion>,
}

impl PublicWorkers {
    /// Creates only a bounded channel. No callback or network initialization occurs yet.
    pub fn new(lookup: LookupFn) -> Self {
        let (sender, receiver) = mpsc::sync_channel(2);
        Self {
            lookup,
            sender: Some(sender),
            receiver,
        }
    }
}

impl PublicSource for PublicWorkers {
    fn start(&mut self) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        for family in [Family::V4, Family::V6] {
            let sender = sender.clone();
            let lookup = self.lookup;
            // Dropping the handle detaches; spawn failure simply leaves a family unavailable.
            let _ = thread::Builder::new().spawn(move || {
                let value = lookup(family);
                let completed_at = Instant::now();
                let _ = sender.try_send(Completion {
                    family,
                    completed_at,
                    value,
                });
            });
        }
    }

    fn take_ready(&mut self, cutoff: Instant) -> PublicReport {
        let [v4, v6] = self.take_observations(cutoff);
        let value = |item: Option<Observation>| {
            item.map_or(PublicValue::Unavailable, |o| PublicValue::Ready(o.ip))
        };
        PublicReport {
            v4: value(v4),
            v6: value(v6),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Observation {
    pub ip: IpAddr,
    pub at: Instant,
}

impl PublicWorkers {
    pub(crate) fn take_observations(&mut self, cutoff: Instant) -> [Option<Observation>; 2] {
        let mut result = [None; 2];
        let mut seen = [false; 2];
        for _ in 0..2 {
            let Ok(completion) = self.receiver.try_recv() else {
                break;
            };
            let index = usize::from(completion.family == Family::V6);
            if std::mem::replace(&mut seen[index], true) || completion.completed_at > cutoff {
                continue;
            }
            result[index] = completion
                .value
                .filter(|ip| ip.is_ipv6() == (index == 1))
                .map(|ip| Observation {
                    ip,
                    at: completion.completed_at,
                });
        }
        result
    }
}

#[cfg(test)]
mod tests;
