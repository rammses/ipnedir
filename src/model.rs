use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::Instant,
};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct InterfaceId {
    pub index: u32,
    pub name: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Up,
    Down,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Address {
    pub ip: IpAddr,
    pub prefix: Option<u8>,
    pub scope_id: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Counters {
    pub at: Instant,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub health: LinkCounters,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkCounters {
    pub rx_errors: Option<u64>,
    pub tx_errors: Option<u64>,
    pub rx_drops: Option<u64>,
    pub tx_drops: Option<u64>,
    pub rx_crc_errors: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct WifiStation {
    pub at: Instant,
    pub peer: [u8; 6],
    pub connected_seconds: Option<u32>,
    pub rssi_dbm: Option<i8>,
    pub rx_bps: Option<u64>,
    pub tx_bps: Option<u64>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub id: InterfaceId,
    pub state: State,
    pub kind: crate::presentation::LinkKind,
    pub addresses: Vec<Address>,
    pub link_address: Option<Vec<u8>>,
    pub mtu: Option<u32>,
    pub speed_bps: Option<u64>,
    pub counters: Option<Counters>,
    pub wifi: Option<WifiStation>,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub interfaces: Vec<Interface>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Coverage<T> {
    Complete(T),
    Incomplete { value: T, reason: String },
    Unavailable(String),
}

#[derive(Clone, Debug)]
pub struct Defaults {
    pub v4: Coverage<BTreeSet<u32>>,
    pub v6: Coverage<BTreeSet<u32>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Family {
    V4,
    V6,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicValue {
    Ready(IpAddr),
    Unavailable,
    Disabled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicReport {
    pub v4: PublicValue,
    pub v6: PublicValue,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rates {
    pub rx: Option<f64>,
    pub tx: Option<f64>,
}

#[derive(Debug)]
pub struct CollectError(pub String);

pub struct Report {
    pub after: Snapshot,
    pub rates: BTreeMap<InterfaceId, Rates>,
    pub defaults: Defaults,
    pub public: PublicReport,
}

/// A configured route entry. Linux inline multipath produces one row per hop.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Route {
    pub destination: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
    pub interface: Option<u32>,
    pub table: Option<u32>,
    pub metric: Option<u32>,
    pub nexthop: Option<u32>,
    pub weight: Option<u16>,
    pub kind: &'static str,
}

pub(crate) struct RoutingTable {
    pub v4: Coverage<Vec<Route>>,
    pub v6: Coverage<Vec<Route>>,
}
