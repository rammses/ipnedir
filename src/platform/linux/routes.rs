//! Configured forwarding-default membership, not a policy/egress lookup.
//!
//! Wire constants/layouts: Linux v6.12 include/uapi/linux/rtnetlink.h.
//! rtmsg is 12 bytes, rtattr is four bytes, rtnexthop is eight bytes.
use super::netlink::{aligned_record, for_messages, u16_ne, u32_ne};
use super::nexthops::{self, Hop};
use crate::model::{CollectError, Coverage};
use std::collections::{BTreeMap, BTreeSet};

pub fn decode(bytes: &[u8], hops: &BTreeMap<u32, Hop>) -> Coverage<BTreeSet<u32>> {
    let mut routes = scan(bytes);
    for id in routes.ids {
        match nexthops::members(id, hops) {
            Coverage::Complete(indices) => routes.indices.extend(indices),
            Coverage::Incomplete { value, reason } => {
                routes.indices.extend(value);
                routes.reason.get_or_insert(reason);
            }
            Coverage::Unavailable(reason) => {
                routes.reason.get_or_insert(reason);
            }
        }
    }
    covered(routes.indices, routes.reason)
}

pub(super) fn needs_nexthops(bytes: &[u8]) -> bool {
    !scan(bytes).ids.is_empty()
}

#[derive(Default)]
struct Routes {
    indices: BTreeSet<u32>,
    ids: BTreeSet<u32>,
    reason: Option<String>,
}

fn scan(bytes: &[u8]) -> Routes {
    let mut routes = Routes::default();
    let result = for_messages(bytes, |message| {
        let result = if message.kind == 24 {
            // RTM_NEWROUTE
            route(message.payload, &mut routes)
        } else {
            Err(CollectError(format!(
                "unexpected route message {}",
                message.kind
            )))
        };
        if let Err(error) = result {
            routes.reason.get_or_insert(error.0);
        }
        Ok(()) // An invalid route must not hide later, well-framed routes.
    });
    if let Err(error) = result {
        routes.reason.get_or_insert(error.0);
    }
    routes
}

fn route(payload: &[u8], routes: &mut Routes) -> Result<(), CollectError> {
    if payload.len() < 12 {
        return Err(CollectError("short rtmsg".into()));
    }
    if payload[1] != 0 || payload[7] != 1 {
        // zero rtm_dst_len, RTN_UNICAST only
        return Ok(());
    }
    let address_len = match payload[0] {
        2 => 4,   // AF_INET
        10 => 16, // AF_INET6
        family => return Err(CollectError(format!("unsupported route family {family}"))),
    };
    if u32_ne(&payload[8..]) & (1 | 16) != 0 {
        // RTNH_F_DEAD | RTNH_F_LINKDOWN
        return Ok(());
    }

    let mut local = Routes::default();
    let mut zero_destination = true;
    let mut forwarding = false;
    let mut table = u32::from(payload[4]);
    for attribute in attributes(&payload[12..]) {
        let result = attribute.and_then(|(kind, value)| {
            match kind {
                1 => {
                    // RTA_DST: addresses are bytes in NETWORK order, not native integers.
                    if value.len() != address_len {
                        return Err(CollectError("invalid route destination length".into()));
                    }
                    zero_destination = value.iter().all(|byte| *byte == 0);
                }
                4 => {
                    // RTA_OIF; no RTA_GATEWAY requirement (on-link / point-to-point).
                    let index = word(value, "RTA_OIF")?;
                    if index == 0 || index > i32::MAX as u32 {
                        return Err(CollectError("invalid route output index".into()));
                    }
                    local.indices.insert(index);
                    forwarding = true;
                }
                9 => {
                    // RTA_MULTIPATH, flat aligned rtnexthop records
                    forwarding = true;
                    inline_members(value, &mut local.indices)?;
                }
                15 => table = word(value, "RTA_TABLE")?,
                30 => {
                    // RTA_NH_ID, absent from some libc versions
                    let id = word(value, "RTA_NH_ID")?;
                    if id == 0 {
                        return Err(CollectError("zero route nexthop ID".into()));
                    }
                    local.ids.insert(id);
                    forwarding = true;
                }
                _ => {} // Unknown optional metadata does not imply missing members.
            }
            Ok(())
        });
        if let Err(error) = result {
            local.reason.get_or_insert(error.0);
        }
    }
    // The header table and its u32 override are intentionally NEVER filters.
    // Source prefixes/TOS likewise do not make a configured default a nondefault.
    let _ = table;
    if zero_destination {
        if !forwarding {
            local
                .reason
                .get_or_insert("default route has no supported output interface".into());
        }
        routes.indices.extend(local.indices);
        routes.ids.extend(local.ids);
        if let Some(reason) = local.reason {
            routes.reason.get_or_insert(reason);
        }
    }
    Ok(())
}

fn inline_members(mut bytes: &[u8], indices: &mut BTreeSet<u32>) -> Result<(), CollectError> {
    if bytes.is_empty() {
        return Err(CollectError("empty route multipath array".into()));
    }
    while !bytes.is_empty() {
        if bytes.len() < 8 {
            return Err(CollectError("short rtnexthop".into()));
        }
        let len = usize::from(u16_ne(bytes));
        let (record, rest) = aligned_record(bytes, len, 8)?;
        // Validate the nested rtattrs even though gateways/weights are not needed.
        for attribute in attributes(&record[8..len]) {
            attribute?;
        }
        if record[2] & (1 | 16) == 0 {
            let index = u32_ne(&record[4..]); // signed UAPI int, positive indices only
            if index == 0 || index > i32::MAX as u32 {
                return Err(CollectError("invalid inline nexthop index".into()));
            }
            indices.insert(index);
        }
        bytes = rest;
    }
    Ok(())
}

// Task-local rtattr iterator shared with the nexthop decoder. Framing and
// alignment remain delegated to Task2's checked helper; no casts/FFI here.
pub(super) fn attributes(
    mut bytes: &[u8],
) -> impl Iterator<Item = Result<(u16, &[u8]), CollectError>> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let result = (|| {
            if bytes.len() < 4 {
                return Err(CollectError("short route attribute".into()));
            }
            let len = usize::from(u16_ne(bytes));
            let (record, rest) = aligned_record(bytes, len, 4)?;
            bytes = rest;
            Ok((u16_ne(&record[2..]) & 0x3fff, &record[4..len]))
        })();
        if result.is_err() {
            bytes = &[]; // No valid boundary remains; never loop without progress.
        }
        Some(result)
    })
}

pub(super) fn word(bytes: &[u8], field: &str) -> Result<u32, CollectError> {
    if bytes.len() != 4 {
        return Err(CollectError(format!("invalid {field} length")));
    }
    Ok(u32_ne(bytes))
}

pub(super) fn covered<T>(value: T, reason: Option<String>) -> Coverage<T> {
    match reason {
        Some(reason) => Coverage::Incomplete { value, reason },
        None => Coverage::Complete(value),
    }
}

pub(super) fn decode_table(bytes: &[u8]) -> Coverage<Vec<crate::model::Route>> {
    let mut rows = Vec::new();
    let mut reason = None;
    if let Err(error) = for_messages(bytes, |message| {
        let result = if message.kind == 24 {
            append_route(message.payload, &mut rows)
        } else {
            Err(CollectError("unexpected route message type".into()))
        };
        if let Err(error) = result {
            reason.get_or_insert(error.0);
        }
        Ok(())
    }) {
        reason.get_or_insert(error.0);
    }
    rows.sort_unstable();
    covered(rows, reason)
}

fn append_route(payload: &[u8], rows: &mut Vec<crate::model::Route>) -> Result<(), CollectError> {
    use crate::model::Route;
    let header = payload
        .get(..12)
        .ok_or_else(|| CollectError("short route".into()))?;
    let family = u16::from(header[0]);
    let (zero, width) = match family {
        2 => (std::net::Ipv4Addr::UNSPECIFIED.into(), 32),
        10 => (std::net::Ipv6Addr::UNSPECIFIED.into(), 128),
        _ => return Err(CollectError("unsupported route address family".into())),
    };
    if header[1] > width {
        return Err(CollectError("invalid route prefix".into()));
    }
    let mut row = Route {
        destination: zero,
        prefix: header[1],
        gateway: None,
        interface: None,
        table: Some(u32::from(header[4])),
        metric: None,
        nexthop: None,
        weight: None,
        kind: match header[7] {
            1 => "unicast",
            2 => "local",
            3 => "broadcast",
            4 => "anycast",
            5 => "multicast",
            6 => "blackhole",
            7 => "unreachable",
            8 => "prohibit",
            9 => "throw",
            10 => "NAT",
            11 => "external",
            _ => "unknown",
        },
    };
    let mut has_destination = false;
    let mut multipath = None;
    for entry in attributes(&payload[12..]) {
        let (kind, value) = entry?;
        match kind {
            1 => {
                row.destination = route_ip(family, value)?;
                has_destination = true;
            }
            4 => row.interface = Some(word(value, "interface index")?).filter(|n| *n > 0),
            5 => row.gateway = Some(route_ip(family, value)?),
            6 => row.metric = Some(word(value, "route metric")?),
            9 => multipath = Some(value),
            15 => row.table = Some(word(value, "route table")?),
            18 => row.gateway = Some(route_via(value)?),
            30 => row.nexthop = Some(word(value, "nexthop ID")?),
            _ => {}
        }
    }
    if row.prefix != 0 && !has_destination {
        return Err(CollectError("route has no destination".into()));
    }
    if let Some(mut bytes) = multipath {
        let mut entries = Vec::new();
        while !bytes.is_empty() {
            if bytes.len() < 8 {
                return Err(CollectError("short multipath nexthop".into()));
            }
            let len = usize::from(u16_ne(bytes));
            let (record, rest) = aligned_record(bytes, len, 8)?;
            let mut hop = row.clone();
            // Linux stores the configured inline weight minus one.
            hop.weight = Some(u16::from(record[3]) + 1);
            hop.interface = Some(u32_ne(&record[4..])).filter(|n| *n > 0 && *n <= i32::MAX as u32);
            for entry in attributes(&record[8..len]) {
                let (kind, value) = entry?;
                match kind {
                    5 => hop.gateway = Some(route_ip(family, value)?),
                    18 => hop.gateway = Some(route_via(value)?),
                    _ => {}
                }
            }
            entries.push(hop);
            bytes = rest;
        }
        if entries.is_empty() {
            return Err(CollectError("empty multipath route".into()));
        }
        rows.extend(entries);
    } else {
        rows.push(row);
    }
    Ok(())
}

fn route_via(bytes: &[u8]) -> Result<std::net::IpAddr, CollectError> {
    if bytes.len() < 2 {
        return Err(CollectError("short route gateway".into()));
    }
    route_ip(u16_ne(bytes), &bytes[2..])
}

fn route_ip(family: u16, bytes: &[u8]) -> Result<std::net::IpAddr, CollectError> {
    match (family, bytes) {
        (2, [a, b, c, d]) => Ok([*a, *b, *c, *d].into()),
        (10, bytes) if bytes.len() == 16 => {
            Ok(<[u8; 16]>::try_from(bytes).expect("checked length").into())
        }
        _ => Err(CollectError("invalid route IP address".into())),
    }
}
