use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use crate::model::{CollectError, InterfaceId, WifiStation};

use super::{
    inventory::for_attributes,
    netlink::{DumpBudget, for_messages, native::RouteTransport, u16_ne, u32_ne},
};

pub(super) fn enumerate(
    watch: bool,
) -> Result<BTreeMap<InterfaceId, Option<WifiStation>>, CollectError> {
    let mut io = RouteTransport::generic();
    let mut budget = DumpBudget::new(Instant::now());
    // Dump already registered families. A named GETFAMILY can request module autoload.
    let families = budget.dump(&mut io, 16, 16, &[3, 1, 0, 0], 1)?;
    let mut family = None;
    for_messages(&families, |msg| {
        let attrs = response(msg.payload, [1, 2, 0, 0])?;
        let (mut name, mut id, mut version) = (None, None, None);
        for_attributes(attrs, |kind, value| match kind {
            1 if value.len() == 2 => once(&mut id, u16_ne(value)),
            2 => once(&mut name, value),
            3 if value.len() == 4 => once(&mut version, u32_ne(value)),
            1 | 3 => Err(invalid()),
            _ => Ok(()),
        })?;
        if name == Some(b"nl80211\0") {
            let id = id.filter(|id| *id > 16).ok_or_else(invalid)?;
            if version != Some(1) {
                return Err(invalid());
            }
            once(&mut family, id)?;
        }
        Ok(())
    })?;
    let Some(family) = family else {
        return Ok(BTreeMap::new());
    };
    let interfaces = budget.dump(&mut io, family, family, &[5, 1, 0, 0], 3)?;
    let mut identities = BTreeMap::new();
    let mut managed = Vec::new();
    let mut indices = BTreeSet::new();
    let mut names = BTreeSet::new();
    for_messages(&interfaces, |msg| {
        let attrs = response(msg.payload, [7, 1, 0, 0])?;
        if let Some(id) = identity(attrs)? {
            if !indices.insert(id.index) || !names.insert(id.name.clone()) {
                return Err(invalid());
            }
            let mut iftype = None;
            for_attributes(attrs, |kind, value| {
                if kind == 5 && value.len() == 4 {
                    once(&mut iftype, u32_ne(value))?;
                }
                Ok(())
            })?;
            // A managed client has one associated AP. Avoid presenting an
            // arbitrary peer as the interface's link in AP or mesh mode.
            if watch && iftype == Some(2) {
                managed.push(id.clone());
            }
            identities.insert(id, None);
        }
        Ok(())
    })?;
    for (position, id) in managed.iter().enumerate() {
        let mut request = vec![17, 1, 0, 0]; // NL80211_CMD_GET_STATION
        request.extend(8_u16.to_ne_bytes());
        request.extend(3_u16.to_ne_bytes()); // NL80211_ATTR_IFINDEX
        request.extend(id.index.to_ne_bytes());
        let sequence = 5 + 2 * position as u32;
        if let Ok(bytes) = budget.dump(&mut io, family, family, &request, sequence)
            && let Ok(Some(station)) = station(&bytes, id.index, Instant::now())
        {
            identities.insert(id.clone(), Some(station));
        }
    }
    Ok(identities)
}

fn station(bytes: &[u8], expected: u32, at: Instant) -> Result<Option<WifiStation>, CollectError> {
    let mut station = None;
    for_messages(bytes, |msg| {
        let attrs = response(msg.payload, [19, 1, 0, 0])?; // NL80211_CMD_NEW_STATION
        let (mut index, mut peer, mut info) = (None, None, None);
        for_attributes(attrs, |kind, value| match kind {
            3 if value.len() == 4 => once(&mut index, u32_ne(value)),
            6 if value.len() == 6 => once(&mut peer, value.try_into().map_err(|_| invalid())?),
            21 => once(&mut info, value), // NL80211_ATTR_STA_INFO
            3 | 6 => Err(invalid()),
            _ => Ok(()),
        })?;
        if index != Some(expected) {
            return Err(invalid());
        }
        once(
            &mut station,
            decode_station(info.ok_or_else(invalid)?, peer.ok_or_else(invalid)?, at)?,
        )
    })?;
    Ok(station)
}

fn decode_station(attrs: &[u8], peer: [u8; 6], at: Instant) -> Result<WifiStation, CollectError> {
    let mut rx_rate = None;
    let mut tx_rate = None;
    let mut sample = WifiStation {
        at,
        peer,
        connected_seconds: None,
        rssi_dbm: None,
        rx_bps: None,
        tx_bps: None,
        tx_retries: None,
        tx_failed: None,
    };
    // nl80211_sta_info. RSSI is a signed dBm value carried as a u8.
    for_attributes(attrs, |kind, value| match kind {
        7 if value.len() == 1 => once(&mut sample.rssi_dbm, value[0] as i8),
        8 => once(&mut tx_rate, bitrate(value)?),
        11 if value.len() == 4 => once(&mut sample.tx_retries, u32_ne(value)),
        12 if value.len() == 4 => once(&mut sample.tx_failed, u32_ne(value)),
        14 => once(&mut rx_rate, bitrate(value)?),
        16 if value.len() == 4 => once(&mut sample.connected_seconds, u32_ne(value)),
        7 | 11 | 12 | 16 => Err(invalid()),
        _ => Ok(()),
    })?;
    sample.rx_bps = rx_rate.flatten();
    sample.tx_bps = tx_rate.flatten();
    Ok(sample)
}

fn bitrate(attrs: &[u8]) -> Result<Option<u64>, CollectError> {
    let (mut short, mut wide) = (None, None);
    for_attributes(attrs, |kind, value| match kind {
        1 if value.len() == 2 => once(&mut short, u32::from(u16_ne(value))),
        5 if value.len() == 4 => once(&mut wide, u32_ne(value)),
        1 | 5 => Err(invalid()),
        _ => Ok(()),
    })?;
    Ok(wide
        .or(short)
        .filter(|rate| *rate > 0)
        .map(|rate| u64::from(rate) * 100_000))
}

fn response(payload: &[u8], header: [u8; 4]) -> Result<&[u8], CollectError> {
    payload.strip_prefix(&header).ok_or_else(invalid)
}

fn identity(attrs: &[u8]) -> Result<Option<InterfaceId>, CollectError> {
    let (mut index, mut name) = (None, None);
    for_attributes(attrs, |kind, value| match kind {
        3 if value.len() == 4 => once(&mut index, u32_ne(value)),
        4 => {
            let name_bytes = value
                .strip_suffix(&[0])
                .filter(|name| !name.is_empty() && name.len() < 16 && !name.contains(&0))
                .ok_or_else(invalid)?;
            once(&mut name, name_bytes)
        }
        3 => Err(invalid()),
        _ => Ok(()),
    })?;
    match (index, name) {
        (Some(index), Some(name)) if index > 0 && index <= i32::MAX as u32 => {
            Ok(Some(InterfaceId {
                index,
                name: name.to_vec(),
            }))
        }
        (None, _) => Ok(None),
        _ => Err(invalid()),
    }
}

fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), CollectError> {
    if slot.replace(value).is_some() {
        Err(invalid())
    } else {
        Ok(())
    }
}

fn invalid() -> CollectError {
    CollectError("invalid wireless inventory response".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(output: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let len = 4 + value.len();
        output.extend((len as u16).to_ne_bytes());
        output.extend(kind.to_ne_bytes());
        output.extend(value);
        output.resize(output.len() + len.next_multiple_of(4) - len, 0);
    }

    #[test]
    fn station_metrics_use_signed_rssi_and_wide_phy_rate() {
        let mut phy = Vec::new();
        attribute(&mut phy, 1, &42_u16.to_ne_bytes());
        attribute(&mut phy, 5, &12100_u32.to_ne_bytes());
        let mut attrs = Vec::new();
        attribute(&mut attrs, 7, &[(-62_i8) as u8]);
        attribute(&mut attrs, 8, &phy);
        attribute(&mut attrs, 11, &100_u32.to_ne_bytes());
        attribute(&mut attrs, 12, &0_u32.to_ne_bytes());
        let now = Instant::now();
        let sample = decode_station(&attrs, [0; 6], now).unwrap();
        assert_eq!(sample.rssi_dbm, Some(-62));
        assert_eq!(sample.tx_bps, Some(1_210_000_000));
        assert_eq!(sample.rx_bps, None);
        assert_eq!(sample.tx_retries, Some(100));
        assert_eq!(sample.tx_failed, Some(0));
        attribute(&mut attrs, 8, &phy);
        assert!(decode_station(&attrs, [0; 6], now).is_err());
    }

    #[test]
    fn linux_wireless_decodes_identity_and_ignores_unrelated_attributes() {
        let attrs = [
            8, 0, 3, 0, 7, 0, 0, 0, 10, 0, 4, 0, b'w', b'l', b'a', b'n', b'0', 0, 0, 0, 8, 0, 52,
            0, b'S', b'S', b'I', b'D',
        ];
        let result = super::identity(&attrs).unwrap().unwrap();
        assert_eq!(result.index, 7);
        assert_eq!(result.name, b"wlan0");
        assert!(super::identity(&attrs[..17]).is_err());
    }
}
