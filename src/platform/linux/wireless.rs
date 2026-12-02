use std::{collections::BTreeSet, time::Instant};

use crate::model::{CollectError, InterfaceId};

use super::{
    inventory::for_attributes,
    netlink::{DumpBudget, for_messages, native::RouteTransport, u16_ne, u32_ne},
};

pub(super) fn enumerate() -> Result<BTreeSet<InterfaceId>, CollectError> {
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
        return Ok(BTreeSet::new());
    };
    let interfaces = budget.dump(&mut io, family, family, &[5, 1, 0, 0], 3)?;
    let mut identities = BTreeSet::new();
    let mut indices = BTreeSet::new();
    let mut names = BTreeSet::new();
    for_messages(&interfaces, |msg| {
        if let Some(id) = identity(response(msg.payload, [7, 1, 0, 0])?)? {
            if !indices.insert(id.index) || !names.insert(id.name.clone()) {
                return Err(invalid());
            }
            identities.insert(id);
        }
        Ok(())
    })?;
    Ok(identities)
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
