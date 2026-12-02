use std::collections::BTreeSet;

use crate::model::{Coverage, Defaults, Interface, Snapshot};

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum Group {
    Tunnel,
    Wireless,
    Copper,
    Fiber,
    Ethernet,
    Virtual,
    Loopback,
    #[default]
    Unknown,
}

impl Group {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tunnel => "Tunnels / VPN",
            Self::Wireless => "Wireless",
            Self::Copper => "Copper Ethernet",
            Self::Fiber => "Fiber Ethernet",
            Self::Ethernet => "Ethernet (medium unknown)",
            Self::Virtual => "Virtual / logical",
            Self::Loopback => "Loopback",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Medium {
    Copper,
    Fiber,
}

impl Medium {
    pub fn label(self) -> &'static str {
        match self {
            Self::Copper => "copper",
            Self::Fiber => "fiber",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct LinkKind {
    pub group: Group,
    pub subtype: Option<Vec<u8>>,
    pub reported_medium: Option<(Medium, &'static str)>,
    pub source: Option<&'static str>,
}

impl LinkKind {
    pub fn category(&self) -> Group {
        match (self.group, self.reported_medium) {
            (Group::Ethernet, Some((Medium::Copper, _))) => Group::Copper,
            (Group::Ethernet, Some((Medium::Fiber, _))) => Group::Fiber,
            _ => self.group,
        }
    }
}

pub struct Row<'a> {
    pub interface: &'a Interface,
    pub known_default: bool,
    pub v4: char,
    pub v6: char,
}

impl Row<'_> {
    pub fn badges(&self) -> String {
        format!("{} {}", self.v4, self.v6)
    }

    pub fn section(&self) -> &'static str {
        if self.known_default {
            "Known default routes"
        } else {
            "Remaining interfaces"
        }
    }
}

fn badge(coverage: &Coverage<BTreeSet<u32>>, index: u32, family: char) -> char {
    match coverage {
        Coverage::Complete(value) | Coverage::Incomplete { value, .. }
            if value.contains(&index) =>
        {
            family
        }
        Coverage::Complete(_) => '-',
        _ => '?',
    }
}

pub fn ordered<'a>(snapshot: &'a Snapshot, defaults: &Defaults) -> Vec<Row<'a>> {
    let mut rows: Vec<_> = snapshot
        .interfaces
        .iter()
        .map(|interface| {
            let v4 = badge(&defaults.v4, interface.id.index, '4');
            let v6 = badge(&defaults.v6, interface.id.index, '6');
            Row {
                interface,
                known_default: v4 == '4' || v6 == '6',
                v4,
                v6,
            }
        })
        .collect();
    rows.sort_unstable_by_key(|row| {
        (
            !row.known_default,
            row.interface.kind.category(),
            &row.interface.id,
        )
    });
    rows
}
