use std::{
    collections::BTreeMap,
    io::{self, Write},
};

use crate::{
    model::{Coverage, Route, RoutingTable, Snapshot},
    report::token,
};

pub(crate) fn entries(routes: &Coverage<Vec<Route>>) -> &[Route] {
    match routes {
        Coverage::Complete(rows) | Coverage::Incomplete { value: rows, .. } => rows,
        Coverage::Unavailable(_) => &[],
    }
}

pub(crate) struct Interfaces<'a>(BTreeMap<u32, &'a [u8]>);

impl<'a> Interfaces<'a> {
    pub(crate) fn new(snapshot: Option<&'a Snapshot>) -> Self {
        Self(
            snapshot
                .into_iter()
                .flat_map(|snapshot| &snapshot.interfaces)
                .map(|item| (item.id.index, item.id.name.as_slice()))
                .collect(),
        )
    }

    pub(crate) fn raw_name(&self, index: Option<u32>) -> Option<&'a [u8]> {
        self.0.get(&index?).copied().filter(|name| !name.is_empty())
    }

    pub(crate) fn name(&self, index: Option<u32>) -> String {
        index.map_or_else(
            || "-".into(),
            |index| {
                self.raw_name(Some(index))
                    .map_or_else(|| format!("#{index}"), token)
            },
        )
    }
}

pub(crate) fn write(
    routes: &RoutingTable,
    interfaces: &Interfaces<'_>,
    mut out: impl Write,
) -> io::Result<()> {
    writeln!(out, "# AF DESTINATION GATEWAY IFACE TABLE METRIC TYPE NHID")?;
    for (family, coverage) in [(4, &routes.v4), (6, &routes.v6)] {
        for route in entries(coverage) {
            let gateway = route
                .gateway
                .map_or_else(|| "-".into(), |ip| ip.to_string());
            let number =
                |value: Option<u32>| value.map_or_else(|| "-".into(), |value| value.to_string());
            writeln!(
                out,
                "{family} {}/{} {gateway} {} {} {} {} {}",
                route.destination,
                route.prefix,
                interfaces.name(route.interface),
                number(route.table),
                number(route.metric),
                route.kind,
                number(route.nexthop)
            )?;
        }
    }
    out.flush()
}
