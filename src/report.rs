use std::{
    collections::BTreeSet,
    io::{self, Write},
    net::IpAddr,
};

use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Paragraph, Widget},
};

use crate::{
    cli::Format,
    model::{Address, Coverage, Family, PublicValue, Report, State},
    presentation::Group,
    render,
};

const HEADERS: [&str; 12] = [
    "KIND", "AF", "IFACE", "STATE", "ADDRESS", "PREFIX", "DEFAULT", "RX", "TX", "SPEED", "MTU",
    "MAC",
];
const NUMERIC: [usize; 6] = [1, 5, 7, 8, 9, 10];
const LEGEND: [&str; 2] = [
    "DEFAULT  4/6 = known default-route membership; ? = uncertain; - = absent",
    "RX/TX  ~1 s snapshot rates; SPEED  driver-reported link capacity; - = unavailable",
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Kind {
    Wifi,
    Vpn,
    Eth,
    Virt,
    Lo,
    Unknown,
    Pub,
}

impl Kind {
    fn token(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Vpn => "vpn",
            Self::Eth => "eth",
            Self::Virt => "virt",
            Self::Lo => "lo",
            Self::Unknown => "unknown",
            Self::Pub => "pub",
        }
    }
}

impl From<Group> for Kind {
    fn from(group: Group) -> Self {
        match group {
            Group::Wireless => Self::Wifi,
            Group::Tunnel => Self::Vpn,
            Group::Copper | Group::Fiber | Group::Ethernet => Self::Eth,
            Group::Virtual => Self::Virt,
            Group::Loopback => Self::Lo,
            Group::Unknown => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum RouteStatus {
    Present,
    #[default]
    Absent,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Routes {
    v4: RouteStatus,
    v6: RouteStatus,
}

impl Routes {
    fn known(self) -> bool {
        self.v4 == RouteStatus::Present || self.v6 == RouteStatus::Present
    }

    fn token(self) -> String {
        let mut value = String::new();
        for (status, family) in [(self.v4, '4'), (self.v6, '6')] {
            if status == RouteStatus::Present {
                value.push(family);
            }
        }
        if self.v4 == RouteStatus::Uncertain || self.v6 == RouteStatus::Uncertain {
            value.push('?');
        }
        if value.is_empty() {
            value.push('-');
        }
        value
    }
}

fn membership(coverage: &Coverage<BTreeSet<u32>>, index: u32) -> RouteStatus {
    match coverage {
        Coverage::Complete(set) | Coverage::Incomplete { value: set, .. }
            if set.contains(&index) =>
        {
            RouteStatus::Present
        }
        Coverage::Complete(_) => RouteStatus::Absent,
        _ => RouteStatus::Uncertain,
    }
}

#[derive(Clone, Debug)]
pub struct Row<'a> {
    kind: Kind,
    first: bool,
    name: Option<&'a [u8]>,
    state: Option<State>,
    family: Option<Family>,
    ip: Option<IpAddr>,
    scope: Option<u32>,
    prefix: Option<u8>,
    routes: Routes,
    rx: Option<f64>,
    tx: Option<f64>,
    speed: Option<u64>,
    mtu: Option<u32>,
    mac: Option<&'a [u8]>,
}

pub fn rows(report: &Report) -> Vec<Row<'_>> {
    let mut interfaces: Vec<_> = report
        .after
        .interfaces
        .iter()
        .map(|interface| {
            let kind = Kind::from(interface.kind.category());
            let routes = Routes {
                v4: membership(&report.defaults.v4, interface.id.index),
                v6: membership(&report.defaults.v6, interface.id.index),
            };
            (kind, routes, interface)
        })
        .collect();
    let default_kinds: BTreeSet<_> = interfaces
        .iter()
        .filter(|(_, routes, _)| routes.known())
        .map(|(kind, _, _)| *kind)
        .collect();
    interfaces.sort_unstable_by_key(|(kind, routes, interface)| {
        (
            !default_kinds.contains(kind),
            *kind,
            !routes.known(),
            &interface.id,
        )
    });

    let mut rows = Vec::new();
    for (kind, routes, interface) in interfaces {
        let rates = report.rates.get(&interface.id);
        let addresses = render::sorted_addresses(interface);
        for (i, address) in addresses
            .into_iter()
            .map(Some)
            .chain(interface.addresses.is_empty().then_some(None))
            .enumerate()
        {
            rows.push(Row {
                kind,
                first: i == 0,
                name: Some(&interface.id.name),
                state: Some(interface.state),
                family: address.map(|a| family(a.ip)),
                ip: address.map(|a| a.ip),
                scope: address.and_then(|a| a.scope_id),
                prefix: address.and_then(prefix),
                routes,
                rx: rates.and_then(|r| r.rx),
                tx: rates.and_then(|r| r.tx),
                speed: interface.speed_bps.filter(|n| *n > 0),
                mtu: interface.mtu.filter(|n| *n > 0),
                mac: interface.link_address.as_deref().filter(|bytes| {
                    bytes.iter().any(|b| *b != 0) && bytes.iter().any(|b| *b != 255)
                }),
            });
        }
    }
    for (family, value) in [
        (Family::V4, &report.public.v4),
        (Family::V6, &report.public.v6),
    ] {
        rows.push(Row {
            kind: Kind::Pub,
            first: true,
            name: None,
            state: None,
            family: Some(family),
            ip: match value {
                PublicValue::Ready(ip) => Some(*ip),
                _ => None,
            },
            scope: None,
            prefix: None,
            routes: Routes::default(),
            rx: None,
            tx: None,
            speed: None,
            mtu: None,
            mac: None,
        });
    }
    rows
}

fn family(ip: IpAddr) -> Family {
    if ip.is_ipv4() { Family::V4 } else { Family::V6 }
}

fn prefix(address: &Address) -> Option<u8> {
    address
        .prefix
        .filter(|n| *n <= if address.ip.is_ipv4() { 32 } else { 128 })
}

pub(crate) fn token(bytes: &[u8]) -> String {
    let mut token = String::new();
    for ch in bytes
        .split(|byte| *byte == b'\\')
        .map(render::escape)
        .collect::<Vec<_>>()
        .join("\\x5c")
        .chars()
    {
        if ch.is_whitespace() {
            for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
                token.push_str(&format!("\\x{byte:02x}"));
            }
        } else {
            token.push(ch);
        }
    }
    token
}

fn optional<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".into(), |value| value.to_string())
}

fn valid_rate(value: Option<f64>) -> Option<f64> {
    value.filter(|v| v.is_finite() && *v >= 0.0)
}

fn rate(value: Option<f64>, pretty: bool) -> String {
    valid_rate(value).map_or_else(
        || "-".into(),
        |value| {
            if pretty {
                render::bit_rate(Some(value))
            } else {
                format!("{value:.0}")
            }
        },
    )
}

impl Row<'_> {
    fn fields(&self, pretty: bool) -> [String; 12] {
        let name = self.name.filter(|n| !n.is_empty()).map(token);
        let address = self.ip.map(|ip| {
            let mut value = ip.to_string();
            if let IpAddr::V6(ip) = ip {
                let zone = self
                    .scope
                    .filter(|scope| *scope > 0)
                    .map(|scope| scope.to_string())
                    .or_else(|| {
                        (ip.is_unicast_link_local()
                            || (ip.is_multicast() && ip.octets()[1] & 0x0f <= 2))
                            .then(|| name.clone())
                            .flatten()
                    });
                if let Some(zone) = zone {
                    value.push('%');
                    value.push_str(&zone);
                }
            }
            value
        });
        let mac = self.mac.map(|bytes| {
            bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        });
        [
            self.kind.token().into(),
            optional(self.family.map(|f| if f == Family::V4 { 4 } else { 6 })),
            optional(name),
            optional(self.state.map(|s| match s {
                State::Up => "up",
                State::Down => "down",
                State::Unknown => "unknown",
            })),
            optional(address),
            optional(self.prefix),
            self.routes.token(),
            rate(self.rx, pretty),
            rate(self.tx, pretty),
            if pretty {
                rate(self.speed.map(|s| s as f64), true)
            } else {
                optional(self.speed)
            },
            optional(self.mtu),
            optional(mac),
        ]
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Output {
    pub terminal: bool,
    pub color: bool,
}

impl Output {
    pub fn write(self, format: Format, rows: &[Row<'_>], writer: impl Write) -> io::Result<()> {
        match format {
            Format::Plain => plain(rows, writer),
            Format::Auto if !self.terminal => plain(rows, writer),
            _ => pretty(rows, self.color, writer),
        }
    }
}

pub fn plain(rows: &[Row<'_>], mut writer: impl Write) -> io::Result<()> {
    writer.write_all(format!("# {}\n", HEADERS.join("  ")).as_bytes())?;
    for row in rows {
        writer.write_all(format!("{}\n", row.fields(false).join("  ")).as_bytes())?;
    }
    Ok(())
}

pub fn pretty(rows: &[Row<'_>], color: bool, mut writer: impl Write) -> io::Result<()> {
    let fields: Vec<_> = rows.iter().map(|row| row.fields(true)).collect();
    let headers = HEADERS.map(str::to_owned);
    let widths = widths(&headers, &fields);
    let table_width = widths.iter().sum::<usize>() + (HEADERS.len() - 1) * 2;
    let mut lines = vec![
        line(&headers, &widths, |_| Style::new().bold()),
        Line::raw("─".repeat(table_width)),
    ];
    let mut previous = None;
    for (row, fields) in rows.iter().zip(&fields) {
        if previous.is_some_and(|kind| kind != row.kind) {
            lines.push(Line::default());
        }
        previous = Some(row.kind);
        lines.push(line(fields, &widths, |column| {
            if row.kind == Kind::Pub && column == 4 && row.ip.is_some() {
                Style::new().bold()
            } else if !row.first && matches!(column, 0 | 2 | 3 | 6..=11) {
                Style::new().dim()
            } else if row.routes.known() && matches!(column, 2 | 6) {
                Style::new().fg(Color::Cyan).bold()
            } else {
                Style::default()
            }
        }));
    }
    lines.push(Line::default());
    lines.extend(LEGEND.map(Line::raw));
    let width = lines.iter().map(Line::width).max().unwrap_or_default();
    let dimension = |n| {
        u16::try_from(n).map_err(|_| io::Error::other("report exceeds Ratatui buffer dimensions"))
    };
    let bounds = Rect::new(0, 0, dimension(width)?, dimension(lines.len())?);
    let mut buffer = Buffer::empty(bounds);
    Paragraph::new(Text::from(lines)).render(bounds, &mut buffer);
    writer.write_all(serialize(&buffer, color).as_bytes())
}

fn widths(headers: &[String; 12], fields: &[[String; 12]]) -> [usize; 12] {
    std::array::from_fn(|i| {
        fields
            .iter()
            .map(|row| Span::raw(row[i].as_str()).width())
            .fold(headers[i].len(), usize::max)
    })
}

fn line<'a>(
    fields: &'a [String; 12],
    widths: &[usize; 12],
    style: impl Fn(usize) -> Style,
) -> Line<'a> {
    let mut spans = Vec::new();
    for (i, (value, width)) in fields.iter().zip(widths).enumerate() {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        let cells = Span::raw(value.as_str()).width();
        let padding = Span::raw(" ".repeat(width - cells));
        let field = Span::styled(value.as_str(), style(i));
        if NUMERIC.contains(&i) {
            spans.extend([padding, field]);
        } else {
            spans.extend([field, padding]);
        }
    }
    Line::from(spans)
}

fn serialize(buffer: &Buffer, color: bool) -> String {
    let mut output = String::new();
    for cells in buffer.content().chunks(usize::from(buffer.area.width)) {
        let end = cells
            .iter()
            .rposition(|cell| cell.symbol() != " ")
            .map_or(0, |i| i + 1);
        let mut x = 0;
        let mut active = (Color::Reset, Modifier::empty());
        while x < end {
            let cell = &cells[x];
            let next = (cell.fg, cell.modifier);
            if color && active != next {
                if active != (Color::Reset, Modifier::empty()) {
                    output.push_str("\x1b[0m");
                }
                if next.0 == Color::Cyan {
                    output.push_str("\x1b[36m");
                }
                if next.1.contains(Modifier::BOLD) {
                    output.push_str("\x1b[1m");
                }
                if next.1.contains(Modifier::DIM) {
                    output.push_str("\x1b[2m");
                }
                active = next;
            }
            let symbol = cell.symbol();
            output.push_str(symbol);
            x += Span::raw(symbol).width().max(1);
        }
        if color && active != (Color::Reset, Modifier::empty()) {
            output.push_str("\x1b[0m");
        }
        output.push('\n');
    }
    output
}
