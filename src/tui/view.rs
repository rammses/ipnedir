use std::{cmp::Reverse, net::IpAddr, sync::Arc, time::Instant};

use ratatui::{
    Frame as TerminalFrame,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Cell, Paragraph, Row as TableRow, Table, Wrap},
};

use crate::{
    model::{Coverage, Defaults, InterfaceId, Route, State},
    presentation::{self, Row},
    public::Observation,
    render,
    route_report::{Interfaces, entries},
};

use super::{input::Key, sampler::Frame};

pub(super) struct PublicStatus<'a> {
    pub offline: bool,
    pub addresses: &'a [Option<Observation>; 2],
    pub lookup: Option<(Instant, &'a Defaults)>,
}

#[derive(Default)]
pub(super) struct View {
    pub latest: Option<Arc<Frame>>,
    pub selected: Option<InterfaceId>,
    pub error: Option<String>,
    frozen: Option<Arc<Frame>>,
    displayed_public: [Option<Observation>; 2],
    paused: bool,
    help: bool,
    details: bool,
    routes: bool,
    route_scroll: usize,
    route_sort: RouteSort,
    scroll: usize,
    index: usize,
}

impl View {
    pub fn visible(&self) -> Option<&Frame> {
        if self.paused {
            self.frozen.as_deref()
        } else {
            self.latest.as_deref()
        }
    }

    fn rows(&self) -> Vec<Row<'_>> {
        self.visible().map_or_else(Vec::new, |frame| {
            presentation::ordered(&frame.snapshot, &frame.defaults)
        })
    }

    fn reconcile(&mut self) {
        let rows = self.rows();
        let index = rows
            .iter()
            .position(|row| Some(&row.interface.id) == self.selected.as_ref())
            .unwrap_or(self.index.min(rows.len().saturating_sub(1)));
        let selected = rows.get(index).map(|row| row.interface.id.clone());
        if self.selected != selected {
            self.scroll = 0;
        }
        self.selected = selected;
        self.index = index;
    }

    pub fn update(&mut self, frame: Arc<Frame>) {
        self.latest = Some(frame);
        self.error = None;
        self.reconcile();
    }

    pub fn key(&mut self, key: Key) -> bool {
        match key {
            Key::Quit => return false,
            Key::Escape if self.help => self.help = false,
            Key::Escape if self.routes => self.routes = false,
            Key::Escape => return false,
            Key::Help => self.help = !self.help,
            _ if self.help => {}
            Key::Routes => self.routes = !self.routes,
            Key::SortRoutes if self.routes => {
                self.route_sort = self.route_sort.next();
                self.route_scroll = 0;
            }
            Key::SortRoutes => {}
            Key::Tab if !self.routes => self.details = !self.details,
            Key::Pause => {
                self.paused = !self.paused;
                self.frozen = if self.paused {
                    self.latest.clone()
                } else {
                    None
                };
                self.reconcile();
            }
            _ if self.routes => self.route_scroll = navigate(key, self.route_scroll),
            _ if self.details => self.scroll = navigate(key, self.scroll),
            _ => {
                let rows = self.rows();
                let index = navigate(key, self.index).min(rows.len().saturating_sub(1));
                let selected = rows.get(index).map(|row| row.interface.id.clone());
                if selected != self.selected {
                    self.scroll = 0;
                }
                self.selected = selected;
                self.index = index;
            }
        }
        true
    }

    pub fn draw(
        &mut self,
        target: &mut TerminalFrame<'_>,
        public: PublicStatus<'_>,
        color: bool,
        now: Instant,
    ) {
        let PublicStatus {
            offline,
            addresses,
            lookup,
        } = public;
        if !self.paused {
            self.displayed_public = *addresses;
        }
        let addresses = self.displayed_public;
        let area = target.area();
        if area.width < 80 || area.height < 24 {
            target.render_widget(
                Paragraph::new("Resize to at least 80 × 24. Press q to quit.")
                    .wrap(Wrap { trim: true }),
                area,
            );
            return;
        }
        let accent = if color {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default()
        };
        let [header, body, footer] = Layout::vertical([
            Constraint::Length(if cfg!(target_os = "linux") { 7 } else { 6 }),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .areas(area);
        let [table_area, detail_area] = if area.width >= 120 {
            Layout::horizontal([Constraint::Percentage(57), Constraint::Percentage(43)]).areas(body)
        } else {
            Layout::vertical([Constraint::Percentage(52), Constraint::Percentage(48)]).areas(body)
        };
        let visible = self.visible();
        let rows = self.rows();
        let up = rows
            .iter()
            .filter(|r| r.interface.state == State::Up)
            .count();
        let down = rows
            .iter()
            .filter(|r| r.interface.state == State::Down)
            .count();
        let age = |at| now.saturating_duration_since(at).as_secs();
        let sample_status = match visible {
            Some(frame) => format!(
                "{} interfaces · {up} up · {down} down · {} unknown · {} {}s",
                rows.len(),
                rows.len() - up - down,
                if self.paused {
                    "Paused"
                } else if self.error.is_some() || age(frame.at) >= 3 {
                    "Stale"
                } else {
                    "Sample"
                },
                age(frame.at),
            ),
            None if self.paused => "Paused · waiting for first sample".to_owned(),
            None => "Collecting interface inventory…".to_owned(),
        };
        let is_stale = !self.paused
            && (self.error.is_some() || visible.is_some_and(|frame| age(frame.at) >= 3));
        let coverage = visible.map_or_else(String::new, |frame| {
            format!(
                "Routes{} · IPv4 {} · IPv6 {}",
                if is_stale { " (last sample)" } else { "" },
                coverage(&frame.defaults.v4),
                coverage(&frame.defaults.v6)
            )
        });
        let mut egress = if offline {
            "Public · offline".to_owned()
        } else {
            let public_value = |value: Option<Observation>| match value {
                Some(value) => format!("{} ({}s)", value.ip, age(value.at)),
                None if lookup.is_none_or(|(started, _)| age(started) < 3) => "pending".into(),
                None => "unavailable".into(),
            };
            format!(
                "Last public IPv4 · {}\nLast public IPv6 · {}",
                public_value(addresses[0]),
                public_value(addresses[1])
            )
        };
        if let Some((_, defaults)) = lookup
            && addresses.iter().any(Option::is_some)
            && visible.is_some_and(|frame| {
                route_changed(&defaults.v4, &frame.defaults.v4)
                    || route_changed(&defaults.v6, &frame.defaults.v6)
            })
        {
            egress.push_str(" · route changed");
        }
        if cfg!(target_os = "linux") {
            let rate = visible
                .filter(|_| !is_stale)
                .and_then(|frame| frame.tcp_retransmit_rate);
            egress.push_str(&format!(
                "\nTCP retransmits (netns) · {}",
                event_rate(rate, "seg/s")
            ));
        }
        target.render_widget(
            Paragraph::new(format!("{sample_status}\n{coverage}\n{egress}"))
                .block(Block::bordered().title(" ipnedir ").border_style(accent)),
            header,
        );
        let mut status = self
            .error
            .clone()
            .unwrap_or_else(|| "Default  4/6 member  - absent  ? uncertain".to_owned());
        if visible.is_some_and(|frame| frame.histories.len() < rows.len()) {
            status.push_str(" · History limited to 512 interfaces");
        }
        let controls = if self.routes {
            "↑/↓ Scroll   PgUp/PgDn Page   s Sort   r/Esc Back   Space Pause   q Quit"
        } else {
            "↑/↓ Select or scroll   Tab Focus   r Routes   Space Pause   ? Help   q Quit"
        };
        target.render_widget(Paragraph::new(format!("{status}\n{controls}")), footer);
        if self.help {
            target.render_widget(Paragraph::new(
                "↑/↓ or j/k   Select an interface or scroll details\nPage Up/Down, Home/End   Navigate focused pane\nTab   Toggle pane focus\nr   Switch between interfaces and routing table\ns   Sort routes by subnet, interface, or weight\nSpace   Pause display while sampling continues\n? or Esc   Close help\nq or Ctrl+C   Quit\n\nPublic lookups contact icanhazip at startup. Use --offline to disable them."
            ).wrap(Wrap { trim: false }).block(Block::bordered().title(" Keys ").border_style(accent)), body);
            return;
        }
        if self.routes {
            self.route_scroll = draw_routes(
                target,
                body,
                visible,
                (self.route_scroll, self.route_sort),
                accent,
                is_stale,
            );
            return;
        }
        let mut table_rows = Vec::new();
        let mut headings = Vec::new();
        let mut selected_row = 0;
        let mut previous = None;
        for row in &rows {
            let item = row.interface;
            let group = item.kind.category();
            if previous.map(|(section, _)| section) != Some(row.known_default) {
                headings.push((table_rows.len(), row.section().to_owned(), true));
                table_rows.push(TableRow::new([""]));
            }
            if previous != Some((row.known_default, group)) {
                headings.push((table_rows.len(), format!("  {}", group.label()), false));
                table_rows.push(TableRow::new([""]));
            }
            previous = Some((row.known_default, group));
            let selected = self.selected.as_ref() == Some(&item.id);
            let marker = if selected { "› " } else { "  " };
            let rates = visible
                .filter(|_| !is_stale)
                .and_then(|frame| frame.rates.get(&item.id));
            let mut cells = vec![Cell::from(format!(
                "{marker}{}",
                render::escape(&item.id.name)
            ))];
            cells.push(Cell::from(render::state_text(item.state).0));
            cells.push(Cell::from(row.badges()));
            cells.push(Cell::from(render::bit_rate(rates.and_then(|r| r.rx))));
            cells.push(Cell::from(render::bit_rate(rates.and_then(|r| r.tx))));
            cells.push(Cell::from(watch_link(item, is_stale)));
            let mut entry = TableRow::new(cells);
            if selected {
                selected_row = table_rows.len();
                entry = entry.style(Style::default().add_modifier(Modifier::REVERSED));
            }
            table_rows.push(entry);
        }
        if rows.is_empty() && visible.is_some() {
            table_rows.push(TableRow::new(["No interfaces found"]));
        }
        let skip = selected_row.saturating_sub(usize::from(table_area.height.saturating_sub(4)));
        target.render_widget(
            Table::new(
                table_rows.into_iter().skip(skip),
                [
                    Constraint::Min(12),
                    Constraint::Length(9),
                    Constraint::Length(4),
                    Constraint::Length(12),
                    Constraint::Length(12),
                    Constraint::Length(12),
                ],
            )
            .header(
                TableRow::new(["Interface", "State", "Def.", "RX", "TX", "Link"])
                    .style(accent.add_modifier(Modifier::BOLD)),
            )
            .block(Block::bordered().title(if self.details {
                " Interfaces "
            } else {
                " Interfaces [focus] "
            })),
            table_area,
        );
        for (index, heading, bold) in headings {
            if let Some(row) = index.checked_sub(skip)
                && row < usize::from(table_area.height.saturating_sub(3))
            {
                let area = ratatui::layout::Rect::new(
                    table_area.x + 1,
                    table_area.y + 2 + row as u16,
                    table_area.width.saturating_sub(2),
                    1,
                );
                let style = if bold {
                    accent.add_modifier(Modifier::BOLD)
                } else {
                    accent
                };
                target.render_widget(Paragraph::new(heading).style(style), area);
            }
        }
        let mut details = String::new();
        if let (Some(frame), Some(row)) = (visible, rows.get(self.index)) {
            let item = row.interface;
            let name = render::escape(&item.id.name);
            let kind = item.kind.subtype.as_deref().map(render::escape);
            details = format!(
                "{name} · index {}\n{}{}{}\nMTU {} · Link {}\nLink address {}\n",
                item.id.index,
                item.kind.category().label(),
                kind.map_or_else(String::new, |kind| format!(" · {kind}")),
                item.kind
                    .source
                    .map_or_else(String::new, |source| format!(" · {source}")),
                render::mtu_text(item),
                watch_link(item, is_stale),
                render::link_text(item),
            );
            if let Some((medium, source)) = item.kind.reported_medium {
                details.push_str(&format!("Driver medium {} · {source}\n", medium.label()));
            }
            if let Some(wifi) = item.wifi.as_ref().filter(|_| !is_stale) {
                let signal = wifi
                    .rssi_dbm
                    .map_or_else(|| "—".into(), |dbm| format!("{dbm} dBm"));
                details.push_str(&format!(
                    "Wi-Fi RSSI {signal}\nWi-Fi PHY RX {} · TX {}\n",
                    render::bit_rate(wifi.rx_bps.map(|bps| bps as f64)),
                    render::bit_rate(wifi.tx_bps.map(|bps| bps as f64)),
                ));
            }
            let width = usize::from(detail_area.width.saturating_sub(6)).min(60);
            let history_end = if self.paused { frame.at } else { now };
            for (label, rx) in [("RX", true), ("TX", false)] {
                let history = history(frame, &item.id, history_end, width, rx);
                details.push_str(&format!("{label} {history}\n"));
            }
            details.push_str("Traffic history · last 60s\n");
            let addresses = render::sorted_addresses(item);
            if addresses.is_empty() {
                details.push_str("No assigned addresses");
            }
            for address in addresses {
                details.push_str(&render::address_text(address, item));
                details.push('\n');
            }
            if let Some(counters) = &item.counters {
                let health = counters.health;
                details.push_str(&format!("\nLink totals{}\nErrors RX {} · TX {}\nDrops RX {} · TX {}\nRX CRC errors {}\n",
                    if is_stale { " (last sample)" } else { "" },
                    count(health.rx_errors), count(health.tx_errors),
                    count(health.rx_drops), count(health.tx_drops), count(health.rx_crc_errors),
                ));
            }
            if let Some(wifi) = item.wifi.as_ref().filter(|_| !is_stale) {
                details.push_str(&format!(
                    "Wi-Fi TX retries {} · failed {}\nWi-Fi retry rate {}\n",
                    count(wifi.tx_retries),
                    count(wifi.tx_failed),
                    event_rate(frame.wifi_retry_rates.get(&item.id).copied(), "retries/s"),
                ));
            }
        }
        let inner_width = usize::from(detail_area.width.saturating_sub(2)).max(1);
        let lines: Vec<_> = details
            .lines()
            .flat_map(|line| render::wrap(line, inner_width))
            .collect();
        self.scroll = self.scroll.min(
            lines
                .len()
                .saturating_sub(usize::from(detail_area.height.saturating_sub(2))),
        );
        target.render_widget(
            Paragraph::new(
                lines
                    .into_iter()
                    .skip(self.scroll)
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .block(Block::bordered().title(if self.details {
                " Details [focus] "
            } else {
                " Details "
            })),
            detail_area,
        );
    }
}

#[derive(Clone, Copy, Default)]
enum RouteSort {
    #[default]
    Subnet,
    Interface,
    Weight,
}

impl RouteSort {
    fn next(self) -> Self {
        match self {
            Self::Subnet => Self::Interface,
            Self::Interface => Self::Weight,
            Self::Weight => Self::Subnet,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Subnet => "Subnet",
            Self::Interface => "Interface",
            Self::Weight => "Weight",
        }
    }

    fn order(self, routes: &mut [&Route], interfaces: &Interfaces<'_>) {
        let subnet = |route: &Route| {
            let network = match route.destination {
                IpAddr::V4(ip) => {
                    let mask = u32::MAX
                        .checked_shl(32 - u32::from(route.prefix))
                        .unwrap_or(0);
                    IpAddr::from((u32::from(ip) & mask).to_be_bytes())
                }
                IpAddr::V6(ip) => {
                    let mask = u128::MAX
                        .checked_shl(128 - u32::from(route.prefix))
                        .unwrap_or(0);
                    IpAddr::from((u128::from(ip) & mask).to_be_bytes())
                }
            };
            (network, route.prefix)
        };
        // Seed every mode with subnet order, so equal primary keys retain
        // deterministic prefix and nexthop ordering.
        routes.sort_by_key(|route| (subnet(route), *route));
        match self {
            Self::Subnet => {}
            Self::Interface => routes.sort_by_key(|route| {
                let name = interfaces.raw_name(route.interface);
                (
                    name.is_none(),
                    name,
                    route.interface.is_none(),
                    route.interface,
                )
            }),
            Self::Weight => routes.sort_by_key(|route| Reverse(route.weight)),
        }
    }
}

fn draw_routes(
    target: &mut TerminalFrame<'_>,
    area: ratatui::layout::Rect,
    frame: Option<&Frame>,
    (scroll, sort): (usize, RouteSort),
    accent: Style,
    stale: bool,
) -> usize {
    let Some(frame) = frame else {
        target.render_widget(
            Paragraph::new("Collecting routes…").block(Block::bordered().title(" Routing table ")),
            area,
        );
        return 0;
    };
    let v4 = entries(&frame.routes.v4);
    let v6 = entries(&frame.routes.v6);
    let total = v4.len() + v6.len();
    let [status, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
    let summary = format!(
        "IPv4 {} ({}) · IPv6 {} ({}){}",
        v4.len(),
        coverage(&frame.routes.v4),
        v6.len(),
        coverage(&frame.routes.v6),
        if stale { " · last sample" } else { "" },
    );
    target.render_widget(Paragraph::new(summary), status);
    let block = Block::bordered().title(" Routing table ");
    if total == 0 {
        let message = if matches!(frame.routes.v4, Coverage::Complete(_))
            && matches!(frame.routes.v6, Coverage::Complete(_))
        {
            "No routes found"
        } else {
            "No route entries available"
        };
        target.render_widget(Paragraph::new(message).block(block), body);
        return 0;
    }

    let page = usize::from(body.height.saturating_sub(3)).max(1);
    let scroll = scroll.min(total.saturating_sub(page));
    let interfaces = Interfaces::new(Some(&frame.snapshot));
    let mut ordered: Vec<_> = v4.iter().chain(v6).collect();
    sort.order(&mut ordered, &interfaces);
    let show_weight = matches!(sort, RouteSort::Weight);
    let reserved = if show_weight { 28 } else { 22 };
    let destination_width = ((area.width - reserved) / 2).min(43);
    let gateway_width = (area.width - reserved - destination_width).min(39);
    let rows = ordered.into_iter().skip(scroll).take(page).map(|route| {
        let destination = format!("{}/{}", route.destination, route.prefix);
        let gateway = match (route.gateway, route.nexthop, route.kind) {
            (Some(gateway), _, _) => gateway.to_string(),
            (_, Some(id), _) => format!("nhid {id}"),
            (_, _, "unicast") if route.interface.is_some() => "on-link".into(),
            (_, _, "unicast") => "-".into(),
            (_, _, kind) => kind.into(),
        };
        let mut cells = vec![
            route_cell(&destination, destination_width),
            route_cell(&gateway, gateway_width),
            interfaces.name(route.interface),
        ];
        if show_weight {
            cells.push(count(route.weight));
        }
        TableRow::new(cells)
    });
    let mut columns = vec![
        Constraint::Length(destination_width),
        Constraint::Length(gateway_width),
        Constraint::Min(16),
    ];
    let mut labels = vec!["Destination", "Gateway", "Interface"];
    if show_weight {
        columns.push(Constraint::Length(5));
        labels.push("Wt");
    }
    target.render_widget(
        Table::new(rows, columns)
            .header(TableRow::new(labels).style(accent))
            .block(block.title(format!(
                " Routing table · Sort: {} · {}–{} of {} ",
                sort.label(),
                scroll + 1,
                (scroll + page).min(total),
                total
            ))),
        body,
    );
    scroll
}

// Routes and gateways are ASCII IP addresses, prefixes or kernel labels.
fn route_cell(value: &str, width: u16) -> String {
    let width = usize::from(width);
    if value.len() > width {
        format!("{}…", &value[..width - 1])
    } else {
        value.to_owned()
    }
}

fn watch_link(item: &crate::model::Interface, stale: bool) -> String {
    if stale {
        return "—".into();
    }
    if let Some(bps) = item
        .wifi
        .as_ref()
        .and_then(|wifi| wifi.tx_bps.or(wifi.rx_bps))
    {
        return render::bit_rate(Some(bps as f64));
    }
    if item.speed_bps.is_some_and(|speed| speed > 0) {
        render::speed_text(item)
    } else {
        "—".into()
    }
}

fn count<T: std::fmt::Display>(count: Option<T>) -> String {
    count.map_or_else(|| "—".into(), |n| n.to_string())
}

fn event_rate(rate: Option<f64>, units: &str) -> String {
    rate.map_or_else(|| "—".into(), |rate| format!("{rate:.1} {units}"))
}

fn navigate(key: Key, position: usize) -> usize {
    match key {
        Key::Up => position.saturating_sub(1),
        Key::Down => position.saturating_add(1),
        Key::PageUp => position.saturating_sub(8),
        Key::PageDown => position.saturating_add(8),
        Key::Home => 0,
        Key::End => usize::MAX,
        _ => position,
    }
}

fn coverage<T>(value: &crate::model::Coverage<T>) -> &'static str {
    use crate::model::Coverage::*;
    match value {
        Complete(_) => "complete",
        Incomplete { .. } => "incomplete",
        Unavailable(_) => "unavailable",
    }
}

fn route_changed<T: Eq>(a: &crate::model::Coverage<T>, b: &crate::model::Coverage<T>) -> bool {
    use crate::model::Coverage::*;
    fn known<T>(value: &crate::model::Coverage<T>) -> Option<&T> {
        match value {
            Complete(set) | Incomplete { value: set, .. } => Some(set),
            Unavailable(_) => None,
        }
    }
    known(a) != known(b)
}

fn history(frame: &Frame, id: &InterfaceId, now: Instant, width: usize, rx: bool) -> String {
    let mut buckets = vec![None::<f64>; width];
    if let Some(points) = frame.histories.get(id) {
        for point in points {
            let age = now.saturating_duration_since(point.at).as_secs() as usize;
            if age < 60 && width > 0 {
                let slot = width - 1 - age * width / 60;
                let rate = point.rate.and_then(|r| if rx { r.rx } else { r.tx });
                if let Some(rate) = rate {
                    buckets[slot] = Some(buckets[slot].map_or(rate, |old| old.max(rate)));
                }
            }
        }
    }
    let peak = buckets.iter().flatten().copied().fold(0.0, f64::max);
    let bars = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    buckets
        .into_iter()
        .map(|rate| match rate {
            Some(rate) if peak > 0.0 => bars[((rate / peak) * 7.0).round() as usize],
            Some(_) => '▁',
            None => ' ',
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ratatui::{Terminal, backend::TestBackend};

    use super::*;
    use crate::{
        model::{Coverage, Interface, Snapshot},
        presentation::{Group, LinkKind},
    };

    fn sample(now: Instant, default: u32) -> Arc<Frame> {
        let interface = |index: u32, name: &[u8], group| Interface {
            id: InterfaceId {
                index,
                name: name.into(),
            },
            state: State::Up,
            kind: LinkKind {
                group,
                ..LinkKind::default()
            },
            addresses: Vec::new(),
            link_address: None,
            mtu: Some(1500),
            counters: None,
            wifi: None,
            speed_bps: None,
        };
        Arc::new(Frame {
            snapshot: Snapshot {
                interfaces: vec![
                    interface(1, b"loop", Group::Loopback),
                    interface(2, b"wireless", Group::Wireless),
                ],
            },
            defaults: Defaults {
                v4: Coverage::Complete([default].into()),
                v6: Coverage::Unavailable("not available".into()),
            },
            rates: BTreeMap::new(),
            routes: crate::model::RoutingTable {
                v4: Coverage::Complete(Vec::new()),
                v6: Coverage::Complete(Vec::new()),
            },
            wifi_retry_rates: BTreeMap::new(),
            tcp_retransmit_rate: None,
            histories: BTreeMap::new(),
            at: now,
        })
    }

    fn contents(view: &mut View, width: u16, height: u16, now: Instant) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|frame| {
                view.draw(
                    frame,
                    PublicStatus {
                        offline: true,
                        addresses: &[None; 2],
                        lookup: None,
                    },
                    false,
                    now,
                )
            })
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .chunks(usize::from(width))
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn route_sort_uses_masked_subnets_interface_names_and_reported_weights() {
        let frame = sample(Instant::now(), 2);
        let names = Interfaces::new(Some(&frame.snapshot));
        let route = |ip: &str, prefix, interface, weight| Route {
            destination: ip.parse().unwrap(),
            prefix,
            gateway: None,
            interface,
            table: None,
            metric: None,
            nexthop: None,
            weight,
            kind: "unicast",
        };
        let broad = route("10.0.99.20", 16, Some(2), Some(2));
        let narrow = route("10.0.0.0", 24, Some(1), Some(1));
        let default = route("::", 0, None, None);
        let heavier = route("2001:db8::2", 128, Some(1), Some(5));
        let mut ordered = [&default, &narrow, &broad, &heavier];
        RouteSort::Subnet.order(&mut ordered, &names);
        assert_eq!(ordered, [&broad, &narrow, &default, &heavier]);
        RouteSort::Interface.order(&mut ordered, &names);
        assert_eq!(ordered, [&narrow, &heavier, &broad, &default]);
        RouteSort::Weight.order(&mut ordered, &names);
        assert_eq!(ordered, [&heavier, &broad, &narrow, &default]);
    }

    #[test]
    fn route_view_shows_ipv6_gateway_and_returns_to_interfaces() {
        let now = Instant::now();
        let mut frame = sample(now, 2);
        Arc::get_mut(&mut frame).unwrap().routes.v6 =
            Coverage::Complete(vec![crate::model::Route {
                destination: "2001:db8::".parse().unwrap(),
                prefix: 64,
                gateway: Some("2001:db8:abcd:1234:4567:8989:aaaa:bbbb".parse().unwrap()),
                interface: Some(2),
                table: Some(100),
                metric: Some(24),
                nexthop: None,
                weight: None,
                kind: "unicast",
            }]);
        let mut view = View::default();
        view.update(frame);
        assert!(view.key(Key::Routes));
        let screen = contents(&mut view, 80, 24, now);
        assert!(screen.contains("2001:db8::/64"));
        let line = screen
            .lines()
            .find(|line| line.contains("2001:db8::/64"))
            .unwrap();
        assert!(line.contains("2001:db8:abcd:1234:4567:8989…"));
        assert!(line.contains("wireless"));
        assert!(
            contents(&mut view, 120, 24, now).contains("2001:db8:abcd:1234:4567:8989:aaaa:bbbb")
        );
        assert!(view.key(Key::SortRoutes));
        assert!(contents(&mut view, 80, 24, now).contains("Sort: Interface"));
        assert!(view.key(Key::SortRoutes));
        assert!(contents(&mut view, 80, 24, now).contains("Sort: Weight"));
        assert!(view.key(Key::SortRoutes));
        assert!(contents(&mut view, 80, 24, now).contains("Sort: Subnet"));
        assert!(view.key(Key::Escape));
        assert!(!view.routes);
        assert!(contents(&mut view, 80, 24, now).contains("Interfaces"));
    }

    #[test]
    fn dashboard_link_shows_wifi_phy_rate_without_ethtool_speed() {
        let now = Instant::now();
        let mut frame = sample(now, 2);
        let item = &mut Arc::get_mut(&mut frame).unwrap().snapshot.interfaces[1];
        item.wifi = Some(crate::model::WifiStation {
            at: now,
            peer: [0; 6],
            connected_seconds: Some(10),
            rssi_dbm: Some(-60),
            rx_bps: Some(720_000_000),
            tx_bps: Some(1_200_000_000),
            tx_retries: Some(44),
            tx_failed: Some(2),
        });
        assert_eq!(watch_link(item, false), "1.2 Gbit/s");
        assert_eq!(watch_link(item, true), "—");
        item.wifi.as_mut().unwrap().tx_bps = None;
        assert_eq!(watch_link(item, false), "720.0 Mbit/s");
        item.wifi = None;
        item.speed_bps = Some(1_000_000_000);
        assert_eq!(watch_link(item, false), "1.0 Gbit/s");
    }

    #[test]
    fn dashboard_layout_preserves_group_headings_and_selected_identity() {
        let now = Instant::now();
        let mut view = View::default();
        view.update(sample(now, 2));
        assert_eq!(view.selected.as_ref().unwrap().index, 2);
        let wide = contents(&mut view, 120, 28, now);
        assert!(wide.contains("Known default routes"));
        assert!(wide.contains("Remaining interfaces"));
        assert!(
            wide.lines()
                .any(|line| line.contains("› wireless") && line.contains("4 ?"))
        );
        view.key(Key::Pause);
        view.update(sample(now, 1));
        assert!(contents(&mut view, 90, 24, now).contains("Paused"));
        assert_eq!(
            view.visible().unwrap().defaults.v4,
            Coverage::Complete([2].into())
        );
        view.key(Key::Pause);
        assert_eq!(
            view.visible().unwrap().defaults.v4,
            Coverage::Complete([1].into())
        );
        assert_eq!(view.selected.as_ref().unwrap().index, 2);
        assert!(contents(&mut view, 78, 20, now).contains("Resize to at least"));
    }
}
