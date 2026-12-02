use std::net::IpAddr;

use crate::model::{Address, Interface, State};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Style {
    pub color: bool,
}

impl Style {
    pub fn detect(terminal: bool, no_color_present: bool, term_dumb: bool) -> Style {
        Style {
            color: terminal && !no_color_present && !term_dumb,
        }
    }
}

pub(crate) fn wrap(value: &str, width: usize) -> Vec<&str> {
    use ratatui::{style::Style, text::Span};
    let mut lines = Vec::new();
    let mut start = 0;
    let mut used = 0;
    let span = Span::raw(value);
    let mut index = 0;
    for grapheme in span.styled_graphemes(Style::default()) {
        let cells = Span::raw(grapheme.symbol).width();
        if used + cells > width && index > start {
            lines.push(&value[start..index]);
            start = index;
            used = 0;
        }
        used += cells;
        index += grapheme.symbol.len();
    }
    lines.push(&value[start..]);
    lines
}

pub(crate) fn state_text(state: State) -> (&'static str, &'static str) {
    match state {
        State::Up => ("[UP]", "\x1b[32m"),
        State::Down => ("[DOWN]", "\x1b[31m"),
        State::Unknown => ("[UNKNOWN]", "\x1b[33m"),
    }
}

pub(crate) fn sorted_addresses(interface: &Interface) -> Vec<&Address> {
    let mut addresses: Vec<_> = interface.addresses.iter().collect();
    addresses.sort_by_key(|a| (a.ip, a.scope_id, a.prefix));
    addresses
}

pub(crate) fn link_text(interface: &Interface) -> String {
    interface
        .link_address
        .as_ref()
        .filter(|bytes| bytes.iter().any(|b| *b != 0) && bytes.iter().any(|b| *b != 255))
        .map(|bytes| {
            bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        })
        .unwrap_or_else(|| "unavailable".into())
}

pub(crate) fn mtu_text(interface: &Interface) -> String {
    interface
        .mtu
        .filter(|mtu| *mtu > 0)
        .map(|mtu| mtu.to_string())
        .unwrap_or_else(|| "unavailable".into())
}

pub(crate) fn speed_text(interface: &Interface) -> String {
    bit_rate(
        interface
            .speed_bps
            .filter(|speed| *speed > 0)
            .map(|speed| speed as f64),
    )
}

pub(crate) fn address_text(address: &Address, interface: &Interface) -> String {
    let mut text = address.ip.to_string();
    if let IpAddr::V6(ip) = address.ip {
        if let Some(scope) = address.scope_id.filter(|scope| *scope > 0) {
            text.push_str(&format!("%{scope}"));
        } else if ip.is_unicast_link_local() || (ip.is_multicast() && ip.octets()[1] & 0x0f <= 2) {
            let zone = if interface.id.name.is_empty() {
                interface.id.index.to_string()
            } else {
                escape(&interface.id.name)
            };
            text.push_str(&format!("%{zone}"));
        }
    }
    if let Some(prefix) = address
        .prefix
        .filter(|prefix| *prefix <= if address.ip.is_ipv4() { 32 } else { 128 })
    {
        text.push_str(&format!("/{prefix}"));
    } else {
        text.push_str(" (prefix unavailable)");
    }
    text
}

pub(crate) fn bit_rate(value: Option<f64>) -> String {
    let Some(value) = value.filter(|value| value.is_finite() && *value >= 0.0) else {
        return "unavailable".into();
    };
    let (scale, unit) = if value >= 1e9 {
        (1e9, "Gbit/s")
    } else if value >= 1e6 {
        (1e6, "Mbit/s")
    } else if value >= 1e3 {
        (1e3, "Kbit/s")
    } else {
        (1.0, "bit/s")
    };
    format!("{:.1} {unit}", value / scale)
}

/// Lossless, bytewise escaping for invalid UTF-8 and terminal controls, including
/// C1 and Unicode direction/format controls; readable ordinary UTF-8 stays intact.
pub(crate) fn escape(mut bytes: &[u8]) -> String {
    let mut output = String::new();
    while !bytes.is_empty() {
        let (valid, invalid) = match std::str::from_utf8(bytes) {
            Ok(text) => (text, 0),
            Err(error) => (
                std::str::from_utf8(&bytes[..error.valid_up_to()]).expect("validated UTF-8 prefix"),
                error
                    .error_len()
                    .unwrap_or(bytes.len() - error.valid_up_to()),
            ),
        };
        for c in valid.chars() {
            if c.is_control()
                || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
            {
                for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                    output.push_str(&format!("\\x{byte:02x}"));
                }
            } else {
                output.push(c);
            }
        }
        bytes = &bytes[valid.len()..];
        for byte in &bytes[..invalid] {
            output.push_str(&format!("\\x{byte:02x}"));
        }
        bytes = &bytes[invalid..];
    }
    output
}
