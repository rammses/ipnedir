use std::{
    collections::BTreeMap,
    io::{self, Write},
    process::{Command, Stdio},
};

use ipnedir::{
    model::{
        Address, Coverage, Defaults, Interface, InterfaceId, PublicReport, PublicValue, Rates,
        Report, Snapshot, State,
    },
    presentation::{Group, LinkKind},
    report::{plain, pretty, rows},
};
use ratatui::text::Span;

fn fixture() -> Report {
    let interface = |index, name: &str, group, addresses: &[&str]| Interface {
        id: InterfaceId {
            index,
            name: name.as_bytes().into(),
        },
        state: State::Up,
        kind: LinkKind {
            group,
            ..LinkKind::default()
        },
        addresses: addresses
            .iter()
            .map(|address| {
                let ip: std::net::IpAddr = address.parse().unwrap();
                Address {
                    ip,
                    prefix: Some(if ip.is_ipv4() { 24 } else { 64 }),
                    scope_id: None,
                }
            })
            .collect(),
        link_address: (index == 4).then_some(vec![2, 0, 0, 0, 0, 4]),
        mtu: Some(1500),
        wifi: None,
        speed_bps: (index == 4).then_some(1_000_000_000),
        counters: None,
    };
    let eth = interface(
        4,
        "網0",
        Group::Ethernet,
        &["192.0.2.20", "192.0.2.10", "fe80::1"],
    );
    let rates = BTreeMap::from([(
        eth.id.clone(),
        Rates {
            rx: Some(1_000_000.0),
            tx: Some(0.0),
        },
    )]);
    Report {
        after: Snapshot {
            interfaces: vec![
                interface(2, "wi fi", Group::Wireless, &["198.51.100.10"]),
                interface(1, "eth1", Group::Ethernet, &[]),
                eth,
                interface(8, "vpn0", Group::Tunnel, &["2001:db8::8"]),
            ],
        },
        defaults: Defaults {
            v4: Coverage::Complete([4].into()),
            v6: Coverage::Incomplete {
                value: [8].into(),
                reason: "partial".into(),
            },
        },
        public: PublicReport {
            v4: PublicValue::Ready("203.0.113.25".parse().unwrap()),
            v6: PublicValue::Unavailable,
        },
        rates,
    }
}

#[test]
fn plain_is_tokenized_and_awk_emits_each_default_ipv4_interface_once() {
    let report = fixture();
    let rows = rows(&report);
    let mut output = Vec::new();
    plain(&rows, &mut output).unwrap();
    let text = std::str::from_utf8(&output).unwrap();
    assert!(!text.contains('\x1b'));
    assert!(text.starts_with(
        "# KIND  AF  IFACE  STATE  ADDRESS  PREFIX  DEFAULT  RX  TX  SPEED  MTU  MAC\n"
    ));
    let fields: Vec<Vec<_>> = text
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert!(fields.iter().all(|row| row.len() == 12));
    assert_eq!(
        fields.iter().map(|row| row[0]).collect::<Vec<_>>(),
        ["vpn", "eth", "eth", "eth", "eth", "wifi", "pub", "pub"]
    );
    assert_eq!(
        fields[1],
        [
            "eth",
            "4",
            "網0",
            "up",
            "192.0.2.10",
            "24",
            "4?",
            "1000000",
            "0",
            "1000000000",
            "1500",
            "02:00:00:00:00:04"
        ]
    );
    assert_eq!(fields[2][4], "192.0.2.20");
    assert_eq!(fields[3][4], "fe80::1%網0");
    assert_eq!(fields[5][2], "wi\\x20fi");

    let mut awk = Command::new("awk")
        .arg("$7 ~ /^4/ && $2==4 && !seen[$3]++ {print $3}")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    awk.stdin.take().unwrap().write_all(&output).unwrap();
    let result = awk.wait_with_output().unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, "網0\n".as_bytes());
}

#[test]
fn pretty_snapshot_alignment_and_styles() {
    let report = fixture();
    let rows = rows(&report);
    let mut output = Vec::new();
    pretty(&rows, false, &mut output).unwrap();
    let text = std::str::from_utf8(&output).unwrap();
    assert_eq!(text, include_str!("fixtures/pretty-report.txt"));
    let lines: Vec<_> = text.lines().collect();
    let width = |value: &str| Span::raw(value).width();
    assert_eq!(
        width(lines[1]),
        [4, 2, 8, 5, 13, 6, 7, 10, 9, 10, 4, 17]
            .iter()
            .sum::<usize>()
            + 22
    );
    assert!(lines.iter().all(|line| *line == line.trim_end()));
    let data = lines
        .iter()
        .find(|line| line.contains("192.0.2.10"))
        .unwrap();
    assert_eq!(width(data.split_once("up").unwrap().0), 20);
    assert_eq!(
        width(data.split_once("02:00:00:00:00:04").unwrap().0),
        width(lines[1]) - 17
    );
    assert!(width(lines[2]) < width(lines[1]));

    let mut output = Vec::new();
    pretty(&rows, true, &mut output).unwrap();
    let styled = std::str::from_utf8(&output).unwrap();
    assert!(styled.contains("\x1b[36m\x1b[1m網0\x1b[0m"));
    assert!(styled.contains("\x1b[36m\x1b[1m4?\x1b[0m"));
    assert!(styled.contains("\x1b[2m網0\x1b[0m"));
    assert!(styled.contains("\x1b[1m203.0.113.25\x1b[0m"));
    for (styled, unstyled) in styled.lines().zip(text.lines()) {
        assert_eq!(
            styled
                .replace("\x1b[36m", "")
                .replace("\x1b[1m", "")
                .replace("\x1b[2m", "")
                .replace("\x1b[0m", ""),
            unstyled
        );
    }
}

#[test]
fn both_renderers_return_writer_errors() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let report = fixture();
    let rows = rows(&report);
    assert_eq!(
        plain(&rows, Broken).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        pretty(&rows, true, Broken).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}
