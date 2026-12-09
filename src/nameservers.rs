use std::{fmt::Write as _, io, process::Command};

fn status(program: &str, arg: &str) -> io::Result<Vec<u8>> {
    let output = Command::new(program)
        .arg(arg)
        .env("SYSTEMD_PAGER", "cat")
        .env("SYSTEMD_COLORS", "0")
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} exited with {}",
            output.status
        )));
    }
    if output.stdout.trim_ascii().is_empty() {
        return Err(io::Error::other(format!(
            "{program} returned no DNS configuration"
        )));
    }
    Ok(output.stdout)
}

#[cfg(target_os = "macos")]
fn collect() -> io::Result<(&'static str, Vec<u8>)> {
    status("/usr/sbin/scutil", "--dns").map(|data| ("scutil --dns", data))
}

#[cfg(target_os = "linux")]
fn collect() -> io::Result<(&'static str, Vec<u8>)> {
    for (program, arg, source) in [
        ("resolvectl", "status", "resolvectl status"),
        ("systemd-resolve", "--status", "systemd-resolve --status"),
    ] {
        if let Ok(data) = status(program, arg) {
            return Ok((source, data));
        }
    }
    let path = "/etc/resolv.conf";
    let data = std::fs::read(path)
        .map_err(|error| io::Error::new(error.kind(), format!("{path}: {error}")))?;
    Ok((path, data))
}

pub(crate) fn report() -> io::Result<String> {
    let (source, data) = collect()?;
    Ok(format_report(source, &data))
}

fn format_report(source: &str, data: &[u8]) -> String {
    let configuration = String::from_utf8_lossy(data);
    let mut current = Vec::new();
    let mut configured = Vec::new();
    match source {
        "/etc/resolv.conf" => {
            for line in configuration.lines() {
                let mut fields = line
                    .split(['#', ';'])
                    .next()
                    .unwrap_or("")
                    .split_whitespace();
                if fields.next() == Some("nameserver")
                    && let Some(server) = fields.next()
                {
                    configured.push(("global".to_owned(), server));
                }
            }
        }
        "scutil --dns" => {
            let mut group = "resolver";
            let mut scope = String::new();
            for line in configuration.lines().map(str::trim) {
                if line.starts_with("DNS configuration (") {
                    group = "scoped";
                    scope.clear();
                } else if let Some(number) = line.strip_prefix("resolver #")
                    && number.parse::<u32>().is_ok()
                {
                    scope = format!("{group}-{number}");
                } else if let Some((key, value)) = line.split_once(" : ")
                    && key.starts_with("nameserver[")
                    && !scope.is_empty()
                {
                    configured.push((scope.clone(), value.trim()));
                }
            }
        }
        _ => {
            let mut scope = "global".to_owned();
            let mut server_column = None;
            for line in configuration.lines() {
                let field = line.trim_start();
                let indent = line.len() - field.len();
                if let Some(column) = server_column.take()
                    && indent == column
                    && !field.is_empty()
                {
                    configured.extend(
                        field
                            .split_whitespace()
                            .map(|server| (scope.clone(), server)),
                    );
                    server_column = Some(column);
                    continue;
                }
                if let Some(link) = field.strip_prefix("Link ")
                    && let Some(index) = link.split_whitespace().next()
                {
                    scope = format!("link-{index}");
                } else if let Some(server) = field.strip_prefix("Current DNS Server:") {
                    current.extend(
                        server
                            .split_whitespace()
                            .map(|server| (scope.clone(), server)),
                    );
                } else if let Some(servers) = field.strip_prefix("DNS Servers:") {
                    configured.extend(
                        servers
                            .split_whitespace()
                            .map(|server| (scope.clone(), server)),
                    );
                    server_column = Some(line.len() - servers.trim_start().len());
                }
            }
        }
    }

    let mut report = String::from("# STATE SCOPE SERVER\n");
    for (state, rows) in [("current", &current), ("configured", &configured)] {
        for (scope, server) in rows {
            if state == "configured"
                && current
                    .iter()
                    .any(|row| row.0 == *scope && row.1 == *server)
            {
                continue;
            }
            let scope = crate::render::escape(scope.as_bytes());
            let server = crate::render::escape(server.as_bytes());
            let _ = writeln!(report, "{state} {scope} {server}");
        }
    }
    let _ = writeln!(report, "# DNS configuration ({source})");
    for line in data.split_inclusive(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        report.push_str("# ");
        report.push_str(&crate::render::escape(line));
        report.push('\n');
    }
    report
}

#[cfg(test)]
mod tests {
    use super::format_report;

    #[test]
    fn dns_summary_handles_each_platform_and_legacy_source() {
        for (source, data, rows) in [
            (
                "resolvectl status",
                "Global\n       DNS Servers: 192.0.2.53\n\nLink 7 (vpn0)\nCurrent DNS Server: fe80::53%vpn0\n       DNS Servers: fe80::53%vpn0\n                    2001:db8::53\n        DNS Domain: ~example.test\n",
                "current link-7 fe80::53%vpn0\nconfigured global 192.0.2.53\nconfigured link-7 2001:db8::53\n",
            ),
            (
                "systemd-resolve --status",
                "Link 7 (vpn0)\n  DNS Servers: 192.0.2.53\n",
                "configured link-7 192.0.2.53\n",
            ),
            (
                "scutil --dns",
                "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.0.2.53\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : fe80::53%en0\n",
                "configured resolver-1 192.0.2.53\nconfigured scoped-1 fe80::53%en0\n",
            ),
            (
                "/etc/resolv.conf",
                "# nameserver 192.0.2.1\n  nameserver\t192.0.2.53 # primary\nsearch example.test\nnameserver 2001:db8::53",
                "configured global 192.0.2.53\nconfigured global 2001:db8::53\n",
            ),
        ] {
            let report = format_report(source, data.as_bytes());
            let (summary, details) = report.split_once("# DNS configuration").unwrap();
            assert_eq!(summary, format!("# STATE SCOPE SERVER\n{rows}"), "{source}");
            assert!(details.lines().skip(1).all(|line| line.starts_with("# ")));
        }
    }
}
