use std::{
    ffi::OsString,
    io::{self, Write},
    time::{Duration, Instant},
};

use crate::{
    VERSION,
    cli::{self, Action},
    model::{Coverage, PublicReport, PublicValue, Report},
    nameservers,
    platform::{Collector, NativeCollector},
    public::PublicSource,
    render,
    report::{self as output_report, Output},
    route_report::{self, Interfaces},
    sample,
};

const USAGE: &str = "Usage: ipnedir [--offline] [--plain | --pretty | --watch | --routing | --nameservers] | --help | --version\n";
const HELP: &str = "ipnedir - grouped network report and live dashboard\n\nUsage: ipnedir [--offline] [--plain | --pretty | --watch | --routing | --nameservers] | --help | --version\n\n  --plain         Whitespace-delimited report\n  --pretty        Aligned report (default on terminal stdout)\n  --routing       Whitespace-delimited routing table; local data only\n  --nameservers, --ns  Local DNS resolver settings\n  --watch         Live dashboard (terminal stdin and stdout, TERM other than dumb)\n  --offline       Local sample only; no public HTTP or DNS work\n  --help, -h      Show this help without collection or network work\n  --version, -V   Show version without collection or network work\n\nThe interface report and watch contact IPv4/IPv6 icanhazip endpoints over HTTPS, revealing\nthe respective egress IP to that service. Requests are direct (no proxies);\nVPN/system routing still applies. Failed or unfinished lookups are unavailable\nand do not delay the local report. RX/TX are best-effort one-second snapshot\ndeltas, not a bandwidth-capacity measurement. A replacement reusing the same\nindex/name with nondecreasing counters is indistinguishable from a continuing\ndevice. Use --offline for no requests.\n\nThe default command prints grouped tables, with known default routes first.\nWatch looks up public IPs once at startup, accepts results for three seconds,\nand shows observation age. Arrow keys or j/k navigate, Tab changes focus,\nSpace pauses the display, ? opens help, and q quits. NO_COLOR disables color.\n";

pub trait Clock {
    fn now(&self) -> Instant;
    fn sleep(&mut self, duration: Duration);
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

pub fn run<C: Collector, P: PublicSource>(
    args: &[OsString],
    make_collector: impl FnOnce() -> C,
    make_public: impl FnOnce() -> P,
    clock: &mut dyn Clock,
    options: Output,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let (offline, format) = match cli::parse(args) {
        Ok(Action::Help) => return output(out, err, HELP),
        Ok(Action::Version) => return output(out, err, &format!("ipnedir {VERSION}\n")),
        Ok(Action::Routing) => return routing(out, err),
        Ok(Action::Nameservers) => {
            return match nameservers::report() {
                Ok(report) => output(out, err, &report),
                Err(error) => {
                    let diagnostic = render::escape(error.to_string().as_bytes());
                    let _ = writeln!(err, "ipnedir: DNS configuration unavailable: {diagnostic}");
                    1
                }
            };
        }
        Ok(Action::Run { offline, format }) => (offline, format),
        Ok(Action::Watch { .. }) => {
            return usage_error(
                err,
                "watch requires terminal stdin and stdout and TERM other than dumb",
            );
        }
        Err(error) => {
            let diagnostic = format!("ipnedir: {}\n{USAGE}", render::escape(error.0.as_bytes()));
            return if write_and_flush(err, &diagnostic).is_ok() {
                2
            } else {
                1
            };
        }
    };

    let mut collector = make_collector();
    let before = match collector.snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => return inventory_error(err, &error.0),
    };
    let mut public = if offline {
        None
    } else {
        let mut source = make_public();
        source.start();
        Some(source)
    };
    clock.sleep(Duration::from_secs(1));
    let after = match collector.snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => return inventory_error(err, &error.0),
    };
    // Close the network result window before any optional local route queries.
    let cutoff = clock.now();
    let public_report = public.as_mut().map_or(
        PublicReport {
            v4: PublicValue::Disabled,
            v6: PublicValue::Disabled,
        },
        |source| source.take_ready(cutoff),
    );
    let defaults = collector.defaults();
    let rates = sample::combine(&before, &after);
    let report = Report {
        after,
        rates,
        defaults,
        public: public_report,
    };
    let rows = output_report::rows(&report);
    let result = options
        .write(format, &rows, &mut *out)
        .and_then(|()| out.flush());
    output_status(result, err)
}

fn routing(out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let mut collector = NativeCollector;
    let (_, routes) = collector.watch_routes();
    let snapshot = collector.snapshot().ok();
    let status = output_status(
        route_report::write(&routes, &Interfaces::new(snapshot.as_ref()), out),
        err,
    );
    if status != 0 {
        return status;
    }
    for (family, coverage) in [(4, &routes.v4), (6, &routes.v6)] {
        let (state, reason) = match coverage {
            Coverage::Complete(_) => continue,
            Coverage::Incomplete { reason, .. } => ("incomplete", reason),
            Coverage::Unavailable(reason) => ("unavailable", reason),
        };
        let reason = render::escape(reason.as_bytes());
        let _ = writeln!(err, "ipnedir: IPv{family} routing table {state}: {reason}");
    }
    u8::from(
        matches!(routes.v4, Coverage::Unavailable(_))
            && matches!(routes.v6, Coverage::Unavailable(_)),
    )
}

fn usage_error(err: &mut dyn Write, message: &str) -> u8 {
    if write_and_flush(err, &format!("ipnedir: {message}\n{USAGE}")).is_ok() {
        2
    } else {
        1
    }
}

fn write_and_flush(out: &mut dyn Write, text: &str) -> io::Result<()> {
    out.write_all(text.as_bytes())?;
    out.flush()
}

fn output(out: &mut dyn Write, err: &mut dyn Write, text: &str) -> u8 {
    output_status(write_and_flush(out, text), err)
}

fn output_status(result: io::Result<()>, err: &mut dyn Write) -> u8 {
    match result {
        Ok(()) => 0,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(_) => {
            let _ = write_and_flush(err, "ipnedir: output failed\n");
            1
        }
    }
}

fn inventory_error(err: &mut dyn Write, diagnostic: &str) -> u8 {
    let diagnostic = format!(
        "ipnedir: local inventory failed: {}\n",
        render::escape(diagnostic.as_bytes())
    );
    let _ = write_and_flush(err, &diagnostic);
    1
}
