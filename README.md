# ipnedir

`ipnedir` is a native network-interface and traffic monitor for macOS and
GNU/Linux. The default command takes two local snapshots about one second
apart, prints an interface-address report, and exits. Use
`--watch` for the live Ratatui dashboard. Sampling uses native counters
without root or packet capture.

## Current status

The current source includes the grouped report and watch dashboard. Historical
release verification for the one-shot implementation follows. Source
`c7d613b4743394f04bec5b00e13de45e86452f23`
passed [four-native candidate run 45640172044](https://github.com/rammses/ipnedir/actions/runs/45640172044),
including both Macs' independent prefix corroboration, actual archives,
aggregate checks, and generated formula proof. Linux passed 227 tests per
architecture; macOS passed 231. These results apply to that source revision,
not arbitrary future commits. Independent review and implementation acceptance
are recorded in [build evidence](docs/superpowers/plans/2026-11-24-ipnedir-build-evidence.md).
The [GitHub releases](https://github.com/rammses/ipnedir/releases) page
tracks published versions. See the [release runbook](docs/releases.md)
for the native build and publication gates.

## Usage

Build the local executable with `cargo +1.100.0 build --locked --bin ipnedir`.
Invoke it by its explicit path until any existing shell alias has been reviewed:

```sh
./target/debug/ipnedir --offline
./target/debug/ipnedir --watch --offline
./target/debug/ipnedir --help
./target/debug/ipnedir --version
```

| Arguments | Behavior |
| --- | --- |
| No arguments | Local sample plus concurrent public IPv4/IPv6 HTTPS attempts. |
| `--offline` | Collect only local data. The public address cells show `-`. |
| `--plain` | Force the 12-field one-shot format. |
| `--pretty` | Force the aligned one-shot format, including when redirected. |
| `--watch` | Live dashboard with startup public IPv4/IPv6 lookup. |
| `--watch --offline` | Live dashboard with local data only. |
| `--help`, `-h` | Usage/privacy note, with no collector or network initialization. |
| `--version`, `-V` | Version only, with no collector or network initialization. |

Unknown options, positional arguments, and combinations of distinct modes are
usage errors (exit **2**, stderr). Exit **1** means mandatory local inventory
failure or a non-BrokenPipe output error. Optional unavailable data is exit **0**.
An early-closed stdout pipe exits quietly with **0**, including failure at flush.
Watch requires terminal stdin and stdout and rejects `TERM=dumb`. An external
SIGINT exits with **130** and SIGTERM with **143**.

## Reading the report

The one-shot report uses pretty output on terminal stdout and plain output
when piped or redirected. Use `--plain` or `--pretty` to override this
selection. `NO_COLOR` (including an empty value) disables ANSI styling.

```text
# KIND  AF  IFACE  STATE  ADDRESS  PREFIX  DEFAULT  RX  TX  SPEED  MTU  MAC
```

Each assigned address has one row. Interfaces without an address have one
row with `-` in the address fields. Rows for the same interface stay
together. The base kind order is `wifi`, `vpn`, `eth`, `virt`, `lo`, and
`unknown`. Kinds with known default-route interfaces come first, with
default-route interfaces first within each kind. The public IPv4 and IPv6
rows (`pub`) always come last.

`DEFAULT` records route membership by family (`4`, `6`, or `46`). A `?`
marks uncertainty when route coverage is incomplete, and `-` means no
known or uncertain membership. Policy routing and destination can affect
actual egress.

Plain rows contain exactly 12 whitespace-free fields separated by two
spaces. RX and TX are rounded whole bits per second, SPEED is the driver
report in integer bits per second, and MTU is in bytes. Pretty output
uses decimal rate units and aligns columns in terminal display cells.
Both use `-` for missing values and preserve IPv6 scope identifiers.
Names containing whitespace, control characters, or invalid UTF-8 use
byte escapes.

```sh
ipnedir | awk '$7 ~ /^4/ && $2==4 && !seen[$3]++ {print $3}'
```

## Live dashboard

Use arrow keys or `j`/`k` to select an interface and Tab to switch focus to the
scrollable details. Page Up, Page Down, Home, and End work in either pane.
Space pauses the displayed sample while collection continues. Press `?`
for help and `q` or Ctrl+C to quit. Escape closes help first and otherwise
quits.

Watch draws details beside the table at 120 columns or wider. At 80–119
columns it places details below the table. A smaller viewport or fewer than
24 rows shows a resize hint. Watch honors `NO_COLOR`.

RX and TX plots show up to 60 seconds of observations, with gaps for
unavailable data. History is bounded to 512 interfaces and the table keeps
the full inventory. A collection failure marks the last good frame stale.
Watch restores terminal settings on normal exit and handled termination.
SIGKILL prevents cleanup.

## Privacy and public lookup availability

**Both modes make external requests unless offline.** One application lookup per family
contacts the fixed endpoints `https://ipv4.icanhazip.com/` and
`https://ipv6.icanhazip.com/`. The service sees the respective egress IP; normal
system DNS resolution can also occur. Use **`--offline`** to prevent application
external traffic. Help, version, and invalid usage also do no collection/network
work. There is no other telemetry, public-IP cache, persistence, or daemon.

Requests are HTTPS-only with verified certificates/hostnames and bundled WebPKI
roots. Environment/system proxies are deliberately **not used** (`proxy(None)`);
VPN/system routing still applies, so this is not necessarily a physical-interface
IP. Connections are constrained to the expected family, with no redirects,
application retries, cookies, or compression. Only HTTP 200 with at most 128
body bytes containing exactly one valid address of the expected family is
accepted. Raw server content is never included in reports or diagnostics.

In the one-shot report, both lookups run independently during sampling. Only already-queued,
validated results completed by the post-second-snapshot cutoff are eligible.
There is no public-network grace period or join, including on inventory/output
errors. DNS/connect/TLS/body failures and unfinished results say `unavailable`.
The process abandons outstanding read-only workers on exit; this does not mean
it interrupts native calls or runs their destructors. Local collection and a
blocked output consumer can still take time: this is **no added dependency on
public-network completion**, not an absolute wall-clock performance guarantee.

Watch starts one lookup per family after the first local frame and accepts
eligible completions for three seconds. It shows the age of each last
observed address and flags changes to known default-route membership.
Restart watch to refresh the public addresses.

## Snapshot limitation

RX and TX rates are best-effort deltas of cumulative byte counters over the
actual monotonic elapsed time, expressed in bits per second. A valid unchanged
counter yields zero; missing or decreasing counters, changed interface identity,
or nonpositive elapsed time yield unavailable rates rather than guessed values.
Only interfaces present in the later snapshot remain in the combined result.

Matching the full interface index and raw name does **not** prove device-lifetime
continuity: a replacement with the same index/name and nondecreasing counters is
indistinguishable from a continuing device. These are snapshot observations, not
proof of continuity or a bandwidth-capacity measurement.

## Compatibility and native evidence

Planned deployment baselines are **macOS 15** and **GNU/Linux with glibc 2.35**
(Ubuntu 22.04 equivalent); older systems and musl are not promised. The intended
targets are:

- `aarch64-apple-darwin` (Apple Silicon)
- `x86_64-apple-darwin` (Intel Mac)
- `aarch64-unknown-linux-gnu` (ARM64)
- `x86_64-unknown-linux-gnu` (x86-64)

The single CI/artifact-name manifest is [`release/targets.tsv`](release/targets.tsv).
`cargo +1.100.0 run --locked -p xtask -- matrix` validates it and emits the
GitHub Actions include matrix as JSON. `xtask` is workspace developer tooling,
not a second installed user application. The read-only verification workflow
uses native `ubuntu-22.04`, `ubuntu-22.04-arm`, `macos-15`, and `macos-15-intel`
runners. GNU/Linux legs require Ubuntu 22.04/glibc 2.35 and record their actual
kernel; macOS legs require macOS 15 and deployment target `15.0`.

Each leg records the exact revision, runner image, architecture, compiler,
baseline/SDK, input and binary hashes, tests, release build, and the explicit
binary's version/offline output. Before Darwin adapter tests, a developer-only
C probe compiles against the **actually selected SDK headers**, checking packed
IFMIB/media/route/sockaddr layouts and selectors; a mismatch fails the gate.
Linux CI traces the actual offline binary, fails on trace-tool/process failure
or sysfs interface-data access, and records namespace-local socket/ioctl
provenance. Optional driver speed and above-32-bit traffic not exposed by a
runner are identified as uncorroborated, never manufactured. Native smoke tests
require no Internet, Wi-Fi, physical Ethernet, or host network changes.

On **2026-11-25**, [native CI run 45585161878](https://github.com/rammses/ipnedir/actions/runs/45585161878)
passed all four native legs for source revision
[`9852c1164c4c1537711b8f51aed7859aa1650644`](https://github.com/rammses/ipnedir/commit/9852c1164c4c1537711b8f51aed7859aa1650644).
Both Ubuntu 22.04/glibc 2.35 legs passed **189 tests each**; the macOS legs
passed **192 tests each**, including actual SDK/native IFMIB/media/route checks.
The Macs ran macOS **15.8.2 (ARM64)** and **15.7.9 (Intel)** with SDK **15.5**
and actual binary deployment target **15.0**. Formatting, warning-free Clippy,
target release builds, binary version/offline smoke, ABI checks, and Linux
file/socket tracing passed. Uploaded binaries matched their recorded hashes.

This is evidence for that exact source revision in those CI environments, not
certification of future commits, physical link capacity, every network topology,
or live public-provider availability. No native sample counter above 2^32 was
observed; driver speed was unavailable on ARM GNU/Linux and both macOS runners.
Unsupported values were not manufactured.
Later candidate runs are separate evidence: source `81ac4cd` passed Task9
preparation, and corrected source `c7d613b` passed the latest four-native
archive/aggregate and Mac prefix gates described in the current status.
Independent review acceptance is recorded separately in the build evidence.
The workflow has read-only repository permissions, uses no secrets, and retains
only explicit verification artifacts. Those binaries are CI evidence, not
published release archives; the workflow does not publish releases or alter a
tap. Install the version currently published to the tap with
`brew install rammses/tap/ipnedir`.

## Candidate archives and release controls

The existing read-only native CI accepts `package=true` on a manual dispatch or
reusable call (default false). It needs no real tag to prepare Actions candidate
archives: every native leg packages/smokes its own binary, and aggregation binds
server artifact IDs/run/source/ZIP digests before rehashing the complete set and
generating the formula. These candidates are not published GitHub assets.

`xtask verify-tag`, `package`, `prepare-release`, and `check-publish` are developer
commands, not new app flags. See [docs/releases.md](docs/releases.md) for their
contracts, bounds, fresh output-directory requirements and current pending gates.
Tag-triggered release preparation never publishes automatically. Publication
requires a manual selected-tag request, explicit repository enablement, all
four verified builds, exact clean tag/source and actual server-side required
reviewer protection/approval. Merely naming an environment `release` cannot pass.
No tag/release/tap/credential/installation action is authorized by preparation.

## Manual migration from a prototype or alias

No installer or invocation edits your shell configuration or prototype. Review
your existing alias/function and prototype path yourself (`type -a ipnedir` can
help), back up your configuration, and compare the explicit binary's offline
report before changing anything. If you choose to migrate, manually remove or
rename the old alias/function, keep the prototype until satisfied, and verify
which executable your shell resolves in a new session. Do not overwrite a
prototype merely because its command name matches. No automatic `.zshrc` edits
or local installation are performed by this project.

## Development

Rust 1.100.0 is pinned in `rust-toolchain.toml`, including rustfmt and clippy.
Run `cargo +1.100.0 test --workspace --all-targets --locked`,
`cargo +1.100.0 fmt --all --check`, and
`cargo +1.100.0 clippy --workspace --all-targets --locked -- -D warnings`.
CLI process tests invoke only offline/help/version/invalid modes. Lifecycle
process tests use the real coordinator and worker queue with injected, permanently
blocked lookup operations; they do not contact or verify a live public provider.

Licensed under the MIT license; see [LICENSE](LICENSE).
