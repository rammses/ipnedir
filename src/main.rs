use std::{
    ffi::OsString,
    io::{self, IsTerminal},
    process::ExitCode,
};

use ipnedir::{
    app::{self, SystemClock},
    platform::NativeCollector,
    public::{self, PublicWorkers},
    render::Style,
    report::Output,
};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let terminal = stdout.is_terminal();
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let term_dumb = std::env::var_os("TERM").is_some_and(|term| term == "dumb");
    if let Ok(ipnedir::cli::Action::Watch { offline }) = ipnedir::cli::parse(&args)
        && io::stdin().is_terminal()
        && terminal
        && !term_dumb
    {
        return ExitCode::from(ipnedir::tui::run(
            offline,
            Style::detect(terminal, no_color, term_dumb).color,
        ));
    }
    let status = app::run(
        &args,
        || NativeCollector,
        || PublicWorkers::new(public::http::lookup),
        &mut SystemClock,
        Output {
            terminal,
            color: !no_color && !term_dumb,
        },
        &mut stdout.lock(),
        &mut stderr.lock(),
    );
    ExitCode::from(status)
}
