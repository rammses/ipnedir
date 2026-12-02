mod input;
mod sampler;
mod terminal;
mod view;

use std::{
    io,
    os::fd::AsFd,
    panic::{self, AssertUnwindSafe},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use ratatui::{Terminal, TerminalOptions, Viewport, backend::CrosstermBackend, layout::Rect};
use signal_hook::{
    SigId,
    consts::{SIGINT, SIGTERM, SIGWINCH},
    flag,
};

use crate::{
    public::{PublicSource, PublicWorkers, http},
    render, terminal_size,
};

use self::{
    input::{Input, Key},
    sampler::Sampler,
    terminal::Screen,
    view::{PublicStatus, View},
};

struct Signals(Vec<SigId>);

impl Signals {
    fn add(&mut self, signal: i32, flag: Arc<AtomicBool>) -> io::Result<()> {
        self.0.push(flag::register(signal, flag)?);
        Ok(())
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

pub fn run(offline: bool, color: bool) -> u8 {
    let interrupt = Arc::new(AtomicBool::new(false));
    let terminate = Arc::new(AtomicBool::new(false));
    let resized = Arc::new(AtomicBool::new(false));
    let fatal = Arc::new(AtomicBool::new(false));
    let mut signals = Signals(Vec::new());
    let result = (|| {
        signals.add(SIGINT, interrupt.clone())?;
        signals.add(SIGTERM, terminate.clone())?;
        signals.add(SIGWINCH, resized.clone())?;
        let previous_hook = panic::take_hook();
        let panic_flag = fatal.clone();
        panic::set_hook(Box::new(move |_| panic_flag.store(true, Ordering::Relaxed)));
        let stopping = || {
            [&interrupt, &terminate, &fatal]
                .into_iter()
                .any(|flag| flag.load(Ordering::Relaxed))
        };
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            dashboard(offline, color, stopping, &resized)
        }));
        panic::set_hook(previous_hook);
        result.unwrap_or_else(|_| Err(io::Error::other("dashboard panicked")))
    })();
    if terminate.load(Ordering::Relaxed) {
        return 143;
    }
    if interrupt.load(Ordering::Relaxed) {
        return 130;
    }
    if fatal.load(Ordering::Relaxed) {
        eprintln!("ipnedir: dashboard worker or UI panicked");
        return 1;
    }
    if let Err(err) = result {
        eprintln!("ipnedir: {}", render::escape(err.to_string().as_bytes()));
        return 1;
    }
    0
}

fn dashboard(
    offline: bool,
    color: bool,
    stopping: impl Fn() -> bool,
    resized: &AtomicBool,
) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let size = || terminal_size::query(stdout.as_fd()).map(|(w, h)| Rect::new(0, 0, w, h));
    let area = size()?;
    let mut screen = Screen::open(stdin.as_fd())?;
    if stopping() {
        return Ok(());
    }
    let result = screen
        .enter()
        .and_then(|()| run_terminal(&mut screen, area, offline, color, stopping, resized));
    let restored = screen.restore();
    result.and(restored)
}

fn run_terminal(
    screen: &mut Screen,
    mut area: Rect,
    offline: bool,
    color: bool,
    stopping: impl Fn() -> bool,
    resized: &AtomicBool,
) -> io::Result<()> {
    let stdout = io::stdout();
    // A fixed viewport keeps Ratatui from invoking any backend size fallback.
    let mut terminal = Terminal::with_options(
        CrosstermBackend::new(stdout.lock()),
        TerminalOptions {
            viewport: Viewport::Fixed(area),
        },
    )?;
    let sampler = Sampler::start()?;
    let mut view = View::default();
    let mut input = Input::default();
    let mut resolver = None;
    let mut public = [None; 2];
    let mut dirty = true;
    let mut last_draw = None;
    let mut last_age = None;
    while !stopping() {
        let now = Instant::now();
        if resized.swap(false, Ordering::Relaxed) {
            let (width, height) = terminal_size::query(stdout.as_fd())?;
            area = Rect::new(0, 0, width, height);
            terminal.resize(area)?;
            dirty = true;
        }
        let message = sampler
            .latest
            .try_lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(message) = message {
            match message {
                Ok(frame) => {
                    if !offline && resolver.is_none() {
                        let mut workers = PublicWorkers::new(http::lookup);
                        let start = Instant::now();
                        workers.start();
                        resolver = Some((workers, start, frame.defaults.clone()));
                    }
                    view.update(frame);
                }
                Err(error) if view.latest.is_none() => return Err(io::Error::other(error)),
                Err(error) => view.error = Some(render::escape(error.as_bytes())),
            }
            dirty = true;
        }
        if let Some((workers, start, _)) = &mut resolver {
            let ready = workers.take_observations(*start + Duration::from_secs(3));
            for (current, result) in public.iter_mut().zip(ready) {
                if let Some(result) = result {
                    *current = Some(result);
                    dirty = true;
                }
            }
        }
        if let Ok(mut selected) = sampler.selected.try_lock() {
            selected.clone_from(&view.selected);
        }
        let age = view
            .visible()
            .map(|frame| now.saturating_duration_since(frame.at).as_secs());
        if age != last_age {
            last_age = age;
            dirty = true;
        }
        if dirty && !stopping() && last_draw.is_none_or(|at| now - at >= Duration::from_millis(100))
        {
            let observation = resolver
                .as_ref()
                .map(|(_, start, defaults)| (*start, defaults));
            terminal.draw(|frame| {
                view.draw(
                    frame,
                    PublicStatus {
                        offline,
                        addresses: &public,
                        lookup: observation,
                    },
                    color,
                    now,
                )
            })?;
            last_draw = Some(now);
            dirty = false;
        }
        let mut bytes = [0; 1024];
        let count = match screen.read(&mut bytes, input.pending()) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        let now = Instant::now();
        let expired = input.expire(now);
        for key in expired
            .into_iter()
            .chain(bytes[..count].iter().filter_map(|b| input.push(*b, now)))
        {
            if matches!(key, Key::Quit) || !view.key(key) {
                return Ok(());
            }
            dirty = true;
        }
    }
    Ok(())
}
