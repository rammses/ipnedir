#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn binary() -> std::ffi::OsString {
    std::env::var_os("IPNEDIR_PTY_BINARY").unwrap_or_else(|| env!("CARGO_BIN_EXE_ipnedir").into())
}

struct Session {
    master: File,
    slave: File,
    child: Child,
    output: Vec<u8>,
}

impl Session {
    fn start(columns: u16, rows: u16) -> (Self, libc::termios, libc::c_int) {
        Self::start_with_args(columns, rows, &["--offline", "--watch"])
    }

    fn start_with_args(
        columns: u16,
        rows: u16,
        args: &[&str],
    ) -> (Self, libc::termios, libc::c_int) {
        let mut master = -1;
        let mut slave = -1;
        let mut size = libc::winsize {
            ws_row: rows,
            ws_col: columns,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: openpty writes two owned fds on success. Termios/name are optional.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &raw mut size,
                )
            },
            0
        );
        // SAFETY: openpty succeeded and no other owner has taken either fd.
        let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        let baseline = attributes(&slave);
        let baseline_flags = flags(&slave);
        // SAFETY: the test owns the master descriptor and only changes its read behavior.
        assert_eq!(
            unsafe {
                libc::fcntl(
                    master.as_raw_fd(),
                    libc::F_SETFL,
                    flags(&master) | libc::O_NONBLOCK,
                )
            },
            0
        );
        let child = Command::new(binary())
            .args(args)
            .env("TERM", "xterm-256color")
            .env("NO_COLOR", "")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        (
            Self {
                master,
                slave,
                child,
                output: Vec::new(),
            },
            baseline,
            baseline_flags,
        )
    }

    fn read(&mut self) {
        let mut buffer = [0; 8192];
        match self.master.read(&mut buffer) {
            Ok(count) => self.output.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            result => panic!("PTY read failed: {result:?}"),
        }
    }

    fn contains(&self, target: &[u8]) -> bool {
        self.output
            .windows(target.len())
            .any(|window| window == target)
    }

    fn wait_for(&mut self, target: &[u8]) {
        let until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < until {
            self.read();
            if self.contains(target) {
                return;
            }
            if self.child.try_wait().unwrap().is_some() {
                let mut diagnostic = String::new();
                self.child
                    .stderr
                    .as_mut()
                    .unwrap()
                    .read_to_string(&mut diagnostic)
                    .unwrap();
                panic!("watch exited before rendering: {diagnostic}");
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "PTY missing {:?}: {:?}",
            String::from_utf8_lossy(target),
            String::from_utf8_lossy(&self.output[..self.output.len().min(600)])
        );
    }

    fn check_exit(&mut self, code: i32, baseline: libc::termios, baseline_flags: libc::c_int) {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            self.read();
            if let Some(status) = self.child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(code));
                break;
            }
            assert!(Instant::now() < until, "watch failed to quit");
            thread::sleep(Duration::from_millis(10));
        }
        self.wait_for(b"\x1b[?1049l");
        #[cfg(target_os = "macos")]
        if baseline.c_lflag & libc::PENDIN == 0 {
            // Darwin sets PENDIN on return to canonical mode. Query readable
            // bytes as the next terminal reader would, without consuming input.
            let mut readable: libc::c_int = 0;
            // SAFETY: the slave is live and FIONREAD writes one C int.
            assert_eq!(
                unsafe { libc::ioctl(self.slave.as_raw_fd(), libc::FIONREAD, &mut readable) },
                0
            );
        }
        let actual = attributes(&self.slave);
        assert_eq!(actual.c_iflag, baseline.c_iflag);
        assert_eq!(actual.c_oflag, baseline.c_oflag);
        assert_eq!(actual.c_cflag, baseline.c_cflag);
        assert_eq!(actual.c_lflag, baseline.c_lflag);
        assert_eq!(actual.c_cc, baseline.c_cc);
        let actual_flags = flags(&self.slave);
        #[cfg(target_os = "macos")]
        let (actual_flags, baseline_flags) = {
            // XNU records writes on the shared stdout/slave file description
            // as FWASWRITTEN (bsd/sys/fcntl.h). Compare all other flags.
            const FWASWRITTEN: libc::c_int = 0x0001_0000;
            (actual_flags & !FWASWRITTEN, baseline_flags & !FWASWRITTEN)
        };
        assert_eq!(actual_flags, baseline_flags);
    }

    fn signal(&self, signal: i32) {
        // SAFETY: only signal the child process owned by this test.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn flags(tty: &File) -> libc::c_int {
    // SAFETY: F_GETFL reads the live descriptor's status.
    let result = unsafe { libc::fcntl(tty.as_raw_fd(), libc::F_GETFL) };
    assert!(result >= 0);
    result
}

fn attributes(tty: &File) -> libc::termios {
    // SAFETY: termios is a C record; tcgetattr initializes its fields.
    let mut attributes = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut attributes) },
        0
    );
    attributes
}

#[test]
fn watch_pty_quit_and_keyboard_interrupt_restore_terminal() {
    for quit in [b'q', 3] {
        let (mut session, baseline, flags) = Session::start(120, 30);
        session.wait_for(b"[focus]");
        assert_ne!(
            attributes(&session.slave).c_lflag & libc::ICANON,
            baseline.c_lflag & libc::ICANON
        );
        session.master.write_all(&[quit]).unwrap();
        session.check_exit(0, baseline, flags);
    }
}

#[test]
fn watch_pty_signals_restore_terminal() {
    for (signal, code) in [(libc::SIGINT, 130), (libc::SIGTERM, 143)] {
        let (mut session, baseline, flags) = Session::start(120, 30);
        session.wait_for(b"[focus]");
        session.signal(signal);
        session.check_exit(code, baseline, flags);
    }
}

#[test]
fn watch_pty_recovers_from_small_viewport() {
    let (mut session, baseline, flags) = Session::start(49, 12);
    session.wait_for(b"Resize");
    let size = libc::winsize {
        ws_row: 30,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: ioctl receives a checked winsize and the test-owned terminal.
    assert_eq!(
        unsafe { libc::ioctl(session.slave.as_raw_fd(), libc::TIOCSWINSZ, &size) },
        0
    );
    session.signal(libc::SIGWINCH);
    session.wait_for(b"[focus]");
    session.master.write_all(b"q").unwrap();
    session.check_exit(0, baseline, flags);
}

#[test]
fn watch_requires_terminal_stdin_and_stdout() {
    let output = Command::new(binary()).arg("--watch").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("watch requires terminal"));
}

#[test]
fn one_shot_tty_selects_pretty_and_plain_overrides_it() {
    for (args, header, pretty) in [
        (&["--offline"][..], "KIND", true),
        (&["--offline", "--plain"][..], "# KIND", false),
    ] {
        let (mut session, baseline, _) = Session::start_with_args(34, 6, args);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            session.read();
            if let Some(status) = session.child.try_wait().unwrap() {
                assert!(status.success());
                session.read();
                break;
            }
            assert!(Instant::now() < deadline, "one-shot output did not exit");
            thread::sleep(Duration::from_millis(10));
        }
        let text = std::str::from_utf8(&session.output).unwrap();
        assert!(text.starts_with(header), "{text}");
        assert!(!text.contains('\x1b'));
        assert_eq!(attributes(&session.slave).c_lflag, baseline.c_lflag);
        if pretty {
            let rule = text.lines().nth(1).unwrap();
            assert!(rule.chars().count() > 34);
            assert!(rule.chars().all(|c| c == '─'));
        }
    }
}
