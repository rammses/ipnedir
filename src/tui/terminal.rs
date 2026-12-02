use std::{
    ffi::CStr,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, BorrowedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::Path,
};

pub(super) struct Screen {
    input: File,
    saved: libc::termios,
    screen: bool,
    raw: bool,
}

impl Screen {
    pub fn open(stdin: BorrowedFd<'_>) -> io::Result<Self> {
        let mut name = [0; 4096];
        // SAFETY: ttyname_r writes within the supplied buffer and both fds stay open.
        let result = unsafe { libc::ttyname_r(stdin.as_raw_fd(), name.as_mut_ptr(), name.len()) };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result));
        }
        let name = CStr::from_bytes_until_nul(
            // SAFETY: c_char has one byte and the slice ties its lifetime to name.
            unsafe { std::slice::from_raw_parts(name.as_ptr().cast::<u8>(), name.len()) },
        )
        .map_err(io::Error::other)?;
        let input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(Path::new(std::ffi::OsStr::from_bytes(name.to_bytes())))?;
        let mut original: libc::stat = unsafe { std::mem::zeroed() };
        let mut reopened = original;
        // SAFETY: both stat pointers refer to live writable C records.
        cvt(unsafe { libc::fstat(stdin.as_raw_fd(), &mut original) })?;
        cvt(unsafe { libc::fstat(input.as_raw_fd(), &mut reopened) })?;
        if reopened.st_mode & libc::S_IFMT != libc::S_IFCHR || original.st_rdev != reopened.st_rdev
        {
            return Err(io::Error::other("terminal identity changed"));
        }
        let mut saved = unsafe { std::mem::zeroed() };
        // SAFETY: input is open and saved is writable termios storage.
        cvt(unsafe { libc::tcgetattr(input.as_raw_fd(), &mut saved) })?;
        Ok(Self {
            input,
            saved,
            screen: false,
            raw: false,
        })
    }

    pub fn enter(&mut self) -> io::Result<()> {
        let mut raw = self.saved;
        // SAFETY: both calls operate on initialized termios and the owned terminal.
        unsafe { libc::cfmakeraw(&mut raw) };
        self.raw = true;
        cvt(unsafe { libc::tcsetattr(self.input.as_raw_fd(), libc::TCSANOW, &raw) })?;
        self.screen = true;
        let mut out = io::stdout().lock();
        out.write_all(b"\x1b[?25s\x1b[?1049h\x1b[?25l")?;
        out.flush()
    }

    pub fn read(&mut self, bytes: &mut [u8], pending_escape: bool) -> io::Result<usize> {
        let mut fd = libc::pollfd {
            fd: self.input.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives one live pollfd with an owned descriptor.
        let ready = cvt(unsafe { libc::poll(&mut fd, 1, if pending_escape { 25 } else { 100 }) })?;
        if ready == 0 {
            return Ok(0);
        }
        match self.input.read(bytes) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "terminal input closed",
            )),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(0),
            result => result,
        }
    }
    pub fn restore(&mut self) -> io::Result<()> {
        let raw = if std::mem::take(&mut self.raw) {
            // SAFETY: the original record and descriptor stay valid through restoration.
            cvt(unsafe { libc::tcsetattr(self.input.as_raw_fd(), libc::TCSANOW, &self.saved) })
                .map(|_| ())
        } else {
            Ok(())
        };
        let screen = if std::mem::take(&mut self.screen) {
            let mut out = io::stdout().lock();
            out.write_all(b"\x1b[?1049l\x1b[?25h\x1b[?25r")
                .and_then(|_| out.flush())
        } else {
            Ok(())
        };
        raw.and(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn cvt(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}
