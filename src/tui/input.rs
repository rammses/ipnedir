use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(super) enum Key {
    Quit,
    Escape,
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Tab,
    Pause,
    Help,
    Routes,
    SortRoutes,
}

#[derive(Default)]
pub(super) struct Input {
    sequence: Vec<u8>,
    started: Option<Instant>,
}

impl Input {
    pub fn pending(&self) -> bool {
        self.started.is_some()
    }

    pub fn expire(&mut self, now: Instant) -> Option<Key> {
        if self
            .started
            .is_some_and(|at| now.duration_since(at) >= Duration::from_millis(25))
        {
            self.started = None;
            let escape = self.sequence == b"\x1b";
            self.sequence.clear();
            return escape.then_some(Key::Escape);
        }
        None
    }

    pub fn push(&mut self, byte: u8, now: Instant) -> Option<Key> {
        if byte == 3 {
            return Some(Key::Quit);
        }
        if byte == 27 {
            self.sequence.clear();
            self.sequence.push(byte);
            self.started = Some(now);
            return None;
        }
        if self.sequence.is_empty() {
            return match byte {
                b'q' => Some(Key::Quit),
                b'j' => Some(Key::Down),
                b'k' => Some(Key::Up),
                b'\t' => Some(Key::Tab),
                b' ' => Some(Key::Pause),
                b'?' => Some(Key::Help),
                b'r' => Some(Key::Routes),
                b's' => Some(Key::SortRoutes),
                _ => None,
            };
        }
        self.sequence.push(byte);
        if self.sequence.len() == 2 && matches!(byte, b'[' | b'O') {
            return None;
        }
        if self.sequence.len() >= 3 && (0x20..=0x3f).contains(&byte) && self.sequence.len() < 32 {
            return None;
        }
        let key = match self.sequence.as_slice() {
            b"\x1b[A" | b"\x1bOA" => Some(Key::Up),
            b"\x1b[B" | b"\x1bOB" => Some(Key::Down),
            b"\x1b[H" | b"\x1bOH" | b"\x1b[1~" | b"\x1b[7~" => Some(Key::Home),
            b"\x1b[F" | b"\x1bOF" | b"\x1b[4~" | b"\x1b[8~" => Some(Key::End),
            b"\x1b[5~" => Some(Key::PageUp),
            b"\x1b[6~" => Some(Key::PageDown),
            [27, b'[', payload @ .., b'u'] => extended(payload),
            _ => None,
        };
        self.sequence.clear();
        self.started = None;
        key
    }
}

fn extended(payload: &[u8]) -> Option<Key> {
    let mut parts = std::str::from_utf8(payload).ok()?.split(';');
    let code: u32 = parts.next()?.split(':').next()?.parse().ok()?;
    let mut modifiers = parts.next().unwrap_or("1").split(':');
    let flags = modifiers.next()?.parse::<u32>().ok()?.checked_sub(1)?;
    if !matches!(modifiers.next().unwrap_or("1"), "1" | "2") {
        return None;
    }
    match code {
        67 | 99 if flags & 4 != 0 => Some(Key::Quit),
        9 => Some(Key::Tab),
        27 => Some(Key::Escape),
        32 => Some(Key::Pause),
        63 => Some(Key::Help),
        106 => Some(Key::Down),
        107 => Some(Key::Up),
        113 => Some(Key::Quit),
        114 => Some(Key::Routes),
        115 => Some(Key::SortRoutes),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_input_handles_fragmented_keys_and_discards_incomplete_sequences() {
        let at = Instant::now();
        let mut input = Input::default();
        assert!(input.push(27, at).is_none());
        assert!(input.push(b'[', at).is_none());
        assert!(matches!(input.push(b'A', at), Some(Key::Up)));
        assert!(input.push(27, at).is_none());
        assert!(input.expire(at + Duration::from_millis(24)).is_none());
        assert!(matches!(
            input.expire(at + Duration::from_millis(25)),
            Some(Key::Escape)
        ));
        for byte in b"\x1b[999" {
            assert!(input.push(*byte, at).is_none());
        }
        assert!(input.expire(at + Duration::from_millis(25)).is_none());
        assert!(matches!(input.push(b'q', at), Some(Key::Quit)));
    }

    #[test]
    fn terminal_input_ignores_release_and_accepts_modified_ctrl_c() {
        let at = Instant::now();
        let mut input = Input::default();
        assert!(
            b"\x1b[113;1:3u"
                .iter()
                .all(|b| input.push(*b, at).is_none())
        );
        assert!(matches!(
            b"\x1b[99;5u".iter().find_map(|b| input.push(*b, at)),
            Some(Key::Quit)
        ));
    }
}
