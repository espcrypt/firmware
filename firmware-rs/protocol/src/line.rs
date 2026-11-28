use heapless::Vec;

pub struct LineDecoder<const N: usize> {
    bytes: Vec<u8, N>,
    discarding: bool,
    ready: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineError {
    TooLong,
}

pub enum LineEvent<'a> {
    None,
    Line(&'a [u8]),
    Error(LineError),
}

impl<const N: usize> LineDecoder<N> {
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            discarding: false,
            ready: false,
        }
    }

    pub fn push(&mut self, byte: u8) -> LineEvent<'_> {
        if self.ready {
            return LineEvent::None;
        }
        if byte == b'\r' {
            return LineEvent::None;
        }
        if byte == b'\n' {
            if self.discarding {
                self.discarding = false;
                self.bytes.clear();
                return LineEvent::None;
            }
            if self.bytes.is_empty() {
                return LineEvent::None;
            }
            self.ready = true;
            return LineEvent::Line(&self.bytes);
        }
        if self.discarding {
            return LineEvent::None;
        }
        if self.bytes.push(byte).is_err() {
            self.bytes.as_mut_slice().fill(0);
            self.bytes.clear();
            self.discarding = true;
            return LineEvent::Error(LineError::TooLong);
        }
        LineEvent::None
    }

    pub fn consume_line(&mut self) {
        self.bytes.as_mut_slice().fill(0);
        self.bytes.clear();
        self.ready = false;
    }
}

impl<const N: usize> Default for LineDecoder<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for LineDecoder<N> {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().fill(0);
    }
}
