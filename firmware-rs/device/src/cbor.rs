use alloc::vec::Vec;

const MAX_DEPTH: usize = 8;
const MAX_CONTAINER_ITEMS: u64 = 4096;

pub struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    pub fn peek_type(&self) -> Option<u8> {
        self.input.get(self.position).map(|byte| byte >> 5)
    }

    fn head(&mut self) -> Option<(u8, u64)> {
        let initial = *self.input.get(self.position)?;
        self.position += 1;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        let width = match additional {
            0..=23 => return Some((major, additional as u64)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return None,
        };
        let end = self.position.checked_add(width)?;
        let bytes = self.input.get(self.position..end)?;
        let mut value = 0u64;
        for byte in bytes {
            value = (value << 8) | *byte as u64;
        }
        self.position = end;
        Some((major, value))
    }

    pub fn int(&mut self) -> Option<i64> {
        let position = self.position;
        let Some((major, value)) = self.head() else {
            self.position = position;
            return None;
        };
        if value > i64::MAX as u64 || major > 1 {
            self.position = position;
            return None;
        }
        Some(if major == 0 {
            value as i64
        } else {
            -1 - value as i64
        })
    }

    fn string(&mut self, expected_major: u8) -> Option<&'a [u8]> {
        let position = self.position;
        let Some((major, length)) = self.head() else {
            self.position = position;
            return None;
        };
        if major != expected_major {
            self.position = position;
            return None;
        }
        let length = usize::try_from(length).ok()?;
        let end = self.position.checked_add(length)?;
        let Some(value) = self.input.get(self.position..end) else {
            self.position = position;
            return None;
        };
        self.position = end;
        Some(value)
    }

    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        self.string(2)
    }

    pub fn text(&mut self) -> Option<&'a [u8]> {
        self.string(3)
    }

    pub fn boolean(&mut self) -> Option<bool> {
        match self.input.get(self.position).copied()? {
            0xf4 => {
                self.position += 1;
                Some(false)
            }
            0xf5 => {
                self.position += 1;
                Some(true)
            }
            _ => None,
        }
    }

    pub fn map(&mut self) -> Option<usize> {
        self.container(5)
    }

    pub fn array(&mut self) -> Option<usize> {
        self.container(4)
    }

    fn container(&mut self, expected_major: u8) -> Option<usize> {
        let position = self.position;
        let Some((major, count)) = self.head() else {
            self.position = position;
            return None;
        };
        if major != expected_major || count > MAX_CONTAINER_ITEMS {
            self.position = position;
            return None;
        }
        usize::try_from(count).ok()
    }

    fn skip_at(&mut self, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        let Some((major, value)) = self.head() else {
            return false;
        };
        match major {
            0 | 1 | 7 => true,
            2 | 3 => {
                let Some(end) = usize::try_from(value)
                    .ok()
                    .and_then(|length| self.position.checked_add(length))
                else {
                    return false;
                };
                if end > self.input.len() {
                    return false;
                }
                self.position = end;
                true
            }
            4 | 5 => {
                if value > MAX_CONTAINER_ITEMS {
                    return false;
                }
                let items = if major == 5 {
                    value.saturating_mul(2)
                } else {
                    value
                };
                (0..items).all(|_| self.skip_at(depth + 1))
            }
            6 => self.skip_at(depth + 1),
            _ => false,
        }
    }

    pub fn skip(&mut self) -> bool {
        let position = self.position;
        if self.skip_at(0) {
            true
        } else {
            self.position = position;
            false
        }
    }

    pub fn item(&mut self) -> Option<&'a [u8]> {
        let start = self.position;
        if !self.skip() {
            return None;
        }
        self.input.get(start..self.position)
    }

    pub fn is_empty(&self) -> bool {
        self.position == self.input.len()
    }
}

pub struct Writer {
    output: Vec<u8>,
    capacity: usize,
    overflow: bool,
}

impl Writer {
    pub fn new(capacity: usize) -> Self {
        Self {
            output: Vec::with_capacity(capacity),
            capacity,
            overflow: false,
        }
    }

    fn put(&mut self, bytes: &[u8]) {
        if self.overflow || self.output.len().saturating_add(bytes.len()) > self.capacity {
            self.overflow = true;
            return;
        }
        self.output.extend_from_slice(bytes);
    }

    fn head(&mut self, major: u8, value: u64) {
        let major = major << 5;
        if value < 24 {
            self.put(&[major | value as u8]);
        } else if value <= u8::MAX as u64 {
            self.put(&[major | 24, value as u8]);
        } else if value <= u16::MAX as u64 {
            self.put(&[major | 25, (value >> 8) as u8, value as u8]);
        } else if value <= u32::MAX as u64 {
            self.put(&[
                major | 26,
                (value >> 24) as u8,
                (value >> 16) as u8,
                (value >> 8) as u8,
                value as u8,
            ]);
        } else {
            self.put(&[major | 27]);
            self.put(&value.to_be_bytes());
        }
    }

    pub fn uint(&mut self, value: u64) {
        self.head(0, value);
    }

    pub fn int(&mut self, value: i64) {
        if value >= 0 {
            self.head(0, value as u64);
        } else {
            self.head(1, (-1 - value) as u64);
        }
    }

    pub fn bytes(&mut self, value: &[u8]) {
        self.head(2, value.len() as u64);
        self.put(value);
    }

    pub fn text(&mut self, value: &str) {
        self.head(3, value.len() as u64);
        self.put(value.as_bytes());
    }

    pub fn boolean(&mut self, value: bool) {
        self.put(&[if value { 0xf5 } else { 0xf4 }]);
    }

    pub fn map(&mut self, pairs: usize) {
        self.head(5, pairs as u64);
    }

    pub fn array(&mut self, items: usize) {
        self.head(4, items as u64);
    }

    pub fn overflowed(&self) -> bool {
        self.overflow
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.output
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.output
    }
}
