//! The items of a container, one at a time, as the JSON they are kept as.

use alloc::vec::Vec;

use serde_json::Value;
use zeroize::Zeroize;

pub const KIND_FILE: u8 = 0;
pub const KIND_SSH: u8 = 1;
pub const KIND_KEY: u8 = 2;
/// A BOOT slot that an older app kept here.
pub const KIND_TOTP: u8 = 3;

/// The id of an item that has none.
pub const NO_ID: u32 = u32::MAX;

/// The id and kind of an item; None when it is not JSON.
pub fn classify(row: &[u8]) -> Option<(u32, u8)> {
    let mut value: Value = serde_json::from_slice(row).ok()?;
    let id = value
        .get("id")
        .and_then(Value::as_u64)
        .and_then(|id| u32::try_from(id).ok())
        .unwrap_or(NO_ID);
    let kind = match value.get("kind").and_then(Value::as_str) {
        Some("ssh") => KIND_SSH,
        Some("rsa" | "key") => KIND_KEY,
        _ if value.get("app").and_then(Value::as_str) == Some("TOTP") => KIND_TOTP,
        _ => KIND_FILE,
    };
    wipe_value(&mut value);
    Some((id, kind))
}

pub fn wipe_value(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe_value),
        Value::Object(values) => values.values_mut().for_each(wipe_value),
        _ => {}
    }
}

#[derive(PartialEq, Eq)]
enum At {
    Start,
    /// Before an item; a comma may still have to come first.
    Between,
    Item,
    End,
    Broken,
}

/// Cuts a JSON array that arrives in pieces into its items.
pub struct Splitter {
    at: At,
    row: Vec<u8>,
    depth: u32,
    text: bool,
    escaped: bool,
    first: bool,
    comma: bool,
    /// The array was written as `[a,b]`, without anything between.
    pub canonical: bool,
}

impl Splitter {
    pub fn new() -> Self {
        Self {
            at: At::Start,
            row: Vec::new(),
            depth: 0,
            text: false,
            escaped: false,
            first: true,
            comma: false,
            canonical: true,
        }
    }

    /// Takes one byte; gives an item when this byte ends it.
    pub fn push(&mut self, byte: u8) -> Option<Vec<u8>> {
        match self.at {
            At::Start => match byte {
                b'[' => self.at = At::Between,
                _ if byte.is_ascii_whitespace() => self.canonical = false,
                _ => self.at = At::Broken,
            },
            At::Between => match byte {
                _ if byte.is_ascii_whitespace() => self.canonical = false,
                b',' if !self.first && !self.comma => self.comma = true,
                b']' if self.first || !self.comma => self.at = At::End,
                b',' | b']' => self.at = At::Broken,
                _ if !self.first && !self.comma => self.at = At::Broken,
                _ => {
                    self.at = At::Item;
                    self.first = false;
                    self.comma = false;
                    return self.item(byte);
                }
            },
            At::Item => return self.item(byte),
            At::End => {
                if byte.is_ascii_whitespace() {
                    self.canonical = false;
                } else {
                    self.at = At::Broken;
                }
            }
            At::Broken => {}
        }
        None
    }

    fn item(&mut self, byte: u8) -> Option<Vec<u8>> {
        if self.text {
            match byte {
                _ if self.escaped => self.escaped = false,
                b'\\' => self.escaped = true,
                b'"' => self.text = false,
                _ => {}
            }
        } else {
            match byte {
                b'"' => self.text = true,
                b'{' | b'[' => self.depth += 1,
                b',' | b']' if self.depth == 0 => {
                    self.at = if byte == b']' { At::End } else { At::Between };
                    self.comma = byte == b',';
                    let mut row = core::mem::take(&mut self.row);
                    let len = row.trim_ascii_end().len();
                    if len != row.len() {
                        self.canonical = false;
                        row.truncate(len);
                    }
                    return Some(row);
                }
                b'}' | b']' => self.depth = self.depth.saturating_sub(1),
                _ => {}
            }
        }
        if self.row.len() == self.row.capacity() {
            // Vec would leave the old copy behind when it grows.
            let mut larger = Vec::with_capacity((self.row.len() * 2).max(256));
            larger.extend_from_slice(&self.row);
            self.row.zeroize();
            self.row = larger;
        }
        self.row.push(byte);
        None
    }

    /// Whether the array came to its end.
    pub fn complete(&self) -> bool {
        self.at == At::End
    }
}

impl Drop for Splitter {
    fn drop(&mut self) {
        self.row.zeroize();
    }
}
