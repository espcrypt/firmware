//! Asks a website for a file, or only what it says about that file.

use alloc::{format, string::String, vec::Vec};

use embedded_io_async::{Read, Write};

use crate::tls::{Line, Lost};

/// A line of the answer that is longer is of no use here and goes by.
const LONGEST: usize = 2048;

/// What a website says before the file itself.
#[derive(Default)]
pub struct Head {
    pub status: u16,
    /// How much comes now.
    pub length: Option<u32>,
    /// Where in the file it begins.
    pub from: u32,
    /// The file is somewhere else.
    pub place: Option<String>,
    line: Vec<u8>,
}

impl Head {
    /// Takes a piece and gives how much of it was still the head, or nothing
    /// when there is more to come.
    fn pass(&mut self, bytes: &[u8]) -> Option<usize> {
        for (at, &byte) in bytes.iter().enumerate() {
            if byte != b'\n' {
                if self.line.len() < LONGEST && self.line.try_reserve(1).is_ok() {
                    self.line.push(byte);
                }
                continue;
            }
            let line = core::mem::take(&mut self.line);
            let line = line.trim_ascii_end();
            if line.is_empty() {
                return Some(at + 1);
            }
            // One that was cut off says nothing.
            if let Some(line) = core::str::from_utf8(line).ok().filter(|line| line.len() < LONGEST - 1) {
                self.know(line);
            }
        }
        None
    }

    fn know(&mut self, line: &str) {
        if self.status == 0 {
            self.status = line.split(' ').nth(1).and_then(|status| status.parse().ok()).unwrap_or(1);
            return;
        }
        let Some((name, value)) = line.split_once(':') else { return };
        let value = value.trim_ascii();
        if name.eq_ignore_ascii_case("location") {
            self.place = Some(value.into());
        } else if name.eq_ignore_ascii_case("content-length") {
            self.length = value.parse().ok();
        } else if name.eq_ignore_ascii_case("content-range") {
            let from = value.strip_prefix("bytes ").and_then(|value| value.split('-').next());
            self.from = from.and_then(|from| from.parse().ok()).unwrap_or(0);
        }
    }
}

/// The site and the page of an address.
pub fn parts(address: &str) -> Option<(&str, &str)> {
    let rest = address.strip_prefix("https://")?;
    // The lines to a site have room for a name like this.
    Some(rest.split_at(rest.find('/')?)).filter(|(host, _)| (1..64).contains(&host.len()))
}

/// Asks for what is at `page`, from byte `from` on, or only about it. What
/// already came of the file itself is at the start of `piece`.
pub async fn ask<S: Read + Write>(
    line: &mut Line<S>,
    (host, page): (&str, &str),
    from: Option<u32>,
    piece: &mut [u8],
) -> Result<(Head, usize), Lost> {
    let (what, range) = match from {
        Some(from) => ("GET", format!("Range: bytes={from}-\r\n")),
        None => ("HEAD", String::new()),
    };
    let question = format!("{what} {page} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: espcrypt\r\n{range}\r\n");
    line.write(question.as_bytes()).await?;
    drop(question);
    let mut head = Head::default();
    loop {
        let count = line.read(piece).await?;
        if count == 0 {
            return Err(Lost);
        }
        if let Some(used) = head.pass(&piece[..count]) {
            piece.copy_within(used..count, 0);
            return Ok((head, count - used));
        }
    }
}
