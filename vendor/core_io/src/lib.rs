#![no_std]

pub mod prelude {
    pub use crate::{Read, Seek, Write};
}

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorKind {
    NotFound,
    AlreadyExists,
    InvalidInput,
    UnexpectedEof,
    WriteZero,
    Interrupted,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Error {
    kind: ErrorKind,
    text: &'static str,
}

impl Error {
    pub const fn new(kind: ErrorKind, text: &'static str) -> Self {
        Self { kind, text }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn text(&self) -> &'static str {
        self.text
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(self.text)
    }
}

pub trait Read {
    fn read(&mut self, out: &mut [u8]) -> Result<usize>;

    fn read_exact(&mut self, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            match self.read(out)? {
                0 => return Err(Error::new(ErrorKind::UnexpectedEof, "the end came too soon")),
                count => out = &mut out[count..],
            }
        }
        Ok(())
    }
}

pub trait Write {
    fn write(&mut self, bytes: &[u8]) -> Result<usize>;
    fn flush(&mut self) -> Result<()>;

    fn write_all(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            match self.write(bytes)? {
                0 => return Err(Error::new(ErrorKind::WriteZero, "nothing more was written")),
                count => bytes = &bytes[count..],
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SeekFrom {
    Start(u64),
    End(i64),
    Current(i64),
}

pub trait Seek {
    fn seek(&mut self, to: SeekFrom) -> Result<u64>;
}

impl<T: Read + ?Sized> Read for &mut T {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        (**self).read(out)
    }
}

impl<T: Write + ?Sized> Write for &mut T {
    fn write(&mut self, bytes: &[u8]) -> Result<usize> {
        (**self).write(bytes)
    }

    fn flush(&mut self) -> Result<()> {
        (**self).flush()
    }
}

impl<T: Seek + ?Sized> Seek for &mut T {
    fn seek(&mut self, to: SeekFrom) -> Result<u64> {
        (**self).seek(to)
    }
}

/// Reads from memory.
pub struct Cursor<T> {
    bytes: T,
    at: usize,
}

impl<T> Cursor<T> {
    pub fn new(bytes: T) -> Self {
        Self { bytes, at: 0 }
    }
}

impl<T: AsRef<[u8]>> Read for Cursor<T> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let rest = &self.bytes.as_ref()[self.at..];
        let count = rest.len().min(out.len());
        out[..count].copy_from_slice(&rest[..count]);
        self.at += count;
        Ok(count)
    }
}
