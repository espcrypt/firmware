#![no_std]

extern crate alloc;

pub mod frames;
mod line;
mod message;
pub mod pace;
pub mod send;
mod session;
mod transport;

pub use line::{LineDecoder, LineError, LineEvent};
pub use message::{Command, PasskeyReply, Request, VaultReply};
pub use session::{SessionError, VaultSession};
pub use transport::{AsyncLineHandler, ServeError, serve_lines};
