//! Which computers use the board, for `leave`: the open vault is the same one
//! for all of them, so it locks when nobody is at any of them anymore.

use espcrypt_protocol::Command;

/// The computer on the cable. The others are known by the key ID they are
/// paired with, however many programs on them use the board.
pub const CABLE: [u8; 8] = [0; 8];

/// Every app asks for the status now and then. One that did not for this long
/// is gone: closed, asleep or out of reach.
const GONE_SECONDS: u64 = 120;

/// Somebody at the screen of the board itself.
#[cfg(feature = "chip-esp32")]
pub const SCREEN: [u8; 8] = [0xff; 8];

/// Eight computers can be paired, and one is on the cable.
const COMPUTERS: usize = if cfg!(feature = "chip-esp32") { 10 } else { 9 };

#[derive(Clone, Copy)]
struct Computer {
    who: [u8; 8],
    heard: u64,
    away: bool,
}

pub struct Presence {
    computers: [Option<Computer>; COMPUTERS],
}

/// What an app also asks by itself, with nobody there.
pub fn by_itself(command: Command, peek: bool) -> bool {
    peek || matches!(
        command,
        Command::Status
            | Command::Lock
            | Command::SetTime
            | Command::List
            | Command::SshList
            | Command::RsaList
            | Command::SlotList
            | Command::PasskeyStatus
            | Command::PasskeyList
            | Command::RadioGet
            | Command::LedGet
            | Command::HardenCheck
            | Command::RemoteState
            | Command::Tailnet
    )
}

impl Presence {
    pub const fn new() -> Self {
        Self { computers: [None; COMPUTERS] }
    }

    /// A computer sent a command, at `now` in seconds.
    pub fn heard(&mut self, who: [u8; 8], command: Command, peek: bool, now: u64) {
        let known = self.computers.iter().position(|place| place.is_some_and(|computer| computer.who == who));
        let place = known.unwrap_or_else(|| {
            // A free place, or that of the one not heard for the longest.
            let mut oldest = 0;
            for (index, place) in self.computers.iter().enumerate() {
                let heard = |place: &Option<Computer>| place.map_or(0, |computer| computer.heard + 1);
                if heard(place) < heard(&self.computers[oldest]) {
                    oldest = index;
                }
            }
            oldest
        });
        let away = command == Command::Leave
            || (by_itself(command, peek) && known.is_some_and(|place| self.computers[place].is_some_and(|computer| computer.away)));
        self.computers[place] = Some(Computer { who, heard: now, away });
    }

    /// Whether somebody is at another computer than `who`.
    pub fn others(&self, who: [u8; 8], now: u64) -> bool {
        self.computers
            .iter()
            .flatten()
            .any(|computer| computer.who != who && !computer.away && now.saturating_sub(computer.heard) < GONE_SECONDS)
    }
}
