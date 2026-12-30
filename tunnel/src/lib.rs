#![no_std]
//! The way of a board to computers and servers that are not on its network. The
//! board calls: it signs in with SSH to one server of its owner that is on
//! their Tailscale network, and goes on from there to the others. So nothing
//! has to be open for the board itself, and it works behind the hotspot of a
//! phone. What a computer and the board say to each other stays closed for that
//! server: it is the same paired session as over Wi-Fi.

extern crate alloc;

pub mod ssh;

use alloc::{string::String, vec::Vec};
use core::cell::RefCell;

use ed25519_dalek::SigningKey;
use embassy_futures::{
    join::join,
    select::{Either3, select3},
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use embedded_io_async::{Read, Write};

pub use ssh::{Fail, Reader, Refused, Ssh, Writer};

const SIGN_IN: Duration = Duration::from_secs(20);
/// A machine that does not answer within this is not there.
const REACH: Duration = Duration::from_secs(6);
/// The server itself is asked this often whether it is still there, and has so
/// long to answer.
const ALIVE: Duration = Duration::from_secs(25);
const LOST: Duration = Duration::from_secs(12);
/// While somebody looks at the page.
const LOOK: Duration = Duration::from_secs(5);
/// So many computers use the board this way at once.
const CALLS: usize = 2;
/// A computer that does not want the board now is asked again after this, and
/// one that is not there after longer.
const AGAIN: Duration = Duration::from_secs(20);
const LATER: Duration = Duration::from_secs(60);
/// How long a computer may think about whether it wants the board.
const ANSWER: Duration = Duration::from_secs(12);

/// A computer or a server on the other side.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Peer {
    pub name: String,
    pub address: String,
    pub port: u16,
    /// Its app can use this board.
    pub computer: bool,
}

/// Whether something is there, for the page.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum There {
    #[default]
    Unknown,
    /// How many milliseconds it takes to get there and back.
    Yes(u16),
    /// The server that the board goes through may not go there.
    Forbidden,
    No,
}

/// What the board does for the tunnel.
#[allow(async_fn_in_trait)]
pub trait Board {
    /// Somebody looks at the page.
    fn looks(&self) -> bool;
    /// How the server itself is.
    fn door(&self, there: There);
    fn peer(&self, at: usize, there: There);
    /// Whether that computer uses the board now, and this way.
    fn call(&self, at: usize, on: bool);
    /// Lets a computer use the board, for as long as it wants.
    async fn serve<W: Write>(&self, reader: Reader<'_, W>, writer: Writer<'_, W>);
}

fn there(found: Result<Duration, Refused>) -> There {
    match found {
        Ok(time) => There::Yes(time.as_millis().clamp(1, 9999) as u16),
        Err(Refused::Forbidden) => There::Forbidden,
        Err(_) => There::No,
    }
}

/// Signs in to the server and keeps the way open, until it ends.
#[allow(clippy::too_many_arguments)]
pub async fn run<R: Read, W: Write, B: Board>(
    reader: R,
    writer: W,
    user: &str,
    host: &[u8; 32],
    key: &SigningKey,
    random: &mut [u8; 48],
    peers: &[Peer],
    hello: &[u8],
    board: &B,
) -> Fail {
    let signed = with_timeout(SIGN_IN, ssh::sign_in(reader, writer, user, host, key, random)).await;
    let (ssh, input) = match signed {
        Ok(Ok(both)) => both,
        Ok(Err(fail)) => return fail,
        Err(_) => return Fail::Gone,
    };
    let now = Instant::now();
    let calls = RefCell::new(peers.iter().map(|_| (false, now)).collect::<Vec<_>>());
    let calling = join(callers(&ssh, peers, hello, &calls, board), callers(&ssh, peers, hello, &calls, board));
    const { assert!(CALLS == 2) };
    match select3(ssh.listen(input), looking(&ssh, peers, board), calling).await {
        Either3::First(fail) => fail,
        Either3::Second(()) | Either3::Third(_) => Fail::Gone,
    }
}

/// Knows how the server and the machines behind it are. Ends when the server
/// does not answer any more.
async fn looking<W: Write, B: Board>(ssh: &Ssh<W>, peers: &[Peer], board: &B) {
    loop {
        let asked = Instant::now();
        if !matches!(with_timeout(LOST, ssh.ping()).await, Ok(Ok(()))) {
            return;
        }
        board.door(there(Ok(asked.elapsed())));
        if board.looks() {
            // One after the other: each costs memory here for a moment.
            for (at, peer) in peers.iter().enumerate() {
                board.peer(at, there(reach(ssh, peer).await));
            }
        }
        while asked.elapsed() < if board.looks() { LOOK } else { ALIVE } {
            Timer::after_millis(300).await;
        }
    }
}

async fn reach<W: Write>(ssh: &Ssh<W>, peer: &Peer) -> Result<Duration, Refused> {
    let asked = Instant::now();
    match with_timeout(REACH, ssh.open(&peer.address, peer.port)).await {
        Ok(Ok(stream)) => {
            let time = asked.elapsed();
            stream.close().await;
            Ok(time)
        }
        // Something answered there, so the machine is on.
        Ok(Err(Refused::Port)) => Ok(asked.elapsed()),
        Ok(Err(why)) => Err(why),
        Err(_) => Err(Refused::Silent),
    }
}

/// Calls the computers, one after the other, and lets one that answers use the
/// board.
async fn callers<W: Write, B: Board>(ssh: &Ssh<W>, peers: &[Peer], hello: &[u8], calls: &RefCell<Vec<(bool, Instant)>>, board: &B) {
    loop {
        let due = {
            let mut calls = calls.borrow_mut();
            let now = Instant::now();
            let waits = |at: &usize| peers[*at].computer && !calls[*at].0 && calls[*at].1 <= now;
            let first = (0..peers.len()).filter(waits).min_by_key(|at| calls[*at].1);
            first.inspect(|at| calls[*at].0 = true)
        };
        let Some(at) = due else {
            Timer::after_millis(500).await;
            continue;
        };
        let wait = call(ssh, &peers[at], at, hello, board).await;
        calls.borrow_mut()[at] = (false, Instant::now() + wait);
    }
}

async fn call<W: Write, B: Board>(ssh: &Ssh<W>, peer: &Peer, at: usize, hello: &[u8], board: &B) -> Duration {
    let asked = Instant::now();
    let Ok(Ok(mut stream)) = with_timeout(REACH, ssh.open(&peer.address, peer.port)).await else {
        return LATER;
    };
    board.peer(at, there(Ok(asked.elapsed())));
    let began = Instant::now();
    {
        let (reader, mut writer) = stream.halves();
        let wants = writer.write_all(hello).await.is_ok() && with_timeout(ANSWER, reader.answered()).await == Ok(true);
        if wants {
            board.call(at, true);
            board.serve(reader, writer).await;
            board.call(at, false);
        }
    }
    stream.close().await;
    // One that used the board can come back at once.
    if began.elapsed() > AGAIN { Duration::from_secs(1) } else { AGAIN }
}
