//! Asks the internet what time it is, for the codes: after a start, after a
//! sleep, in which the clock of the board can go minutes wrong, and then every
//! hour. Nobody signs the answer. So what a computer or somebody at the screen
//! just said goes first, and a time that the board has only moves a little.

use embassy_net::{
    IpEndpoint,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Instant, with_timeout};

use crate::dial::{Net, find, is_up};

const HOST: &str = "time.cloudflare.com";
const PORT: u16 = 123;
const LONG: usize = 48;
/// From 1900, where this way of counting begins, to 1970.
const TO_1970: u32 = 2_208_988_800;
/// It cannot be earlier than when this was written.
const EARLIEST: u32 = 1_798_000_000;
/// A clock that ran on during a sleep is not further off than this.
const OFF: u64 = 15 * 60;
const HOUR: u64 = 60 * 60;
/// After one that did not work.
const FIRST: u64 = 15;

/// The time in an answer to the question with this mark.
fn told(mark: [u8; 8], packet: &[u8]) -> Option<u32> {
    let packet: &[u8; LONG] = packet.first_chunk()?;
    // From a server that knows the time itself, and to this question.
    if packet[0] >> 6 == 3 || packet[0] & 7 != 4 || !(1..16).contains(&packet[1]) || packet[24..32] != mark {
        return None;
    }
    let (seconds, part) = packet[40..].split_first_chunk::<4>()?;
    if *seconds == [0; 4] {
        // It does not know.
        return None;
    }
    // The count starts again in 2036, which this goes along with.
    let unix = u32::from_be_bytes(*seconds).wrapping_sub(TO_1970).checked_add(u32::from(part[0] >> 7))?;
    (unix >= EARLIEST).then_some(unix)
}

async fn ask(net: Net) -> Option<u32> {
    let to = IpEndpoint::new(find(net, HOST).await.ok()?, PORT);
    let (mut in_about, mut out_about) = ([PacketMetadata::EMPTY; 2], [PacketMetadata::EMPTY; 1]);
    let (mut incoming, mut outgoing) = ([0; 2 * LONG], [0; LONG]);
    let mut socket = UdpSocket::new(net, &mut in_about, &mut incoming, &mut out_about, &mut outgoing);
    socket.bind(0).ok()?;
    let mut mark = [0; 8];
    crate::entropy::random(&mut mark);
    let mut packet = [0; LONG];
    // Version 4, a question.
    packet[0] = 0x23;
    packet[40..].copy_from_slice(&mark);
    socket.send_to(&packet, to).await.ok()?;
    // One that takes longer would be too far off.
    with_timeout(Duration::from_secs(2), async {
        loop {
            // One that is longer than this is not an answer to it.
            if let Ok((count, from)) = socket.recv_from(&mut packet).await
                && from.endpoint == to
                && let Some(unix) = told(mark, &packet[..count])
            {
                return unix;
            }
        }
    })
    .await
    .ok()
}

/// Sees to it that the board knows the time.
pub struct Clock {
    next: Instant,
    pause: u64,
}

impl Clock {
    pub const fn new() -> Self {
        Self { next: Instant::from_ticks(0), pause: FIRST }
    }

    pub fn wants(&self) -> bool {
        !crate::usage::is_sure() && Instant::now() >= self.next
    }

    /// Asks when it is time for that.
    pub async fn set(&mut self, net: Net) {
        if !self.wants() || !is_up(net) {
            return;
        }
        let unix = ask(net).await.map(u64::from);
        // A computer can have told it meanwhile.
        if let Some(unix) = unix
            && !crate::usage::is_sure()
            && crate::usage::now().is_none_or(|now| now.abs_diff(unix) <= OFF)
        {
            crate::usage::guess_time(unix);
            (self.next, self.pause) = (Instant::now() + Duration::from_secs(HOUR), FIRST);
            return;
        }
        self.next = Instant::now() + Duration::from_secs(self.pause);
        self.pause = (self.pause * 2).min(HOUR);
    }
}
