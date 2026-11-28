
pub const PACKET_SIZE: usize = 64;
pub const MAX_MESSAGE: usize = 2048 + 7;
pub const BROADCAST_CHANNEL: u32 = u32::MAX;

pub const PING: u8 = 0x81;
pub const INIT: u8 = 0x86;
pub const WINK: u8 = 0x88;
pub const CBOR: u8 = 0x90;
pub const CANCEL: u8 = 0x91;
pub const KEEPALIVE: u8 = 0xbb;
pub const ERROR: u8 = 0xbf;

pub const fn next_channel(previous: u32) -> u32 {
    let candidate = previous.wrapping_add(1);
    if candidate == 0 || candidate == BROADCAST_CHANNEL {
        1
    } else {
        candidate
    }
}

pub fn init_reply(nonce: &[u8], channel: u32, output: &mut [u8; 17]) -> bool {
    if nonce.len() != 8 || channel == 0 || channel == BROADCAST_CHANNEL {
        return false;
    }
    output[..8].copy_from_slice(nonce);
    output[8..12].copy_from_slice(&channel.to_be_bytes());
    output[12..16].copy_from_slice(&[2, 1, 0, 0]);
    output[16] = 0x0d;
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidError {
    InvalidCommand = 0x01,
    InvalidLength = 0x03,
    InvalidSequence = 0x04,
    MessageTimeout = 0x05,
    ChannelBusy = 0x06,
    InvalidChannel = 0x0b,
    Other = 0x7f,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub channel: u32,
    pub command: u8,
    pub payload: &'a [u8],
}

pub struct Reassembler {
    buffer: [u8; MAX_MESSAGE],
    channel: u32,
    command: u8,
    expected: usize,
    received: usize,
    next_sequence: u8,
    active: bool,
}

impl Reassembler {
    pub const fn new() -> Self {
        Self {
            buffer: [0; MAX_MESSAGE],
            channel: 0,
            command: 0,
            expected: 0,
            received: 0,
            next_sequence: 0,
            active: false,
        }
    }

    pub fn push(&mut self, packet: &[u8]) -> Result<Option<Message<'_>>, HidError> {
        if packet.len() != PACKET_SIZE {
            self.reset();
            return Err(HidError::InvalidLength);
        }
        let channel = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        if packet[4] & 0x80 != 0 {
            let command = packet[4];
            let expected = u16::from_be_bytes([packet[5], packet[6]]) as usize;
            if expected > MAX_MESSAGE {
                self.reset();
                return Err(HidError::InvalidLength);
            }
            if self.active && channel != self.channel {
                return Err(HidError::ChannelBusy);
            }
            if self.active && command == INIT {
                self.reset();
                return self.push(packet);
            }
            if self.active {
                self.reset();
                return Err(HidError::InvalidSequence);
            }
            let count = expected.min(PACKET_SIZE - 7);
            self.buffer[..count].copy_from_slice(&packet[7..7 + count]);
            self.channel = channel;
            self.command = command;
            self.expected = expected;
            self.received = count;
            self.next_sequence = 0;
            self.active = count < expected;
            if !self.active {
                return Ok(Some(Message {
                    channel,
                    command,
                    payload: &self.buffer[..expected],
                }));
            }
            return Ok(None);
        }

        if !self.active || channel != self.channel {
            if self.active && channel != self.channel {
                return Ok(None);
            }
            if !self.active {
                return Ok(None);
            }
            self.reset();
            return Err(HidError::InvalidChannel);
        }
        if packet[4] != self.next_sequence || self.next_sequence >= 0x80 {
            self.reset();
            return Err(HidError::InvalidSequence);
        }
        let count = (self.expected - self.received).min(PACKET_SIZE - 5);
        self.buffer[self.received..self.received + count].copy_from_slice(&packet[5..5 + count]);
        self.received += count;
        self.next_sequence += 1;
        if self.received == self.expected {
            self.active = false;
            return Ok(Some(Message {
                channel: self.channel,
                command: self.command,
                payload: &self.buffer[..self.expected],
            }));
        }
        Ok(None)
    }

    pub fn reset(&mut self) {
        self.buffer[..self.received].fill(0);
        self.channel = 0;
        self.command = 0;
        self.expected = 0;
        self.received = 0;
        self.next_sequence = 0;
        self.active = false;
    }
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

pub fn encode(
    channel: u32,
    command: u8,
    payload: &[u8],
    reports: &mut [[u8; PACKET_SIZE]],
) -> Option<usize> {
    if payload.len() > MAX_MESSAGE {
        return None;
    }
    let continuations = payload
        .len()
        .saturating_sub(PACKET_SIZE - 7)
        .div_ceil(PACKET_SIZE - 5);
    let report_count = 1 + continuations;
    if reports.len() < report_count {
        return None;
    }
    reports[0].fill(0);
    reports[0][..4].copy_from_slice(&channel.to_be_bytes());
    reports[0][4] = command;
    reports[0][5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    let first = payload.len().min(PACKET_SIZE - 7);
    reports[0][7..7 + first].copy_from_slice(&payload[..first]);
    let mut offset = first;
    for (sequence, report) in reports[1..report_count].iter_mut().enumerate() {
        report.fill(0);
        report[..4].copy_from_slice(&channel.to_be_bytes());
        report[4] = sequence as u8;
        let count = (payload.len() - offset).min(PACKET_SIZE - 5);
        report[5..5 + count].copy_from_slice(&payload[offset..offset + count]);
        offset += count;
    }
    Some(report_count)
}
