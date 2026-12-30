//! What is wrong with a network at the place where somebody stands, from what
//! the signal scan measured there. Only arithmetic: no page and no radio.

/// From here on a signal is strong, and below the other it is weak, in dBm.
/// The list of networks to choose from has the same limits.
pub const STRONG: i8 = -67;
pub const WEAK: i8 = -78;
/// The same for how far it is above the noise, in dB.
const CLEAR: i32 = 25;
const ENOUGH: i32 = 14;
/// Noise is mostly between -98 and -88 dBm. Above this something makes it, and
/// from the other on nobody can send at all.
const LOUD: i8 = -84;
const DEAF: i8 = -65;
/// Of 100: a channel with something on it for this long is busy, and another
/// one has to be this much quieter to be worth the trouble.
pub const BUSY: u8 = 50;
const QUIETER: i32 = 20;

/// What a channel was like, over the last few times that the radio was there.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Load {
    pub noise: Option<i8>,
    /// Which part of the time something was on it, of 100, and how much of
    /// that was of the network itself.
    pub busy: u8,
    pub own: u8,
    /// How many strong networks are on the channels next to it. They disturb
    /// it, but it cannot hear how busy they are.
    pub beside: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// The network is not heard at all.
    Silent,
    /// There is noise that is not from a network on this channel.
    Noise,
    /// Too far away, or something is in between.
    Weak,
    /// It works, but not fast.
    Fair,
    /// The channel is busy, mostly with this network itself.
    Own,
    /// It is busy with others. This one of 1, 6 and 11 is a lot quieter now,
    /// or none of them is.
    Busy(Option<u8>),
    Good,
}

/// What matters most, and sometimes something on top of that.
pub type Said = (Verdict, Option<Verdict>);

/// 2 is strong, 1 is enough to work, and 0 is weak.
fn grade(level: i8, noise: Option<i8>) -> u8 {
    let part = |value: i32, strong: i32, weak: i32| u8::from(value >= weak) + u8::from(value >= strong);
    let above = noise.map_or(2, |noise| part(i32::from(level) - i32::from(noise), CLEAR, ENOUGH));
    part(level.into(), STRONG.into(), WEAK.into()).min(above)
}

/// How much somebody who comes on this channel has to put up with. What the
/// network itself does there comes along to another channel.
fn burden(load: &Load) -> i32 {
    let loud = load.noise.is_some_and(|noise| noise > LOUD);
    i32::from(load.busy) - i32::from(load.own) + 10 * i32::from(load.beside.min(4)) + if loud { 30 } else { 0 }
}

/// The one of 1, 6 and 11 with the least on it, and how much that is. The one
/// that was named before stays as long as another is hardly better.
fn quietest(loads: &[Load; 3], before: Option<Verdict>) -> (u8, i32) {
    let all = [1, 6, 11].into_iter().zip(loads).map(|(channel, load)| (channel, burden(load)));
    let stays = |channel: u8| if before == Some(Verdict::Busy(Some(channel))) { 5 } else { 0 };
    all.min_by_key(|(channel, burden)| burden - stays(*channel)).unwrap_or((1, 0))
}

/// What matters most, and what comes on top of that. `level` is how strong the
/// network is in dBm, `here` its own channel, `loads` are 1, 6 and 11, and
/// `before` is what was said last: that stays when it is about the same.
pub fn judge(level: Option<i8>, here: Load, loads: [Load; 3], before: Option<Said>) -> Said {
    let Some(level) = level else { return (Verdict::Silent, None) };
    let said = |what: fn(&Verdict) -> bool| before.and_then(|(first, second)| [Some(first), second].into_iter().flatten().find(what));
    let was_busy = said(|what| matches!(what, Verdict::Own | Verdict::Busy(_)));
    let was_weak = said(|what| *what == Verdict::Weak).is_some();
    let level = if was_weak { level.saturating_sub(2) } else { level };
    let noise = here.noise.filter(|noise| *noise > LOUD);
    let busy = here.busy >= if was_busy.is_some() { BUSY - 5 } else { BUSY };
    let grade = grade(level, here.noise);
    let found = [
        // Not when the network is so near that it is far above that.
        noise.filter(|noise| *noise >= DEAF || grade < 2 && !busy).map(|_| Verdict::Noise),
        (level < WEAK || grade == 0 && noise.is_none()).then_some(Verdict::Weak),
        busy.then(|| match quietest(&loads, was_busy) {
            _ if 2 * i32::from(here.own) >= i32::from(here.busy) => Verdict::Own,
            (channel, there) => Verdict::Busy(Some(channel).filter(|_| there + QUIETER <= burden(&here))),
        }),
    ];
    let mut found = found.into_iter().flatten();
    match found.next() {
        Some(first) => (first, found.next()),
        None => (if grade < 2 { Verdict::Fair } else { Verdict::Good }, None),
    }
}
