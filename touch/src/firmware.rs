//! The pages with new firmware: what runs, what there is, and how it comes on
//! the board without a computer.

use alloc::{format, string::String, vec::Vec};

use crate::{
    board::{Firmware, FirmwareFile, Problem, Radio, Status, Step, Version},
    canvas::{ACCENT, BAD, INK, MUTE, TEXT, rect},
    font::{BODY, SMALL},
    kit::{Act, EDGE, GAP, HEAD, Icon, Look, PAD, Row, View},
    pages::{Place, halves, low, nothing, size},
    text::Text,
    ui::problem_text,
};

#[derive(Default)]
pub struct FirmwarePage {
    /// What is on the card, or why that is not known.
    pub files: Option<Result<Vec<FirmwareFile>, Problem>>,
    /// This one goes on the board when it is good and somebody says so.
    pub asks: Option<(String, Version)>,
    /// The same for the one that comes in now, once the page knows its name.
    pub fetches: bool,
    /// What the board did the last time that this page looked. Nothing: it
    /// was asked something since.
    pub was: Option<Step>,
}

/// What the board can do now, which is what the large button says.
pub enum Offer {
    /// The page does not know enough yet.
    Wait,
    Stop,
    Wireless,
    Look,
    /// To the card, of which so much of 100 is there.
    Fetch(u8),
    /// Without a card.
    Direct(Version),
    Install(String, Version),
}

/// The newest, when that is newer than what runs.
pub fn newer(firmware: &Firmware) -> Option<(Version, u32)> {
    firmware.newest.filter(|(version, _)| *version > firmware.own)
}

impl FirmwarePage {
    pub fn offer(&self, status: &Status) -> Offer {
        if status.firmware.step != Step::Rest {
            return Offer::Stop;
        }
        let net = status.radio == Radio::Wifi && status.linked;
        let without = if net { Offer::Look } else { Offer::Wireless };
        let Some((version, bytes)) = newer(&status.firmware) else { return without };
        let files = match &self.files {
            None => return Offer::Wait,
            Some(Err(_)) if net => return Offer::Direct(version),
            Some(Err(_)) => return without,
            Some(Ok(files)) => files,
        };
        let there = |part: bool| files.iter().find(|file| file.part == part && file.version == Some(version));
        match (there(false).filter(|file| file.bytes == bytes), there(true)) {
            (Some(file), _) => Offer::Install(file.name.clone(), version),
            _ if !net => without,
            (_, Some(part)) => Offer::Fetch((u64::from(part.bytes) * 100 / u64::from(bytes.max(1))).min(100) as u8),
            _ => Offer::Fetch(0),
        }
    }

    pub fn view(&self, v: &mut View, status: &Status, daily: bool) {
        let firmware = &status.firmware;
        v.head(v.say(Text::Firmware), None);
        let newest = firmware.newest.map_or(v.say(Text::Unknown).into(), |(version, _)| format!("{version}"));
        let half = (v.w - 2 * PAD - GAP) / 2;
        let own = format!("{}", firmware.own);
        let high = if v.wide() { 20 } else { 44 };
        for (x, name, value) in [(PAD, Text::Runs, &own), (PAD + half + GAP, Text::Newest, &newest)] {
            let name = v.say(name);
            let at = rect(x, HEAD - 2, half, high);
            if v.wide() {
                // One line, so that there is room below for why something is wrong.
                let w = SMALL.width(name) + 6;
                v.line(at, &SMALL, MUTE, name);
                v.line(rect(x + w, at.y, half - w, high), &SMALL, INK, value);
            } else {
                v.pair(at, name, value, None);
            }
        }

        let files = self.files.as_ref().and_then(|files| files.as_ref().ok());
        let y = HEAD + high;
        v.list(y, 1 + usize::from(files.is_some()));
        let value = v.say(if daily { Text::Enabled } else { Text::Off });
        let title = v.say(Text::Daily);
        v.row(0, Act::Say(Text::Daily), Row { icon: Some(Icon::Clock), title, value, lit: daily, ..Row::default() });
        if let Some(files) = files {
            let count = format!("{}", files.iter().filter(|file| !file.part).count());
            let title = v.say(Text::OnCard);
            v.row(1, Act::Say(Text::Card), Row { icon: Some(Icon::Card), title, value: &count, next: true, ..Row::default() });
        }

        let offer = self.offer(status);
        let mut y = y + v.row_high() * 2 + if v.wide() { 3 } else { 10 };
        let wide = v.w - 2 * EDGE - 4;
        let (part, doing) = match firmware.step {
            Step::Looks => (None, Text::Checking),
            Step::Fetches(part) => (Some(part), Text::Fetching),
            Step::Checks(part) => (Some(part), Text::ChecksIt),
            Step::Rest | Step::Installs(_) => (None, Text::Searching),
        };
        if let Some(part) = part {
            v.bar(rect(EDGE + 2, y + 2, wide, 6), part, ACCENT);
            y += if v.wide() { 11 } else { 14 };
        }
        // The network can be there again since.
        let net = status.radio == Radio::Wifi && status.linked;
        if let Some(problem) = firmware.wrong.filter(|problem| !net || *problem != Problem::NoWifi) {
            v.icon(rect(EDGE + 2, y, 16, 16), Icon::Warning, BAD);
            let text = v.say(if problem == Problem::Full { Text::CardFull } else { problem_text(problem) });
            let again = if firmware.step == Step::Rest { "" } else { v.say(Text::TriesAgain) };
            let text = format!("{text}{again}");
            v.block(EDGE + 24, y, wide - 22, &SMALL, TEXT, &text);
        } else {
            let rule = match (firmware.step, &offer) {
                (Step::Rest, Offer::Install(..)) => v.say(Text::UpdateReady).into(),
                (Step::Rest, Offer::Direct(_)) => v.say(Text::DirectRule).into(),
                (Step::Rest, Offer::Fetch(0)) => {
                    let bytes = firmware.newest.map_or(0, |(_, bytes)| bytes);
                    v.say(Text::FetchRule).replace('#', &size(bytes.into(), 0))
                }
                (Step::Rest, Offer::Fetch(part)) => v.say(Text::PartRule).replace('#', &format!("{part}%")),
                (Step::Rest, Offer::Wireless) => v.say(Text::NeedsWifi).into(),
                (Step::Rest, Offer::Look) if firmware.newest.is_some() => v.say(Text::UpToDate).into(),
                (Step::Rest, _) => String::new(),
                _ => match part {
                    Some(part) => format!("{}: {part}%", v.say(doing)),
                    None => v.say(doing).into(),
                },
            };
            v.block(EDGE + 2, y, wide, if v.wide() { &SMALL } else { &BODY }, MUTE, &rule);
        }

        let (left, right) = halves(v);
        let main = match offer {
            Offer::Wait => return,
            Offer::Stop => return v.button(low(v), Act::No, Look::Plain, Text::Halt),
            Offer::Look => return v.button(low(v), Act::Yes, Look::Main, Text::LookNewer),
            Offer::Wireless => return v.button(low(v), Act::Yes, Look::Main, Text::Wireless),
            Offer::Fetch(0) => Text::Download,
            Offer::Fetch(_) => Text::GoOn,
            Offer::Direct(_) | Offer::Install(..) => Text::Install,
        };
        if net {
            v.button(left, Act::Say(Text::CheckIt), Look::Plain, Text::CheckIt);
            v.button(right, Act::Yes, Look::Main, main);
        } else {
            v.button(low(v), Act::Yes, Look::Main, main);
        }
    }
}

/// All firmware in the folder on the card.
pub fn files_page(v: &mut View, files: &[FirmwareFile], own: Version, place: &Place, fit: usize) {
    v.head(v.say(Text::OnCard), None);
    v.list(HEAD, place.fits(fit));
    for (i, file) in place.shown(files, fit) {
        let version = file.version.map(|version| format!("{version}"));
        let detail = match file.version {
            None => v.say(Text::NotHere),
            Some(version) if version == own => v.say(Text::Runs),
            Some(version) if version < own => v.say(Text::OlderOne),
            Some(_) => &file.name,
        };
        let bytes = size(file.bytes.into(), 0);
        let title = version.as_deref().unwrap_or(&file.name);
        // Only what can go on the board leads somewhere.
        let fine = file.version.is_some_and(|version| version > own);
        let row = Row { icon: Some(Icon::Chip), dim: !fine, title, detail, value: &bytes, next: fine, ..Row::default() };
        v.row(i, Act::Pick(i as u16), row);
    }
    if files.is_empty() {
        nothing(v, Some(Icon::Card), Text::NoFirmware);
    }
    v.tools(&[], place.scroll(fit));
}
