//! The keyboard and the page to type on.

use zeroize::{Zeroize, Zeroizing};

use crate::{
    board::{Language, Secret},
    canvas::*,
    font::*,
    kit::*,
    text::Text,
};

/// What is typed, and for whom.
pub struct Typing<G> {
    pub goal: G,
    pub title: Text,
    /// Under the field: a rule, or what was wrong.
    pub hint: Option<Text>,
    pub wrong: bool,
    pub text: Secret,
    /// In bytes.
    pub least: usize,
    pub most: usize,
    /// Dots, until somebody asks to see it.
    pub secret: bool,
    pub show: bool,
    pub layer: Layer,
    pub shift: Shift,
    /// Large digits in place of letters.
    pub digits: bool,
    /// The picture can be put on its side for this page alone.
    pub turns: bool,
    /// The last sign is shown for a moment.
    pub peek: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shift {
    Off,
    Once,
    Stay,
}

const PEEK: u8 = 10;
/// What stays free around the keyboard.
const FREE: i32 = 4;

impl<G> Typing<G> {
    pub fn new(goal: G, title: Text, least: usize, most: usize) -> Self {
        Self {
            goal,
            title,
            hint: None,
            wrong: false,
            // Room for all of it at once: text that grows leaves copies.
            text: Zeroizing::new(alloc::string::String::with_capacity(most)),
            least,
            most,
            secret: false,
            show: false,
            layer: Layer::Letters,
            shift: Shift::Off,
            digits: false,
            turns: false,
            peek: 0,
        }
    }

    /// A name: it starts with a capital.
    pub fn name(goal: G, title: Text, now: &str) -> Self {
        let mut typing = Self::new(goal, title, 1, 64);
        typing.text.push_str(now);
        if now.is_empty() {
            typing.shift = Shift::Once;
        }
        typing
    }

    /// The passphrase of this board is only digits: those can be large.
    pub fn secret(goal: G, title: Text) -> Self {
        Self { secret: true, digits: true, ..Self::new(goal, title, 4, 64) }
    }

    /// Only digits, such as a date.
    pub fn number(goal: G, title: Text, hint: Text, length: usize) -> Self {
        Self { digits: true, hint: Some(hint), ..Self::new(goal, title, length, length) }
    }

    pub fn enough(&self) -> bool {
        self.text.len() >= self.least
    }

    pub fn act(&mut self, act: Act) {
        match act {
            Act::Key(letter) => {
                let letter = if self.shift != Shift::Off { upper(letter) } else { letter };
                if self.text.len() + letter.len_utf8() <= self.most {
                    self.text.push(letter);
                    self.peek = PEEK;
                }
                if self.shift == Shift::Once {
                    self.shift = Shift::Off;
                }
                self.wrong = false;
            }
            Act::Erase => {
                self.text.pop();
                self.peek = 0;
            }
            Act::Shift => {
                self.shift = match self.shift {
                    Shift::Off => Shift::Once,
                    Shift::Once => Shift::Stay,
                    Shift::Stay => Shift::Off,
                }
            }
            Act::Layer(layer) => {
                self.layer = layer;
                self.shift = Shift::Off;
            }
            Act::Show => self.show = !self.show,
            _ => {}
        }
    }

    /// Ten times a second. Says if something on the screen changed.
    pub fn tick(&mut self) -> bool {
        if self.peek == 0 {
            return false;
        }
        self.peek -= 1;
        self.peek == 0
    }

    pub fn view(&self, v: &mut View) {
        let mut end = v.w - EDGE;
        if self.turns && !self.digits {
            end = v.action(Act::Turn, if v.wide() { Text::Upright } else { Text::Sideways });
        }
        v.title(v.say(self.title), end);
        let mut y = HEAD;
        self.field(v, y);
        y += 42;
        if let Some(hint) = self.hint {
            let hint = v.say(hint);
            let color = if self.wrong { BAD_INK } else { MUTE };
            let wide = v.w - 2 * EDGE;
            // Letters on their side leave room for one line of it.
            if self.digits || !v.wide() || SMALL.width(hint) <= wide {
                y = v.block(EDGE + 2, y + 3, wide, &SMALL, color, hint);
            }
        }
        if self.digits { self.pad(v, y + 6) } else { self.keyboard(v) }
    }

    fn field(&self, v: &mut View, y: i32) {
        let at = rect(EDGE, y, v.w - 2 * EDGE, 42);
        v.edged(at, 8, FIELD, if self.wrong { BAD } else { ACCENT });
        let eye = if self.secret { 34 } else { 0 };
        // In a secret every sign has to be clear.
        let font = if self.secret { &LARGE } else { &BODY };
        let count = self.text.chars().count();
        let seen = |i: usize| !self.secret || self.show || (self.peek > 0 && i + 1 == count);
        let sign = |i: usize, letter: char| if seen(i) { letter } else { '•' };
        // The end is what somebody is typing.
        let mut room = at.w - 24 - eye;
        let shown = self.text.chars().rev().enumerate().take_while(|(back, letter)| {
            room -= font.step(sign(count - 1 - back, *letter));
            room >= 0
        });
        let skip = count - shown.count();
        let mut x = at.x + 10;
        for (i, letter) in self.text.chars().enumerate().skip(skip) {
            let mut one = [0; 4];
            let letter = sign(i, letter);
            v.text(x, y + (at.h - font.line()) / 2, font, INK, letter.encode_utf8(&mut one));
            one.zeroize();
            x += font.step(letter);
        }
        v.fill(rect(x + 1, y + 11, 2, 20), ACCENT);
        if self.secret {
            let down = v.touch(rect(at.right() - 44, y, 44, 42), Act::Show);
            let icon = if self.show { Icon::EyeOff } else { Icon::Eye };
            v.icon(rect(at.right() - 34, y, 26, 42), icon, if down { ACCENT } else { MUTE });
        }
    }

    /// Large digits over all that is left of the screen: three across under
    /// each other, or four across on its side.
    fn pad(&self, v: &mut View, top: i32) {
        const SPACE: i32 = 5;
        let (across, down) = if v.wide() { (4, 3) } else { (3, 4) };
        let wide = (v.w - 2 * EDGE - (across - 1) * SPACE) / across;
        let high = (v.h - FREE - top - (down - 1) * SPACE) / down;
        let at = |column: i32, row: i32| rect(EDGE + column * (wide + SPACE), top + row * (high + SPACE), wide, high);
        for (i, sign) in ('1'..='9').enumerate() {
            let i = i as i32;
            key(v, at(i % 3, i / 3), Act::Key(sign), sign.encode_utf8(&mut [0; 4]));
        }
        let [erase, zero, enter] = if v.wide() { [(3, 0), (3, 1), (3, 2)] } else { [(0, 3), (1, 3), (2, 3)] };
        other(v, at(erase.0, erase.1), Act::Erase, Icon::Erase, TEXT);
        key(v, at(zero.0, zero.1), Act::Key('0'), "0");
        self.enter(v, at(enter.0, enter.1));
    }

    fn enter(&self, v: &mut View, at: Rect) {
        let down = v.touch(at, Act::Enter);
        let (under, ink) = match (self.enough(), down) {
            (false, _) => (SURFACE, FAINT),
            (true, false) => (ACCENT, ON_ACCENT),
            (true, true) => (ACCENT_HI, ON_ACCENT),
        };
        v.edged(at, 7, under, if self.enough() { under } else { LINE });
        if at.w > 50 { v.large_icon(at, Icon::Check, ink) } else { v.icon(at, Icon::Check, ink) }
    }

    fn keyboard(&self, v: &mut View) {
        // A finger cannot reach the very edge: the case is higher there.
        let high = if v.wide() { 33 } else { 43 };
        let top = v.h - FREE - 4 * high;
        let rows = rows(self.layer, v.language);
        let wide = (v.w - 2 * FREE) / 10;
        for (row, signs) in rows.into_iter().enumerate() {
            let count = signs.chars().count() as i32;
            let left = (v.w - count * wide) / 2;
            let y = top + row as i32 * high;
            for (i, sign) in signs.chars().enumerate() {
                let at = rect(left + i as i32 * wide, y, wide, high);
                let shown = if self.shift != Shift::Off { upper(sign) } else { sign };
                key(v, at.smaller(1), Act::Key(sign), shown.encode_utf8(&mut [0; 4]));
            }
            // The last row has a larger key on both sides.
            if row == 2 {
                let (side, end) = (left, left + count * wide);
                match self.layer {
                    Layer::Letters | Layer::Accents => {
                        let color = match self.shift {
                            Shift::Off => TEXT,
                            Shift::Once => ACCENT,
                            Shift::Stay => ACCENT_HI,
                        };
                        other(v, rect(FREE, y, side - FREE, high).smaller(1), Act::Shift, Icon::Shift, color);
                    }
                    Layer::Signs => word(v, rect(FREE, y, side - FREE, high), Act::Layer(Layer::MoreSigns), "{&}"),
                    Layer::MoreSigns => word(v, rect(FREE, y, side - FREE, high), Act::Layer(Layer::Signs), "123"),
                }
                other(v, rect(end, y, v.w - FREE - end, high).smaller(1), Act::Erase, Icon::Erase, TEXT);
            }
        }
        let y = top + 3 * high;
        // In halves of a key.
        let left = (v.w - 10 * wide) / 2;
        let at = |from: i32, to: i32| rect(left + from * wide / 2, y, (to - from) * wide / 2, high);
        let (signs, letters) = (at(0, 3), at(3, 6));
        let (comma, space, dot, enter) = (at(6, 8), at(8, 14), at(14, 16), at(16, 20));
        if matches!(self.layer, Layer::Letters | Layer::Accents) {
            word(v, signs, Act::Layer(Layer::Signs), "123");
        } else {
            word(v, signs, Act::Layer(Layer::Letters), "abc");
        }
        if self.layer == Layer::Accents {
            word(v, letters, Act::Layer(Layer::Letters), "abc");
        } else {
            word(v, letters, Act::Layer(Layer::Accents), "éüñ");
        }
        key(v, comma.smaller(1), Act::Key(','), ",");
        key(v, space.smaller(1), Act::Key(' '), "");
        v.fill(rect(space.x + 14, y + high / 2 + 4, space.w - 28, 2), MUTE);
        key(v, dot.smaller(1), Act::Key('.'), ".");
        self.enter(v, enter.smaller(1));
        // The key under a finger is not to be seen, so it is shown above it.
        if let Some(Act::Key(sign)) = v.pressed
            && sign != ' '
        {
            let shown = if self.shift != Shift::Off { upper(sign) } else { sign };
            if let Some(place) = place(self.layer, v.language, sign, v.w) {
                let x = (place.0 - 20).clamp(0, v.w - 40);
                let at = rect(x, top + place.1 * high - 46, 40, 44);
                v.round(at, 8, ACCENT);
                v.middle(at, &TITLE, ON_ACCENT, shown.encode_utf8(&mut [0; 4]));
            }
        }
    }
}

fn key(v: &mut View, at: Rect, act: Act, sign: &str) {
    let down = v.touch(at.smaller(-1), act);
    v.edged(at, 7, if down { ACCENT } else { KEY }, if down { ACCENT } else { LINE });
    let font = if at.w > 50 && sign.bytes().all(|sign| sign.is_ascii_digit()) { &NUMBERS } else { &TITLE };
    v.middle(at, font, if down { ON_ACCENT } else { INK }, sign);
}

/// A key that does something else than typing a sign.
fn other(v: &mut View, at: Rect, act: Act, icon: Icon, tone: Tone) {
    let down = v.touch(at.smaller(-1), act);
    v.edged(at, 7, if down { PRESSED } else { SURFACE }, LINE);
    if at.w > 50 { v.large_icon(at, icon, tone) } else { v.icon(at, icon, tone) }
}

fn word(v: &mut View, at: Rect, act: Act, text: &str) {
    let down = v.touch(at, act);
    v.edged(at.smaller(1), 7, if down { PRESSED } else { SURFACE }, LINE);
    v.middle(at.smaller(1), &SMALL, TEXT, text);
}

/// The middle of a key and its row.
fn place(layer: Layer, language: Language, sign: char, w: i32) -> Option<(i32, i32)> {
    let wide = (w - 2 * FREE) / 10;
    rows(layer, language).into_iter().zip(0..).find_map(|(signs, row)| {
        let count = signs.chars().count() as i32;
        let index = signs.chars().position(|s| s == sign)? as i32;
        Some(((w - count * wide) / 2 + index * wide + wide / 2, row))
    })
}

fn rows(layer: Layer, language: Language) -> [&'static str; 3] {
    match (layer, language) {
        (Layer::Letters, Language::German) => ["qwertzuiop", "asdfghjkl", "yxcvbnm"],
        (Layer::Letters, Language::French) => ["azertyuiop", "qsdfghjklm", "wxcvbn'"],
        (Layer::Letters, _) => ["qwertyuiop", "asdfghjkl", "zxcvbnm"],
        (Layer::Signs, _) => ["1234567890", "@#$_&-+()/", "*\"':;!?"],
        (Layer::MoreSigns, _) => ["[]{}<>^~`|", "\\=%€£§°«»„", "“”–…¿¡•"],
        (Layer::Accents, _) => ["éèêëàâäáåã", "öôóòøùûüúñ", "çîïíßæœ"],
    }
}

fn upper(letter: char) -> char {
    // One sign becomes one sign; the capital of ß is not on any keyboard.
    let mut capital = letter.to_uppercase();
    match (capital.next(), capital.next()) {
        (Some(one), None) => one,
        _ => letter,
    }
}
