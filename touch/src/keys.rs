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
    /// Letters or digits can be chosen.
    pub both: bool,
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
            both: false,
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

    pub fn secret(goal: G, title: Text, digits: bool) -> Self {
        Self { secret: true, both: true, digits, ..Self::new(goal, title, 4, 64) }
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
            Act::Pad => self.digits = !self.digits,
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
        // Letters or digits, and letters on a screen on its side.
        let mut x = v.w;
        if self.both {
            x -= 39;
            let icon = if self.digits { Icon::Keyboard } else { Icon::Pad };
            v.icon_button(rect(x, 2, 36, 36), Act::Pad, icon, TEXT);
        }
        if self.turns && !self.digits {
            x -= 39;
            v.icon_button(rect(x, 2, 36, 36), Act::Turn, Icon::Again, TEXT);
        }
        v.title(v.say(self.title), v.w - x);
        self.field(v, HEAD + if v.wide() { 3 } else { 6 });
        if let Some(hint) = self.hint {
            let hint = v.say(hint);
            let color = if self.wrong { BAD_HI } else { MUTE };
            let wide = v.w - 2 * EDGE;
            if !v.wide() {
                v.block(EDGE, HEAD + 51, wide, &SMALL, color, hint);
            } else if self.digits {
                v.block(EDGE, HEAD + 54, 92, &SMALL, color, hint);
            } else if SMALL.width(hint) <= wide {
                v.text(EDGE, HEAD + 47, &SMALL, color, hint);
            }
        }
        if self.digits { self.pad(v) } else { self.keyboard(v) }
    }

    fn field(&self, v: &mut View, y: i32) {
        let at = rect(EDGE, y, v.w - 2 * EDGE, 42);
        v.round(at, 8, if self.wrong { BAD } else { LINE });
        v.round(at.smaller(1), 7, FIELD);
        let eye = if self.secret { 40 } else { 0 };
        let most = ((at.w - 20 - eye) / LARGE.step()) as usize - 1;
        let count = self.text.chars().count();
        // The end is what somebody is typing.
        let skip = count.saturating_sub(most);
        let mut x = at.x + 10;
        for (i, letter) in self.text.chars().enumerate().skip(skip) {
            let seen = !self.secret || self.show || (self.peek > 0 && i + 1 == count);
            let mut one = [0; 4];
            v.text(x, y + 9, &LARGE, INK, if seen { letter.encode_utf8(&mut one) } else { "•" });
            one.zeroize();
            x += LARGE.step();
        }
        v.fill(rect(x + 1, y + 10, 2, 22), ACCENT);
        if self.secret {
            let icon = if self.show { Icon::Hidden } else { Icon::Eye };
            v.touch(rect(at.right() - 46, y, 46, 42), Act::Show);
            v.icon(at.right() - 32, y + 10, icon, MUTE);
        }
    }

    fn pad(&self, v: &mut View) {
        // Next to the digits when there is no room under them.
        let on_side = v.wide();
        let (left, wide, high, top) = if on_side { (108, 48, 45, v.h - 3 * 50) } else { (EDGE, 70, 44, v.h - 4 * 49) };
        let at = |column: i32, row: i32| rect(left + column * (wide + 5), top + row * (high + 5), wide, high);
        for (i, sign) in ('1'..='9').enumerate() {
            let i = i as i32;
            key(v, at(i % 3, i / 3), Act::Key(sign), sign.encode_utf8(&mut [0; 4]), CARD);
        }
        let [erase, zero, enter] = if on_side { [(3, 0), (3, 1), (3, 2)] } else { [(0, 3), (1, 3), (2, 3)] };
        v.icon_button(at(erase.0, erase.1), Act::Erase, Icon::Erase, INK);
        key(v, at(zero.0, zero.1), Act::Key('0'), "0", CARD);
        self.enter(v, at(enter.0, enter.1));
    }

    fn enter(&self, v: &mut View, at: Rect) {
        let down = v.touch(at, Act::Enter);
        let (under, ink) = match (self.enough(), down) {
            (false, _) => (CARD, MUTE),
            (true, false) => (ACCENT, ON_ACCENT),
            (true, true) => (ACCENT_HI, ON_ACCENT),
        };
        v.round(at, 6, under);
        v.icon(at.x + (at.w - 22) / 2, at.y + (at.h - 22) / 2, Icon::Check, ink);
    }

    fn keyboard(&self, v: &mut View) {
        let high = if v.wide() { 34 } else { 44 };
        let top = v.h - 4 * high;
        let rows = rows(self.layer, v.language);
        let wide = v.w / 10;
        for (row, signs) in rows.into_iter().enumerate() {
            let count = signs.chars().count() as i32;
            let left = (v.w - count * wide) / 2;
            let y = top + row as i32 * high;
            for (i, sign) in signs.chars().enumerate() {
                let at = rect(left + i as i32 * wide, y, wide, high);
                let shown = if self.shift != Shift::Off { upper(sign) } else { sign };
                key(v, at.smaller(1), Act::Key(sign), shown.encode_utf8(&mut [0; 4]), CARD);
            }
            // The last row has a larger key on both sides.
            if row == 2 {
                let (side, end) = (left, left + count * wide);
                match self.layer {
                    Layer::Letters | Layer::Accents => {
                        let color = match self.shift {
                            Shift::Off => TEXT,
                            Shift::Once => ACCENT,
                            Shift::Stay => WARN,
                        };
                        v.icon_button(rect(0, y, side, high).smaller(1), Act::Shift, Icon::Shift, color);
                    }
                    Layer::Signs => word(v, rect(0, y, side, high), Act::Layer(Layer::MoreSigns), "{&}"),
                    Layer::MoreSigns => word(v, rect(0, y, side, high), Act::Layer(Layer::Signs), "123"),
                }
                v.icon_button(rect(end, y, v.w - end, high).smaller(1), Act::Erase, Icon::Erase, TEXT);
            }
        }
        let y = top + 3 * high;
        // In tenths of the width.
        let at = |from: i32, to: i32| rect(from * v.w / 20, y, (to - from) * v.w / 20, high);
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
        key(v, comma.smaller(1), Act::Key(','), ",", CARD);
        key(v, space.smaller(1), Act::Key(' '), "", CARD);
        v.fill(rect(space.x + 14, y + high / 2 + 4, space.w - 28, 2), MUTE);
        key(v, dot.smaller(1), Act::Key('.'), ".", CARD);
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
                v.middle(at, &LARGE, ON_ACCENT, shown.encode_utf8(&mut [0; 4]));
            }
        }
    }
}

fn key(v: &mut View, at: Rect, act: Act, sign: &str, color: Color) {
    let down = v.touch(at.smaller(-1), act);
    v.round(at, 5, if down { ACCENT } else { color });
    v.middle(at, &LARGE, if down { ON_ACCENT } else { INK }, sign);
}

fn word(v: &mut View, at: Rect, act: Act, text: &str) {
    let down = v.touch(at, act);
    v.round(at.smaller(1), 5, if down { PRESSED } else { LINE });
    v.middle(at.smaller(1), &BODY, TEXT, text);
}

/// The middle of a key and its row.
fn place(layer: Layer, language: Language, sign: char, w: i32) -> Option<(i32, i32)> {
    let wide = w / 10;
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
