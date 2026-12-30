//! The keyboard and the page to type on. Upright the screen is too narrow for a
//! keyboard: there it has the keys of an old telephone, large enough for a
//! finger, and every tap on the same one gives its next letter.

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
    pub keys: Keys,
    /// The last sign is shown for a moment.
    pub peek: u8,
    /// The key of a telephone that was tapped last, which of its signs that
    /// gave, and how long another tap still gives the next one.
    tapped: Option<(u8, usize, u8)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Keys {
    Text,
    /// A passphrase: many are only digits, so it begins with those.
    Code,
    /// Nothing but digits, such as a date.
    Digits,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shift {
    Off,
    Once,
    Stay,
}

/// As long as on an old telephone, and so long that somebody sees which letter
/// of a secret it became.
const AGAIN: u8 = 11;
const PEEK: u8 = AGAIN;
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
            keys: Keys::Text,
            peek: 0,
            tapped: None,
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

    /// The passphrase of this board.
    pub fn secret(goal: G, title: Text) -> Self {
        Self { secret: true, keys: Keys::Code, layer: Layer::Digits, ..Self::new(goal, title, 4, 64) }
    }

    /// Only digits, such as a date.
    pub fn number(goal: G, title: Text, hint: Text, length: usize) -> Self {
        Self { keys: Keys::Digits, hint: Some(hint), ..Self::new(goal, title, length, length) }
    }

    pub fn enough(&self) -> bool {
        self.text.len() >= self.least
    }

    /// The last sign stays as it is.
    fn settle(&mut self) {
        if self.tapped.take().is_some() && self.shift == Shift::Once {
            self.shift = Shift::Off;
        }
    }

    fn tap(&mut self, key: u8, language: Language) {
        let before = self.tapped.filter(|(was, ..)| *was == key).map(|(_, which, _)| which);
        if before.is_none() {
            self.settle();
        } else {
            self.text.pop();
        }
        let signs = || on_key(self.layer, language, key).1;
        let count = signs().count();
        let first = before.map_or(0, |which| which + 1);
        for which in (first..first + count).map(|which| which % count) {
            let Some(sign) = signs().nth(which) else { return };
            let sign = if self.shift != Shift::Off { upper(sign) } else { sign };
            if self.text.len() + sign.len_utf8() <= self.most {
                self.text.push(sign);
                (self.peek, self.wrong, self.tapped) = (PEEK, false, Some((key, which, AGAIN)));
                return;
            }
        }
    }

    pub fn act(&mut self, act: Act, language: Language) {
        if let Act::Tap(key) = act {
            return self.tap(key, language);
        }
        if !matches!(act, Act::Show | Act::Erase) {
            self.settle();
        }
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
                (self.peek, self.tapped) = (0, None);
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
        let mut changed = false;
        if let Some((.., left)) = &mut self.tapped {
            *left -= 1;
            if *left == 0 {
                self.settle();
                changed = true;
            }
        }
        if self.peek > 0 {
            self.peek -= 1;
            changed |= self.peek == 0;
        }
        changed
    }

    pub fn view(&self, v: &mut View) {
        v.title(v.say(self.title), v.w - EDGE);
        let mut y = HEAD;
        self.field(v, y);
        y += 42;
        if let Some(hint) = self.hint {
            let hint = v.say(hint);
            let color = if self.wrong { BAD_INK } else { MUTE };
            let wide = v.w - 2 * EDGE;
            // Letters on their side leave room for one line of it.
            if self.keys == Keys::Digits || !v.wide() || SMALL.width(hint) <= wide {
                y = v.block(EDGE + 2, y + 3, wide, &SMALL, color, hint);
            }
        }
        match () {
            () if self.keys == Keys::Digits || v.wide() && self.layer == Layer::Digits => self.pad(v, y + 6),
            () if v.wide() => self.keyboard(v),
            () => self.phone(v, y + 6),
        }
    }

    fn field(&self, v: &mut View, y: i32) {
        let at = rect(EDGE, y, v.w - 2 * EDGE, 42);
        v.edged(at, 8, FIELD, if self.wrong { BAD } else { ACCENT });
        let eye = if self.secret { 34 } else { 0 };
        // In a secret every sign has to be clear.
        let font = if self.secret { &LARGE } else { &BODY };
        let count = self.text.chars().count();
        let seen = |i: usize| !self.secret || self.show || (self.peek > 0 && i + 1 == count);
        let sign = |i: usize, letter: char| match letter {
            _ if !seen(i) => '•',
            // Notes from the app can have more lines.
            '\n' => ' ',
            letter => letter,
        };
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
            // This one can still become another.
            if i + 1 == count && self.tapped.is_some() {
                v.fill(rect(x, y + 32, font.step(letter), 2), ACCENT);
            }
            x += font.step(letter);
        }
        if self.tapped.is_none() {
            v.fill(rect(x + 1, y + 11, 2, 20), ACCENT);
        }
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
        const SIDE: i32 = 48 + SPACE;
        let (across, down) = if v.wide() { (4, 3) } else { (3, 4) };
        let side = if self.keys == Keys::Digits { 0 } else { SIDE };
        let wide = (v.w - 2 * EDGE - side - (across - 1) * SPACE) / across;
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
        if side > 0 {
            let half = (v.h - FREE - top - SPACE) / 2;
            let left = v.w - EDGE - SIDE + SPACE;
            let at = |row: i32| rect(left, top + row * (half + SPACE), SIDE - SPACE, half);
            word(v, at(0), Act::Layer(Layer::Letters), "abc");
            word(v, at(1), Act::Layer(Layer::Signs), "#@");
        }
    }

    /// The keys of a telephone, and next to them what else a keyboard has.
    fn phone(&self, v: &mut View, top: i32) {
        const SPACE: i32 = 5;
        const SIDE: i32 = 48;
        let wide = (v.w - 2 * EDGE - SIDE - 3 * SPACE) / 3;
        let high = (v.h - FREE - top - 3 * SPACE) / 4;
        let end = v.w - EDGE;
        let at = |column: i32, row: i32| {
            let x = EDGE + column * (wide + SPACE);
            rect(x, top + row * (high + SPACE), if column == 3 { end - x } else { wide }, high)
        };
        for number in 0..=9u8 {
            let place = if number == 0 { at(1, 3) } else { at(i32::from(number - 1) % 3, i32::from(number - 1) / 3) };
            self.phone_key(v, place, number);
        }
        match self.layer {
            Layer::Letters | Layer::Accents => {
                let color = if self.shift == Shift::Off { TEXT } else { ACCENT };
                other(v, at(0, 3), Act::Shift, Icon::Shift, color);
                if self.shift == Shift::Stay {
                    let key = at(0, 3);
                    v.fill(rect(key.x + key.w / 2 - 9, key.bottom() - 9, 18, 2), ACCENT);
                }
            }
            // A finger beside a digit must not put a dot in a passphrase.
            Layer::Digits if self.keys == Keys::Code => {}
            Layer::Digits => key(v, at(0, 3), Act::Key('.'), "."),
            Layer::Signs | Layer::MoreSigns => self.phone_key(v, at(0, 3), OTHERS),
        }
        match self.layer {
            Layer::Digits if self.keys == Keys::Code => {}
            Layer::Digits => key(v, at(2, 3), Act::Key('-'), "-"),
            _ => other(v, at(2, 3), Act::Next, Icon::Chevron, if self.tapped.is_some() { ACCENT } else { FAINT }),
        }
        other(v, at(3, 0), Act::Erase, Icon::Erase, TEXT);
        for (row, layer, text) in [(1, Layer::Digits, "123"), (2, Layer::Signs, "#@")] {
            if self.layer == layer { word(v, at(3, row), Act::Layer(Layer::Letters), "abc") } else { word(v, at(3, row), Act::Layer(layer), text) }
        }
        self.enter(v, at(3, 3));
    }

    fn phone_key(&self, v: &mut View, at: Rect, number: u8) {
        let mut sign = [0; 4];
        let digit = char::from(b'0' + number % 10).encode_utf8(&mut sign);
        if self.layer == Layer::Digits {
            return key(v, at, Act::Key(char::from(b'0' + number % 10)), digit);
        }
        let now = self.tapped.filter(|(key, ..)| *key == number).map(|(_, which, _)| which);
        let down = v.touch(at.smaller(-2), Act::Tap(number));
        v.edged(at, 7, if down { ACCENT } else { KEY }, if down || now.is_some() { ACCENT } else { LINE });
        let (shown, _) = on_key(self.layer, v.language, number);
        let letters = !matches!(self.layer, Layer::Signs | Layer::MoreSigns);
        let (ink, soft) = if down { (ON_ACCENT, ON_ACCENT) } else { (INK, MUTE) };
        let wide = |font: &Font| shown.chars().map(|letter| font.step(letter) + 1).sum::<i32>();
        let font = if letters || wide(&BODY) > at.w - 10 { &SMALL } else { &BODY };
        let mut y = at.y + (at.h - font.line()) / 2;
        if letters {
            let both = TITLE.line() + font.line() - 4;
            v.middle(rect(at.x, at.y + (at.h - both) / 2, at.w, TITLE.line()), &TITLE, ink, digit);
            y = at.y + (at.h - both) / 2 + TITLE.line() - 4;
        }
        let sign = |letter: char| if self.shift != Shift::Off { upper(letter) } else { letter };
        if shown == " " {
            return v.fill(rect(at.x + at.w / 2 - 12, y + font.line() / 2 + 2, 24, 2), soft);
        }
        let mut x = at.x + (at.w - shown.chars().map(|letter| font.step(sign(letter)) + 1).sum::<i32>()) / 2;
        for (i, letter) in shown.chars().enumerate() {
            let tone = if now == Some(i) && !down { ACCENT } else if letters { soft } else { ink };
            v.text(x, y, font, tone, sign(letter).encode_utf8(&mut [0; 4]));
            x += font.step(sign(letter)) + 1;
        }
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
        let high = 33;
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
                    Layer::Signs | Layer::Digits => word(v, rect(FREE, y, side - FREE, high), Act::Layer(Layer::MoreSigns), "{&}"),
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
            word(v, signs, Act::Layer(if self.keys == Keys::Code { Layer::Digits } else { Layer::Signs }), "123");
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
        (Layer::Signs | Layer::Digits, _) => ["1234567890", "@#$_&-+()/", "*\"':;!?"],
        (Layer::MoreSigns, _) => ["[]{}<>^~`|", "\\=%€£§°«»„", "“”–…¿¡•"],
        (Layer::Accents, _) => ["éèêëàâäáåã", "öôóòøùûüúñ", "çîïíßæœ"],
    }
}

/// The key of a telephone that is in the place of the star.
const OTHERS: u8 = 10;

/// What stands on a key of a telephone, and all that it gives, one after
/// another.
fn on_key(layer: Layer, language: Language, key: u8) -> (&'static str, impl Iterator<Item = char>) {
    let letters = !matches!(layer, Layer::Signs | Layer::MoreSigns);
    let shown = if letters {
        [" ", ".,?!", "abc", "def", "ghi", "jkl", "mno", "pqrs", "tuv", "wxyz", ""]
    } else {
        [" –", ".,?!¿¡", "@#&_|", "-+=/\\", "()[]{}", "\"'`“”„", ":;", "*%^~°", "<>«»", "$€£§", "…•"]
    };
    // The ones that a language uses go first.
    let more = match (key, language) {
        _ if !letters => "",
        (1, _) => "@-_'/:",
        (2, Language::German) => "äàâáåãæç",
        (2, Language::French) => "àâæçäáåã",
        (2, _) => "áäàâåãæç",
        (3, Language::French) => "éèêë",
        (3, _) => "éëèê",
        (4, Language::French) => "îïí",
        (4, _) => "íïî",
        (6, Language::German) => "öóôòøœñ",
        (6, Language::French) => "ôœöóòøñ",
        (6, _) => "óöôòøœñ",
        (7, _) => "ß",
        (8, Language::German) => "üúùû",
        (8, Language::French) => "ùûüú",
        (8, _) => "úüùû",
        _ => "",
    };
    let shown = shown[usize::from(key)];
    let digit = letters.then_some(char::from(b'0' + key % 10));
    (shown, shown.chars().chain(digit).chain(more.chars()))
}

fn upper(letter: char) -> char {
    // One sign becomes one sign; the capital of ß is not on any keyboard.
    let mut capital = letter.to_uppercase();
    match (capital.next(), capital.next()) {
        (Some(one), None) => one,
        _ => letter,
    }
}
