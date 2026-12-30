//! The passwords as the app writes them: every text once, all of them packed
//! with a Huffman code, and then the logins as numbers of those texts. There
//! is no room for all of it in memory, so it is read and written in pieces.

use alloc::{collections::BinaryHeap, string::String, vec::Vec};
use core::cmp::Reverse;

use zeroize::Zeroizing;

const MAGIC: &[u8] = b"EPW\x01";
/// Times are counted from here.
const EPOCH: u64 = 1_735_689_600;
const LONGEST: usize = 4096;
/// No text.
const NONE: u32 = u32::MAX;

const URLS: u64 = 1 << 6;
const TOTP: u64 = 1 << 7;
const FIELDS: u64 = 1 << 8;

const DAMAGED: &str = "the password store is damaged";
const NOT_FOUND: &str = "account not found";

type Result<T> = core::result::Result<T, &'static str>;
type Piece = Zeroizing<Vec<u8>>;

/// Where it is kept: pieces of `size` bytes, only the last one is shorter.
pub trait Pieces {
    fn size(&self) -> usize;
    fn total(&mut self) -> usize;
    fn read(&mut self, index: usize) -> Result<Piece>;
    /// Next to what is there, that stays until all of it is written.
    fn write(&mut self, index: usize, piece: Piece) -> Result<()>;
}

/// The texts of a login that it has at most one of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Title,
    Username,
    Email,
    Password,
    Notes,
    Folder,
}

/// A login, with numbers for its texts.
#[derive(Clone, Default)]
struct Login {
    id: u64,
    updated: u64,
    texts: [Option<u32>; 6],
    urls: Vec<u32>,
    /// The text of the secret, how the code is made, and how long it lasts.
    totp: Option<(u32, u8, u64)>,
    fields: Vec<(u32, u32)>,
}

#[derive(Clone)]
pub struct Row {
    pub id: u32,
    pub title: String,
    /// Who signs in.
    pub name: String,
}

pub struct Code {
    pub secret: Zeroizing<String>,
    pub algorithm: &'static str,
    pub digits: u32,
    pub period: u64,
}

pub struct Opened {
    /// Who signs in.
    pub username: String,
    pub password: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub site: String,
    pub code: Option<Code>,
}

pub enum Change<'a> {
    Add { title: &'a str, username: &'a str, password: &'a str },
    Set { id: u32, part: Part, text: &'a str },
    Delete { ids: &'a [u32] },
}

struct Reader<'a> {
    from: &'a mut dyn Pieces,
    piece: Piece,
    index: usize,
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(from: &'a mut dyn Pieces) -> Self {
        Reader { from, piece: Piece::default(), index: usize::MAX, at: 0 }
    }

    fn byte(&mut self) -> Result<u8> {
        let size = self.from.size();
        if self.index != self.at / size {
            // Not two of them in memory at once.
            self.piece = Piece::default();
            self.piece = self.from.read(self.at / size)?;
            self.index = self.at / size;
        }
        let byte = *self.piece.get(self.at % size).ok_or(DAMAGED)?;
        self.at += 1;
        Ok(byte)
    }

    fn number(&mut self) -> Result<u64> {
        let mut number = 0;
        for shift in (0..=35).step_by(7) {
            let byte = self.byte()?;
            number |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Ok(number);
            }
        }
        Err(DAMAGED)
    }

    fn small(&mut self) -> Result<u32> {
        u32::try_from(self.number()?).map_err(|_| DAMAGED)
    }

    fn login(&mut self) -> Result<Login> {
        let mut login = Login { id: self.number()?, updated: self.number()?, ..Login::default() };
        let flags = self.number()?;
        for (i, text) in login.texts.iter_mut().enumerate() {
            if flags >> i & 1 != 0 {
                *text = Some(self.small()?);
            }
        }
        if flags & URLS != 0 {
            for _ in 0..self.number()? {
                login.urls.push(self.small()?);
            }
        }
        if flags & TOTP != 0 {
            login.totp = Some((self.small()?, self.byte()?, self.number()?));
        }
        if flags & FIELDS != 0 {
            for _ in 0..self.number()? {
                login.fields.push((self.small()?, self.small()?));
            }
        }
        Ok(login)
    }
}

struct Writer {
    piece: Piece,
    index: usize,
    size: usize,
    most: usize,
}

impl Writer {
    fn byte(&mut self, to: &mut dyn Pieces, byte: u8) -> Result<()> {
        if self.piece.capacity() == 0 {
            // A piece that grows leaves copies. The rest is for its seal.
            self.piece.reserve_exact(self.size + 32);
        }
        self.piece.push(byte);
        if self.piece.len() == self.size {
            self.flush(to)?;
        }
        Ok(())
    }

    fn flush(&mut self, to: &mut dyn Pieces) -> Result<()> {
        if (self.index + 1) * self.size > self.most {
            return Err("the password store is full");
        }
        to.write(self.index, core::mem::take(&mut self.piece))?;
        self.index += 1;
        Ok(())
    }

    fn number(&mut self, to: &mut dyn Pieces, mut number: u64) -> Result<()> {
        while number >= 0x80 {
            self.byte(to, number as u8 | 0x80)?;
            number >>= 7;
        }
        self.byte(to, number as u8)
    }

    fn login(&mut self, to: &mut dyn Pieces, login: &Login) -> Result<()> {
        self.number(to, login.id)?;
        self.number(to, login.updated)?;
        let mut flags = login.texts.iter().enumerate().map(|(i, text)| u64::from(text.is_some()) << i).sum::<u64>();
        for (there, flag) in
            [(!login.urls.is_empty(), URLS), (login.totp.is_some(), TOTP), (!login.fields.is_empty(), FIELDS)]
        {
            flags |= if there { flag } else { 0 };
        }
        self.number(to, flags)?;
        for text in login.texts.iter().flatten() {
            self.number(to, (*text).into())?;
        }
        if !login.urls.is_empty() {
            self.number(to, login.urls.len() as u64)?;
            for url in &login.urls {
                self.number(to, (*url).into())?;
            }
        }
        if let Some((secret, how, period)) = login.totp {
            self.number(to, secret.into())?;
            self.byte(to, how)?;
            self.number(to, period)?;
        }
        if !login.fields.is_empty() {
            self.number(to, login.fields.len() as u64)?;
            for (name, value) in &login.fields {
                self.number(to, (*name).into())?;
                self.number(to, (*value).into())?;
            }
        }
        Ok(())
    }
}

/// How long the code of every byte is.
type Lengths = [u8; 256];

/// The bytes in the order of their codes.
fn order(lengths: &Lengths) -> Vec<u8> {
    let mut order: Vec<u8> = (0..=255).filter(|byte| lengths[usize::from(*byte)] > 0).collect();
    order.sort_unstable_by_key(|byte| (lengths[usize::from(*byte)], *byte));
    order
}

fn lengths(count: &[u32; 256]) -> Lengths {
    // The first 256 are bytes; every other one has two below it.
    let mut below: Vec<(u16, u16)> = Vec::new();
    let mut heap: BinaryHeap<Reverse<(u32, u16)>> =
        count.iter().enumerate().filter(|(_, count)| **count > 0).map(|(byte, count)| Reverse((*count, byte as u16))).collect();
    let mut out = [0; 256];
    let single = heap.len() == 1;
    while heap.len() > 1 {
        let (Some(Reverse(a)), Some(Reverse(b))) = (heap.pop(), heap.pop()) else { break };
        heap.push(Reverse((a.0.saturating_add(b.0), 256 + below.len() as u16)));
        below.push((a.1, b.1));
    }
    let mut todo: Vec<(u16, u8)> = heap.pop().map(|Reverse((_, top))| (top, u8::from(single))).into_iter().collect();
    while let Some((node, depth)) = todo.pop() {
        match usize::from(node).checked_sub(256) {
            None => out[usize::from(node)] = depth,
            Some(at) => todo.extend([(below[at].0, depth + 1), (below[at].1, depth + 1)]),
        }
    }
    out
}

/// What reads the packed texts.
struct Unpacker {
    order: Vec<u8>,
    /// For each length: the first code, how many there are, and where they
    /// start.
    table: Vec<(u64, u64, usize)>,
    byte: u8,
    bits: u8,
}

impl Unpacker {
    fn new(lengths: &Lengths) -> Result<Self> {
        let order = order(lengths);
        let longest = usize::from(lengths[usize::from(*order.last().ok_or(DAMAGED)?)]);
        let mut table = Vec::from([(0, 0, 0)]);
        let (mut code, mut at) = (0u64, 0);
        for length in 1..=longest {
            code = code.checked_mul(2).ok_or(DAMAGED)?;
            let count = order.iter().filter(|byte| usize::from(lengths[usize::from(**byte)]) == length).count();
            table.push((code, count as u64, at));
            code += count as u64;
            at += count;
        }
        Ok(Unpacker { order, table, byte: 0, bits: 0 })
    }

    fn next(&mut self, from: &mut Reader) -> Result<u8> {
        let (mut code, mut length) = (0u64, 0);
        loop {
            if self.bits == 0 {
                (self.byte, self.bits) = (from.byte()?, 8);
            }
            self.bits -= 1;
            code = code << 1 | u64::from(self.byte >> self.bits & 1);
            length += 1;
            let (start, count, at) = *self.table.get(length).ok_or(DAMAGED)?;
            if code >= start && code - start < count {
                return self.order.get(at + (code - start) as usize).copied().ok_or(DAMAGED);
            }
        }
    }
}

/// What writes them.
struct Packer {
    lengths: Lengths,
    codes: [u64; 256],
    byte: u8,
    bits: u8,
}

impl Packer {
    fn new(lengths: Lengths) -> Self {
        let mut codes = [0u64; 256];
        let (mut code, mut before) = (0u64, None);
        for byte in order(&lengths) {
            let length = lengths[usize::from(byte)];
            if let Some(before) = before {
                code = (code + 1) << (length - before);
            }
            before = Some(length);
            codes[usize::from(byte)] = code;
        }
        Packer { lengths, codes, byte: 0, bits: 0 }
    }

    fn add(&mut self, out: &mut Writer, to: &mut dyn Pieces, byte: u8) -> Result<()> {
        for bit in (0..self.lengths[usize::from(byte)]).rev() {
            self.byte = self.byte << 1 | (self.codes[usize::from(byte)] >> bit & 1) as u8;
            self.bits += 1;
            if self.bits == 8 {
                out.byte(to, self.byte)?;
                (self.byte, self.bits) = (0, 0);
            }
        }
        Ok(())
    }

    fn end(&mut self, out: &mut Writer, to: &mut dyn Pieces) -> Result<()> {
        if self.bits > 0 {
            out.byte(to, self.byte << (8 - self.bits))?;
        }
        Ok(())
    }
}

/// What stands before the logins.
struct Head {
    next: u64,
    texts: u32,
    lengths: Lengths,
    /// Where the packed texts start, and where they end.
    packed: usize,
    end: usize,
}

fn head(reader: &mut Reader) -> Result<Head> {
    if reader.from.total() == 0 {
        return Ok(Head { next: 0, texts: 0, lengths: [0; 256], packed: 0, end: 0 });
    }
    reader.at = 0;
    for sign in MAGIC {
        if reader.byte()? != *sign {
            return Err("the password store was made by a newer version");
        }
    }
    let mut head = Head { next: reader.number()?, texts: reader.small()?, lengths: [0; 256], packed: 0, end: 0 };
    if head.texts > 0 {
        for _ in 0..reader.number()? {
            let byte = reader.byte()?;
            head.lengths[usize::from(byte)] = reader.byte()?;
        }
        let size = reader.small()? as usize;
        head.packed = reader.at;
        reader.at += size;
    }
    head.end = reader.at;
    Ok(head)
}

/// Goes over every login.
fn each(reader: &mut Reader, head: &Head, mut one: impl FnMut(Login)) -> Result<()> {
    if head.end == 0 {
        return Ok(());
    }
    reader.at = head.end;
    for _ in 0..reader.number()? {
        one(reader.login()?);
    }
    Ok(())
}

/// Goes over the bytes of every text; each ends with a 0.
fn bytes(reader: &mut Reader, head: &Head, mut one: impl FnMut(u32, u8) -> Result<bool>) -> Result<()> {
    if head.texts == 0 {
        return Ok(());
    }
    reader.at = head.packed;
    let mut unpacker = Unpacker::new(&head.lengths)?;
    let mut text = 0;
    while text < head.texts {
        let byte = unpacker.next(reader)?;
        if !one(text, byte)? {
            break;
        }
        text += u32::from(byte == 0);
    }
    Ok(())
}

/// The texts with these numbers.
fn texts(reader: &mut Reader, head: &Head, wanted: &[u32]) -> Result<Vec<(u32, Zeroizing<String>)>> {
    let mut wanted = wanted.to_vec();
    wanted.sort_unstable();
    wanted.dedup();
    let mut found = Vec::with_capacity(wanted.len());
    if wanted.is_empty() {
        return Ok(found);
    }
    let mut text: Piece = Zeroizing::new(Vec::with_capacity(256));
    bytes(reader, head, |index, byte| {
        if wanted.get(found.len()) != Some(&index) {
            return Ok(true);
        }
        if byte != 0 {
            if text.len() == text.capacity() {
                let mut larger = Zeroizing::new(Vec::with_capacity(2 * text.len()));
                larger.extend_from_slice(&text);
                text = larger;
            }
            text.push(byte);
            return Ok(true);
        }
        found.push((index, Zeroizing::new(String::from_utf8_lossy(&text).into_owned())));
        text.clear();
        Ok(found.len() < wanted.len())
    })?;
    if found.len() < wanted.len() { Err(DAMAGED) } else { Ok(found) }
}

fn said(texts: &[(u32, Zeroizing<String>)], index: Option<u32>) -> &str {
    let at = index.and_then(|index| texts.binary_search_by_key(&index, |text| text.0).ok());
    at.map_or("", |at| texts[at].1.as_str())
}

impl Login {
    /// The name to sign in with, or else the address.
    fn name(&self) -> Option<u32> {
        self.texts[Part::Username as usize].or(self.texts[Part::Email as usize])
    }

    fn all(&self) -> impl Iterator<Item = u32> + '_ {
        let fields = self.fields.iter().flat_map(|(name, value)| [*name, *value]);
        self.texts.iter().flatten().copied().chain(self.urls.iter().copied()).chain(self.totp.map(|t| t.0)).chain(fields)
    }
}

/// How two titles are put in order, and what is searched in.
fn plain(text: &str) -> String {
    text.trim().to_lowercase()
}

/// The ids of the logins with this in their title or name, in the order of
/// their titles.
pub fn find(from: &mut dyn Pieces, part: &str) -> Result<Vec<u32>> {
    let mut reader = Reader::new(from);
    let head = head(&mut reader)?;
    // With hundreds of logins there is no room for lists that grow.
    let count = many(&mut reader, &head)?;
    let mut rows: Vec<[u32; 3]> = room(count)?;
    each(&mut reader, &head, |login| {
        rows.push([login.id as u32, login.texts[0].unwrap_or(NONE), login.name().unwrap_or(NONE)]);
    })?;
    let part = plain(part);
    // Only the start of a title is kept for the order.
    let mut order: Vec<([u8; 10], bool)> = room(count)?;
    order.resize(rows.len(), ([0; 10], part.is_empty()));
    let mut by_title: Vec<(u32, u16)> = room(if part.is_empty() { count } else { 2 * count })?;
    for (place, [_, title, name]) in rows.iter().enumerate() {
        for (text, place) in [(*title, place * 2), (*name, place * 2 + 1)] {
            if text != NONE && (place % 2 == 0 || !part.is_empty()) {
                by_title.push((text, place as u16));
            }
        }
    }
    by_title.sort_unstable();
    let mut next = 0;
    let mut text = Vec::with_capacity(128);
    if !by_title.is_empty() {
        bytes(&mut reader, &head, |index, byte| {
            let wanted = by_title[next].0;
            if index != wanted {
                return Ok(true);
            }
            if byte != 0 {
                if text.len() < 128 {
                    text.push(byte);
                }
                return Ok(true);
            }
            let said = plain(&String::from_utf8_lossy(&text));
            text.clear();
            let has = !part.is_empty() && said.contains(&part);
            while let Some((_, place)) = by_title.get(next).filter(|(text, _)| *text == wanted) {
                let row = &mut order[usize::from(place / 2)];
                row.1 |= has;
                if place % 2 == 0 {
                    let count = said.len().min(10);
                    row.0[..count].copy_from_slice(&said.as_bytes()[..count]);
                }
                next += 1;
            }
            Ok(next < by_title.len())
        })?;
    }
    let mut places: Vec<u16> = (0..rows.len() as u16).filter(|place| order[usize::from(*place)].1).collect();
    places.sort_by_key(|place| order[usize::from(*place)].0);
    Ok(places.into_iter().map(|place| rows[usize::from(place)][0]).collect())
}

/// What a list shows of these logins, in the same order.
pub fn rows(from: &mut dyn Pieces, ids: &[u32]) -> Result<Vec<Row>> {
    let mut reader = Reader::new(from);
    let head = head(&mut reader)?;
    let mut found: Vec<Option<(Option<u32>, Option<u32>)>> = alloc::vec![None; ids.len()];
    each(&mut reader, &head, |login| {
        if let Some(place) = ids.iter().position(|id| u64::from(*id) == login.id) {
            found[place] = Some((login.texts[0], login.name()));
        }
    })?;
    let wanted: Vec<u32> = found.iter().flatten().flat_map(|(title, name)| [*title, *name]).flatten().collect();
    let texts = texts(&mut reader, &head, &wanted)?;
    let rows = ids.iter().zip(found).filter_map(|(id, found)| {
        let (title, name) = found?;
        let (title, name) = (said(&texts, title), said(&texts, name));
        Some(Row { id: *id, title: if title.is_empty() { name.into() } else { title.into() }, name: name.into() })
    });
    Ok(rows.collect())
}

fn many(reader: &mut Reader, head: &Head) -> Result<usize> {
    if head.end == 0 {
        return Ok(0);
    }
    reader.at = head.end;
    Ok(reader.small()? as usize)
}

/// A list with room for this many, or the message that there is none.
fn room<T>(count: usize) -> Result<Vec<T>> {
    let mut list = Vec::new();
    list.try_reserve_exact(count).map_err(|_| "out of memory")?;
    Ok(list)
}

pub fn open(from: &mut dyn Pieces, id: u32) -> Result<Opened> {
    let mut reader = Reader::new(from);
    let head = head(&mut reader)?;
    let mut found = None;
    each(&mut reader, &head, |login| {
        if login.id == u64::from(id) {
            found = Some(login);
        }
    })?;
    let login = found.ok_or(NOT_FOUND)?;
    let (password, notes) = (login.texts[Part::Password as usize], login.texts[Part::Notes as usize]);
    let (name, site) = (login.name(), login.urls.first().copied());
    let secret = login.totp.map(|totp| totp.0);
    let wanted: Vec<u32> = [name, password, notes, site, secret].into_iter().flatten().collect();
    let texts = texts(&mut reader, &head, &wanted)?;
    let copy = |index| Zeroizing::new(String::from(said(&texts, index)));
    let code = login.totp.map(|(_, how, period)| Code {
        secret: copy(secret),
        algorithm: ["SHA1", "SHA256", "SHA512"].get(usize::from(how & 3)).copied().unwrap_or("SHA1"),
        digits: u32::from(how >> 2 & 3) + 6,
        period: period.max(1),
    });
    Ok(Opened {
        username: said(&texts, name).into(),
        password: copy(password),
        notes: copy(notes),
        site: said(&texts, site).into(),
        code,
    })
}

/// Writes all of it again with one thing changed, and gives how large it is.
/// The numbers of the texts stay the same: a text that nothing uses any more
/// becomes empty, and new ones come after the others.
pub fn change(from: &mut dyn Pieces, change: Change, now: u64, most: usize) -> Result<usize> {
    let size = from.size();
    let mut reader = Reader::new(from);
    let head = head(&mut reader)?;
    let mut logins = 0u64;
    let mut targets: Vec<Login> = Vec::new();
    let one;
    let ids: &[u32] = match change {
        Change::Add { .. } => &[],
        Change::Set { id, .. } => {
            one = [id];
            &one
        }
        Change::Delete { ids } => ids,
    };
    let is_target = |login: &Login| ids.iter().any(|id| u64::from(*id) == login.id);
    each(&mut reader, &head, |login| {
        logins += 1;
        if is_target(&login) {
            targets.push(login);
        }
    })?;
    if targets.len() < ids.len() {
        return Err(NOT_FOUND);
    }
    // What the login was, and what it becomes.
    let mut new: Vec<&str> = Vec::new();
    let mut place = |text| -> Result<Option<u32>> {
        let text: &str = text;
        if text.len() > LONGEST || text.contains('\0') {
            return Err("the text of a password is too long");
        }
        if text.is_empty() {
            return Ok(None);
        }
        new.push(text);
        Ok(Some(head.texts + new.len() as u32 - 1))
    };
    let updated = now.saturating_sub(EPOCH);
    let mut next = head.next;
    let changed = match change {
        Change::Add { title, username, password } => {
            next += 1;
            let mut login = Login { id: next, updated, ..Login::default() };
            login.texts[Part::Title as usize] = place(title)?;
            login.texts[Part::Username as usize] = place(username)?;
            login.texts[Part::Password as usize] = place(password)?;
            logins += 1;
            Some(login)
        }
        Change::Set { part, text, .. } => {
            let mut login = targets.first().cloned().unwrap_or_default();
            login.texts[part as usize] = place(text)?;
            // A board that does not know the time keeps the last one.
            login.updated = login.updated.max(updated);
            Some(login)
        }
        Change::Delete { .. } => {
            logins -= targets.len() as u64;
            None
        }
    };
    let mut gone: Vec<u32> = targets.iter().flat_map(|login| login.all()).collect();
    gone.retain(|text| !changed.as_ref().is_some_and(|login| login.all().any(|kept| kept == *text)));
    each(&mut reader, &head, |login| {
        if !is_target(&login) {
            for text in login.all() {
                gone.retain(|gone| *gone != text);
            }
        }
    })?;
    let keeps = |text: u32, byte: u8| byte == 0 || !gone.contains(&text);
    // How often every byte is in the texts, for a code that fits them.
    let mut count = [0u32; 256];
    bytes(&mut reader, &head, |text, byte| {
        count[usize::from(byte)] += u32::from(keeps(text, byte));
        Ok(true)
    })?;
    for byte in new.iter().flat_map(|text| text.bytes().chain([0])) {
        count[usize::from(byte)] += 1;
    }
    let lengths = lengths(&count);
    let bits: u64 = count.iter().zip(lengths).map(|(count, length)| u64::from(*count) * u64::from(length)).sum();

    let mut out = Writer { piece: Piece::default(), index: 0, size, most };
    for sign in MAGIC {
        out.byte(reader.from, *sign)?;
    }
    out.number(reader.from, next)?;
    out.number(reader.from, u64::from(head.texts) + new.len() as u64)?;
    if head.texts > 0 || !new.is_empty() {
        out.number(reader.from, lengths.iter().filter(|length| **length > 0).count() as u64)?;
        for (byte, length) in lengths.iter().enumerate().filter(|(_, length)| **length > 0) {
            out.byte(reader.from, byte as u8)?;
            out.byte(reader.from, *length)?;
        }
        out.number(reader.from, bits.div_ceil(8))?;
        let mut packer = Packer::new(lengths);
        if head.texts > 0 {
            reader.at = head.packed;
            let mut unpacker = Unpacker::new(&head.lengths)?;
            let mut text = 0;
            while text < head.texts {
                let byte = unpacker.next(&mut reader)?;
                if keeps(text, byte) {
                    packer.add(&mut out, reader.from, byte)?;
                }
                text += u32::from(byte == 0);
            }
        }
        for byte in new.iter().flat_map(|text| text.bytes().chain([0])) {
            packer.add(&mut out, reader.from, byte)?;
        }
        packer.end(&mut out, reader.from)?;
    }
    out.number(reader.from, logins)?;
    if head.end > 0 {
        reader.at = head.end;
        for _ in 0..reader.number()? {
            let login = reader.login()?;
            if !is_target(&login) {
                out.login(reader.from, &login)?;
            } else if let Some(changed) = &changed {
                out.login(reader.from, changed)?;
            }
        }
    }
    if let (true, Some(added)) = (ids.is_empty(), &changed) {
        out.login(reader.from, added)?;
    }
    let total = out.index * size + out.piece.len();
    if !out.piece.is_empty() {
        if total > most {
            return Err("the password store is full");
        }
        reader.from.write(out.index, out.piece)?;
    }
    Ok(total)
}
