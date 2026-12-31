//! The passwords as the app writes them: every text once, all of them packed
//! with a Huffman code, and then the logins as numbers of those texts. There
//! is no room for all of it in memory, so it is read and written in pieces.

use alloc::{
    collections::BinaryHeap,
    string::{String, ToString},
    vec::Vec,
};
use core::cmp::Reverse;

use zeroize::{Zeroize, Zeroizing};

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

/// The texts of a login that can be changed. It has at most one of the first
/// six.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Title,
    Username,
    Email,
    Password,
    Notes,
    /// The app calls this a tag.
    Folder,
    /// The first of its websites.
    Site,
    /// What its code is made of: one of six digits, that lasts 30 seconds.
    Totp,
}

/// Which logins to find.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Only<'a> {
    All,
    /// Those with a code.
    Codes,
    Tag(&'a str),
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
    /// When that was asked for.
    pub code: Option<Code>,
}

#[derive(Clone)]
pub struct Code {
    pub secret: Zeroizing<String>,
    pub algorithm: &'static str,
    pub digits: u32,
    pub period: u64,
}

pub struct Opened {
    pub username: String,
    pub email: String,
    pub password: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub tag: String,
    pub sites: Vec<String>,
    pub code: Option<Code>,
    /// What somebody added, with its name.
    pub fields: Vec<(String, Zeroizing<String>)>,
}

pub enum Change<'a> {
    Add { title: &'a str, username: &'a str, password: &'a str, totp: &'a str },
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

    /// Gives its memory back until it is read again.
    fn rest(&mut self) {
        (self.piece, self.index) = (Piece::default(), usize::MAX);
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
    /// Begins with what stands before the packed texts, for texts that have
    /// every byte so often.
    fn start(to: &mut dyn Pieces, most: usize, next: u64, texts: u64, count: &[u32; 256]) -> Result<(Self, Packer)> {
        let mut out = Writer { piece: Piece::default(), index: 0, size: to.size(), most };
        for sign in MAGIC {
            out.byte(to, *sign)?;
        }
        out.number(to, next)?;
        out.number(to, texts)?;
        let lengths = lengths(count);
        if texts > 0 {
            out.number(to, lengths.iter().filter(|length| **length > 0).count() as u64)?;
            for (byte, length) in lengths.iter().enumerate().filter(|(_, length)| **length > 0) {
                out.byte(to, byte as u8)?;
                out.byte(to, *length)?;
            }
            let bits: u64 = count.iter().zip(lengths).map(|(count, length)| u64::from(*count) * u64::from(length)).sum();
            out.number(to, bits.div_ceil(8))?;
        }
        Ok((out, Packer::new(lengths)))
    }

    /// Writes the last piece, and gives how large all of it is.
    fn end(self, to: &mut dyn Pieces) -> Result<usize> {
        let total = self.index * self.size + self.piece.len();
        if !self.piece.is_empty() {
            if total > self.most {
                return Err("the password store is full");
            }
            to.write(self.index, self.piece)?;
        }
        Ok(total)
    }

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

/// The ids of the logins with this in their title, name, website or tag, in
/// the order of their titles.
pub fn find(from: &mut dyn Pieces, part: &str, only: Only) -> Result<Vec<u32>> {
    let mut reader = Reader::new(from);
    let head = head(&mut reader)?;
    let tagged = match only {
        Only::Tag(tag) => {
            let mut tags = folders(&mut reader, &head)?;
            tags.retain(|(_, text)| text.trim() == tag);
            tags.into_iter().map(|(index, _)| index).collect()
        }
        _ => Vec::new(),
    };
    let belongs = |login: &Login| match only {
        Only::All => true,
        Only::Codes => login.totp.is_some(),
        Only::Tag(_) => login.texts[Part::Folder as usize].is_some_and(|tag| tagged.contains(&tag)),
    };
    // With hundreds of logins there is no room for lists that grow. The title
    // comes first, for its place in the order.
    let count = many(&mut reader, &head)?;
    let mut rows: Vec<(u32, u32)> = room(count)?;
    each(&mut reader, &head, |login| {
        if belongs(&login) {
            rows.push((login.texts[0].unwrap_or(NONE), login.id as u32));
        }
    })?;
    rows.sort_unstable();
    let part = plain(part);
    // Which texts have it, and the start of every title.
    let mut has: Vec<u8> = room(head.texts as usize / 8 + 1)?;
    has.resize(head.texts as usize / 8 + 1, 0);
    let mut order: Vec<[u8; 10]> = room(rows.len())?;
    order.resize(rows.len(), [0; 10]);
    let mut next = 0;
    let mut text = Vec::with_capacity(LOOKED_AT);
    if !rows.is_empty() {
        bytes(&mut reader, &head, |index, byte| {
            let wanted = rows.get(next).is_some_and(|row| row.0 == index);
            if !wanted && part.is_empty() {
                return Ok(true);
            }
            if byte != 0 {
                if text.len() < LOOKED_AT {
                    text.push(byte);
                }
                return Ok(true);
            }
            let said = Zeroizing::new(plain(&String::from_utf8_lossy(&text)));
            text.zeroize();
            if !part.is_empty() && said.contains(&part) {
                has[index as usize / 8] |= 1 << (index % 8);
            }
            while rows.get(next).is_some_and(|row| row.0 == index) {
                let count = said.len().min(10);
                order[next][..count].copy_from_slice(&said.as_bytes()[..count]);
                next += 1;
            }
            Ok(next < rows.len() || !part.is_empty())
        })?;
    }
    if !part.is_empty() {
        let has = |text: Option<u32>| {
            text.is_some_and(|text| has.get(text as usize / 8).is_some_and(|bits| bits >> (text % 8) & 1 != 0))
        };
        let mut found: Vec<u32> = room(rows.len())?;
        each(&mut reader, &head, |login| {
            let texts = [Part::Title, Part::Username, Part::Email, Part::Folder].map(|part| login.texts[part as usize]);
            if texts.into_iter().any(has) || login.urls.iter().any(|url| has(Some(*url))) {
                found.push(login.id as u32);
            }
        })?;
        found.sort_unstable();
        rows.iter_mut().filter(|row| found.binary_search(&row.1).is_err()).for_each(|row| row.1 = NONE);
    }
    let mut places: Vec<u16> = room(rows.len())?;
    places.extend((0..rows.len() as u16).filter(|place| rows[usize::from(*place)].1 != NONE));
    places.sort_by_key(|place| order[usize::from(*place)]);
    Ok(places.into_iter().map(|place| rows[usize::from(place)].1).collect())
}

/// So much of a text is searched in.
const LOOKED_AT: usize = 128;

/// The texts that are the tag of a login. A change can leave the same one
/// twice.
fn folders(reader: &mut Reader, head: &Head) -> Result<Vec<(u32, Zeroizing<String>)>> {
    let mut found: Vec<u32> = Vec::new();
    each(reader, head, |login| {
        if let Some(tag) = login.texts[Part::Folder as usize]
            && !found.contains(&tag)
        {
            found.push(tag);
        }
    })?;
    texts(reader, head, &found)
}

/// The tags that there are, in the order of the alphabet.
pub fn tags(from: &mut dyn Pieces) -> Result<Vec<String>> {
    let mut reader = Reader::new(from);
    let head = head(&mut reader)?;
    let found = folders(&mut reader, &head)?;
    let mut tags: Vec<String> = found.iter().map(|(_, text)| text.trim().into()).filter(|tag: &String| !tag.is_empty()).collect();
    tags.sort_by_cached_key(|tag| (tag.to_lowercase(), tag.clone()));
    tags.dedup();
    Ok(tags)
}

fn code(texts: &[(u32, Zeroizing<String>)], (secret, how, period): (u32, u8, u64)) -> Code {
    Code {
        secret: Zeroizing::new(said(texts, Some(secret)).into()),
        algorithm: ["SHA1", "SHA256", "SHA512"].get(usize::from(how & 3)).copied().unwrap_or("SHA1"),
        digits: u32::from(how >> 2 & 3) + 6,
        period: period.max(1),
    }
}

/// What a list shows of these logins, in the same order.
pub fn rows(from: &mut dyn Pieces, ids: &[u32], codes: bool) -> Result<Vec<Row>> {
    let mut reader = Reader::new(from);
    let head = head(&mut reader)?;
    let mut found: Vec<Option<Login>> = alloc::vec![None; ids.len()];
    each(&mut reader, &head, |login| {
        if let Some(place) = ids.iter().position(|id| u64::from(*id) == login.id) {
            found[place] = Some(login);
        }
    })?;
    let secret = |login: &Login| login.totp.filter(|_| codes);
    let wanted = found.iter().flatten().flat_map(|login| [login.texts[0], login.name(), secret(login).map(|totp| totp.0)]);
    let wanted: Vec<u32> = wanted.flatten().collect();
    let texts = texts(&mut reader, &head, &wanted)?;
    let rows = ids.iter().zip(found).filter_map(|(id, found)| {
        let login = found?;
        let (title, name) = (said(&texts, login.texts[0]), said(&texts, login.name()));
        let title = if title.is_empty() { name } else { title };
        Some(Row { id: *id, title: title.into(), name: name.into(), code: secret(&login).map(|totp| code(&texts, totp)) })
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
    let wanted: Vec<u32> = login.all().collect();
    let texts = texts(&mut reader, &head, &wanted)?;
    let copy = |index| Zeroizing::new(String::from(said(&texts, index)));
    let part = |part: Part| copy(login.texts[part as usize]);
    Ok(Opened {
        username: part(Part::Username).to_string(),
        email: part(Part::Email).to_string(),
        password: part(Part::Password),
        notes: part(Part::Notes),
        tag: part(Part::Folder).to_string(),
        sites: login.urls.iter().map(|url| said(&texts, Some(*url)).into()).collect(),
        code: login.totp.map(|totp| code(&texts, totp)),
        fields: login.fields.iter().map(|(name, value)| (said(&texts, Some(*name)).into(), copy(Some(*value)))).collect(),
    })
}

/// Writes all of it again with one thing changed, and gives how large it is.
/// The numbers of the texts stay the same: a text that nothing uses any more
/// becomes empty, and new ones come after the others.
pub fn change(from: &mut dyn Pieces, change: Change, now: u64, most: usize) -> Result<usize> {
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
        Change::Add { title, username, password, totp } => {
            next += 1;
            let mut login = Login { id: next, updated, ..Login::default() };
            login.texts[Part::Title as usize] = place(title)?;
            login.texts[Part::Username as usize] = place(username)?;
            login.texts[Part::Password as usize] = place(password)?;
            login.totp = place(totp)?.map(|secret| (secret, 0, 30));
            logins += 1;
            Some(login)
        }
        Change::Set { part, text, .. } => {
            let mut login = targets.first().cloned().unwrap_or_default();
            let new = place(text)?;
            match part {
                Part::Site => {
                    let old = usize::from(!login.urls.is_empty());
                    login.urls.splice(..old, new);
                }
                Part::Totp => login.totp = new.map(|secret| (secret, 0, 30)),
                _ => login.texts[part as usize] = new,
            }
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
    let all = u64::from(head.texts) + new.len() as u64;
    let (mut out, mut packer) = Writer::start(reader.from, most, next, all, &count)?;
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
    out.end(reader.from)
}

/// A number for every text: there is no room for the texts of two stores.
fn prints(reader: &mut Reader, head: &Head) -> Result<Vec<u32>> {
    const START: u32 = 0x811c_9dc5;
    let mut prints = room(head.texts as usize)?;
    let mut print = START;
    bytes(reader, head, |_, byte| {
        if byte == 0 {
            prints.push(core::mem::replace(&mut print, START));
        } else {
            print = (print ^ u32::from(byte)).wrapping_mul(0x0100_0193);
        }
        Ok(true)
    })?;
    Ok(prints)
}

impl Login {
    /// The same for two that only differ in their tag, or in when they changed.
    fn print(&self, prints: &[u32]) -> u64 {
        let text = |text: u32| 1 << 32 | u64::from(prints.get(text as usize).copied().unwrap_or(0));
        let texts = self.texts.iter().enumerate().filter(|(part, _)| *part != Part::Folder as usize);
        let texts = texts.map(|(_, index)| index.map_or(0, text));
        let sites = [self.urls.len() as u64].into_iter().chain(self.urls.iter().map(|url| text(*url)));
        let code = self.totp.iter().flat_map(|(secret, how, period)| [text(*secret), u64::from(*how), *period]);
        let fields = self.fields.iter().flat_map(|(name, value)| [text(*name), text(*value)]);
        texts.chain(sites).chain(code).chain(fields).fold(0xcbf2_9ce4_8422_2325, |print, part| {
            (print ^ part).wrapping_mul(0x0100_0000_01b3).rotate_left(23)
        })
    }
}

/// Writes the logins of `other` after the ones that are there, and gives how
/// large it is then. One that is there just like that does not come again; with
/// another password it does, so nothing of either is lost. Nothing is written
/// when all of them are there.
pub fn join(from: &mut dyn Pieces, other: &mut dyn Pieces, most: usize) -> Result<Option<usize>> {
    let mut reader = Reader::new(from);
    let old = head(&mut reader)?;
    let logins = many(&mut reader, &old)?;
    let mut here: Vec<u64> = room(logins)?;
    if logins > 0 {
        let prints = prints(&mut reader, &old)?;
        each(&mut reader, &old, |login| here.push(login.print(&prints)))?;
        here.sort_unstable();
    }
    reader.rest();

    let mut added = Reader::new(other);
    let new = head(&mut added)?;
    let count = many(&mut added, &new)?;
    // Which logins come, and which texts they need.
    let mut comes: Vec<bool> = room(count)?;
    let mut needed: Vec<bool> = room(new.texts as usize)?;
    needed.resize(new.texts as usize, false);
    let mut whole = true;
    if count > 0 {
        let prints = prints(&mut added, &new)?;
        each(&mut added, &new, |login| {
            let come = here.binary_search(&login.print(&prints)).is_err();
            comes.push(come);
            for text in login.all().filter(|_| come) {
                match needed.get_mut(text as usize) {
                    Some(needed) => *needed = true,
                    None => whole = false,
                }
            }
        })?;
    }
    drop(here);
    if !whole {
        return Err(DAMAGED);
    }
    let coming = comes.iter().filter(|come| **come).count() as u64;
    if coming == 0 {
        return Ok(None);
    }

    let mut often = [0u32; 256];
    bytes(&mut added, &new, |text, byte| {
        often[usize::from(byte)] += u32::from(needed[text as usize]);
        Ok(true)
    })?;
    added.rest();
    bytes(&mut reader, &old, |_, byte| {
        often[usize::from(byte)] += 1;
        Ok(true)
    })?;
    let before = |text: u32| needed[..text as usize].iter().filter(|needed| **needed).count() as u32;
    let texts = u64::from(old.texts) + u64::from(before(new.texts));
    let (mut out, mut packer) = Writer::start(reader.from, most, old.next + coming, texts, &often)?;
    if old.texts > 0 {
        reader.at = old.packed;
        let mut unpacker = Unpacker::new(&old.lengths)?;
        let mut text = 0;
        while text < old.texts {
            let byte = unpacker.next(&mut reader)?;
            packer.add(&mut out, reader.from, byte)?;
            text += u32::from(byte == 0);
        }
    }
    reader.rest();
    bytes(&mut added, &new, |text, byte| {
        if needed[text as usize] {
            packer.add(&mut out, reader.from, byte)?;
        }
        Ok(true)
    })?;
    added.rest();
    packer.end(&mut out, reader.from)?;
    out.number(reader.from, logins as u64 + coming)?;
    if logins > 0 {
        reader.at = old.end;
        for _ in 0..reader.number()? {
            let login = reader.login()?;
            out.login(reader.from, &login)?;
        }
    }
    reader.rest();
    added.at = new.end;
    added.number()?;
    let mut id = old.next;
    for come in comes {
        let mut login = added.login()?;
        if !come {
            continue;
        }
        id += 1;
        login.id = id;
        let fields = login.fields.iter_mut().flat_map(|(name, value)| [name, value]);
        let code = login.totp.iter_mut().map(|totp| &mut totp.0);
        for text in login.texts.iter_mut().flatten().chain(&mut login.urls).chain(code).chain(fields) {
            *text = old.texts + before(*text);
        }
        out.login(reader.from, &login)?;
    }
    out.end(reader.from).map(Some)
}
