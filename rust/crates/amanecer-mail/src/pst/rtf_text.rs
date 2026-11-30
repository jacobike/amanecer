// SPDX-License-Identifier: GPL-3.0-or-later
//! Text and HTML extraction from RTF bodies ([MS-OXRTFEX]).
use super::{infer::cp1252, invalid};
use encoding_rs as enc;
use std::{
    collections::HashMap,
    io::{self, Read},
    str,
    sync::LazyLock,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RtfKind {
    Html,
    Text,
    Rtf,
}

#[derive(Clone, Copy)]
enum Token<'a> {
    Open,
    Close,
    Control(&'a [u8], Option<i64>),
    Hex(u8),
    Symbol(u8),
    Text(&'a [u8]),
}

struct Tokens<'a>(&'a [u8]);

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let input = self.0;
            let (first, rest) = input.split_first()?;
            self.0 = rest;
            match first {
                b'{' => return Some(Token::Open),
                b'}' => return Some(Token::Close),
                b'\r' | b'\n' => continue,
                b'\\' => {
                    let (control, remaining) = rest.split_first()?;
                    if control.is_ascii_alphabetic() {
                        let word_end = rest
                            .iter()
                            .take_while(|byte| byte.is_ascii_alphabetic())
                            .count();
                        let word = &rest[..word_end];
                        let tail = &rest[word_end..];
                        let sign = usize::from(tail.first() == Some(&b'-'));
                        let end = sign
                            + tail[sign..]
                                .iter()
                                .take_while(|byte| byte.is_ascii_digit())
                                .count();
                        let number = str::from_utf8(&tail[..end])
                            .ok()
                            .and_then(|value| value.parse().ok());
                        self.0 = tail[end..].strip_prefix(b" ").unwrap_or(&tail[end..]);
                        return Some(Token::Control(word, number));
                    }
                    self.0 = remaining;
                    match control {
                        b'\'' => {
                            let end = remaining.len().min(2);
                            self.0 = &remaining[end..];
                            if let Some(value) = str::from_utf8(&remaining[..end])
                                .ok()
                                .and_then(|value| u8::from_str_radix(value.trim(), 16).ok())
                            {
                                return Some(Token::Hex(value));
                            }
                        }
                        b'\r' | b'\n' => return Some(Token::Control(b"par", None)),
                        _ => return Some(Token::Symbol(*control)),
                    }
                }
                _ => {
                    let end = rest
                        .iter()
                        .position(|byte| matches!(byte, b'{' | b'}' | b'\\' | b'\r' | b'\n'))
                        .unwrap_or(rest.len());
                    self.0 = &rest[end..];
                    return Some(Token::Text(&input[..1 + end]));
                }
            }
        }
    }
}

fn encapsulation(rtf: &[u8]) -> RtfKind {
    if rtf.starts_with(b"{\\rtf1") {
        for token in Tokens(rtf).take(10) {
            match token {
                Token::Control(b"fromhtml", Some(1)) => return RtfKind::Html,
                Token::Control(b"fromtext", _) => return RtfKind::Text,
                Token::Open | Token::Control(..) => (),
                _ => break,
            }
        }
    }
    RtfKind::Rtf
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Destination {
    Normal,
    FontTable,
    Font,
    Ignored,
}

#[derive(Clone, Copy)]
struct Group {
    html_rtf: bool,
    skip: bool,
    tag: bool,
    font: Option<i64>,
    unicode_fallback: usize,
    destination: Destination,
    star: bool,
}

impl Group {
    fn visible(&self) -> bool {
        !self.skip && (self.tag || !self.html_rtf)
    }
}

fn ignore_destination(word: &[u8]) -> bool {
    matches!(
        word,
        b"fonttbl"
            | b"colortbl"
            | b"stylesheet"
            | b"info"
            | b"pict"
            | b"header"
            | b"footer"
            | b"headerl"
            | b"headerr"
            | b"headerf"
            | b"footerl"
            | b"footerr"
            | b"footerf"
            | b"listtable"
            | b"listoverridetable"
            | b"rsidtbl"
            | b"generator"
            | b"xmlnstbl"
            | b"themedata"
            | b"colorschememapping"
            | b"latentstyles"
            | b"datastore"
            | b"object"
            | b"objdata"
            | b"fldinst"
            | b"filetbl"
            | b"revtbl"
            | b"pgdsctbl"
            | b"mmathPr"
            | b"pntext"
            | b"pntxta"
            | b"pntxtb"
            | b"pn"
            | b"listtext"
            | b"nonshppict"
            | b"shp"
            | b"shpinst"
            | b"sp"
            | b"comment"
            | b"author"
            | b"title"
    )
}

fn charset(page: i64) -> Option<i64> {
    Some(match page {
        0 | 2 => 1252,
        77 => 10000,
        128 => 932,
        129 => 949,
        130 => 1361,
        134 => 936,
        136 => 950,
        161 => 1253,
        162 => 1254,
        163 => 1258,
        177 => 1255,
        178 => 1256,
        186 => 1257,
        204 => 1251,
        222 => 874,
        238 => 1250,
        _ => return None,
    })
}

const CP437: [char; 128] = [
    '\u{c7}', '\u{fc}', '\u{e9}', '\u{e2}', '\u{e4}', '\u{e0}', '\u{e5}', '\u{e7}', '\u{ea}',
    '\u{eb}', '\u{e8}', '\u{ef}', '\u{ee}', '\u{ec}', '\u{c4}', '\u{c5}', '\u{c9}', '\u{e6}',
    '\u{c6}', '\u{f4}', '\u{f6}', '\u{f2}', '\u{fb}', '\u{f9}', '\u{ff}', '\u{d6}', '\u{dc}',
    '\u{a2}', '\u{a3}', '\u{a5}', '\u{20a7}', '\u{192}', '\u{e1}', '\u{ed}', '\u{f3}', '\u{fa}',
    '\u{f1}', '\u{d1}', '\u{aa}', '\u{ba}', '\u{bf}', '\u{2310}', '\u{ac}', '\u{bd}', '\u{bc}',
    '\u{a1}', '\u{ab}', '\u{bb}', '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}',
    '\u{2561}', '\u{2562}', '\u{2556}', '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255d}',
    '\u{255c}', '\u{255b}', '\u{2510}', '\u{2514}', '\u{2534}', '\u{252c}', '\u{251c}', '\u{2500}',
    '\u{253c}', '\u{255e}', '\u{255f}', '\u{255a}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}',
    '\u{2550}', '\u{256c}', '\u{2567}', '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}',
    '\u{2552}', '\u{2553}', '\u{256b}', '\u{256a}', '\u{2518}', '\u{250c}', '\u{2588}', '\u{2584}',
    '\u{258c}', '\u{2590}', '\u{2580}', '\u{3b1}', '\u{df}', '\u{393}', '\u{3c0}', '\u{3a3}',
    '\u{3c3}', '\u{b5}', '\u{3c4}', '\u{3a6}', '\u{398}', '\u{3a9}', '\u{3b4}', '\u{221e}',
    '\u{3c6}', '\u{3b5}', '\u{2229}', '\u{2261}', '\u{b1}', '\u{2265}', '\u{2264}', '\u{2320}',
    '\u{2321}', '\u{f7}', '\u{2248}', '\u{b0}', '\u{2219}', '\u{b7}', '\u{221a}', '\u{207f}',
    '\u{b2}', '\u{25a0}', '\u{a0}',
];

const CP850: [char; 128] = [
    '\u{c7}', '\u{fc}', '\u{e9}', '\u{e2}', '\u{e4}', '\u{e0}', '\u{e5}', '\u{e7}', '\u{ea}',
    '\u{eb}', '\u{e8}', '\u{ef}', '\u{ee}', '\u{ec}', '\u{c4}', '\u{c5}', '\u{c9}', '\u{e6}',
    '\u{c6}', '\u{f4}', '\u{f6}', '\u{f2}', '\u{fb}', '\u{f9}', '\u{ff}', '\u{d6}', '\u{dc}',
    '\u{f8}', '\u{a3}', '\u{d8}', '\u{d7}', '\u{192}', '\u{e1}', '\u{ed}', '\u{f3}', '\u{fa}',
    '\u{f1}', '\u{d1}', '\u{aa}', '\u{ba}', '\u{bf}', '\u{ae}', '\u{ac}', '\u{bd}', '\u{bc}',
    '\u{a1}', '\u{ab}', '\u{bb}', '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}',
    '\u{c1}', '\u{c2}', '\u{c0}', '\u{a9}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255d}',
    '\u{a2}', '\u{a5}', '\u{2510}', '\u{2514}', '\u{2534}', '\u{252c}', '\u{251c}', '\u{2500}',
    '\u{253c}', '\u{e3}', '\u{c3}', '\u{255a}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}',
    '\u{2550}', '\u{256c}', '\u{a4}', '\u{f0}', '\u{d0}', '\u{ca}', '\u{cb}', '\u{c8}', '\u{131}',
    '\u{cd}', '\u{ce}', '\u{cf}', '\u{2518}', '\u{250c}', '\u{2588}', '\u{2584}', '\u{a6}',
    '\u{cc}', '\u{2580}', '\u{d3}', '\u{df}', '\u{d4}', '\u{d2}', '\u{f5}', '\u{d5}', '\u{b5}',
    '\u{fe}', '\u{de}', '\u{da}', '\u{db}', '\u{d9}', '\u{fd}', '\u{dd}', '\u{af}', '\u{b4}',
    '\u{ad}', '\u{b1}', '\u{2017}', '\u{be}', '\u{b6}', '\u{a7}', '\u{f7}', '\u{b8}', '\u{b0}',
    '\u{a8}', '\u{b7}', '\u{b9}', '\u{b3}', '\u{b2}', '\u{25a0}', '\u{a0}',
];

fn decode(out: &mut String, bytes: &[u8], codepage: i64) {
    if codepage == 1361 {
        decode_johab(out, bytes);
        return;
    }
    if matches!(codepage, 437 | 850) {
        let table = if codepage == 437 { &CP437 } else { &CP850 };
        out.extend(bytes.iter().map(|&byte| {
            if byte < 128 {
                char::from(byte)
            } else {
                table[usize::from(byte - 128)]
            }
        }));
        return;
    }
    let encoding = match codepage {
        874 => enc::WINDOWS_874,
        932 => enc::SHIFT_JIS,
        936 => enc::GBK,
        949 => enc::EUC_KR,
        950 => enc::BIG5,
        1250 => enc::WINDOWS_1250,
        1251 => enc::WINDOWS_1251,
        1253 => enc::WINDOWS_1253,
        1254 => enc::WINDOWS_1254,
        1255 => enc::WINDOWS_1255,
        1256 => enc::WINDOWS_1256,
        1257 => enc::WINDOWS_1257,
        1258 => enc::WINDOWS_1258,
        866 => enc::IBM866,
        65001 => enc::UTF_8,
        _ => {
            out.extend(bytes.iter().copied().map(cp1252));
            return;
        }
    };
    let (text, _) = encoding.decode_without_bom_handling(bytes);
    if matches!(codepage, 874 | 1250..=1258) {
        out.extend(bytes.iter().copied().zip(text.chars()).map(|(byte, ch)| {
            if undefined(codepage, byte) {
                char::REPLACEMENT_CHARACTER
            } else {
                ch
            }
        }));
    } else {
        out.push_str(&text);
    }
}

fn decode_johab(out: &mut String, mut bytes: &[u8]) {
    // Johab is outside the web encoding set. The compressed table holds 128 rows of
    // 256 little-endian UCS-2 values. Entry (lead - 128, trail) is the scalar from
    // bytes([lead, trail]).decode("cp1361") if valid, and zero otherwise.
    static TABLE: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let mut data = Vec::with_capacity(1 << 16);
        flate2::read::ZlibDecoder::new(include_bytes!("rtf_johab.bin").as_slice())
            .read_to_end(&mut data)
            .expect("bundled Johab mapping");
        assert_eq!(data.len(), 1 << 16, "Johab mapping dimensions");
        data
    });
    while let Some((&lead, rest)) = bytes.split_first() {
        bytes = rest;
        if lead < 128 {
            out.push(char::from(lead));
            continue;
        }
        if let Some((&trail, remaining)) = rest.split_first() {
            let entry = usize::from(u16::from_be_bytes([lead - 128, trail])) * 2;
            let value = u16::from_le_bytes([TABLE[entry], TABLE[entry + 1]]);
            if let Some(ch) = char::from_u32(u32::from(value)).filter(|&ch| ch != '\0') {
                out.push(ch);
                bytes = remaining;
                continue;
            }
        }
        out.push(char::REPLACEMENT_CHARACTER);
    }
}

// Python treats undefined bytes in Windows code pages as replacement characters.
// The web-compatible decoder may preserve the corresponding control characters.
fn undefined(page: i64, byte: u8) -> bool {
    match page {
        874 => matches!(byte, 0x81..=0x84 | 0x86..=0x90 | 0x98..=0x9f | 0xdb..=0xde | 0xfc..=0xff),
        1250 => matches!(byte, 0x81 | 0x83 | 0x88 | 0x90 | 0x98),
        1251 => byte == 0x98,
        1253 => {
            matches!(byte, 0x81 | 0x88 | 0x8a | 0x8c..=0x90 | 0x98 | 0x9a | 0x9c..=0x9f | 0xaa | 0xd2 | 0xff)
        }
        1254 => matches!(byte, 0x81 | 0x8d..=0x90 | 0x9d | 0x9e),
        1255 => {
            matches!(byte, 0x81 | 0x8a | 0x8c..=0x90 | 0x9a | 0x9c..=0x9f | 0xca | 0xd9..=0xdf | 0xfb | 0xfc | 0xff)
        }
        1257 => matches!(
            byte,
            0x81 | 0x83 | 0x88 | 0x8a | 0x8c | 0x90 | 0x98 | 0x9a | 0x9c | 0x9f | 0xa1 | 0xa5
        ),
        1258 => matches!(byte, 0x81 | 0x8a | 0x8d..=0x90 | 0x9a | 0x9d | 0x9e),
        _ => false,
    }
}

fn symbol(word: &[u8]) -> Option<char> {
    Some(match word {
        b"lquote" => '‘',
        b"rquote" => '’',
        b"ldblquote" => '“',
        b"rdblquote" => '”',
        b"bullet" => '•',
        b"endash" => '–',
        b"emdash" => '—',
        b"emspace" => ' ',
        b"enspace" => ' ',
        b"qmspace" => ' ',
        _ => return None,
    })
}

struct TextReader {
    group: Group,
    groups: Vec<Group>,
    font_pages: HashMap<i64, i64>,
    font_definition: Option<i64>,
    default_page: i64,
    fallback: usize,
    entering_group: bool,
    html: bool,
    output: String,
    raw: Vec<u8>,
}

impl TextReader {
    fn flush(&mut self) {
        if self.raw.is_empty() {
            return;
        }
        let page = if self.group.tag {
            self.default_page
        } else {
            self.group
                .font
                .and_then(|font| self.font_pages.get(&font).copied())
                .unwrap_or(self.default_page)
        };
        decode(&mut self.output, &self.raw, page);
        self.raw.clear();
    }

    fn control(&mut self, word: &[u8], value: Option<i64>, starting: bool) {
        if matches!(
            self.group.destination,
            Destination::FontTable | Destination::Font
        ) {
            if let Some(value) = value {
                match word {
                    b"f" => {
                        self.font_definition = Some(value);
                        self.group.destination = Destination::Font;
                        self.font_pages.entry(value).or_insert(self.default_page);
                    }
                    b"fcharset" => {
                        if let (Some(font), Some(page)) = (self.font_definition, charset(value)) {
                            self.font_pages.insert(font, page);
                        }
                    }
                    b"cpg" if value != 0 => {
                        if let Some(font) = self.font_definition {
                            self.font_pages.insert(font, value);
                        }
                    }
                    _ => (),
                }
            }
            return;
        }
        if word == b"ansicpg" {
            if let Some(page) = value.filter(|&value| value != 0) {
                self.default_page = page;
                return;
            }
        }
        if self.group.star || starting {
            if word == b"htmltag" && self.group.star {
                self.flush();
                self.group.tag = self.html;
                self.group.skip = !self.html;
                self.group.destination = Destination::Normal;
                self.group.star = false;
                return;
            }
            if self.group.star || ignore_destination(word) {
                self.group.skip = true;
                self.group.star = false;
                self.group.destination = if word == b"fonttbl" {
                    Destination::FontTable
                } else {
                    Destination::Ignored
                };
                return;
            }
        }
        match (word, value) {
            (b"htmlrtf", value) => {
                if !self.group.tag {
                    self.flush();
                    self.group.html_rtf = value != Some(0);
                }
            }
            (b"f", Some(font)) => {
                self.flush();
                self.group.font = Some(font);
            }
            (b"uc", Some(count)) => {
                self.group.unicode_fallback = usize::try_from(count).unwrap_or(0)
            }
            (b"u", value) => {
                if self.group.visible() {
                    if let Some(value) = value {
                        let unsigned = if value < 0 { value + 65_536 } else { value };
                        let codepoint = u32::try_from(unsigned)
                            .ok()
                            .and_then(char::from_u32)
                            .unwrap_or(char::REPLACEMENT_CHARACTER);
                        self.flush();
                        self.output.push(codepoint);
                        self.fallback = self.group.unicode_fallback;
                    }
                } else {
                    self.fallback = self.group.unicode_fallback;
                }
            }
            (word, _) if self.group.visible() => {
                let text = match word {
                    b"par" | b"line" => "\r\n",
                    b"tab" => "\t",
                    _ => {
                        if let Some(ch) = symbol(word) {
                            self.flush();
                            self.output.push(ch);
                        }
                        return;
                    }
                };
                self.flush();
                self.output.push_str(text);
            }
            _ => (),
        }
    }

    fn token(&mut self, token: Token<'_>) -> io::Result<()> {
        match token {
            Token::Open => {
                if self.groups.len() >= 16_384 {
                    return Err(invalid("RTF nesting exceeds read bounds"));
                }
                self.flush();
                self.groups.push(self.group);
                self.group.star = false;
                self.entering_group = true;
                return Ok(());
            }
            Token::Close => {
                self.flush();
                if self.group.destination == Destination::Font {
                    self.font_definition = None;
                }
                if let Some(parent) = self.groups.pop() {
                    self.group = parent;
                }
                self.entering_group = false;
                return Ok(());
            }
            _ => (),
        }
        let starting = std::mem::take(&mut self.entering_group);
        match token {
            Token::Control(word, value) => self.control(word, value, starting),
            Token::Text(text) => {
                let skipped = self.fallback.min(text.len());
                self.fallback -= skipped;
                if self.group.visible() {
                    self.raw.extend_from_slice(&text[skipped..]);
                }
            }
            Token::Hex(..) | Token::Symbol(..) if self.fallback != 0 => self.fallback -= 1,
            Token::Symbol(b'*') => self.group.star = true,
            Token::Hex(byte) if self.group.visible() => self.raw.push(byte),
            Token::Symbol(byte) if self.group.visible() => match byte {
                b'{' | b'}' | b'\\' => self.raw.push(byte),
                b'~' | b'_' => {
                    self.flush();
                    self.output
                        .push(if byte == b'~' { '\u{a0}' } else { '\u{ad}' });
                }
                _ => (),
            },
            _ => (),
        }
        Ok(())
    }
}

pub fn extract_rtf(data: &[u8]) -> io::Result<(RtfKind, String)> {
    let kind = encapsulation(data);
    let mut reader = TextReader {
        group: Group {
            html_rtf: false,
            skip: false,
            tag: false,
            font: None,
            unicode_fallback: 1,
            destination: Destination::Normal,
            star: false,
        },
        groups: Vec::new(),
        font_pages: HashMap::new(),
        font_definition: None,
        default_page: 1252,
        fallback: 0,
        entering_group: false,
        html: kind == RtfKind::Html,
        output: String::new(),
        raw: Vec::new(),
    };
    for token in Tokens(data) {
        reader.token(token)?;
    }
    reader.flush();
    Ok((kind, reader.output))
}
