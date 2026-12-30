//! Characters that nobody sees in a text: zero-width spaces and joiners, word joiners, tags, variation selectors, direction
//! marks, soft hyphens. Put into a text on purpose, they can mark whose copy it is. They are taken out of plain text files and
//! of the text in Office and OpenDocument files; the words, the visible spaces and every other byte stay.
//!
//! Some writing needs a few of them, so each is looked at where it stands: a joiner between Persian or Hindi letters, the
//! breaks between Thai words, direction marks on a line with Hebrew or Arabic, the joiners and selectors of emoji, and the
//! three flags that are spelled with tags stay. One of them is enough there: a second one right behind it goes.

use super::{note, Removed};

/// How many of each kind were taken out.
#[derive(Default)]
pub struct Counts([usize; NAMES.len()]);

const NAMES: [(&str, &str); 9] = [
    ("zero-width space", "zero-width spaces"),
    ("zero-width joiner", "zero-width joiners"),
    ("word joiner", "word joiners"),
    ("byte order mark inside the text", "byte order marks inside the text"),
    ("tag", "tags"),
    ("direction mark", "direction marks"),
    ("soft hyphen", "soft hyphens"),
    ("variation selector", "variation selectors"),
    ("other", "others"),
];
const SPACE: usize = 0;
const JOINER: usize = 1;
const WORD_JOINER: usize = 2;
const MARK: usize = 3;
const TAG: usize = 4;
const DIRECTION: usize = 5;
const HYPHEN: usize = 6;
const SELECTOR: usize = 7;
const OTHER: usize = 8;

impl Counts {
    /// Adds what was found to the list of what was removed.
    pub fn say(&self, r: &mut Removed) {
        let found = self.0.iter().zip(NAMES).filter(|(n, _)| **n > 0);
        let words: Vec<String> = found.map(|(n, (one, more))| format!("{n} {}", if *n == 1 { one } else { more })).collect();
        if !words.is_empty() {
            note(r, &format!("Invisible characters in the text ({})", words.join(", ")));
        }
    }
}

/// What kind of invisible character it is, if it is one.
fn sort(c: char) -> Option<usize> {
    Some(match c as u32 {
        0x200B => SPACE,
        0x200C | 0x200D => JOINER,
        0x2060 => WORD_JOINER,
        0xFEFF => MARK,
        0xE0000..=0xE007F => TAG,
        0xAD => HYPHEN,
        0xFE00..=0xFE0F | 0xE0100..=0xE01EF => SELECTOR,
        0xFFF9..=0xFFFB => OTHER,
        _ if crate::lookalike::direction_control(c) => DIRECTION,
        _ if crate::lookalike::invisible(c) => OTHER,
        _ => return None,
    })
}

/// Scripts whose letters change with a joiner or a non-joiner beside them, or place their marks with one.
fn joins(c: char) -> bool {
    matches!(c as u32,
        0x590..=0x85F | 0x8A0..=0xDFF | 0xF00..=0x109F | 0x1780..=0x18AF | 0x1900..=0x1C7F | 0x1CD0..=0x1CFF | 0xA800..=0xA82F
        | 0xA840..=0xA8FF | 0xA930..=0xA95F | 0xA980..=0xAADF | 0xABC0..=0xABFF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFC
        | 0x10A00..=0x11FFF | 0x1E900..=0x1E95F)
}

/// Scripts without spaces between words, where a zero-width space says where a line may break.
fn runs_together(c: char) -> bool {
    matches!(c as u32, 0xE00..=0x109F | 0x1780..=0x17FF | 0x1950..=0x1AAF | 0xA980..=0xAADF)
}

/// Letters written from right to left.
fn right_to_left(c: char) -> bool {
    matches!(c as u32, 0x5BE..=0x85F | 0x8A0..=0x8FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFC | 0x10800..=0x10FFF | 0x1E800..=0x1EFFF)
        && c.is_alphabetic()
}

fn pictograph(c: char) -> bool {
    matches!(c as u32,
        0xA9 | 0xAE | 0x203C | 0x2049 | 0x2122 | 0x2139 | 0x2190..=0x2BFF | 0x3030 | 0x303D | 0x3297 | 0x3299
        | 0x1F000..=0x1F1E5 | 0x1F200..=0x1FAFF)
}

fn chinese(c: char) -> bool {
    matches!(c as u32, 0x2E80..=0x2FD5 | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAD9 | 0x20000..=0x323AF)
}

/// Whether the selector has a form to select on the character before it (the blocks of Unicode's StandardizedVariants.txt).
fn selects(before: char, selector: char) -> bool {
    match selector as u32 {
        0xFE0E | 0xFE0F => pictograph(before) || matches!(before, '0'..='9' | '#' | '*'),
        0xFE00..=0xFE0D => {
            chinese(before)
                || before == '0'
                || matches!(before as u32, 0x1000..=0x109F | 0x2018..=0x201D | 0x2100..=0x2BFF | 0x3000..=0x303F | 0x31C0..=0x31EF
                    | 0xA840..=0xA87F | 0xAA60..=0xAA7F | 0xFF00..=0xFFEF | 0x10AC0..=0x10AFF | 0x13000..=0x143FF | 0x1D400..=0x1D7FF
                    | 0x1DB10)
        }
        _ => chinese(before),
    }
}

/// How many tags after a black flag spell a region (as England's flag does): at most six letters or digits and the end tag.
fn flag_tags(after: &[char]) -> usize {
    let n = after.iter().take_while(|c| matches!(**c as u32, 0xE0030..=0xE0039 | 0xE0061..=0xE007A)).count();
    if (3..=6).contains(&n) && after.get(n) == Some(&'\u{E007F}') {
        n + 1
    } else {
        0
    }
}

/// The places in a line (or a paragraph) whose characters nobody sees and nothing there needs.
fn hidden(line: &[char], counts: &mut Counts) -> Vec<usize> {
    let mut out = vec![];
    if !line.iter().any(|&c| sort(c).is_some()) {
        return out;
    }
    let rtl = line.iter().any(|&c| right_to_left(c));
    // the last character that stays
    let mut before: Option<char> = None;
    let mut i = 0;
    while i < line.len() {
        let c = line[i];
        let Some(what) = sort(c) else {
            before = Some(c);
            i += 1;
            if c == '\u{1F3F4}' {
                let tags = flag_tags(&line[i..]);
                if tags > 0 {
                    i += tags;
                    before = Some('\u{E007F}');
                }
            }
            continue;
        };
        let after = line[i + 1..].iter().copied().find(|&c| sort(c).is_none());
        let beside = |f: fn(char) -> bool| before.is_some_and(f) || before.is_none_or(|b| sort(b).is_none()) && after.is_some_and(f);
        let within = |a: u32, b: u32| {
            let r = move |c: char| (a..=b).contains(&(c as u32));
            before.is_some_and(r) || before.is_none_or(|b| sort(b).is_none()) && after.is_some_and(r)
        };
        let stays = match what {
            SPACE => beside(runs_together),
            JOINER => {
                // 👩‍💻: a picture, perhaps with its selector or skin colour, on both sides
                let emoji = c == '\u{200D}'
                    && before.is_some_and(|b| pictograph(b) || b == '\u{FE0F}')
                    && line.get(i + 1).is_some_and(|&n| pictograph(n));
                emoji || beside(joins)
            }
            DIRECTION => rtl,
            SELECTOR => before.is_some_and(|b| selects(b, c)),
            OTHER => match c as u32 {
                0x34F => within(0x590, 0x5FF),
                0x115F | 0x1160 | 0x3164 | 0xFFA0 => within(0x1100, 0x11FF) || within(0xA960, 0xA97F) || within(0xAC00, 0xD7FB),
                0x17B4 | 0x17B5 => within(0x1780, 0x17FF),
                0x180B..=0x180F => within(0x1800, 0x18AF),
                0x1BCA0..=0x1BCA3 => within(0x1BC00, 0x1BC9F),
                _ => false,
            },
            _ => false,
        };
        if stays {
            // (direction marks have no part in what joins)
            if what != DIRECTION {
                before = Some(c);
            }
        } else {
            counts.0[what] += 1;
            out.push(i);
        }
        i += 1;
    }
    out
}

/// A text without them; None when there was none to take out.
pub fn clean_text(s: &str, counts: &mut Counts) -> Option<String> {
    // the mark a file starts with says how it is written
    let start = if s.starts_with('\u{FEFF}') { 3 } else { 0 };
    let mut out: Option<String> = None;
    let mut done = 0;
    let mut at = start;
    for line in s[start..].split_inclusive('\n') {
        let chars: Vec<char> = if line.is_ascii() { vec![] } else { line.chars().collect() };
        let gone = hidden(&chars, counts);
        if !gone.is_empty() {
            let o = out.get_or_insert_with(|| String::with_capacity(s.len()));
            o.push_str(&s[done..at]);
            let mut gone = gone.into_iter().peekable();
            for (i, c) in chars.iter().enumerate() {
                if gone.next_if_eq(&i).is_none() {
                    o.push(*c);
                }
            }
            done = at + line.len();
        }
        at += line.len();
    }
    out.map(|mut o| {
        o.push_str(&s[done..]);
        o
    })
}

/// Whether it starts with UTF-16's mark, and then whether the lower byte comes first.
fn wide(d: &[u8]) -> Option<bool> {
    match d {
        [0xFF, 0xFE, ..] => Some(true),
        [0xFE, 0xFF, ..] => Some(false),
        _ => None,
    }
}

fn unit(b: &[u8], little: bool) -> u16 {
    let b = [b[0], b[1]];
    if little {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

/// A plain text file: UTF-8, or UTF-16 that starts with its mark. It comes back the way it was written.
pub fn plain(d: &[u8], r: &mut Removed) -> Result<Vec<u8>, String> {
    let mut counts = Counts::default();
    let out = if let Some(little) = wide(d) {
        let units: Vec<u16> = d.chunks_exact(2).map(|b| unit(b, little)).collect();
        let s = String::from_utf16(&units).ok().filter(|_| d.len() % 2 == 0).ok_or("part of it is not text, so it is not changed")?;
        let bytes = |u: u16| if little { u.to_le_bytes() } else { u.to_be_bytes() };
        clean_text(&s, &mut counts).map(|s| s.encode_utf16().flat_map(bytes).collect())
    } else {
        let s = std::str::from_utf8(d).map_err(|_| "part of it is not UTF-8 text, so it is not changed")?;
        clean_text(s, &mut counts).map(String::into_bytes)
    };
    counts.say(r);
    Ok(out.unwrap_or_else(|| d.to_vec()))
}

/// Whether a file that starts so is plain text. Not RTF, PostScript and SVG: they are text inside, but say who made them in
/// places this does not clean.
pub fn is_plain(head: &[u8]) -> bool {
    let s = match wide(head) {
        Some(little) => {
            // (the last character may be cut in two)
            let chars: Vec<_> = char::decode_utf16(head.chunks_exact(2).map(|b| unit(b, little))).collect();
            let whole = chars.len().saturating_sub(1);
            if chars[..whole].iter().any(|c| c.is_err()) {
                return false;
            }
            chars.into_iter().flatten().collect::<String>()
        }
        None => match std::str::from_utf8(head) {
            Ok(s) => s.to_string(),
            Err(e) if e.error_len().is_none() => String::from_utf8_lossy(&head[..e.valid_up_to()]).into_owned(),
            Err(_) => return false,
        },
    };
    let odd = |c: char| c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\u{c}' | '\u{1b}' | '\u{85}');
    let t = s.trim_start_matches('\u{FEFF}').trim_start();
    !s.is_empty() && !s.contains(odd) && !t.starts_with("{\\rtf") && !t.starts_with("%!PS") && !s.contains("<svg")
}

/// Where the text of a document is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Xml {
    /// Word, Excel and PowerPoint: only in their text elements. Formulas and field codes name other parts of the file, and
    /// an equation (`m:t`) uses invisible operators.
    Office,
    /// OpenDocument: whatever stands between two tags.
    OpenDocument,
}

/// The text of a document's part without them, whole paragraphs at a time (one word can be spread over several elements).
/// Names, attributes and everything else stay as they are. None when nothing was taken out.
pub fn clean_xml(x: &[u8], kind: Xml, counts: &mut Counts) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(x).ok()?;
    if s.is_ascii() && !s.contains("&#") {
        return None;
    }
    // a paragraph's characters, and where each is written
    let mut chars: Vec<char> = vec![];
    let mut spans: Vec<(usize, usize)> = vec![];
    let mut cuts: Vec<(usize, usize)> = vec![];
    let mut paragraph = |chars: &mut Vec<char>, spans: &mut Vec<(usize, usize)>| {
        cuts.extend(hidden(chars, counts).into_iter().map(|i| spans[i]));
        chars.clear();
        spans.clear();
    };
    let mut i = s.find('<')?;
    let mut text = false;
    while i < s.len() {
        let rest = &s[i..];
        if rest.starts_with('<') {
            let end = |what: &str| rest.find(what).map_or(s.len(), |e| i + e + what.len());
            if rest.starts_with("<!--") {
                i = end("-->");
                continue;
            }
            if rest.starts_with("<![CDATA[") {
                i = end("]]>");
                continue;
            }
            let e = end(">");
            let tag = &s[i + 1..e.saturating_sub(1).max(i + 1)];
            let name = tag.trim_start_matches('/').split([' ', '/', '\t', '\r', '\n']).next().unwrap_or("");
            let opens = !tag.starts_with('/') && !tag.ends_with('/');
            text = match kind {
                Xml::Office => opens && matches!(name, "w:t" | "w:delText" | "a:t" | "t"),
                Xml::OpenDocument => true,
            };
            match name {
                "w:p" | "a:p" | "si" | "is" | "text:p" | "text:h" => paragraph(&mut chars, &mut spans),
                // a gap one can see
                "w:tab" | "w:br" | "w:cr" | "a:br" | "text:tab" | "text:line-break" | "text:s" => {
                    chars.push(' ');
                    spans.push((e, e));
                }
                _ => {}
            }
            i = e;
            continue;
        }
        let e = rest.find('<').map_or(s.len(), |e| i + e);
        while text && i < e {
            let c = s[i..e].chars().next().expect("not at the end");
            // "&#x200B;" is the same character
            let (c, n) = if c == '&' { reference(&s[i..e]) } else { (c, c.len_utf8()) };
            chars.push(c);
            spans.push((i, i + n));
            i += n;
        }
        i = e;
    }
    paragraph(&mut chars, &mut spans);
    if cuts.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(x.len());
    let mut at = 0;
    for (a, b) in cuts {
        out.extend_from_slice(&x[at..a]);
        at = b;
    }
    out.extend_from_slice(&x[at..]);
    Some(out)
}

/// The character that a reference at the start of `s` stands for, and how long it is; another entity counts as "&".
fn reference(s: &str) -> (char, usize) {
    let Some(end) = s.as_bytes().iter().take(12).position(|&b| b == b';') else { return ('&', 1) };
    let number = s[1..end].strip_prefix('#').and_then(|n| match n.strip_prefix(['x', 'X']) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => n.parse().ok(),
    });
    (number.and_then(char::from_u32).unwrap_or('&'), end + 1)
}
