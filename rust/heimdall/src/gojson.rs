//! JSON read and written the way Go's encoding/json does, for every file that comes from outside (Sarina's sessions,
//! Limbo's events, the config) and for the alerts Heimdall writes.
//!
//! Why not serde_json for these: Go is lenient where a strict reader would let an attacker hide. A string with a lone UTF-16
//! surrogate (`"\ud800"`) or a stray byte that is not UTF-8 is read by Go with U+FFFD in its place; serde_json refuses the
//! whole document, so a session file planted with one such escape would never be inspected at all. Go also matches an
//! object's keys to a struct's fields without regard to case, keeps the last of duplicate keys, and ignores unknown ones.
//! This reader does all of that, and the writer escapes as Go does (`<`, `>`, `&`, U+2028 and U+2029 as `\u` escapes), so
//! the alert log reads the same byte for byte. The fuzz target `json` checks it against serde_json on valid documents.

use crate::gotext;
use std::borrow::Cow;
use std::fmt;

/// A JSON value. Numbers keep their text, so each reader can apply Go's rule for its own type (an int refuses "1.0").
///
/// A document may nest 10,000 levels deep (Go's limit), so its tree is read, dropped and copied without going a call deeper
/// per level: each keeps the arrays and objects it is inside in a list of its own (HEI-90). Recursing, the reader needed
/// 3.6 MiB of stack for that in the release build, Rust's own clone up to 2 MiB and its drop 0.75 MiB (several times that
/// in a debug build), where std's threads have 2 MiB. Writing a tree and `==` still recurse: no tree from outside is
/// compared, and only a command writes one (Limbo's error to `immunity`, on its main thread's 8 MiB).
#[derive(Debug, Default, PartialEq)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Value>),
    /// Members in document order, duplicates kept (a struct reader applies them in order, so the last one wins).
    Object(Vec<(String, Value)>),
}

/// An array or object with something in it.
fn nests(v: &Value) -> bool {
    match v {
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => !members.is_empty(),
        _ => false,
    }
}

impl Drop for Value {
    /// The arrays and objects inside are taken out into a list and emptied there one by one, so none is dropped inside
    /// another; one that holds only plain values is dropped as it is.
    fn drop(&mut self) {
        let mut rest = match self {
            Value::Array(items) if items.iter().any(nests) => std::mem::take(items),
            Value::Object(members) if members.iter().any(|(_, v)| nests(v)) => members.drain(..).map(|(_, v)| v).collect(),
            _ => return,
        };
        while let Some(mut v) = rest.pop() {
            match &mut v {
                Value::Array(items) if items.iter().any(nests) => rest.append(items),
                Value::Object(members) if members.iter().any(|(_, v)| nests(v)) => rest.extend(members.drain(..).map(|(_, v)| v)),
                _ => {}
            }
        }
    }
}

impl Clone for Value {
    /// Copied array by array and object by object from a list of those still being copied.
    fn clone(&self) -> Value {
        // the arrays and objects being copied, innermost last: what is left of each, and its copy so far
        enum Open<'v> {
            Array(std::slice::Iter<'v, Value>, Vec<Value>),
            Object(std::slice::Iter<'v, (String, Value)>, Vec<(String, Value)>),
        }
        let mut open: Vec<Open<'_>> = Vec::new();
        let mut at = self;
        loop {
            // the value to copy next: a plain one is copied, an array or object opened
            let mut made = match at {
                Value::Array(items) => {
                    open.push(Open::Array(items.iter(), Vec::with_capacity(items.len())));
                    None
                }
                Value::Object(members) => {
                    open.push(Open::Object(members.iter(), Vec::with_capacity(members.len())));
                    None
                }
                Value::Null => Some(Value::Null),
                Value::Bool(b) => Some(Value::Bool(*b)),
                Value::Number(n) => Some(Value::Number(n.clone())),
                Value::String(s) => Some(Value::String(s.clone())),
            };
            // a copy made goes into the innermost open one; its next value is copied, or, with none left, it is made
            loop {
                let Some(top) = open.last_mut() else { return made.expect("the copy of the whole") };
                match top {
                    Open::Array(left, out) => {
                        out.extend(made.take());
                        if let Some(v) = left.next() {
                            at = v;
                            break;
                        }
                    }
                    Open::Object(left, out) => {
                        if let Some(v) = made.take() {
                            out.last_mut().expect("a member begun").1 = v;
                        }
                        if let Some((k, v)) = left.next() {
                            out.push((k.clone(), Value::Null));
                            at = v;
                            break;
                        }
                    }
                }
                made = match open.pop() {
                    Some(Open::Array(_, out)) => Some(Value::Array(out)),
                    Some(Open::Object(_, out)) => Some(Value::Object(out)),
                    None => None,
                };
            }
        }
    }
}

/// Why a document did not read.
#[derive(Clone, Debug, PartialEq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error(msg.into()))
}

/// Go's nesting limit (encoding/json's scanner refuses deeper documents).
const MAX_DEPTH: usize = 10_000;

/// Reads one JSON document (surrounding white space allowed, nothing else after it), as Go's `json.Unmarshal` does.
pub fn parse(b: &[u8]) -> Result<Value, Error> {
    whole(b, Parser::value)
}

/// Checks that `b` is one JSON document, with [`parse`]'s error when it is not, and builds nothing: Go's `checkValid`, which
/// `json.Unmarshal` runs over the whole input before it fills anything.
pub fn validate(b: &[u8]) -> Result<(), Error> {
    whole(b, Parser::skip_value)
}

/// One value read by `read` from the whole of `b`, with Go's errors for a document cut short or followed by more.
fn whole<'a, R>(b: &'a [u8], read: impl FnOnce(&mut Parser<'a>) -> Result<R, Error>) -> Result<R, Error> {
    let mut p = Parser::new(b);
    p.ws();
    // a document cut short is Go's "unexpected end of JSON input", whatever was being read
    let v = read(&mut p).map_err(|e| if p.i >= b.len() { Error("unexpected end of JSON input".into()) } else { e })?;
    p.ws();
    if p.i != b.len() {
        return err(format!("invalid character {} after top-level value", p.describe()));
    }
    Ok(v)
}

/// Reads the first JSON value of `b` and ignores what follows, as Go's `json.Decoder.Decode` does for one value.
pub fn parse_first(b: &[u8]) -> Result<Value, Error> {
    let mut p = Parser::new(b);
    p.ws();
    // the decoder reads a stream: one cut short is Go's io.ErrUnexpectedEOF (an empty one io.EOF)
    p.value().map_err(|e| match p.i >= b.len() {
        true if b.iter().all(u8::is_ascii_whitespace) => Error("EOF".into()),
        true => Error("unexpected EOF".into()),
        false => e,
    })
}

/// Where the bytes of a string go while it is read: kept for a value being built, dropped for one only checked or skipped.
trait Sink {
    fn put(&mut self, b: &[u8]);
}

impl Sink for Vec<u8> {
    fn put(&mut self, b: &[u8]) {
        self.extend_from_slice(b);
    }
}

struct Discard;

impl Sink for Discard {
    fn put(&mut self, _: &[u8]) {}
}

/// The reader of one document: [`parse`] builds a tree with it, [`validate`] only checks, and [`unmarshal`] reads the values
/// straight into their targets ([`FromGo::read_from`]).
pub struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Parser { b, i: 0, depth: 0 }
    }

    fn ws(&mut self) {
        while let Some(&c) = self.b.get(self.i) {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn describe(&self) -> String {
        match self.b.get(self.i) {
            None => "end of input".into(),
            Some(&c) if c.is_ascii_graphic() => format!("'{}'", c as char),
            Some(&c) => format!("byte 0x{c:02x}"),
        }
    }

    /// Reads one value into a tree, with the steps of [`Parser::skip_value`] (so the same errors) and, like it, keeping the
    /// arrays and objects it is inside in a list instead of recursing: a value 10,000 levels deep (Go's limit) needed 3.6 MiB
    /// of stack when it recursed, more than the API's thread has (HEI-90).
    fn value(&mut self) -> Result<Value, Error> {
        // the arrays and objects around the value being read, innermost last, with what each holds so far (an object also
        // the key of the member being read)
        enum Open {
            Array(Vec<Value>),
            Object(Vec<(String, Value)>, String),
        }
        let mut open: Vec<Open> = Vec::new();
        loop {
            // a value starts here
            let mut v = match self.b.get(self.i) {
                Some(b'{') => {
                    if self.begin()? {
                        let k = self.member_key(Self::key)?.into_owned();
                        open.push(Open::Object(Vec::new(), k));
                        continue;
                    }
                    Value::Object(Vec::new())
                }
                Some(b'[') => {
                    if self.begin()? {
                        open.push(Open::Array(Vec::new()));
                        continue;
                    }
                    Value::Array(Vec::new())
                }
                Some(b'"') => Value::String(self.string()?),
                Some(b't') => self.word("true", Value::Bool(true))?,
                Some(b'f') => self.word("false", Value::Bool(false))?,
                Some(b'n') => self.word("null", Value::Null)?,
                Some(b'-' | b'0'..=b'9') => Value::Number(self.number()?.into_owned()),
                None => return err("unexpected end of JSON input"),
                Some(_) => return err(format!("invalid character {} looking for beginning of value", self.describe())),
            };
            // after a value: into the array or object around it, then the next one there, or the end of it (a value for the
            // one around that)
            loop {
                let Some(mut around) = open.pop() else { return Ok(v) };
                let object = match &mut around {
                    Open::Array(items) => {
                        items.push(v);
                        false
                    }
                    Open::Object(members, k) => {
                        members.push((std::mem::take(k), v));
                        true
                    }
                };
                if self.next_item(object)? {
                    if let Open::Object(_, k) = &mut around {
                        *k = self.member_key(Self::key)?.into_owned();
                    }
                    open.push(around);
                    break;
                }
                v = match around {
                    Open::Array(items) => Value::Array(items),
                    Open::Object(members, _) => Value::Object(members),
                };
            }
        }
    }

    /// Reads past one value, checked exactly as [`Parser::value`] checks it (the same steps, so the same errors), building
    /// nothing. It keeps the open arrays and objects in a list instead of recursing: a value 10,000 levels deep (Go's limit)
    /// needs no stack.
    fn skip_value(&mut self) -> Result<(), Error> {
        // the arrays and objects around the value being read, innermost last: true for an object
        let mut open: Vec<bool> = Vec::new();
        loop {
            // a value starts here
            match self.b.get(self.i) {
                Some(&c @ (b'{' | b'[')) => {
                    if self.begin()? {
                        open.push(c == b'{');
                        if c == b'{' {
                            self.member_key(|p| p.scan_string(&mut Discard))?;
                        }
                        continue;
                    }
                }
                Some(b'"') => {
                    self.scan_string(&mut Discard)?;
                }
                Some(b't') => self.word("true", ())?,
                Some(b'f') => self.word("false", ())?,
                Some(b'n') => self.word("null", ())?,
                Some(b'-' | b'0'..=b'9') => {
                    self.number()?;
                }
                None => return err("unexpected end of JSON input"),
                Some(_) => return err(format!("invalid character {} looking for beginning of value", self.describe())),
            }
            // after a value: the next one in the array or object around it, or the end of it and of those it ends
            loop {
                let Some(&object) = open.last() else { return Ok(()) };
                if self.next_item(object)? {
                    if object {
                        self.member_key(|p| p.scan_string(&mut Discard))?;
                    }
                    break;
                }
                open.pop();
            }
        }
    }

    /// Enters the array or object whose `[` or `{` is here: true when an element or member follows (for an object, its key
    /// is next), false when it is empty and closed again.
    fn begin(&mut self) -> Result<bool, Error> {
        let close = if self.b[self.i] == b'{' { b'}' } else { b']' };
        self.enter()?;
        self.i += 1;
        self.ws();
        if self.b.get(self.i) == Some(&close) {
            self.i += 1;
            self.depth -= 1;
            return Ok(false);
        }
        Ok(true)
    }

    /// After an element of an array or a member's value in an object: true when another follows (in an object, its key is
    /// next), false when the array or object ends here and is closed.
    fn next_item(&mut self, object: bool) -> Result<bool, Error> {
        self.ws();
        match self.b.get(self.i) {
            Some(b',') => {
                self.i += 1;
                self.ws();
                return Ok(true);
            }
            Some(b'}') if object => {}
            Some(b']') if !object => {}
            _ if object => return err(format!("invalid character {} after object key:value pair", self.describe())),
            _ => return err(format!("invalid character {} after array element", self.describe())),
        }
        self.i += 1;
        self.depth -= 1;
        Ok(false)
    }

    /// An object member's key, read by `key`, and the colon after it: the member's value is next.
    fn member_key<K>(&mut self, key: impl FnOnce(&mut Self) -> Result<K, Error>) -> Result<K, Error> {
        if self.b.get(self.i) != Some(&b'"') {
            return err(format!("invalid character {} looking for beginning of object key string", self.describe()));
        }
        let k = key(self)?;
        self.ws();
        if self.b.get(self.i) != Some(&b':') {
            return err(format!("invalid character {} after object key", self.describe()));
        }
        self.i += 1;
        self.ws();
        Ok(k)
    }

    fn word<T>(&mut self, w: &str, v: T) -> Result<T, Error> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            return Ok(v);
        }
        // Go's scanner: the first byte that differs, or the end
        for (k, want) in w.bytes().enumerate().skip(1) {
            match self.b.get(self.i + k) {
                None => return self.cut_short(),
                Some(&c) if c != want => {
                    self.i += k;
                    return err(format!("invalid character {} in literal {w} (expecting '{}')", self.describe(), want as char));
                }
                _ => {}
            }
        }
        err(format!("invalid literal near offset {}", self.i))
    }

    /// A literal or an escape cut short by the end of the input: all of it was read, so the reader that asked for more (Go's
    /// decoder asks its stream) can tell it from a byte that is wrong.
    fn cut_short<T>(&mut self) -> Result<T, Error> {
        self.i = self.b.len();
        err("unexpected end of JSON input")
    }

    fn enter(&mut self) -> Result<(), Error> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return err("exceeded max depth");
        }
        Ok(())
    }

    /// The object whose `{` is here: `member` is given each key in document order and reads that member's value.
    fn object_walk(&mut self, mut member: impl FnMut(&mut Self, Cow<'a, str>) -> Result<(), Error>) -> Result<(), Error> {
        let mut more = self.begin()?;
        while more {
            let k = self.member_key(Self::key)?;
            member(self, k)?;
            more = self.next_item(true)?;
        }
        Ok(())
    }

    /// The array whose `[` is here: `item` reads each element in turn.
    fn array_walk(&mut self, mut item: impl FnMut(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        let mut more = self.begin()?;
        while more {
            item(self)?;
            more = self.next_item(false)?;
        }
        Ok(())
    }

    /// The number here, as its text.
    fn number(&mut self) -> Result<Cow<'a, str>, Error> {
        let start = self.i;
        let b = self.b;
        let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
        if b[self.i] == b'-' {
            self.i += 1;
        }
        match b.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while digit(self.i) {
                    self.i += 1;
                }
            }
            _ => return err(format!("invalid character {} in numeric literal", self.describe())),
        }
        if b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if !digit(self.i) {
                return err(format!("invalid character {} after decimal point in numeric literal", self.describe()));
            }
            while digit(self.i) {
                self.i += 1;
            }
        }
        if matches!(b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !digit(self.i) {
                return err(format!("invalid character {} in exponent of numeric literal", self.describe()));
            }
            while digit(self.i) {
                self.i += 1;
            }
        }
        // ASCII by construction
        Ok(String::from_utf8_lossy(&b[start..self.i]))
    }

    /// Four hex digits after `\u` at `at`, as Go's getu4 (-1: not an escape).
    fn u4(&self, at: usize) -> Option<u32> {
        let h = self.b.get(at..at + 6)?;
        if h[0] != b'\\' || h[1] != b'u' {
            return None;
        }
        let mut v = 0u32;
        for &c in &h[2..] {
            v = v * 16 + (c as char).to_digit(16)?;
        }
        Some(v)
    }

    /// Reads the string whose opening quote is here, its bytes to `out` with the escapes resolved; true when it had none.
    fn scan_string(&mut self, out: &mut impl Sink) -> Result<bool, Error> {
        self.i += 1; // the opening quote
        let b = self.b;
        let mut plain = true;
        loop {
            // copy the plain run in one go
            let run = self.i;
            while let Some(&c) = b.get(self.i) {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.put(&b[run..self.i]);
            match b.get(self.i) {
                None => return err("unexpected end of JSON input"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(plain);
                }
                Some(&c) if c < 0x20 => return err(format!("invalid character byte 0x{c:02x} in string literal")),
                Some(_) => {
                    // a backslash
                    plain = false;
                    let esc = match b.get(self.i + 1) {
                        None => return self.cut_short(),
                        Some(&e) => e,
                    };
                    let simple = match esc {
                        b'"' => Some(b'"'),
                        b'\\' => Some(b'\\'),
                        b'/' => Some(b'/'),
                        b'b' => Some(8),
                        b'f' => Some(12),
                        b'n' => Some(b'\n'),
                        b'r' => Some(b'\r'),
                        b't' => Some(b'\t'),
                        b'u' => None,
                        _ => return err(format!("invalid character '{}' in string escape code", esc as char)),
                    };
                    if let Some(c) = simple {
                        out.put(&[c]);
                        self.i += 2;
                        continue;
                    }
                    let Some(r) = self.u4(self.i) else {
                        if b.len() < self.i + 6 && b[self.i + 2..].iter().all(u8::is_ascii_hexdigit) {
                            return self.cut_short();
                        }
                        return err("invalid character in \\u hexadecimal character escape");
                    };
                    self.i += 6;
                    let mut ch = char::from_u32(r);
                    if (0xD800..0xE000).contains(&r) {
                        // a pair only when a high surrogate is followed by a low one; anything else is U+FFFD (Go)
                        ch = None;
                        if r < 0xDC00 {
                            if let Some(r2) = self.u4(self.i) {
                                if (0xDC00..0xE000).contains(&r2) {
                                    ch = char::from_u32(0x10000 + ((r - 0xD800) << 10) + (r2 - 0xDC00));
                                    self.i += 6;
                                }
                            }
                        }
                    }
                    let mut buf = [0u8; 4];
                    out.put(ch.unwrap_or('\u{FFFD}').encode_utf8(&mut buf).as_bytes());
                }
            }
        }
    }

    /// The string here. Stray bytes become U+FFFD one by one, as Go's decoder writes them.
    fn string(&mut self) -> Result<String, Error> {
        let mut out = Vec::new();
        self.scan_string(&mut out)?;
        Ok(gotext::lossy_owned(out))
    }

    /// An object's key, the same text as [`Parser::string`]'s, borrowed from the document when it has no escape (a struct
    /// reader only compares it, so most keys cost nothing).
    fn key(&mut self) -> Result<Cow<'a, str>, Error> {
        let start = self.i;
        if self.scan_string(&mut Discard)? {
            let raw = &self.b[start + 1..self.i - 1];
            return Ok(match std::str::from_utf8(raw) {
                Ok(s) => Cow::Borrowed(s),
                Err(_) => Cow::Owned(gotext::lossy(raw)),
            });
        }
        self.i = start;
        self.string().map(Cow::Owned)
    }

    /// Go's type error for the value here, which is read past: worded as [`mismatch`] words it for the same value in a tree.
    fn mismatch_here<T>(&mut self, ty: &str, field: &str) -> Result<T, Error> {
        let what = match self.peek() {
            Some(b'-' | b'0'..=b'9') => format!("number {}", self.number()?),
            _ => {
                let k = self.kind_here();
                self.skip_value()?;
                k.to_string()
            }
        };
        Err(type_error(&what, ty, field))
    }

    /// The kind of the value here ([`kind`] of its tree).
    fn kind_here(&self) -> &'static str {
        match self.peek() {
            Some(b'{') => "object",
            Some(b'[') => "array",
            Some(b'"') => "string",
            Some(b't' | b'f') => "bool",
            Some(b'n') => "null",
            _ => "number",
        }
    }
}

// ---- reading a value into Go-typed fields ----

/// Go's field-name match for keys of a struct: the key equals the field name, ignoring case (ASCII letters, plus the long s
/// and the Kelvin sign, which Go folds to s and k).
pub fn key_matches(key: &str, field: &str) -> bool {
    if key == field {
        return true;
    }
    let mut k = key.chars().map(|c| match c {
        '\u{17F}' => 's',
        '\u{212A}' => 'k',
        c => c.to_ascii_lowercase(),
    });
    let mut f = field.chars();
    loop {
        match (k.next(), f.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if a == b.to_ascii_lowercase() => {}
            _ => return false,
        }
    }
}

/// An object's members for a struct of the given field names: (field index, value) in document order, each member matched as
/// Go matches it (an exact name first, else a case-insensitive one). `None` for null (Go leaves the struct as it is).
pub fn struct_members<'v>(v: &'v Value, fields: &[&str], what: &str) -> Result<Option<Vec<(usize, &'v Value)>>, Error> {
    let members = match v {
        Value::Null => return Ok(None),
        Value::Object(m) => m,
        other => return err(format!("json: cannot unmarshal {} into Go value of type {what}", kind(other))),
    };
    let mut out = Vec::new();
    for (k, val) in members {
        let idx = fields.iter().position(|f| f == k).or_else(|| fields.iter().position(|f| key_matches(k, f)));
        if let Some(i) = idx {
            out.push((i, val));
        }
    }
    Ok(Some(out))
}

pub fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn type_error(what: &str, ty: &str, field: &str) -> Error {
    Error(format!("json: cannot unmarshal {what} into Go struct field {field} of type {ty}"))
}

fn mismatch<T>(v: &Value, ty: &str, field: &str) -> Result<T, Error> {
    let what = match v {
        Value::Number(n) => format!("number {n}"),
        other => kind(other).to_string(),
    };
    Err(type_error(&what, ty, field))
}

/// A Go-typed target: how one JSON value is read into it. Null leaves the target as it was (Go), except for slices and maps,
/// which Go sets to nil.
pub trait FromGo: Sized {
    /// Reads the value from its tree.
    fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error>;

    /// Reads the value at `p` straight from the document, exactly as [`FromGo::read_into`] reads the same value from its tree.
    /// The document was checked first ([`validate`]), so no syntax error can come up here; the value is always read to its
    /// end, a type error included. A type without a reader of its own reads the value's tree.
    fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
        let v = p.value()?;
        self.read_into(&v, field)
    }
}

impl FromGo for String {
    fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error> {
        match v {
            Value::Null => Ok(()),
            Value::String(s) => {
                *self = s.clone();
                Ok(())
            }
            other => mismatch(other, "string", field),
        }
    }

    fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
        match p.peek() {
            Some(b'n') => p.skip_value(),
            Some(b'"') => {
                *self = p.string()?;
                Ok(())
            }
            _ => p.mismatch_here("string", field),
        }
    }
}

impl FromGo for bool {
    fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error> {
        match v {
            Value::Null => Ok(()),
            Value::Bool(b) => {
                *self = *b;
                Ok(())
            }
            other => mismatch(other, "bool", field),
        }
    }

    fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
        match p.peek() {
            Some(b'n') => p.skip_value(),
            Some(c @ (b't' | b'f')) => {
                *self = c == b't';
                p.skip_value()
            }
            _ => p.mismatch_here("bool", field),
        }
    }
}

macro_rules! go_int {
    ($t:ty, $name:expr) => {
        impl FromGo for $t {
            fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error> {
                match v {
                    Value::Null => Ok(()),
                    Value::Number(n) => match n.parse::<$t>() {
                        Ok(x) => {
                            *self = x;
                            Ok(())
                        }
                        Err(_) => mismatch(v, $name, field),
                    },
                    other => mismatch(other, $name, field),
                }
            }

            fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
                match p.peek() {
                    Some(b'n') => p.skip_value(),
                    Some(b'-' | b'0'..=b'9') => {
                        let n = p.number()?;
                        match n.parse::<$t>() {
                            Ok(x) => {
                                *self = x;
                                Ok(())
                            }
                            Err(_) => Err(type_error(&format!("number {n}"), $name, field)),
                        }
                    }
                    _ => p.mismatch_here($name, field),
                }
            }
        }
    };
}
go_int!(i64, "int");
go_int!(i32, "int32");
go_int!(u64, "uint64");
go_int!(u32, "uint32");

impl FromGo for f64 {
    fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error> {
        match v {
            Value::Null => Ok(()),
            Value::Number(n) => match n.parse::<f64>() {
                Ok(x) if x.is_finite() => {
                    *self = x;
                    Ok(())
                }
                _ => mismatch(v, "float64", field),
            },
            other => mismatch(other, "float64", field),
        }
    }

    fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
        match p.peek() {
            Some(b'n') => p.skip_value(),
            Some(b'-' | b'0'..=b'9') => {
                let n = p.number()?;
                match n.parse::<f64>() {
                    Ok(x) if x.is_finite() => {
                        *self = x;
                        Ok(())
                    }
                    _ => Err(type_error(&format!("number {n}"), "float64", field)),
                }
            }
            _ => p.mismatch_here("float64", field),
        }
    }
}

impl<T: FromGo + Default> FromGo for Vec<T> {
    fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error> {
        match v {
            Value::Null => {
                self.clear();
                Ok(())
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                let mut first: Option<Error> = None;
                for it in items {
                    let mut x = T::default();
                    if let Err(e) = x.read_into(it, field) {
                        first.get_or_insert(e);
                    }
                    out.push(x);
                }
                *self = out;
                first.map_or(Ok(()), Err)
            }
            other => mismatch(other, "slice", field),
        }
    }

    fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
        match p.peek() {
            Some(b'n') => {
                self.clear();
                p.skip_value()
            }
            Some(b'[') => {
                let mut out = Vec::new();
                let mut first: Option<Error> = None;
                p.array_walk(|p| {
                    let mut x = T::default();
                    if let Err(e) = x.read_from(p, field) {
                        first.get_or_insert(e);
                    }
                    out.push(x);
                    Ok(())
                })?;
                *self = out;
                first.map_or(Ok(()), Err)
            }
            _ => p.mismatch_here("slice", field),
        }
    }
}

/// A slice where nil and empty differ when written back (`null` and `[]`): None is nil.
impl<T: FromGo + Default> FromGo for Option<Vec<T>> {
    fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error> {
        if matches!(v, Value::Null) {
            *self = None;
            return Ok(());
        }
        let mut x = self.take().unwrap_or_default();
        let r = x.read_into(v, field);
        if matches!(v, Value::Array(_)) {
            *self = Some(x);
        }
        r
    }

    fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
        let array = match p.peek() {
            Some(b'n') => {
                *self = None;
                return p.skip_value();
            }
            c => c == Some(b'['),
        };
        let mut x = self.take().unwrap_or_default();
        let r = x.read_from(p, field);
        if array {
            *self = Some(x);
        }
        r
    }
}

impl<T: FromGo + Default> FromGo for std::collections::BTreeMap<String, T> {
    fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error> {
        match v {
            Value::Null => {
                self.clear();
                Ok(())
            }
            Value::Object(members) => {
                // Go keeps an existing map and adds to it
                let mut first: Option<Error> = None;
                for (k, it) in members {
                    let mut x = T::default();
                    if let Err(e) = x.read_into(it, field) {
                        first.get_or_insert(e);
                        continue;
                    }
                    self.insert(k.clone(), x);
                }
                first.map_or(Ok(()), Err)
            }
            other => mismatch(other, "map", field),
        }
    }

    fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
        match p.peek() {
            Some(b'n') => {
                self.clear();
                p.skip_value()
            }
            Some(b'{') => {
                let mut first: Option<Error> = None;
                p.object_walk(|p, k| {
                    let mut x = T::default();
                    match x.read_from(p, field) {
                        Err(e) => {
                            first.get_or_insert(e);
                        }
                        Ok(()) => {
                            self.insert(k.into_owned(), x);
                        }
                    }
                    Ok(())
                })?;
                first.map_or(Ok(()), Err)
            }
            _ => p.mismatch_here("map", field),
        }
    }
}

impl FromGo for crate::gotime::Time {
    fn read_into(&mut self, v: &Value, field: &str) -> Result<(), Error> {
        match v {
            Value::Null => Ok(()),
            Value::String(s) => match crate::gotime::Time::parse_rfc3339(s) {
                Some(t) => {
                    *self = t;
                    Ok(())
                }
                None => err(format!("parsing time {} as RFC 3339: cannot parse (field {field})", gotext::quote(s))),
            },
            other => mismatch(other, "time.Time", field),
        }
    }

    fn read_from(&mut self, p: &mut Parser<'_>, field: &str) -> Result<(), Error> {
        match p.peek() {
            Some(b'"') => {
                let s = p.string()?;
                self.read_into(&Value::String(s), field)
            }
            Some(b'n') => p.skip_value(),
            _ => p.mismatch_here("time.Time", field),
        }
    }
}

impl FromGo for Value {
    fn read_into(&mut self, v: &Value, _field: &str) -> Result<(), Error> {
        *self = v.clone();
        Ok(())
    }

    fn read_from(&mut self, p: &mut Parser<'_>, _field: &str) -> Result<(), Error> {
        *self = p.value()?;
        Ok(())
    }
}

/// [`go_struct!`]'s reader of the document: the object here, each member matched to a field as [`struct_members`] matches
/// it and read by `field` (given the field's index), the others read past; null leaves the struct as it is. The first type
/// error is returned after every member was read.
pub fn read_struct(
    p: &mut Parser<'_>,
    fields: &[&str],
    what: &str,
    mut field: impl FnMut(usize, &mut Parser<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    match p.peek() {
        Some(b'n') => return p.skip_value(),
        Some(b'{') => {}
        _ => {
            let k = p.kind_here();
            p.skip_value()?;
            return err(format!("json: cannot unmarshal {k} into Go value of type {what}"));
        }
    }
    let mut first: Option<Error> = None;
    p.object_walk(|p, k| match fields.iter().position(|f| *f == k).or_else(|| fields.iter().position(|f| key_matches(&k, f))) {
        Some(i) => {
            if let Err(e) = field(i, p) {
                first.get_or_insert(e);
            }
            Ok(())
        }
        None => p.skip_value(),
    })?;
    first.map_or(Ok(()), Err)
}

/// Declares how a struct reads from JSON the way Go's `json.Unmarshal` would: each listed field by its JSON name. Every
/// member is applied in document order and the first type error is returned after all of them were tried, as in Go.
#[macro_export]
macro_rules! go_struct {
    ($ty:ty { $($field:ident : $name:literal),* $(,)? }) => {
        impl $crate::gojson::FromGo for $ty {
            fn read_into(&mut self, v: &$crate::gojson::Value, _field: &str) -> Result<(), $crate::gojson::Error> {
                const NAMES: &[&str] = &[$($name),*];
                let Some(members) = $crate::gojson::struct_members(v, NAMES, stringify!($ty))? else { return Ok(()) };
                let mut first: Option<$crate::gojson::Error> = None;
                for (i, val) in members {
                    let mut k = 0usize;
                    $(
                        if i == k {
                            if let Err(e) = $crate::gojson::FromGo::read_into(&mut self.$field, val, $name) {
                                first.get_or_insert(e);
                            }
                        }
                        k += 1;
                    )*
                    let _ = k;
                }
                first.map_or(Ok(()), Err)
            }

            fn read_from(&mut self, p: &mut $crate::gojson::Parser<'_>, _field: &str) -> Result<(), $crate::gojson::Error> {
                const NAMES: &[&str] = &[$($name),*];
                $crate::gojson::read_struct(p, NAMES, stringify!($ty), |i, p| {
                    let mut k = 0usize;
                    $(
                        if i == k {
                            return $crate::gojson::FromGo::read_from(&mut self.$field, p, $name);
                        }
                        k += 1;
                    )*
                    let _ = k;
                    Ok(())
                })
            }
        }
    };
}

/// Reads a document into a Go-typed value starting from `init` (Go's Unmarshal into a prepared struct): the whole document
/// checked first, as Go does, then read straight into `init`. No tree of the document is made: the tree of the kernel CVE
/// list was 7.7 times the file and made the daemon's peak at start higher than Go's (HEI-58, rust/README.md).
pub fn unmarshal<T: FromGo>(b: &[u8], mut init: T) -> Result<T, Error> {
    validate(b)?;
    let mut p = Parser::new(b);
    p.ws();
    init.read_from(&mut p, "")?;
    Ok(init)
}

/// Go's `json.Decoder.Decode` into `init` of a stream that holds `b` and then ends, or then fails with the error `cut` (as
/// `http.MaxBytesReader` does past its limit): the first value is checked, then read straight into `init`, no tree made,
/// and what follows it is not read. A value that needs more than `b` gets the stream's answer: one cut short, and a number
/// running to the end (Go's decoder sees a number end only at the byte after it), are `cut`, or Go's "unexpected EOF"
/// ("EOF" when `b` is only white space). So a body past the limit that is too deep within it is "exceeded max depth", as Go
/// answers, not "too large" (HEI-90).
pub fn decode<T: FromGo>(b: &[u8], cut: Option<&str>, mut init: T) -> Result<T, Error> {
    let mut p = Parser::new(b);
    p.ws();
    let start = p.i;
    let checked = p.skip_value();
    let more = p.i >= b.len() && (checked.is_err() || matches!(b[start], b'-' | b'0'..=b'9'));
    match (checked, cut) {
        (_, Some(c)) if more => return Err(Error(c.into())),
        (Err(_), None) if more => return Err(Error(if start == b.len() { "EOF" } else { "unexpected EOF" }.into())),
        (Err(e), _) => return Err(e),
        (Ok(()), _) => {}
    }
    let mut p = Parser::new(b);
    p.i = start;
    init.read_from(&mut p, "")?;
    Ok(init)
}

// ---- writing, as Go's encoder ----

/// Appends `s` as a JSON string the way Go's encoder writes it (HTML-safe escaping on, as `json.Marshal` and `Encoder` do).
pub fn write_str(out: &mut String, s: &str) {
    use std::fmt::Write;
    out.push('"');
    let mut start = 0;
    for (i, c) in s.char_indices() {
        let esc: Option<&str> = match c {
            '"' => Some("\\\""),
            '\\' => Some("\\\\"),
            '\n' => Some("\\n"),
            '\r' => Some("\\r"),
            '\t' => Some("\\t"),
            '\u{8}' => Some("\\b"),
            '\u{c}' => Some("\\f"),
            _ => None,
        };
        let needs_u = matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}') || (c as u32) < 0x20;
        if esc.is_none() && !needs_u {
            continue;
        }
        out.push_str(&s[start..i]);
        match esc {
            Some(e) => out.push_str(e),
            None => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
        }
        start = i + c.len_utf8();
    }
    out.push_str(&s[start..]);
    out.push('"');
}

/// Writes a value compactly as Go would (members in the order held).
pub fn write_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(n),
        Value::String(s) => write_str(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, it);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, it)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(out, k);
                out.push(':');
                write_value(out, it);
            }
            out.push('}');
        }
    }
}

/// Go's `json.MarshalIndent(v, "", indent)` layout: one member or element per line, `": "` after a key, empty arrays and
/// objects as `[]` and `{}`.
pub fn write_indented(out: &mut String, v: &Value, indent: &str) {
    fn go(out: &mut String, v: &Value, indent: &str, depth: usize) {
        let nl = |out: &mut String, d: usize| {
            out.push('\n');
            for _ in 0..d {
                out.push_str(indent);
            }
        };
        match v {
            Value::Array(items) if !items.is_empty() => {
                out.push('[');
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    nl(out, depth + 1);
                    go(out, it, indent, depth + 1);
                }
                nl(out, depth);
                out.push(']');
            }
            Value::Object(m) if !m.is_empty() => {
                out.push('{');
                for (i, (k, it)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    nl(out, depth + 1);
                    write_str(out, k);
                    out.push_str(": ");
                    go(out, it, indent, depth + 1);
                }
                nl(out, depth);
                out.push('}');
            }
            other => write_value(out, other),
        }
    }
    go(out, v, indent, 0)
}

/// Go's encoding of a float64 (`strconv.AppendFloat(f, 'f' or 'e', -1, 64)` with Go's cut-over at 1e21 and 1e-6).
pub fn write_f64(out: &mut String, f: f64) {
    if f == 0.0 {
        // Go keeps the sign of a negative zero ("-0")
        out.push_str(if f.is_sign_negative() { "-0" } else { "0" });
        return;
    }
    let abs = f.abs();
    if (1e-6..1e21).contains(&abs) {
        // shortest representation that reads back, in plain notation: Rust's Display is that
        out.push_str(&format!("{f}"));
    } else {
        // Go: 'e' format, shortest; a positive exponent has at least two digits ("1e+21"), a negative one loses the
        // leading zero AppendFloat gives it ("1e-07" becomes "1e-7")
        let s = format!("{f:e}"); // e.g. "1e21", "1.5e-7"
        let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
        out.push_str(mant);
        out.push('e');
        match exp.strip_prefix('-') {
            Some(d) => {
                out.push('-');
                out.push_str(d);
            }
            None => {
                out.push('+');
                if exp.len() < 2 {
                    out.push('0');
                }
                out.push_str(exp);
            }
        }
    }
}

/// A small builder for objects written in a fixed field order, as Go writes a struct.
pub struct ObjectWriter<'a> {
    out: &'a mut String,
    first: bool,
}

impl<'a> ObjectWriter<'a> {
    pub fn new(out: &'a mut String) -> Self {
        out.push('{');
        ObjectWriter { out, first: true }
    }

    pub fn key(&mut self, k: &str) -> &mut String {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        write_str(self.out, k);
        self.out.push(':');
        self.out
    }

    pub fn str(&mut self, k: &str, v: &str) {
        let o = self.key(k);
        write_str(o, v);
    }

    pub fn raw(&mut self, k: &str, v: &str) {
        self.key(k).push_str(v);
    }

    pub fn map(&mut self, k: &str, m: &std::collections::BTreeMap<String, String>) {
        let o = self.key(k);
        o.push('{');
        for (i, (mk, mv)) in m.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            write_str(o, mk);
            o.push(':');
            write_str(o, mv);
        }
        o.push('}');
    }

    pub fn end(self) {
        self.out.push('}');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lone_surrogates_and_stray_bytes_read_as_go_reads_them() {
        let v = parse(br#""a\ud800b\udc00c\ud83d\ude00d\ud800\u0041""#).unwrap();
        assert_eq!(v, Value::String("a\u{FFFD}b\u{FFFD}c\u{1F600}d\u{FFFD}A".into()));
        let v = parse(b"\"x\xff\xe2\x84y\"").unwrap();
        assert_eq!(v, Value::String("x\u{FFFD}\u{FFFD}\u{FFFD}y".into()));
    }

    #[test]
    fn refuses_what_go_refuses() {
        for bad in [
            &b"{\"a\":1,}"[..],
            b"[1 2]",
            b"01",
            b"1.",
            b"-",
            b"\"\x01\"",
            b"{\"a\" 1}",
            b"\xef\xbb\xbf{}",
            b"{} {}",
            b"\"\\x\"",
            b"\"\\u12\"",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(parse(b" {\"a\":[1,2.5e-3,true,null,\"s\"]} \n").is_ok());
    }

    #[test]
    fn writes_as_go_writes() {
        // from Go: json.NewEncoder(os.Stdout).Encode(map[string]string{"a": "\b\f\n\r\t\x01<>&\u2028\x7f\xff é"})
        let mut s = String::new();
        write_str(&mut s, &gotext::lossy(b"\x08\x0c\n\r\t\x01<>&\xe2\x80\xa8\x7f\xff \xc3\xa9"));
        assert_eq!(s, "\"\\b\\f\\n\\r\\t\\u0001\\u003c\\u003e\\u0026\\u2028\x7f\u{FFFD} é\"");
    }

    #[test]
    fn struct_keys_match_as_in_go() {
        assert!(key_matches("Ring_Size", "ring_size"));
        assert!(key_matches("\u{17F}ession_id", "session_id"));
        assert!(!key_matches("ringsize", "ring_size"));
    }

    #[test]
    fn go_floats() {
        // from Go: json.Marshal of each
        for (f, want) in [
            (1e21, "1e+21"),
            (1e-7, "1e-7"),
            (0.5, "0.5"),
            (123456.0, "123456"),
            (1.5e-7, "1.5e-7"),
            (-2.25, "-2.25"),
            (2.5e300, "2.5e+300"),
        ] {
            let mut s = String::new();
            write_f64(&mut s, f);
            assert_eq!(s, want);
        }
    }

    /// `unmarshal` (straight from the document) against reading the same document's tree, for one target.
    fn same<T: FromGo + Clone + PartialEq + fmt::Debug>(doc: &[u8], init: T) {
        let tree = parse(doc).and_then(|v| {
            let mut t = init.clone();
            t.read_into(&v, "")?;
            Ok(t)
        });
        assert_eq!(unmarshal(doc, init), tree, "{}", String::from_utf8_lossy(doc));
        assert_eq!(validate(doc), parse(doc).map(drop), "{}", String::from_utf8_lossy(doc));
    }

    /// Every target the daemon reads with `unmarshal`, and the generic ones.
    fn same_everywhere(doc: &[u8]) {
        use crate::audit::{kernel, pkg};
        use std::collections::BTreeMap;
        same(doc, Vec::<pkg::Group>::new());
        same(doc, vec![pkg::Group { name: "kept".into(), issues: Some(vec!["CVE-1".into()]), ..Default::default() }]);
        same(doc, kernel::File::default());
        same(doc, crate::config::Config::default());
        same(doc, BTreeMap::<String, bool>::from([("old".into(), true)]));
        same(doc, Some(vec!["x".to_string()]));
        same(doc, Vec::<i64>::new());
        same(doc, Vec::<u32>::new());
        same(doc, 7.5f64);
        same(doc, Value::Null);
    }

    #[test]
    fn unmarshal_reads_what_the_tree_reads() {
        for doc in [
            &br#"[{"name":"AVG-1","packages":["a","b"],"status":"Fixed","fixed":"1.2-1","issues":["CVE-1"],"advisories":[]}]"#[..],
            br#"[{"NAME":"case","Packages":null,"issues":null},{"name":"dup","name":"last"},null,{}]"#,
            br#"[{"name":5,"packages":"no","status":true,"issues":[1,"a",null]},{"name":"after the errors"}]"#,
            b"[{\"\\u0073tatus\":\"escaped key\",\"\xc5\xbftatus\":\"long s\",\"x\":{\"deep\":[[[{\"name\":\"no\"}]]]},\"type\":\"t\"}]",
            br#"[{"name":"a\ud800b\ud83d\ude00\u00e9\n","fixed":"\"q\"\/"}]"#,
            b"[{\"name\":\"stray \xff byte\",\"k\xffey\":1}]",
            br#"{"generated":"2026-11-30T08:00:00Z","source":"s","vulns":[{"id":"CVE-2","score":7.5,"ranges":[{"introduced":"6.1","fixed":"6.1.9"},{"introduced":"6.6"}],"exploited":true}]}"#,
            br#"{"generated":"yesterday","vulns":[{"score":"high","ranges":{}},{"score":1e400},{"score":-0,"exploited":null}]}"#,
            br#"{"generated":null,"vulns":null,"Vulns":[{"ID":"case"}]}"#,
            br#"{"ring_size":1.0,"api_addr":"127.0.0.1:1","net_ports":[1,-2,99999999999],"fim_paths":["a"],"unknown":{"a":[1,2]}}"#,
            br#"{"old":false,"new":true,"bad":"yes","also":1}"#,
            br#"[1,-0,"2",1.5,99999999999999999999,null,4294967296,-1]"#,
            b"  [ 1 , 2 ]  \n",
            b"[]",
            b"{}",
            b"null",
            b"true",
            b"\"s\"",
            b"12",
            b"-1.5e3",
            // not JSON: the same error either way
            b"",
            b" ",
            b"[1,2",
            b"[{\"name\":\"a\"},]",
            b"{\"a\" 1}",
            b"[1] [2]",
            b"\"\\x\"",
            b"[nul]",
            b"[1.]",
            b"{\"vulns\":[{\"id\":\"\x01\"}]}",
        ] {
            same_everywhere(doc);
        }
    }

    /// How deep `v` nests along its first elements and members, counted without recursing.
    fn depth(mut v: &Value) -> usize {
        let mut n = 0;
        loop {
            v = match v {
                Value::Array(items) => match items.first() {
                    Some(x) => x,
                    None => return n + 1,
                },
                Value::Object(members) => match members.first() {
                    Some((_, x)) => x,
                    None => return n + 1,
                },
                _ => return n,
            };
            n += 1;
        }
    }

    #[test]
    fn deep_documents_read_on_a_small_stack() {
        // std's threads have 2 MiB of stack (the API's, the mesh's, the audits', the calls to Limbo and Sarina), and Go
        // reads 10,000 levels and refuses the 10,001st, however the document goes on (HEI-90)
        let t = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(|| {
                for n in [9_999, 10_000, 10_001, 100_000] {
                    let ok = n <= MAX_DEPTH;
                    let too_deep = Error("exceeded max depth".into());
                    let array = format!("{}{}", "[".repeat(n), "]".repeat(n)).into_bytes();
                    let object = format!("{}null{}", "{\"a\":".repeat(n), "}".repeat(n)).into_bytes();
                    for doc in [&array, &object] {
                        match parse(doc) {
                            Ok(v) => {
                                assert!(ok, "{n}");
                                assert_eq!(depth(&v), n);
                                // copied and dropped (both) on this stack
                                assert_eq!(depth(&v.clone()), n);
                            }
                            Err(e) => assert_eq!((ok, e), (false, too_deep.clone())),
                        }
                        assert_eq!(parse_first(doc).map(|v| depth(&v)), if ok { Ok(n) } else { Err(too_deep.clone()) });
                        assert_eq!(validate(doc), if ok { Ok(()) } else { Err(too_deep.clone()) });
                        assert_eq!(unmarshal(doc, Value::Null).map(|v| depth(&v)), if ok { Ok(n) } else { Err(too_deep.clone()) });
                        assert_eq!(decode(doc, None, Value::Null).map(|v| depth(&v)), if ok { Ok(n) } else { Err(too_deep.clone()) });
                    }
                    // cut short: the end comes first, unless the depth was exceeded before it
                    let open = "[".repeat(n).into_bytes();
                    let cut = |e: &str| if ok { Err(Error(e.into())) } else { Err(too_deep.clone()) };
                    assert_eq!(parse(&open), cut("unexpected end of JSON input"));
                    assert_eq!(parse_first(&open), cut("unexpected EOF"));
                    assert_eq!(decode(&open, Some("too large"), Value::Null), cut("too large"));
                    // deep inside a member no field reads (the tracker's case, HEI-58)
                    let tracker = format!("[{{\"name\":\"a\",\"x\":{}{}}}]", "[".repeat(n - 2), "]".repeat(n - 2)).into_bytes();
                    let groups = unmarshal(&tracker, Vec::<crate::audit::pkg::Group>::new());
                    assert_eq!(groups.map(|g| g[0].name.clone()), if ok { Ok("a".into()) } else { Err(too_deep.clone()) });
                }
            })
            .unwrap();
        t.join().unwrap();
    }

    /// `decode` answers as Go's `json.Decoder.Decode` (Go 1.27, through `http.MaxBytesReader` for the cut ones), measured.
    #[test]
    fn decode_answers_as_gos_decoder() {
        let large = "http: request body too large";
        let read = |v: Value| -> Result<Value, Error> { Ok(v) };
        let fail = |e: &str| -> Result<Value, Error> { Err(Error(e.into())) };
        let n = |s: &str| Value::Number(s.into());
        for (b, cut, want) in [
            (&b""[..], None, fail("EOF")),
            (b"   ", None, fail("EOF")),
            (b"tru", None, fail("unexpected EOF")),
            (b"{\"text\":tru", None, fail("unexpected EOF")),
            (b"-", None, fail("unexpected EOF")),
            (b"[1,2", None, fail("unexpected EOF")),
            (b"{\"text\"", None, fail("unexpected EOF")),
            (b"\"ab\\u00", None, fail("unexpected EOF")),
            (b"\"a\\", None, fail("unexpected EOF")),
            (b"\"\\ud800\\ud8", None, fail("unexpected EOF")),
            (b"[1 x", None, fail("invalid character 'x' after array element")),
            // the first value is complete: what follows is not read
            (b"123", None, read(n("123"))),
            (b"1x", None, read(n("1"))),
            (b"truex", None, read(Value::Bool(true))),
            (b"[]x", None, read(Value::Array(vec![]))),
            // the stream fails after these bytes: only a value that needs more gets its error
            (b"   ", Some(large), fail(large)),
            (b"\"abc", Some(large), fail(large)),
            (b"tr", Some(large), fail(large)),
            (b"\"a\\u0", Some(large), fail(large)),
            (b"\"a\\", Some(large), fail(large)),
            (b"-1", Some(large), fail(large)),
            (b"-1 ", Some(large), read(n("-1"))),
            (b"true", Some(large), read(Value::Bool(true))),
            (b"\"abc\"", Some(large), read(Value::String("abc".into()))),
            (b"[[]]", Some(large), read(Value::Array(vec![Value::Array(vec![])]))),
            (b"x   ", Some(large), fail("invalid character 'x' looking for beginning of value")),
        ] {
            assert_eq!(decode(b, cut, Value::Null), want, "{:?} {cut:?}", String::from_utf8_lossy(b));
        }
        // into a struct: the type error after the value, as Go
        assert_eq!(
            decode(b"[1] {", None, crate::governance::Request::default()).map(|_| ()),
            Err(Error("json: cannot unmarshal array into Go value of type Request".into()))
        );
    }

    /// Valid JSON made of the keys the daemon's structs read (in other cases, escaped, unknown) and values of every kind.
    fn doc() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        let key = prop_oneof![
            Just("name"),
            Just("NAME"),
            Just("n\\u0061me"),
            Just("packages"),
            Just("issues"),
            Just("status"),
            Just("\u{17F}tatus"),
            Just("fixed"),
            Just("Fixed"),
            Just("generated"),
            Just("vulns"),
            Just("id"),
            Just("score"),
            Just("ranges"),
            Just("introduced"),
            Just("exploited"),
            Just("ring_size"),
            Just("net_ports"),
            Just("fim_paths"),
            Just("api_addr"),
            Just("unknown"),
        ];
        let leaf = prop_oneof![
            Just("null"),
            Just("true"),
            Just("false"),
            Just("0"),
            Just("-0"),
            Just("7"),
            Just("-3"),
            Just("1.5"),
            Just("1e400"),
            Just("4294967296"),
            Just("99999999999999999999"),
            Just("\"\""),
            Just("\"6.1.9\""),
            Just("\"2026-11-30T08:00:00Z\""),
            Just("\"a\\ud800b\""),
            Just("\"\\u00e9\\n\\\"\""),
        ]
        .prop_map(str::to_string);
        leaf.prop_recursive(5, 96, 6, move |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..6).prop_map(|v| format!("[{}]", v.join(","))),
                proptest::collection::vec((key.clone(), inner), 0..6).prop_map(|m| {
                    let m: Vec<String> = m.into_iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
                    format!("{{{}}}", m.join(","))
                }),
            ]
        })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 2000, ..Default::default() })]

        #[test]
        fn unmarshal_reads_any_document_as_the_tree_does(d in doc(), cut in 0usize..400) {
            same_everywhere(d.as_bytes());
            // and as a tracker or a kernel list of such values, then cut short (an error, the same one)
            let shaped = [format!("[{d},{{\"name\":{d}}}]"), format!("{{\"vulns\":[{{\"ranges\":{d}}},{d}],\"generated\":{d}}}")];
            for s in shaped {
                same_everywhere(s.as_bytes());
                let b = s.as_bytes();
                same_everywhere(&b[..cut.min(b.len())]);
            }
        }
    }
}
