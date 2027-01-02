//! Immunity's store as root keeps it (Go: internal/immunity: immunity.go, quarantine.go, limbo.go, inventory.go, analyze.go,
//! report.go): the root-only folder with `samples/<sha256>.gz` and the index `immunity.json` (written as Go writes it, the
//! entries as `gostruct` values of the daemon's own `immunity::ENTRY`), ClamAV's signature file, the inventory of programs,
//! holding and releasing files (through safefs), the proofs, the copies of what Limbo held, and the analysis in Limbo.
//!
//! One difference that only shows inside the samples: they are gzip files made by flate2, not by Go's compressor, so the
//! compressed bytes differ while the content (checked against its SHA-256 on every read) is the same, and each program
//! reads the other's. Where Go cannot write a file name in the gzip header (a character above U+00FF), Go writes a broken
//! sample that can never be read back; the port leaves the name out of the header and keeps a good sample.

use super::elf;
use super::scan::ClamAv;
use crate::cli::apart;
use crate::cli::contain::hers::{Accounts, Whose};
use crate::goerr;
use crate::gostruct::{self, Ty, Val};
use crate::gotime::Time;
use crate::immunity::{COPY, ENTRY};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::{Duration, Instant};

pub const DEFAULT_SIGNATURES: &str = "/var/lib/clamav/heimdall-immunity.hsb";
pub const MIN_SIZE: usize = 64;
pub const MAX_SIZE: usize = 256 << 20;
pub const LIMBO_HELD_DIR: &str = "/var/lib/limbo/state/exchange-held";
/// The places the inventory looks at.
pub const INVENTORY_ROOTS: &[&str] = &[
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/local/lib",
    "/opt",
    "/home/*/.local/bin",
    "/home/*/bin",
    "/home/*/.config/systemd/user",
    "/home/*/.local/share/applications",
];
/// Where immunity never moves a file from (and a remote-access hold never quarantines a program from, `cli/respond.rs`).
pub const NEVER: &[&str] = &["/usr/", "/boot/", "/proc/", "/sys/", "/dev/", "/run/", "/var/lib/pacman/"];
/// Why `release_if_proven` leaves a file held about which there is nothing else to say.
pub const NO_PROOF: &str =
    "there's no proof that it was there before, so you decide (Settings > Security, or sudo heimdalld immunity release)";
const MIN_AGE: i64 = 24 * 3600 * 1_000_000_000;

pub const SUSPECT: &str = "suspect";
pub const HELD: &str = "held";
pub const IMMUNE: &str = "immune";
pub const REFERENCE: &str = "reference";
pub const RELEASED: &str = "released";

// ---- entries as gostruct values

fn fields(t: &Ty) -> &'static [gostruct::Field] {
    match t {
        Ty::Struct(_, f) => f,
        _ => &[],
    }
}

fn idx(t: &Ty, name: &str) -> usize {
    fields(t).iter().position(|f| f.0 == name).unwrap_or_else(|| panic!("no field {name}"))
}

/// A field of an entry (or of any struct value of `t`).
pub fn get<'a>(t: &Ty, v: &'a Val, name: &str) -> &'a Val {
    match v {
        Val::Struct(vals) => &vals[idx(t, name)],
        _ => panic!("not a struct"),
    }
}

pub fn set(t: &Ty, v: &mut Val, name: &str, x: Val) {
    if let Val::Struct(vals) = v {
        vals[idx(t, name)] = x;
    }
}

pub fn s(v: &Val, name: &str) -> String {
    match get(&ENTRY, v, name) {
        Val::Str(s) => s.clone(),
        Val::Bytes(b) => crate::gotext::lossy(b),
        _ => String::new(),
    }
}

pub fn i(v: &Val, name: &str) -> i64 {
    match get(&ENTRY, v, name) {
        Val::Int(n) => *n,
        Val::Uint(n) => *n as i64,
        _ => 0,
    }
}

pub fn t(v: &Val, name: &str) -> Time {
    match get(&ENTRY, v, name) {
        Val::Time(t) => *t,
        _ => Time::default(),
    }
}

/// ClamAV has not given an answer about it yet.
pub fn unscanned(e: &Val) -> bool {
    *get(&ENTRY, e, "unscanned") == Val::Bool(true)
}

fn now() -> Time {
    Time::now().utc().truncate(1_000_000_000)
}

/// Go's `Entry.Name`: the signature name ClamAV reports.
pub fn sig_name(e: &Val) -> String {
    let sha = s(e, "sha256");
    format!("Heimdall.Immunity.{}.{}", s(e, "kind"), &sha[..sha.len().min(12)])
}

/// Go's `oneLine` (300 bytes; a cut character becomes U+FFFD per byte, as Go writes it).
fn one_line(text: &str) -> String {
    let joined = crate::gotext::fields(text).collect::<Vec<_>>().join(" ");
    let b = joined.as_bytes();
    if b.len() > 300 {
        return crate::gotext::lossy(&b[..300]);
    }
    joined
}

/// Go's `immunity.Kind`.
pub fn kind(head: &[u8]) -> &'static str {
    let p = |x: &[u8]| head.starts_with(x);
    if p(b"\x7fELF") {
        "Elf"
    } else if p(b"MZ") {
        "Pe"
    } else if p(b"#!") {
        "Script"
    } else if p(b"PK\x03\x04") || p(b"\x1f\x8b") || p(b"7z\xbc\xaf") || p(b"Rar!") {
        "Archive"
    } else if p(b"%PDF") || p(b"\xd0\xcf\x11\xe0") {
        "Document"
    } else if head.iter().any(|&c| c == 0 || c < 0x09 || (c > 0x0d && c < 0x20)) {
        "Data"
    } else {
        "Text"
    }
}

/// The group id of `name` from /etc/group (Go's `user.LookupGroup`).
pub(super) fn group_id(name: &str) -> Option<u32> {
    let g = crate::state::read_text("/etc/group").ok()?;
    g.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 3 && f[0] == name).then(|| f[2].parse().ok()).flatten()
    })
}

/// Go's `shareWithDaemon`: the mode, and as root the heimdall group.
fn share(path: &str, mode: u32) {
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    if rustix::process::geteuid().is_root() {
        if let Some(gid) = group_id("heimdall") {
            let _ = std::os::unix::fs::chown(path, Some(0), Some(gid));
        }
    }
}

/// ClamAV's answer read (Go: referenceAnswer): its signature, "" for a file it does not know, and an error for one it stopped
/// at a limit with (`Heuristics.Limits.Exceeded.*`): that file was not fully scanned, and ClamAV does not know it either way.
pub(crate) fn reference_answer(r: &super::scan::ScanResult) -> Result<String, String> {
    if !r.infected {
        return Ok(String::new());
    }
    if r.at_limit() {
        return Err(format!("not fully scanned: ClamAV stopped at a limit ({})", r.signature));
    }
    Ok(r.signature.clone())
}

/// A temporary folder for ClamAV to read samples in. Whoever hands the scan to a process of its own keeps it: the folder goes
/// also when that process had to be killed.
pub struct Temp(String);

impl Temp {
    pub fn new() -> Result<Temp, String> {
        let made = mkdir_temp()?;
        // (ClamAV names a file by its real path in its answer)
        Ok(Temp(std::fs::canonicalize(&made).map_or(made, |p| p.to_string_lossy().into_owned())))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        // (a process that was just killed may still have made a file there)
        for _ in 0..10 {
            match std::fs::remove_dir_all(&self.0) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => std::thread::sleep(std::time::Duration::from_millis(20)),
                _ => return,
            }
        }
    }
}

/// Go's `os.MkdirTemp("", "heimdall-immunity-")`.
fn mkdir_temp() -> Result<String, String> {
    let base = std::env::var("TMPDIR").ok().filter(|t| !t.is_empty()).unwrap_or_else(|| "/tmp".into());
    for _ in 0..10000 {
        let mut r = [0u8; 4];
        crate::grants::random(&mut r);
        let p = format!("{base}/heimdall-immunity-{}", u32::from_le_bytes(r));
        match std::fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(goerr::path("mkdirtemp", &format!("{base}/heimdall-immunity-*"), &e)),
        }
    }
    Err("mkdirtemp: too many tries".into())
}
use std::os::unix::fs::DirBuilderExt;

/// Go's `strings.ToValidUTF8(s, "?")`: each run of bytes that are not UTF-8 becomes one "?".
fn to_valid_utf8(b: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = b;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(s);
                break;
            }
            Err(e) => {
                let good = e.valid_up_to();
                out.push_str(std::str::from_utf8(&rest[..good]).unwrap());
                out.push('?');
                // skip the whole run of bad bytes (Go replaces a run once)
                let mut j = good + e.error_len().unwrap_or(rest.len() - good);
                while j < rest.len() {
                    match std::str::from_utf8(&rest[j..]) {
                        Ok(_) => break,
                        Err(e2) if e2.valid_up_to() > 0 => break,
                        Err(e2) => j += e2.error_len().unwrap_or(rest.len() - j),
                    }
                }
                rest = &rest[j..];
            }
        }
    }
    out
}

/// Go's `math.Log2`.
fn log2(x: f64) -> f64 {
    let (frac, exp) = frexp(x);
    if frac == 0.5 {
        return (exp - 1) as f64;
    }
    frac.ln() * (1.0 / std::f64::consts::LN_2) + exp as f64
}

fn frexp(x: f64) -> (f64, i32) {
    if x == 0.0 || x.is_nan() || x.is_infinite() {
        return (x, 0);
    }
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1022;
    let frac = f64::from_bits((bits & !(0x7ffu64 << 52)) | (1022u64 << 52));
    (frac, exp)
}

fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut n = [0f64; 256];
    for &c in b {
        n[c as usize] += 1.0;
    }
    let mut e = 0.0;
    for c in n {
        if c > 0.0 {
            let p = c / b.len() as f64;
            e -= p * log2(p);
        }
    }
    (e * 100.0).round() / 100.0
}

fn telling() -> &'static regex::Regex {
    static RX: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RX.get_or_init(|| {
        regex::Regex::new(
            r"(?i)(https?://|ftp://|(?-u:\b)[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?-u:\b)|/bin/|/tmp/|/dev/|/etc/|\.ssh|passwd|shadow|curl|wget|nc |bash|chmod|base64|crontab|systemctl|sudo|LD_PRELOAD|ptrace|mmap|socket|connect|exec)",
        )
        .unwrap()
    })
}

/// Go's `pickStrings`: printable runs of 6 or more, the telling ones first, at most `max`, each at most 160 bytes.
fn pick_strings(b: &[u8], max: usize) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut start: Option<usize> = None;
    let mut flush = |start: &mut Option<usize>, end: usize| {
        if let Some(st) = *start {
            if end - st >= 6 {
                let s = &b[st..end.min(st + 160)];
                let s = String::from_utf8(s.to_vec()).unwrap();
                if !seen.contains(&s) && seen.len() < 5000 {
                    seen.insert(s.clone());
                    all.push(s);
                }
            }
        }
        *start = None;
    };
    for (i, &c) in b.iter().enumerate() {
        if (0x20..0x7f).contains(&c) || c == b'\t' {
            if start.is_none() {
                start = Some(i);
            }
        } else {
            flush(&mut start, i);
        }
    }
    flush(&mut start, b.len());
    let rx = telling();
    all.sort_by_key(|s| !rx.is_match(s));
    all.truncate(max);
    all
}

/// Go's `MakeReport`, as the index's `report` value.
pub fn make_report(b: &[u8], kind: &str) -> Val {
    let strs = |v: Vec<String>| Val::Slice(if v.is_empty() { None } else { Some(v.into_iter().map(Val::Str).collect()) });
    let head = if kind == "Text" || kind == "Script" { to_valid_utf8(&b[..b.len().min(2048)]) } else { String::new() };
    let elf_val = if kind == "Elf" {
        match elf::read(b) {
            Some(info) => Val::Ptr(Some(Box::new(Val::Struct(vec![
                Val::Str(info.class.clone()),
                Val::Str(info.machine.clone()),
                Val::Str(info.typ.clone()),
                Val::Str(crate::gotext::lossy(&info.interp)),
                strs(info.needed.iter().map(|n| crate::gotext::lossy(n)).collect()),
                Val::Bool(info.stripped),
                Val::Bool(info.is_static()),
            ])))),
            None => Val::Ptr(None),
        }
    } else {
        Val::Ptr(None)
    };
    Val::Ptr(Some(Box::new(Val::Struct(vec![Val::Float(entropy(b)), Val::Str(head), strs(pick_strings(b, 40)), elf_val]))))
}

// ---- gzip samples

/// Go's gzip header name: Latin-1, or nothing when the name has a character Latin-1 has not.
fn latin1(name: &str) -> Option<Vec<u8>> {
    name.chars().map(|c| if c == '\0' || c as u32 > 0xff { None } else { Some(c as u32 as u8) }).collect()
}

fn gzip(b: &[u8], name: &str) -> Vec<u8> {
    let mut g = flate2::GzBuilder::new().operating_system(255);
    if let Some(n) = latin1(name).filter(|n| !n.is_empty()) {
        g = g.filename(n);
    }
    let mut w = g.write(Vec::new(), flate2::Compression::default());
    let _ = w.write_all(b);
    w.finish().unwrap_or_default()
}

fn gunzip(gz: &[u8]) -> Result<Vec<u8>, String> {
    if gz.is_empty() {
        return Err("EOF".into());
    }
    if gz.len() < 10 {
        return Err("unexpected EOF".into());
    }
    if gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 8 {
        return Err("gzip: invalid header".into());
    }
    let mut out = Vec::new();
    let mut d = flate2::read::MultiGzDecoder::new(gz).take(MAX_SIZE as u64 + 1);
    match d.read_to_end(&mut out) {
        Ok(_) => Ok(out),
        Err(e) if e.to_string().contains("crc") => Err("gzip: invalid checksum".into()),
        Err(_) => Err("unexpected EOF".into()),
    }
}

// ---- the store

/// What ClamAV said about a sample (its SHA-256): its signature, "" when it does not know it; or why it gave no answer.
type Answer = (String, Result<String, String>);

/// How long the index's lock is waited for. It is held only while the store's own small files are read and written.
const LOCK_WAIT: Duration = Duration::from_secs(10);
/// How long one program waits, for all it takes away, until the samples are on the disk.
const SYNCS: Duration = Duration::from_secs(2);

/// What became of a file whose copy `quarantine` kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// It is not at its path any more.
    Moved,
    /// It was deleted before anybody could move it: only its process still had it.
    Gone,
    /// It is where it was.
    Stays,
}

/// What `quarantine` did with a file.
pub struct Kept {
    pub entry: Val,
    pub fate: Fate,
    /// Why it stays, or which other names of it do.
    pub left: Option<String>,
}

/// What an entry says while a file is being removed: read later, somebody was stopped halfway (`Store::settle` looks again).
const UNFINISHED: &str = "its removal was not finished: it may still be there";

/// An entry's `left_in_place`: what is to be said of the file itself, and of other files with the same content that could not be
/// removed, each "another copy at PATH was not moved: WHY".
struct Left {
    own: String,
    copies: Vec<String>,
}

impl Left {
    const COPY: &str = "; another copy at ";
    /// So many copies are named: an account can make any number of them.
    const MOST: usize = 10;
    const MORE: &str = "more places";

    fn of(e: &Val) -> Left {
        let text = format!("; {}", s(e, "left_in_place"));
        let mut parts = text.split(Left::COPY);
        let own = parts.next().unwrap_or_default().trim_start_matches("; ").into();
        Left { own, copies: parts.map(String::from).collect() }
    }

    /// A path, or a reason with one in it, as the text has it: quoted when it could pass for the words around it.
    fn word(text: &str) -> String {
        if text.contains(';') || text.contains(" was not moved: ") || crate::gotext::escaped(text) != text {
            return crate::gotext::quote(text).replace(';', "\\x3b");
        }
        text.into()
    }

    /// The copy at `path`: not moved, and why; or it is gone (None).
    fn copy(mut self, path: &str, why: Option<&str>) -> Left {
        let path = Left::word(path);
        self.copies.retain(|c| !c.starts_with(&format!("{path} was not moved: ")));
        if let Some(why) = why {
            if self.copies.len() < Left::MOST {
                self.copies.push(format!("{path} was not moved: {}", Left::word(why)));
            } else if self.copies.len() == Left::MOST {
                self.copies.push(format!("{} was not moved either", Left::MORE));
            }
        }
        self
    }

    fn put(self, e: &mut Val) {
        let copies: String = self.copies.iter().map(|c| format!("{}{c}", Left::COPY)).collect();
        set(&ENTRY, e, "left_in_place", Val::Str(format!("{}{copies}", self.own).trim_start_matches("; ").into()));
    }

    /// Writes what is to be said of the file itself; what the entry says of copies stays.
    fn own(e: &mut Val, own: &str) {
        Left { own: own.into(), ..Left::of(e) }.put(e);
    }

    /// Whether somebody was stopped at removing the file at `path`; and that it is gone.
    fn halfway(e: &Val, path: &str) -> bool {
        let left = Left::of(e);
        let copy = format!("{} was not moved: {UNFINISHED}", Left::word(path));
        if s(e, "original") == path {
            left.own == UNFINISHED
        } else {
            left.copies.contains(&copy)
        }
    }

    fn finished(e: &mut Val, path: &str) {
        if Left::halfway(e, path) {
            let own = s(e, "original") == path;
            if own {
                Left::own(e, "")
            } else {
                Left::of(e).copy(path, None).put(e)
            }
        }
    }
}

/// A place a held file was taken from, and as what it goes back there.
#[derive(Clone)]
struct Taken {
    path: String,
    uid: i64,
    gid: i64,
    mode: i64,
    mtime: i64,
    /// Who took it from there, as an entry's `source`; and who did so again since, when it had come back there.
    source: String,
    also: Vec<String>,
}

impl Taken {
    /// Every place of an entry, its first one first. What a copy that an older heimdalld held does not say is as with the first one.
    fn all(e: &Val) -> Vec<Taken> {
        let list = |name: &str| match get(&ENTRY, e, name) {
            Val::Slice(Some(v)) => v.clone(),
            _ => Vec::new(),
        };
        let first = Taken {
            path: s(e, "original"),
            uid: i(e, "uid"),
            gid: i(e, "gid"),
            mode: i(e, "mode"),
            mtime: i(e, "mtime"),
            source: s(e, "source"),
            also: Vec::new(),
        };
        let mut known: Vec<Taken> = list("copies_as").iter().map(Taken::read).collect();
        known.iter_mut().filter(|t| t.source.is_empty()).for_each(|t| t.source = first.source.clone());
        let mut all = vec![first];
        for c in list("copies") {
            let Val::Str(path) = c else { continue };
            if !all.iter().any(|t| t.path == path) {
                all.push(known.iter().find(|t| t.path == path).cloned().unwrap_or_else(|| Taken { path, ..all[0].clone() }));
            }
        }
        for t in &mut all {
            let again = known.iter().filter(|k| k.path == t.path && k.source != t.source);
            t.also = again.map(|k| k.source.clone()).collect();
        }
        all
    }

    fn read(copy: &Val) -> Taken {
        let n = |name: &str| match get(&COPY, copy, name) {
            Val::Int(n) => *n,
            Val::Uint(n) => *n as i64,
            _ => 0,
        };
        let text = |name: &str| gostruct::str_field(&COPY, copy, name).to_string();
        let (path, source, also) = (text("path"), text("source"), Vec::new());
        Taken { path, uid: n("uid"), gid: n("gid"), mode: n("mode"), mtime: n("mtime"), source, also }
    }

    /// Writes the places of an entry: the first one is its own, the others are its copies. Who took a file again has one more record
    /// for that place, after the first one (whoever does not know that passes over it).
    fn put(all: &[Taken], e: &mut Val) {
        let Some((first, copies)) = all.split_first() else { return };
        set(&ENTRY, e, "original", Val::Str(first.path.clone()));
        set(&ENTRY, e, "uid", Val::Int(first.uid));
        set(&ENTRY, e, "gid", Val::Int(first.gid));
        set(&ENTRY, e, "mode", Val::Uint(first.mode as u64));
        set(&ENTRY, e, "mtime", Val::Int(first.mtime));
        set(&ENTRY, e, "source", Val::Str(first.source.clone()));
        let list = |v: Vec<Val>| Val::Slice(Some(v).filter(|v| !v.is_empty()));
        set(&ENTRY, e, "copies", list(copies.iter().map(|t| Val::Str(t.path.clone())).collect()));
        let own = |t: &Taken, source: &String| {
            let (path, source) = (Val::Str(t.path.clone()), Val::Str(source.clone()));
            Val::Struct(vec![path, Val::Int(t.uid), Val::Int(t.gid), Val::Uint(t.mode as u64), Val::Int(t.mtime), source])
        };
        let records =
            all.iter().enumerate().flat_map(|(n, t)| (n > 0).then_some(&t.source).into_iter().chain(&t.also).map(|by| own(t, by)));
        set(&ENTRY, e, "copies_as", list(records.collect()));
    }

    /// Writes down one more place of an entry; or who took it from there again, and (but for the first place) how it was there now.
    fn add(mut self, e: &mut Val) {
        let mut all = Taken::all(e);
        match all.iter().position(|t| t.path == self.path) {
            Some(n) => {
                let mut also = std::mem::take(&mut all[n].also);
                also.extend(Some(self.source).filter(|by| *by != all[n].source && !also.contains(by)));
                self.source = all[n].source.clone();
                all[n] = if n == 0 { all[0].clone() } else { self };
                all[n].also = also;
            }
            None => all.push(self),
        }
        Taken::put(&all, e);
    }
}

/// Whether a held file still has to go back to `path`.
pub fn is_from(e: &Val, path: &str) -> bool {
    places(e).iter().any(|p| p == path)
}

/// Every place a held file still has to go back to.
pub fn places(e: &Val) -> Vec<String> {
    Taken::all(e).into_iter().map(|t| t.path).collect()
}

/// The places from which `source` took the file of an entry.
pub fn taken_by(e: &Val, source: &str) -> Vec<String> {
    Taken::all(e).into_iter().filter(|t| t.source == source || t.also.iter().any(|by| by == source)).map(|t| t.path).collect()
}

/// Why the file of an entry stays in quarantine whatever its proof is: what it is by now.
pub fn judged(e: &Val) -> Option<String> {
    match s(e, "status").as_str() {
        REFERENCE => Some(format!("ClamAV knows it as {}: it stays", s(e, "clamav"))),
        IMMUNE => Some("it was confirmed as a threat: it stays".into()),
        _ => None,
    }
}

/// What the store has, for whoever puts signed copies back (HEI-131): no copy goes where the held file itself has to go back to, or
/// brings back what was judged a threat.
#[derive(Default)]
pub struct Holds(Vec<Val>);

impl Holds {
    fn entry(&self, sha: &str) -> Option<&Val> {
        Store::find(&self.0, sha).map(|n| &self.0[n])
    }

    /// Why no signed copy with that content is to be laid anywhere, if so.
    pub fn threat(&self, sha: &str) -> Option<String> {
        self.entry(sha).and_then(judged)
    }

    /// Why the signed copy with that content is not to be laid at `path`, if so.
    pub fn of(&self, path: &str, sha: &str) -> Option<String> {
        let e = self.entry(sha)?;
        let held = || {
            let (why, sha) = (s(e, "reason"), short(sha));
            format!(
                "it's in quarantine ({why}). To put it back as it was: sudo heimdalld immunity release {sha}. If that doesn't work: sudo heimdalld immunity forget {sha}, then sudo heimdalld trust restore {path} to put the signed copy there"
            )
        };
        judged(e).or_else(|| (s(e, "status") == HELD && is_from(e, path)).then(held))
    }

    /// The same, and why nothing is written over what lies there: something else was taken from that place, so it came later.
    pub fn of_or_later(&self, path: &str, sha: &str, there: bool) -> Option<String> {
        let taken = || self.0.iter().any(|e| s(e, "status") == HELD && is_from(e, path));
        let later = || {
            format!(
                "the file that was there is in quarantine, and something else is there now. Move that away, or replace it with sudo heimdalld trust restore {path}"
            )
        };
        self.of(path, sha).or_else(|| (there && taken()).then(later))
    }
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}

static PATHS: Ty = Ty::Slice(&Ty::Str);
static BACK: Ty = Ty::Struct(
    "immunity.Back",
    &[gostruct::Field("by", &Ty::Str, false), gostruct::Field("back", &PATHS, false), gostruct::Field("left", &PATHS, false)],
);

/// What a release did.
pub struct Released {
    pub by: String,
    /// The places the file is back in; of each other one that it is not, and why.
    pub back: Vec<String>,
    pub left: Vec<String>,
}

impl Released {
    /// As one line, for whoever waits for work done apart.
    pub fn to_line(&self) -> String {
        let strs = |v: &[String]| Val::Slice(Some(v.iter().cloned().map(Val::Str).collect()));
        gostruct::to_json(&BACK, &Val::Struct(vec![Val::Str(self.by.clone()), strs(&self.back), strs(&self.left)])).unwrap_or_default()
    }

    pub fn from_line(line: &str) -> Released {
        let v = gostruct::unmarshal(&BACK, line.as_bytes()).0;
        let strs = |name: &str| match get(&BACK, &v, name) {
            Val::Slice(Some(v)) => v.iter().filter_map(|x| if let Val::Str(x) = x { Some(x.clone()) } else { None }).collect(),
            _ => Vec::new(),
        };
        Released { by: gostruct::str_field(&BACK, &v, "by").to_string(), back: strs("back"), left: strs("left") }
    }
}

/// How long one place that is a stranger's may take to get its file back: its folder can be on a file system that never answers.
const STRANGERS_PLACE: Duration = Duration::from_secs(10);

/// A hold done apart. Whoever does not wait for its end any longer ends it, and takes away the half of a sample it leaves behind.
pub struct Holding {
    /// None: it has answered.
    work: Option<apart::Asked>,
    samples: String,
}

impl Holding {
    pub fn start(st: &Store, work: impl FnOnce() -> Result<String, String>) -> Result<Holding, String> {
        Ok(Holding { work: Some(apart::Asked::start(work)?), samples: st.samples() })
    }

    /// The answer; None when there is none until `until`.
    pub fn answer(&mut self, until: Instant) -> Option<Result<String, String>> {
        let answer = self.work.as_mut()?.answer(until)?;
        self.work = None;
        Some(answer)
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        let Some(work) = self.work.take() else { return };
        let its = format!(".{}", work.pid());
        drop(work); // (which kills it)
        let _ = apart::soon(Duration::from_secs(1), || {
            for e in std::fs::read_dir(&self.samples).into_iter().flatten().flatten() {
                let name = e.file_name();
                if name.as_bytes().starts_with(b".") && name.as_bytes().ends_with(its.as_bytes()) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
            Ok(String::new())
        });
    }
}

/// The immunity store.
pub struct Store {
    pub dir: String,
    pub signatures: String,
}

impl Store {
    /// The store at its usual place (HEIMDALL_IMMUNITY_DIR and HEIMDALL_IMMUNITY_SIGNATURES for tests).
    pub fn default_store() -> Store {
        let env = |k: &str, d: &str| std::env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| d.to_string());
        Store {
            dir: env("HEIMDALL_IMMUNITY_DIR", crate::immunity::DEFAULT_DIR),
            signatures: env("HEIMDALL_IMMUNITY_SIGNATURES", DEFAULT_SIGNATURES),
        }
    }

    fn index(&self) -> String {
        crate::gopath::join(&[&self.dir, "immunity.json"])
    }

    fn samples(&self) -> String {
        crate::gopath::join(&[&self.dir, "samples"])
    }

    fn sample(&self, sha: &str) -> String {
        crate::gopath::join(&[&self.samples(), &format!("{sha}.gz")])
    }

    /// Go's `Load`: the entries (None: no file).
    pub fn load(&self) -> Result<Option<Vec<Val>>, String> {
        match crate::immunity::load_entries(&self.dir)? {
            Some(Val::Slice(Some(es))) => Ok(Some(es)),
            _ => Ok(None),
        }
    }

    fn entries(&self) -> Result<Vec<Val>, String> {
        Ok(self.load()?.unwrap_or_default())
    }

    pub fn holds(&self) -> Result<Holds, String> {
        self.entries().map(Holds)
    }

    /// The index's lock, held while the file lives. Only root can open it, so nobody else can hold it.
    fn lock(&self) -> Result<std::fs::File, String> {
        use std::os::unix::fs::OpenOptionsExt;
        crate::gopath::mkdir_all(&self.dir, 0o750)?;
        share(&self.dir, 0o750);
        let p = crate::gopath::join(&[&self.dir, "immunity.lock"]);
        let mut how = std::fs::File::options();
        #[expect(clippy::disallowed_methods, reason = "in the store's own folder")]
        let f = how.write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&p);
        let f = f.map_err(|e| goerr::path("open", &p, &e))?;
        crate::safefs::lock_within(&f, LOCK_WAIT).map_err(|e| format!("{p}: {e}"))?;
        Ok(f)
    }

    /// Reads the index, changes it and writes it, all under its lock (HEI-124): two at once, such as what a containment left
    /// behind beside the next one, both keep what they wrote. `f` touches nothing but the store's own files.
    pub(super) fn change<T>(&self, f: impl FnOnce(&mut Vec<Val>) -> Result<T, String>) -> Result<T, String> {
        let _lock = self.lock()?;
        let mut es = self.entries()?;
        let done = f(&mut es)?;
        self.save(&mut es)?;
        Ok(done)
    }

    /// `change` for one entry; `gone` when it is not there any more.
    pub(super) fn change_one(&self, sha: &str, gone: &str, f: impl FnOnce(&mut Val)) -> Result<Val, String> {
        self.change(|es| {
            let n = Self::find(es, sha).ok_or(gone)?;
            f(&mut es[n]);
            Ok(es[n].clone())
        })
    }

    /// Go's `save`: newest first, two-space JSON and a newline, readable by the heimdall group.
    fn save(&self, es: &mut [Val]) -> Result<(), String> {
        es.sort_by_key(|e| std::cmp::Reverse(t(e, "added")));
        let body = gostruct::to_json_indented(&crate::immunity::ENTRIES, &Val::Slice(Some(es.to_vec())), "  ").unwrap_or_default();
        crate::gopath::mkdir_all(&self.dir, 0o750)?;
        share(&self.dir, 0o750);
        let tmp = format!("{}.tmp", self.index());
        crate::gopath::write_file(&tmp, format!("{body}\n").as_bytes(), 0o640).inspect_err(|_| drop(std::fs::remove_file(&tmp)))?;
        share(&tmp, 0o640);
        crate::gopath::rename(&tmp, &self.index())
    }

    /// Go's `find`: a full fingerprint, or a unique prefix of 8 or more.
    pub fn find(es: &[Val], sha: &str) -> Option<usize> {
        let sha = crate::gotext::to_lower(crate::gotext::trim_space(sha));
        let mut at = None;
        for (n, e) in es.iter().enumerate() {
            let full = s(e, "sha256");
            if full == sha {
                return Some(n);
            }
            if sha.len() >= 8 && full.starts_with(&sha) {
                if at.is_some() {
                    return None;
                }
                at = Some(n);
            }
        }
        at
    }

    /// Go's `KeepAs`: kept as a suspect (or the entry already there).
    pub fn keep_as(&self, path: &str, original: &str, reason: &str, source: &str) -> Result<Val, String> {
        let f = crate::safefs::open_no_links(path, rustix::fs::OFlags::RDONLY, 0)?;
        let b = content(&f, path)?;
        self.keep(&b, original, reason, source, |e| Ok(e.clone()))
    }

    /// Keeps the sample and its entry, a suspect's (or takes the entry already there), then does `mark` with it under the same
    /// lock. The sample is written before the lock is taken: it can be large.
    fn keep<T>(
        &self,
        b: &[u8],
        original: &str,
        reason: &str,
        source: &str,
        mark: impl FnOnce(&mut Val) -> Result<T, String>,
    ) -> Result<T, String> {
        let sha = hex_sha(b);
        let there = |es: &[Val]| es.iter().position(|e| s(e, "sha256") == sha);
        let samples = self.samples();
        // (its own name is for whoever takes away what is left of a hold that was stopped: `Holding`, `sweep`)
        let written = format!("{samples}/.{sha}.{}", std::process::id());
        if there(&self.entries()?).is_none() {
            crate::gopath::mkdir_all(&samples, 0o700)?;
            sweep(&samples);
            // (on a full disk half of it would stay, and take what little room there is)
            crate::gopath::write_file(&written, &gzip(b, &crate::gopath::base(original)), 0o400)
                .inspect_err(|_| drop(std::fs::remove_file(&written)))?;
        }
        let mut new = false;
        let done = self.change(|es| {
            let n = match there(es) {
                Some(n) => n,
                None => {
                    crate::gopath::rename(&written, &self.sample(&sha))?;
                    new = true;
                    let mut e = gostruct::zero(&ENTRY);
                    set(&ENTRY, &mut e, "sha256", Val::Str(sha.clone()));
                    set(&ENTRY, &mut e, "size", Val::Int(b.len() as i64));
                    set(&ENTRY, &mut e, "kind", Val::Str(kind(&b[..b.len().min(512)]).into()));
                    set(&ENTRY, &mut e, "original", Val::Str(original.into()));
                    set(&ENTRY, &mut e, "reason", Val::Str(one_line(reason)));
                    set(&ENTRY, &mut e, "source", Val::Str(source.into()));
                    set(&ENTRY, &mut e, "added", Val::Time(now()));
                    set(&ENTRY, &mut e, "status", Val::Str(SUSPECT.into()));
                    es.push(e);
                    es.len() - 1
                }
            };
            mark(&mut es[n])
        });
        let _ = std::fs::remove_file(&written); // (another kept the same file meanwhile)
        if new && done.is_err() {
            // the index could not be written: a sample without an entry is nobody's
            if let (Ok(_lock), Ok(es)) = (self.lock(), self.entries()) {
                if there(&es).is_none() {
                    let _ = std::fs::remove_file(self.sample(&sha));
                }
            }
        }
        done
    }

    /// Waits until the sample and its entry are on the disk, before the file itself goes: after a power cut there would be neither
    /// (HEI-137). Not for long, `SYNCS` in all for this program: an account can keep the disk busy, and what is taken away may be running.
    fn keep_sample(&self, sha: &str) -> bool {
        static SPENT: std::sync::Mutex<Duration> = std::sync::Mutex::new(Duration::ZERO);
        self.keep_sample_within(&SPENT, sha)
    }

    /// The same with the time that was `spent` on it so far.
    fn keep_sample_within(&self, spent: &std::sync::Mutex<Duration>, sha: &str) -> bool {
        let left = SYNCS.saturating_sub(*spent.lock().unwrap_or_else(|p| p.into_inner()));
        if left.is_zero() {
            return false;
        }
        let began = Instant::now();
        let files = [self.sample(sha), self.index()];
        let keep = || files.iter().try_for_each(|f| crate::safefs::keep_there(f)).map(|()| String::new());
        // (the unit tests take files away on many threads, where a child would hold the locks of the others: `FORKS`)
        let done = if cfg!(test) { keep() } else { apart::within(left, keep) };
        *spent.lock().unwrap_or_else(|p| p.into_inner()) += began.elapsed();
        done.is_ok()
    }

    /// Go's `sampleBytes`: the sample back, checked against its fingerprint.
    pub fn sample_bytes(&self, sha: &str) -> Result<Vec<u8>, String> {
        let p = self.sample(sha);
        // (packed, what does not get smaller gets a little larger)
        let gz = crate::safefs::read_file(&p, MAX_SIZE as u64 + (1 << 20)).map_err(|e| crate::gopath::read_err(&p, &e))?;
        let b = gunzip(&gz)?;
        if hex_sha(&b) != sha {
            return Err("the stored sample doesn't match its fingerprint".into());
        }
        Ok(b)
    }

    /// Go's `Extract`.
    pub fn extract(&self, sha: &str, to: &str) -> Result<(), String> {
        let b = self.sample_bytes(sha)?;
        crate::gopath::write_file(to, &b, 0o600)
    }

    /// The reference's word on each of some stored samples, written out to `tmp` for ClamAV to read, as many in one run as fit
    /// there (its signatures take the longest to load). Each run's answers are given to `told` as soon as they are there.
    fn references(&self, shas: &[&String], tmp: &Temp, told: &mut dyn FnMut(Vec<Answer>)) {
        let at = |n: usize| if n == 0 { format!("{}/sample", tmp.0) } else { format!("{}/sample-{}", tmp.0, n + 1) };
        let (mut asked, mut in_vain): (Vec<usize>, Vec<_>) = (Vec::new(), Vec::new());
        let mut size = 0;
        let mut scan = |asked: &mut Vec<usize>| {
            let paths: Vec<Vec<u8>> = asked.iter().map(|&n| at(n).into_bytes()).collect();
            let answers = ClamAv::new().answers(&paths);
            told(asked.iter().zip(answers).map(|(&n, answer)| (shas[n].clone(), answer)).collect());
            asked.drain(..).for_each(|n| drop(std::fs::remove_file(at(n))));
        };
        for (n, sha) in shas.iter().enumerate() {
            let b = match self.sample_bytes(sha) {
                Ok(b) => b,
                Err(e) => {
                    in_vain.push(((*sha).clone(), Err(e)));
                    continue;
                }
            };
            // (/tmp can be memory: no more of them there at a time than the largest one takes)
            if size + b.len() > MAX_SIZE && !asked.is_empty() {
                scan(&mut asked);
                size = 0;
            }
            let write = || crate::gopath::write_file(&at(n), &b, 0o600).inspect_err(|_| drop(std::fs::remove_file(at(n))));
            let mut written = write();
            if written.is_err() && !asked.is_empty() {
                // there may be room once the others are gone
                scan(&mut asked);
                size = 0;
                written = write();
            }
            match written {
                Err(e) => in_vain.push(((*sha).clone(), Err(e))),
                Ok(()) => {
                    size += b.len();
                    asked.push(n);
                }
            }
        }
        if !asked.is_empty() {
            scan(&mut asked);
        }
        if !in_vain.is_empty() {
            told(in_vain);
        }
    }

    /// Asks ClamAV about samples that are kept already, and writes what it says into their entries, run by run: should this be
    /// stopped, what is known is known. What is not a stranger's comes first, and never in one run with what is: a file can be made
    /// to stop ClamAV. An entry ClamAV gave no answer about stays `unscanned`; the error is why (the first, and of how many more).
    /// `tmp` may be the reason why there is no folder for it: any account can fill /tmp, and that holds up nothing but the answer.
    pub fn judge(&self, shas: &[String], tmp: &Result<Temp, String>) -> Result<(), String> {
        let tmp = tmp.as_ref().map_err(String::clone)?;
        let (es, accounts) = (self.entries()?, Accounts::load());
        let of = |sha: &str| match Self::find(&es, sha) {
            // (what a guest wanted to hand out has no account of this computer)
            Some(n) if s(&es[n], "source") != "limbo" => accounts.whose(i(&es[n], "uid") as u32),
            _ => Whose::Stranger,
        };
        let (theirs, ours): (Vec<&String>, Vec<&String>) = shas.iter().partition(|sha| of(sha) == Whose::Stranger);
        let mut failed: Vec<String> = Vec::new();
        for shas in [ours, theirs] {
            self.references(&shas, tmp, &mut |answers| {
                let written = self.change(|es| {
                    for (sha, answer) in &answers {
                        let Some(n) = Self::find(es, sha) else { continue };
                        let undecided = [HELD, SUSPECT].contains(&s(&es[n], "status").as_str());
                        set(&ENTRY, &mut es[n], "unscanned", Val::Bool(undecided && answer.is_err()));
                        let known = answer.as_ref().ok().filter(|sig| !sig.is_empty() && !sig.starts_with("Heimdall.Immunity."));
                        if let Some(sig) = known.filter(|_| undecided) {
                            set(&ENTRY, &mut es[n], "status", Val::Str(REFERENCE.into()));
                            set(&ENTRY, &mut es[n], "clamav", Val::Str(sig.clone()));
                            set(&ENTRY, &mut es[n], "confirmed", Val::Time(now()));
                        }
                    }
                    Ok(())
                });
                match written {
                    Ok(()) => failed.extend(answers.into_iter().filter_map(|(_, answer)| answer.err())),
                    Err(e) => failed.push(e),
                }
            });
        }
        match failed.len() {
            0 => Ok(()),
            1 => Err(failed.remove(0)),
            n => Err(format!("{} (and {} more files)", failed[0], n - 1)),
        }
    }

    /// Go's `Confirm`.
    pub fn confirm(&self, sha: &str) -> Result<Val, String> {
        let es = self.entries()?;
        let Some(n) = Self::find(&es, sha) else {
            return Err(format!("there's no sample {sha} (heimdalld immunity list)"));
        };
        let full = s(&es[n], "sha256");
        let mut sig = Err("not asked".to_string());
        self.references(&[&full], &Temp::new()?, &mut |answers| answers.into_iter().for_each(|(_, answer)| sig = answer));
        let sig = sig.map_err(|e| format!("the reference (ClamAV) couldn't check it: {e}"))?;
        let known = !sig.is_empty() && !sig.starts_with("Heimdall.Immunity.");
        let e = self.change_one(&full, "the sample was deleted in the meantime", |e| {
            set(&ENTRY, e, "status", Val::Str(if known { REFERENCE } else { IMMUNE }.into()));
            if known {
                set(&ENTRY, e, "clamav", Val::Str(sig));
            }
            set(&ENTRY, e, "confirmed", Val::Time(now()));
            set(&ENTRY, e, "unscanned", Val::Bool(false));
        })?;
        if !known {
            self.export()?;
        }
        Ok(e)
    }

    /// Go's `Forget`.
    pub fn forget(&self, sha: &str) -> Result<(), String> {
        let gone = || format!("no sample {sha}");
        Self::find(&self.entries()?, sha).ok_or_else(gone)?;
        self.change(|es| {
            let e = es.remove(Self::find(es, sha).ok_or_else(gone)?);
            let _ = std::fs::remove_file(self.sample(&s(&e, "sha256")));
            Ok(())
        })?;
        self.export()
    }

    /// Go's `Export`: ClamAV's .hsb file from the immune entries, or none.
    pub fn export(&self) -> Result<(), String> {
        // (an index that never was needs no lock, and leaves no folder)
        let _lock = if std::fs::metadata(&self.dir).is_ok() { Some(self.lock()?) } else { None };
        let es = self.entries()?;
        let mut lines: Vec<String> = es
            .iter()
            .filter(|e| s(e, "status") == IMMUNE)
            .map(|e| format!("{}:{}:{}", s(e, "sha256"), i(e, "size"), sig_name(e)))
            .collect();
        if lines.is_empty() {
            return match std::fs::remove_file(&self.signatures) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(goerr::path("remove", &self.signatures, &e)),
            };
        }
        lines.sort();
        let tmp = format!("{}.tmp", self.signatures);
        crate::gopath::write_file(&tmp, format!("{}\n", lines.join("\n")).as_bytes(), 0o644)?;
        crate::gopath::rename(&tmp, &self.signatures)
    }

    /// The first half of Go's `Hold`: a file into quarantine. The copy is kept and the original removed, which is quick and what
    /// protects; ClamAV is asked after (`judge`), and until then the entry says `unscanned`.
    ///
    /// The path may be an ordinary account's doing: what its process shows, or a file in its folder. So only the very file
    /// whose copy was kept is removed, in the folder it was found in (`safefs::place`), whatever is at the path meanwhile. A
    /// file that is not at its path (a program from a process with folders of its own, one on a file system root does not see)
    /// or cannot be removed stays; then the copy is kept as a suspect and the entry says why. The same for one at a place from which
    /// nothing is ever moved: such a place can be empty after the next start.
    ///
    /// `opened`: the file, when it was opened before (O_PATH is enough), and `path` is only what it was called. `stranger`: the
    /// account that ran it, when that is not hers: only a file of its own is taken from its place, for anybody can start
    /// anybody's program under any name.
    pub fn quarantine(
        &self,
        opened: Option<&std::fs::File>,
        path: &str,
        reason: &str,
        source: &str,
        stranger: Option<u32>,
    ) -> Result<Kept, String> {
        self.take_away(opened, path, reason, source, stranger, never_moved)
    }

    /// `never`: why nothing is moved from a path.
    fn take_away(
        &self,
        opened: Option<&std::fs::File>,
        path: &str,
        reason: &str,
        source: &str,
        stranger: Option<u32>,
        never: impl FnOnce(&str) -> Option<String>,
    ) -> Result<Kept, String> {
        let abs = crate::gopath::abs(path)?;
        let (f, mut place) = match opened {
            // (a process's own link to its program: the path itself is too long to be read)
            Some(o) if abs.starts_with("/proc/") => (reopen(o, &abs)?, Err("its path is longer than can be read".into())),
            Some(o) => {
                let f = reopen(o, &abs)?;
                let place = crate::safefs::place(&abs, &f);
                (f, place)
            }
            None => {
                let plain = |m: std::fs::Metadata| if m.is_file() { Ok(()) } else { Err(format!("{abs}: this isn't a regular file")) };
                let open = || {
                    plain(std::fs::symlink_metadata(&abs).map_err(|e| goerr::path("lstat", &abs, &e))?)?;
                    // (what it is by now is known before it is opened to be read)
                    let f = crate::safefs::open_no_links(path, rustix::fs::OFlags::PATH, 0)?;
                    plain(f.metadata().map_err(|e| goerr::path("stat", &abs, &e))?)?;
                    reopen(&f, &abs)
                };
                let f = match open() {
                    Ok(f) => f,
                    Err(e) => {
                        // gone, as another containment was faster, or this one's first try? then it is held
                        let held = |e: &Val| s(e, "status") == HELD && is_from(e, &abs);
                        let gone = std::fs::symlink_metadata(&abs).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
                        let Some(entry) = (if gone { self.entries()?.into_iter().find(held) } else { None }) else { return Err(e) };
                        let entry = self.change_one(&s(&entry, "sha256"), "forgotten", |e| Left::finished(e, &abs))?;
                        return Ok(Kept { entry, fate: Fate::Moved, left: None });
                    }
                };
                let place = crate::safefs::place(&abs, &f);
                (f, place)
            }
        };
        if let Some(why) = place.is_ok().then(|| never(&abs)).flatten() {
            place = Err(why);
        }
        let b = content(&f, path)?;
        let info = f.metadata().map_err(|e| goerr::path("stat", &abs, &e))?;
        if let Some(uid) = stranger.filter(|uid| place.is_ok() && *uid != info.uid()) {
            place = Err(format!("it belongs to uid {}, and it was uid {uid} that ran it", info.uid()));
        }
        // (nlink 0: deleted, and only a process still has it)
        let deleted = place.is_err() && info.nlink() == 0;
        let taken = Taken {
            path: abs.clone(),
            uid: info.uid().into(),
            gid: info.gid().into(),
            mode: (info.permissions().mode() & 0o777).into(),
            mtime: crate::safefs::mtime_nanos(&info),
            source: source.into(),
            also: Vec::new(),
        };
        let before = self.keep(&b, &abs, reason, source, |e| {
            let status = s(e, "status");
            if [HELD, IMMUNE, REFERENCE].contains(&status.as_str()) {
                // written before the file goes too, as below
                let known = Taken::all(e).into_iter().find(|t| t.path == abs);
                if place.is_ok() {
                    taken.clone().add(e);
                    // (one place more than are named would be said to stay for good)
                    let left = Left::of(e);
                    if s(e, "original") != abs && left.copies.len() < Left::MOST {
                        left.copy(&abs, Some(UNFINISHED)).put(e);
                    }
                }
                return Ok(Some((e.clone(), known)));
            }
            if status == RELEASED && (s(e, "original") == abs || place.is_err()) {
                return Err(format!("{abs} was judged good and released before: left alone"));
            }
            // written before the file goes: should this end between the two, the owner finds it
            let (status, left) = match &place {
                Ok(_) => (HELD, UNFINISHED.into()),
                Err(_) if deleted => (SUSPECT, String::new()),
                Err(why) => (SUSPECT, not_moved(why)),
            };
            set(&ENTRY, e, "status", Val::Str(status.into()));
            Left::own(e, &left);
            set(&ENTRY, e, "unscanned", Val::Bool(true));
            set(&ENTRY, e, "held_at", Val::Time(now()));
            set(&ENTRY, e, "reason", Val::Str(one_line(reason)));
            Taken::put(std::slice::from_ref(&taken), e);
            Ok(None)
        })?;
        if place.is_ok() {
            self.keep_sample(&hex_sha(&b));
        }
        let removed = place.map(|p| p.remove());
        let names = f.metadata().map_or(0, |m| m.nlink());
        let (fate, left) = match removed {
            Ok(Ok(())) => {
                // (counted before too: an overlay goes on counting the lower file's name, which its mark hides)
                let more = names.min(info.nlink().saturating_sub(1));
                (Fate::Moved, (more > 0).then(|| format!("the file had {more} more names (hard links), which weren't removed")))
            }
            // somebody was faster: another containment, or who owns it
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                let left = "it was gone from there when it was to be removed, and may have another name now";
                (Fate::Moved, (names > 0 && names >= info.nlink()).then(|| left.into()))
            }
            Ok(Err(e)) => (Fate::Stays, Some(goerr::path("remove", &abs, &e))),
            Err(_) if deleted => (Fate::Gone, None),
            Err(why) => (Fate::Stays, Some(why)),
        };
        // what the entry says of the file itself
        let own = match (&left, fate) {
            (Some(why), Fate::Stays) => not_moved(why),
            (left, _) => left.clone().unwrap_or_default(),
        };
        let sha = hex_sha(&b);
        let gone = "the sample was deleted in the meantime";
        // it was not taken from there: what is written of that place is as it was before
        let not_taken = |known: Option<Taken>, e: &mut Val| {
            let as_before = |t: Taken| if t.path == abs { known.clone() } else { Some(t) };
            let all: Vec<Taken> = Taken::all(e).into_iter().filter_map(as_before).collect();
            Taken::put(&all, e);
        };
        // since when the inventory knows exactly this file at this place, once it is taken from there
        let seen = |fate: Fate| {
            let known = if fate == Fate::Moved { self.inventory().remove(abs.as_bytes()) } else { None };
            known.filter(|seen| seen.sha256 == sha).map(|seen| seen.first_seen)
        };
        let entry = match before {
            // held from another place: what is to be said of this one is said too
            Some((e, known)) if s(&e, "original") != abs => {
                let seen = seen(fate);
                self.change_one(&sha, gone, |e| {
                    Left::of(e).copy(&abs, left.as_deref().filter(|_| fate == Fate::Stays)).put(e);
                    if fate == Fate::Stays {
                        not_taken(known, e);
                    }
                    // the copy taken first may be the new one, and this one the old
                    let before = t(e, "seen_since");
                    if let Some(at) = seen.filter(|at| before.is_zero() || before.sub(at) > 0) {
                        set(&ENTRY, e, "seen_since", Val::Time(at));
                    }
                })?
            }
            // the same file: it was put back there
            Some((e, known)) if *get(&ENTRY, &e, "report") != Val::Ptr(None) => self.change_one(&sha, gone, |e| {
                Left::own(e, &own);
                if fate == Fate::Stays {
                    not_taken(known, e);
                }
            })?,
            // new, or the second try after a hold that was stopped halfway
            _ => {
                let seen = seen(fate);
                let report = make_report(&b, kind(&b[..b.len().min(512)]));
                self.change_one(&sha, gone, |e| {
                    if fate == Fate::Stays && s(e, "status") == HELD {
                        set(&ENTRY, e, "status", Val::Str(SUSPECT.into()));
                    }
                    Left::own(e, &own);
                    if let Some(at) = seen {
                        set(&ENTRY, e, "seen_since", Val::Time(at));
                    }
                    set(&ENTRY, e, "report", report);
                })?
            }
        };
        // (deleted by another containment, which holds it)
        let fate = if fate == Fate::Gone && s(&entry, "status") == HELD { Fate::Moved } else { fate };
        Ok(Kept { entry, fate, left })
    }

    /// Looks again at the entries whose file was being removed when somebody was stopped, before they are shown: is that very file,
    /// by its content, still where it was? What is gone is said no more; what cannot be told stays as it is written. For
    /// ten seconds altogether, and each apart: the folder can be an account's own.
    pub fn settle(&self) {
        let limit = Duration::from_secs(10);
        let until = Instant::now() + limit;
        for e in self.entries().unwrap_or_default().iter() {
            for Taken { path, .. } in Taken::all(e).into_iter().filter(|t| Left::halfway(e, &t.path)) {
                let left = until.saturating_duration_since(Instant::now()).min(limit / 2);
                let look = || Ok(if gone_from(&path, i(e, "size"), &s(e, "sha256")) { "gone" } else { "there" }.into());
                if apart::within(left, look).is_ok_and(|said| said == "gone") {
                    let _ = self.change_one(&s(e, "sha256"), "forgotten", |e| Left::finished(e, &path));
                }
            }
        }
    }

    /// Go's `Hold`: into quarantine, then asked of ClamAV; and why that gave no answer, if so ("": it did, or it was not asked). A
    /// file that could not be moved is an error, its copy kept.
    pub fn hold(&self, path: &str, reason: &str, source: &str, tmp: &Result<Temp, String>) -> Result<(Val, String), String> {
        self.settle();
        let abs = crate::gopath::abs(path)?;
        if let Some(why) = never_moved(&abs) {
            // (in Go's words)
            return Err(why.strip_prefix("it belongs").map_or_else(|| format!("{abs}: {why}"), |rest| format!("{abs} belongs{rest}")));
        }
        let kept = self.take_away(None, path, reason, source, None, |_| None)?;
        let sha = s(&kept.entry, "sha256");
        let new = unscanned(&kept.entry);
        let trouble = if new { self.judge(std::slice::from_ref(&sha), tmp).err().unwrap_or_default() } else { String::new() };
        match kept.left {
            Some(why) if kept.fate == Fate::Stays => Err(format!("it's kept, but the original couldn't be moved: {why}")),
            _ if !new => Ok((kept.entry, trouble)),
            _ => {
                let mut es = self.entries()?;
                let n = Self::find(&es, &sha).ok_or("the sample is missing from the index")?;
                Ok((es.swap_remove(n), trouble))
            }
        }
    }

    /// Go's `Release`: put back exactly, as its owner, never over a file there now; and to every place it was taken from, each file
    /// as it was there. What does not get back somewhere stays held for that place. It ends at `until` at the latest: first come
    /// the places that are no stranger's, and what a stranger's folder does holds up none of them.
    pub fn release(&self, sha: &str, by: &str, until: Instant) -> Result<Released, String> {
        let mut es = self.entries()?;
        let Some(n) = Self::find(&es, sha) else { return Err(format!("no sample {sha}")) };
        let e = es.swap_remove(n);
        let (status, original, full) = (s(&e, "status"), s(&e, "original"), s(&e, "sha256"));
        if status != HELD && status != SUSPECT {
            return Err(format!(
                "{original} is {status}. Only a file in quarantine can be released (if this was a mistake, forget it first)"
            ));
        }
        let mut done = Released { by: by.into(), back: Vec::new(), left: Vec::new() };
        if status == HELD {
            let mut f = crate::safefs::File { data: self.sample_bytes(&full)?, exclusive: true, ..Default::default() };
            let accounts = Accounts::load();
            let theirs = |t: &Taken| accounts.whose(t.uid as u32) == Whose::Stranger;
            let mut places = Taken::all(&e);
            places.sort_by_key(theirs);
            for t in places {
                (f.mode, f.mtime) = (t.mode as u32, Some(t.mtime));
                let left = until.saturating_duration_since(Instant::now());
                let limit = if theirs(&t) { left.min(STRANGERS_PLACE) } else { left };
                let (uid, gid) = (t.uid as u32, t.gid as u32);
                let put = || match crate::safefs::folder_is_there(&t.path, uid).and_then(|()| crate::safefs::put_as(&t.path, &f, uid, gid))
                {
                    // (put back by a release that was stopped before it was written down)
                    Err(_) if is_back(&t, i(&e, "size"), &full) => crate::safefs::keep_there(&t.path).map(|()| String::new()),
                    other => other.map(|()| String::new()),
                };
                match apart::within(limit, put) {
                    Ok(_) => done.back.push(t.path),
                    Err(e) if e.ends_with(crate::safefs::MOUNTED) => done.left.push(format!("{}: {e}", t.path)),
                    Err(e) => done.left.push(format!("{}: {e} (if something is there now, move it away first)", t.path)),
                }
            }
            if done.back.is_empty() {
                return Ok(done);
            }
        } else {
            done.back.push(original);
        }
        self.change_one(&full, "it was put back, but the sample was deleted in the meantime", |e| {
            // (or it was taken from another place meanwhile)
            let left: Vec<Taken> = Taken::all(e).into_iter().filter(|t| status == HELD && !done.back.contains(&t.path)).collect();
            if !left.is_empty() {
                if done.back.contains(&s(e, "original")) {
                    Left::own(e, "");
                }
                return Taken::put(&left, e);
            }
            set(&ENTRY, e, "status", Val::Str(RELEASED.into()));
            set(&ENTRY, e, "released", Val::Time(now()));
            set(&ENTRY, e, "released_by", Val::Str(by.into()));
            set(&ENTRY, e, "left_in_place", Val::Str(String::new()));
            set(&ENTRY, e, "unscanned", Val::Bool(false));
        })?;
        Ok(done)
    }

    /// Go's `ReleaseIfProven`. That a file was there before says nothing about what it is: one that ClamAV has given no answer about
    /// is asked about first (in `tmp`; None: that was just tried), and stays when it is known, or when there is still no answer.
    /// Where there is no ClamAV the proof has to do.
    pub fn release_if_proven(
        &self,
        sha: &str,
        proof: &Proof,
        tmp: Option<&Result<Temp, String>>,
        until: Instant,
    ) -> Result<Released, String> {
        let entry = || {
            let mut es = self.entries()?;
            let n = Self::find(&es, sha).ok_or_else(|| format!("no sample {sha}"))?;
            Ok::<Val, String>(es.swap_remove(n))
        };
        // (in Go's words: of a confirmed one it says that there is no proof)
        let known = |e: &Val| judged(e).filter(|_| s(e, "status") == REFERENCE);
        let e = entry()?;
        if let Some(why) = known(&e) {
            return Err(why);
        }
        let full = s(&e, "sha256");
        let why = proof.check(&e).ok_or(NO_PROOF)?;
        if unscanned(&e) && ClamAv::new().available() {
            let trouble = tmp.and_then(|tmp| self.judge(std::slice::from_ref(&full), tmp).err());
            let e = entry()?;
            if let Some(why) = known(&e) {
                return Err(format!("it was there before, but {why}"));
            }
            if unscanned(&e) {
                let trouble = trouble.map(|t| format!(" ({t})")).unwrap_or_default();
                return Err(format!(
                    "it was there before, but ClamAV gave no answer about it{trouble}, so it stays. To put it back anyway: sudo heimdalld immunity release {}",
                    short(&full)
                ));
            }
        }
        self.release(&full, &format!("proof: {why}"), until)
    }

    /// Go's `TakeFromLimbo`.
    pub fn take_from_limbo(&self, held_dir: &str, sha: &str) -> Result<Val, String> {
        let sha = crate::gotext::to_lower(crate::gotext::trim_space(sha));
        if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            return Err(format!("{} isn't a full SHA-256 (64 hex characters)", crate::gotext::quote(&sha)));
        }
        let path = crate::gopath::join(&[held_dir, &sha]);
        hash_is(&path, &sha)?;
        let f = crate::safefs::open_no_links(&path, rustix::fs::OFlags::RDONLY, 0)?;
        let b = content(&f, &path)?;
        let report = make_report(&b, kind(&b[..b.len().min(512)]));
        // (in one with the entry: should this end here, it does not look as if ClamAV had been asked)
        let e = self.keep(&b, &path, "Limbo held it, because a guest tried to hand it out and ClamAV detected it", "limbo", |e| {
            if s(e, "status") == SUSPECT && s(e, "source") == "limbo" {
                set(&ENTRY, e, "report", report);
                set(&ENTRY, e, "unscanned", Val::Bool(true));
            }
            Ok(e.clone())
        })?;
        let got = s(&e, "sha256");
        if got != sha {
            return Err(format!("{path} changed while it was read (now {got}): kept as a suspect, check Limbo's folder"));
        }
        if s(&e, "status") != SUSPECT || s(&e, "source") != "limbo" {
            return Ok(e);
        }
        // (without an answer the entry goes on saying so, and the next run asks again)
        let _ = self.judge(std::slice::from_ref(&sha), &Temp::new());
        let mut es = self.entries()?;
        let n = Self::find(&es, &sha).ok_or_else(|| format!("sample {sha} missing from the index right after it was kept"))?;
        Ok(es.swap_remove(n))
    }

    fn inventory_path(&self) -> String {
        crate::gopath::join(&[&self.dir, "inventory.json"])
    }

    /// Go's `Inventory`: the file as far as it reads; keys are the paths.
    pub fn inventory(&self) -> BTreeMap<Vec<u8>, Seen> {
        let mut inv = BTreeMap::new();
        let Ok(b) = crate::state::read(self.inventory_path()) else { return inv };
        let Ok(doc) = crate::gojson::parse(&b) else { return inv };
        let crate::gojson::Value::Object(m) = &doc else { return inv };
        for (k, v) in m {
            let mut val = gostruct::zero(&SEEN);
            let mut cx = gostruct::Ctx { top: "Seen", first: None };
            gostruct::read(&SEEN, v, &mut val, "", &mut cx);
            inv.insert(k.clone().into_bytes(), Seen::from_val(&val));
        }
        inv
    }

    /// Go's `TakeInventory`: the programs under the roots, with their hashes and first sightings.
    pub fn take_inventory(&self, roots: &[&str]) -> Result<usize, String> {
        let old = self.inventory();
        let now = now();
        let mut inv: BTreeMap<Vec<u8>, Seen> = BTreeMap::new();
        for pattern in roots {
            for root in glob(pattern) {
                walk_inventory(&root, &old, now, &mut inv);
            }
        }
        crate::gopath::mkdir_all(&self.dir, 0o750)?;
        share(&self.dir, 0o750);
        let mut out = String::from("{");
        for (n, (k, v)) in inv.iter().enumerate() {
            if n > 0 {
                out.push(',');
            }
            crate::gojson::write_str(&mut out, &crate::gotext::lossy(k));
            out.push(':');
            out.push_str(&gostruct::to_json(&SEEN, &v.to_val()).unwrap_or_default());
        }
        out.push('}');
        let tmp = format!("{}.tmp", self.inventory_path());
        crate::gopath::write_file(&tmp, out.as_bytes(), 0o600)?;
        crate::gopath::rename(&tmp, &self.inventory_path())?;
        Ok(inv.len())
    }

    /// Go's `Analyze`: the sample sent to Limbo, what came back kept with it.
    pub fn analyze(&self, sha: &str, l: &Limbo) -> Result<Val, String> {
        let es = self.entries()?;
        let Some(n) = Self::find(&es, sha) else { return Err(format!("no sample {sha}")) };
        let full = s(&es[n], "sha256");
        let a = l.run(self, &full);
        self.change_one(&full, "the sample was deleted during its analysis", |e| {
            set(&ENTRY, e, "analysis", Val::Ptr(Some(Box::new(a.clone()))));
        })?;
        Ok(a)
    }
}

/// The file `o` (O_PATH), to be read.
fn reopen(o: &std::fs::File, path: &str) -> Result<std::fs::File, String> {
    crate::safefs::reopen(o).map_err(|e| goerr::path("open", path, &e))
}

/// What an entry says of a file that is still where it was.
fn not_moved(why: &str) -> String {
    format!("not moved: {}", Left::word(why))
}

/// Why a file at `path` is never moved from there, if it is so.
fn never_moved(path: &str) -> Option<String> {
    if let Some(p) = NEVER.iter().find(|p| path.starts_with(**p)) {
        return Some(format!("files under {p} are never moved"));
    }
    owned_by_package(path).map(|pkg| format!("it belongs to the package {pkg}: never moved (sudo pacman -Qkk {pkg} checks it)"))
}

/// Whether the file of `size` with that content is at its place again, its account's and with its mode. Not when it cannot be told.
fn is_back(t: &Taken, size: i64, sha: &str) -> bool {
    let as_it_was = |m: &std::fs::Metadata| {
        let (uid, gid, mode) = (m.uid().into(), m.gid().into(), i64::from(m.permissions().mode() & 0o777));
        m.is_file() && m.len() as i64 == size && (uid, gid, mode) == (t.uid, t.gid, t.mode)
    };
    std::fs::symlink_metadata(&t.path).is_ok_and(|m| as_it_was(&m))
        && crate::safefs::open_no_links(&t.path, rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK, 0)
            .and_then(|f| content(&f, &t.path))
            .is_ok_and(|b| hex_sha(&b) == sha)
}

/// Whether the file of `size` with that content is no longer at `path`. Not when it cannot be told.
fn gone_from(path: &str, size: i64, sha: &str) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    match std::fs::symlink_metadata(path) {
        Err(e) => matches!(e.kind(), NotFound | NotADirectory),
        Ok(m) if !m.is_file() || m.len() as i64 != size => true,
        Ok(_) => crate::safefs::open_no_links(path, rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK, 0)
            .and_then(|f| content(&f, path))
            .is_ok_and(|b| hex_sha(&b) != sha),
    }
}

/// What an open file holds, if immunity can keep it; `path` for the errors.
fn content(f: &std::fs::File, path: &str) -> Result<Vec<u8>, String> {
    let m = f.metadata().map_err(|e| goerr::path("stat", path, &e))?;
    if !m.is_file() {
        return Err(format!("{path}: this isn't a regular file"));
    }
    let too_large = || format!("{path}: larger than {} MiB", MAX_SIZE >> 20);
    if m.len() > MAX_SIZE as u64 {
        return Err(too_large()); // (not read: an account can make a file of any size)
    }
    let mut b = Vec::new();
    f.take(MAX_SIZE as u64 + 1).read_to_end(&mut b).map_err(|e| goerr::path("read", path, &e))?;
    if b.len() > MAX_SIZE {
        return Err(too_large());
    }
    if b.len() < MIN_SIZE {
        return Err(format!("{path}: this is only {} bytes, and a fingerprint of such a small file would match harmless files", b.len()));
    }
    Ok(b)
}

/// Removes samples somebody was stopped at writing (hidden names, a day old).
fn sweep(samples: &str) {
    let old = |m: std::fs::Metadata| m.modified().is_ok_and(|t| t.elapsed().is_ok_and(|a| a.as_secs() > 24 * 3600));
    for e in std::fs::read_dir(samples).into_iter().flatten().flatten() {
        if e.file_name().as_bytes().starts_with(b".") && e.metadata().is_ok_and(old) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Go's `OwnedByPackage`: the package that owns a path (pacman -Qoq).
pub fn owned_by_package(path: &str) -> Option<String> {
    let out = std::process::Command::new("pacman").args(["-Qoq", path]).stderr(std::process::Stdio::null()).output().ok()?;
    out.status.success().then(|| crate::gotext::trim_space(&crate::gotext::lossy(&out.stdout)).to_string())
}

pub fn hex_sha(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// Go's `hashIs`.
fn hash_is(path: &str, sha: &str) -> Result<(), String> {
    use sha2::Digest;
    let mut f = crate::safefs::open_no_links(path, rustix::fs::OFlags::RDONLY, 0)?;
    let m = f.metadata().map_err(|e| goerr::path("stat", path, &e))?;
    if !m.is_file() {
        return Err(format!("{path}: this isn't a regular file"));
    }
    let mut h = sha2::Sha256::new();
    let mut n = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let k = (&mut f).take((MAX_SIZE + 1 - n) as u64).read(&mut buf).map_err(|e| goerr::path("read", path, &e))?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k;
        if n > MAX_SIZE {
            break;
        }
    }
    if n > MAX_SIZE {
        return Err(format!("{path}: larger than {} MiB, not kept", MAX_SIZE >> 20));
    }
    let got: String = h.finalize().iter().map(|x| format!("{x:02x}")).collect();
    if got != sha {
        return Err(format!("{path} doesn't hash to its name (it hashes to {got}): not taken"));
    }
    Ok(())
}

// ---- proofs

/// The owner's signed list and the behaviour files (Go: proofFuncs), read once.
pub struct Proof {
    signed: Option<crate::trust::Manifest>,
    watch: crate::trust::WatchList,
}

impl Proof {
    pub fn load() -> Proof {
        let ts = crate::trust::Store::new(crate::trust::DEFAULT_DIR);
        Proof { signed: ts.load().ok(), watch: ts.watch() }
    }

    /// Go's `Proof`.
    pub fn check(&self, e: &Val) -> Option<String> {
        if s(e, "status") != HELD {
            return None;
        }
        // (a release puts it back to every place it was taken from, so every place counts; Go knows the first one only)
        let (from, sha) = (places(e), s(e, "sha256"));
        let signed =
            |is: &dyn Fn(&crate::trust::Manifest, &str) -> bool| self.signed.as_ref().is_some_and(|m| from.iter().any(|path| is(m, path)));
        if signed(&|m, path| m.matches(path, &sha)) {
            return Some("you signed exactly this content (trust list)".into());
        }
        // (or he signed another content for that place, which goes back there)
        if from.iter().any(|path| self.watch.watches(path)) || signed(&|m, path| m.has(path)) {
            return None;
        }
        let (seen, held) = (t(e, "seen_since"), t(e, "held_at"));
        if !seen.is_zero() && held.sub(&seen) >= MIN_AGE {
            return Some(format!(
                "exactly this file has been on your computer since {} (Heimdall's inventory)",
                seen.local().format("2006-01-02 15:04")
            ));
        }
        None
    }
}

// ---- the inventory

static SEEN: Ty = Ty::Struct(
    "immunity.Seen",
    &[
        gostruct::Field("sha256", &Ty::Str, false),
        gostruct::Field("size", &Ty::Int, false),
        gostruct::Field("mtime", &Ty::Int, false),
        gostruct::Field("first_seen", &Ty::Time, false),
        gostruct::Field("last_seen", &Ty::Time, false),
    ],
);

/// One file of the inventory.
#[derive(Clone, Debug)]
pub struct Seen {
    pub sha256: String,
    pub size: i64,
    pub mtime: i64,
    pub first_seen: Time,
    pub last_seen: Time,
}

impl Seen {
    fn from_val(v: &Val) -> Seen {
        let g = |n: &str| get(&SEEN, v, n).clone();
        Seen {
            sha256: match g("sha256") {
                Val::Str(s) => s,
                _ => String::new(),
            },
            size: match g("size") {
                Val::Int(n) => n,
                _ => 0,
            },
            mtime: match g("mtime") {
                Val::Int(n) => n,
                _ => 0,
            },
            first_seen: match g("first_seen") {
                Val::Time(t) => t,
                _ => Time::default(),
            },
            last_seen: match g("last_seen") {
                Val::Time(t) => t,
                _ => Time::default(),
            },
        }
    }
    fn to_val(&self) -> Val {
        Val::Struct(vec![
            Val::Str(self.sha256.clone()),
            Val::Int(self.size),
            Val::Int(self.mtime),
            Val::Time(self.first_seen),
            Val::Time(self.last_seen),
        ])
    }
}

/// Go's `filepath.Glob` for the inventory's patterns (a `*` in a folder name).
pub fn glob(pattern: &str) -> Vec<Vec<u8>> {
    let has_meta = |p: &[u8]| p.iter().any(|c| matches!(c, b'*' | b'?' | b'[' | b'\\'));
    let p = pattern.as_bytes();
    if !has_meta(p) {
        return if std::fs::symlink_metadata(pattern).is_ok() { vec![p.to_vec()] } else { Vec::new() };
    }
    let (dir, file) = match p.iter().rposition(|&c| c == b'/') {
        Some(i) => (&p[..=i], &p[i + 1..]),
        None => (&b""[..], p),
    };
    let dir = match dir {
        b"" => b".".to_vec(),
        b"/" => b"/".to_vec(),
        d => d[..d.len() - 1].to_vec(),
    };
    let dirs = if has_meta(&dir) { glob(&String::from_utf8_lossy(&dir)) } else { vec![dir] };
    let mut out = Vec::new();
    for d in dirs {
        let Ok(m) = std::fs::metadata(OsStr::from_bytes(&d)) else { continue };
        if !m.is_dir() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(OsStr::from_bytes(&d)) else { continue };
        let mut names: Vec<Vec<u8>> = rd.flatten().map(|e| e.file_name().into_vec()).collect();
        names.sort();
        for n in names {
            if super::gomatch::go_match(file, &n) == Some(true) {
                let mut j = d.clone();
                j.push(b'/');
                j.extend_from_slice(&n);
                out.push(super::scan::clean_bytes(&j));
            }
        }
    }
    out
}

const MAX_INVENTORY_FILES: usize = 50000;
const MAX_INVENTORY_BYTES: u64 = 128 << 20;

/// Everything beneath `root`, each folder's entries by name. The folders still to go into are a list: an account can lay two thousand
/// into one another, too many for a function that calls itself.
fn walk_inventory(root: &[u8], old: &BTreeMap<Vec<u8>, Seen>, now: Time, inv: &mut BTreeMap<Vec<u8>, Seen>) {
    let mut left = vec![(root.to_vec(), None)];
    while let Some((p, ft)) = left.pop() {
        if inv.len() >= MAX_INVENTORY_FILES {
            return;
        }
        // (the first by name is the next one taken)
        left.extend(take_stock(&p, ft, old, now, inv).into_iter().rev());
    }
}

type Entry = (Vec<u8>, Option<std::fs::FileType>);

/// Puts the file `p` into the inventory when it belongs there; for a folder what is in it.
fn take_stock(
    p: &[u8],
    ft: Option<std::fs::FileType>,
    old: &BTreeMap<Vec<u8>, Seen>,
    now: Time,
    inv: &mut BTreeMap<Vec<u8>, Seen>,
) -> Vec<Entry> {
    let none = Vec::new();
    let os = OsStr::from_bytes(p);
    let ft = match ft {
        Some(t) => t,
        None => match std::fs::symlink_metadata(os) {
            Ok(m) => m.file_type(),
            Err(_) => return none,
        },
    };
    if ft.is_dir() {
        let Ok(rd) = std::fs::read_dir(os) else { return none };
        let mut ents: Vec<Entry> = rd.flatten().map(|e| (e.file_name().into_vec(), e.file_type().ok())).collect();
        ents.sort_by(|a, b| a.0.cmp(&b.0));
        let within = |name: Vec<u8>| super::scan::clean_bytes(&[p, b"/", &name].concat());
        return ents.into_iter().map(|(name, t)| (within(name), t)).collect();
    }
    if !ft.is_file() {
        return none;
    }
    let Ok(m) = std::fs::symlink_metadata(os) else { return none };
    if m.size() > MAX_INVENTORY_BYTES {
        return none;
    }
    let ext = {
        let base = p.rsplit(|&c| c == b'/').next().unwrap_or(p);
        base.iter().rposition(|&c| c == b'.').map(|i| &base[i..]).unwrap_or(b"")
    };
    if m.permissions().mode() & 0o111 == 0 && ext != b".service" && ext != b".timer" && ext != b".desktop" {
        return none;
    }
    let mt = crate::safefs::mtime_nanos(&m);
    if let Some(o) = old.get(p) {
        if o.size == m.size() as i64 && o.mtime == mt {
            let mut o = o.clone();
            o.last_seen = now;
            inv.insert(p.to_vec(), o);
            return none;
        }
    }
    // (an account may have laid something else there since the look)
    let hashed = crate::safefs::open_plain(os).and_then(|f| crate::safefs::hash(f, MAX_INVENTORY_BYTES));
    let Ok(Some(sum)) = hashed else { return none };
    let first = match old.get(p) {
        Some(o) if o.sha256 == sum => o.first_seen,
        _ => now,
    };
    inv.insert(p.to_vec(), Seen { sha256: sum, size: m.size() as i64, mtime: mt, first_seen: first, last_seen: now });
    none
}

// ---- Limbo

/// How an analysis reaches Limbo (Go: immunity.Limbo).
pub struct Limbo {
    pub socket: String,
    pub inbox: String,
    pub profile: String,
    pub command: String,
    pub wait: std::time::Duration,
    pub poll: std::time::Duration,
    /// How long a request may wait to be let in, and then for each part of the answer.
    pub answers: std::time::Duration,
}

impl Limbo {
    /// Go's `DefaultLimbo`.
    pub fn default_limbo() -> Limbo {
        Limbo {
            socket: "/run/limbo/admin.sock".into(),
            inbox: "/var/lib/limbo/inbox".into(),
            profile: "malware-analysis".into(),
            command: "limbo-decompile triage sample; echo; echo '== functions'; limbo-decompile functions sample".into(),
            wait: std::time::Duration::from_secs(25 * 60),
            poll: std::time::Duration::from_secs(3),
            answers: std::time::Duration::from_secs(30),
        }
    }

    /// One HTTP request over Limbo's admin socket; Go's error text when it does not answer.
    fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Vec<u8>), String> {
        let verb = format!("{}{}", &method[..1], method[1..].to_ascii_lowercase());
        let wrap = |what: String| format!("{verb} \"http://limbo{path}\": {what}");
        let mut c = crate::response::connect(&self.socket, self.answers)
            .map_err(|e| wrap(format!("dial unix {}: connect: {}", self.socket, goerr::text(&e))))?;
        let _ = c.set_read_timeout(Some(self.answers));
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: limbo\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n");
        match body {
            Some(b) => req.push_str(&format!("Content-Length: {}\r\nContent-Type: application/json\r\n\r\n{b}", b.len())),
            None => req.push_str("\r\n"),
        }
        c.write_all(req.as_bytes()).map_err(|e| wrap(goerr::text(&e)))?;
        let mut raw = Vec::new();
        let _ = c.read_to_end(&mut raw);
        let r = crate::response::parse_reply(&raw, 1 << 20).ok_or_else(|| wrap("malformed HTTP response".into()))?;
        Ok((r.status, r.body))
    }

    /// Go's `Limbo.run`: what the analysis became (an Analysis value).
    fn run(&self, st: &Store, sha: &str) -> Val {
        self.take_apart(st.sample_bytes(sha), &format!("{sha}.sample"))
    }

    /// An analysis of this file, which is no sample of the store's: its status, Limbo's run, the error and the output. `name`: what
    /// the copy is called in Limbo's inbox meanwhile.
    pub fn examine(&self, sample: &[u8], name: &str) -> (String, String, String, String) {
        analysis_fields(&self.take_apart(Ok(sample.to_vec()), name))
    }

    fn take_apart(&self, sample: Result<Vec<u8>, String>, name: &str) -> Val {
        let mut a = gostruct::zero(analysis_ty());
        let at = analysis_ty();
        set(at, &mut a, "time", Val::Time(now()));
        set(at, &mut a, "profile", Val::Str(self.profile.clone()));
        let fail = |mut a: Val, status: &str, msg: String| {
            set(at, &mut a, "status", Val::Str(status.into()));
            set(at, &mut a, "error", Val::Str(msg));
            a
        };
        let b = match sample {
            Ok(b) => b,
            Err(e) => return fail(a, "failed", format!("the sample couldn't be read: {e}")),
        };
        let path = crate::gopath::join(&[&self.inbox, name]);
        if let Err(e) = crate::gopath::write_file(&path, &b, 0o600) {
            return fail(a, "unavailable", format!("Limbo's inbox: {e} (is Limbo installed and running?)"));
        }
        struct Rm(String);
        impl Drop for Rm {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _rm = Rm(path);
        let mut body = String::from("{\"command\":");
        crate::gojson::write_str(&mut body, &self.command);
        body.push_str(",\"profile\":");
        crate::gojson::write_str(&mut body, &self.profile);
        body.push_str(",\"sample\":");
        crate::gojson::write_str(&mut body, name);
        body.push_str(",\"timeout_seconds\":900}");
        let (status, rb) = match self.call("POST", "/v1/sample-runs", Some(&body)) {
            Ok(r) => r,
            Err(e) => return fail(a, "unavailable", format!("Limbo isn't responding: {e}")),
        };
        let started = crate::gojson::parse_first(&rb[..rb.len().min(64 << 10)]).unwrap_or_default();
        let member = |v: &crate::gojson::Value, k: &str| match v {
            crate::gojson::Value::Object(m) => m.iter().rev().find(|(key, _)| key == k).map(|(_, v)| v.clone()),
            _ => None,
        };
        let id = match &member(&started, "id") {
            Some(crate::gojson::Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        if status != 202 || id.is_empty() {
            let why = match &member(&started, "error") {
                None | Some(crate::gojson::Value::Null) => "<nil>".to_string(),
                Some(crate::gojson::Value::String(s)) => s.clone(),
                Some(crate::gojson::Value::Bool(b)) => b.to_string(),
                Some(crate::gojson::Value::Number(n)) => crate::gotext::parse_float(n).map_or(n.clone(), |f| format!("{f}")),
                Some(other) => {
                    let mut o = String::new();
                    crate::gojson::write_value(&mut o, other);
                    o
                }
            };
            return fail(a, "unavailable", format!("Limbo refused the analysis: {why}"));
        }
        set(at, &mut a, "run_id", Val::Str(id.clone()));
        let deadline = std::time::Instant::now() + self.wait;
        while std::time::Instant::now() < deadline {
            std::thread::sleep(self.poll);
            let Ok((_, rb)) = self.call("GET", &format!("/v1/runs/{id}"), None) else { continue };
            let Ok(v) = crate::gojson::parse_first(&rb[..rb.len().min(1 << 20)]) else { continue };
            let Ok(Some(m)) = crate::gojson::struct_members(&v, &["status", "stdout", "stderr", "error"], "") else { continue };
            let mut f = [String::new(), String::new(), String::new(), String::new()];
            let mut bad = false;
            for (k, x) in m {
                match x {
                    crate::gojson::Value::String(s) => f[k] = s.clone(),
                    crate::gojson::Value::Null => {}
                    _ => bad = true,
                }
            }
            if bad || f[0] == "running" {
                continue;
            }
            let mut out = f[1].clone();
            if !f[2].is_empty() {
                out.push_str("\n== messages\n");
                out.push_str(&f[2]);
            }
            let ob = out.as_bytes();
            let out = if ob.len() > 60 << 10 { format!("{}\n[cut]", to_valid_utf8(&ob[..60 << 10])) } else { out };
            // what it tried through Limbo's sinkhole, after the output (HEI-5)
            let out = out + &sinkhole_section(&v);
            set(at, &mut a, "status", Val::Str(f[0].clone()));
            set(at, &mut a, "output", Val::Str(to_valid_utf8(out.as_bytes())));
            set(at, &mut a, "error", Val::Str(f[3].clone()));
            return a;
        }
        fail(a, "timeout", "the analysis didn't finish in time".into())
    }
}

/// What a sealed run tried through Limbo's sinkhole (HEI-5; only in the Rust heimdalld, newer than the port), for the
/// analysis kept with a held file: each name and connection on a line (guest data, quoted and cut as the alerts write them),
/// at most 32, and how many more were counted but not recorded. Empty when the run tried nothing.
pub fn sinkhole_section(result: &crate::gojson::Value) -> String {
    use crate::gojson::Value;
    fn member<'v>(v: &'v Value, k: &str) -> Option<&'v Value> {
        match v {
            Value::Object(m) => m.iter().rev().find(|(key, _)| key == k).map(|(_, v)| v),
            _ => None,
        }
    }
    let Some(sh) = member(result, "sinkhole") else { return String::new() };
    let Some(Value::Array(recs)) = member(sh, "records") else { return String::new() };
    let mut lines = Vec::new();
    for r in recs {
        let Value::Object(m) = r else { continue };
        let mut fields = crate::event::Fields::new();
        for (k, v) in m {
            if let Value::String(s) = v {
                fields.insert(k.clone(), s.clone());
            }
        }
        let kind = fields.get("kind").cloned().unwrap_or_default();
        if kind != "sinkhole.dns" && kind != "sinkhole.connect" {
            continue;
        }
        let e = crate::event::Event { fields, ..Default::default() };
        lines.push(crate::detect::simple::sinkhole_target(&kind, &e).0);
    }
    if lines.is_empty() {
        return String::new();
    }
    let more = lines.len().saturating_sub(32);
    lines.truncate(32);
    let mut s = String::from("\n== the sinkhole: what the app tried to reach (guest data; nothing left your computer)\n");
    for l in lines {
        s.push_str(&l);
        s.push('\n');
    }
    if more > 0 {
        s.push_str(&format!("... and {more} more\n"));
    }
    if let Some(Value::String(n)) = member(sh, "totals").and_then(|t| member(t, "unrecorded")) {
        if n != "0" && !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()) {
            s.push_str(&format!("({n} more were counted but not recorded)\n"));
        }
    }
    s
}

/// The Analysis type (the `analysis` field of an entry).
fn analysis_ty() -> &'static Ty {
    match &fields(&ENTRY)[idx(&ENTRY, "analysis")].1 {
        Ty::Ptr(t) => t,
        _ => unreachable!(),
    }
}

/// The status and output of an analysis value.
pub fn analysis_fields(a: &Val) -> (String, String, String, String) {
    let at = analysis_ty();
    let g = |n: &str| match get(at, a, n) {
        Val::Str(s) => s.clone(),
        _ => String::new(),
    };
    (g("status"), g("run_id"), g("error"), g("output"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HEI-145: while as many wait at Limbo's socket as it lets wait, the kernel holds a connect back for as long as it takes.
    #[test]
    fn a_limbo_that_takes_nobody_in_is_not_waited_for() {
        use std::os::fd::AsRawFd;
        let socket = std::env::temp_dir().join(format!("hd-adm-{}.sock", std::process::id())).to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&socket);
        let l = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        // SAFETY: the listener's own descriptor; asked again, it lets fewer wait
        assert_eq!(unsafe { libc::listen(l.as_raw_fd(), 0) }, 0);
        let _waits = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        let limbo = Limbo { socket: socket.clone(), answers: Duration::from_millis(300), ..Limbo::default_limbo() };
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || tell.send(limbo.call("GET", "/v1/sample-runs/1", None).map(|(status, _)| status)));
        let got = told.recv_timeout(Duration::from_secs(20)).expect("the call came back");
        assert_eq!(got, Err(format!("Get \"http://limbo/v1/sample-runs/1\": dial unix {socket}: connect: connection timed out")));
        let _ = std::fs::remove_file(&socket);
    }

    /// HEI-132: two thousand folders in one another, which an account can lay, on a stack that has no room for a function calling itself
    /// that often.
    #[test]
    fn a_deep_tree_is_walked_to_its_end() {
        let top = std::env::temp_dir().join(format!("heimdall-deep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir(&top).unwrap();
        let mut deep = top.clone();
        // (as deep as a path may be)
        while deep.as_os_str().len() < 4070 {
            deep.push("d");
            std::fs::create_dir(&deep).unwrap();
        }
        let program = |p: std::path::PathBuf| {
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p.into_os_string().into_vec()
        };
        let mut made = [program(top.join("a")), program(deep.join("p")), program(top.join("z"))];
        made.sort();
        let root = top.clone().into_os_string().into_vec();
        let walked = std::thread::Builder::new().stack_size(256 << 10).spawn(move || {
            let mut inv = BTreeMap::new();
            walk_inventory(&root, &BTreeMap::new(), now(), &mut inv);
            inv.into_keys().collect::<Vec<_>>()
        });
        assert!(walked.unwrap().join().unwrap() == made);
        std::fs::remove_dir_all(&top).unwrap();
    }

    /// A store of its own, and a folder for files, in one temporary folder. Each test that makes one says first whether anything is
    /// forked off in it (`FORKS`): the children of another test would hold the index's lock for as long as they live.
    struct Made(String, Store);

    impl Made {
        fn new(tag: &str) -> Made {
            let d = std::env::temp_dir().join(format!("heimdall-store-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("files/other")).unwrap();
            let d = d.to_string_lossy().into_owned();
            let st = Store { dir: format!("{d}/store"), signatures: format!("{d}/signatures.hsb") };
            telling(); // (a child that is forked off while another test's thread builds it waits for it for ever)
            Made(d, st)
        }

        /// A file with content of its own, long enough to be kept.
        fn file(&self, name: &str, what: &str) -> String {
            let p = format!("{}/files/{name}", self.0);
            std::fs::write(&p, format!("{what}: {}", "something to keep ".repeat(8))).unwrap();
            p
        }

        fn quarantine(&self, opened: Option<&std::fs::File>, path: &str) -> Kept {
            self.1.quarantine(opened, path, "a test", "containment", None).unwrap()
        }

        /// The entry of a file with that content, as it was before `quarantine` finished with it.
        fn halfway(&self, path: &str) -> String {
            let sha = s(&self.quarantine(None, path).entry, "sha256");
            let unfinished = |e: &mut Val| {
                Left::own(e, UNFINISHED);
                set(&ENTRY, e, "report", Val::Ptr(None));
            };
            self.1.change_one(&sha, "gone", unfinished).unwrap();
            sha
        }

        fn left(&self, sha: &str) -> String {
            let es = self.1.entries().unwrap();
            s(&es[Store::find(&es, sha).unwrap()], "left_in_place")
        }

        /// Where the file is back.
        fn release(&self, sha: &str) -> Vec<String> {
            let done = self.1.release(sha, "owner", Instant::now() + Duration::from_secs(60)).unwrap();
            assert!(done.left.is_empty(), "{:?}", done.left);
            done.back
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn there(p: &str) -> bool {
        std::fs::symlink_metadata(p).is_ok()
    }

    /// HEI-124: many holds at once, and each finds its entry in the index after.
    #[test]
    fn holds_at_once_all_keep_their_entries() {
        let _closed = apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("at-once");
        let files: Vec<String> = (0..8).map(|n| m.file(&format!("f{n}"), &format!("file {n}"))).collect();
        std::thread::scope(|sc| files.iter().for_each(|f| drop(sc.spawn(|| m.quarantine(None, f)))));
        let es = m.1.entries().unwrap();
        assert_eq!(es.iter().filter(|e| s(e, "status") == HELD).count(), files.len());
        assert!(files.iter().all(|f| !there(f)));
        let samples: Vec<_> = std::fs::read_dir(format!("{}/samples", m.1.dir)).unwrap().flatten().map(|e| e.file_name()).collect();
        assert!(samples.len() == files.len() && samples.iter().all(|n| !n.as_bytes().starts_with(b".")), "{samples:?}");
    }

    /// Somebody hangs with the lock in his hand: the next gives up, says so, and has moved nothing.
    #[test]
    fn who_hangs_with_the_lock_is_not_waited_for_for_ever() {
        let _closed = apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("hung");
        let hung = m.1.lock().unwrap();
        let (f, since) = (m.file("f", "a file"), std::time::Instant::now());
        let e = m.1.quarantine(None, &f, "a test", "containment", None).err().unwrap();
        assert!(e.ends_with("immunity.lock: another program has held its lock for 10 seconds"), "{e}");
        assert!(since.elapsed() < std::time::Duration::from_secs(20) && there(&f));
        drop(hung);
        assert!(m.quarantine(None, &f).fate == Fate::Moved);
    }

    /// HEI-124: what a process says its program is called need not be where that file is for root. Whatever lies there stays; the
    /// copy is kept, and the entry says why the original was not removed.
    #[test]
    fn only_the_very_file_is_removed() {
        let _closed = apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("very-file");
        let (program, lock) = (m.file("program", "a program"), m.file("lock", "the containment's lock"));
        let f = std::fs::File::open(&program).unwrap();
        let k = m.quarantine(Some(&f), &lock);
        assert!(k.fate == Fate::Stays && there(&lock) && there(&program));
        assert_eq!((s(&k.entry, "status").as_str(), k.left.as_deref()), (SUSPECT, Some("another file is at that path")));
        assert_eq!(s(&k.entry, "left_in_place"), "not moved: another file is at that path");
        assert_eq!(m.1.sample_bytes(&s(&k.entry, "sha256")).unwrap(), std::fs::read(&program).unwrap());

        // its folder replaced by a link after it was opened
        let moved = m.file("other/moved", "another program");
        let f = std::fs::File::open(&moved).unwrap();
        let (folder, away) = (format!("{}/files/other", m.0), format!("{}/files/away", m.0));
        std::fs::rename(&folder, &away).unwrap();
        std::os::unix::fs::symlink(&away, &folder).unwrap();
        let k = m.quarantine(Some(&f), &moved);
        assert!(k.fate == Fate::Stays && there(&format!("{away}/moved")), "{:?}", k.left);
        assert!(m.1.quarantine(None, &moved, "a test", "owner", None).is_err(), "nor by its path");

        // deleted: there is nothing to remove, and nothing in its place; the copy is what is left
        let gone = m.file("gone", "a deleted program");
        let f = std::fs::File::open(&gone).unwrap();
        std::fs::remove_file(&gone).unwrap();
        let k = m.quarantine(Some(&f), &format!("{gone} (deleted)"));
        assert!(k.fate == Fate::Gone && k.left.is_none() && s(&k.entry, "left_in_place").is_empty(), "{:?}", k.left);
        assert_eq!(s(&k.entry, "status"), SUSPECT);
        assert!(m.1.sample_bytes(&s(&k.entry, "sha256")).is_ok());

        // where it is, by the descriptor and by the path
        assert!(m.quarantine(Some(&std::fs::File::open(&program).unwrap()), &program).fate == Fate::Moved && !there(&program));
        let k = m.quarantine(None, &lock);
        assert!(k.fate == Fate::Moved && k.left.is_none() && s(&k.entry, "status") == HELD && s(&k.entry, "left_in_place").is_empty());
    }

    #[test]
    fn other_names_of_a_file_are_said_and_what_comes_back_goes_again() {
        let _alone = apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("names");
        let f = m.file("f", "a file with two names");
        let second = format!("{f}-too");
        std::fs::hard_link(&f, &second).unwrap();
        let k = m.quarantine(None, &f);
        assert!(k.fate == Fate::Moved && !there(&f) && there(&second) && s(&k.entry, "status") == HELD);
        assert_eq!(s(&k.entry, "left_in_place"), "the file had 1 more names (hard links), which weren't removed");
        // the same content again: at another path (kept with the entry), and where it was
        let k = m.quarantine(None, &second);
        assert!(k.fate == Fate::Moved && k.left.is_none() && !there(&second));
        let copies = Val::Slice(Some(vec![Val::Str(second.clone())]));
        assert_eq!(get(&ENTRY, &k.entry, "copies"), &copies);
        assert!(is_from(&k.entry, &f) && is_from(&k.entry, &second) && !is_from(&k.entry, &m.0));
        m.file("f", "a file with two names");
        let k = m.quarantine(None, &f);
        assert!(k.fate == Fate::Moved && !there(&f) && get(&ENTRY, &k.entry, "copies") == &copies);
        if rustix::process::geteuid().is_root() {
            return; // (root puts nothing back below a folder anybody can write to, as this one is)
        }
        // judged good: left alone, there and wherever it cannot be said to be
        let sha = s(&k.entry, "sha256");
        assert_eq!(m.release(&sha), [f.clone(), second]);
        m.file("f", "a file with two names"); // (this program is not heimdalld, which `release` starts to write it)
        let opened = std::fs::File::open(&f).unwrap();
        for path in [f.clone(), format!("{} (deleted)", f)] {
            let e = m.1.quarantine(Some(&opened), &path, "a test", "containment", None).err().unwrap();
            assert!(e.ends_with("was judged good and released before: left alone"), "{e}");
        }
        assert!(there(&f));
    }

    /// A folder root itself may not change (a mount without root's rights, a read-only one): the file stays, and that is said.
    #[test]
    fn a_file_that_cannot_be_removed_is_a_suspect_that_says_so() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let _alone = apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("stays");
        let f = m.file("other/f", "a file that stays");
        let folder = format!("{}/files/other", m.0);
        let mode = |mode| std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        mode(0o500);
        let k = m.quarantine(None, &f);
        assert!(k.fate == Fate::Stays && there(&f) && s(&k.entry, "status") == SUSPECT);
        assert_eq!(s(&k.entry, "left_in_place"), format!("not moved: remove {f}: permission denied"));
        // nothing is put back over it
        let sha = s(&k.entry, "sha256");
        assert_eq!((m.release(&sha), m.left(&sha)), (vec![f], String::new()));

        // the content is held already, and this is a second place of it: its entry says so too, until that is cleared
        let (first, second) = (m.file("one", "twice"), format!("{folder}/two"));
        mode(0o700);
        std::fs::copy(&first, &second).unwrap();
        let sha = s(&m.quarantine(None, &first).entry, "sha256");
        mode(0o500);
        for _ in 0..2 {
            let k = m.quarantine(None, &second);
            assert!(k.fate == Fate::Stays && s(&k.entry, "status") == HELD);
            assert_eq!(m.left(&sha), format!("another copy at {second} was not moved: remove {second}: permission denied"));
        }
        mode(0o700);
        assert!(m.quarantine(None, &second).fate == Fate::Moved && m.left(&sha).is_empty());
    }

    /// A release puts a file back to every place it was taken from: each of them can prove it, and each can speak against it.
    #[test]
    fn a_proof_is_looked_for_at_every_place() {
        let m = Made::new("proof");
        let [new, old] = ["new", "old"].map(|name| m.file(name, "a file in a new and an old place"));
        let sha = hex_sha(&std::fs::read(&old).unwrap());
        let then = "2026-01-01T00:00:00Z";
        let seen = serde_json::json!({&old: {"sha256": sha, "size": 1, "mtime": 1, "first_seen": then, "last_seen": then}});
        std::fs::create_dir_all(&m.1.dir).unwrap();
        std::fs::write(m.1.inventory_path(), seen.to_string()).unwrap();
        let proof = |signed: &[(&str, &str)], watched: &[&str]| Proof {
            signed: Some(crate::trust::Manifest {
                version: 1,
                signed_at: now(),
                files: signed.iter().map(|(path, sha)| (path.to_string(), sha.to_string())).collect(),
                files_as: BTreeMap::new(),
            }),
            watch: crate::trust::WatchList { files: Some(watched.iter().map(|f| f.to_string()).collect()), dirs: None },
        };
        let e = m.quarantine(None, &new).entry;
        assert_eq!(proof(&[], &[]).check(&e), None, "nothing knows the new place");
        let e = m.quarantine(None, &old).entry;
        assert_eq!(places(&e), [new.clone(), old.clone()]);
        assert!(proof(&[], &[]).check(&e).is_some_and(|why| why.contains("(Heimdall's inventory)")));
        // the second place is one that is watched, or the owner signed another content for it
        assert_eq!(proof(&[], &[&old]).check(&e), None);
        assert_eq!(proof(&[(&old, "another")], &[]).check(&e), None);
        assert!(proof(&[(&old, &sha)], &[&new]).check(&e).is_some_and(|why| why.contains("signed exactly this content")));
    }

    /// An account can put the same content in any number of places: a few are named.
    #[test]
    fn what_an_entry_says_of_copies_does_not_grow() {
        let mut e = gostruct::zero(&ENTRY);
        Left::own(&mut e, "not moved: x");
        for n in 0..50 {
            Left::of(&e).copy(&format!("/{n}"), Some("why")).put(&mut e);
        }
        let text = s(&e, "left_in_place");
        assert!(text.starts_with("not moved: x; another copy at /0 was not moved: why; another copy at /1 was not"), "{text}");
        assert!(text.ends_with("/9 was not moved: why; another copy at more places was not moved either"), "{text}");
        Left::of(&e).copy("/3", None).put(&mut e);
        Left::own(&mut e, "");
        let text = s(&e, "left_in_place");
        assert!(text.starts_with("another copy at /0 ") && !text.contains("/3 ") && text.contains("/4 "), "{text}");
    }

    /// HEI-124: a path is an account's own words, and says nothing about another file.
    #[test]
    fn a_path_does_not_pass_for_what_is_said_around_it() {
        let own = "/home/x/a; another copy at /home/owner/tool was not moved: gone";
        let mut e = gostruct::zero(&ENTRY);
        Left::own(&mut e, &not_moved(&format!("remove {own}: permission denied")));
        assert!(Left::of(&e).copies.is_empty(), "{}", s(&e, "left_in_place"));
        let strange = [own, "/home/x/b\n\u{1b}[2J", "/home/x/c was not moved: d"];
        for (n, path) in strange.into_iter().enumerate() {
            Left::of(&e).copy(path, Some("why")).put(&mut e);
            Left::of(&e).copy(path, Some("why")).put(&mut e); // (it is known again)
            assert_eq!(Left::of(&e).copies.len(), n + 1);
        }
        Left::own(&mut e, "");
        assert_eq!(
            s(&e, "left_in_place"),
            r#"another copy at "/home/x/a\x3b another copy at /home/owner/tool was not moved: gone" was not moved: why; "#.to_string()
                + r#"another copy at "/home/x/b\n\x1b[2J" was not moved: why; another copy at "/home/x/c was not moved: d" was not moved: why"#
        );
        for path in strange {
            Left::of(&e).copy(path, None).put(&mut e);
        }
        assert_eq!(s(&e, "left_in_place"), "");
    }

    /// Finding 6 of the last check: each place has its own owner, mode and time; what an older heimdalld held has the first one's.
    #[test]
    fn each_place_of_a_file_is_kept_as_it_was() {
        let _closed = apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("places");
        let taken = |e: &Val| Taken::all(e).into_iter().map(|t| (t.path, t.uid, t.gid, t.mode, t.mtime)).collect::<Vec<_>>();
        let place = |name: &str, mode, secs| {
            let f = m.file(name, "a file in three places");
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            let t = std::time::UNIX_EPOCH + Duration::from_secs(secs);
            std::fs::File::options().write(true).open(&f).unwrap().set_modified(t).unwrap();
            let i = std::fs::metadata(&f).unwrap();
            (f, i64::from(i.uid()), i64::from(i.gid()), i64::from(mode), secs as i64 * 1_000_000_000)
        };
        let places = [place("one", 0o755, 1_000), place("two", 0o700, 2_000), place("other/three", 0o600, 3_000)];
        let mut e = Val::Bool(false);
        for (f, ..) in &places {
            e = m.quarantine(None, f).entry;
        }
        assert_eq!(taken(&e), places);
        // one of them is there again, with another mode, and held again
        let again = place("two", 0o644, 4_000);
        e = m.quarantine(None, &again.0).entry;
        assert_eq!(taken(&e), [places[0].clone(), again, places[2].clone()]);
        // (as an older one wrote it, that could write a place down twice)
        let Val::Slice(Some(mut copies)) = get(&ENTRY, &e, "copies").clone() else { panic!() };
        copies.extend(copies.clone());
        set(&ENTRY, &mut e, "copies", Val::Slice(Some(copies)));
        set(&ENTRY, &mut e, "copies_as", Val::Slice(None));
        let first = |(f, ..): &(String, i64, i64, i64, i64)| (f.clone(), places[0].1, places[0].2, places[0].3, places[0].4);
        assert_eq!(taken(&e), places.iter().map(first).collect::<Vec<_>>());
    }

    /// Whoever is stopped between a removal and what is written after it leaves no file behind of which nobody knows where it was.
    #[test]
    fn a_place_is_written_down_before_the_file_goes() {
        let _alone = apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("order");
        let files = ["one", "two"].map(|name| m.file(name, "a file in two places"));
        m.quarantine(None, &files[0]);
        let seen = std::thread::scope(|s| {
            let seen = s.spawn(|| {
                while there(&files[1]) {
                    std::hint::spin_loop();
                }
                m.1.load().unwrap().unwrap().remove(0)
            });
            m.quarantine(None, &files[1]);
            seen.join().unwrap()
        });
        assert!(is_from(&seen, &files[1]), "{seen:?}");
        // stopped there: the second try finds it held, and so does a look at the list
        for again in [true, false] {
            let mut es = m.1.load().unwrap().unwrap();
            Left::of(&es[0]).copy(&files[1], Some(UNFINISHED)).put(&mut es[0]);
            m.1.save(&mut es).unwrap();
            if again {
                assert!(m.quarantine(None, &files[1]).fate == Fate::Moved);
            } else {
                m.1.settle();
            }
            let e = m.1.load().unwrap().unwrap().remove(0);
            assert!(is_from(&e, &files[1]) && s(&e, "left_in_place").is_empty(), "{e:?}");
        }
        // as many places are named as may be, and one more goes: nothing says that it stays
        let mut es = m.1.load().unwrap().unwrap();
        (0..Left::MOST).for_each(|n| Left::of(&es[0]).copy(&format!("/{n}"), Some("why")).put(&mut es[0]));
        let before = s(&es[0], "left_in_place");
        m.1.save(&mut es).unwrap();
        let third = m.file("three", "a file in two places");
        let k = m.quarantine(None, &third);
        assert!(k.fate == Fate::Moved && is_from(&k.entry, &third) && s(&k.entry, "left_in_place") == before, "{:?}", k.entry);
    }

    /// Finding 7: what lies there may be gone after the next start, so its copy is kept.
    #[test]
    fn a_file_where_nothing_is_moved_from_stays_and_its_copy_is_kept() {
        let _closed = apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("never");
        let f = format!("/dev/shm/heimdall-never-{}", std::process::id());
        std::fs::copy(m.file("f", "a file in memory"), &f).unwrap();
        let opened = std::fs::File::open(&f).unwrap();
        for opened in [Some(&opened), None] {
            let k = m.quarantine(opened, &f);
            assert!(k.fate == Fate::Stays && there(&f) && s(&k.entry, "status") == SUSPECT);
            assert_eq!(s(&k.entry, "left_in_place"), "not moved: files under /dev/ are never moved");
            assert_eq!(m.1.sample_bytes(&s(&k.entry, "sha256")).unwrap(), std::fs::read(&f).unwrap());
        }
        // who names it himself is told, as by Go
        let e = m.1.hold(&f, "a test", "owner", &Err("not asked".into())).unwrap_err();
        assert_eq!(e, format!("{f}: files under /dev/ are never moved"));
        std::fs::remove_file(&f).unwrap();
    }

    /// Finding 14: who ends a hold takes away the half sample it was writing, and nobody else's.
    #[test]
    fn a_hold_that_is_left_behind_leaves_no_half_sample() {
        let _alone = apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("half");
        let f = m.file("f", "a file that takes too long");
        std::fs::create_dir_all(m.1.samples()).unwrap();
        std::fs::write(format!("{}/.x.1", m.1.samples()), "another's").unwrap();
        let names = || {
            let mut names: Vec<_> = std::fs::read_dir(m.1.samples()).unwrap().flatten().map(|e| e.file_name()).collect();
            names.sort();
            names
        };
        let lock = m.1.lock().unwrap(); // (it waits for this with the sample written)
        let hold = || m.1.quarantine(None, &f, "a test", "containment", None).map(|_| String::new());
        let mut work = Holding::start(&m.1, hold).unwrap();
        while names().len() < 2 {
            assert!(work.answer(Instant::now() + Duration::from_millis(5)).is_none());
        }
        drop(work);
        assert_eq!(names(), [".x.1"]);
        drop(lock);
        assert!(there(&f));
        // one that comes to its end
        let mut work = Holding::start(&m.1, hold).unwrap();
        assert_eq!(work.answer(Instant::now() + Duration::from_secs(60)), Some(Ok(String::new())));
        drop(work);
        assert!(!there(&f) && names().len() == 2);
    }

    /// Finding 4 of the check of HEI-124: anybody can start anybody's program under Sarina's name.
    #[test]
    fn a_strangers_process_takes_nobody_elses_file_away() {
        let _closed = apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("stranger");
        let f = m.file("f", "the owner's own program");
        let opened = std::fs::File::open(&f).unwrap();
        let me = std::fs::metadata(&f).unwrap().uid();
        let by = |uid| m.1.quarantine(Some(&opened), &f, "a test", "containment", Some(uid)).unwrap();
        let k = by(me + 1);
        assert!(k.fate == Fate::Stays && there(&f) && s(&k.entry, "status") == SUSPECT);
        let why = format!("it belongs to uid {me}, and it was uid {} that ran it", me + 1);
        assert_eq!((k.left, s(&k.entry, "left_in_place")), (Some(why.clone()), format!("not moved: {why}")));
        assert!(m.1.sample_bytes(&s(&k.entry, "sha256")).is_ok());
        // its own goes
        assert!(by(me).fate == Fate::Moved && !there(&f));
    }

    /// Finding 5: two containments at once, and one that was stopped halfway.
    #[test]
    fn a_file_that_is_gone_is_not_said_to_be_there() {
        let _alone = apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("gone");
        for n in 0..20 {
            let f = m.file("f", &format!("one file, held by two at once: {n}"));
            let opened = std::fs::File::open(&f).unwrap();
            let hold = |opened| {
                let hold = || {
                    self::Store { dir: m.1.dir.clone(), signatures: String::new() }.quarantine(opened, &f, "a test", "containment", None)
                };
                apart::Asked::start(|| hold().map(|k| format!("{:?} {:?}", k.fate, k.left))).unwrap()
            };
            let two = [hold(Some(&opened)), hold(None)];
            for mut one in two {
                let answer = one.answer(Instant::now() + Duration::from_secs(60)).unwrap();
                assert_eq!(answer, Ok("Moved None".into()), "{n}");
            }
        }
        assert!(m.1.entries().unwrap().iter().all(|e| s(e, "status") == HELD && s(e, "left_in_place").is_empty()));

        // stopped before the removal, and after it; and another file is there by now
        let there = m.halfway(&m.file("there", "it is still there"));
        m.file("there", "it is still there");
        let gone = m.halfway(&m.file("gone", "it is gone"));
        let other = m.halfway(&m.file("changed", "it was another"));
        m.file("changed", "it is another");
        m.1.settle();
        assert_eq!((m.left(&there).as_str(), m.left(&gone), m.left(&other)), (UNFINISHED, String::new(), String::new()));
        // the next hold finishes it
        assert!(m.quarantine(None, &format!("{}/files/there", m.0)).fate == Fate::Moved && m.left(&there).is_empty());
    }

    /// HEI-137: a file goes when its sample is on the disk, and it goes all the same when the disk does not say so.
    #[test]
    fn a_sample_is_on_the_disk_before_the_file_goes() {
        let _closed = apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("synced");
        let refused = |f: &(dyn Fn() -> bool + Sync)| crate::safefs::tests::refused(&[(libc::SYS_fsync, 0)], f);
        let sha = s(&m.quarantine(None, &m.file("a", "one")).entry, "sha256");
        // (the other tests spend the program's own time, and on a slow disk all of it)
        let keep = |spent, sha: &str| m.1.keep_sample_within(&std::sync::Mutex::new(spent), sha);
        let none = Duration::ZERO;
        assert!(keep(none, &sha) && !refused(&|| keep(none, &sha)) && !keep(none, "no such sample"));
        assert!(!keep(SYNCS, &sha), "nothing is waited for when the time is spent");
        let b = m.file("b", "another");
        assert!(refused(&|| m.quarantine(None, &b).fate == Fate::Moved) && !there(&b));
    }

    /// Finding 9, and finding 3 for the store: what does not fit leaves nothing behind, and what is too large is not read.
    #[test]
    fn a_sample_is_whole_or_not_there() {
        let _closed = apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let m = Made::new("whole");
        let f = m.file("f", "a file that fits nowhere");
        std::fs::create_dir_all(format!("{}/samples", m.1.dir)).unwrap();
        // the index cannot be written: a folder is where its temporary file goes
        std::fs::create_dir_all(format!("{}/immunity.json.tmp/x", m.1.dir)).unwrap();
        assert!(m.1.quarantine(None, &f, "a test", "containment", None).is_err() && there(&f));
        let left: Vec<_> = std::fs::read_dir(format!("{}/samples", m.1.dir)).unwrap().flatten().map(|e| e.file_name()).collect();
        assert!(left.is_empty(), "{left:?}");

        let large = m.file("large", "a sparse one");
        std::fs::File::options().write(true).open(&large).unwrap().set_len(1 << 40).unwrap();
        let e = m.1.quarantine(None, &large, "a test", "containment", None).err().unwrap();
        assert!(e.ends_with("large: larger than 256 MiB"), "{e}");
        // (opened for writing: whoever reads it is told so)
        let unread = std::fs::File::options().write(true).open(&large).unwrap();
        assert_eq!(content(&unread, "large"), Err("large: larger than 256 MiB".into()));
    }
}

#[cfg(test)]
mod sinkhole_tests {
    /// HEI-5: what a sealed run tried through the sinkhole goes into the analysis as guest data, each target quoted (control
    /// characters escaped) and cut, at most 32 lines, with how many more were not recorded; a run that tried nothing adds nothing.
    #[test]
    fn the_analysis_names_what_the_sample_reached_for() {
        let mut recs = vec![
            r#"{"kind":"sinkhole.dns","proto":"udp","name":"c2.example.test","type":"A"}"#.to_string(),
            r#"{"kind":"sinkhole.connect","proto":"tcp","dst":"203.0.113.9","dport":"443","sni":"evil\u0007.test"}"#.to_string(),
            r#"{"kind":"sinkhole.capped","limit":"256"}"#.to_string(),
        ];
        for i in 0..40 {
            recs.push(format!(r#"{{"kind":"sinkhole.dns","name":"n{i}.test","type":"TXT"}}"#));
        }
        let body = format!(
            r#"{{"status":"done","stdout":"x","sinkhole":{{"totals":{{"dns":"41","unrecorded":"12"}},"records":[{}]}}}}"#,
            recs.join(",")
        );
        let v = crate::gojson::parse_first(body.as_bytes()).unwrap();
        let s = super::sinkhole_section(&v);
        assert!(s.starts_with("\n== the sinkhole: what the app tried to reach (guest data"), "{s}");
        assert!(s.contains("the name \"c2.example.test\" (A)\n"), "{s}");
        assert!(s.contains("\"203.0.113.9\", tcp port 443, TLS server name \"evil\\a.test\""), "a control character escaped: {s}");
        assert!(s.contains("... and 10 more\n") && s.contains("(12 more were counted but not recorded)"), "{s}");
        assert_eq!(s.lines().filter(|l| l.starts_with("the name") || l.starts_with('"')).count(), 32);
        let none = crate::gojson::parse_first(br#"{"status":"done","stdout":"x"}"#).unwrap();
        assert_eq!(super::sinkhole_section(&none), "");
    }
}
