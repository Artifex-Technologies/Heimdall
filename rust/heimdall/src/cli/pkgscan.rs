//! `heimdalld pkgscan queue|run` (HEI-34; Rust only, the Go heimdalld never had it): ClamAV looks at the files of every
//! package pacman installs or upgrades, after the transaction and at idle priority.
//!
//! - `queue`: the pacman hook (`heimdall-pkgscan.hook`, `NeedsTargets`) gives the package names on standard input; they are
//!   written to a new file in the root-only queue folder (made under another name, then renamed into place) and the hook
//!   returns. Nothing is scanned inside the transaction: pacman never waits for ClamAV.
//! - `run`: `heimdall-pkgscan.service` (root; started by `heimdall-pkgscan.path` when the queue folder is not empty) takes the
//!   queue into `pending.json`, waits while a game runs (Yggdrasil's game time, as the long audits do), and gives ClamAV
//!   the regular files of each package not yet scanned at its installed version, in one run (clamdscan when clamd answers,
//!   else clamscan, which loads its signatures once for the whole list). A file ClamAV knows is written to `findings.jsonl`,
//!   which the daemon reads and raises as a critical `package-malware` alert. Each package scanned is remembered with its
//!   version in `scanned.json` and not scanned again at that version. Until freshclam has brought ClamAV's signatures (a new
//!   install's first start) nothing is scanned: the list stays pending and the run ends well, and `heimdall-pkgscan-db.path`
//!   starts it again when they arrive (HEI-107).
//!
//! Left out, and why (docs/IMMUNITY.md, "Packages pacman installs"): documentation, manual and info pages, translations,
//! icons, C headers and device firmware (`SKIP`: read by viewers, compilers or devices, never run by this computer, and most
//! of a package's files by count); files over 256 MiB (ClamAV's own per-file limit here); a package's files past 2 GiB in
//! all; links, folders and anything else that is not a regular file. ClamAV gets at most an hour a run: a package it did
//! not finish stays pending for the next run.
//!
//! Packages left out by rule (`SKIP_DIR`, a CONTRACT: an OS lists there the packages whose files ClamAV knows on purpose,
//! as LykanOS does for its security tools): never given to ClamAV, never remembered as scanned, and each named in the
//! run's summary. A rule file counts only when it and its folder are root's and writable by root alone; otherwise it is
//! ignored with a warning, since a rule anyone could write would hide any package from the scan.

// run by root's units on what others may have left: no open that can wait (clippy.toml)
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

use crate::cli::immunity::scan::{is_link, ClamAv, EXCLUDED, IS_LINK};
use crate::gojson::{self, Value};
use crate::gotime::Time;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const USAGE: &str = "heimdalld pkgscan: ClamAV looks at the files of each package pacman installs or upgrades (docs/IMMUNITY.md)
  heimdalld pkgscan queue      queue the package names given on standard input (root; the pacman hook runs it)
  heimdalld pkgscan run        scan what is queued, at idle priority, after any game (root; heimdall-pkgscan.service runs it)
  heimdalld pkgscan list       the packages scanned, with their versions and findings
";

/// Root's folder for the queue, the memory and the findings (0755: the daemon reads the findings).
pub const DIR: &str = "/var/lib/heimdall-pkgscan";
/// The rules that leave packages out of the scan: every `*.conf` file here, in name order, one package name or pattern a
/// line (`*` any run of characters, `?` one), `#` starting a comment. docs/IMMUNITY.md, "Packages left out by rule".
pub const SKIP_DIR: &str = "/etc/heimdall/pkgscan-skip.d";
/// The most a rule file holds (a list of every package of a large system is far less).
const MAX_RULE_FILE: u64 = 1 << 20;
/// What the daemon reads (`sources::files::LinesSource::pkgscan`): one JSON object per file ClamAV knew.
pub const FINDINGS: &str = "/var/lib/heimdall-pkgscan/findings.jsonl";

/// Where a package's files are not looked at, and why (said in the run's summary).
pub const SKIP: &[(&str, &str)] = &[
    ("/usr/share/doc/", "documentation"),
    ("/usr/share/man/", "manual pages"),
    ("/usr/share/info/", "info pages"),
    ("/usr/share/help/", "help pages"),
    ("/usr/share/gtk-doc/", "API documentation"),
    ("/usr/share/locale/", "translations"),
    ("/usr/share/icons/", "icons"),
    ("/usr/include/", "C headers"),
    ("/usr/lib/firmware/", "device firmware"),
];

/// A file bigger than this is not given to ClamAV (its own per-file limit here, docs/PRIVACY_PACK.md).
pub const MAX_FILE: u64 = 256 << 20;
/// At most this much of one package is given to ClamAV; the rest is counted as over the cap.
pub const MAX_PACKAGE: u64 = 2 << 30;
/// How long ClamAV may take in one run; what it did not finish waits for the next.
pub const TIME_CAP: Duration = Duration::from_secs(3600);
/// The most names one queue file or the pending list holds (a full system upgrade is a few hundred).
const MAX_NAMES: usize = 20_000;
/// pacman is asked about this many packages at once.
const CHUNK: usize = 200;

/// clamscan's limits, said on its command line as heimdall-fileguard does (clamd has the same from Labyrinth OS's
/// clamd.conf): a limit reached is reported as "Heuristics.Limits.Exceeded.*", which is not a finding.
const CLAMSCAN_ARGS: &[&str] = &[
    "--no-summary",
    "--max-filesize=256M",
    "--max-scansize=512M",
    "--max-recursion=12",
    "--max-files=10000",
    "--max-scantime=120000",
    "--alert-exceeds-max=yes",
];

fn log(s: &str) {
    crate::cli::golog::Logger::new("heimdalld pkgscan: ", false).print(s);
}

fn root() -> bool {
    rustix::process::geteuid().is_root()
}

pub fn main(args: &[String]) -> Option<i32> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let need_root = |what: &str| {
        eprintln!("heimdalld pkgscan: {what} needs root");
        Some(1)
    };
    Some(match words.as_slice() {
        ["queue"] => {
            if !root() {
                return need_root("queueing (the pacman hook)");
            }
            let mut input = Vec::new();
            let _ = std::io::stdin().take(4 << 20).read_to_end(&mut input);
            queue(DIR, &input)
        }
        ["run"] => {
            if !root() {
                return need_root("a scan (heimdall-pkgscan.service)");
            }
            run(&Paths::new(DIR), &Tools::system())
        }
        [] | ["list"] => list(DIR),
        _ => {
            eprint!("{USAGE}");
            2
        }
    })
}

// ---- the queue (the pacman hook)

/// A package name as pacman allows it (letters, digits and `@._+-`, not starting with `-` or `.`).
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 256 && !n.starts_with(['-', '.']) && n.bytes().all(|c| c.is_ascii_alphanumeric() || b"@._+-".contains(&c))
}

/// The valid names in the hook's input, one a line, each once, in order.
pub fn names(input: &[u8]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(input).lines() {
        let n = line.trim();
        if valid_name(n) && out.len() < MAX_NAMES && seen.insert(n.to_string()) {
            out.push(n.to_string());
        }
    }
    out
}

/// Makes `path` a folder of root's with `mode` unless it is one already; never follows a link in its place.
fn own_dir(path: &str, mode: u32) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(format!("{path} is there and is not a folder; nothing is written through it")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(mode).create(path).map_err(|e| format!("cannot make {path}: {e}"))?;
            // the mode exactly, whatever the umask
            std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).map_err(|e| format!("{path}: {e}"))
        }
        Err(e) => Err(format!("{path}: {e}")),
    }
}

/// A new file in `dir` holding `data`: made under a dot name no other writer uses, synced, then renamed to `name`.
fn write_new(dir: &str, name: &str, data: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = format!("{dir}/.{name}.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = crate::safefs::new_file(&tmp, mode)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, format!("{dir}/{name}"))
}

/// `heimdalld pkgscan queue`: the names on standard input become one new file in the queue folder.
pub fn queue(dir: &str, input: &[u8]) -> i32 {
    let names = names(input);
    if names.is_empty() {
        return 0;
    }
    let q = format!("{dir}/queue");
    if let Err(e) = own_dir(dir, 0o755).and_then(|_| own_dir(&q, 0o700)) {
        eprintln!("heimdalld pkgscan: {e}");
        return 1;
    }
    let t = Time::now();
    let name = format!("{}-{}.list", t.unix_nanos(), std::process::id());
    match write_new(&q, &name, (names.join("\n") + "\n").as_bytes(), 0o600) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("heimdalld pkgscan: cannot queue the packages in {q}: {e}");
            1
        }
    }
}

// ---- the scan (the root unit)

/// The files of one scan, under its folder, and the folder of its rules.
pub struct Paths {
    pub dir: String,
    pub skip_dir: String,
}

impl Paths {
    pub fn new(dir: &str) -> Paths {
        Paths { dir: dir.trim_end_matches('/').to_string(), skip_dir: SKIP_DIR.into() }
    }
    fn at(&self, name: &str) -> String {
        format!("{}/{name}", self.dir)
    }
}

/// The programs a scan asks.
pub struct Tools {
    pub pacman: String,
    pub gate: crate::audit::gametime::Gate,
    pub clamav: Option<(String, bool)>,
    /// the folder freshclam keeps ClamAV's signatures in
    pub signatures: String,
    pub time_cap: Duration,
}

impl Tools {
    /// This system's: pacman and ClamAV from the PATH (clamdscan only where clamd's socket is there), Yggdrasil's game time
    /// (`HEIMDALL_GAMETIME` names another, as for the daemon's audits; `HEIMDALL_PKGSCAN_RETRY` how often, in seconds, a
    /// waiting scan asks again, for tests).
    pub fn system() -> Tools {
        let c = ClamAv::new();
        let retry = std::env::var("HEIMDALL_PKGSCAN_RETRY").ok().and_then(|s| s.parse().ok()).map(Duration::from_secs);
        Tools {
            pacman: crate::cli::immunity::scan::look_path("pacman").unwrap_or_else(|| "/usr/bin/pacman".into()),
            gate: crate::audit::gametime::Gate {
                path: std::env::var("HEIMDALL_GAMETIME").unwrap_or_default(),
                retry: retry.unwrap_or(Duration::ZERO),
            },
            clamav: c.available().then(|| (c.bin().to_string(), c.is_daemon())),
            signatures: SIGNATURES.into(),
            time_cap: TIME_CAP,
        }
    }
}

/// Where freshclam keeps ClamAV's signatures (Arch's and CachyOS's clamav; heimdall-pkgscan-db.path watches it).
pub const SIGNATURES: &str = "/var/lib/clamav";

/// Whether freshclam has brought ClamAV's own signatures (main or daily, as .cvd or .cld) into `dir`. Heimdall's own files
/// there (heimdall-immunity.hsb, rules) are not enough: a scan with them alone would mark the packages scanned (HEI-107).
pub fn has_signatures(dir: &str) -> bool {
    ["main.cvd", "main.cld", "daily.cvd", "daily.cld"].iter().any(|f| std::fs::metadata(format!("{dir}/{f}")).is_ok_and(|m| m.is_file()))
}

/// What a package was when it was scanned.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Scanned {
    pub version: String,
    pub time: String,
    pub files: u64,
    pub skipped: u64,
    pub found: u64,
}
crate::go_struct!(Scanned { version: "version", time: "time", files: "files", skipped: "skipped", found: "found" });

/// Reads the member `key` of the JSON object in the file at `path` into `out`; a missing or unreadable file, or one that
/// is not such an object, leaves `out` as it was (a fresh start).
fn read_member<T: gojson::FromGo>(path: &str, key: &str, out: &mut T) {
    let Ok(b) = crate::state::read(path) else { return };
    let Ok(v) = gojson::parse(&b) else { return };
    let Value::Object(members) = &v else { return };
    for (k, x) in members {
        if k == key {
            let _ = out.read_into(x, key);
        }
    }
}

/// The packages scanned, by name (`scanned.json`).
pub fn read_scanned(path: &str) -> BTreeMap<String, Scanned> {
    let mut m: BTreeMap<String, Scanned> = BTreeMap::new();
    read_member(path, "packages", &mut m);
    m
}

fn write_scanned(path: &str, m: &BTreeMap<String, Scanned>) -> std::io::Result<()> {
    let mut out = String::from("{\"packages\":{");
    for (i, (k, s)) in m.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        gojson::write_str(&mut out, k);
        out.push_str(":{\"version\":");
        gojson::write_str(&mut out, &s.version);
        out.push_str(",\"time\":");
        gojson::write_str(&mut out, &s.time);
        out.push_str(&format!(",\"files\":{},\"skipped\":{},\"found\":{}}}", s.files, s.skipped, s.found));
    }
    out.push_str("}}\n");
    crate::state::write_atomic(path, out.as_bytes(), 0o644)
}

/// The names still to scan (`pending.json`).
fn read_pending(path: &str) -> BTreeSet<String> {
    let mut v: Vec<String> = Vec::new();
    read_member(path, "packages", &mut v);
    v.into_iter().filter(|n| valid_name(n)).take(MAX_NAMES).collect()
}

fn write_pending(path: &str, p: &BTreeSet<String>) -> std::io::Result<()> {
    let mut out = String::from("{\"packages\":[");
    for (i, n) in p.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        gojson::write_str(&mut out, n);
    }
    out.push_str("]}\n");
    crate::state::write_atomic(path, out.as_bytes(), 0o600)
}

/// Moves the queue's names into the pending list: read, merged, written, and only then the queue files removed (a crash in
/// between queues them twice, which costs nothing).
fn take_queue(p: &Paths, pending: &mut BTreeSet<String>) -> std::io::Result<()> {
    let q = p.at("queue");
    let Ok(rd) = std::fs::read_dir(&q) else { return Ok(()) };
    let mut taken = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = format!("{q}/{name}");
        if let Ok(f) = crate::safefs::open_plain(&path) {
            let mut b = Vec::new();
            let _ = f.take(4 << 20).read_to_end(&mut b);
            for n in names(&b) {
                if pending.len() < MAX_NAMES {
                    pending.insert(n);
                }
            }
        }
        taken.push(path);
    }
    if taken.is_empty() {
        return Ok(());
    }
    write_pending(&p.at("pending.json"), pending)?;
    for t in taken {
        // a folder or anything else left there by mistake goes too, or the path unit would start the scan for ever
        if std::fs::remove_file(&t).is_err() {
            let _ = std::fs::remove_dir_all(&t);
        }
    }
    Ok(())
}

/// pacman's answer for many packages at once, each line split at its first space ("name rest"); names it does not know
/// are left out (pacman says so on standard error).
fn pacman_lines(pacman: &str, flag: &str, names: &[&String]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for chunk in names.chunks(CHUNK) {
        let res = Command::new(pacman)
            .arg(flag)
            .args(chunk.iter().map(|s| s.as_str()))
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {pacman}: {e}"))?;
        for line in String::from_utf8_lossy(&res.stdout).lines() {
            if let Some((n, rest)) = line.split_once(' ') {
                out.push((n.to_string(), rest.to_string()));
            }
        }
    }
    Ok(out)
}

/// What is given to ClamAV of one package, and what is not.
#[derive(Debug, Default, PartialEq)]
pub struct Selection {
    pub files: Vec<String>,
    /// left out by `SKIP`, by reason
    pub data: BTreeMap<&'static str, u64>,
    pub too_big: u64,
    pub over_cap: u64,
}

impl Selection {
    pub fn skipped(&self) -> u64 {
        self.data.values().sum::<u64>() + self.too_big + self.over_cap
    }
}

/// The files of one package ClamAV looks at: the regular files (not followed through a link), not under `SKIP`, each at
/// most `max_file`, at most `max_package` in all (in pacman's order, which is the path's).
pub fn select(paths: &[String], max_file: u64, max_package: u64) -> Selection {
    let mut s = Selection::default();
    let mut total = 0u64;
    for p in paths {
        if p.ends_with('/') || p.contains('\n') {
            continue; // a folder; a name ClamAV's file list cannot hold
        }
        if let Some((_, why)) = SKIP.iter().find(|(pre, _)| p.starts_with(pre)) {
            *s.data.entry(why).or_default() += 1;
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(p) else { continue };
        if !m.is_file() {
            continue;
        }
        if m.len() > max_file {
            s.too_big += 1;
            continue;
        }
        if total + m.len() > max_package {
            s.over_cap += 1;
            continue;
        }
        total += m.len();
        s.files.push(p.clone());
    }
    s
}

// ---- the packages left out by rule

/// Whether `name` matches `pat`: `*` stands for any run of characters (none too), `?` for one, everything else for itself.
pub fn glob_match(pat: &str, name: &str) -> bool {
    let (p, n) = (pat.as_bytes(), name.as_bytes());
    let (mut i, mut j) = (0, 0);
    // where the last `*` was, and where the name stood when it was reached: on a mismatch the `*` takes one more character
    let mut star: Option<(usize, usize)> = None;
    while j < n.len() {
        if i < p.len() && (p[i] == b'?' || p[i] == n[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == b'*' {
            star = Some((i, j));
            i += 1;
        } else if let Some((si, sj)) = star {
            i = si + 1;
            j = sj + 1;
            star = Some((si, sj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == b'*')
}

/// A rule as a line may hold it: a package name's characters and the wildcards, with at least one character of a name (a
/// pattern of wildcards alone would leave every package out).
pub fn valid_pattern(p: &str) -> bool {
    p.len() <= 256
        && p.bytes().all(|c| c.is_ascii_alphanumeric() || b"@._+-*?".contains(&c))
        && p.bytes().any(|c| !matches!(c, b'*' | b'?'))
}

/// The rules of one file's text: each valid line's pattern, and a warning for each line that is not one.
pub fn parse_rules(text: &str, file: &str) -> (Vec<String>, Vec<String>) {
    let (mut rules, mut warnings) = (Vec::new(), Vec::new());
    for (i, line) in text.lines().enumerate() {
        let rule = line.split('#').next().unwrap_or("").trim();
        if rule.is_empty() {
            continue;
        }
        if valid_pattern(rule) {
            rules.push(rule.to_string());
        } else {
            warnings.push(format!(
                "{file}:{}: {} is not a package name or pattern (letters, digits, @._+-, * and ?); ignored",
                i + 1,
                crate::gotext::quote(&rule.chars().take(80).collect::<String>())
            ));
        }
    }
    (rules, warnings)
}

/// Why a rule file or its folder does not count (None: it is root's and writable by root alone).
fn not_trusted(m: &std::fs::Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    (m.uid() != 0 || m.mode() & 0o022 != 0)
        .then(|| format!("it must be root's and writable by root alone (owner {}, mode {:04o})", m.uid(), m.mode() & 0o7777))
}

/// The packages left out by rule: each pattern, with the file it came from.
#[derive(Debug, Default, PartialEq)]
pub struct SkipRules {
    pub rules: Vec<(String, String)>,
}

impl SkipRules {
    /// The rules in `dir`, and a warning for each file, line or folder that does not count. No folder: no rules, nothing
    /// said. Only `*.conf` files are read (a pacman `.pacnew` or an editor's copy beside one is not).
    pub fn read(dir: &str) -> (SkipRules, Vec<String>) {
        let mut out = SkipRules::default();
        let mut warnings = Vec::new();
        match std::fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (out, warnings),
            Err(e) => {
                warnings.push(format!("{dir}: {e}; its rules are ignored"));
                return (out, warnings);
            }
            Ok(m) if !m.is_dir() => {
                warnings.push(format!("{dir} is not a folder; its rules are ignored"));
                return (out, warnings);
            }
            Ok(m) => {
                if let Some(why) = not_trusted(&m) {
                    warnings.push(format!("{dir} is ignored: {why}"));
                    return (out, warnings);
                }
            }
        }
        let mut names: Vec<String> = match std::fs::read_dir(dir) {
            Ok(rd) => rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect(),
            Err(e) => {
                warnings.push(format!("{dir}: {e}; its rules are ignored"));
                return (out, warnings);
            }
        };
        names.retain(|n| n.ends_with(".conf") && !n.starts_with('.'));
        names.sort();
        for name in names {
            let path = format!("{dir}/{name}");
            let f = match crate::safefs::open_no_links(&path, rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK, 0) {
                Ok(f) => f,
                Err(e) => {
                    warnings.push(format!("{path} is ignored: {e}"));
                    continue;
                }
            };
            let why = match f.metadata() {
                Ok(m) if !m.is_file() => Some("it is not a plain file".to_string()),
                Ok(m) => not_trusted(&m),
                Err(e) => Some(e.to_string()),
            };
            if let Some(why) = why {
                warnings.push(format!("{path} is ignored: {why}"));
                continue;
            }
            let mut b = Vec::new();
            if let Err(e) = f.take(MAX_RULE_FILE).read_to_end(&mut b) {
                warnings.push(format!("{path} is ignored: {e}"));
                continue;
            }
            let (rules, w) = parse_rules(&String::from_utf8_lossy(&b), &path);
            warnings.extend(w);
            out.rules.extend(rules.into_iter().map(|r| (r, path.clone())));
        }
        (out, warnings)
    }

    /// Whether a rule leaves this package out.
    pub fn matches(&self, name: &str) -> bool {
        self.rules.iter().any(|(r, _)| glob_match(r, name))
    }
}

/// What ClamAV said about one file.
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    Clean,
    Found(String),
    /// ClamAV stopped at one of its limits ("Heuristics.Limits.Exceeded.*"): not fully scanned, not a finding.
    NotFully(String),
    Error(String),
}

impl Verdict {
    /// ClamAV can write several lines about one file ("Eicar-Signature FOUND", then "Virus(es) detected ERROR"): the worst counts.
    fn weight(&self) -> u8 {
        match self {
            Verdict::Clean => 0,
            Verdict::Error(_) => 1,
            Verdict::NotFully(_) => 2,
            Verdict::Found(_) => 3,
        }
    }
}

/// One line of ClamAV's answer: the path (one of `known`) and its verdict.
pub fn parse_line(line: &str, known: &BTreeMap<String, usize>) -> Option<(String, Verdict)> {
    let line = line.trim();
    let i = line.rfind(": ")?;
    let (path, rest) = (&line[..i], &line[i + 2..]);
    if !known.contains_key(path) {
        return None;
    }
    let v = if rest == "OK" || rest == "Empty file" {
        Verdict::Clean
    } else if let Some(sig) = rest.strip_suffix(" FOUND") {
        if sig.starts_with("Heuristics.Limits.Exceeded") {
            Verdict::NotFully(sig.to_string())
        } else {
            Verdict::Found(sig.to_string())
        }
    } else if rest.ends_with("ERROR") {
        Verdict::Error(rest.to_string())
    } else if rest == "Excluded" {
        Verdict::Error(EXCLUDED.into())
    } else {
        return None;
    };
    Some((path.to_string(), v))
}

/// Runs ClamAV over the file list, reading its answer as it comes, and kills it at the deadline. Returns each verdict, and
/// whether it ran to its end.
pub fn scan_list(
    bin: &str,
    daemon: bool,
    list: &str,
    known: &BTreeMap<String, usize>,
    cap: Duration,
) -> (BTreeMap<String, Verdict>, bool, String) {
    use std::os::fd::{AsFd, FromRawFd};
    let mut verdicts = BTreeMap::new();
    let mut fds = [0i32; 2];
    // SAFETY: pipe2 fills the two descriptors; each is owned by exactly one File below
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return (verdicts, false, "cannot make a pipe".into());
    }
    let (mut rf, wo) = unsafe { (std::fs::File::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1])) };
    let Ok(we) = wo.try_clone() else { return (verdicts, false, "cannot make a pipe".into()) };
    // --verbose: clamdscan says which files clamd.conf excludes, before it calls them "OK"
    let mut args: Vec<String> =
        if daemon { &["--no-summary", "--fdpass", "--verbose"] } else { CLAMSCAN_ARGS }.iter().map(|s| s.to_string()).collect();
    args.push(format!("--file-list={list}"));
    let child = Command::new(bin).args(&args).stdin(Stdio::null()).stdout(wo).stderr(we).spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return (verdicts, false, format!("cannot run {bin}: {e}")),
    };
    let deadline = Instant::now() + cap;
    let mut pending: Vec<u8> = Vec::new();
    let mut other = String::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut finished = true;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            finished = false;
            break;
        }
        let fd = rf.as_fd();
        let mut pfd = [rustix::event::PollFd::new(&fd, rustix::event::PollFlags::IN)];
        let ts = rustix::event::Timespec { tv_sec: left.as_secs() as i64, tv_nsec: left.subsec_nanos() as i64 };
        match rustix::event::poll(&mut pfd, Some(&ts)) {
            Ok(0) => continue,
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(_) => break,
        }
        match rf.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                while let Some(i) = pending.iter().position(|&c| c == b'\n') {
                    let line: Vec<u8> = pending.drain(..=i).collect();
                    let line = String::from_utf8_lossy(&line);
                    match parse_line(&line, known) {
                        Some((p, mut v)) => {
                            if daemon && v == Verdict::Clean && is_link(p.as_bytes()) {
                                v = Verdict::Error(IS_LINK.into());
                            }
                            if verdicts.get(&p).is_none_or(|had: &Verdict| v.weight() > had.weight()) {
                                verdicts.insert(p, v);
                            }
                        }
                        None => {
                            if other.len() < 2048 && !line.trim().is_empty() {
                                other.push_str(line.trim());
                                other.push_str("; ");
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
    }
    if !finished {
        let _ = child.kill();
    }
    let _ = child.wait();
    (verdicts, finished, other.trim_end_matches("; ").to_string())
}

/// Lowers this process (and what it starts) to idle priority: nice 19 and the idle I/O class, as the unit also sets, so a
/// scan run by hand is as light as the unit's.
fn idle_priority() {
    let _ = rustix::process::setpriority_process(None, 19);
    // ioprio_set(IOPRIO_WHO_PROCESS, this process, IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT)
    // SAFETY: a plain system call with integer arguments
    unsafe { libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13) };
}

/// One finding, as the daemon reads it.
fn finding_line(t: &Time, pkg: &str, version: &str, path: &str, sig: &str) -> String {
    let mut out = String::from("{\"time\":");
    gojson::write_str(&mut out, &t.rfc3339_nano());
    for (k, v) in [("package", pkg), ("version", version), ("path", path), ("signature", sig)] {
        out.push_str(&format!(",\"{k}\":"));
        gojson::write_str(&mut out, v);
    }
    out.push_str("}\n");
    out
}

/// Appends the findings to `findings.jsonl` (root's, readable by all: package and file names and ClamAV's signature names).
#[expect(clippy::disallowed_methods, reason = "in root's folder")]
fn append_findings(path: &str, lines: &str) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new().append(true).create(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(path)?;
    f.write_all(lines.as_bytes())?;
    f.sync_all()
}

/// `heimdalld pkgscan run`: 0 when done (findings included: the alert is how they are told), 1 when the scan could not run.
pub fn run(p: &Paths, tools: &Tools) -> i32 {
    idle_priority();
    if let Err(e) = own_dir(&p.dir, 0o755).and_then(|_| own_dir(&p.at("queue"), 0o700)) {
        log(&e);
        return 1;
    }
    // one scan at a time (the unit is one, but a scan can be started by hand too)
    #[expect(clippy::disallowed_methods, reason = "in root's folder")]
    let lock = match std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(p.at("lock")) {
        Ok(f) => f,
        Err(e) => {
            log(&format!("cannot open {}: {e}", p.at("lock")));
            return 1;
        }
    };
    if rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
        log("another scan is running; it takes the queue too");
        return 0;
    }
    let pending_path = p.at("pending.json");
    let mut pending = read_pending(&pending_path);
    if let Err(e) = take_queue(p, &mut pending) {
        log(&format!("cannot keep the queue in {pending_path}: {e}"));
        return 1;
    }
    if pending.is_empty() {
        return 0;
    }
    let missing = p.at("clamav-missing");
    let Some((bin, daemon)) = tools.clamav.clone() else {
        // said once, until ClamAV is there again; what was queued is let go (nothing is scanned without it)
        if std::fs::symlink_metadata(&missing).is_err() {
            log("ClamAV is not installed (pacman -S clamav), so the files packages install are not scanned; said once, until it is");
            let _ = write_new(&p.dir, "clamav-missing", b"", 0o600);
        }
        let _ = write_pending(&pending_path, &BTreeSet::new());
        return 0;
    };
    if std::fs::remove_file(&missing).is_ok() {
        log(&format!("ClamAV is there again ({bin}): the files of packages installed from now on are scanned"));
    }
    // a new install's first start: ClamAV is installed, but freshclam has not brought its signatures yet. The list stays
    // pending (take_queue wrote it) and the run is not a failure; their arrival starts the scan (heimdall-pkgscan-db.path)
    if !has_signatures(&tools.signatures) {
        log(&format!(
            "{} package(s) wait for ClamAV's signatures: {} has none yet (freshclam brings them, and the scan starts then)",
            pending.len(),
            tools.signatures
        ));
        return 0;
    }

    // long work waits while a game runs (the daemon's audits do the same); the queue is taken again afterwards
    let mut said = false;
    loop {
        let (playing, why) = tools.gate.playing();
        if !playing {
            break;
        }
        let every = if tools.gate.retry.is_zero() { crate::audit::gametime::RETRY } else { tools.gate.retry };
        if !said {
            log(&format!(
                "{} package(s) wait until the game is over ({why}); asking again every {}",
                pending.len(),
                crate::gotext::duration(every.as_nanos() as i64)
            ));
            said = true;
        }
        std::thread::sleep(every);
    }
    if said {
        let _ = take_queue(p, &mut pending);
    }

    let names: Vec<&String> = pending.iter().collect();
    let versions: BTreeMap<String, String> = match pacman_lines(&tools.pacman, "-Q", &names) {
        Ok(v) => v.into_iter().collect(),
        Err(e) => {
            log(&e);
            return 1;
        }
    };
    let scanned_path = p.at("scanned.json");
    let mut scanned = read_scanned(&scanned_path);
    let mut todo: Vec<String> = Vec::new();
    let (mut gone, mut known_version) = (0, 0);
    for n in &pending {
        match versions.get(n) {
            None => gone += 1,
            Some(v) if scanned.get(n).is_some_and(|s| &s.version == v) => known_version += 1,
            Some(_) => todo.push(n.clone()),
        }
    }
    if gone + known_version > 0 {
        log(&format!("{gone} package(s) no longer installed and {known_version} already scanned at their version: not scanned again"));
    }
    // the packages a rule leaves out: named in the summary, not scanned, not remembered (a rule taken away later lets the
    // package's next version be scanned)
    let mut by_rule: Vec<String> = Vec::new();
    if !todo.is_empty() {
        let (rules, warnings) = SkipRules::read(&p.skip_dir);
        for w in &warnings {
            log(w);
        }
        todo.retain(|n| {
            let skip = rules.matches(n);
            if skip {
                by_rule.push(n.clone());
            }
            !skip
        });
    }
    let mut files_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let todo_refs: Vec<&String> = todo.iter().collect();
    match pacman_lines(&tools.pacman, "-Ql", &todo_refs) {
        Ok(lines) => {
            for (n, path) in lines {
                files_of.entry(n).or_default().push(path);
            }
        }
        Err(e) => {
            log(&e);
            return 1;
        }
    }

    // every package's files in one list: clamscan loads its signatures once for all of them
    let mut known: BTreeMap<String, usize> = BTreeMap::new();
    let mut selections = Vec::new();
    let mut skipped_why: BTreeMap<&'static str, u64> = BTreeMap::new();
    let (mut too_big, mut over_cap) = (0u64, 0u64);
    for (i, n) in todo.iter().enumerate() {
        let s = select(files_of.get(n).map(Vec::as_slice).unwrap_or(&[]), MAX_FILE, MAX_PACKAGE);
        for f in &s.files {
            known.insert(f.clone(), i);
        }
        for (why, c) in &s.data {
            *skipped_why.entry(why).or_default() += c;
        }
        too_big += s.too_big;
        over_cap += s.over_cap;
        if s.over_cap > 0 {
            log(&format!("{n}: {} file(s) past the first 2 GiB of the package not scanned", s.over_cap));
        }
        selections.push(s);
    }
    let list_path = p.at("files.list");
    let mut list = String::new();
    for s in &selections {
        for f in &s.files {
            list.push_str(f);
            list.push('\n');
        }
    }
    let (verdicts, finished, other) = if known.is_empty() {
        (BTreeMap::new(), true, String::new())
    } else {
        if let Err(e) = crate::state::write_atomic(&list_path, list.as_bytes(), 0o600) {
            log(&format!("cannot write {list_path}: {e}"));
            return 1;
        }
        let r = scan_list(&bin, daemon, &list_path, &known, tools.time_cap);
        let _ = std::fs::remove_file(&list_path);
        r
    };
    if !finished {
        log(&format!(
            "ClamAV did not finish within {}: what it did not reach waits for the next scan",
            crate::gotext::duration(tools.time_cap.as_nanos() as i64)
        ));
    }

    let now = Time::now();
    let mut findings = String::new();
    let (mut done, mut files, mut found, mut errors) = (0u64, 0u64, 0u64, 0u64);
    let mut left = 0;
    for (n, s) in todo.iter().zip(&selections) {
        let version = versions.get(n).cloned().unwrap_or_default();
        if !s.files.iter().all(|f| verdicts.contains_key(f)) {
            left += 1;
            continue;
        }
        let mut k = 0;
        for f in &s.files {
            match &verdicts[f] {
                Verdict::Clean => {}
                Verdict::Found(sig) => {
                    k += 1;
                    log(&format!("FOUND {f} (package {n} {version}): {sig}"));
                    findings.push_str(&finding_line(&now, n, &version, f, sig));
                }
                Verdict::NotFully(sig) => log(&format!("{f} (package {n}): not fully scanned, ClamAV stopped at a limit ({sig})")),
                Verdict::Error(e) => {
                    errors += 1;
                    log(&format!("{f} (package {n}): ClamAV could not scan it: {e}"));
                }
            }
        }
        done += 1;
        files += s.files.len() as u64;
        found += k;
        scanned
            .insert(n.clone(), Scanned { version, time: now.rfc3339_nano(), files: s.files.len() as u64, skipped: s.skipped(), found: k });
    }
    // the findings first: a scan remembered as done must have raised what it found
    if !findings.is_empty() {
        if let Err(e) = append_findings(&p.at("findings.jsonl"), &findings) {
            log(&format!("cannot record the findings in {}: {e}", p.at("findings.jsonl")));
            return 1;
        }
    }
    // what is left: installed, not left out by rule, and not scanned at the version installed
    pending.retain(|n| {
        versions.contains_key(n) && !by_rule.contains(n) && !scanned.get(n).is_some_and(|s| Some(&s.version) == versions.get(n))
    });
    if let Err(e) = write_scanned(&scanned_path, &scanned) {
        log(&format!("cannot remember the scanned packages in {scanned_path}: {e}"));
    }
    if let Err(e) = write_pending(&pending_path, &pending) {
        log(&format!("cannot keep what is left in {pending_path}: {e}"));
    }
    let mut skipped: Vec<String> = skipped_why.iter().map(|(w, c)| format!("{c} {w}")).collect();
    if too_big > 0 {
        skipped.push(format!("{too_big} over 256 MiB"));
    }
    if over_cap > 0 {
        skipped.push(format!("{over_cap} past a package's 2 GiB"));
    }
    let mut summary = format!("scanned {done} package(s), {files} file(s): {found} finding(s)");
    if errors > 0 {
        summary += &format!(", {errors} file(s) ClamAV could not scan");
    }
    if !by_rule.is_empty() {
        summary += &format!("; skipped {} by rule: {}", by_rule.len(), by_rule.join(", "));
    }
    if !skipped.is_empty() {
        summary += &format!("; not given to ClamAV: {}", skipped.join(", "));
    }
    if left > 0 {
        summary += &format!("; {left} package(s) left for the next scan");
        if !other.is_empty() {
            summary += &format!(" (ClamAV said: {other})");
        }
    }
    log(&summary);
    if left > 0 && finished {
        return 1; // ClamAV ended without an answer for every file: it failed
    }
    0
}

/// `heimdalld pkgscan list`: what was scanned (any account; the files are readable by all).
pub fn list(dir: &str) -> i32 {
    let p = Paths::new(dir);
    let scanned = read_scanned(&p.at("scanned.json"));
    if scanned.is_empty() {
        println!("no package scanned yet");
        return 0;
    }
    for (n, s) in &scanned {
        println!("{n} {}: {} file(s) scanned, {} left out, {} finding(s), {}", s.version, s.files, s.skipped, s.found, s.time);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("heimdall-pkgscan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }

    #[test]
    fn names_are_pacmans_and_each_once() {
        let got = names(b"linux\n  glibc \nlinux\n-rf\n.hidden\nfoo bar\npython-requests\nlib32-gcc-libs\nx@y_z+1.2\n\n");
        assert_eq!(got, ["linux", "glibc", "python-requests", "lib32-gcc-libs", "x@y_z+1.2"]);
        assert!(!valid_name(&"a".repeat(257)));
        assert!(!valid_name("a/b") && !valid_name("a;b") && !valid_name(""));
    }

    #[test]
    fn the_queue_is_a_new_file_and_nothing_else() {
        let d = tmp("queue");
        let dir = format!("{d}/state");
        assert_eq!(queue(&dir, b"evil\nclean\n"), 0);
        let q: Vec<_> = std::fs::read_dir(format!("{dir}/queue")).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(q.len(), 1, "{q:?}");
        let name = q[0].to_string_lossy().into_owned();
        assert!(name.ends_with(".list") && !name.starts_with('.'), "{name}");
        assert_eq!(std::fs::read_to_string(format!("{dir}/queue/{name}")).unwrap(), "evil\nclean\n");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(format!("{dir}/queue")).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o755);
        // nothing valid: nothing written
        assert_eq!(queue(&dir, b"-x\n\n"), 0);
        assert_eq!(std::fs::read_dir(format!("{dir}/queue")).unwrap().count(), 1);
        // a link where the folder should be is never written through
        let other = format!("{d}/other");
        std::fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink(&other, format!("{d}/linked")).unwrap();
        assert_eq!(queue(&format!("{d}/linked"), b"x\n"), 1);
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn data_links_and_big_files_are_left_out() {
        let d = tmp("select");
        let w = |p: &str, n: usize| {
            std::fs::create_dir_all(std::path::Path::new(&format!("{d}{p}")).parent().unwrap()).unwrap();
            std::fs::write(format!("{d}{p}"), vec![b'x'; n]).unwrap();
            format!("{d}{p}")
        };
        let a = w("/bin/a", 10);
        let b = w("/bin/b", 30);
        let c = w("/bin/c", 30);
        let big = w("/bin/big", 101);
        std::os::unix::fs::symlink(&a, format!("{d}/bin/link")).unwrap();
        let mut paths = vec![format!("{d}/bin/"), a.clone(), big, format!("{d}/bin/link"), b.clone(), c, format!("{d}/bin/gone")];
        // the skipped folders are absolute (as pacman lists them); they are left out before anything is looked up
        paths.extend(["/usr/share/man/man1/x.1.gz", "/usr/share/locale/de/LC_MESSAGES/x.mo", "/usr/share/doc/x/README"].map(String::from));
        let s = select(&paths, 100, 50);
        assert_eq!(s.files, [a, b], "the folder, the link and the missing file are not files; c is past the package's 50 bytes");
        assert_eq!((s.too_big, s.over_cap), (1, 1));
        assert_eq!(s.data, BTreeMap::from([("documentation", 1), ("manual pages", 1), ("translations", 1)]));
        assert_eq!(s.skipped(), 5);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn clamavs_lines_are_read_for_the_files_given_only() {
        let known = BTreeMap::from([("/opt/x/a: b".to_string(), 0), ("/opt/x/c".to_string(), 0), ("/opt/x/e".to_string(), 1)]);
        let l = |s: &str| parse_line(s, &known);
        assert_eq!(l("/opt/x/a: b: Eicar-Signature FOUND\n"), Some(("/opt/x/a: b".into(), Verdict::Found("Eicar-Signature".into()))));
        assert_eq!(l("/opt/x/c: OK"), Some(("/opt/x/c".into(), Verdict::Clean)));
        assert_eq!(l("/opt/x/e: Empty file"), Some(("/opt/x/e".into(), Verdict::Clean)));
        assert_eq!(
            l("/opt/x/c: Heuristics.Limits.Exceeded.MaxFileSize FOUND"),
            Some(("/opt/x/c".into(), Verdict::NotFully("Heuristics.Limits.Exceeded.MaxFileSize".into())))
        );
        assert_eq!(
            l("/opt/x/c: Can't open file or directory ERROR"),
            Some(("/opt/x/c".into(), Verdict::Error("Can't open file or directory ERROR".into())))
        );
        assert_eq!(l("/etc/passwd: Eicar-Signature FOUND"), None, "not a file it was given");
        assert_eq!(l("LibClamAV Warning: something"), None);
    }

    /// clamscan writes "Virus(es) detected ERROR" after the line that names what it found or the limit it stopped at: the worse
    /// answer counts, so a find is never lost and a file that is only too large is not said to hold a virus (HEI-117).
    #[test]
    fn two_lines_about_one_file_count_as_the_worse_one() {
        let d = tmp("two-lines");
        let bin = format!("{d}/clamscan");
        let limit = "Heuristics.Limits.Exceeded.MaxFileSize FOUND";
        let script = format!(
            "#!/bin/sh\necho '/x/big: {limit}'\necho '/x/big: Virus(es) detected ERROR'\necho '/x/bad: Eicar-Signature FOUND'\necho '/x/bad: Virus(es) detected ERROR'\necho '/x/both: {limit}'\necho '/x/both: Eicar-Signature FOUND'\necho '/x/both: Virus(es) detected ERROR'\necho '/x/back: Eicar-Signature FOUND'\necho '/x/back: {limit}'\n"
        );
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let known = ["/x/big", "/x/bad", "/x/both", "/x/back"].map(|p| (p.to_string(), 0));
        let (v, _, _) = scan_list(&bin, false, "/nonexistent", &BTreeMap::from(known), Duration::from_secs(60));
        let found = Verdict::Found("Eicar-Signature".into());
        assert_eq!(v["/x/big"], Verdict::NotFully("Heuristics.Limits.Exceeded.MaxFileSize".into()));
        assert_eq!((&v["/x/bad"], &v["/x/both"], &v["/x/back"]), (&found, &found, &found));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// clamdscan says "OK" for a path clamd.conf excludes and for a link, and scans neither (HEI-121).
    #[test]
    fn an_answer_that_scanned_nothing_is_never_clean() {
        let d = tmp("nothing");
        let (bin, link) = (format!("{d}/clamdscan"), format!("{d}/link"));
        std::os::unix::fs::symlink("nowhere", &link).unwrap();
        let script = format!(
            "#!/bin/sh\ncase \"$*\" in *--verbose*) echo '/x/a: Excluded' ;; esac\necho '/x/a: OK'\necho '{link}: OK'\necho '/x/b: OK'\n"
        );
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let known = ["/x/a", "/x/b", &link].map(|p| (p.to_string(), 0));
        let (v, _, _) = scan_list(&bin, true, "/nonexistent", &BTreeMap::from(known), Duration::from_secs(60));
        assert_eq!(v["/x/a"], Verdict::Error(EXCLUDED.into()));
        assert_eq!(v[&link], Verdict::Error(IS_LINK.into()));
        assert_eq!(v["/x/b"], Verdict::Clean);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn clamav_is_stopped_at_the_time_cap() {
        let d = tmp("cap");
        let bin = format!("{d}/clamscan");
        std::fs::write(&bin, "#!/bin/sh\necho '/x/a: OK'\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let known = BTreeMap::from([("/x/a".to_string(), 0), ("/x/b".to_string(), 0)]);
        let t = Instant::now();
        let (v, finished, _) = scan_list(&bin, false, "/nonexistent", &known, Duration::from_millis(500));
        assert!(!finished && t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        assert_eq!(v, BTreeMap::from([("/x/a".to_string(), Verdict::Clean)]));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The real clamscan where it is installed, run as this user over two files of a temporary folder: EICAR (put together
    /// here) is found, the other file is clean, and the limits on its command line are ones it accepts. Ignored: it loads
    /// ClamAV's whole database (about 20 seconds and 1 GB); run it with `--ignored` after a ClamAV upgrade.
    #[test]
    #[ignore]
    fn the_real_clamscan_reads_the_list_and_finds_eicar() {
        let Some(bin) = crate::cli::immunity::scan::look_path("clamscan") else {
            eprintln!("skipped: no clamscan");
            return;
        };
        let d = tmp("real");
        let (evil, clean, list) = (format!("{d}/evil"), format!("{d}/clean"), format!("{d}/files.list"));
        std::fs::write(&evil, [&b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"[..], b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat()).unwrap();
        std::fs::write(&clean, "nothing here\n").unwrap();
        std::fs::write(&list, format!("{evil}\n{clean}\n")).unwrap();
        let known = BTreeMap::from([(evil.clone(), 0), (clean.clone(), 0)]);
        let (v, finished, other) = scan_list(&bin, false, &list, &known, Duration::from_secs(600));
        let _ = std::fs::remove_dir_all(&d);
        assert!(finished, "{other}");
        assert!(matches!(v.get(&evil), Some(Verdict::Found(s)) if s.to_ascii_lowercase().contains("eicar")), "{v:?} {other}");
        assert_eq!(v.get(&clean), Some(&Verdict::Clean), "{other}");
    }

    #[test]
    fn a_rule_is_a_name_or_a_pattern() {
        // (pattern, name, matches)
        let cases = [
            ("metasploit", "metasploit", true),
            ("metasploit", "metasploit-git", false),
            ("metasploit", "xmetasploit", false),
            ("lykan-*", "lykan-webaudit", true),
            ("lykan-*", "lykan-", true),
            ("lykan-*", "lykan", false),
            ("*-git", "argus-git", true),
            ("*-git", "argus-gitx", false),
            ("python-*-git", "python-impacket-git", true),
            ("a*b*c", "aXXbYYc", true),
            ("a*b*c", "aXXbYY", false),
            ("a*b", "abab", true),
            ("hash?at", "hashcat", true),
            ("hash?at", "hashat", false),
            ("?", "x", true),
        ];
        for (pat, name, want) in cases {
            assert_eq!(glob_match(pat, name), want, "{pat} {name}");
        }
        for ok in ["metasploit", "lykan-*", "*-git", "lib32-gcc-libs", "x@y_z+1.2", "hash?at"] {
            assert!(valid_pattern(ok), "{ok}");
        }
        for bad in ["*", "**", "?*", "", "a b", "a/b", "[ab]", "a;b", &"a".repeat(257)] {
            assert!(!valid_pattern(bad), "{bad}");
        }
        let (rules, warnings) = parse_rules(
            "# LykanOS's tools\nmetasploit\n  sqlmap   # a comment after it\n\nlykan-*\n*\nrm -rf\n#only a comment\n",
            "/etc/heimdall/pkgscan-skip.d/os.conf",
        );
        assert_eq!(rules, ["metasploit", "sqlmap", "lykan-*"]);
        assert_eq!(
            warnings,
            [
                "/etc/heimdall/pkgscan-skip.d/os.conf:6: \"*\" is not a package name or pattern (letters, digits, @._+-, * and ?); ignored",
                "/etc/heimdall/pkgscan-skip.d/os.conf:7: \"rm -rf\" is not a package name or pattern (letters, digits, @._+-, * and ?); ignored",
            ]
        );
    }

    #[test]
    fn rules_anyone_could_write_are_ignored() {
        // as this account (not root), every rule file and folder made here is someone else's: none counts, each is said
        if rustix::process::geteuid().is_root() {
            return;
        }
        let d = tmp("rules");
        assert_eq!(SkipRules::read(&format!("{d}/none")), (SkipRules::default(), Vec::<String>::new()), "no folder: no rules");
        let dir = format!("{d}/skip.d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(format!("{dir}/os.conf"), "evil\n").unwrap();
        let (rules, warnings) = SkipRules::read(&dir);
        assert!(rules.rules.is_empty() && !rules.matches("evil"));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with(&format!("{dir} is ignored: it must be root's and writable by root alone (owner ")),
            "{warnings:?}"
        );
        std::fs::write(format!("{d}/file"), "").unwrap();
        let (_, warnings) = SkipRules::read(&format!("{d}/file"));
        assert_eq!(warnings, [format!("{d}/file is not a folder; its rules are ignored")]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_memory_reads_what_it_wrote() {
        let d = tmp("memo");
        let p = format!("{d}/scanned.json");
        let m = BTreeMap::from([
            ("a\"b".to_string(), Scanned { version: "1.0-1".into(), time: "t".into(), files: 3, skipped: 2, found: 1 }),
            ("c".to_string(), Scanned { version: "2:3-4".into(), ..Default::default() }),
        ]);
        write_scanned(&p, &m).unwrap();
        assert_eq!(read_scanned(&p), m);
        assert!(read_scanned(&format!("{d}/none")).is_empty());
        std::fs::write(&p, "not json").unwrap();
        assert!(read_scanned(&p).is_empty());
        let pend = BTreeSet::from(["x".to_string(), "y".to_string()]);
        write_pending(&format!("{d}/pending.json"), &pend).unwrap();
        assert_eq!(read_pending(&format!("{d}/pending.json")), pend);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
