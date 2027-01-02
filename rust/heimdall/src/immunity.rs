//! What the daemon needs of immunity (Go: internal/immunity): the index of what is held (read for GET /v1/quarantine and to
//! know a sample a rule draft names) and the rule drafts file (GET and POST /v1/rules/drafts). The rest (keeping, testing,
//! approving, releasing samples) is root's, through `heimdalld immunity`, and stays in Go.

use crate::gojson;
use crate::gostruct::{self, Field, Ty, Val};
use crate::gotime::Time;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;

/// The root-only store's folder (HEIMDALL_IMMUNITY_DIR in tests); its index is readable by heimdalld's group.
pub const DEFAULT_DIR: &str = "/var/lib/heimdall-immunity";
pub const DEFAULT_RULE_DRAFTS: &str = "/var/lib/heimdall/rule-drafts.json";
const MAX_RULE: usize = 16 << 10;
const MAX_DRAFTS: usize = 100;

static STRS: Ty = Ty::Slice(&Ty::Str);
static ELF: Ty = Ty::Struct(
    "immunity.ELFInfo",
    &[
        Field("class", &Ty::Str, false),
        Field("machine", &Ty::Str, false),
        Field("type", &Ty::Str, false),
        Field("interp", &Ty::Str, true),
        Field("needed", &STRS, true),
        Field("stripped", &Ty::Bool, false),
        Field("static", &Ty::Bool, false),
    ],
);
static REPORT: Ty = Ty::Struct(
    "immunity.Report",
    &[
        Field("entropy", &Ty::Float, false),
        Field("head", &Ty::Str, true),
        Field("strings", &STRS, true),
        Field("elf", &Ty::Ptr(&ELF), true),
    ],
);
static ANALYSIS: Ty = Ty::Struct(
    "immunity.Analysis",
    &[
        Field("time", &Ty::Time, false),
        Field("profile", &Ty::Str, false),
        Field("run_id", &Ty::Str, true),
        Field("status", &Ty::Str, false),
        Field("output", &Ty::Str, true),
        Field("error", &Ty::Str, true),
    ],
);
/// Sarina's analysis of a held sample (Go: immunity.SarinaAnalysis): untrusted text for the owner.
pub static SARINA_ANALYSIS: Ty = Ty::Struct(
    "immunity.SarinaAnalysis",
    &[
        Field("time", &Ty::Time, false),
        Field("trigger", &Ty::Str, false),
        Field("status", &Ty::Str, false),
        Field("output", &Ty::Str, true),
        Field("error", &Ty::Str, true),
        Field("rule_draft", &Ty::Str, true),
        Field("similar", &Ty::Bool, true),
    ],
);
/// Another place a held file was taken from, one of `copies`, and as what it goes back there (HEI-124, the Rust heimdalld only).
pub static COPY: Ty = Ty::Struct(
    "immunity.Copy",
    &[
        Field("path", &Ty::Str, false),
        Field("uid", &Ty::Int, false),
        Field("gid", &Ty::Int, false),
        Field("mode", &Ty::Uint32, false),
        Field("mtime", &Ty::Int, false),
        // who took it from there (HEI-131; none: whoever the entry's own source is)
        Field("source", &Ty::Str, true),
    ],
);
static COPIES: Ty = Ty::Slice(&COPY);
/// One held sample (Go: immunity.Entry).
pub static ENTRY: Ty = Ty::Struct(
    "immunity.Entry",
    &[
        Field("sha256", &Ty::Str, false),
        Field("size", &Ty::Int, false),
        Field("kind", &Ty::Str, false),
        Field("original", &Ty::Str, false),
        Field("reason", &Ty::Str, false),
        Field("source", &Ty::Str, false),
        Field("added", &Ty::Time, false),
        Field("status", &Ty::Str, false),
        Field("confirmed", &Ty::Time, true),
        Field("clamav", &Ty::Str, true),
        Field("held_at", &Ty::Time, true),
        Field("uid", &Ty::Int, true),
        Field("gid", &Ty::Int, true),
        Field("mode", &Ty::Uint32, true),
        Field("mtime", &Ty::Int, true),
        Field("seen_since", &Ty::Time, true),
        Field("released", &Ty::Time, true),
        Field("released_by", &Ty::Str, true),
        Field("copies", &STRS, true),
        Field("report", &Ty::Ptr(&REPORT), true),
        Field("analysis", &Ty::Ptr(&ANALYSIS), true),
        Field("sarina_analysis", &Ty::Ptr(&SARINA_ANALYSIS), true),
        // (the Rust heimdalld only, HEI-124) why the original, or another name of it, is still where it was
        Field("left_in_place", &Ty::Str, true),
        // ClamAV has not been asked about it yet
        Field("unscanned", &Ty::Bool, true),
        // each of `copies` with its own owner, mode and time (none: they are the first one's)
        Field("copies_as", &COPIES, true),
    ],
);
pub static ENTRIES: Ty = Ty::Slice(&ENTRY);

static RULE_TEST: Ty = Ty::Struct(
    "immunity.RuleTest",
    &[
        Field("time", &Ty::Time, false),
        Field("text_sha256", &Ty::Str, false),
        Field("matched_sample", &Ty::Bool, false),
        Field("false_positives", &STRS, true),
        Field("fp_count", &Ty::Int, false),
        Field("scanned", &STRS, false),
        Field("error", &Ty::Str, true),
    ],
);
/// One rule draft (Go: immunity.Rule).
pub static RULE: Ty = Ty::Struct(
    "immunity.Rule",
    &[
        Field("id", &Ty::Str, false),
        Field("name", &Ty::Str, false),
        Field("sample_sha256", &Ty::Str, false),
        Field("text", &Ty::Str, false),
        Field("text_sha256", &Ty::Str, false),
        Field("note", &Ty::Str, true),
        Field("uid", &Ty::Uint32, false),
        Field("time", &Ty::Time, false),
        Field("status", &Ty::Str, false),
        Field("test", &Ty::Ptr(&RULE_TEST), true),
        Field("decided", &Ty::Time, true),
        Field("by", &Ty::Str, true),
        Field("installed", &Ty::Str, true),
        Field("warnings", &STRS, true),
    ],
);
pub static RULES: Ty = Ty::Slice(&RULE);

/// The file with the entries, in the store `dir`.
pub fn index(dir: &str) -> String {
    format!("{dir}/immunity.json")
}

/// The index of what is held, newest first (Go: Store.Load): None for no file; Err for anything else that went wrong.
pub fn load_entries(dir: &str) -> Result<Option<Val>, String> {
    let path = index(dir);
    let b = match crate::state::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(crate::sources::go_path_error("open", &path, &e)),
        Ok(b) => b,
    };
    match gostruct::unmarshal(&ENTRIES, &b) {
        (_, Some(e)) => Err(e.0),
        (Val::Slice(None), None) => Ok(None),
        (v, None) => Ok(Some(v)),
    }
}

/// The SHA-256s of what is held (errors: none).
pub fn held_hashes(dir: &str) -> Vec<String> {
    match load_entries(dir) {
        Ok(Some(Val::Slice(Some(es)))) => es.iter().map(|e| gostruct::str_field(&ENTRY, e, "sha256").to_string()).collect(),
        _ => Vec::new(),
    }
}

/// The store's status of the sample with this SHA-256 ("" when it keeps none or cannot be read), for a Wine run's
/// program (HEI-10; Go: cmd/heimdalld immunitySample).
pub fn sample_status(dir: &str, sha: &str) -> String {
    match load_entries(dir) {
        Ok(Some(Val::Slice(Some(es)))) => es
            .iter()
            .find(|e| gostruct::str_field(&ENTRY, e, "sha256") == sha)
            .map(|e| gostruct::str_field(&ENTRY, e, "status").to_string())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// The drafts file (Go: immunity.Rules).
pub struct Rules {
    pub path: String,
    /// YARA-X's checker ("": HEIMDALL_YARA_CHECK, else the default; rulelint.rs).
    pub check: String,
}

static LOCK: Mutex<()> = Mutex::new(());

/// Go's CheckRule: one rule named Heimdall_..., with a condition, no import or include, at most 16 KiB of printable text,
/// nothing ClamAV does not load (the lint's hard errors); the rule's name. The patterns are Go's with its ASCII `\s` and `\b`.
pub fn check_rule(text: &str) -> Result<String, String> {
    use std::sync::OnceLock;
    static RX: OnceLock<(regex::Regex, regex::Regex, regex::Regex)> = OnceLock::new();
    let (name_rx, good, forbidden) = RX.get_or_init(|| {
        let s = r"[\t\n\x0C\r ]";
        (
            regex::Regex::new(&format!(r"(?m)^{s}*(?:private{s}+|global{s}+)*rule{s}+([A-Za-z_][A-Za-z0-9_]*)"))
                .expect("rule name pattern"),
            regex::Regex::new(r"^Heimdall_[A-Za-z0-9_]{1,64}$").expect("good name pattern"),
            regex::Regex::new(&format!(r"(?m)^{s}*(import|include)(?-u:\b)")).expect("forbidden pattern"),
        )
    });
    if text.is_empty() || text.len() > MAX_RULE {
        return Err("a rule is 1 byte to 16 KiB".into());
    }
    if text.chars().any(|c| c == '\0' || (c < ' ' && !matches!(c, '\n' | '\t' | '\r'))) {
        return Err("a rule is printable text".into());
    }
    if forbidden.is_match(text) {
        return Err("no import or include: a rule stands alone".into());
    }
    let names: Vec<regex::Captures> = name_rx.captures_iter(text).collect();
    if names.len() != 1 {
        return Err(format!("exactly one rule per draft (found {})", names.len()));
    }
    let name = names[0][1].to_string();
    if !good.is_match(&name) {
        return Err("the rule's name starts with Heimdall_ (letters, digits and _ after it, at most 64), so ClamAV's report says where it came from".into());
    }
    if !text.contains("condition:") {
        return Err("a rule needs a condition".into());
    }
    let (e, _) = crate::rulelint::lint(text);
    if !e.is_empty() {
        return Err(e); // what ClamAV would not load (rulelint.rs)
    }
    Ok(name)
}

pub(crate) fn sha_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// What a draft request kept (or found already kept).
#[derive(Clone, Debug, PartialEq)]
pub struct Drafted {
    pub id: String,
    pub name: String,
    pub sample: String,
    pub status: String,
    /// The lint's and YARA-X's warnings kept with the draft.
    pub warnings: Vec<String>,
}

impl Rules {
    /// The drafts, newest last (Go: Rules.Load: never through a link, at most 8 MiB read). None: no file, or `null`.
    pub fn load(&self) -> Result<Option<Val>, String> {
        let f = match crate::safefs::open_plain(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(crate::sources::go_path_error("open", &self.path, &e)),
            Ok(f) => f,
        };
        let mut b = Vec::new();
        f.take(8 << 20).read_to_end(&mut b).map_err(|e| crate::sources::go_path_error("read", &self.path, &e))?;
        match gostruct::unmarshal(&RULES, &b) {
            (_, Some(e)) => Err(e.0),
            (Val::Slice(None), None) => Ok(None),
            (v, None) => Ok(Some(v)),
        }
    }

    /// Keeps a new draft (Go: Rules.Draft); the same text for the same sample is not kept twice.
    pub fn draft(&self, sample: &str, text: &str, note: &str, uid: u32, now: Time) -> Result<Drafted, String> {
        if !sha_ok(sample) {
            return Err("sample_sha256: the held sample's 64-character SHA-256".into());
        }
        let (name, warn) = match crate::rulelint::judge(&self.check, text) {
            (Ok(n), w) => (n, w),
            (Err(e), _) => return Err(e),
        };
        // Go cuts the note at 2000 bytes, inside a letter if it falls there
        let note = if note.len() > 2000 { Val::Bytes(note.as_bytes()[..2000].to_vec()) } else { Val::Str(note.to_string()) };
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut rs = match self.load()? {
            Some(Val::Slice(Some(rs))) => rs,
            _ => Vec::new(),
        };
        let sum = crate::state::hex(&<sha2::Sha256 as sha2::Digest>::digest(text.as_bytes()));
        let s = |r: &Val, k: &str| gostruct::str_field(&RULE, r, k).to_string();
        if let Some(o) = rs.iter().find(|o| s(o, "sample_sha256") == sample && s(o, "text_sha256") == sum) {
            let warnings = match gostruct::field(&RULE, o, "warnings") {
                Some(Val::Slice(Some(w))) => w.iter().map(|x| if let Val::Str(s) = x { s.clone() } else { String::new() }).collect(),
                _ => Vec::new(),
            };
            return Ok(Drafted { id: s(o, "id"), name: s(o, "name"), sample: s(o, "sample_sha256"), status: s(o, "status"), warnings });
        }
        let mut id = [0u8; 4];
        crate::grants::random(&mut id);
        let id = crate::state::hex(&id);
        let mut d = gostruct::zero(&RULE);
        if let Val::Struct(f) = &mut d {
            f[0] = Val::Str(id.clone());
            f[1] = Val::Str(name.clone());
            f[2] = Val::Str(sample.to_string());
            f[3] = Val::Str(text.to_string());
            f[4] = Val::Str(sum);
            f[5] = note;
            f[6] = Val::Uint(uid as u64);
            f[7] = Val::Time(now.utc());
            f[8] = Val::Str("draft".into());
            f[13] = Val::Slice(if warn.is_empty() { None } else { Some(warn.iter().cloned().map(Val::Str).collect()) });
        }
        rs.push(d);
        if rs.len() > MAX_DRAFTS {
            let cut = rs.len() - MAX_DRAFTS;
            rs.drain(..cut);
        }
        self.save(&Val::Slice(Some(rs)))?;
        Ok(Drafted { id, name, sample: sample.to_string(), status: "draft".into(), warnings: warn })
    }

    /// Go's save: MarshalIndent with two spaces, a temporary file beside it (0640, the folder's owner when root writes),
    /// renamed into place.
    pub(crate) fn save(&self, rs: &Val) -> Result<(), String> {
        let b =
            gostruct::to_json_indented(&RULES, rs, "  ").ok_or_else(|| "json: error calling MarshalJSON for type time.Time".to_string())?;
        let dir = std::path::Path::new(&self.path).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| ".".into());
        let mut r = [0u8; 5];
        crate::grants::random(&mut r);
        let tmp = format!("{dir}/.rule-drafts-{}", u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], 0, 0, 0]));
        let res = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = crate::safefs::new_file(&tmp, 0o640)?;
            f.write_all(b.as_bytes())?;
            let _ = std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o640));
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } == 0 {
                if let Ok(m) = std::fs::metadata(&dir) {
                    let _ = std::os::unix::fs::chown(&tmp, Some(m.uid()), Some(m.gid()));
                }
            }
            drop(f);
            std::fs::rename(&tmp, &self.path)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res.map_err(|e| e.to_string())
    }
}

/// Where requests for the root unit (heimdall-requests.service) wait, in the daemon's own folder: only it and root can write
/// there (HEI-113).
pub const REQUEST_DIR: &str = "/var/lib/heimdall/immunity-requests";
/// More than this waiting means the root unit is not running, so no more are added. One run takes as many (cli/immunity.rs).
pub const MAX_WAITING: usize = 100;
/// The most releases one account may leave waiting through the API, and all accounts together: one run looks at as many
/// (`MOST_RELEASES`), so none that was taken here is refused there for their number.
pub const MAX_ASKED_BY_ONE: usize = 10;
pub const MAX_ASKED: usize = 20;
const MAX_WHY: usize = 1000;

/// Leaves a request for the root unit. Root writes here too (cli/immunity.rs), and heimdalld's account could put a link in the
/// way, so all is done in the folder that was opened and none is followed. Written under a hidden name, which neither a run nor
/// the path unit looks at, then renamed: nobody reads half of one.
pub(crate) fn leave_request(dir: &str, name: &str, body: &str) -> Result<(), String> {
    use rustix::fs::{openat, renameat, unlinkat, AtFlags, Mode, OFlags};
    use std::io::Write;
    use std::os::unix::fs::DirBuilderExt;
    let failed = |op: &str, path: &str, e: std::io::Error| crate::sources::go_path_error(op, path, &e);
    let parent = std::path::Path::new(dir).parent().unwrap_or(std::path::Path::new("/"));
    // the daemon's folder too, when it has not run yet: systemd gives all of it to the daemon at its first start
    std::fs::DirBuilder::new().recursive(true).mode(0o750).create(parent).map_err(|e| failed("mkdir", &parent.to_string_lossy(), e))?;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(failed("mkdir", dir, e)),
        _ => {}
    }
    let folder = crate::safefs::open_folder(dir).map_err(|e| failed("open", dir, e))?;
    if rustix::process::geteuid().is_root() {
        // made by root just now: the daemon could never write there
        let owner = |m: std::fs::Metadata| (m.uid(), m.gid());
        let (is, should) = (folder.metadata().map(owner), std::fs::metadata(parent).map(owner));
        if let (Ok((0, _)), Ok((uid, gid))) = (is, should) {
            std::os::unix::fs::fchown(&folder, Some(uid), Some(gid)).map_err(|e| failed("chown", dir, e))?;
        }
    }
    let waiting = waiting(dir).len();
    if waiting >= MAX_WAITING {
        return Err(format!("{waiting} requests are waiting in {dir}: is heimdall-requests.path running?"));
    }
    let tmp = format!(".{name}.{}", std::process::id());
    let path = format!("{dir}/{name}");
    // a leftover of a program that was killed with this same process id
    let _ = unlinkat(&folder, &tmp, AtFlags::empty());
    let new = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    #[expect(clippy::disallowed_methods, reason = "O_EXCL opens nothing that was there")]
    let done = openat(&folder, &tmp, new, Mode::from_raw_mode(0o644))
        .map_err(std::io::Error::from)
        .and_then(|f| std::fs::File::from(f).write_all(body.as_bytes()))
        .and_then(|()| Ok(renameat(&folder, &tmp, &folder, name)?));
    if done.is_err() {
        let _ = unlinkat(&folder, &tmp, AtFlags::empty());
    }
    done.map_err(|e| failed("write", &path, e))
}

/// The names of the requests that wait (hidden ones are not finished yet).
fn waiting(dir: &str) -> Vec<String> {
    let names = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned());
    names.filter(|n| !n.starts_with('.')).collect()
}

/// Asks the root unit for one thing about a file by its SHA-256, as Go does: `WHAT-<16 hex>.json` holding `{"KEY":"<sha256>"}`.
pub(crate) fn queue(dir: &str, what: &str, key: &str, sha: &str) -> Result<(), String> {
    if !sha_ok(sha) {
        return Err("a full SHA-256 is needed".into());
    }
    let mut b = String::new();
    let mut o = gojson::ObjectWriter::new(&mut b);
    o.str(key, sha);
    o.end();
    leave_request(dir, &format!("{what}-{}.json", &sha[..16]), &b)
}

/// Asks the root unit to copy a file Limbo held into immunity's store (Go: QueueTakeLimbo).
pub fn queue_take_limbo(dir: &str, sha: &str) -> Result<(), String> {
    queue(dir, "take", "take_limbo", sha)
}

/// Why a release an account asks for is not passed on.
#[derive(Debug, PartialEq)]
pub enum NotAsked {
    /// The request is no good.
    Bad(&'static str),
    /// This account has enough waiting.
    TooMany,
    /// Too much waits altogether.
    Full,
    Failed(String),
}

/// Asks the root unit to release a held file if it can prove that the file was there before, for the account `uid`
/// (POST /v1/quarantine/requests). The account is in the request's name, so none can replace another's; the same file asked for
/// again while the first request waits is that one, with the newer reason.
pub fn queue_release(dir: &str, sha: &str, why: &str, uid: u32) -> Result<(), NotAsked> {
    if !sha_ok(sha) {
        return Err(NotAsked::Bad("release_if_proven: the held file's 64-character SHA-256 (GET /v1/quarantine)"));
    }
    if why.len() > MAX_WHY || why.chars().any(char::is_control) {
        return Err(NotAsked::Bad("why: one line of at most 1000 bytes"));
    }
    // counted and left by one caller at a time, or several at once would leave more than they may
    static ASKING: Mutex<()> = Mutex::new(());
    let _one = ASKING.lock().unwrap_or_else(|p| p.into_inner());
    let own = format!("release-{uid}-");
    let name = format!("{own}{sha}.json");
    let asked: Vec<String> = waiting(dir).into_iter().filter(|n| n.starts_with("release-")).collect();
    if !asked.contains(&name) {
        if asked.iter().filter(|n| n.starts_with(&own)).count() >= MAX_ASKED_BY_ONE {
            return Err(NotAsked::TooMany);
        }
        if asked.len() >= MAX_ASKED {
            return Err(NotAsked::Full);
        }
    }
    let mut b = String::new();
    let mut o = gojson::ObjectWriter::new(&mut b);
    o.str("release_if_proven", sha);
    o.str("why", why);
    o.raw("uid", &uid.to_string());
    o.end();
    leave_request(dir, &name, &b).map_err(NotAsked::Failed)
}

/// A sink that, for each file Limbo held as malware (limbo-exchange, exchange.held), passes the alert on and then asks for the
/// copy (Go: takeHeld in cmd/heimdalld asks first; owner decision 2026-11-05). In charge only.
pub struct TakeHeld {
    pub next: Box<dyn crate::alert::Sink>,
    pub dir: String,
    pub log: fn(&str),
}

impl crate::alert::Sink for TakeHeld {
    fn write(&mut self, a: &crate::alert::Alert) -> std::io::Result<()> {
        let r = self.next.write(a);
        if a.detector_id == "limbo-exchange" && a.event_kind == "exchange.held" && a.source == "limbo" {
            let sha = a.fields.get("sha256").map(String::as_str).unwrap_or("");
            if let Err(e) = queue_take_limbo(&self.dir, sha) {
                let what = format!(
                    "no copy of the held file {} was made, because root's unit couldn't be asked to do it",
                    crate::gotext::quote(sha)
                );
                (self.log)(&format!("{what}: {e}"));
                let remedy =
                    "Limbo still holds the file. The message says what's wrong (a full disk, or heimdall-requests.path isn't running)";
                let _ = self.next.write(&crate::alert::Alert::not_asked("copy", &what, &e, remedy));
            }
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A state folder of its own for a test, with the requests' folder in it (not made yet).
    fn state_folder(tag: &str) -> (std::path::PathBuf, String) {
        let d = std::env::temp_dir().join(format!("heimdall-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let requests = d.join("requests").to_string_lossy().into_owned();
        (d, requests)
    }

    #[test]
    fn a_held_file_is_asked_for_as_go_asks() {
        let (d, dir) = state_folder("take");
        let sha = "ab".repeat(32);
        for (what, key) in [("take", "take_limbo"), ("analyze", "analyze"), ("sarina", "sarina")] {
            queue(&dir, what, key, &sha).unwrap();
            let left = std::fs::read_to_string(format!("{dir}/{what}-{}.json", &sha[..16])).unwrap();
            assert_eq!(left, format!("{{\"{key}\":\"{sha}\"}}"));
        }
        assert_eq!(queue_take_limbo(&dir, "AB").unwrap_err(), "a full SHA-256 is needed");
        assert!(queue_take_limbo(&dir, &"AB".repeat(32)).is_err(), "Go's isHex64: lowercase only");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// HEI-113: the folder is the daemon's alone, a link in the way is not followed (root writes here too), nothing unfinished
    /// is left, and no more is added when nobody takes the requests away.
    #[test]
    fn a_request_is_left_whole_in_a_folder_of_the_daemons() {
        use std::os::unix::fs::symlink;
        let (d, dir) = state_folder("leave");
        let mode = |p: &str| std::fs::metadata(p).unwrap().mode() & 0o7777;
        std::fs::write(d.join("target"), "mine").unwrap();
        leave_request(&dir, "a.json", "{}").unwrap();
        assert_eq!(mode(&dir), 0o700);
        // links under the name and under the hidden one it is written as, and what a killed program left there
        std::fs::remove_file(format!("{dir}/a.json")).unwrap();
        symlink(d.join("target"), format!("{dir}/a.json")).unwrap();
        symlink(d.join("target"), format!("{dir}/.a.json.{}", std::process::id())).unwrap();
        std::fs::write(format!("{dir}/.b.json.{}", std::process::id()), "half").unwrap();
        for name in ["a.json", "b.json"] {
            leave_request(&dir, name, "{}").unwrap();
            assert!(std::fs::symlink_metadata(format!("{dir}/{name}")).unwrap().is_file());
        }
        assert_eq!(std::fs::read_to_string(d.join("target")).unwrap(), "mine");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "nothing unfinished stays");
        // a folder in the request's place: refused, and nothing unfinished stays
        std::fs::create_dir(format!("{dir}/c.json")).unwrap();
        assert!(leave_request(&dir, "c.json", "{}").unwrap_err().ends_with(": is a directory"));
        for n in 3..MAX_WAITING {
            leave_request(&dir, &format!("{n}.json"), "{}").unwrap();
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), MAX_WAITING);
        let full = leave_request(&dir, "one-more.json", "{}").unwrap_err();
        assert_eq!(full, format!("100 requests are waiting in {dir}: is heimdall-requests.path running?"));
        // the folder itself a link
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir(d.join("elsewhere")).unwrap();
        symlink(d.join("elsewhere"), &dir).unwrap();
        assert!(leave_request(&dir, "a.json", "{}").is_err());
        assert_eq!(std::fs::read_dir(d.join("elsewhere")).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Root and the daemon may write at once, and a run may read meanwhile: every request it sees is whole.
    #[test]
    fn nobody_reads_half_a_request() {
        let (d, dir) = state_folder("whole");
        let body = format!("{{\"why\":\"{}\"}}", "x".repeat(4000));
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|sc| {
            let reader = sc.spawn(|| {
                let mut seen = 0;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    for n in waiting(&dir) {
                        let got = std::fs::read_to_string(format!("{dir}/{n}")).unwrap();
                        assert_eq!(got, body);
                        seen += 1;
                    }
                }
                seen
            });
            let writers: Vec<_> = ["take", "analyze"]
                .map(|w| {
                    let (dir, body) = (&dir, &body);
                    sc.spawn(move || (0..400).for_each(|n| leave_request(dir, &format!("{w}-{}.json", n % 20), body).unwrap()))
                })
                .into();
            for w in writers {
                w.join().unwrap();
            }
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(reader.join().unwrap() > 100);
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    /// HEI-113: what an account may ask for, and how much of it may wait.
    #[test]
    fn a_release_is_asked_for_within_limits() {
        let (d, dir) = state_folder("release");
        let sha = |n: u32| format!("{n:064x}");
        let ask = |n: u32, uid: u32| queue_release(&dir, &sha(n), "why", uid);
        for bad in ["", "abababab", &"AB".repeat(32), &format!("{}\n", &sha(1)[1..]), &"../".repeat(22)[..64]] {
            assert!(matches!(queue_release(&dir, bad, "", 1), Err(NotAsked::Bad(_))), "{bad:?}");
        }
        for bad in ["x".repeat(1001), "a\nb".into(), "a\u{1b}[2J".into(), "a\0".into()] {
            assert!(matches!(queue_release(&dir, &sha(1), &bad, 1), Err(NotAsked::Bad(_))), "{bad:?}");
        }
        assert!(!std::path::Path::new(&dir).exists(), "nothing was written");

        // the same file by two accounts: two requests, each with its own account
        queue_release(&dir, &sha(0), &"\"<é".repeat(250), 1000).unwrap();
        queue_release(&dir, &sha(0), "mine", 1001).unwrap();
        let read = |uid: u32| -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(format!("{dir}/release-{uid}-{}.json", sha(0))).unwrap()).unwrap()
        };
        assert_eq!(read(1000), serde_json::json!({"release_if_proven": sha(0), "why": "\"<é".repeat(250), "uid": 1000}));
        assert_eq!(read(1001), serde_json::json!({"release_if_proven": sha(0), "why": "mine", "uid": 1001}));

        // ten of one account; the same again is no eleventh, and account 100 is not account 1000
        (1..10).for_each(|n| ask(n, 1000).unwrap());
        assert_eq!(ask(10, 1000), Err(NotAsked::TooMany));
        ask(9, 1000).unwrap();
        // twenty in all; Heimdall's own requests are not counted among them
        queue_take_limbo(&dir, &sha(1)).unwrap();
        (1..10).for_each(|n| ask(n, 100).unwrap());
        assert_eq!(ask(1, 1002), Err(NotAsked::Full));
        ask(5, 100).unwrap();
        // one was carried out: there is room for one
        std::fs::remove_file(format!("{dir}/release-1000-{}.json", sha(3))).unwrap();
        ask(1, 1002).unwrap();
        assert_eq!((ask(2, 1002), ask(11, 1000)), (Err(NotAsked::Full), Err(NotAsked::Full)));
        let _ = std::fs::remove_dir_all(&d);

        // many at once (the API answers its callers beside each other): not one more
        let (d, dir) = state_folder("release-at-once");
        std::thread::scope(|sc| {
            (0..40).for_each(|n| {
                drop(sc.spawn({
                    let (dir, sha) = (&dir, sha(n));
                    move || queue_release(dir, &sha, "why", 1000)
                }))
            })
        });
        assert_eq!(waiting(&dir).len(), MAX_ASKED_BY_ONE);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// HEI-119: the alert goes on first; the request for the copy is left after.
    #[test]
    fn an_alert_is_passed_on_before_the_copy_is_asked_for() {
        struct Next(String, std::sync::Arc<Mutex<Vec<bool>>>);
        impl crate::alert::Sink for Next {
            fn write(&mut self, _: &crate::alert::Alert) -> std::io::Result<()> {
                self.1.lock().unwrap().push(std::path::Path::new(&self.0).exists());
                Err(std::io::Error::other("the output's own answer"))
            }
        }
        let (d, dir) = state_folder("alert-first");
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let mut t = TakeHeld { next: Box::new(Next(dir.clone(), seen.clone())), dir: dir.clone(), log: |m| panic!("{m}") };
        let a = format!(
            r#"{{"time":"2026-01-01T00:00:00Z","detector_id":"limbo-exchange","severity":"warning","summary":"held","source":"limbo","event_kind":"exchange.held","fields":{{"sha256":"{}"}}}}"#,
            "ab".repeat(32)
        );
        let r = crate::alert::Sink::write(&mut t, &crate::alert::Alert::from_json(a.as_bytes()).unwrap());
        assert_eq!(r.unwrap_err().to_string(), "the output's own answer");
        assert_eq!(*seen.lock().unwrap(), [false], "nothing was asked for when the alert went on");
        assert_eq!(waiting(&dir), [format!("take-{}.json", "ab".repeat(8))]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_cut_note_is_written_as_go_writes_it() {
        let mut s = String::new();
        gostruct::write_bytes(&mut s, &"aé".as_bytes()[..2]);
        assert_eq!(s, r#""a\ufffd""#);
        let mut s = String::new();
        gostruct::write_bytes(&mut s, b"<\xe2\x82x\xff");
        assert_eq!(s, r#""\u003c\ufffd\ufffdx\ufffd""#);
    }
}
