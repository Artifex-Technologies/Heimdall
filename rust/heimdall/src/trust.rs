//! Trust (Go: internal/trust): the signed list of the files that decide how the AI agents behave, read and checked, and the
//! judge the file watch asks about a change to one of them (the daemon's half); and, below, the owner's side for
//! `heimdalld trust ...` (root): the key, signing, forgetting, restoring. The files in `/etc/heimdall/trust` are Go's:
//!
//!   owner.key      the signing key (base64 of Go's 64-byte ed25519 private key: the seed, then the public key; root, 0600)
//!   owner.pub      the public key (base64 of 32 bytes)
//!   manifest.json  `{"version":1,"signed_at":...,"files":{"/abs/path":"sha256"},"files_as":{"/abs/path":{"mode":...}}}`
//!   manifest.sig   base64 Ed25519 signature over the exact bytes of manifest.json
//!   mode           off | watch | enforce
//!   watch.json     `{"files":[...],"dirs":[...]}`
//!
//! A list that does not verify trusts nothing: every watched change is then "unsigned". Every file is read again on each
//! question, as in Go, so a new signature counts at once.

use crate::cli::apart;
use crate::detect::TrustJudge;
use crate::gojson::{self, Value};
use crate::gostruct::{self, Field, Ty, Val};
use crate::gotime::Time;
use crate::safefs::{self, Found, Lies};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const DEFAULT_DIR: &str = "/etc/heimdall/trust";

/// One trust folder (Go: Store).
#[derive(Clone, Debug)]
pub struct Store {
    pub dir: String,
}

/// The signed list (Go: Manifest).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Manifest {
    pub version: i64,
    pub signed_at: Time,
    pub files: BTreeMap<String, String>,
    /// As what each was signed (the Rust heimdalld only, HEI-131): not of a file that Go or an older heimdalld signed.
    pub files_as: BTreeMap<String, As>,
}

/// Mode, owner and group of a signed file.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct As {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

static AS: Ty =
    Ty::Struct("trust.As", &[Field("mode", &Ty::Uint32, false), Field("uid", &Ty::Uint32, false), Field("gid", &Ty::Uint32, false)]);

impl As {
    fn of(m: &std::fs::Metadata) -> As {
        use std::os::unix::fs::MetadataExt;
        As { mode: m.mode() & 0o777, uid: m.uid(), gid: m.gid() }
    }

    fn to_json(self) -> String {
        let n = |n: u32| Val::Uint(n.into());
        gostruct::to_json(&AS, &Val::Struct(vec![n(self.mode), n(self.uid), n(self.gid)])).unwrap_or_default()
    }

    /// Why the file at `path` is not as this, if so. As what `restore` gives it there is right too: of a file root had in an account's
    /// folder that is the folder's owner. What cannot be told is no reason.
    pub fn differs(self, path: &str) -> Option<String> {
        let have = As::of(&std::fs::metadata(path).ok()?);
        let goes_back = As { mode: self.mode, ..owner_at(path, Some(&self)).ok()? };
        let words = |a: As| format!("mode {:04o}, uid {}, gid {}", a.mode, a.uid, a.gid);
        (have != self && have != goes_back).then(|| format!("{} (signed as {})", words(have), words(self)))
    }

    /// None: it says something else than that.
    fn read(v: &Value) -> Option<As> {
        let mut cx = gostruct::Ctx { top: "As", first: None };
        let mut val = gostruct::zero(&AS);
        gostruct::read(&AS, v, &mut val, "", &mut cx);
        let n = |name: &str| match gostruct::field(&AS, &val, name) {
            Some(Val::Uint(n)) => u32::try_from(*n).ok(),
            _ => None,
        };
        let read = As { mode: n("mode")?, uid: n("uid")?, gid: n("gid")? };
        (cx.first.is_none() && read.mode <= 0o777).then_some(read)
    }
}

impl Manifest {
    /// Whether `path` is approved with exactly this content hash.
    pub fn matches(&self, path: &str, sha: &str) -> bool {
        !sha.is_empty() && self.files.get(path).is_some_and(|h| h == sha)
    }
    /// Whether `path` is on the list at all.
    pub fn has(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }
}

/// What the file watch looks at besides fim_paths (Go: WatchList).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WatchList {
    /// None: Go's nil (written as null)
    pub files: Option<Vec<String>>,
    pub dirs: Option<Vec<String>>,
}

impl WatchList {
    /// Whether `path` is one of the files or under one of the folders (Go: watches).
    pub fn watches(&self, path: &str) -> bool {
        self.files.iter().flatten().any(|f| f == path)
            || self.dirs.iter().flatten().any(|d| path.starts_with(&format!("{}/", d.strip_suffix('/').unwrap_or(d))))
    }

    /// The list as Go's json.Marshal writes it.
    pub fn to_json(&self) -> String {
        let v = Val::Struct(vec![
            Val::Slice(self.files.as_ref().map(|f| f.iter().map(|s| Val::Str(s.clone())).collect())),
            Val::Slice(self.dirs.as_ref().map(|f| f.iter().map(|s| Val::Str(s.clone())).collect())),
        ]);
        gostruct::to_json(&WATCH, &v).unwrap_or_default()
    }
}

static WATCH: Ty =
    Ty::Struct("trust.WatchList", &[Field("files", &Ty::Slice(&Ty::Str), false), Field("dirs", &Ty::Slice(&Ty::Str), false)]);

/// Go's base64.StdEncoding.DecodeString: padding required, newlines (\r, \n) skipped, anything else outside the alphabet
/// refused.
pub fn std_base64(s: &str) -> Option<Vec<u8>> {
    let b: Vec<u8> = s.bytes().filter(|c| *c != b'\r' && *c != b'\n').collect();
    if b.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (i, q) in b.chunks(4).enumerate() {
        let (bytes, len) = decode_group([q[0], q[1], q[2], q[3]])?;
        if len < 3 && i != b.len() / 4 - 1 {
            return None;
        }
        out.extend_from_slice(&bytes[..len]);
    }
    Some(out)
}

/// The 6 bits a character of base64's alphabet stands for.
fn sextet(c: u8) -> Option<u32> {
    Some(u32::from(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    }))
}

/// Four characters of base64: the bytes they stand for, and how many of the three there are (fewer with padding).
fn decode_group(q: [u8; 4]) -> Option<([u8; 3], usize)> {
    let len = match q {
        [_, _, b'=', b'='] => 1,
        [_, _, _, b'='] => 2,
        _ => 3,
    };
    let mut n = 0;
    for (j, c) in q.into_iter().enumerate() {
        n = n << 6 | if j > len { 0 } else { sextet(c)? };
    }
    Some(([(n >> 16) as u8, (n >> 8) as u8, n as u8], len))
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    crate::state::read(path).map_err(|e| crate::sources::go_path_error("open", path, &e))
}

impl Store {
    pub fn new(dir: &str) -> Store {
        Store { dir: dir.to_string() }
    }

    fn path(&self, name: &str) -> String {
        format!("{}/{name}", self.dir.trim_end_matches('/'))
    }

    /// The mode; a missing, unreadable or unknown one is "off" (Go: Mode).
    pub fn mode(&self) -> &'static str {
        let Ok(b) = crate::state::read(self.path("mode")) else { return "off" };
        match std::str::from_utf8(&b).map(crate::gotext::trim_space) {
            Ok("watch") => "watch",
            Ok("enforce") => "enforce",
            _ => "off",
        }
    }

    /// The watch list; missing or unreadable is nothing extra, a document that reads in part keeps that part (Go: Watch).
    pub fn watch(&self) -> WatchList {
        let Ok(b) = crate::state::read(self.path("watch.json")) else { return WatchList::default() };
        let (v, _) = gostruct::unmarshal(&WATCH, &b);
        let list = |k: &str| match gostruct::field(&WATCH, &v, k) {
            Some(Val::Slice(Some(items))) => {
                Some(items.iter().map(|x| if let Val::Str(s) = x { s.clone() } else { String::new() }).collect())
            }
            _ => None,
        };
        WatchList { files: list("files"), dirs: list("dirs") }
    }

    fn key(&self, name: &str, size: usize) -> Result<Vec<u8>, String> {
        let path = self.path(name);
        let b = read(&path)?;
        match std::str::from_utf8(&b).ok().and_then(|s| std_base64(crate::gotext::trim_space(s))) {
            Some(k) if k.len() == size => Ok(k),
            _ => Err(format!("{path} is not a key")),
        }
    }

    /// Reads the list and checks its signature (Go: Load). A list that does not verify is an error: nothing in it can be
    /// trusted.
    pub fn load(&self) -> Result<Manifest, String> {
        let public = self.key("owner.pub", 32)?;
        let body = read(&self.path("manifest.json"))?;
        let sig_text = read(&self.path("manifest.sig"))?;
        let sig = std::str::from_utf8(&sig_text).ok().and_then(|s| std_base64(crate::gotext::trim_space(s)));
        let ok = sig.is_some_and(|s| ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public).verify(&body, &s).is_ok());
        if !ok {
            return Err("the signed list of approved files doesn't match its signature (someone without the key changed it)".into());
        }
        parse_manifest(&body)
    }
}

/// Go's json.Unmarshal into a Manifest: keys without regard to case, the first type error reported (the rest still read,
/// but Load then refuses the list), duplicate `files` objects merged, a null file entry kept as "". Go does not know `files_as`:
/// nothing in it makes the list one that does not read.
pub fn parse_manifest(body: &[u8]) -> Result<Manifest, String> {
    static VERSION: Ty = Ty::Int;
    let v = gojson::parse(body).map_err(|e| e.0)?;
    let mut m = Manifest::default();
    let members = match &v {
        Value::Null => return Ok(m),
        Value::Object(members) => members,
        other => return Err(format!("json: cannot unmarshal {} into Go value of type trust.Manifest", gojson::kind(other))),
    };
    let mut first: Option<String> = None;
    for (k, x) in members {
        // Go matches an exact field name first, else one without regard to case (the three names differ in more than case)
        if gojson::key_matches(k, "version") {
            let mut cx = gostruct::Ctx { top: "Manifest", first: None };
            let mut val = Val::Int(m.version);
            gostruct::read(&VERSION, x, &mut val, "version", &mut cx);
            if let Val::Int(n) = val {
                m.version = n;
            }
            if let Some(e) = cx.first {
                first.get_or_insert(e.0);
            }
        } else if gojson::key_matches(k, "signed_at") {
            match x {
                Value::Null => {}
                Value::String(s) => match Time::parse_rfc3339(s) {
                    Some(t) => m.signed_at = t,
                    None => {
                        first.get_or_insert(format!(
                            "parsing time {} as \"2006-01-02T15:04:05Z07:00\": cannot parse",
                            crate::gotext::quote(s)
                        ));
                    }
                },
                _ => {
                    first.get_or_insert("Time.UnmarshalJSON: input is not a JSON string".into());
                }
            }
        } else if gojson::key_matches(k, "files_as") {
            let Value::Object(entries) = x else { continue };
            m.files_as.extend(entries.iter().filter_map(|(path, v)| Some((path.clone(), As::read(v)?))));
        } else if gojson::key_matches(k, "files") {
            match x {
                Value::Null => m.files.clear(),
                Value::Object(entries) => {
                    for (path, h) in entries {
                        match h {
                            Value::String(s) => {
                                m.files.insert(path.clone(), s.clone());
                            }
                            Value::Null => {
                                m.files.insert(path.clone(), String::new());
                            }
                            other => {
                                let what = gojson::kind(other);
                                let field = path.replace('~', "~0").replace('/', "~1");
                                first.get_or_insert(format!(
                                    "json: cannot unmarshal {what} into Go struct field Manifest.files.{field} of type string"
                                ));
                            }
                        }
                    }
                }
                other => {
                    let what = gojson::kind(other);
                    first.get_or_insert(format!(
                        "json: cannot unmarshal {what} into Go struct field Manifest.files of type map[string]string"
                    ));
                }
            }
        }
    }
    match first {
        Some(e) => Err(e),
        None => Ok(m),
    }
}

/// The file watch's question (Go: Judge): whether a change to a watched behaviour file was approved. ("", "") when trust
/// has no say (off, or not a watched path).
#[derive(Clone, Debug)]
pub struct Judge {
    pub store: Store,
}

impl Judge {
    pub fn judge(&self, path: &str, new_hash: &str, deleted: bool) -> (String, String) {
        if self.store.mode() == "off" || !self.store.watch().watches(path) {
            return (String::new(), String::new());
        }
        let m = match self.store.load() {
            Ok(m) => m,
            Err(e) => return ("unsigned".into(), format!("the signed list can't be checked: {e}")),
        };
        let (v, why) = match () {
            _ if deleted && m.has(path) => ("unsigned", "the signed list still expects it"),
            _ if deleted => ("approved", ""),
            _ if m.matches(path, new_hash) => ("approved", ""),
            _ if m.has(path) => ("unsigned", "its content is different from the signed version"),
            _ => ("unsigned", "it isn't on the signed list"),
        };
        (v.into(), why.into())
    }
}

impl TrustJudge for Judge {
    fn judge(&self, path: &str, new_hash: &str, deleted: bool) -> (String, String) {
        Judge::judge(self, path, new_hash, deleted)
    }
}

// ---- the owner's side (Go: the rest of internal/trust), for `heimdalld trust ...`: the key, signing, forgetting, restoring

/// The largest number of files signed or watched under one folder (Go: MaxDirFiles).
pub const MAX_DIR_FILES: usize = 5000;

/// Go's `ParseMode`: off, watch or enforce (spaces around trimmed); anything else is Go's error.
pub fn parse_mode(s: &str) -> Result<&'static str, String> {
    match crate::gotext::trim_space(s) {
        "off" => Ok("off"),
        "watch" => Ok("watch"),
        "enforce" => Ok("enforce"),
        _ => Err(format!("unknown trust mode {} (off, watch, or enforce)", crate::gotext::quote(s))),
    }
}

/// Go's base64.StdEncoding.EncodeToString.
pub fn std_base64_encode(b: &[u8]) -> String {
    b.chunks(3).flat_map(encode_group).map(char::from).collect()
}

/// One to three bytes as four characters of base64, padded.
fn encode_group(c: &[u8]) -> [u8; 4] {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let at = |i: usize| u32::from(c.get(i).copied().unwrap_or(0));
    let n = at(0) << 16 | at(1) << 8 | at(2);
    std::array::from_fn(|i| if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] } else { b'=' })
}

/// The signed list as the owner's side works on it: paths as bytes (a file found in a signed folder may have a name that is
/// not UTF-8, which Go keeps as it is and writes as U+FFFD), sorted as Go sorts a map's keys.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SignedList {
    pub signed_at: Time,
    pub files: BTreeMap<Vec<u8>, String>,
    pub files_as: BTreeMap<Vec<u8>, As>,
}

impl SignedList {
    pub fn from_manifest(m: &Manifest) -> SignedList {
        let bytes = |path: &String| path.as_bytes().to_vec();
        SignedList {
            signed_at: m.signed_at,
            files: m.files.iter().map(|(k, v)| (bytes(k), v.clone())).collect(),
            files_as: m.files_as.iter().map(|(k, v)| (bytes(k), *v)).collect(),
        }
    }
    pub fn has(&self, path: &[u8]) -> bool {
        self.files.contains_key(path)
    }
    pub fn matches(&self, path: &[u8], sha: &str) -> bool {
        !sha.is_empty() && self.files.get(path).is_some_and(|h| h == sha)
    }

    /// The exact bytes Go signs: `json.MarshalIndent(Manifest{Version: 1, ...}, "", "  ")` and a newline. After them as what each
    /// file was signed, which Go passes over, when that is known of any.
    pub fn body(&self) -> String {
        let mut out = String::from("{\n  \"version\": 1,\n  \"signed_at\": ");
        gojson::write_str(&mut out, &self.signed_at.rfc3339_nano());
        out.push_str(",\n  \"files\": ");
        let quoted = |sha: &String| {
            let mut out = String::new();
            gojson::write_str(&mut out, sha);
            out
        };
        write_map(&mut out, self.files.iter().map(|(k, v)| (k, quoted(v))));
        if !self.files_as.is_empty() {
            out.push_str(",\n  \"files_as\": ");
            write_map(&mut out, self.files_as.iter().map(|(k, v)| (k, v.to_json())));
        }
        out.push_str("\n}\n");
        out
    }
}

/// A member of the list, a line for each path.
fn write_map<'a>(out: &mut String, entries: impl Iterator<Item = (&'a Vec<u8>, String)>) {
    let begin = out.len();
    for (path, v) in entries {
        out.push_str(if out.len() == begin { "{\n    " } else { ",\n    " });
        // the Go that builds heimdalld (1.27, json v2 underneath) writes each byte that is not UTF-8 as U+FFFD itself
        gojson::write_str(out, &crate::gotext::lossy(path));
        out.push_str(": ");
        out.push_str(&v);
    }
    out.push_str(if out.len() == begin { "{}" } else { "\n  }" });
}

/// The owner's signing key: Go's 64-byte ed25519.PrivateKey (the seed, then the public key).
pub struct OwnerKey {
    pair: ring::signature::Ed25519KeyPair,
}

impl OwnerKey {
    /// The key Go would make from this seed (`ed25519.NewKeyFromSeed`).
    pub fn from_seed(seed: &[u8; 32]) -> OwnerKey {
        OwnerKey { pair: ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).expect("a 32-byte seed is a key") }
    }
    /// From Go's 64 bytes: the public half must be the seed's (Go would sign with a mismatched half and make a list that
    /// never verifies; that is refused here instead).
    pub fn from_go(b: &[u8]) -> Option<OwnerKey> {
        if b.len() != 64 {
            return None;
        }
        ring::signature::Ed25519KeyPair::from_seed_and_public_key(&b[..32], &b[32..]).ok().map(|pair| OwnerKey { pair })
    }
    pub fn generate() -> Result<OwnerKey, String> {
        use ring::rand::SecureRandom;
        let mut seed = [0u8; 32];
        ring::rand::SystemRandom::new().fill(&mut seed).map_err(|_| "no random numbers from the kernel".to_string())?;
        Ok(OwnerKey::from_seed(&seed))
    }
    pub fn public(&self) -> Vec<u8> {
        use ring::signature::KeyPair;
        self.pair.public_key().as_ref().to_vec()
    }
    /// Go's 64 bytes, as owner.key holds them (base64).
    pub fn go_bytes(&self, seed: &[u8; 32]) -> Vec<u8> {
        let mut b = seed.to_vec();
        b.extend_from_slice(&self.public());
        b
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.pair.sign(msg).as_ref().to_vec()
    }
}

/// Go's trust `writeFile`: through PATH.tmp (written with the mode, then chmod-ed to it) and a rename.
pub fn write_file(path: &str, data: &[u8], mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = format!("{path}.tmp");
    crate::gopath::write_file(&tmp, data, mode)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).map_err(|e| crate::goerr::path("chmod", &tmp, &e))?;
    crate::gopath::rename(&tmp, path)
}

/// How long one file may take to be read, or to be put back: 1 GiB is the most it holds, and its disk can be a slow one.
const PUT: Duration = Duration::from_secs(5 * 60);
/// How long a restore waits for another one to end.
const TURN: Duration = Duration::from_secs(10);
/// How long all that is right already may take, together, to be on the disk.
const SYNCS: Duration = Duration::from_secs(2 * 60);

/// One file put back by `restore`: its path and "changed" or "deleted".
#[derive(Clone, Debug, PartialEq)]
pub struct Restored {
    pub path: String,
    pub why: &'static str,
}

/// One that is not as approved and was left so: why, and whether something lies at its place.
#[derive(Clone, Debug, PartialEq)]
pub struct Left {
    pub path: String,
    pub why: String,
    pub there: bool,
}

/// What `restore` did.
#[derive(Debug, Default)]
pub struct Done {
    pub back: Vec<Restored>,
    pub left: Vec<Left>,
    /// What stopped it.
    pub trouble: Option<String>,
}

/// Why nothing is written to a path (with the content approved for it, and whether something lies there): somebody holds that file.
pub type Held<'a> = &'a dyn Fn(&str, &str, bool) -> Option<String>;

/// Why `restore` lays no further file, if so.
pub type GoOn<'a> = &'a dyn Fn() -> Result<(), String>;

fn os(p: &[u8]) -> &std::path::Path {
    use std::os::unix::ffi::OsStrExt;
    std::path::Path::new(std::ffi::OsStr::from_bytes(p))
}

/// Go's `HashFile`: the hex SHA-256 of a file's content ("open P: ..." or "read P: ..." when it cannot be read). A device or a
/// FIFO is not opened, and a file larger than 1 GiB not read.
pub fn hash_file(path: &[u8]) -> Result<String, std::io::Error> {
    hash_open(safefs::open_file(os(path))?)
}

fn hash_open((f, size): (std::fs::File, u64)) -> Result<String, std::io::Error> {
    let sum = if size > safefs::MAX_HASHED { Ok(None) } else { safefs::hash(f, safefs::MAX_HASHED) };
    sum.and_then(|s| s.ok_or_else(|| safefs::larger_than(safefs::MAX_HASHED))).map_err(|e| std::io::Error::new(e.kind(), ReadErr(e)))
}

/// A read error (not an open one), so the text says "read" as Go's does.
#[derive(Debug)]
struct ReadErr(std::io::Error);
impl std::fmt::Display for ReadErr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for ReadErr {}

/// Go's text for a `hash_file` error on `path`.
pub fn hash_err(path: &[u8], e: &std::io::Error) -> String {
    let p = crate::gotext::lossy(path);
    match e.get_ref().and_then(|x| x.downcast_ref::<ReadErr>()) {
        Some(ReadErr(inner)) => crate::goerr::path("read", &p, inner),
        None => crate::goerr::path("open", &p, e),
    }
}

/// Whether what is at `path` is nothing that can be approved: no plain file, or one too large to be read.
pub fn no_file(path: &[u8]) -> bool {
    match safefs::lies_at(os(path)) {
        Lies::File(m) => m.len() > safefs::MAX_HASHED,
        Lies::Thing(_) => true,
        Lies::Nothing | Lies::Hidden(_) => false,
    }
}

/// Whether a hash_file error is Go's os.IsNotExist, or that what should be its folder is none any more.
pub fn not_exist(e: &std::io::Error) -> bool {
    e.get_ref().is_none_or(|x| x.downcast_ref::<ReadErr>().is_none())
        && (e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR))
}

/// What a path names (`expand`).
#[derive(Debug, Default)]
pub struct Named {
    /// The path itself, or every plain file under the folder, sorted.
    pub files: Vec<Vec<u8>>,
    /// What lies in the folder and is no plain file, and what it is: links too, wherever they lead.
    pub others: Vec<(Vec<u8>, String)>,
    /// The folders in it that cannot be listed, and why.
    pub unlisted: Vec<(Vec<u8>, String)>,
    /// What stopped the search; what was found before it is there.
    pub trouble: Option<String>,
}

/// Go's `Expand`: a path as the plain files it names (itself, or every one under a folder, links not followed, at most
/// MAX_DIR_FILES). Go passes over the rest without a word; here it comes back too, as an agent may read it all the same.
pub fn expand(p: &str) -> Named {
    let failed = |e| Named { trouble: Some(e), ..Named::default() };
    let abs = match crate::gopath::abs(p) {
        Ok(a) => a,
        Err(e) => return failed(e),
    };
    let info = match std::fs::symlink_metadata(&abs) {
        Ok(i) => i,
        Err(e) => return failed(crate::goerr::path("lstat", &abs, &e)),
    };
    if info.file_type().is_file() {
        return Named { files: vec![abs.into_bytes()], ..Named::default() };
    }
    if !info.is_dir() {
        return failed(format!("{abs} isn't a regular file or a folder"));
    }
    let mut n = Named::default();
    safefs::walk(abs.as_bytes(), &mut |path, found| {
        if n.files.len() + n.others.len() + n.unlisted.len() >= MAX_DIR_FILES && !matches!(found, Found::Folder) {
            n.trouble = Some(format!("{abs} has more than {MAX_DIR_FILES} files"));
            return false;
        }
        match found {
            Found::Folder => {}
            Found::File => n.files.push(path.to_vec()),
            Found::Unread(e) => n.unlisted.push((path.to_vec(), crate::goerr::text(e))),
            Found::Link | Found::Other => match safefs::lies_at(os(path)) {
                Lies::Nothing => {}
                Lies::Thing(what) => n.others.push((path.to_vec(), what)),
                Lies::File(_) | Lies::Hidden(_) => {
                    n.others.push((path.to_vec(), format!("a link to {}", safefs::link_at(os(path)).unwrap_or_default())))
                }
            },
        }
        true
    });
    n.files.sort();
    n
}

impl Store {
    /// Go's `SetMode` (root).
    pub fn set_mode(&self, m: &str) -> Result<(), String> {
        let m = parse_mode(m)?;
        write_file(&self.path("mode"), format!("{m}\n").as_bytes(), 0o644)
    }

    /// Go's `SetWatch`: `json.MarshalIndent(w, "", "  ")` and a newline (root).
    pub fn set_watch(&self, w: &WatchList) -> Result<(), String> {
        let v = Val::Struct(vec![
            Val::Slice(w.files.as_ref().map(|f| f.iter().map(|s| Val::Str(s.clone())).collect())),
            Val::Slice(w.dirs.as_ref().map(|f| f.iter().map(|s| Val::Str(s.clone())).collect())),
        ]);
        let body = gostruct::to_json_indented(&WATCH, &v, "  ").unwrap_or_default() + "\n";
        write_file(&self.path("watch.json"), body.as_bytes(), 0o644)
    }

    /// Go's `Init`: the key pair, made once (an existing key is never replaced: that would void every signature), the mode
    /// off unless one is there, and an empty signed list. True when the key was made now.
    pub fn init(&self) -> Result<bool, String> {
        if std::fs::metadata(self.path("owner.key")).is_ok() {
            return Ok(false);
        }
        crate::gopath::mkdir_all(&self.dir, 0o755)?;
        use ring::rand::SecureRandom;
        let mut seed = [0u8; 32];
        ring::rand::SystemRandom::new().fill(&mut seed).map_err(|_| "no random numbers from the kernel".to_string())?;
        let key = OwnerKey::from_seed(&seed);
        write_file(&self.path("owner.key"), format!("{}\n", std_base64_encode(&key.go_bytes(&seed))).as_bytes(), 0o600)?;
        write_file(&self.path("owner.pub"), format!("{}\n", std_base64_encode(&key.public())).as_bytes(), 0o644)?;
        if std::fs::metadata(self.path("mode")).is_err() {
            self.set_mode("off").map_err(|e| e.to_string())?;
        }
        self.write(&mut SignedList::default(), &key)?;
        Ok(true)
    }

    /// The signing key (Go: key).
    pub fn owner_key(&self) -> Result<OwnerKey, String> {
        let why = |e: String| format!("the signing key can't be read (use sudo, after heimdalld trust init): {e}");
        let b = self.key("owner.key", 64).map_err(why)?;
        OwnerKey::from_go(&b).ok_or_else(|| why(format!("{} is not a key", self.path("owner.key"))))
    }

    /// Go's `write`: signed now (UTC, whole seconds), the list then its signature written under new names and both renamed.
    pub fn write(&self, m: &mut SignedList, key: &OwnerKey) -> Result<(), String> {
        m.signed_at = Time::now().utc().truncate(1_000_000_000);
        self.write_signed(m, key)
    }

    /// `write` with the time already set (the fixtures sign at a known time).
    pub fn write_signed(&self, m: &SignedList, key: &OwnerKey) -> Result<(), String> {
        let body = m.body();
        let sig = key.sign(body.as_bytes());
        write_file(&self.path("manifest.json.new"), body.as_bytes(), 0o644)?;
        write_file(&self.path("manifest.sig.new"), format!("{}\n", std_base64_encode(&sig)).as_bytes(), 0o644)?;
        crate::gopath::rename(&self.path("manifest.json.new"), &self.path("manifest.json"))?;
        crate::gopath::rename(&self.path("manifest.sig.new"), &self.path("manifest.sig"))
    }

    /// Go's `Sign`: approves the current content of each path (a folder: every plain file under it; what else lies there is
    /// left out, and comes back with what it is). `trouble` stopped it, if anything did.
    pub fn sign(&self, paths: &[String]) -> Named {
        let mut done = Named::default();
        done.trouble = self.sign_each(paths, &mut done).err();
        done
    }

    fn sign_each(&self, paths: &[String], done: &mut Named) -> Result<(), String> {
        let key = self.owner_key()?;
        let mut m = SignedList::from_manifest(&self.load()?);
        for p in paths {
            let found = expand(p);
            done.others.extend(found.others);
            done.unlisted.extend(found.unlisted);
            if let Some(e) = found.trouble {
                return Err(e);
            }
            // (root reads here, and whoever may write there can have laid a link since: none is followed below that folder)
            let abs = crate::gopath::abs(p)?;
            let top = crate::gopath::dir(&abs);
            let folder = std::fs::canonicalize(&top).and_then(safefs::open_folder).map_err(|e| crate::goerr::path("open", &top, &e))?;
            for f in found.files {
                let name = f[top.len()..].strip_prefix(b"/").unwrap_or(&f[top.len()..]);
                let open = || safefs::open_in(&folder, os(name));
                let (file, size) = open().map_err(|e| hash_err(&f, &e))?;
                let signed_as = As::of(&file.metadata().map_err(|e| hash_err(&f, &e))?);
                let sum = hash_open((file, size)).map_err(|e| hash_err(&f, &e))?;
                self.keep_copy(&f, &sum, open)?;
                m.files.insert(f.clone(), sum);
                m.files_as.insert(f.clone(), signed_as);
                done.files.push(f);
            }
        }
        self.write(&mut m, &key)?;
        self.prune_copies(&m);
        Ok(())
    }

    /// Go's `keepCopy`: the approved content under approved/<sha256> (root only), unless it is there already.
    fn keep_copy(&self, path: &[u8], sum: &str, open: impl Fn() -> std::io::Result<(std::fs::File, u64)>) -> Result<(), String> {
        use sha2::Digest;
        let dir = self.path("approved");
        crate::gopath::mkdir_all(&dir, 0o700)?;
        let dst = format!("{dir}/{sum}");
        if std::fs::metadata(&dst).is_ok() {
            return Ok(());
        }
        let p = crate::gotext::lossy(path);
        let b = open().and_then(|f| safefs::read_open(f, safefs::MAX_HASHED)).map_err(|e| crate::gopath::read_err(&p, &e))?;
        if crate::state::hex(&sha2::Sha256::digest(&b)) != sum {
            return Err(format!("{p} changed while it was being signed; sign it again"));
        }
        write_file(&dst, &b, 0o600)
    }

    /// Go's `pruneCopies`: the copies no entry needs any more are removed.
    fn prune_copies(&self, m: &SignedList) {
        use std::os::unix::ffi::OsStrExt;
        let need: std::collections::HashSet<&[u8]> = m.files.values().map(|s| s.as_bytes()).collect();
        let Ok(rd) = std::fs::read_dir(self.path("approved")) else { return };
        for e in rd.flatten() {
            let n = e.file_name();
            if !need.contains(n.as_bytes()) && n.len() == 64 {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// Go's `Restore`: the approved content of listed files that were changed or deleted put back (only those under
    /// `paths`, or all), never through a link. Files the list does not know are left, and so are those that somebody holds: they
    /// go back from there, as they were (HEI-131).
    pub fn restore(&self, paths: &[String], held: Held, go_on: GoOn) -> Done {
        // two at once would write the same temporary files, and both could fail (HEI-137). Whoever has the turn and hangs is not waited
        // for: without it this is no worse than it was
        let turn = safefs::open_no_links(&self.path("approved"), rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY, 0).ok();
        let _ = turn.as_ref().map(|t| safefs::lock_within(t, TURN));
        let mut done = Done::default();
        done.trouble = self.restore_each(paths, held, go_on, &mut done).err();
        done
    }

    fn restore_each(&self, paths: &[String], held: Held, go_on: GoOn, done: &mut Done) -> Result<(), String> {
        let m = self.load()?;
        let abs = paths.iter().map(|p| crate::gopath::abs(p)).collect::<Result<Vec<_>, _>>()?;
        let within = |f: &str| abs.is_empty() || abs.iter().any(|a| f == a || f.starts_with(&format!("{a}/")));
        let copy = |want: &str| format!("{}/{want}", self.path("approved"));
        let listed = || m.files.iter().filter(|(f, _)| within(f));
        // (apart, as all that touches these places: a folder can be on a file system that never answers)
        let look_at_all = |say: &mut apart::Say| listed().for_each(|(f, want)| say.say(look(f, want, &copy(want), m.files_as.get(f))));
        let mut looks = apart::Apart::start(look_at_all).map_err(|e| crate::goerr::text(&e))?;
        let mut just_written = Vec::new();
        for (f, want) in listed() {
            let said = match looks.next(Instant::now() + PUT) {
                apart::Next::Said(said) => said,
                apart::Next::Ended => return Err(format!("{f}: it couldn't be checked")),
                apart::Next::TimeUp => return Err(format!("reading {f}: {}", apart::no_answer(PUT))),
            };
            let (why, there) = match said.as_str() {
                RIGHT => continue,
                JUST_WRITTEN => {
                    just_written.push(f);
                    continue;
                }
                DELETED => ("deleted", false),
                DEAD_LINK => ("deleted", true),
                _ => ("changed", true),
            };
            if let Some(why) = held(f, want, there) {
                done.left.push(Left { path: f.clone(), why, there });
                continue;
            }
            let copy = copy(want);
            let data = safefs::read_file(&copy, safefs::MAX_HASHED)
                .map_err(|e| format!("there's no approved copy of {f}: {}", crate::gopath::read_err(&copy, &e)))?;
            go_on()?;
            let put = || put(f, data, m.files_as.get(f), there).map(|()| String::new());
            apart::within(PUT, put).map_err(|e| if e == apart::no_answer(PUT) { format!("writing {f}: {e}") } else { e })?;
            done.back.push(Restored { path: f.clone(), why });
        }
        // by a restore that was stopped before it saw to this? then this one does
        let until = Instant::now() + SYNCS;
        for f in just_written {
            let left = until.saturating_duration_since(Instant::now());
            apart::within(left, || safefs::keep_there(&real(f)).map(|()| String::new())).map_err(|e| {
                let e = if e == apart::no_answer(left) { apart::no_answer(SYNCS) } else { e };
                format!("{f} is as you approved it, but it may not be on the disk yet: {e}")
            })?;
        }
        Ok(())
    }

    /// Go's `Forget`: entries removed (a folder: every entry under it), the paths removed sorted.
    pub fn forget(&self, paths: &[String]) -> (Vec<String>, Option<String>) {
        let key = match self.owner_key() {
            Ok(k) => k,
            Err(e) => return (Vec::new(), Some(e)),
        };
        let mut m = match self.load() {
            Ok(m) => SignedList::from_manifest(&m),
            Err(e) => return (Vec::new(), Some(e)),
        };
        let mut gone = Vec::new();
        for p in paths {
            let a = match crate::gopath::abs(p) {
                Ok(a) => a,
                Err(e) => return (gone, Some(e)),
            };
            let prefix = format!("{a}/");
            let hit: Vec<Vec<u8>> =
                m.files.keys().filter(|f| f.as_slice() == a.as_bytes() || f.starts_with(prefix.as_bytes())).cloned().collect();
            for f in hit {
                m.files.remove(&f);
                m.files_as.remove(&f);
                gone.push(crate::gotext::lossy(&f));
            }
        }
        gone.sort();
        let err = self.write(&mut m, &key).err();
        (gone, err)
    }
}

// what `look` says of a signed file
const RIGHT: &str = "right";
const JUST_WRITTEN: &str = "just written";
const CHANGED: &str = "changed";
const DELETED: &str = "deleted";
const DEAD_LINK: &str = "a link to nothing";

/// What lies at the place of a signed file, whose content is to be `want`; `copy` is the approved one, `signed` as what it was signed.
fn look(path: &str, want: &str, copy: &str, signed: Option<&As>) -> &'static str {
    // (one of another size is another file, and is not read for it: an account can make one of any size)
    let size = |p: &str| std::fs::metadata(p).ok().map(|m| m.len());
    let same_size = size(copy).is_none_or(|n| size(path).is_none_or(|m| m == n));
    match same_size.then(|| hash_file(path.as_bytes())) {
        Some(Ok(have)) if have == want => {
            if signed.is_some_and(|s| s.differs(path).is_some()) {
                CHANGED
            } else if just_written(path) {
                JUST_WRITTEN
            } else {
                RIGHT
            }
        }
        _ if matches!(safefs::lies_at(path), Lies::Nothing) => DELETED,
        Some(Err(e)) if not_exist(&e) => DEAD_LINK,
        _ => CHANGED,
    }
}

/// Where the links in `path` lead, if they do.
fn real(path: &str) -> String {
    std::fs::canonicalize(path).ok().and_then(|p| p.into_os_string().into_string().ok()).unwrap_or_else(|| path.into())
}

/// Whether the file at `path` got its content or its name so lately that the disk may not have them yet: the kernel writes what is new
/// within a minute, unless somebody told it to take longer.
fn just_written(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| (Time::now().unix() - m.ctime()).abs() < 10 * 60)
}

/// Writes the signed copy of `path`, as what it was signed: whole where only root can write; as its folder's owner where he can, for
/// root writes nothing there. Of a file an older list approves of nobody knows the mode: one that can be run is for running.
fn put(path: &str, data: Vec<u8>, signed: Option<&As>, there: bool) -> Result<(), String> {
    let run = data.starts_with(b"\x7fELF") || data.starts_with(b"#!");
    let mode = signed.map_or(if run { 0o755 } else { 0o644 }, |s| s.mode);
    let owner = owner_at(path, signed)?;
    // (what is laid there while this looks is somebody's own)
    safefs::put_as(path, &safefs::File { data, mode, mtime: None, exclusive: !there }, owner.uid, owner.gid)
}

/// Whose the signed copy of `path` becomes there (its mode is not said).
fn owner_at(path: &str, signed: Option<&As>) -> Result<As, String> {
    let (uid, gid) = safefs::owner_of(path)?;
    Ok(match signed {
        Some(s) if s.uid == uid || safefs::root_only(&crate::gopath::dir(path)).is_ok() => *s,
        _ => As { mode: 0, uid, gid },
    })
}

/// The fuzz target's body: any bytes as a signed list (read or refused, never a panic; an empty hash never matches)
/// and as a key or signature file (Go's base64: at most 3 bytes out for 4 in).
pub fn fuzz_list(data: &[u8]) {
    if let Ok(m) = parse_manifest(data) {
        assert!(m.files.keys().all(|k| m.has(k) && !m.matches(k, "")), "an empty hash never matches");
    }
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some(b) = std_base64(s) {
            assert!(b.len() * 4 <= s.len() * 3);
            // a key file: 64 bytes whose halves agree, or refused
            if let Some(k) = OwnerKey::from_go(&b) {
                assert_eq!(k.public(), b[32..]);
            }
        }
    }
    // the owner's side: any bytes as a path in a list the owner signs; the list written reads back with each path spelled
    // as Go spells it (each byte that is not UTF-8 as U+FFFD), and the base64 writer reads back
    assert_eq!(std_base64(&std_base64_encode(data)).as_deref(), Some(data));
    let mut m = SignedList::default();
    m.files.insert(data.to_vec(), "0".repeat(64));
    let back = parse_manifest(m.body().as_bytes()).expect("the owner's list always reads back");
    assert!(back.has(&crate::gotext::lossy(data)));
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any four bytes are read as one to three bytes or refused, and never panic.
    #[kani::proof]
    #[kani::unwind(5)]
    fn base64_never_panics() {
        if let Some((_, len)) = decode_group(kani::any()) {
            assert!((1..=3).contains(&len));
        }
    }

    /// Any one to three bytes, written as the owner's key and signature files are, read back exactly.
    #[kani::proof]
    #[kani::unwind(5)]
    fn base64_round_trips() {
        let b: [u8; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(1 <= len && len <= 3);
        let (out, n) = decode_group(encode_group(&b[..len])).expect("what is written reads");
        assert_eq!(n, len);
        assert!((0..len).all(|i| out[i] == b[i]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole reader over every input of up to 4 characters from a mixed alphabet (Kani proves one group).
    #[test]
    fn base64_never_panics() {
        let alphabet = b"Aa0+/=\r\n-.";
        let mut n = 0;
        for len in 0..=4u32 {
            for i in 0..alphabet.len().pow(len) {
                let s: String = (0..len).map(|k| alphabet[i / alphabet.len().pow(k) % alphabet.len()] as char).collect();
                if let Some(out) = std_base64(&s) {
                    assert!(out.len() * 4 <= s.len() * 3, "{s:?}");
                }
                n += 1;
            }
        }
        assert!(n > 11_000);
    }

    /// The whole writer and reader (Kani proves one group): every input of up to 2 bytes, and lengths up to 5 with a few byte values.
    #[test]
    fn base64_round_trips() {
        let mut n = 0;
        for len in 0..=5usize {
            let values: &[u8] = if len <= 2 { &[] } else { &[0, 1, 0x7f, 0x80, 0xfe, 0xff] };
            let count = if len <= 2 { 256usize.pow(len as u32) } else { values.len().pow(len as u32) };
            for i in 0..count {
                let b: Vec<u8> = (0..len)
                    .map(|k| if len <= 2 { (i >> (8 * k)) as u8 } else { values[i / values.len().pow(k as u32) % values.len()] })
                    .collect();
                let text = std_base64_encode(&b);
                assert_eq!(text.len(), len.div_ceil(3) * 4);
                assert_eq!(std_base64(&text).as_deref(), Some(&b[..]));
                n += 1;
            }
        }
        assert!(n > 60_000);
    }

    /// HEI-119: folders nested as deep as a path goes are walked on a small stack, and in the order of filepath.WalkDir (what
    /// is found before the limit are the files that come first in it).
    #[test]
    fn folders_as_deep_as_a_path_goes_are_walked() {
        let top = std::env::temp_dir().join(format!("heimdall-deep-{}", std::process::id())).to_str().unwrap().to_string();
        for (name, inside) in [("b", "2"), ("a/z", "1"), ("c", "4"), ("b.d/y/x", "3")] {
            std::fs::create_dir_all(format!("{top}/{name}")).unwrap();
            std::fs::write(format!("{top}/{name}/f"), inside).unwrap();
        }
        let mut found = Vec::new();
        safefs::walk(top.as_bytes(), &mut |path, what| {
            if matches!(what, Found::File) {
                found.push(path.to_vec());
            }
            true
        });
        let text = |f: &Vec<u8>| std::fs::read_to_string(os(f)).unwrap();
        assert_eq!(found.iter().map(text).collect::<String>(), "1234", "{found:?}");
        // (one by one, and no remove_dir_all: that keeps a file descriptor for each level)
        let mut deep = format!("{top}/c");
        while deep.len() < 4000 {
            deep.push_str("/d");
            std::fs::create_dir(&deep).unwrap();
        }
        std::fs::write(format!("{deep}/f"), "5").unwrap();
        let at = top.clone();
        let small = std::thread::Builder::new().stack_size(256 << 10).spawn(move || expand(&at)).unwrap();
        let Named { files: found, trouble, .. } = small.join().unwrap();
        assert!(trouble.is_none() && found.len() == 5 && found.contains(&format!("{deep}/f").into_bytes()), "{trouble:?}");
        std::fs::remove_file(format!("{deep}/f")).unwrap();
        while deep.ends_with("/d") {
            std::fs::remove_dir(&deep).unwrap();
            deep.truncate(deep.len() - 2);
        }
        std::fs::remove_dir_all(&top).unwrap();
    }

    /// HEI-119: a FIFO in the place of a signed file holds up neither a check nor a release.
    #[test]
    fn a_pipe_in_the_place_of_a_file_is_not_opened() {
        let pipe = std::env::temp_dir().join(format!("heimdall-pipe-{}", std::process::id()));
        rustix::fs::mknodat(rustix::fs::CWD, &pipe, rustix::fs::FileType::Fifo, rustix::fs::Mode::RWXU, 0).unwrap();
        let (say, said) = std::sync::mpsc::channel();
        let at = pipe.clone().into_os_string().into_encoded_bytes();
        std::thread::spawn(move || say.send(hash_file(&at).map_err(|e| e.to_string())));
        let answer = said.recv_timeout(std::time::Duration::from_secs(60));
        std::fs::remove_file(&pipe).unwrap();
        assert_eq!(answer, Ok(Err("not a regular file".into())));
    }

    /// As what a file was signed: without what makes a program another account's (HEI-131), and gone with the file. What does not read of
    /// it is as if it were not there: the list is the owner's all the same, and without it nothing at all would be approved.
    #[test]
    fn as_what_a_file_was_signed() {
        use std::os::unix::fs::PermissionsExt;
        let top = std::env::temp_dir().join(format!("heimdall-signed-as-{}", std::process::id())).to_str().unwrap().to_string();
        let st = Store::new(&format!("{top}/trust"));
        st.init().unwrap();
        let files = ["a", "b"].map(|name| format!("{top}/{name}"));
        for f in &files {
            std::fs::write(f, "x").unwrap();
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o4751)).unwrap();
        }
        assert!(st.sign(&files).trouble.is_none());
        let known = |st: &Store| st.load().unwrap().files_as.into_iter().map(|(path, of)| (path, of.mode)).collect::<Vec<_>>();
        assert_eq!(known(&st), files.clone().map(|f| (f, 0o751)));
        assert_eq!(st.forget(&files[..1]).1, None);
        assert_eq!(known(&st), [(files[1].clone(), 0o751)]);
        std::fs::remove_dir_all(&top).unwrap();

        let good = r#"{"mode": 384, "uid": 1, "gid": 2}"#;
        let read = |files_as: &str| parse_manifest(format!(r#"{{"files": {{"/a": "x"}}, "files_as": {files_as}}}"#).as_bytes());
        for bad in ["null", "5", "[]", r#"{"/a": 5}"#, r#"{"/a": {"mode": "600"}}"#, r#"{"/a": {"mode": 2541, "uid": 1, "gid": 2}}"#] {
            let m = read(bad).unwrap_or_else(|e| panic!("{bad}: {e}"));
            assert!(m.matches("/a", "x") && m.files_as.is_empty(), "{bad}: {m:?}");
        }
        let m = read(&format!(r#"{{"/a": {good}, "/b": {{"mode": -1}}}}"#)).unwrap();
        assert_eq!(m.files_as.into_iter().collect::<Vec<_>>(), [("/a".into(), As { mode: 0o600, uid: 1, gid: 2 })]);
    }

    /// HEI-137: what is told of a file with the signed content but another mode or owner. As the folder's owner's it is right where
    /// `restore` can give it to nobody else.
    #[test]
    fn a_signed_file_with_another_mode_differs() {
        use std::os::unix::fs::PermissionsExt;
        let top = std::env::temp_dir().join(format!("heimdall-signed-mode-{}", std::process::id())).to_str().unwrap().to_string();
        std::fs::create_dir_all(&top).unwrap();
        let f = format!("{top}/f");
        let to = |mode: u32| std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::write(&f, "x").unwrap();
        to(0o640);
        let signed = As::of(&std::fs::metadata(&f).unwrap());
        assert!(signed.differs(&f).is_none() && signed.differs(&format!("{top}/none")).is_none());
        let roots = As { uid: signed.uid + 1, gid: signed.gid + 1, ..signed };
        assert_eq!(roots.differs(&f).is_none(), safefs::root_only(&top).is_err());
        to(0o666);
        let how = signed.differs(&f).unwrap();
        assert!(how.starts_with("mode 0666, ") && how.contains("(signed as mode 0640, "), "{how}");
        std::fs::remove_dir_all(&top).unwrap();
    }

    /// A file that is right already but was written just now has to be on the disk too, and one that cannot be told to be is named. Also
    /// where a link leads on the way.
    #[test]
    fn what_is_right_but_not_on_the_disk_is_told() {
        let _alone = apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        let top = std::env::temp_dir().join(format!("heimdall-signed-sync-{}", std::process::id())).to_str().unwrap().to_string();
        let st = Store::new(&format!("{top}/trust"));
        st.init().unwrap();
        std::fs::create_dir(format!("{top}/real")).unwrap();
        std::os::unix::fs::symlink("real", format!("{top}/link")).unwrap();
        let f = format!("{top}/link/f");
        std::fs::write(&f, "x").unwrap();
        assert!(st.sign(std::slice::from_ref(&f)).trouble.is_none());
        let restore = || {
            let done = st.restore(&[], &|_, _, _| None, &|| Ok(()));
            assert!(done.back.is_empty() && done.left.is_empty(), "{done:?}");
            done.trouble
        };
        assert_eq!(restore(), None);
        let told = safefs::tests::refused(&[(libc::SYS_fsync, 0)], restore).unwrap();
        assert!(told.starts_with(&format!("{f} is as you approved it, but it may not be on the disk yet: fsync {top}/real/f: ")), "{told}");
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn base64_as_go_reads_it() {
        assert_eq!(std_base64("aGk=").unwrap(), b"hi");
        assert_eq!(std_base64("aG\r\nk=").unwrap(), b"hi");
        assert!(std_base64("aGk").is_none(), "padding is required");
        assert!(std_base64("aG k=").is_none());
        assert!(std_base64("a-_=").is_none());
        assert!(std_base64("aGk=aGk=").is_none(), "padding only at the end");
        assert_eq!(std_base64("").unwrap(), b"");
    }
}
