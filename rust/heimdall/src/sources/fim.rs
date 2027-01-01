//! File integrity (Go: internal/sources/hostsource/fim.go): the watched files (and folders) by modification time and size
//! first, the SHA-256 only when those changed; baselines in fim.json (the Go daemon's file, read and written alike).
//!
//! What Go passes over without a word is told here (HEI-130, HEI-132): a watched path that is no plain file any more, a link
//! laid into a watched folder, a file too large to be read, a folder that cannot be listed. Each once: fim.json remembers it
//! (`now`), and none of them is opened. The look runs on a thread of its own (`FimSource`): a drive that does not answer holds
//! up that thread, and not the daemon's loop.

use super::{mtime, Issue, Msg, Source};
use crate::event::{Event, Fields};
use crate::gojson::{self, FromGo};
use crate::gotime::Time;
use crate::safefs::{self, Found, Lies, MAX_HASHED};
use crate::trust::MAX_DIR_FILES;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub const CODE_UNREADABLE: &str = "fim_unreadable";
pub const CODE_TOO_MANY: &str = "fim_too_many";
pub const CODE_HANGS: &str = "fim_look_hangs";

/// The entry of a folder: that a watched one has had its first look, or (`now`) that one cannot be looked into.
const DIR_MARKER: &str = "dir:";
/// What a watched folder's entry holds since links and things in it are told. "dir" is Go's, and that of the Rust versions
/// before: what those passed over is then taken as it is, as at a first look.
const LOOKED: &str = "dir2";
const LOOKED_BEFORE: &str = "dir";

/// What is known of a path.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Baseline {
    pub mod_time: Time,
    pub size: i64,
    pub hash: String,
    /// What lies there instead of a plain file, in the words it was told with ("": a plain file).
    pub now: String,
    /// The look that met it last.
    seen: u32,
    /// Its content could not be read.
    unread: bool,
}
crate::go_struct!(Baseline { mod_time: "mod_time", size: "size", hash: "hash", now: "now" });

/// A change of a behaviour file, held back until its grace is over.
struct Pending {
    seen: Time,
    event: Event,
    /// What was known before it: that stays in fim.json until the change is told.
    prior: Option<Baseline>,
}

/// How a look comes to a path.
#[derive(Clone, Copy, PartialEq)]
enum Via {
    /// It is watched by its name.
    Name,
    /// It lies in a watched folder, which has its first look, or its first by a version that tells of links (`old`).
    Folder { first: bool, old: bool, link: bool },
    /// It is known, and its folder did not show it this time.
    Known,
}

/// What one look found.
#[derive(Debug, Default)]
pub struct Look {
    pub events: Vec<Event>,
    /// Folders the watch cannot look into.
    pub issues: Vec<Issue>,
    /// Lines for the log.
    pub notes: Vec<String>,
}

/// What is to be watched.
#[derive(Default)]
struct Watched {
    /// fim_paths: files and folders.
    given: Vec<String>,
    /// The AI agents' behaviour files and folders (trust), judged after a grace period.
    files: BTreeSet<String>,
    dirs: Vec<String>,
}

pub struct Watcher {
    watched: Arc<Watched>,
    /// Of each of fim_paths: whether it is a folder, once that is known (`is_folder`).
    folders: Vec<Option<bool>>,
    state_path: String,
    baselines: BTreeMap<String, Baseline>,
    grace: i64,
    pending: BTreeMap<String, Pending>,
    dirty: bool,
    /// The number of the look.
    round: u32,
    /// Whether there was no state file: then nothing watched has been looked at before.
    fresh: bool,
    /// Files watched by name that disappeared, and the hash they had.
    lost: BTreeMap<String, String>,
    /// Files that another program had for itself, and the look that found them so.
    busy: BTreeMap<String, u32>,
    /// What a first look took as it found it, for the log.
    taken: Vec<String>,
    /// What it is looking at, for the loop to name when a look does not come back.
    at: Arc<Mutex<String>>,
}

impl Watcher {
    /// Nothing is looked at yet, the state file included: that is for `look`, on its own thread.
    pub fn new(paths: &[String], state_path: &str) -> Watcher {
        Watcher {
            watched: Arc::new(Watched { given: paths.to_vec(), ..Default::default() }),
            folders: vec![None; paths.len()],
            state_path: state_path.into(),
            baselines: BTreeMap::new(),
            grace: 0,
            pending: BTreeMap::new(),
            dirty: false,
            round: 0,
            fresh: true,
            lost: BTreeMap::new(),
            busy: BTreeMap::new(),
            taken: Vec::new(),
            at: Arc::default(),
        }
    }

    /// The AI agents' behaviour files and folders too (trust, step 4), judged after a grace period.
    pub fn with_trust(mut self, files: &[String], dirs: &[String], grace: i64) -> Watcher {
        let dirs = dirs.iter().map(|d| super::clean_path(d)).collect();
        self.watched = Arc::new(Watched { given: self.watched.given.clone(), files: files.iter().cloned().collect(), dirs });
        self.grace = grace;
        self
    }

    pub fn baselines(&self) -> &BTreeMap<String, Baseline> {
        &self.baselines
    }

    /// What the last look could not read, told before or not, and why.
    pub fn unread(&self) -> impl Iterator<Item = (Cow<'_, str>, &str)> {
        self.baselines.iter().filter(|(_, b)| b.unread).map(|(p, b)| (shown(p.strip_prefix(DIR_MARKER).unwrap_or(p)), b.now.as_str()))
    }

    /// One look, and what it found kept at once (the daemon tells it first: `FimSource`).
    pub fn poll(&mut self) -> (Look, Option<std::io::Error>) {
        (self.look(), self.save().err())
    }

    /// One look at everything watched.
    pub fn look(&mut self) -> Look {
        let mut out = Look::default();
        if self.round == 0 && !self.begin(&mut out) {
            return out;
        }
        self.round += 1;
        let watched = self.watched.clone();
        let mut names: Vec<&str> = watched.files.iter().map(String::as_str).collect();
        let mut dirs = watched.dirs.clone();
        for d in &watched.dirs {
            self.look_in(d, &mut out);
        }
        for (i, p) in watched.given.iter().enumerate() {
            if self.is_folder(i, p) {
                let folder = super::clean_path(p);
                self.look_in(&folder, &mut out);
                dirs.push(folder);
                // (a plain file in its place: told there once, and watched as a file too from now on)
                if !matches!(safefs::lies_at(p), Lies::File(_) | Lies::Nothing) {
                    continue;
                }
            }
            names.push(p);
        }
        // known, and not met there: gone, past the limit, or in a folder that cannot be listed
        let unmet = |(p, b): &(&String, &Baseline)| b.seen != self.round && !p.starts_with(DIR_MARKER) && dirs.iter().any(|d| within(d, p));
        let unmet: Vec<String> = self.baselines.iter().filter(unmet).map(|(p, _)| p.clone()).collect();
        for p in &unmet {
            self.look_at(&bytes(p), Via::Known, &mut out);
        }
        for p in names {
            self.look_at(p.as_bytes(), Via::Name, &mut out);
        }
        // a folder that can be looked into again is no longer remembered as one that cannot (only now is that known: one may show
        // its names, and let nobody in to what they are of)
        let folders = self.baselines.range(DIR_MARKER.to_string()..).take_while(|(k, _)| k.starts_with(DIR_MARKER));
        let open: Vec<String> = folders.filter(|(_, b)| !b.now.is_empty() && b.seen != self.round).map(|(k, _)| k.clone()).collect();
        for k in open {
            self.dirty = true;
            match self.baselines.get_mut(&k) {
                Some(b) if !b.hash.is_empty() => (b.now, b.unread) = (String::new(), false),
                _ => drop(self.baselines.remove(&k)),
            }
        }
        self.busy.retain(|_, round| *round == self.round);
        self.settle(&mut out);
        if !self.taken.is_empty() {
            let (n, first) = (self.taken.len(), self.taken.iter().take(5).cloned().collect::<Vec<_>>().join("; "));
            let more = if n > 5 { format!("; and {} more", n - 5) } else { String::new() };
            out.notes.push(format!("the file watch takes as found: {first}{more}"));
            self.taken = Vec::new();
        }
        out
    }

    /// Whether it has not had its first look: what the last run knew cannot be read for now.
    pub fn waits(&self) -> bool {
        self.round == 0
    }

    /// What the last run knew of what is still watched. False: that cannot be read for want of descriptors or memory. The look is
    /// then put off: made now, it would take a file that changed while heimdalld was away as it is (HEI-147).
    fn begin(&mut self, out: &mut Look) -> bool {
        if self.state_path.is_empty() {
            return true;
        }
        self.go_to(&self.state_path);
        let mut known: BTreeMap<String, Baseline> = BTreeMap::new();
        let trouble = match crate::state::read(&self.state_path) {
            Ok(b) if gojson::parse(&b).is_ok_and(|v| known.read_into(&v, "").is_ok()) => None,
            Ok(_) => Some("damaged".into()),
            Err(e) if crate::state::used_up(&e) => {
                let why = super::go_errno(&e);
                out.notes.push(format!(
                    "fim state read error: {}: {why} (the watched files are looked at once it can be read)",
                    self.state_path
                ));
                return false;
            }
            Err(e) => (e.kind() != std::io::ErrorKind::NotFound).then(|| super::go_errno(&e)),
        };
        if let Some(why) = trouble {
            known.clear();
            out.notes.push(format!("fim state read error: {}: {why} (the watched files are taken as they are now)", self.state_path));
        }
        self.fresh = known.is_empty();
        let w = &self.watched;
        let files: BTreeSet<&String> = w.files.iter().chain(&w.given).collect();
        let dirs: BTreeSet<String> = w.dirs.iter().cloned().chain(w.given.iter().map(|p| super::clean_path(p))).collect();
        known.retain(|path, b| match path.strip_prefix(DIR_MARKER) {
            // (a folder that cannot be looked into: in one that is watched, or on the way to what is)
            Some(d) if b.hash.is_empty() => files.iter().copied().chain(&dirs).any(|w| w == d || within(w, d) || within(d, w)),
            Some(d) => dirs.contains(d),
            None => files.contains(path) || dirs.iter().any(|d| within(d, path)),
        });
        self.baselines = known;
        true
    }

    /// Whether the `i`th of fim_paths is a folder. What it is known as, that it stays, whatever has taken its place since.
    fn is_folder(&mut self, i: usize, path: &str) -> bool {
        if let Some(known) = self.folders[i] {
            return known;
        }
        let known = |key: &str| self.baselines.get(key).is_some_and(|b| !b.hash.is_empty());
        let as_folder = known(&format!("{DIR_MARKER}{}", super::clean_path(path)));
        if as_folder != known(path) {
            self.folders[i] = Some(as_folder);
            return as_folder;
        }
        // (as neither yet, or as both by a version that told them apart anew at each start)
        self.go_to(path);
        std::fs::metadata(path).is_ok_and(|m| m.is_dir())
    }

    fn look_in(&mut self, folder: &str, out: &mut Look) {
        let key = format!("{DIR_MARKER}{folder}");
        let looked = self.baselines.get(&key).map_or(String::new(), |b| b.hash.clone());
        let (first, old) = (looked.is_empty(), looked == LOOKED_BEFORE);
        let (mut n, mut unlisted, mut too_many) = (0, None, None);
        safefs::walk(folder.as_bytes(), &mut |path, found| {
            let link = matches!(found, Found::Link);
            match found {
                Found::Folder => self.go_to(&text(path)),
                Found::Unread(e) if path == folder.as_bytes() => unlisted = Some(not_listed(folder, e)),
                _ if n == MAX_DIR_FILES => {
                    too_many = Some(format!("a folder with more than {MAX_DIR_FILES} files"));
                    return false;
                }
                Found::Unread(e) => {
                    n += 1; // (told and remembered, as a file is)
                    self.closed(CODE_UNREADABLE, &known_as(path), cannot_be_read("folder", e), old, out);
                }
                Found::File | Found::Link | Found::Other => {
                    n += 1;
                    self.look_at(path, Via::Folder { first, old, link }, out);
                }
            }
            true
        });
        if let Some(what) = unlisted {
            return self.closed(CODE_UNREADABLE, folder, what, old, out);
        }
        if let Some(what) = too_many {
            self.closed(CODE_TOO_MANY, folder, what, old, out);
        }
        let b = self.baselines.entry(key).or_default();
        if b.hash != LOOKED {
            b.hash = LOOKED.into();
            self.dirty = true;
        }
    }

    /// A folder that cannot be looked into, or not to its end: told once (`quiet`: in the log only). `key`: as `known_as` has it.
    fn closed(&mut self, code: &str, key: &str, what: String, quiet: bool, out: &mut Look) {
        let folder = shown(key);
        let b = self.baselines.entry(format!("{DIR_MARKER}{key}")).or_default();
        // (what several files in it say of it can differ: the first counts)
        let told = b.now == what || (b.seen == self.round && !b.now.is_empty());
        (b.seen, b.unread) = (self.round, true);
        if told {
            return;
        }
        b.now.clone_from(&what);
        self.dirty = true;
        if quiet {
            return self.taken.push(format!("{folder} is {what}"));
        }
        // (no command with the path in it, here and below: others may have chosen that name, and somebody pastes it)
        let remedy = match code {
            CODE_TOO_MANY => "watch the files that matter by their names, or a folder with fewer files",
            _ => "let heimdalld's user look into it, or take it off the list of what is watched",
        };
        out.issues.push(Issue {
            code: code.into(),
            path: folder.into_owned(),
            detail: format!("it is {what}: what is in it is not watched, or not all of it"),
            remedy: remedy.into(),
        });
    }

    /// One path: what lies there, against what is known of it.
    fn look_at(&mut self, path: &[u8], via: Via, out: &mut Look) {
        let (name, key) = (text(path), known_as(path));
        self.go_to(&name);
        let at = OsStr::from_bytes(path);
        let lies = safefs::lies_at(at);
        let mut prior = None;
        if name != key && !self.baselines.contains_key(&*key) && matches!(safefs::lies_at(&*name), Lies::Nothing) {
            // (the versions before knew it by what its name reads like)
            if let Some(b) = self.baselines.remove(&*name) {
                self.baselines.insert(key.clone().into_owned(), b);
                self.dirty = true;
            }
        }
        if let Some(b) = self.baselines.get_mut(&*key) {
            // met in this look already: watched twice
            if b.seen == self.round {
                return;
            }
            b.seen = self.round;
            let same = match &lies {
                // the cheap precheck says unchanged
                Lies::File(md) => b.now.is_empty() && b.mod_time == mtime(md) && b.size == md.len() as i64,
                Lies::Thing(what) => b.now == *what,
                Lies::Nothing | Lies::Hidden(_) => false,
            };
            if same {
                return;
            }
            prior = Some(b.clone());
        }
        let mut now = match lies {
            Lies::File(md) => match self.content(at, &key, md.len()) {
                None => return,
                Some(Ok(hash)) => Baseline { mod_time: mtime(&md), size: md.len() as i64, hash, ..Default::default() },
                Some(Err(what)) => Baseline { now: what, unread: true, ..Default::default() },
            },
            Lies::Thing(what) => Baseline { now: what, ..Default::default() },
            Lies::Nothing => return self.gone(at, prior, via, out),
            Lies::Hidden(e) => {
                // (never seen: whether that is new nobody can say, unless there is no state at all)
                let quiet = prior.is_none() && self.round == 1 && !self.fresh;
                let (place, what) = in_the_way(at.as_ref(), &e);
                return self.closed(CODE_UNREADABLE, &place, what, quiet, out);
            }
        };
        now.seen = self.round;
        let thing = !now.now.is_empty();
        let told = thing && prior.as_ref().is_some_and(|p| p.now == now.now);
        let lost = if via == Via::Name && prior.is_none() { self.lost.remove(&*key) } else { None };
        let before = prior.as_ref().map(|p| p.hash.clone()).or(lost);
        if thing {
            // what is known of the plain file stays, for when one is back
            now.hash = before.clone().unwrap_or_default();
            (now.mod_time, now.size) = prior.as_ref().map_or_else(Default::default, |p| (p.mod_time, p.size));
        }
        let (quiet, link) = match via {
            // (a name that is no UTF-8 too: the versions before looked for another one, and never told of such a file)
            Via::Folder { first, old, link } => (first || old && (link || thing || matches!(name, Cow::Owned(_))), link),
            // a file watched by its name is taken as it is when it first appears, as in Go
            Via::Name | Via::Known => (!thing || self.round == 1, false),
        };
        let kind = match &before {
            _ if told => None,
            Some(hash) => (thing || now.hash != *hash).then_some("file_modified"),
            None if quiet => {
                if thing {
                    self.taken.push(format!("{name} is {}", now.now));
                } else if link {
                    self.taken.push(format!("{name} is a link to {}", safefs::link_at(at).unwrap_or_default()));
                } else if matches!(via, Via::Folder { first: false, .. }) {
                    self.taken.push(format!("{name} is a file whose name is no UTF-8"));
                }
                None
            }
            None if via == Via::Name => Some("file_modified"),
            None => Some("file_created"),
        };
        if let Some(kind) = kind {
            let time = if thing { Time::now() } else { now.mod_time };
            let mut e = fim_event(time, kind, &name, &before.unwrap_or_default());
            set_content(&mut e, at, &now);
            self.tell(&key, e, prior, out);
        }
        self.dirty |= !told;
        self.baselines.insert(key.into_owned(), now);
    }

    /// The hash of a plain file, or what is to be said of one that is not read; None: the next look will know.
    fn content(&mut self, path: &OsStr, key: &str, size: u64) -> Option<Result<String, String>> {
        let read = if size > MAX_HASHED { Ok(None) } else { safefs::open_file(path).and_then(|(f, _)| safefs::hash(f, MAX_HASHED)) };
        let what = match read {
            Ok(Some(hash)) => return Some(Ok(hash)),
            Ok(None) => format!("a file {}", safefs::larger_than(MAX_HASHED)),
            Err(e) => match safefs::lies_at(path) {
                // another program has it for itself (a lease): that ends, or it is still so at the next look
                Lies::File(_)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && self.busy.insert(key.into(), self.round).is_none_or(|before| before + 1 != self.round) =>
                {
                    return None
                }
                Lies::File(_) => cannot_be_read("file", &e),
                // (something else by now)
                Lies::Thing(what) => return Some(Err(what)),
                Lies::Nothing | Lies::Hidden(_) => return None,
            },
        };
        Some(Err(match safefs::link_at(path) {
            Some(to) => format!("a link to {to}, {what}"),
            None => what,
        }))
    }

    fn gone(&mut self, path: &OsStr, prior: Option<Baseline>, via: Via, out: &mut Look) {
        let Some(prior) = prior else { return };
        let key = known_as(path.as_bytes());
        self.baselines.remove(&*key);
        self.dirty = true;
        if via == Via::Name {
            self.lost.insert(key.clone().into_owned(), prior.hash.clone());
        }
        // (no hash: there never was a plain file, and what there was has been told)
        if !prior.hash.is_empty() {
            let e = fim_event(Time::now(), "file_deleted", &text(path.as_bytes()), &prior.hash);
            self.tell(&key, e, Some(prior), out);
        }
    }

    fn tell(&mut self, key: &str, e: Event, prior: Option<Baseline>, out: &mut Look) {
        if self.watched.files.contains(key) || self.watched.dirs.iter().any(|d| within(d, key)) {
            self.pending.entry(key.to_owned()).or_insert(Pending { seen: Time::now(), event: e, prior });
        } else {
            out.events.push(e);
        }
    }

    /// The changes whose grace is over, told as things are by now.
    fn settle(&mut self, out: &mut Look) {
        let now = Time::now();
        let due: Vec<String> = self.pending.iter().filter(|(_, p)| now.sub(&p.seen) >= self.grace).map(|(k, _)| k.clone()).collect();
        for key in due {
            let mut e = self.pending.remove(&key).expect("listed").event;
            let path = bytes(&key);
            let at = OsStr::from_bytes(&path);
            self.dirty = true;
            match self.baselines.get(&key) {
                None => {
                    e.kind = "file_deleted".into();
                    set_content(&mut e, at, &Baseline::default());
                }
                // deleted, and by now the same file is back: that it was away is told all the same
                Some(b) if e.kind == "file_deleted" && b.now.is_empty() && b.hash == e.f("prior_hash") => {}
                Some(b) => {
                    if e.kind == "file_deleted" {
                        e.kind = "file_modified".into();
                    }
                    set_content(&mut e, at, b);
                }
            }
            out.events.push(e);
        }
    }

    fn go_to(&self, path: &str) {
        let mut at = self.at.lock().unwrap_or_else(|p| p.into_inner());
        at.clear();
        at.push_str(path);
    }

    /// fim.json as Go writes it (indented, keys sorted); only when a baseline changed.
    pub fn save(&mut self) -> std::io::Result<()> {
        if self.state_path.is_empty() || !self.dirty {
            return Ok(());
        }
        self.go_to(&self.state_path);
        let mut kept: BTreeMap<&str, &Baseline> = self.baselines.iter().map(|(k, b)| (k.as_str(), b)).collect();
        // a change that waits for its grace is not told yet: after a restart it has to be found again
        for (path, p) in &self.pending {
            match &p.prior {
                Some(b) => kept.insert(path, b),
                None => kept.remove(path.as_str()),
            };
        }
        let mut out = String::from("{");
        for (i, (k, b)) in kept.iter().enumerate() {
            out.push_str(if i > 0 { ",\n  " } else { "\n  " });
            gojson::write_str(&mut out, k);
            out.push_str(": {\n    \"mod_time\": ");
            gojson::write_str(&mut out, &b.mod_time.rfc3339_nano());
            out.push_str(&format!(",\n    \"size\": {},\n    \"hash\": ", b.size));
            gojson::write_str(&mut out, &b.hash);
            if !b.now.is_empty() {
                out.push_str(",\n    \"now\": ");
                gojson::write_str(&mut out, &b.now);
            }
            out.push_str("\n  }");
        }
        out.push_str(if kept.is_empty() { "}" } else { "\n}" });
        crate::state::write_atomic(&self.state_path, out.as_bytes(), 0o600)?;
        self.dirty = false;
        Ok(())
    }
}

/// Why a watched folder was not listed to its end.
fn not_listed(folder: &str, e: &std::io::Error) -> String {
    match safefs::lies_at(folder) {
        Lies::File(_) => "a plain file, and no folder".into(),
        Lies::Thing(what) if !what.ends_with(safefs::A_FOLDER) => what,
        _ => cannot_be_read("folder", e),
    }
}

fn cannot_be_read(what: &str, e: &std::io::Error) -> String {
    format!("a {what} that cannot be read ({})", crate::goerr::text(e))
}

/// What keeps the watch from looking at `path`, and what it is: the last folder on the way that shows itself, if that
/// may not be entered, or the first place that does not (a drive that is gone).
fn in_the_way(path: &Path, e: &std::io::Error) -> (String, String) {
    let (mut hidden, mut at) = (path, path.parent().unwrap_or(path));
    while let Some(above) = at.parent().filter(|_| std::fs::metadata(at).is_err()) {
        (hidden, at) = (at, above);
    }
    let place = |p: &Path| known_as(p.as_os_str().as_bytes()).into_owned();
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => (place(at), cannot_be_read("folder", e)),
        _ => (place(hidden), format!("a place that cannot be looked at ({})", crate::goerr::text(e))),
    }
}

/// Whether `path` lies in the folder `dir`, however deep.
fn within(dir: &str, path: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|rest| dir.ends_with('/') || rest.starts_with('/'))
}

fn text(path: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(path) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => Cow::Owned(crate::gotext::lossy(path)),
    }
}

/// What stands before a byte of a name that is no UTF-8, in what it is known by. (No path has two slashes in a row: no name can pass for it.)
const BROKEN: &str = "//\\x";

/// What a path is known by, here and in fim.json: itself, with the bytes that are no UTF-8 written out. `text` reads the same for
/// many of those.
fn known_as(path: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(path) {
        return Cow::Borrowed(s);
    }
    let mut out = String::new();
    for part in path.utf8_chunks() {
        out.push_str(part.valid());
        part.invalid().iter().for_each(|b| out.push_str(&format!("{BROKEN}{b:02x}")));
    }
    Cow::Owned(out)
}

/// The path that is known by `key`.
fn bytes(key: &str) -> Cow<'_, [u8]> {
    let mut parts = key.split(BROKEN);
    let mut out = Cow::Borrowed(parts.next().unwrap_or_default().as_bytes());
    for part in parts {
        match part.get(..2).and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            Some(b) => {
                out.to_mut().push(b);
                out.to_mut().extend_from_slice(&part.as_bytes()[2..]);
            }
            None => out.to_mut().extend_from_slice(format!("{BROKEN}{part}").as_bytes()),
        }
    }
    out
}

/// The path that is known by `key`, as it is told.
fn shown(key: &str) -> Cow<'_, str> {
    match bytes(key) {
        Cow::Borrowed(_) => Cow::Borrowed(key),
        Cow::Owned(path) => Cow::Owned(crate::gotext::lossy(&path)),
    }
}

fn fim_event(time: Time, kind: &str, path: &str, prior_hash: &str) -> Event {
    let mut fields = Fields::from([("path".to_string(), path.to_string())]);
    if !prior_hash.is_empty() {
        fields.insert("prior_hash".into(), prior_hash.into());
    }
    Event { source: "host-fim".into(), session_id: String::new(), time, kind: kind.into(), text: path.into(), fields }
}

/// Puts into an event what lies at its path, `at`: the hash of a plain file and where a link to it leads, or what else it is. (What
/// is no plain file gets no `new_hash`: no signature can then match it.)
fn set_content(e: &mut Event, at: &OsStr, b: &Baseline) {
    let plain = b.now.is_empty();
    let link = if plain { safefs::link_at(at) } else { None };
    let hash = if plain { b.hash.clone() } else { String::new() };
    for (field, value) in [("new_hash", hash), ("now", b.now.clone()), ("link", link.unwrap_or_default())] {
        if value.is_empty() {
            e.fields.remove(field);
        } else {
            e.fields.insert(field.into(), value);
        }
    }
}

/// How long a look may take before it is told that it has not come back.
pub(super) const HANGS: Duration = Duration::from_secs(5 * 60);
/// It is told at most this often: a disk too slow for what is watched on it is late every time.
pub(super) const HANGS_AGAIN: Duration = Duration::from_secs(3600);

/// What the loop asks of the file watch's thread.
#[derive(PartialEq)]
enum Ask {
    /// A look; what the one before found has been told, and is kept first.
    Look,
    /// The daemon ends: only that.
    Keep,
}

/// What the thread does (a stand-in for the watcher in the tests).
trait Looks: Send + 'static {
    fn look(&mut self) -> Vec<Msg>;
    fn keep(&mut self) -> Option<Msg>;
}

impl Looks for Watcher {
    fn look(&mut self) -> Vec<Msg> {
        let found = Watcher::look(self);
        let first = found.notes.into_iter().map(Msg::Log).chain(found.issues.into_iter().map(Msg::Issue));
        first.chain(found.events.into_iter().map(Msg::Event)).collect()
    }
    fn keep(&mut self) -> Option<Msg> {
        self.save().err().map(|e| Msg::Log(format!("fim state save error: {}", super::go_errno(&e))))
    }
}

/// The look the thread is at.
struct Away {
    since: Instant,
    /// It has been away for `HANGS`, and whether that was told.
    late: Option<bool>,
}

/// The FIM watcher on the daemon's loop: the first look one interval after the start, as in Go. The looks are made on one thread
/// of its own, one at a time and only when the loop asks for it; what they find comes back over a channel and a pipe. So no
/// file, folder or drive holds up the loop, however long it takes to answer.
pub struct FimSource {
    interval: Duration,
    next: Instant,
    away: Option<Away>,
    /// When a look that did not come back was told last.
    told: Option<Instant>,
    at: Arc<Mutex<String>>,
    ask: mpsc::Sender<Ask>,
    found: mpsc::Receiver<Vec<Msg>>,
    wake: OwnedFd,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FimSource {
    pub fn start(w: Watcher, interval: Duration) -> std::io::Result<FimSource> {
        let at = w.at.clone();
        FimSource::with(w, at, interval)
    }

    fn with(mut w: impl Looks, at: Arc<Mutex<String>>, interval: Duration) -> std::io::Result<FimSource> {
        let (wake, ready) = crate::audit::pipe()?;
        let (ask, asked) = mpsc::channel();
        let (tell, found) = mpsc::channel();
        let thread = std::thread::Builder::new().name("file-watch".into()).spawn(move || {
            while let Ok(ask) = asked.recv() {
                let mut out: Vec<Msg> = w.keep().into_iter().collect();
                if ask == Ask::Look {
                    out.extend(w.look());
                }
                if tell.send(out).is_err() || ask == Ask::Keep {
                    return;
                }
                let _ = rustix::io::write(&ready, &[1]); // a full pipe already wakes the loop
            }
        })?;
        Ok(FimSource { interval, next: Instant::now() + interval, away: None, told: None, at, ask, found, wake, thread: Some(thread) })
    }
}

impl Source for FimSource {
    fn name(&self) -> &'static str {
        "fim"
    }
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        Some(self.wake.as_fd())
    }
    fn due(&self) -> Option<Instant> {
        match &self.away {
            None => Some(self.next),
            Some(a) => match a.late {
                None => Some(a.since + HANGS),
                // late within the hour of one that was told: it is told too, if it is still away when that is over
                Some(false) => self.told.map(|t| t + HANGS_AGAIN),
                Some(true) => None,
            },
        }
    }
    fn run(&mut self, now: Instant, out: &mut Vec<Msg>) {
        if self.away.is_some() {
            // (another source may have held up the loop: what is back by now does not hang)
            self.ready(now, out);
            if self.away.is_none() {
                return;
            }
        }
        let Some(a) = &mut self.away else {
            self.next = now + self.interval;
            // (when the thread has ended, `ready` says why)
            if self.ask.send(Ask::Look).is_ok() {
                self.away = Some(Away { since: now, late: None });
            }
            return;
        };
        let tell = self.told.is_none_or(|t| now.saturating_duration_since(t) >= HANGS_AGAIN);
        a.late = Some(tell);
        if tell {
            self.told = Some(now);
            let at = self.at.lock().unwrap_or_else(|p| p.into_inner()).clone();
            out.push(Msg::Issue(Issue {
                code: CODE_HANGS.into(),
                detail: format!(
                    "the look at the watched files has not come back for {} minutes, and this is where it is: until it is back no \
                     change of a watched file is seen (everything else goes on)",
                    now.saturating_duration_since(a.since).as_secs() / 60
                ),
                remedy: "see whether that place answers at all (a network drive, a failing disk)".into(),
                path: at,
            }));
        }
    }
    fn ready(&mut self, now: Instant, out: &mut Vec<Msg>) {
        let mut buf = [0u8; 256];
        while matches!(rustix::io::read(&self.wake, &mut buf), Ok(n) if n > 0) {}
        loop {
            match self.found.try_recv() {
                Ok(found) => {
                    let Some(a) = self.away.take() else { continue };
                    if a.late == Some(true) {
                        let took = crate::gotext::duration(now.duration_since(a.since).as_secs() as i64 * 1_000_000_000);
                        out.push(Msg::Log(format!("the look at the watched files is back, after {took}")));
                    }
                    if self.next < now {
                        self.next = now + self.interval; // (a pause after a long one too)
                    }
                    out.extend(found);
                }
                Err(mpsc::TryRecvError::Empty) => return,
                // the thread has ended by a fault: it ends the daemon, as one on the loop does (systemd starts it again)
                Err(mpsc::TryRecvError::Disconnected) => match self.thread.take().map(|t| t.join()) {
                    Some(Err(fault)) => std::panic::resume_unwind(fault),
                    _ => return,
                },
            }
        }
    }
    fn stop(&mut self, out: &mut Vec<Msg>) {
        // a look that is not back is left behind, and nothing of it kept: the next start finds it all again
        if self.away.is_some() && self.found.try_recv().map(|found| out.extend(found)).is_err() {
            return;
        }
        if self.ask.send(Ask::Keep).is_ok() {
            if let Ok(last) = self.found.recv_timeout(Duration::from_secs(2)) {
                out.extend(last);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const EVERY: Duration = Duration::from_secs(30);
    const NOTHING: [&str; 0] = [];

    /// A watch whose look comes back when the test says so.
    struct StandIn {
        back: mpsc::Receiver<&'static str>,
        looks: Arc<AtomicUsize>,
        kept: Arc<AtomicUsize>,
    }

    impl Looks for StandIn {
        fn look(&mut self) -> Vec<Msg> {
            self.looks.fetch_add(1, Ordering::SeqCst);
            match self.back.recv() {
                Ok("fault") => panic!("a fault, on purpose"),
                found => vec![Msg::Log(found.unwrap_or_default().into())],
            }
        }
        fn keep(&mut self) -> Option<Msg> {
            self.kept.fetch_add(1, Ordering::SeqCst);
            None
        }
    }

    /// The source over it, and the loop's part of it.
    struct Loop {
        s: FimSource,
        back: mpsc::Sender<&'static str>,
        looks: Arc<AtomicUsize>,
        kept: Arc<AtomicUsize>,
    }

    impl Loop {
        fn new() -> Loop {
            let (back, wait) = mpsc::channel();
            let (looks, kept) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let w = StandIn { back: wait, looks: looks.clone(), kept: kept.clone() };
            let s = FimSource::with(w, Arc::new(Mutex::new("/mnt/drive/file".into())), EVERY).unwrap();
            Loop { s, back, looks, kept }
        }
        /// Its time came: what it says, and that the look it asked for is the `nth` on its way.
        fn run(&mut self, now: Instant, nth: usize) -> Vec<String> {
            let mut out = Vec::new();
            self.s.run(now, &mut out);
            let until = Instant::now() + Duration::from_secs(20);
            while self.looks.load(Ordering::SeqCst) < nth && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(self.looks.load(Ordering::SeqCst), nth);
            said(out)
        }
        /// The look comes back with `found`, and the kernel wakes the loop.
        fn back(&mut self, found: &'static str, now: Instant) -> Vec<String> {
            assert!(!self.wakes(0), "not before");
            self.back.send(found).unwrap();
            assert!(self.wakes(20));
            let mut out = Vec::new();
            self.s.ready(now, &mut out);
            assert!(!self.wakes(0), "nor again");
            said(out)
        }
        fn wakes(&self, secs: i64) -> bool {
            let mut fds = [rustix::event::PollFd::from_borrowed_fd(self.s.fd().unwrap(), rustix::event::PollFlags::IN)];
            rustix::event::poll(&mut fds, Some(&rustix::event::Timespec { tv_sec: secs, tv_nsec: 0 })).unwrap() == 1
        }
        fn stop(&mut self) -> Vec<String> {
            let (began, mut out) = (Instant::now(), Vec::new());
            self.s.stop(&mut out);
            assert!(began.elapsed() < Duration::from_secs(1), "it took {:?}", began.elapsed());
            said(out)
        }
        fn kept(&self) -> usize {
            self.kept.load(Ordering::SeqCst)
        }
    }

    fn said(out: Vec<Msg>) -> Vec<String> {
        let one = |m: Msg| match m {
            Msg::Log(l) => l,
            Msg::Issue(i) => format!("{} {}", i.code, i.path),
            m => panic!("{m:?}"),
        };
        out.into_iter().map(one).collect()
    }

    #[test]
    fn a_look_that_hangs_is_told_once_and_there_is_never_a_second() {
        let mut l = Loop::new();
        let first = l.s.due().unwrap();
        assert_eq!(l.run(first, 1), NOTHING);
        // the loop has nothing to do for it until five minutes are over, and then nothing until it is back
        assert_eq!(l.s.due(), Some(first + HANGS));
        assert_eq!(l.run(first + HANGS, 1), ["fim_look_hangs /mnt/drive/file"]);
        assert_eq!(l.s.due(), None);
        let back = first + Duration::from_secs(12 * 60);
        assert_eq!(l.back("found", back), ["the look at the watched files is back, after 12m0s", "found"]);
        assert_eq!(l.s.due(), Some(back + EVERY));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(l.looks.load(Ordering::SeqCst), 1, "and none had been waiting behind it");
        // late again within the hour, and back before that is over: neither that nor its end is told
        let second = back + EVERY;
        assert_eq!(l.run(second, 2), NOTHING);
        assert_eq!(l.run(second + HANGS, 2), NOTHING);
        assert_eq!(l.back("found", second + HANGS), ["found"]);
        // and an hour after it was told, both
        let third = first + HANGS + HANGS_AGAIN;
        assert_eq!(l.run(third - HANGS, 3), NOTHING);
        assert_eq!(l.run(third, 3), ["fim_look_hangs /mnt/drive/file"]);
        assert_eq!(l.back("", third), ["the look at the watched files is back, after 5m0s", ""]);
        // one that is back in time: the next is due when it would have been anyway
        let fourth = third + EVERY;
        assert_eq!(l.run(fourth, 4), NOTHING);
        assert_eq!(l.back("found", fourth + EVERY / 2), ["found"]);
        assert_eq!(l.s.due(), Some(fourth + EVERY));
    }

    #[test]
    fn a_look_that_hangs_for_good_soon_after_another_is_told_when_the_hour_is_over() {
        let mut l = Loop::new();
        let first = l.s.due().unwrap();
        l.run(first, 1);
        assert_eq!(l.run(first + HANGS, 1), ["fim_look_hangs /mnt/drive/file"]);
        l.back("", first + HANGS);
        let second = l.s.due().unwrap();
        l.run(second, 2);
        assert_eq!(l.run(second + HANGS, 2), NOTHING);
        // it never comes back: the loop asks again when the hour is over, and then it is told
        let again = l.s.due().expect("a look that hangs for good is never told");
        assert_eq!(again, first + HANGS + HANGS_AGAIN);
        assert_eq!(l.run(again, 2), ["fim_look_hangs /mnt/drive/file"]);
        assert_eq!(l.s.due(), None);
        assert_eq!(l.back("", again + HANGS).len(), 2, "and that it is back is told too");
    }

    #[test]
    fn a_look_that_came_back_while_the_loop_was_held_up_does_not_hang() {
        let mut l = Loop::new();
        let first = l.s.due().unwrap();
        l.run(first, 1);
        l.back.send("found").unwrap();
        assert!(l.wakes(20));
        // another source held up the loop for minutes, and it comes here before it looks who has something for it
        assert_eq!(l.run(first + HANGS, 1), ["found"]);
        assert_eq!(l.s.due(), Some(first + HANGS + EVERY));
    }

    #[test]
    fn the_daemon_ends_while_a_look_hangs_and_keeps_only_what_was_told() {
        let mut l = Loop::new();
        let first = l.s.due().unwrap();
        l.run(first, 1);
        assert_eq!((l.stop(), l.kept()), (vec![], 1), "one that is not back");
        let mut l = Loop::new();
        let first = l.s.due().unwrap();
        l.run(first, 1);
        l.back.send("found").unwrap();
        assert!(l.wakes(20));
        assert_eq!((l.stop(), l.kept()), (vec!["found".to_string()], 2), "one that came back just now");
        let mut l = Loop::new();
        assert_eq!((l.stop(), l.kept()), (vec![], 1), "none on its way");
    }

    #[test]
    fn a_fault_in_the_look_ends_the_daemon_as_one_on_the_loop_does() {
        let mut l = Loop::new();
        let first = l.s.due().unwrap();
        l.run(first, 1);
        l.back.send("fault").unwrap();
        assert!(l.wakes(20), "the thread's end wakes the loop");
        let fault = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| l.s.ready(first, &mut Vec::new()))).unwrap_err();
        assert_eq!(fault.downcast_ref::<&str>(), Some(&"a fault, on purpose"));
    }
}
