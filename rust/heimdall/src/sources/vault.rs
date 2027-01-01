//! The AI agent's vault notes at rest (Go: internal/sources/vaultsource): every note checked when it appears or changes
//! (inotify, no polling), its SHA-256 kept in vault-notes.json (the Go daemon's file) so a restart reports only what changed.
//!
//! A vault's folder that is not there is told, and looked at as at a start once it is (HEI-148). The folders above it are watched
//! for that, and the kernel's list of what is mounted: a disk mounted over a folder is no change in any folder.

use super::inotify::{self, Inotify, Mask};
use super::{Issue, Msg, Source};
use crate::event::{Event, Fields};
use crate::gojson::{self, FromGo};
use crate::gotime::Time;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const CODE_INCOMPLETE: &str = "vault_watch_incomplete";
/// How often everything is looked at while not all of it can be watched.
const RESCAN: Duration = Duration::from_secs(600);

pub const CODE_GONE: &str = "vault_missing";
/// How often that is told of one vault at most.
const GONE_AGAIN: Duration = Duration::from_secs(3600);
/// How long after a change above a vault everything is looked at: a disk makes several of them, one right after the other.
const SETTLE: Duration = Duration::from_secs(1);

const MAX_NOTE: u64 = 1 << 20;
const MAX_NOTES: usize = 20_000;

fn skip_dir(name: &str) -> bool {
    matches!(name, ".git" | ".obsidian" | ".trash" | ".port_sessions")
}

fn is_note(name: &str) -> bool {
    name.to_lowercase().ends_with(".md")
}

/// A vault whose folder cannot be looked into, and what failed there.
pub struct Gone {
    pub root: String,
    pub op: &'static str,
    pub why: std::io::Error,
}

pub struct Watcher {
    pub roots: Vec<String>,
    pub state_path: String,
    seen: Option<BTreeMap<String, String>>,
    /// The state file does not have all of `seen` yet.
    dirty: bool,
    /// The vaults that the last look did not find.
    pub gone: Vec<Gone>,
    /// Why a folder or a note could not be read or watched, when that was for want of something that may be there later.
    pub missed: Option<std::io::Error>,
}

impl Watcher {
    pub fn new(roots: Vec<String>, state_path: &str) -> Watcher {
        Watcher { roots, state_path: state_path.into(), seen: None, dirty: false, gone: Vec::new(), missed: None }
    }

    fn seen(&mut self) -> &mut BTreeMap<String, String> {
        if self.seen.is_none() {
            let mut m = BTreeMap::new();
            if !self.state_path.is_empty() {
                if let Ok(b) = crate::state::read(&self.state_path) {
                    if let Ok(v) = gojson::parse(&b) {
                        let _ = m.read_into(&v, "");
                    }
                }
            }
            self.seen = Some(m);
        }
        self.seen.as_mut().expect("loaded")
    }

    pub fn hashes(&mut self) -> &BTreeMap<String, String> {
        self.seen()
    }

    fn save(&mut self) {
        if !std::mem::take(&mut self.dirty) || self.state_path.is_empty() {
            return;
        }
        let mut out = String::from("{");
        for (i, (k, v)) in self.seen().iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            gojson::write_str(&mut out, k);
            out.push(':');
            gojson::write_str(&mut out, v);
        }
        out.push('}');
        let tmp = format!("{}.tmp", self.state_path);
        if crate::state::write_private(&tmp, out.as_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, &self.state_path);
        }
    }

    fn miss(&mut self, e: std::io::Error) {
        if crate::state::used_up(&e) {
            self.missed = Some(e);
        }
    }

    fn check(&mut self, root: &str, path: &str) -> Option<Event> {
        let b = match read_note(path) {
            Ok(b) => b?,
            Err(e) => {
                self.miss(e);
                return None;
            }
        };
        let h = crate::state::hex(&Sha256::digest(&b));
        if self.seen().get(path) == Some(&h) {
            return None;
        }
        self.seen().insert(path.to_owned(), h);
        self.dirty = true;
        let rel = path.strip_prefix(root).map(|r| r.trim_start_matches('/')).unwrap_or(path).to_owned();
        let rel = if rel.is_empty() { ".".to_owned() } else { rel };
        Some(Event {
            source: "agent-vault".into(),
            session_id: String::new(),
            time: Time::now(),
            kind: "vault_note".into(),
            text: crate::gotext::lossy_owned(b),
            fields: Fields::from([
                ("vault".to_string(), root.to_string()),
                ("note".to_string(), rel),
                ("path".to_string(), path.to_string()),
                ("role".to_string(), "vault".to_string()),
            ]),
        })
    }

    /// Every note of every vault, in Go's walk order.
    pub fn scan(&mut self) -> Vec<Event> {
        let found = self.look(&mut |_| Ok(()));
        self.save();
        found
    }

    /// The same, and that the notes were read is not kept yet. `watch` has each folder before it is looked into, so that nothing
    /// changes unseen in between.
    fn look(&mut self, watch: &mut Watch) -> Vec<Event> {
        let mut events = Vec::new();
        self.gone.clear();
        for root in self.roots.clone() {
            let there = std::fs::metadata(&root).map_err(|e| ("stat", e));
            match there.and_then(|_| crate::safefs::open_folder(&root).map_err(|e| ("open", e))) {
                Ok(_) => drop(self.walk(&root, &root, true, &mut 0, &mut events, watch)),
                Err((op, why)) => {
                    self.miss(why.raw_os_error().map_or_else(|| why.kind().into(), std::io::Error::from_raw_os_error));
                    self.gone.push(Gone { root, op, why });
                }
            }
        }
        self.dirty = true;
        events
    }

    fn walk(&mut self, root: &str, dir: &str, top: bool, n: &mut usize, events: &mut Vec<Event>, watch: &mut Watch) -> bool {
        let Ok(md) = std::fs::symlink_metadata(dir) else { return true };
        if !md.is_dir() {
            return true;
        }
        if !top && skip_dir(dir.rsplit('/').next().unwrap_or("")) {
            return true;
        }
        if let Err(e) = watch(dir) {
            self.miss(e);
        }
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => {
                self.miss(e);
                return true;
            }
        };
        let mut entries: Vec<(Vec<u8>, std::fs::FileType)> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| Some((std::os::unix::ffi::OsStrExt::as_bytes(e.file_name().as_os_str()).to_vec(), e.file_type().ok()?)))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, ft) in entries {
            let name = crate::gotext::lossy(&name);
            let p = format!("{dir}/{name}");
            if ft.is_dir() {
                if !self.walk(root, &p, false, n, events, watch) {
                    return false;
                }
                continue;
            }
            if !ft.is_file() || !is_note(&name) {
                continue; // links are never followed
            }
            *n += 1;
            if *n > MAX_NOTES {
                return false;
            }
            if let Some(e) = self.check(root, &p) {
                events.push(e);
            }
        }
        true
    }

    fn root_of(&self, path: &str) -> Option<String> {
        self.roots.iter().find(|r| path == r.as_str() || path.starts_with(&format!("{r}/"))).cloned()
    }
}

type Watch<'a> = dyn FnMut(&str) -> std::io::Result<()> + 'a;

/// A note's content; None: it is larger than a note is.
fn read_note(path: &str) -> std::io::Result<Option<Vec<u8>>> {
    let mut f = crate::safefs::open_plain(path)?;
    let md = f.metadata()?;
    if md.len() > MAX_NOTE {
        return Ok(None);
    }
    let mut b = Vec::with_capacity(md.len() as usize);
    (&mut f).take(MAX_NOTE).read_to_end(&mut b)?;
    Ok(Some(b))
}

/// A vault's folder. (One can be above another vault too: neither watch takes anything from the other.)
fn mask() -> Mask {
    Mask::CLOSE_WRITE | Mask::MOVED_TO | Mask::CREATE | Mask::MOVE_SELF | Mask::DONT_FOLLOW | Mask::MASK_ADD
}

/// A folder above a vault: that it gets another name or other rights (that it goes is always told). Of the last one that is there,
/// and of one in which a link is the way, also what comes and goes in it, which in the others would wake us for nothing.
fn mask_above(names: bool) -> Mask {
    let all = Mask::ATTRIB | Mask::MOVE_SELF | Mask::MASK_ADD;
    if names {
        all | Mask::CREATE | Mask::DELETE | Mask::MOVE
    } else {
        all
    }
}

/// Those folders, from the top.
fn above(root: &str) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = Path::new(root).ancestors().skip(1).map(Path::to_path_buf).collect();
    all.reverse();
    all
}

/// The folders on the way to a vault as far as they are there, and its own last, by device and number: another one in the place of
/// one of them, or a disk mounted there, is another way.
type Way = Vec<(u64, u64)>;

fn way(root: &str) -> Way {
    use std::os::unix::fs::MetadataExt;
    let mut found = Way::new();
    for dir in above(root) {
        match std::fs::metadata(dir) {
            Ok(m) if m.is_dir() => found.push((m.dev(), m.ino())),
            _ => return found,
        }
    }
    found.extend(crate::safefs::open_folder(root).and_then(|f| f.metadata()).map(|m| (m.dev(), m.ino())).ok());
    found
}

fn watch(ino: Option<&Inotify>, paths: &mut HashMap<i32, String>, dir: &str) -> std::io::Result<()> {
    if let Some(ino) = ino {
        paths.insert(ino.add(dir, mask())?, dir.to_owned());
    }
    Ok(())
}

/// The vaults on a thread of their own (`beside`): a first scan, then the kernel's word only. While a folder cannot be watched or a
/// note not be read (no inotify watches or descriptors left), everything is looked at every 10 minutes, and the watch tried again
/// (HEI-147).
pub struct VaultSource {
    w: Watcher,
    ino: Option<Inotify>,
    paths: HashMap<i32, String>,
    /// The kernel's list of what is mounted, which wakes us when it changes.
    mounts: Option<std::fs::File>,
    /// The way to each vault when the watches were set.
    ways: Vec<Way>,
    /// The vaults that were missing: when that was told, and whether they still are.
    gone: HashMap<String, (Instant, bool)>,
    /// When everything is to be looked at: at the start (a fixed instant, never "now", or the loop would never reach it), and again
    /// while the watch is not complete.
    scan_at: Option<Instant>,
    /// That it is not complete was told.
    told: bool,
}

impl VaultSource {
    pub fn new(w: Watcher) -> VaultSource {
        VaultSource {
            w,
            ino: None,
            paths: HashMap::new(),
            mounts: None,
            ways: Vec::new(),
            gone: HashMap::new(),
            scan_at: Some(Instant::now()),
            told: false,
        }
    }

    /// Everything is looked at then, or earlier when that is due already.
    fn look_by(&mut self, at: Instant) {
        self.scan_at = Some(self.scan_at.map_or(at, |due| due.min(at)));
    }

    /// Watches the folders above a vault: first the watches, then another look at the way, until it stayed as it was. What changes
    /// after that, the kernel tells.
    fn watch_above(&mut self, root: &str, now: Instant) -> Way {
        let all = above(root);
        let mut found = way(root);
        for _ in 0..10 {
            let there = found.len().min(all.len());
            let mut seen = false; // (what comes in the last one)
            for (n, dir) in all[..there].iter().enumerate() {
                let names = n + 1 == there || all[n + 1].is_symlink();
                let set = self.ino.as_ref().map(|ino| ino.add(&dir.to_string_lossy(), mask_above(names)));
                seen = matches!(set, Some(Ok(_)));
                if let Some(Err(e)) = set {
                    self.w.miss(e);
                }
            }
            let again = way(root);
            if again != found {
                found = again;
                continue;
            }
            // a folder that may not be watched, or a link that leads nowhere yet: the kernel does not say when the vault is there
            let link = all.get(there).is_some_and(|next| next.is_symlink());
            if found.len() <= all.len() && (!seen || link) {
                self.look_by(now + RESCAN);
            }
            return found;
        }
        self.look_by(now + SETTLE); // (it changes all the time)
        found
    }

    /// After a look: which vaults are missing, and which are there again.
    fn missing(&mut self, now: Instant, out: &mut Vec<Msg>) {
        let gone = std::mem::take(&mut self.w.gone);
        for (root, (_, still)) in &mut self.gone {
            if *still && !gone.iter().any(|g| g.root == *root) {
                *still = false;
                out.push(Msg::Log(format!("vault watch: {root} is there now, and its notes are checked")));
            }
        }
        // (one that could not be opened for want of something may be there: `complete` tells that)
        for Gone { root, why, .. } in gone.into_iter().filter(|g| !crate::state::used_up(&g.why)) {
            match self.gone.get(&root) {
                Some((_, true)) => continue,
                Some((told, _)) if now < *told + GONE_AGAIN => {
                    self.look_by(*told + GONE_AGAIN);
                    continue;
                }
                _ => drop(self.gone.insert(root.clone(), (now, true))),
            }
            let disk = match why.kind() {
                std::io::ErrorKind::NotFound => " (if it lies on a disk that is not plugged in or mounted, that is why)",
                _ => "",
            };
            out.push(Msg::Issue(Issue {
                code: CODE_GONE.into(),
                path: root,
                detail: format!("this vault's folder cannot be opened, so none of its notes is checked: {}{disk}", super::go_errno(&why)),
                remedy: "nothing, if it is meant to be away: it is looked at as soon as it is there. Else put it back as a folder (not a \
                         link) that heimdalld's user may read, or correct vault_dirs in /etc/heimdall/config.json"
                    .into(),
            }));
        }
    }

    /// After a look: whether everything is watched and was read, or is to be looked at again.
    fn complete(&mut self, now: Instant, out: &mut Vec<Msg>) {
        if let Some(e) = self.w.missed.take() {
            self.look_by(now + RESCAN); // (notes missed again and again never put it off)
            if !std::mem::replace(&mut self.told, true) {
                out.push(Msg::Issue(Issue {
                    code: CODE_INCOMPLETE.into(),
                    path: self.w.roots.join(", "),
                    detail: format!(
                        "not every folder and note can be watched and read ({}): all of them are looked at every 10 minutes until they can",
                        super::go_errno(&e)
                    ),
                    remedy: "fewer folders in vault_dirs, or more inotify watches (sysctl fs.inotify.max_user_watches)".into(),
                }));
            }
        } else if self.scan_at.is_none() && std::mem::take(&mut self.told) {
            out.push(Msg::Log("vault watch: every folder is watched again".into()));
        }
    }
}

impl Source for VaultSource {
    fn name(&self) -> &'static str {
        "vault"
    }
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.ino.as_ref().map(Inotify::fd)
    }
    fn mounts(&self) -> Option<BorrowedFd<'_>> {
        self.mounts.as_ref().map(|f| f.as_fd())
    }
    fn due(&self) -> Option<Instant> {
        self.scan_at
    }
    fn run(&mut self, now: Instant, out: &mut Vec<Msg>) {
        self.scan_at = None;
        if self.mounts.is_none() {
            self.mounts = crate::safefs::open_plain("/proc/self/mountinfo").map_err(|e| self.w.miss(e)).ok();
        }
        // the watches are all set anew (the old ones go first, as there is a limit): none stays on a folder that was renamed
        self.ino = None;
        self.paths.clear();
        match Inotify::new() {
            Ok(i) => self.ino = Some(i),
            Err(e) => {
                out.push(Msg::Log(format!("vault watch: {}", super::go_errno(&e))));
                self.w.miss(e);
            }
        }
        self.ways = self.w.roots.clone().iter().map(|root| self.watch_above(root, now)).collect();
        let (ino, paths) = (self.ino.as_ref(), &mut self.paths);
        let events = self.w.look(&mut |dir| watch(ino, paths, dir));
        out.extend(events.into_iter().map(Msg::Event));
        self.missing(now, out);
        self.complete(now, out);
    }
    fn ready(&mut self, now: Instant, out: &mut Vec<Msg>) {
        let Ok(evs) = self.ino.as_ref().map_or(Ok(Vec::new()), Inotify::read) else {
            (self.ino, self.scan_at) = (None, Some(now));
            return;
        };
        // (a vault's folder, or one above it, that is gone: what lies there now can have its number)
        let lost =
            |ev: &inotify::Ev| ev.mask & inotify::IN_IGNORED != 0 && self.paths.get(&ev.wd).is_none_or(|dir| self.w.roots.contains(dir));
        let moved = || !self.w.roots.iter().map(|root| way(root)).eq(self.ways.iter().cloned());
        // (the way is looked at each time: that something was mounted comes without an event, and only once)
        if evs.iter().any(lost) || moved() {
            self.look_by(now + SETTLE);
        }
        for ev in evs {
            if ev.mask & inotify::IN_Q_OVERFLOW != 0 {
                self.scan_at = Some(now); // (the kernel had no room for more: look at everything)
            }
            let Some(dir) = self.paths.get(&ev.wd).cloned() else { continue };
            if ev.name.is_empty() {
                continue;
            }
            let p = format!("{dir}/{}", ev.name);
            let Some(root) = self.w.root_of(&p) else { continue };
            if ev.mask & inotify::IN_ISDIR != 0 {
                if ev.mask & (inotify::IN_CREATE | inotify::IN_MOVED_TO) != 0 && !skip_dir(&ev.name) {
                    // a new folder: watch it, and check notes moved in with it
                    let mut events = Vec::new();
                    let (ino, paths) = (self.ino.as_ref(), &mut self.paths);
                    self.w.walk(&p, &p, true, &mut 0, &mut events, &mut |dir| watch(ino, paths, dir));
                    for mut e in events {
                        let path = e.f("path").to_owned();
                        e.fields.insert("vault".into(), root.clone());
                        e.fields.insert("note".into(), path.strip_prefix(&format!("{root}/")).unwrap_or(&path).to_owned());
                        out.push(Msg::Event(e));
                    }
                }
                continue;
            }
            if !is_note(&ev.name) || ev.mask & (inotify::IN_CLOSE_WRITE | inotify::IN_MOVED_TO) == 0 {
                continue;
            }
            if let Some(e) = self.w.check(&root, &p) {
                out.push(Msg::Event(e));
            }
        }
        self.complete(now, out);
    }
    fn taken(&mut self) {
        self.w.save();
    }
}
