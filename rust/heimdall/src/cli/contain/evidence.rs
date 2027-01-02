//! The evidence of a containment (Go: internal/contain/evidence.go): the same files, collected while Sarina is stopped (HEI-119).
//!
//! It looks at what ordinary accounts control: the memory of their processes, their folders, the files in them. Any of these can
//! keep whoever looks waiting for ever, so all of it is done apart (`cli/apart.rs`), each thing on a thread of its own, and what
//! has not answered in time is left out and named in notes.json. What only Sarina's running processes can show comes first, and
//! the containment waits for that alone, a few seconds at most: once for her services, for which nobody else's process is looked
//! at, and, when these are stopped, once for what else runs under her name.
//!
//! Accounts can also multiply it: processes, files, sockets, as many as they like, of any size. So whatever grows with them has a
//! limit here, small files come before large ones, a file too large to be kept is only named, and what belongs to Sarina and the
//! owner neither waits for the others nor shares their part (`Whose`).
//!
//! A suspicious file goes into quarantine first, which is quick and what protects; ClamAV looks at the copies after that, all of
//! them at once, with the time that is left. From the moment she is stopped until all of it is done notes.json begins with "not
//! finished" and names the files still to be held.

use super::hers::{gone, look, look_again, look_at_services, numbers, Accounts, Handle, Named, Service, Whose};
use super::steps::{exit_text, list, models_loaded, short, LAST_LOOK};
use crate::cli::apart::{self, Apart, Asked, Next, Say};
use crate::cli::immunity::store::{self, unscanned, Fate, Holding, Store, Temp, MAX_SIZE};
use crate::gojson;
use crate::gotime::Time;
use crate::safefs::{hash, open_file};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

const EVIDENCE_DIR: &str = "/var/lib/heimdall-evidence";
const MAX_COPY: usize = 4 << 20;
const MAX_TOTAL: usize = 256 << 20;
/// What strangers' files may take of it, and what their processes may take of processes.json; and what all the others' processes
/// may.
const MAX_STRANGERS: usize = 64 << 20;
const MAX_STRANGERS_LINES: usize = 16 << 20;
const MAX_LINES: usize = 64 << 20;
/// The longest command line of a stranger's process, and of any other.
const LINE_STRANGERS: u64 = 4 << 10;
const LINE: u64 = 64 << 10;

/// Of how many processes the memory map, environment and open files are saved: hers, and those that only carry her name.
const MOST_HERS: usize = 256;
const MOST_LIKE_HER: usize = 32;
/// How many of the programs they run are kept open, hers and the strangers'. The systems give a program 1024 descriptors as long
/// as it does not ask for more, and stopping her needs some too.
const MOST_OPEN: [usize; 2] = [128, 32];
/// How many things of one kind notes.json names; of the rest it says the number.
const MOST_NAMED: usize = 200;
/// How many notes the journal gets when there is no notes.json.
const MOST_LOGGED: usize = 20;

/// How long Sarina's services go on running for the evidence, at the very most (from the beginning of the containment), and after them
/// what else runs under her name; the collection itself stops waiting a second before.
const LIVE_WAIT: Duration = Duration::from_secs(5);
const LIVE: Duration = Duration::from_secs(4);
/// How much of that is for `ss` alone: it goes through everybody's processes, and whoever starts them fast leads it on. What the
/// kernel lists of her own connections is saved with each of her processes.
const LIVE_SS: Duration = Duration::from_secs(1);
const SS: &str = "connections.txt";
/// How long the rest is waited for (the journal, sessions, behaviour files).
const REST: Duration = Duration::from_secs(60);
/// How long the disk may take for notes.json while the work goes on: something of hers may still run, and the check waits.
const NOTES: Duration = Duration::from_secs(1);
/// How long one suspicious file may take to get into quarantine; one that takes longer has its turn again after the others.
const HOLD_SOON: Duration = Duration::from_secs(10);
const HOLD_WAIT: Duration = Duration::from_secs(2 * 60);

/// One containment's evidence, as the containment sees it: collected apart, then the suspicious files held one by one, each
/// apart too, then asked of ClamAV.
pub struct Evidence {
    reason: String,
    dir: String,
    doing: Doing,
    /// How often the collection said that what it is about need not run any longer.
    live: u8,
    /// Everything that carries her name has been looked at.
    looked: bool,
    /// The collection found nothing of hers that ran; and whether a stop did.
    nobody: bool,
    stopped: bool,
    programs: Programs,
    suspects: Vec<Suspect>,
    held: Vec<Held>,
    notes: Vec<String>,
    left_out: usize,
    /// The files of the evidence that could not be written, and why.
    unwritten: Vec<(String, String)>,
    log: fn(&str),
}

/// A program outside /usr that Sarina's processes ran (opened before she is stopped: /proc shows nothing of it after), or a
/// behaviour file that is not as approved.
struct Suspect {
    path: String,
    file: Option<std::fs::File>,
    /// What comes first: the files that decide how the owner's agent behaves, then her programs; then the same of strangers, who
    /// can have as many as they like, as large and as slow as they like.
    rank: u8,
    size: u64,
    /// It did not get into quarantine at once.
    again: bool,
    /// The account that ran it under her name, when that is not hers.
    stranger: Option<u32>,
}

impl Suspect {
    fn turn(&self) -> (u8, bool, u8, u64) {
        (self.rank / 2, self.again, self.rank, self.size)
    }
}

/// A suspicious file whose copy is in the store.
struct Held {
    path: String,
    sha: String,
    fate: Fate,
    left: Option<String>,
}

impl Held {
    /// For a note; `sha` and what else is known of it follow the path.
    fn told(&self, more: &str) -> String {
        let (path, sha, left) = (&self.path, &self.sha, self.left.as_ref());
        match self.fate {
            Fate::Stays => format!("kept, but not moved: {path}{more} {sha}: {}", left.map_or("", |l| l)),
            Fate::Gone => format!("kept, the file itself was gone already: {path}{more} {sha}"),
            Fate::Moved => format!("held: {path}{more} {sha}{}", left.map(|l| format!("; {l}")).unwrap_or_default()),
        }
    }
}

enum Doing {
    Collecting(Apart),
    /// The collection is over, or never began.
    Collected,
    /// The file, and until when.
    Holding(Holding, Suspect, Instant),
    /// ClamAV looks at what is held.
    Scanning(Asked, #[allow(dead_code, reason = "it is there until ClamAV has answered")] Result<Temp, String>),
    Nothing,
}

enum Step {
    More,
    Done,
    TimeUp,
}

/// The programs that processes with her name run, each once.
#[derive(Default)]
struct Programs {
    /// Whether one of hers ran it.
    seen: BTreeMap<(u32, u32, u64), bool>,
    /// The paths of those that were opened, and whether for a stranger's process.
    paths: BTreeSet<(bool, String)>,
    /// Hers and the strangers': how many were opened, the notes on those that were not, and of how many more there is none.
    parts: [(usize, Vec<String>, usize); 2],
}

impl Programs {
    /// Takes the program of a process as soon as that is found, open, to the `suspects`: /proc shows nothing of it once the process
    /// has ended.
    fn take(&mut self, n: &Named, handle: &Handle, suspects: &mut Vec<Suspect>) {
        let at = format!("{}/exe", n.at);
        let path = match std::fs::read_link(&at) {
            Ok(shown) => crate::gotext::lossy(shown.as_os_str().as_encoded_bytes()),
            // it lies deeper than a path can tell: it can be opened all the same, and its copy kept
            Err(e) if e.raw_os_error() == Some(libc::ENAMETOOLONG) => at.clone(),
            Err(_) => return,
        };
        // (O_PATH: opened without asking the file system it is on)
        let open = || -> std::io::Result<_> {
            #[expect(clippy::disallowed_methods, reason = "O_PATH opens nothing")]
            let f = std::fs::File::options().read(true).custom_flags(libc::O_PATH).open(&at)?;
            Ok((crate::safefs::known(&f)?, f))
        };
        let theirs = n.stranger.is_some();
        let part = theirs as usize;
        let of_it = format!("not held: {path}: ");
        let why = if self.parts[part].0 == MOST_OPEN[part] {
            format!("one containment looks at {} programs{}", MOST_OPEN[part], [" of hers", " of other accounts"][part])
        } else {
            match open() {
                Ok(_) if handle.ended() => "its process ended too soon".into(),
                Ok(((which, size), f)) => {
                    let before = self.seen.get(&which).copied();
                    if before == Some(true) || before.is_some() && theirs {
                        return;
                    }
                    self.seen.insert(which, !theirs);
                    // it is hers as soon as one of hers runs it, though a stranger ran it first
                    let same = |f: &std::fs::File| crate::safefs::known(f).is_ok_and(|(other, _)| other == which);
                    let is_it = |s: &Suspect| s.stranger.is_some() && s.file.as_ref().is_some_and(same);
                    if let Some(i) = before.and_then(|_| suspects.iter().position(is_it)) {
                        suspects.remove(i);
                        self.parts[1].0 -= 1;
                    }
                    // what the packages installed stays; another folder can be at /usr for its process
                    if !(path.starts_with("/usr/") && crate::safefs::place(&path, &f).is_ok()) {
                        // (another process that ran it had ended too soon, or was a stranger's and there were too many)
                        self.parts[part..].iter_mut().for_each(|(_, notes, _)| notes.retain(|l| !l.starts_with(&of_it)));
                        self.parts[part].0 += 1;
                        self.paths.insert((theirs, path.clone()));
                        suspects.push(Suspect { path, file: Some(f), rank: [1, 3][part], size, again: false, stranger: n.stranger });
                    }
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "its process ended too soon".into(),
                Err(e) => crate::goerr::text(&e),
            }
        };
        let opened = [false, true][..=part].iter().any(|&theirs| self.paths.contains(&(theirs, path.clone())));
        let (_, notes, more) = &mut self.parts[part];
        if path.starts_with("/usr/") || opened || notes.iter().any(|l| l.starts_with(&of_it)) {
            return;
        }
        if notes.len() == MOST_NAMED {
            *more += 1;
        } else {
            notes.push(of_it + &why);
        }
    }

    /// The notes on those that were not opened, hers first.
    fn notes(&self) -> Vec<String> {
        let some = |(_, notes, more): &(usize, Vec<String>, usize)| {
            let more = (*more > 0).then(|| format!("not held: the programs of {more} more processes"));
            notes.iter().cloned().chain(more).collect::<Vec<_>>()
        };
        self.parts.iter().flat_map(some).collect()
    }
}

/// The one whose turn it is.
fn next(suspects: &mut Vec<Suspect>) -> Option<Suspect> {
    let n = (0..suspects.len()).min_by_key(|&n| suspects[n].turn())?;
    Some(suspects.remove(n))
}

/// The notes on suspicious files whose turn did not come.
fn no_time_for(mut rest: Vec<Suspect>) -> Vec<String> {
    rest.sort_by_key(Suspect::turn);
    let mut notes: Vec<String> =
        rest.iter().take(MOST_NAMED).map(|s| format!("not held: {}: there was no time left for it", s.path)).collect();
    if rest.len() > MOST_NAMED {
        notes.push(format!("not held: {} more files, there was no time left for them", rest.len() - MOST_NAMED));
    }
    notes
}

impl Evidence {
    /// Starts collecting, and comes back once Sarina's services need not run for it any longer. `begun`: when the containment did.
    pub fn start(reason: &str, sessions: Option<String>, accounts: &Accounts, log: fn(&str), begun: Instant) -> Evidence {
        let until = begun + LIVE_WAIT;
        let work = Apart::start(|say| collect(reason, sessions, accounts, say, begun));
        let mut e = Evidence {
            reason: reason.into(),
            dir: String::new(),
            doing: Doing::Collected,
            live: 0,
            looked: false,
            nobody: false,
            stopped: false,
            programs: Programs::default(),
            suspects: Vec::new(),
            held: Vec::new(),
            notes: Vec::new(),
            left_out: 0,
            unwritten: Vec::new(),
            log,
        };
        let look = look_at_services(Some(until), &mut |n, handle| e.take(n, &handle));
        if let Some(why) = look.trouble {
            e.left_out += 1;
            e.notes.push(format!("not every program of hers could be opened: {why}"));
        }
        match work {
            Ok(work) => e.doing = Doing::Collecting(work),
            Err(err) => log(&format!("evidence could not be saved: {}", crate::goerr::text(&err))),
        }
        e.wait_live(1, until - LAST_LOOK);
        e
    }

    /// The same for what else runs under her name, once her services are stopped: this looks at everybody's processes.
    pub fn of_the_others(&mut self, accounts: &Accounts) {
        if std::mem::replace(&mut self.looked, true) {
            return;
        }
        let until = Instant::now() + LIVE_WAIT;
        look(accounts, &mut |n, handle| self.take(n, &handle));
        self.wait_live(2, until);
        let _ = self.keep_notes();
    }

    /// A last look into one of her services, for what was started after the first one.
    pub fn look_again(&mut self, service: &Service, until: Instant) {
        if let Some(why) = look_again(service, until, &mut |n, handle| self.take(n, &handle)) {
            self.notes.push(format!("what was started after the first look may not be held: {why}"));
        }
    }

    /// Takes the program of a process that carries her name, before that is stopped.
    pub fn take(&mut self, n: &Named, handle: &Handle) {
        self.programs.take(n, handle, &mut self.suspects);
    }

    /// Something was stopped, `hers` or only named like her. If the evidence was complete already, its notes say so too.
    pub fn stopped(&mut self, hers: bool) {
        self.stopped |= hers;
        if matches!(self.doing, Doing::Nothing) {
            let _ = self.keep_notes();
        }
    }

    /// Names what was found so late that nothing can be held any more.
    pub fn name_the_rest(&mut self) {
        let rest = no_time_for(std::mem::take(&mut self.suspects));
        if rest.is_empty() {
            return;
        }
        self.notes.extend_from_slice(&rest);
        if self.keep_notes().is_err() {
            rest.iter().take(MOST_LOGGED).for_each(|n| (self.log)(n));
        }
    }

    fn wait_live(&mut self, live: u8, until: Instant) {
        while self.live < live && matches!(self.doing, Doing::Collecting(_)) && !matches!(self.step(until), Step::TimeUp) {}
    }

    /// Goes on until everything is saved or `until`; whether it is.
    pub fn finish(&mut self, until: Instant) -> bool {
        loop {
            match self.step(until) {
                Step::Done => return true,
                Step::TimeUp => return false,
                Step::More => {}
            }
        }
    }

    /// Goes on for `limit` at most, then leaves the rest and names it.
    pub fn finish_within(&mut self, limit: Duration) {
        if !self.is_done() {
            (self.log)(&format!("still working on the evidence, for {} minutes at most", limit.as_secs() / 60));
        }
        if self.finish(Instant::now() + limit) {
            return;
        }
        let rest = std::mem::take(&mut self.suspects);
        let doing = match std::mem::replace(&mut self.doing, Doing::Nothing) {
            Doing::Holding(_, one, _) => format!("{} was being held", one.path),
            Doing::Collecting(_) => "the collection was still at work".into(),
            // nothing is missing but ClamAV's word, and `complete` asks for that
            Doing::Scanning(..) if rest.is_empty() => return self.complete(""),
            _ => "not every file was held".into(),
        };
        self.notes.insert(0, format!("not finished: {doing}"));
        self.notes.extend(no_time_for(rest));
        self.tell_held();
        if self.dir.is_empty() {
            return (self.log)("evidence could not be saved: no answer in time");
        }
        self.end("is not finished (its notes.json says what is missing)", "");
    }

    fn is_done(&self) -> bool {
        matches!(self.doing, Doing::Nothing) && self.suspects.is_empty()
    }

    /// Waits for one thing.
    fn step(&mut self, until: Instant) -> Step {
        if self.is_done() {
            return Step::Done;
        }
        match &mut self.doing {
            // (`Nothing`: it was complete, and a stop found more)
            Doing::Collected | Doing::Nothing => {
                self.doing = Doing::Collected;
                self.hold_next();
                Step::More
            }
            Doing::Collecting(work) => {
                let said = match work.next(until) {
                    Next::TimeUp => return Step::TimeUp,
                    Next::Said(m) => m,
                    Next::Ended if self.dir.is_empty() => "failed the collection ended before it was done".into(),
                    Next::Ended => {
                        self.unwritten.push(("the rest of the collection".into(), "it ended before it was done".into()));
                        "end".into()
                    }
                };
                match said.split_once(' ').unwrap_or((&said, "")) {
                    ("folder", dir) => self.dir = dir.into(),
                    ("live", _) => self.live += 1,
                    ("nobody", _) => self.nobody = true,
                    ("note", text) => self.notes.push(text.into()),
                    ("unwritten", what) => {
                        let (why, name) = what.split_once('\n').unwrap_or(("", what));
                        self.unwritten.push((name.into(), why.into()));
                    }
                    ("missing", text) => {
                        self.left_out += 1;
                        self.notes.push(text.into());
                    }
                    ("more", n) => {
                        self.left_out += n.parse::<usize>().unwrap_or(1);
                        self.notes.push(format!("{n} more things: no answer"));
                    }
                    (whose @ ("suspect" | "strangers-suspect"), file) => {
                        let (size, path) = file.split_once(' ').unwrap_or(("0", file));
                        let (rank, size) = (if whose == "suspect" { 0 } else { 2 }, size.parse().unwrap_or(0));
                        self.suspects.push(Suspect { path: path.into(), file: None, rank, size, again: false, stranger: None });
                    }
                    ("failed", why) => {
                        (self.log)(&format!("evidence could not be saved: {why}"));
                        self.doing = Doing::Collected;
                    }
                    _ => {
                        self.doing = Doing::Collected;
                        let _ = self.keep_notes();
                    }
                }
                Step::More
            }
            Doing::Holding(work, _, give_up) => {
                let answer = work.answer(until.min(*give_up));
                if answer.is_none() && Instant::now() < *give_up {
                    return Step::TimeUp;
                }
                let Doing::Holding(_, one, _) = std::mem::replace(&mut self.doing, Doing::Collected) else { unreachable!() };
                self.answered(one, answer);
                let _ = self.keep_notes();
                Step::More
            }
            Doing::Scanning(work, _) => {
                let Some(answer) = work.answer(until) else { return Step::TimeUp };
                self.complete(&answer.err().unwrap_or_default());
                Step::More
            }
        }
    }

    /// What became of one suspicious file.
    fn answered(&mut self, one: Suspect, answer: Option<Result<String, String>>) {
        match answer {
            None if !one.again => self.suspects.push(Suspect { again: true, ..one }),
            None => {
                self.left_out += 1;
                self.notes.push(format!("not held: {}: no answer within {} minutes", one.path, HOLD_WAIT.as_secs() / 60));
            }
            Some(Err(e)) => self.notes.push(format!("not held: {e}")),
            Some(Ok(told)) => {
                let mut told = told.splitn(3, ' ');
                let mut next = || told.next().unwrap_or_default().to_string();
                let (sha, fate, left) = (next(), next(), next());
                let fate = match fate.as_str() {
                    "moved" => Fate::Moved,
                    "gone" => Fate::Gone,
                    _ => Fate::Stays,
                };
                // (a stranger had run it first)
                self.held.retain(|h| h.path != one.path || h.fate != Fate::Stays);
                self.held.push(Held { path: one.path, sha, fate, left: Some(left).filter(|l| !l.is_empty()) });
            }
        }
    }

    /// The first half of Go's `holdSuspects`, one: a suspicious file into immunity's store. After the last, ClamAV is asked.
    fn hold_next(&mut self) {
        let Some(one) = next(&mut self.suspects) else { return self.scan() };
        let reason = format!("found during a containment: {}", self.reason);
        let hold = || {
            let kept = Store::default_store().quarantine(one.file.as_ref(), &one.path, &reason, "containment", one.stranger)?;
            let fate = match kept.fate {
                Fate::Moved => "moved",
                Fate::Gone => "gone",
                Fate::Stays => "stays",
            };
            Ok(format!("{} {fate} {}", store::s(&kept.entry, "sha256"), kept.left.unwrap_or_default()))
        };
        match Holding::start(&Store::default_store(), hold) {
            Ok(work) => self.doing = Doing::Holding(work, one, Instant::now()),
            Err(e) => self.notes.push(format!("not held: {}: {e}", one.path)),
        }
        if let Doing::Holding(_, one, give_up) = &mut self.doing {
            *give_up += if one.again { HOLD_WAIT } else { HOLD_SOON };
        }
    }

    /// Asks ClamAV about what is held, all at once: loading its signatures is what takes long.
    fn scan(&mut self) {
        let es = Store::default_store().load().ok().flatten().unwrap_or_default();
        let (mut shas, mut seen): (Vec<String>, BTreeSet<&String>) = (Vec::new(), BTreeSet::new());
        for h in &self.held {
            if seen.insert(&h.sha) && Store::find(&es, &h.sha).is_some_and(|n| unscanned(&es[n])) {
                shas.push(h.sha.clone()); // (in the order they were held: what protects the owner first)
            }
        }
        if shas.is_empty() {
            return self.complete("");
        }
        let tmp = Temp::new();
        match Asked::start(|| Store::default_store().judge(&shas, &tmp).map(|()| String::new())) {
            Ok(work) => self.doing = Doing::Scanning(work, tmp),
            Err(e) => self.complete(&e),
        }
    }

    /// The evidence is complete; `trouble`: why ClamAV gave no answer.
    fn complete(&mut self, trouble: &str) {
        self.doing = Doing::Nothing;
        if !trouble.is_empty() {
            self.notes.push(format!("ClamAV gave no answer about every file: {trouble}"));
        }
        if !self.suspects.is_empty() {
            return; // a stop found more meanwhile
        }
        let unscanned = self.tell_held();
        if self.dir.is_empty() {
            // no folder for the notes: the journal has them
            return self.told().iter().take(MOST_LOGGED).for_each(|n| (self.log)(n));
        }
        let mut more = match self.left_out + self.programs.notes().len() {
            0 => String::new(),
            1 => "; one thing did not answer in time (notes.json names it)".into(),
            n => format!("; {n} things did not answer in time (notes.json names them)"),
        };
        if unscanned > 0 {
            more += &format!("; ClamAV gave no answer about {unscanned} held files, their analysis asks it");
        }
        self.end("", &more);
    }

    /// The last word: the evidence is saved only when every file of it is written. `state`: what else there is to say against that.
    fn end(&mut self, state: &str, more: &str) {
        let dir = self.dir.clone();
        self.unwritten.retain(|(name, _)| name != "notes.json");
        if let Err(why) = self.write_notes() {
            self.unwritten.push(("notes.json".into(), why));
            // (so the journal has them)
            self.told().iter().take(MOST_LOGGED).for_each(|n| (self.log)(n));
        }
        let names: Vec<String> = self.unwritten.iter().map(|(name, _)| short(name)).collect();
        match (self.unwritten.first(), state) {
            (None, "") => (self.log)(&format!("evidence saved in {dir}{more}")),
            (None, _) => (self.log)(&format!("the evidence in {dir} {state}{more}")),
            (Some((_, why)), _) => {
                let state = if state.is_empty() { "is not whole".into() } else { state.to_string() };
                (self.log)(&format!("the evidence in {dir} {state}: {} could not be written: {why}{more}", list(&names)));
            }
        }
    }

    /// The other half of Go's `holdSuspects`: a note for each file that is held, and its analysis queued. About how many of them
    /// ClamAV gave no answer.
    fn tell_held(&mut self) -> usize {
        Store::default_store().settle();
        let es = Store::default_store().load().ok().flatten().unwrap_or_default();
        let mut missed = 0;
        for h in std::mem::take(&mut self.held) {
            let (path, sha) = (&h.path, &h.sha);
            let Some(e) = Store::find(&es, sha).map(|n| &es[n]) else {
                self.notes.push(format!("held: {path} {sha}, but the store's index cannot be read"));
                continue;
            };
            let (kind, status) = (store::s(e, "kind"), store::s(e, "status"));
            let mut note = h.told(&format!(" ({kind}, {status})"));
            if unscanned(e) {
                missed += 1;
                note += "; ClamAV hasn't checked it yet, and will when it's analyzed";
            }
            if status == store::HELD || status == store::SUSPECT {
                if let Err(e) = crate::immunity::queue(crate::immunity::REQUEST_DIR, "analyze", "analyze", sha) {
                    note += &format!("; its analysis could not be asked for: {e}");
                }
            }
            self.notes.push(note);
        }
        missed
    }

    /// Writes the notes as they are now, should this be killed meanwhile. A busy disk is not waited for: the check comes in time,
    /// and what could not be written is said at the end.
    fn keep_notes(&self) -> Result<String, String> {
        apart::soon(NOTES, || self.write_notes().map(|()| String::new()))
    }

    /// Everything there is to say by now.
    fn told(&self) -> Vec<String> {
        let mut notes = self.notes.clone();
        notes.extend(self.programs.notes());
        notes.extend((self.nobody && !self.stopped).then(|| "nothing of Sarina's was running".into()));
        notes.extend(self.unwritten.iter().map(|(name, why)| format!("not written: {name}: {why}")));
        notes
    }

    /// notes.json; as long as there is something to do with what is held already, and what is still to be: should this be killed,
    /// the owner has the list.
    fn write_notes(&self) -> Result<(), String> {
        if self.dir.is_empty() {
            return Err("there is no folder for it".into());
        }
        let mut notes = self.told();
        if !self.is_done() {
            notes.insert(0, "not finished: Heimdall was still working on this evidence when this was written".into());
            notes.extend(self.held.iter().map(|h| h.told("")));
            let mut rest: Vec<&Suspect> = self.suspects.iter().collect();
            rest.sort_by_key(|s| s.turn());
            notes.extend(rest.iter().take(MOST_NAMED).map(|s| format!("to be held: {}", s.path)));
            if rest.len() > MOST_NAMED {
                notes.push(format!("to be held: {} more files", rest.len() - MOST_NAMED));
            }
        }
        let notes: Vec<String> = notes.iter().map(|n| crate::gotext::escaped(n)).collect();
        put(&self.dir, "notes.json", strs_json(&notes, notes.is_empty()).as_bytes()).map_err(|e| crate::goerr::text(&e))
    }
}

/// Where a file of the evidence is written first. The containment and its collection write at the same time.
fn part_of(dir: &str) -> String {
    format!("{dir}/.part-{}", std::process::id())
}

/// Writes one file of the evidence: whole, or what was there stays as it was.
fn put(dir: &str, name: &str, b: &[u8]) -> std::io::Result<()> {
    let (to, part) = (crate::gopath::join(&[dir, name]), part_of(dir));
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(crate::gopath::dir(&to))?;
    #[expect(clippy::disallowed_methods, reason = "in the evidence's folder, which is root's")]
    let new = std::fs::File::options().write(true).create(true).truncate(true).mode(0o600).open(&part);
    let written = new.and_then(|mut f| f.write_all(b)).and_then(|()| std::fs::rename(&part, &to));
    if written.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    written
}

/// What a job brings.
enum Part {
    /// A process's command line, and the SHA-256 of the program it runs.
    Cmdline(i32, String),
    Program(i32, String),
    /// A file for the folder.
    File(String, Vec<u8>),
    /// The copy of a file that was found, by its path.
    Copy(String, Vec<u8>),
    /// A file to be held, and its size.
    Suspect(String, u64),
    Note(String),
    /// A process of which nothing was left to look at.
    Gone(String),
    More(Whose, u64, String, Job),
}
type Job = Box<dyn FnOnce() -> Vec<Part> + Send>;
/// A job's number, whose it was, and what it brings.
type Answer = (usize, Whose, Vec<Part>);

/// How many jobs of one account run at a time: of hers and the system's, of one account's, of all strangers' together. Each can
/// hang, and holds up only those after it in its own line.
fn at_a_time(whose: Whose) -> usize {
    match whose {
        Whose::Hers => 64,
        Whose::Account(_) | Whose::Stranger => 16,
    }
}

/// The jobs of one account: how many run, and those that wait for their turn, by how much they have to read and their numbers.
#[derive(Default)]
struct Line {
    running: usize,
    waiting: BTreeMap<(u64, usize), Job>,
}

/// The collection, in its own process.
struct Collection {
    dir: String,
    /// The size of each file written, and of the strangers' files all together.
    sizes: BTreeMap<String, usize>,
    strangers: usize,
    /// What the processes' own words take in processes.json, the strangers' and the others', and how many were left out.
    words: [usize; 2],
    cut: usize,
    notes: Vec<(usize, String)>,
    /// The files that could not be written, and why.
    unwritten: BTreeMap<String, String>,
    /// The processes of hers that had ended before they could be looked at.
    gone: BTreeSet<String>,
    index: BTreeMap<String, String>,
    procs: BTreeMap<i32, Proc>,
    /// Hers and those named like her: where /proc shows each, and whose it is.
    hers: BTreeMap<i32, (String, Whose)>,
    suspects: BTreeSet<(Whose, u64, String)>,
    /// The jobs by name (none is done twice), and those without an answer yet, by number.
    names: BTreeSet<String>,
    open: BTreeMap<usize, (Whose, String)>,
    lines: BTreeMap<Whose, Line>,
    answers: (Sender<Answer>, Receiver<Answer>),
}

impl Collection {
    fn new(dir: String) -> Collection {
        Collection {
            dir,
            sizes: BTreeMap::new(),
            strangers: 0,
            words: [0; 2],
            cut: 0,
            notes: Vec::new(),
            unwritten: BTreeMap::new(),
            gone: BTreeSet::new(),
            index: BTreeMap::new(),
            procs: BTreeMap::new(),
            hers: BTreeMap::new(),
            suspects: BTreeSet::new(),
            names: BTreeSet::new(),
            open: BTreeMap::new(),
            lines: BTreeMap::new(),
            answers: channel(),
        }
    }

    /// Does `job` on a thread of its own, when it is its turn.
    fn job(&mut self, whose: Whose, name: String, job: impl FnOnce() -> Vec<Part> + Send + 'static) {
        self.sized_job(whose, 0, name, job);
    }

    /// `job` with a file of `size`: those that wait for the same turn go by it, the smallest first.
    fn sized_job(&mut self, whose: Whose, size: u64, name: String, job: impl FnOnce() -> Vec<Part> + Send + 'static) {
        if !self.names.insert(name.clone()) {
            return;
        }
        let n = self.names.len();
        self.open.insert(n, (whose, name));
        self.lines.entry(whose).or_default().waiting.insert((size, n), Box::new(job));
        self.next_of(whose);
    }

    fn next_of(&mut self, whose: Whose) {
        let line = self.lines.entry(whose).or_default();
        while line.running < at_a_time(whose) {
            let Some(((_, n), job)) = line.waiting.pop_first() else { return };
            let to = self.answers.0.clone();
            let run = move || {
                let _ = to.send((n, whose, job()));
            };
            match std::thread::Builder::new().stack_size(512 << 10).spawn(run) {
                Ok(_) => line.running += 1,
                Err(e) => {
                    let (_, name) = self.open.remove(&n).unwrap_or((whose, String::new()));
                    self.notes.push((n, format!("{name}: {}", crate::goerr::text(&e))));
                }
            }
        }
    }

    /// A command's output for the folder, the first 4 MiB of it.
    fn command(&mut self, name: &'static str, args: &'static [&'static str]) {
        self.job(Whose::Hers, name.into(), move || match output(args) {
            Err(e) => vec![Part::Note(format!("{name}: {e}"))],
            Ok((out, status)) => {
                if out.is_empty() {
                    if let Some(s) = status.filter(|s| !s.success()) {
                        return vec![Part::Note(format!("{name}: {}", exit_text(&s)))];
                    }
                }
                let cut = status.is_none().then(|| Part::Note(format!("{name}: longer than 4 MiB: only the first 4 MiB kept")));
                [Part::File(name.into(), out)].into_iter().chain(cut).collect()
            }
        });
    }

    /// Takes the answers, until all are in or `until`.
    fn take(&mut self, until: Instant) {
        self.take_live(until, until);
    }

    /// The same, but when only that of `ss` is missing, until `for_ss`.
    fn take_live(&mut self, until: Instant, for_ss: Instant) {
        while !self.open.is_empty() {
            let until = if self.open.values().all(|(_, name)| name == SS) { until.min(for_ss) } else { until };
            let Ok((n, whose, parts)) = self.answers.1.recv_timeout(until.saturating_duration_since(Instant::now())) else { return };
            self.open.remove(&n);
            if let Some(line) = self.lines.get_mut(&whose) {
                line.running -= 1;
            }
            self.next_of(whose);
            for part in parts {
                match part {
                    Part::Cmdline(pid, line) => {
                        let line = self.words(whose, line);
                        if let Some(p) = self.procs.get_mut(&pid) {
                            p.cmdline = line;
                        }
                    }
                    Part::Program(pid, hash) => drop(self.procs.get_mut(&pid).map(|p| p.hash = hash)),
                    Part::File(name, b) => self.write(n, &name, &b),
                    Part::Copy(path, mut b) => {
                        let mut sum = store::hex_sha(&b);
                        if b.len() > MAX_COPY {
                            sum.push_str(" (larger than 4 MiB: only the first 4 MiB kept)");
                            b.truncate(MAX_COPY);
                        }
                        if whose == Whose::Stranger {
                            if self.strangers + b.len() > MAX_STRANGERS {
                                self.notes.push((n, format!("{path}: skipped (other accounts' files took {} MiB)", MAX_STRANGERS >> 20)));
                                continue;
                            }
                            self.strangers += b.len();
                        }
                        self.write(n, &crate::gopath::join(&["files", path.trim_start_matches('/')]), &b);
                        self.index.insert(path, sum);
                    }
                    Part::Suspect(path, size) => drop(self.suspects.insert((whose, size, path))),
                    Part::Note(text) => self.notes.push((n, text)),
                    Part::Gone(name) => drop(self.gone.insert(name)),
                    Part::More(whose, size, name, job) => self.sized_job(whose, size, name, job),
                }
            }
        }
    }

    /// What a process says of itself, for processes.json, as long as there is room for it.
    fn words(&mut self, whose: Whose, text: String) -> String {
        let (used, most) = match whose {
            Whose::Stranger => (&mut self.words[0], MAX_STRANGERS_LINES),
            _ => (&mut self.words[1], MAX_LINES),
        };
        let mut json = String::new();
        gojson::write_str(&mut json, &text);
        if *used + json.len() > most {
            self.cut += 1;
            return String::new();
        }
        *used += json.len();
        text
    }

    fn write_processes(&mut self) {
        let (all, hers): (Vec<&Proc>, Vec<&Proc>) =
            (self.procs.values().collect(), self.hers.keys().filter_map(|pid| self.procs.get(pid)).collect());
        let (all, hers) = (procs_json(&all), procs_json(&hers));
        self.write(0, "sarina-processes.json", hers.as_bytes());
        self.write(0, "processes.json", all.as_bytes());
    }

    fn write(&mut self, n: usize, name: &str, b: &[u8]) {
        let before = self.sizes.get(name).copied().unwrap_or(0);
        if self.sizes.values().sum::<usize>() - before + b.len() > MAX_TOTAL {
            self.notes.push((n, format!("{name}: skipped (the size cap was reached)")));
            return;
        }
        match put(&self.dir, name, b) {
            Ok(()) => drop((self.sizes.insert(name.into(), b.len()), self.unwritten.remove(name))),
            Err(e) => drop(self.unwritten.insert(name.into(), crate::goerr::text(&e))),
        }
    }

    /// The jobs for processes with her name, `most` of them; of the others only what /proc says at once.
    fn processes<'a>(&mut self, whose: Whose, most: usize, found: impl Iterator<Item = &'a Named>) {
        let mut more = 0;
        for (n, one) in found.filter(|one| !self.hers.contains_key(&one.pid)).collect::<Vec<_>>().into_iter().enumerate() {
            self.hers.insert(one.pid, (one.at.clone(), whose));
            match read_proc(one.pid, &one.at) {
                Some(p) => drop(self.procs.insert(one.pid, p)),
                None => drop(self.gone.insert(one.to_string())),
            }
            if n < most {
                her_process(self, whose, one);
            } else {
                more += 1;
            }
        }
        if more > 0 {
            let like = if whose == Whose::Hers { "of Sarina's" } else { "named like Sarina" };
            self.notes.push((0, format!("{more} more processes {like}: only in processes.json")));
        }
    }

    /// What only the processes of hers can show, asked of the computer.
    fn commands(&mut self) {
        self.command(SS, &["ss", "-tupanoe"]);
        self.command("graphics.txt", &["nvidia-smi", "--query-compute-apps=pid,process_name,used_memory", "--format=csv"]);
        self.job(Whose::Hers, "models-loaded.json".into(), || {
            let models = models_loaded();
            vec![Part::File("models-loaded.json".into(), strs_json(models.as_deref().unwrap_or(&[]), models.is_none()).into_bytes())]
        });
    }

    /// The job that reads a process's command line, for processes.json. `base`: where /proc shows it.
    fn cmdline(&mut self, whose: Whose, pid: i32, base: String) {
        let Some(comm) = self.procs.get(&pid).map(|p| p.comm.clone()) else { return };
        self.job(whose, format!("processes.json: the command line of {pid} ({comm})"), move || {
            let line = some_of(&format!("{base}/cmdline"), if whose == Whose::Stranger { LINE_STRANGERS } else { LINE });
            vec![Part::Cmdline(pid, crate::gotext::trim_space(&crate::gotext::lossy(&line).replace('\0', " ")).to_string())]
        });
    }

    /// The jobs without an answer that are about her.
    fn open_hers(&self) -> impl Iterator<Item = (usize, (Whose, String))> + '_ {
        self.open.iter().filter(|(_, (w, _))| *w == Whose::Hers).map(|(n, j)| (*n, j.clone()))
    }
}

/// A command's output and errors, 4 MiB at most, and how it ended (None: it was cut off there).
fn output(args: &[&str]) -> Result<(Vec<u8>, Option<std::process::ExitStatus>), String> {
    let missing = |_| format!("exec: \"{}\": executable file not found in $PATH", args[0]);
    let (from, to) = crate::cli::immunity::scan::pipe().map_err(|e| crate::goerr::text(&e))?;
    let mut cmd = std::process::Command::new(args[0]);
    let errors = to.try_clone().map_err(|e| crate::goerr::text(&e))?;
    let mut child = cmd.args(&args[1..]).stdin(std::process::Stdio::null()).stdout(to).stderr(errors).spawn().map_err(missing)?;
    drop(cmd); // (it has the pipe's other end)
    let mut out = Vec::new();
    let _ = from.take(MAX_COPY as u64 + 1).read_to_end(&mut out);
    if out.len() > MAX_COPY {
        let _ = child.kill();
        let _ = child.wait();
        out.truncate(MAX_COPY);
        return Ok((out, None));
    }
    child.wait().map(|s| (out, Some(s))).map_err(|e| crate::goerr::text(&e))
}

/// A file of /proc or such, `most` bytes of it at most.
#[expect(clippy::disallowed_methods, reason = "only the kernel's files; what comes from a process's memory is asked apart")]
fn some_of(path: &str, most: u64) -> Vec<u8> {
    let mut b = Vec::new();
    if let Ok(f) = std::fs::File::open(path) {
        let _ = f.take(most).read_to_end(&mut b);
    }
    b
}

/// The job that copies one file: the first 4 MiB, and a byte more to know that there is one.
fn copy(path: String) -> Vec<Part> {
    let mut b = Vec::new();
    match open_file(&path).and_then(|(f, _)| f.take(MAX_COPY as u64 + 1).read_to_end(&mut b)) {
        Ok(_) => vec![Part::Copy(path, b)],
        Err(e) => unread(&path, "not copied", &e),
    }
}

/// What is said of a file that cannot be opened or read. One that is not there any more has nothing to say.
fn unread(what: &str, so: &str, e: &std::io::Error) -> Vec<Part> {
    let gone = e.kind() == std::io::ErrorKind::NotFound;
    (!gone).then(|| Part::Note(format!("{what}: {so}: {}", crate::goerr::text(e)))).into_iter().collect()
}

/// The jobs for the newest sessions of a folder.
fn sessions_in(whose: Whose, dir: String) -> Vec<Part> {
    let Ok(rd) = std::fs::read_dir(&dir) else { return Vec::new() };
    let mut files: BTreeSet<(std::cmp::Reverse<i64>, usize, String)> = BTreeSet::new();
    for (n, ent) in rd.flatten().enumerate() {
        let Some(m) = ent.metadata().ok().filter(|m| m.is_file()) else { continue };
        let path = crate::gopath::join(&[&dir, &ent.file_name().to_string_lossy()]);
        files.insert((std::cmp::Reverse(crate::safefs::mtime_nanos(&m)), n, path));
        // (there can be any number of them)
        if files.len() > 40 {
            files.pop_last();
        }
    }
    files.into_iter().map(|(_, _, p)| Part::More(whose, 0, format!("session {p}"), Box::new(move || copy(p)))).collect()
}

/// Go's `Real.Collect` but for the holds: `folder DIR`, `live` once Sarina's services need not run any longer and again when
/// nothing else that carries her name need, then what notes.json says (`missing` for what did not answer), what could not be
/// written, the suspicious files, and `end`; or `failed WHY`.
fn collect(reason: &str, sessions: Option<String>, accounts: &Accounts, say: &mut Say, since: Instant) {
    let dir = match folder() {
        Ok(d) => d,
        Err(e) => return say.say(&format!("failed {e}")),
    };
    say.say(&format!("folder {dir}"));
    let mut c = Collection::new(dir);
    let mut r = String::from("{\n  \"reason\": ");
    gojson::write_str(&mut r, reason);
    r.push_str(",\n  \"time\": \"");
    r.push_str(&Time::now().rfc3339_nano());
    r.push_str("\"\n}\n");
    c.write(0, "reason.json", r.as_bytes());

    // her services: nobody else's process is looked at for these
    let services = look_at_services(Some(since + LIVE), &mut |_, _| {});
    c.notes.extend(services.trouble.as_ref().map(|t| (0, format!("not every process could be looked at: {t}"))));
    if !services.found.is_empty() {
        c.processes(Whose::Hers, MOST_HERS, services.found.iter());
        for n in &services.found {
            c.cmdline(Whose::Hers, n.pid, n.at.clone());
        }
        c.commands();
        c.take_live(since + LIVE, since + LIVE_SS);
    }
    let mut late: BTreeMap<usize, (Whose, String)> = c.open_hers().collect();
    say.say("live");

    // then what else carries her name, hers before the others: these can be any number
    let since = Instant::now();
    let look = look(accounts, &mut |_, _| {});
    c.notes.extend(look.trouble.as_ref().map(|t| (0, format!("not every process could be looked at: {t}"))));
    c.processes(Whose::Hers, MOST_HERS, look.hers());
    c.processes(Whose::Stranger, MOST_LIKE_HER, look.strangers());
    // (listed before the commands start: those are not what ran here)
    let (me, all) = (std::process::id() as i32, numbers().unwrap_or_default());
    c.commands();
    for pid in all.into_iter().filter(|&pid| pid != me) {
        let known = c.hers.get(&pid);
        let base = known.map_or_else(|| format!("/proc/{pid}"), |(at, _)| at.clone());
        let whose = known.map(|(_, whose)| *whose);
        let Some(mut p) = c.procs.remove(&pid).or_else(|| read_proc(pid, &base)) else { continue };
        let whose = whose.unwrap_or_else(|| p.uid.parse().map_or(Whose::Stranger, |uid| accounts.whose(uid)));
        (p.exe, p.cwd) = (c.words(whose, p.exe), c.words(whose, p.cwd));
        c.procs.insert(pid, p);
        c.cmdline(whose, pid, base);
    }
    c.take_live(since + LIVE, since + LIVE_SS);
    // (what other processes say of themselves is as good after she is stopped)
    late.extend(c.open_hers());
    let unfinished = !c.open.is_empty();
    c.write_processes();
    say.say("live");
    // (what the first look found has been stopped by the second)
    let gone = services.gone.union(&look.gone).filter(|pid| !c.hers.contains_key(pid)).count();
    if gone > 0 {
        c.notes.push((0, format!("{gone} of Sarina's processes had ended before they could be looked at")));
    } else if !c.hers.values().any(|(_, whose)| *whose == Whose::Hers) {
        say.say("nobody");
    }

    let rest = Instant::now() + REST;
    c.command("journal.txt", &["journalctl", "--since", "-1h", "--no-pager", "-o", "short-iso", "-n", "20000"]);
    behaviour_files(&mut c, accounts);
    let homes = std::fs::read_dir("/home").into_iter().flatten().flatten();
    let homes = homes.map(|e| format!("/home/{}/.sarina/sessions", crate::gotext::lossy(e.file_name().as_encoded_bytes())));
    for d in sessions.into_iter().chain(homes) {
        let whose = accounts.whose_path(&d);
        c.job(whose, format!("sessions in {d}"), move || sessions_in(whose, d));
    }
    c.take(rest);
    if unfinished {
        c.write_processes();
    }
    let mut ix = String::from("{");
    for (i, (k, v)) in c.index.iter().enumerate() {
        ix.push_str(if i == 0 { "\n  " } else { ",\n  " });
        gojson::write_str(&mut ix, k);
        ix.push_str(": ");
        gojson::write_str(&mut ix, v);
    }
    ix.push_str(if c.index.is_empty() { "}\n" } else { "\n}\n" });
    c.write(0, "files-index.json", ix.as_bytes());

    if c.cut > 0 {
        c.notes.push((0, format!("processes.json: {} command lines and paths left out (there were too many)", c.cut)));
    }
    c.notes.sort_by_key(|(n, _)| *n);
    for (_, text) in &c.notes {
        say.say(&format!("note {text}"));
    }
    for name in c.gone.iter().take(MOST_NAMED) {
        say.say(&format!("note gone before it could be looked at: {name}"));
    }
    if c.gone.len() > MOST_NAMED {
        say.say(&format!("note gone before they could be looked at: {} more processes", c.gone.len() - MOST_NAMED));
    }
    for (name, why) in &c.unwritten {
        say.say(&format!("unwritten {why}\n{name}"));
    }
    let late = late.iter().filter(|(n, _)| !c.open.contains_key(n));
    let late = late.map(|(_, (whose, name))| (*whose, format!("{name}: it answered only after Sarina was stopped")));
    let mut missing: Vec<(Whose, String)> =
        late.chain(c.open.values().map(|(whose, name)| (*whose, format!("{name}: no answer")))).collect();
    missing.sort_by_key(|(whose, _)| *whose);
    for (_, text) in missing.iter().take(MOST_NAMED) {
        say.say(&format!("missing {text}"));
    }
    if missing.len() > MOST_NAMED {
        say.say(&format!("more {}", missing.len() - MOST_NAMED));
    }
    for (whose, size, path) in &c.suspects {
        say.say(&format!("{} {size} {path}", if *whose == Whose::Stranger { "strangers-suspect" } else { "suspect" }));
    }
    say.say("end");
}

/// The folder for one containment's evidence.
fn folder() -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    crate::gopath::mkdir_all(EVIDENCE_DIR, 0o700)?;
    let _ = std::fs::set_permissions(EVIDENCE_DIR, std::fs::Permissions::from_mode(0o700));
    let named = crate::gopath::join(&[EVIDENCE_DIR, &Time::now().utc().format("20060102T150405Z")]);
    // (two containments can begin in one second)
    for n in 1.. {
        let dir = if n == 1 { named.clone() } else { format!("{named}-{n}") };
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => {}
            made => return made.map(|()| dir.clone()).map_err(|e| crate::goerr::path("mkdir", &dir, &e)),
        }
    }
    unreachable!()
}

/// The jobs for one of Sarina's processes: its memory map, environment, open files, connections, and the program it runs.
fn her_process(c: &mut Collection, whose: Whose, n: &Named) {
    let pid = n.pid;
    let mut job = |what: &'static str, read: fn(&str) -> Vec<u8>| {
        let (at, who) = (n.at.clone(), n.to_string());
        c.job(whose, format!("sarina-{pid}/{what}"), move || {
            let b = read(&at);
            if b.is_empty() && gone(&at) {
                return vec![Part::Gone(who)];
            }
            vec![Part::File(format!("sarina-{pid}/{what}"), b)]
        });
    };
    job("maps", |at| some_of(&format!("{at}/maps"), MAX_COPY as u64));
    job("environ", |at| match some_of(&format!("{at}/environ"), MAX_COPY as u64) {
        b if b.is_empty() => b,
        b => redact_env(&b),
    });
    job("open-files", open_files);
    job("connections", connections);
    let (base, who) = (n.at.clone(), n.to_string());
    let name = format!("sarina-processes.json: the SHA-256 of the program of {pid}");
    // (after everything else: it takes the longest, and tells the least)
    c.sized_job(whose, u64::MAX, name, move || {
        let sum =
            open_file(format!("{base}/exe")).and_then(|(f, size)| if size > MAX_SIZE as u64 { Ok(None) } else { hash(f, MAX_SIZE as u64) });
        match sum {
            Ok(Some(sum)) => vec![Part::Program(pid, sum)],
            Ok(None) => {
                vec![Part::Note(format!("sarina-processes.json: {who}: its program is larger than {} MiB: no SHA-256", MAX_SIZE >> 20))]
            }
            Err(_) => Vec::new(),
        }
    });
}

/// What a process has open, a line each.
fn open_files(at: &str) -> Vec<u8> {
    let Ok(rd) = std::fs::read_dir(format!("{at}/fd")) else { return Vec::new() };
    let mut names: Vec<String> = rd.flatten().map(|x| x.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    let (mut open, mut size) = (Vec::new(), 0);
    for n in names {
        let Ok(to) = std::fs::read_link(format!("{at}/fd/{n}")) else { continue };
        let line = format!("{n} -> {}", to.to_string_lossy());
        size += line.len() + 1;
        if size > MAX_COPY {
            open.push("(cut: 4 MiB are kept)".into());
            break;
        }
        open.push(line);
    }
    format!("{}\n", open.join("\n")).into_bytes()
}

/// The sockets of a process, as the kernel's tables list them.
fn connections(at: &str) -> Vec<u8> {
    use std::io::BufRead;
    let fds = std::fs::read_dir(format!("{at}/fd")).into_iter().flatten().flatten();
    let links =
        fds.filter_map(|x| std::fs::read_link(x.path()).ok()?.to_str()?.strip_prefix("socket:[")?.strip_suffix(']').map(String::from));
    let (sockets, mut out): (BTreeSet<String>, Vec<u8>) = (links.collect(), Vec::new());
    if sockets.is_empty() {
        return out;
    }
    // (the column with the socket's number)
    for (table, at_column) in [("tcp", 9), ("tcp6", 9), ("udp", 9), ("udp6", 9), ("unix", 6)] {
        #[expect(clippy::disallowed_methods, reason = "the kernel's own table, a line at a time: it can be long")]
        let Ok(f) = std::fs::File::open(format!("{at}/net/{table}")) else {
            continue;
        };
        let lines = std::io::BufReader::new(f).split(b'\n').map_while(Result::ok).map(|l| crate::gotext::lossy(&l));
        let hers = |l: &String| l.split_whitespace().nth(at_column).is_some_and(|n| sockets.contains(n));
        for (_, l) in lines.enumerate().filter(|(n, l)| *n == 0 || hers(l)) {
            if out.len() + l.len() < MAX_COPY {
                out.extend_from_slice(format!("{table}: {l}\n").as_bytes());
            }
        }
    }
    out
}

/// What is said of a behaviour file that quarantine does not keep: it is not read.
fn too_large(f: &str) -> Part {
    Part::Note(format!("behaviour file {f}: larger than {} MiB: neither compared nor held", MAX_SIZE >> 20))
}

/// The jobs for the behaviour files whose content is not the signed one (Go: trust.Store.Unapproved): a copy of each, and a
/// suspect unless trust is off.
fn behaviour_files(c: &mut Collection, accounts: &Accounts) {
    let ts = crate::trust::Store::new(crate::trust::DEFAULT_DIR);
    let m = match ts.load() {
        Ok(m) => m,
        Err(e) => {
            return c.notes.push((c.names.len() + 1, format!("{}: her behaviour files could not be compared", super::no_list(&e))));
        }
    };
    let (m, hold) = (std::sync::Arc::new(m), ts.mode() != "off");
    // first how large each is, then the smallest first: an account can make files of any size and any number
    let compare = move |whose: Whose, f: String| {
        let m = m.clone();
        let not_read = |f: &str, e| unread(&format!("behaviour file {f}"), "neither compared nor held", &e);
        let read = move |f: String, size: u64| match open_file(&f).and_then(|(file, _)| hash(file, MAX_SIZE as u64)) {
            Ok(Some(sum)) if !m.matches(&f, &sum) => {
                let suspect = hold.then(|| Part::Suspect(f.clone(), size));
                copy(f).into_iter().chain(suspect).collect()
            }
            Ok(Some(_)) => Vec::new(),
            Ok(None) => vec![too_large(&f)],
            Err(e) => not_read(&f, e),
        };
        let look = {
            let f = f.clone();
            move || match open_file(&f) {
                Ok((_, size)) if size > MAX_SIZE as u64 => vec![too_large(&f)],
                Ok((_, size)) => vec![Part::More(whose, size, format!("behaviour file {f}"), Box::new(move || read(f, size)))],
                Err(e) => not_read(&f, e),
            }
        };
        Part::More(whose, 0, format!("the size of the behaviour file {f}"), Box::new(look))
    };
    let w = ts.watch();
    let files: Vec<Part> = w.files.unwrap_or_default().into_iter().map(|f| compare(accounts.whose_path(&f), f)).collect();
    for d in w.dirs.unwrap_or_default() {
        let (compare, whose) = (compare.clone(), accounts.whose_path(&format!("{d}/")));
        c.job(whose, format!("behaviour files in {d}"), move || {
            let found = crate::trust::expand(&d);
            // (a folder that is not there has none)
            let trouble = found.trouble.filter(|e| !e.ends_with(&crate::goerr::errno(libc::ENOENT)));
            let unlisted = found.unlisted.iter().map(|(at, why)| format!("open {}: {why}", crate::gotext::lossy(at)));
            let notes = unlisted.chain(trouble).map(|e| Part::Note(format!("behaviour files in {d}: the rest was not looked at: {e}")));
            let files = found.files.iter().chain(found.others.iter().map(|(at, _)| at));
            files.map(|b| compare(whose, crate::gotext::lossy(b))).chain(notes).collect()
        });
    }
    c.job(Whose::Hers, "the behaviour files".into(), move || files);
}

#[derive(Clone, Default)]
struct Proc {
    pid: i32,
    ppid: i64,
    uid: String,
    comm: String,
    exe: String,
    hash: String,
    cmdline: String,
    cwd: String,
    started: String,
}

/// What /proc says of a process at once; its command line and environment are read from its memory, which can take for ever.
/// `base`: where /proc shows it.
fn read_proc(pid: i32, base: &str) -> Option<Proc> {
    let stat = crate::gotext::lossy(&crate::state::kernel(format!("{base}/stat")).ok()?);
    let mut p = Proc { pid, ..Default::default() };
    if let Some(i) = stat.rfind(')').filter(|&i| i > 0) {
        let f: Vec<&str> = crate::gotext::fields(&stat[i + 1..]).collect();
        if f.len() > 19 {
            p.ppid = crate::gotext::atoi(f[1]).unwrap_or(0);
            p.started = f[19].to_string();
        }
    }
    p.comm =
        crate::gotext::trim_space(&crate::gotext::lossy(&crate::state::kernel(format!("{base}/comm")).unwrap_or_default())).to_string();
    let link = |n: &str| {
        std::fs::read_link(format!("{base}/{n}")).map(|x| crate::gotext::lossy(x.as_os_str().as_encoded_bytes())).unwrap_or_default()
    };
    p.exe = link("exe");
    p.cwd = link("cwd");
    if let Ok(st) = crate::state::kernel(format!("{base}/status")) {
        for l in crate::gotext::lossy(&st).split('\n') {
            if l.starts_with("Uid:") {
                if let Some(u) = crate::gotext::fields(l).nth(1) {
                    p.uid = u.to_string();
                }
            }
        }
    }
    Some(p)
}

fn procs_json(v: &[&Proc]) -> String {
    if v.is_empty() {
        return "null\n".into();
    }
    let mut out = String::from("[");
    for (i, p) in v.iter().enumerate() {
        out.push_str(if i == 0 { "\n  {" } else { ",\n  {" });
        out.push_str(&format!("\n    \"pid\": {},\n    \"ppid\": {},\n    \"uid\": ", p.pid, p.ppid));
        gojson::write_str(&mut out, &p.uid);
        out.push_str(",\n    \"comm\": ");
        gojson::write_str(&mut out, &p.comm);
        out.push_str(",\n    \"exe\": ");
        gojson::write_str(&mut out, &p.exe);
        if !p.hash.is_empty() {
            out.push_str(",\n    \"exe_sha256\": ");
            gojson::write_str(&mut out, &p.hash);
        }
        out.push_str(",\n    \"cmdline\": ");
        gojson::write_str(&mut out, &p.cmdline);
        out.push_str(",\n    \"cwd\": ");
        gojson::write_str(&mut out, &p.cwd);
        out.push_str(",\n    \"start_ticks\": ");
        gojson::write_str(&mut out, &p.started);
        out.push_str("\n  }");
    }
    out.push_str("\n]\n");
    out
}

fn redact_env(env: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for kv in crate::gotext::lossy(env).split('\0') {
        if kv.is_empty() {
            continue;
        }
        let k = kv.split('=').next().unwrap_or("");
        let u = k.to_uppercase();
        if ["TOKEN", "KEY", "SECRET", "PASS"].iter().any(|w| u.contains(w)) {
            out.push(format!("{k}=[hidden]"));
        } else {
            out.push(kv.to_string());
        }
    }
    format!("{}\n", out.join("\n")).into_bytes()
}

fn strs_json(v: &[String], nil: bool) -> String {
    if nil {
        return "null\n".into();
    }
    let mut out = String::from("[");
    for (i, s) in v.iter().enumerate() {
        out.push_str(if i == 0 { "\n  " } else { ",\n  " });
        gojson::write_str(&mut out, s);
    }
    out.push_str(if v.is_empty() { "]\n" } else { "\n]\n" });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each program is kept open once, as many as there are descriptors for; of the others the path is said, up to a number. The
    /// strangers' have their own part of both.
    #[test]
    fn a_crowd_of_programs_takes_a_few_descriptors_and_is_named() {
        let dir = std::env::temp_dir().join(format!("heimdall-programs-{}", std::process::id()));
        let named = |n: usize, program: usize, stranger| {
            let (at, program) = (dir.join(n.to_string()), dir.join(format!("program-{program}")));
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(&program, "x").unwrap();
            std::os::unix::fs::symlink(program, at.join("exe")).unwrap();
            Named::like_her(n as i32, stranger, at.to_str().unwrap())
        };
        let me = Handle::open(std::process::id() as i32).unwrap();
        // a process that ended too soon says nothing against another that runs the same program
        let (mut programs, mut open) = (Programs::default(), Vec::new());
        let (gone, runs) = (named(1, 1, None), named(2, 2, None));
        std::fs::remove_file(dir.join("program-1")).unwrap();
        std::fs::remove_file(dir.join("2/exe")).unwrap();
        std::os::unix::fs::symlink(dir.join("program-1"), dir.join("2/exe")).unwrap();
        programs.take(&gone, &me, &mut open);
        assert_eq!(programs.notes(), [format!("not held: {}/program-1: its process ended too soon", dir.display())]);
        std::fs::write(dir.join("program-1"), "x").unwrap();
        programs.take(&runs, &me, &mut open);
        std::fs::remove_file(dir.join("program-1")).unwrap();
        programs.take(&gone, &me, &mut open);
        assert_eq!((open.len(), programs.notes()), (1, vec![]));
        std::fs::remove_dir_all(&dir).unwrap();
        let (mut programs, mut open) = (Programs::default(), Vec::new());
        // a stranger's before hers; and a thousand processes of one program, then one each of many
        let many = MOST_OPEN[0] + MOST_NAMED + 50;
        let theirs = (0..MOST_OPEN[1] + 5).map(|n| named(5000 + n, 5000 + n, Some(1002)));
        for n in theirs.chain((0..1000).map(|n| named(n, 0, None))).chain((1..many).map(|n| named(1000 + n, n, None))) {
            programs.take(&n, &me, &mut open);
        }
        let ranks = |rank| open.iter().filter(|s| s.file.is_some() && s.rank == rank).count();
        assert_eq!((ranks(1), ranks(3), open.len()), (MOST_OPEN[0], MOST_OPEN[1], MOST_OPEN[0] + MOST_OPEN[1]));
        let rest = programs.notes();
        assert_eq!(rest.len(), MOST_NAMED + 1 + 5);
        assert_eq!(rest[0], format!("not held: {}/program-{}: one containment looks at 128 programs of hers", dir.display(), MOST_OPEN[0]));
        assert_eq!(rest[MOST_NAMED], "not held: the programs of 50 more processes");
        assert!(rest[MOST_NAMED + 1].ends_with("one containment looks at 32 programs of other accounts"), "{rest:?}");
        std::fs::remove_dir_all(&dir).unwrap();
        // what a stranger ran first, or could not have taken any more, is hers as soon as one of hers runs it; never the other way
        let (mut programs, mut open) = (Programs::default(), Vec::new());
        for n in (0..=MOST_OPEN[1]).map(|n| named(n, n, Some(1002))) {
            programs.take(&n, &me, &mut open);
        }
        assert_eq!((open.len(), programs.notes().len()), (MOST_OPEN[1], 1));
        for (n, program, stranger) in [(100, 0, None), (101, 0, Some(1002)), (102, MOST_OPEN[1], None), (103, MOST_OPEN[1], Some(1003))] {
            programs.take(&named(n, program, stranger), &me, &mut open);
        }
        let hers: Vec<&str> = open.iter().filter(|s| s.rank == 1 && s.stranger.is_none()).map(|s| s.path.as_str()).collect();
        assert_eq!(hers, [0, MOST_OPEN[1]].map(|n| format!("{}/program-{n}", dir.display())));
        assert_eq!((open.len(), programs.parts[1].0, programs.notes()), (MOST_OPEN[1] + 1, MOST_OPEN[1] - 1, vec![]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Finding 3 of the check of HEI-119: files of any size cost the small ones nothing, and are not read when nobody keeps them.
    #[test]
    fn small_files_come_before_large_ones_and_the_largest_are_only_named() {
        let dir = std::env::temp_dir().join(format!("heimdall-sizes-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let at = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let sparse = |name: &str, size| std::fs::File::create(at(name)).unwrap().set_len(size).unwrap();
        sparse("large", 1 << 40);
        sparse("small", 100);
        let since = Instant::now();
        let read = |name: &str| open_file(at(name)).map(|(f, size)| (size, hash(f, 100).unwrap().is_some())).unwrap();
        assert_eq!((read("small"), read("large")), ((100, true), (1 << 40, false)));
        assert!(since.elapsed() < Duration::from_secs(20), "{:?}", since.elapsed());
        // the order of those that wait
        let mut c = Collection::new(at("evidence"));
        let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (go, wait) = channel::<()>();
        let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
        for n in 0..at_a_time(Whose::Stranger) {
            let wait = wait.clone();
            c.job(Whose::Stranger, format!("first {n}"), move || {
                let _ = wait.lock().unwrap().recv();
                Vec::new()
            });
        }
        for size in [900, 3, 77, 3, 1 << 40, 0] {
            let order = order.clone();
            c.sized_job(Whose::Stranger, size, format!("{size} {}", c.names.len()), move || {
                order.lock().unwrap().push(size);
                Vec::new()
            });
        }
        // one after the other: the rest of the line stays taken
        for _ in 0..6 {
            // (counted first: what begins may be done at once)
            let done = order.lock().unwrap().len();
            c.lines.get_mut(&Whose::Stranger).unwrap().running = at_a_time(Whose::Stranger) - 1;
            c.next_of(Whose::Stranger);
            while order.lock().unwrap().len() == done {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(*order.lock().unwrap(), [0, 3, 3, 77, 900, 1 << 40]);
        drop(go);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Finding 7: what could not be written is no evidence, and leaves no half of it; what was there stays.
    #[test]
    fn a_file_of_the_evidence_is_whole_or_said_to_be_missing() {
        let dir = std::env::temp_dir().join(format!("heimdall-put-{}", std::process::id()));
        let at = dir.to_str().unwrap();
        put(at, "files/a", b"one").unwrap();
        // (a folder where the new one is written first: as good as a full disk)
        std::fs::create_dir(part_of(at)).unwrap();
        let mut c = Collection::new(at.into());
        c.write(1, "files/a", b"two");
        c.write(1, "journal.txt", b"x");
        assert_eq!(c.unwritten.keys().collect::<Vec<_>>(), ["files/a", "journal.txt"]);
        assert_eq!(std::fs::read(dir.join("files/a")).unwrap(), b"one");
        assert!(std::fs::metadata(dir.join("journal.txt")).is_err());
        std::fs::remove_dir(part_of(at)).unwrap();
        c.write(1, "journal.txt", b"x");
        assert_eq!(c.unwritten.keys().collect::<Vec<_>>(), ["files/a"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `ss` goes through everybody's processes: she does not run on until it is done, when all the rest is there.
    #[test]
    fn she_is_not_kept_for_ss_alone() {
        let mut c = Collection::new(String::new());
        let (ss_is_done, wait) = channel::<()>();
        c.job(Whose::Hers, SS.into(), move || {
            let _ = wait.recv();
            Vec::new()
        });
        c.job(Whose::Hers, "the rest".into(), || vec![Part::Note("the rest".into())]);
        let far = Instant::now() + Duration::from_secs(60);
        c.take_live(far, Instant::now());
        assert!(Instant::now() < far && c.notes.len() == 1, "{:?}", c.notes);
        assert_eq!(c.open.values().map(|(_, name)| name.as_str()).collect::<Vec<_>>(), [SS]);
        drop(ss_is_done);
        c.take(far);
        assert!(c.open.is_empty());
    }

    /// `ss` may not be done before she is stopped: what her processes are connected to is known without it.
    #[test]
    fn the_connections_of_a_process_are_its_own() {
        let mine = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let path = std::env::temp_dir().join(format!("heimdall-connections-{}", std::process::id()));
        let _unix = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let said = String::from_utf8(connections("/proc/self")).unwrap();
        let port = format!(" 0100007F:{:04X} ", mine.local_addr().unwrap().port());
        assert!(said.lines().any(|l| l.starts_with("tcp: ") && l.contains(&port)), "{said}");
        assert!(said.lines().any(|l| l.starts_with("unix: ") && l.ends_with(path.to_str().unwrap())), "{said}");
        // another process has none of them (this one has no socket at all)
        let mut other = std::process::Command::new("sleep").arg("60").stdin(std::process::Stdio::null()).spawn().unwrap();
        let of_other = connections(&format!("/proc/{}", other.id()));
        other.kill().unwrap();
        other.wait().unwrap();
        assert!(!crate::gotext::lossy(&of_other).contains(&port));
        std::fs::remove_file(&path).unwrap();
    }

    /// Finding 2: a process that ended before it could be looked at is named.
    #[test]
    fn a_process_that_was_gone_too_soon_is_named() {
        let mut c = Collection::new(String::new());
        c.processes(Whose::Hers, 1, [Named::like_her(999_999_999, None, "/proc/999999999")].iter());
        assert_eq!(std::mem::take(&mut c.gone).into_iter().collect::<Vec<_>>(), ["sarina (999999999)"]);
        c.take(Instant::now() + Duration::from_secs(20));
        assert!(c.open.is_empty() && c.gone.contains("sarina (999999999)") && c.sizes.is_empty(), "{:?}", c.notes);
    }

    /// What protects the owner comes first, and what somebody else makes slow or large waits behind it.
    #[test]
    fn the_owners_files_are_held_before_all_others() {
        let one = |path: &str, rank, size, again| Suspect { path: path.into(), file: None, rank, size, again, stranger: None };
        let crowd = |n: usize| (0..n).map(move |n| one(&format!("theirs-{n:03}"), 3, n as u64, false));
        let all = || {
            let mut all: Vec<Suspect> = crowd(3).collect();
            all.extend([
                one("their settings", 2, 0, false),
                one("hers, large", 1, 9000, false),
                one("hers, slow", 1, 0, true),
                one("the owner's settings, slow", 0, 0, true),
                one("hers", 1, 10, false),
                one("the owner's settings", 0, 0, false),
            ]);
            all
        };
        let (mut left, mut order) = (all(), Vec::new());
        while let Some(s) = next(&mut left) {
            order.push(s.path);
        }
        let expected = [
            "the owner's settings",
            "hers",
            "hers, large",
            "the owner's settings, slow",
            "hers, slow",
            "their settings",
            "theirs-000",
            "theirs-001",
            "theirs-002",
        ];
        assert_eq!(order, expected);
        // and when there is no time left, each is named
        let notes = no_time_for(all());
        assert_eq!(notes.len(), expected.len());
        assert!(notes.iter().zip(expected).all(|(note, path)| *note == format!("not held: {path}: there was no time left for it")));
        let notes = no_time_for(crowd(MOST_NAMED + 7).collect());
        assert_eq!((notes.len(), notes[MOST_NAMED].as_str()), (MOST_NAMED + 1, "not held: 7 more files, there was no time left for them"));
    }

    /// Strangers' processes and files have their own part of what one containment keeps, and their own line.
    #[test]
    fn strangers_take_nothing_of_the_owners_part() {
        let dir = std::env::temp_dir().join(format!("heimdall-collection-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut c = Collection::new(dir.display().to_string());
        let (theirs, owners) = (Whose::Stranger, Whose::Account(1000));
        for (n, whose) in (0..20).map(|n| (n, theirs)).chain([(20, owners)]) {
            c.job(whose, n.to_string(), move || vec![Part::Copy(format!("/{n}"), vec![0; MAX_COPY + 1])]);
        }
        // more of theirs than run at a time, and none of them ends
        for n in 0..at_a_time(theirs) * 2 {
            c.job(theirs, format!("slow {n}"), || loop {
                std::thread::sleep(Duration::from_secs(60));
            });
        }
        c.job(owners, "the owner's".into(), || vec![Part::Note("done".into())]);
        c.take(Instant::now() + Duration::from_secs(5));
        assert!(c.notes.iter().any(|(_, n)| n == "done") && c.index.contains_key("/20"), "{:?}", c.notes);
        assert_eq!((c.strangers, c.index.len()), (MAX_STRANGERS, 1 + MAX_STRANGERS / MAX_COPY));
        assert_eq!(c.notes.iter().filter(|(_, n)| n.ends_with("skipped (other accounts' files took 64 MiB)")).count(), 4);
        // the same for what their processes say of themselves
        let line = "x".repeat(1 << 20);
        let kept = (0..100).filter(|_| !c.words(theirs, line.clone()).is_empty()).count();
        assert_eq!((kept, c.words(owners, line.clone()) == line), (15, true));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
