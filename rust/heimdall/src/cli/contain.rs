//! `heimdalld contain status|now|emergency|evidence|release|run-request` (Go: cmd/heimdalld/contain.go, internal/contain):
//! stop a compromised AI agent (docs/CONTAIN.md).
//!
//! Every subcommand is ported; what containment does to the computer is in `contain/steps.rs`, the evidence in
//! `contain/evidence.rs`.

// run by root's units on what others may have left: no open that can wait (clippy.toml)
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

mod evidence;
pub(super) mod hers;
mod steps;

use crate::cli::immunity::store::{self, i, s, Store};
use crate::contain;
use std::time::{Duration, Instant};

const USAGE: &str = "heimdalld contain: stop a compromised AI agent (see docs/CONTAIN.md)
  heimdalld contain status                    is Sarina contained, and what can Heimdall do by itself
  heimdalld contain now [--reason R] [--escalate]
                                              unload the models, stop Sarina, and lock her out (sudo); --escalate: the
                                              emergency step follows if she isn't contained after a minute
  heimdalld contain emergency --yes           the last resort (sudo): restore the approved files, close everything on the
                                              graphics card (games and the desktop too), reset the card, and restart
  heimdalld contain evidence                  the saved evidence folders (sudo): what ran, connections, logs, sessions,
                                              and copies of the unapproved files
  heimdalld contain release                   restore the approved files and remove the lock (sudo)
";

/// The lock's path: Go's, or HEIMDALL_CONTAIN_MARKER (Go's tests use it; it also skips the root check there).
fn marker() -> String {
    match std::env::var("HEIMDALL_CONTAIN_MARKER") {
        Ok(p) if !p.is_empty() => p,
        _ => contain::MARKER_PATH.into(),
    }
}

fn on_off(b: bool) -> String {
    if b {
        "on".into()
    } else {
        format!("off ({})", contain::CONFIG_PATH)
    }
}

pub fn main(args: &[String]) -> Option<i32> {
    let Some(sub) = args.first() else {
        eprint!("{USAGE}");
        return Some(2);
    };
    match sub.as_str() {
        "evidence" => {
            // the saved collections, newest first (root: they are root-only)
            use std::io::Write;
            use std::os::unix::ffi::OsStrExt;
            // names as bytes: Go prints a name that is not UTF-8 as it is
            let mut names: Vec<Vec<u8>> = match std::fs::read_dir(contain::EVIDENCE_DIR)
                .and_then(|rd| rd.map(|e| e.map(|e| e.file_name().as_bytes().to_vec())).collect::<Result<Vec<_>, _>>())
            {
                Ok(n) => n,
                Err(_) => {
                    println!("no evidence has been saved (or you need sudo to read it)");
                    return Some(0);
                }
            };
            names.sort();
            let mut out = Vec::new();
            for n in names.iter().rev() {
                out.extend_from_slice(contain::EVIDENCE_DIR.as_bytes());
                out.push(b'/');
                out.extend_from_slice(n);
                out.extend_from_slice(mark(&std::path::Path::new(contain::EVIDENCE_DIR).join(std::ffi::OsStr::from_bytes(n))));
                out.push(b'\n');
            }
            let _ = std::io::stdout().write_all(&out);
            Some(0)
        }
        "status" => {
            let m = contain::read_marker(&marker());
            let (auto, emergency) = contain::load_config(contain::CONFIG_PATH);
            let mut out = match &m {
                None => "Sarina: not contained\n".to_string(),
                Some(m) => {
                    let reason = crate::gotext::escaped(&m.reason);
                    format!("Sarina: {} since {}\nreason: {reason}\n", m.level, m.since.local().format("2006-01-02 15:04"))
                }
            };
            out += &format!("automatic containment: {}\nautomatic emergency: {}\n", on_off(auto), on_off(emergency));
            print!("{out}");
            Some(if m.is_some() { 1 } else { 0 })
        }
        "now" | "emergency" | "run-request" | "release" => Some(act(sub, &args[1..])),
        _ => {
            eprint!("{USAGE}");
            Some(2)
        }
    }
}

/// What an evidence folder's own notes.json says against it, for the list (HEI-119, not as Go): the containment was stopped before
/// all of it was saved or held, or some of it could not be written.
fn mark(dir: &std::path::Path) -> &'static [u8] {
    use crate::gojson::Value;
    let Ok(b) = crate::state::read(dir.join("notes.json")) else {
        return if dir.is_dir() { b"  (not finished)" } else { b"" };
    };
    let notes = crate::gojson::parse(&b).unwrap_or(Value::Null);
    let Value::Array(notes) = &notes else { return b"" };
    let says = |what: &str| notes.iter().any(|n| matches!(n, Value::String(n) if n.starts_with(what)));
    if says("not finished: ") {
        b"  (not finished)"
    } else if says("not written: ") {
        b"  (not whole)"
    } else {
        b""
    }
}

/// `heimdalld contain: ` lines on standard error (Go's `log.New(os.Stderr, "heimdalld contain: ", 0)`). What they name may hold
/// anything (a path, a process's name).
fn log(s: &str) {
    crate::cli::golog::Logger::new("heimdalld contain: ", false).print(&crate::gotext::escaped(s));
}

/// The folder of sessions Heimdall watches, if any.
fn sessions() -> Option<String> {
    let cfg = crate::config::Config::load_go("/etc/heimdall/config.json").ok()?;
    Some(cfg.agent_session_dir).filter(|d| !d.is_empty())
}

/// `now`, `emergency`, `run-request`, `release` (root).
fn act(sub: &str, args: &[String]) -> i32 {
    use crate::cli::goflag::FlagSet;
    let begun = Instant::now();
    let test = std::env::var("HEIMDALL_CONTAIN_MARKER").is_ok_and(|v| !v.is_empty());
    let need_root = || {
        if !rustix::process::geteuid().is_root() && !test {
            eprintln!("heimdalld contain: this needs an administrator (use sudo)");
            return false;
        }
        true
    };
    let runner = || {
        // what looks after many things at once needs descriptors: the limit is low only for programs that never asked for more
        let mut limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        limit.current = limit.maximum;
        let _ = rustix::process::setrlimit(rustix::process::Resource::Nofile, limit);
        steps::Runner::new(marker(), sessions(), begun, log)
    };
    match sub {
        "now" => {
            let mut fs = FlagSet::new("contain now");
            fs.string("reason", "you asked for it", "why (saved with the lock)");
            fs.bool("escalate", false, "if Sarina isn't contained after a minute, continue with the emergency step");
            if fs.parse(args).is_err() || !need_root() {
                return 2;
            }
            match runner().run(&fs.get_str("reason"), false, false, fs.get_bool("escalate")) {
                Ok(()) => 0,
                Err(e) => {
                    log(&e);
                    1
                }
            }
        }
        "emergency" => {
            let mut fs = FlagSet::new("contain emergency");
            fs.bool("yes", false, "really do it: this closes the desktop and every game without saving, and restarts your computer");
            fs.string("reason", "you asked for the emergency step", "why (saved with the lock)");
            if fs.parse(args).is_err() || !need_root() {
                return 2;
            }
            if !fs.get_bool("yes") {
                eprintln!(
                    "heimdalld contain emergency: this closes the desktop and every app that uses the graphics card without saving, resets the card, and restarts your computer. To do it, add --yes"
                );
                return 2;
            }
            match runner().emergency(&fs.get_str("reason")) {
                Ok(()) => 0,
                Err(e) => {
                    log(&e);
                    1
                }
            }
        }
        "run-request" => {
            if !need_root() {
                return 2;
            }
            // (the folder is heimdalld's, which has less than root's rights: no link is followed, no FIFO waited for)
            let asked = crate::safefs::open_plain(contain::REQUEST_PATH);
            if asked.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
                return 0;
            }
            // (apart: the disk may be busy with what another account writes, and she still runs)
            let _ = crate::cli::apart::soon(Duration::from_secs(1), || {
                let _ = std::fs::remove_file(contain::REQUEST_PATH);
                Ok(String::new())
            });
            let mut b = Vec::new();
            let _ = asked.map(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, 64 << 10), &mut b));
            static REQ: crate::gostruct::Ty = crate::gostruct::Ty::Struct(
                "contain.Request",
                &[
                    crate::gostruct::Field("time", &crate::gostruct::Ty::Time, false),
                    crate::gostruct::Field("reason", &crate::gostruct::Ty::Str, false),
                    crate::gostruct::Field("auto", &crate::gostruct::Ty::Bool, false),
                ],
            );
            let (v, err) = crate::gostruct::unmarshal(&REQ, &b);
            let reason = crate::gostruct::str_field(&REQ, &v, "reason").to_string();
            if err.is_some() || crate::gotext::trim_space(&reason).is_empty() {
                log("ignored an unreadable request");
                return 1;
            }
            let (auto, auto_emergency) = contain::load_config(contain::CONFIG_PATH);
            if !auto {
                log(&format!("ignored a request: automatic containment is off ({})", contain::CONFIG_PATH));
                return 0;
            }
            let reason = if reason.len() > 300 { crate::gotext::lossy(&reason.as_bytes()[..300]) } else { reason };
            match runner().run(&reason, true, auto_emergency, false) {
                Ok(()) => 0,
                Err(e) => {
                    log(&e);
                    1
                }
            }
        }
        _ => release(test, need_root()),
    }
}

/// How long a release waits for the files it puts back, ClamAV's answers about them included.
const RELEASE: Duration = Duration::from_secs(5 * 60);

/// A line about a file, whose name may hold anything.
fn say(line: &str) {
    println!("{}", crate::gotext::escaped(line));
}

/// Which lock lies there: another containment lays one of its own, or changes something of the one that is there.
type Lock = Option<(u64, u64, i64, i64)>;

fn lock() -> Lock {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(marker()).ok().map(|m| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
}

/// Whether another containment has begun since the lock was the one `before`. (None there now: another release has lifted it.)
fn another_begun(before: Lock) -> Result<(), String> {
    let now = lock();
    if now.is_some() && now != before {
        return Err("another containment has started, so the lock stays. Run the release again when it's finished".into());
    }
    Ok(())
}

/// Held by who puts the lock at its place or takes it away: between a release's last look at it and its removal nobody lays another.
/// In memory, where no account can fill or slow down the disk; root's alone to open, so nobody else can hold it.
const TURN: &str = "/run/heimdall-contain.lock";

/// Who has it does no more than a look and a rename or a removal. Whoever still has it after this long was stopped with it in his hand
/// (an account can freeze what runs in its session, a release too), and does not come back.
const STUCK: Duration = Duration::from_millis(300);

/// The turn lasts while this file is locked and open. (None: it cannot be made. That is no reason to go without the lock.)
#[expect(clippy::disallowed_methods, reason = "in root's own folder")]
fn turn() -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut how = std::fs::File::options();
    how.write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(TURN).ok()
}

/// The turn for who lays the lock, which never waits for one that is stuck: he is ended, and at the worst it is laid out of turn. All of
/// it is over before the first try to lay the lock is.
fn turn_at_last() -> Option<std::fs::File> {
    let f = turn()?;
    if crate::safefs::lock_within(&f, STUCK).is_err() {
        end_holder(&f, Instant::now() + STUCK / 3);
        crate::safefs::lock_within(&f, STUCK).ok()?;
    }
    Some(f)
}

/// Ends whoever has `f` locked, and nobody else: by a descriptor that was his before he was seen to have it.
fn end_holder(f: &std::fs::File, until: Instant) {
    use rustix::process::{pidfd_open, pidfd_send_signal, PidfdFlags, Signal};
    let Some(pid) = holder(f, until) else { return };
    let Ok(his) = pidfd_open(pid, PidfdFlags::empty()) else { return };
    if holder(f, until) == Some(pid) {
        let _ = pidfd_send_signal(&his, Signal::KILL);
    }
}

/// Who has `f` locked, by /proc/locks, read no longer than `until`: every account can make that long.
fn holder(f: &std::fs::File, until: Instant) -> Option<rustix::process::Pid> {
    use std::{io::BufRead, os::unix::fs::MetadataExt};
    let m = f.metadata().ok()?;
    let of = format!("{:02x}:{:02x}:{}", rustix::fs::major(m.dev()), rustix::fs::minor(m.dev()), m.ino());
    #[expect(clippy::disallowed_methods, reason = "the kernel's file")]
    let locks = std::io::BufReader::new(std::fs::File::open("/proc/locks").ok()?);
    locks.lines().map_while(Result::ok).take_while(|_| Instant::now() < until).find_map(|l| {
        match l.split_whitespace().collect::<Vec<_>>()[..] {
            [_, "FLOCK", _, _, pid, file, ..] if file == of => {
                pid.parse().ok().filter(|pid| *pid > 0).and_then(rustix::process::Pid::from_raw)
            }
            _ => None,
        }
    })
}

/// Removes the lock, if it is the one there was `before`.
fn lift(before: Lock) -> Result<(), String> {
    let turn = turn();
    if let Some(Err(e)) = turn.as_ref().map(|f| crate::safefs::lock_within(f, Duration::from_secs(10))) {
        // (gone meanwhile: that is all this would do)
        return if lock().is_none() { Ok(()) } else { Err(format!("the lock stays: {TURN}: {e}")) };
    }
    another_begun(before)?;
    let m = marker();
    match std::fs::remove_file(&m) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(crate::goerr::path("remove", &m, &e)),
        _ => Ok(()),
    }
}

/// `release`: what the containment held goes back first, as it was; then the approved files that nobody holds; then the lock is
/// lifted (HEI-131). Each step leaves alone what is done already, so one that was stopped is run again.
fn release(test: bool, root: bool) -> i32 {
    if !root {
        return 2;
    }
    let stays = |why: &str| {
        eprintln!("heimdalld contain: {}", crate::gotext::escaped(why));
        1
    };
    let (imm, before) = (Store::default_store(), lock());
    // (two releases at once are in each other's way, and one of them can have done it all)
    let and = |and: &str| match lock() {
        None if before.is_some() => "but another release has already lifted the lock".into(),
        None => "and there is no lock".into(),
        _ => format!("{and}the lock stays"),
    };
    if let Err(e) = held_go_back(&imm, before) {
        return stays(&format!("couldn't read what's in quarantine, so nothing was put back {}: {e}", and("and ")));
    }
    match restore_approved(&imm, true, &|| another_begun(before)) {
        Ok(Err(e)) => println!("{}, so there's nothing to restore", crate::gotext::escaped(&no_list(&e))),
        Ok(Ok(done)) => {
            for r in &done.back {
                say(&format!("restored {} (it was {})", r.path, r.why));
            }
            for l in &done.left {
                say(&format!("not restored: {}: {}", l.path, l.why));
            }
            if let Err(e) = another_begun(before) {
                return stays(&e);
            }
            if let Some(e) = done.trouble {
                return stays(&format!("couldn't restore everything, {}: {e}", and("")));
            }
            // (a held program that is not there does nothing; Sarina without a file that decides how she behaves may do more)
            let watch = crate::trust::Store::new(crate::trust::DEFAULT_DIR).watch();
            let wrong = |l: &&crate::trust::Left| l.there || watch.watches(&l.path);
            if let Some(l) = done.left.iter().find(wrong) {
                return stays(&format!("{} isn't as you approved it, {}. Run the release again when it is", l.path, and("so ")));
            }
        }
        Err(e) => return stays(&format!("couldn't read what's in quarantine, {}: {e}", and("so "))),
    }
    if let Err(e) = lift(before) {
        return stays(&e);
    }
    if !test {
        let _ = std::process::Command::new("systemctl")
            .args(["start", "ollama.service"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    println!("released: Sarina can start again");
    0
}

/// Why nothing is compared or restored: there is no signed list, or there is one that cannot be gone by, which `load` said why.
fn no_list(why: &str) -> String {
    let there = |name: &str| std::fs::symlink_metadata(format!("{}/{name}", crate::trust::DEFAULT_DIR)).is_ok();
    if there("manifest.json") {
        format!("the signed list can't be used ({why})")
    } else {
        "no signed list (heimdalld trust init)".into()
    }
}

/// The approved files put back from their signed copies, but for what the store holds; or why there is no signed list to do it from.
/// The error: what is held cannot be read. `tried`: the held files were to go back before this, and one that could not is no reason to
/// leave its place empty (but for what was judged a threat). `go_on` is asked before each file that is laid.
fn restore_approved(imm: &Store, tried: bool, go_on: crate::trust::GoOn) -> Result<Result<crate::trust::Done, String>, String> {
    let ts = crate::trust::Store::new(crate::trust::DEFAULT_DIR);
    if let Err(e) = ts.load() {
        return Ok(Err(e));
    }
    let holds = imm.holds()?;
    let held = |path: &str, sha: &str, there: bool| if tried && !there { holds.threat(sha) } else { holds.of_or_later(path, sha, there) };
    Ok(Ok(ts.restore(&[], &held, go_on)))
}

/// The files the containment held, each back at its place if there is proof that it was there before; a line for each that stays.
/// It ends early when another containment begins: what that one takes is not for this one to put back.
fn held_go_back(imm: &Store, before: Lock) -> Result<(), String> {
    use crate::cli::immunity::{self, store::Proof};
    const BY: &str = "containment";
    // (whole seconds, as an entry's; an empty lock is as old as its file, to the nanosecond)
    let since = contain::read_marker(&marker()).map(|m| m.since.truncate(1_000_000_000)).unwrap_or_default();
    let es = imm.load()?.unwrap_or_default();
    let stays = |path: &str, why: &str| say(&format!("still held, for you to judge: {path}{why}"));
    let (mut held, others): (Vec<_>, Vec<_>) = es.into_iter().partition(|e| s(e, "status") == store::HELD && s(e, "source") == BY);
    for e in &others {
        // what ClamAV or the owner has judged since, and what is held from somewhere else too
        let why = match store::judged(e) {
            Some(why) if s(e, "source") != BY || store::t(e, "held_at").sub(&since) >= 0 => why,
            None if s(e, "status") == store::HELD => String::new(),
            _ => continue,
        };
        let (first, reason) = (s(e, "original"), s(e, "reason"));
        for path in store::taken_by(e, BY) {
            match why.as_str() {
                "" if path == first => stays(&path, &format!(": it was held before that already ({reason})")),
                "" => stays(&path, &format!(": the same file is held from {first} too ({reason})")),
                why => stays(&path, &format!(": {why}")),
            }
        }
    }
    let proof = Proof::load();
    // for a limited time in all: a file goes back into its account's folder, and ClamAV can take long
    let until = Instant::now() + RELEASE;
    // most of ClamAV's time goes into its signatures, so it is asked about all of them at once
    let ask: Vec<String> = held.iter().filter(|e| store::unscanned(e) && proof.check(e).is_some()).map(|e| s(e, "sha256")).collect();
    if !ask.is_empty() && immunity::scan::ClamAv::new().available() {
        let limit = RELEASE - immunity::RELEASE_WAIT;
        let files = if ask.len() == 1 { "a file before it goes".into() } else { format!("{} files before they go", ask.len()) };
        println!("asking ClamAV about {files} back, for {} minutes at most", limit.as_secs() / 60);
        let tmp = store::Temp::new();
        if let Err(e) = crate::cli::apart::within(limit, || imm.judge(&ask, &tmp).map(|()| String::new())) {
            say(&format!("ClamAV gave no answer about every file: {e}"));
        }
    }
    // (root's last: they fill the folder of a disk that is not there, and it is by its files that an account's file knows the disk)
    held.sort_by_key(|e| i(e, "uid") == 0);
    for e in held {
        if another_begun(before).is_err() {
            break; // (which the caller says)
        }
        let limit = immunity::RELEASE_WAIT.min(until.saturating_duration_since(Instant::now()));
        let tmp = store::Temp::new();
        let done = immunity::released_within(limit, |until| imm.release_if_proven(&s(&e, "sha256"), &proof, Some(&tmp), until));
        match done {
            Ok(done) => {
                done.back.iter().for_each(|path| say(&format!("put back {path} ({})", done.by)));
                done.left.iter().for_each(|why| stays(why, ""));
            }
            Err(why) => {
                let why = if why == store::NO_PROOF { String::new() } else { format!(": {why}") };
                store::places(&e).iter().for_each(|path| stays(path, &why));
            }
        }
    }
    Ok(())
}
