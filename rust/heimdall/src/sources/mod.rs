//! The sources: what turns the system into events (Go: internal/sources). The daemon runs them on one thread (but for those that
//! look where a drive may not answer: `beside`, `fim`): each says
//! when it next wants to look (a poll interval) and which file descriptor the kernel will wake it on (inotify, a journal
//! pipe), and the loop sleeps in one poll(2) until the first of them. Nothing runs while nothing happens.

pub mod agent;
pub mod beside;
pub mod bpfnet;
pub mod crossview;
pub mod dnsnames;
pub mod files;
pub mod fim;
pub mod footholds;
pub mod inotify;
pub mod journal;
pub mod later;
pub mod limbo;
pub mod maintenance;
pub mod net;
pub mod rogue;
pub mod standing;
pub mod tailscale;
pub mod telemetry;
pub mod vault;

use crate::event::Event;
use crate::gotime::Time;
use std::os::fd::BorrowedFd;
use std::sync::mpsc::TryRecvError;
use std::time::Instant;

/// What a source hands the loop.
#[derive(Debug)]
pub enum Msg {
    /// An event for the engine.
    Event(Event),
    /// An event that Limbo's responder would also observe (shadow mode has none; kept apart so step 3 can add it).
    LimboEvent(Event),
    /// A problem reading a source, with a stable code; it is logged and becomes an `integration` alert.
    Issue(Issue),
    /// A line for the daemon's log only.
    Log(String),
    /// An alert raised off the loop (the API: reviews, grant requests, rule drafts) for the outputs: the correlator and
    /// every output, never the responses (Go writes them to multiSink, not the engine's sink).
    Alert(crate::alert::Alert),
}

/// Messages from another thread to the daemon's loop: a channel, and a byte in a pipe that wakes the loop's poll(2).
pub struct Inbox {
    rx: std::sync::mpsc::Receiver<Msg>,
    wake: std::os::fd::OwnedFd,
    name: &'static str,
}

/// The sending end (cheap to clone, usable from any thread).
#[derive(Clone)]
pub struct Outbox {
    tx: std::sync::mpsc::Sender<Msg>,
    wake: std::sync::Arc<std::os::fd::OwnedFd>,
}

impl Outbox {
    /// Sends a message; false once the loop has stopped.
    pub fn send(&self, m: Msg) -> bool {
        if self.tx.send(m).is_err() {
            return false;
        }
        let _ = rustix::io::write(&*self.wake, &[1]); // a full pipe already wakes the loop
        true
    }
}

impl Inbox {
    pub fn new(name: &'static str) -> std::io::Result<(Inbox, Outbox)> {
        let (r, w) = crate::audit::pipe()?;
        let (tx, rx) = std::sync::mpsc::channel();
        Ok((Inbox { rx, wake: r, name }, Outbox { tx, wake: std::sync::Arc::new(w) }))
    }
}

impl Source for Inbox {
    fn name(&self) -> &'static str {
        self.name
    }
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        Some(self.wake.as_fd())
    }
    fn due(&self) -> Option<Instant> {
        None
    }
    fn ready(&mut self, _now: Instant, out: &mut Vec<Msg>) {
        let mut buf = [0u8; 256];
        while matches!(rustix::io::read(&self.wake, &mut buf), Ok(n) if n > 0) {}
        let before = out.len();
        loop {
            match self.rx.try_recv() {
                Ok(m) => out.push(m),
                // its thread is gone, by a fault that nobody caught: that ends the daemon as one on the loop does (systemd starts it
                // again), where the closed pipe would wake the loop without a pause for ever
                Err(TryRecvError::Disconnected) if out.len() == before => panic!("the thread of {} has ended", self.name),
                Err(_) => return,
            }
        }
    }
    fn run(&mut self, _now: Instant, _out: &mut Vec<Msg>) {}
    fn stop(&mut self, out: &mut Vec<Msg>) {
        out.extend(self.rx.try_iter());
    }
}

/// A problem reading a source (Go: agentsource.Issue).
#[derive(Clone, Debug, PartialEq)]
pub struct Issue {
    pub code: String,
    pub path: String,
    pub detail: String,
    pub remedy: String,
}

impl std::fmt::Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}: {} (remedy: {})", self.code, self.path, self.detail, self.remedy)
    }
}

/// A source on the daemon's loop.
pub trait Source {
    fn name(&self) -> &'static str;
    /// The descriptor the kernel wakes this source on, if any.
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }
    /// The kernel's list of what is mounted, when a change there is to wake this source too (only a source on a thread of its own
    /// is asked: `beside`).
    fn mounts(&self) -> Option<BorrowedFd<'_>> {
        None
    }
    /// When it next wants to run without being woken; None: only when woken.
    fn due(&self) -> Option<Instant>;
    /// Its descriptor is readable.
    fn ready(&mut self, _now: Instant, _out: &mut Vec<Msg>) {}
    /// Its time came.
    fn run(&mut self, now: Instant, out: &mut Vec<Msg>);
    /// The loop has taken what it found: now it may keep that this was read (only a source on a thread of its own is told: `beside`).
    fn taken(&mut self) {}
    /// The daemon is stopping: write what must be kept.
    fn stop(&mut self, _out: &mut Vec<Msg>) {}
}

/// An I/O error as Go prints it: `open PATH: permission denied` (Go's *PathError with its syscall.Errno text).
pub fn go_path_error(op: &str, path: &str, e: &std::io::Error) -> String {
    format!("{op} {path}: {}", go_errno(e))
}

/// The text Go gives an errno: the C library's message with a lowercase first letter (Go's table is the same messages).
pub fn go_errno(e: &std::io::Error) -> String {
    let s = e.to_string();
    let s = match s.find(" (os error ") {
        Some(i) => &s[..i],
        None => &s,
    };
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Go's `filepath.Clean`, lexically.
pub fn clean_path(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

/// A file's modification time with its nanoseconds (Go's `ModTime`).
pub fn mtime(md: &std::fs::Metadata) -> Time {
    use std::os::unix::fs::MetadataExt;
    file_time(md.mtime(), md.mtime_nsec() as u32)
}

/// A time a file carries. Anybody can give his file one that no state file or alert can hold (they have four digits for a year):
/// that is taken into the year 9999, or the year 0. Another one before stays another one, and a later one later than today.
fn file_time(secs: i64, nanos: u32) -> Time {
    /// From 9999-01-01 until before the year 10000, and the year 0 (Unix time).
    const LAST: std::ops::Range<i64> = 253_370_764_800..253_402_300_800;
    const FIRST: std::ops::Range<i64> = -62_167_219_200..-62_135_596_800;
    let year = match secs {
        s if s >= LAST.end => LAST,
        s if s < FIRST.start => FIRST,
        _ => return Time::from_unix(secs, nanos),
    };
    Time::from_unix(year.start + secs.rem_euclid(year.end - year.start), nanos)
}

/// Go's `filepath.Glob(dir/*SUFFIX)` for a simple suffix: the matching names in dir, sorted as Go sorts them (by bytes).
pub fn glob_suffix(dir: &str, suffix: &str) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut names: Vec<Vec<u8>> = rd
        .filter_map(|e| e.ok())
        .map(|e| std::os::unix::ffi::OsStrExt::as_bytes(e.file_name().as_os_str()).to_vec())
        .filter(|n| n.ends_with(suffix.as_bytes()))
        .collect();
    names.sort();
    names.into_iter().map(|n| format!("{dir}/{}", crate::gotext::lossy(&n))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HEI-136: whatever time a file carries, what is written of it can be read again, and another one is another one.
    #[test]
    fn a_time_past_the_year_9999_can_be_written_and_read() {
        let (last, first) = (253_402_300_799, -62_167_219_200);
        for (secs, year) in
            [(last, 9999), (last + 1, 9999), (i64::MAX, 9999), (1_800_000_000, 2027), (0, 1970), (first, 0), (first - 1, 0), (i64::MIN, 0)]
        {
            let t = file_time(secs, 999_999_999);
            assert_eq!((t.civil().0, Time::parse_rfc3339(&t.rfc3339_nano())), (year, Some(t)), "{secs}");
            assert_ne!(t, file_time(if secs > 0 { secs - 1 } else { secs + 1 }, 999_999_999), "{secs}");
        }
        assert_eq!(file_time(last, 5), Time::from_unix(last, 5));
    }

    /// HEI-148: what it still sent comes first; then it is a fault, and no pipe that wakes the loop for ever.
    #[test]
    fn a_thread_that_is_gone_ends_the_daemon() {
        let (mut inbox, to) = Inbox::new("made-up").unwrap();
        let mut ready = || {
            let mut out = Vec::new();
            inbox.ready(Instant::now(), &mut out);
            out.len()
        };
        assert_eq!(ready(), 0);
        to.send(Msg::Log("the last word".into()));
        drop(to);
        assert_eq!(ready(), 1);
        let fault = std::panic::catch_unwind(std::panic::AssertUnwindSafe(ready)).unwrap_err();
        assert_eq!(fault.downcast_ref::<String>().unwrap(), "the thread of made-up has ended");
    }

    #[test]
    fn clean_like_go() {
        for (i, o) in [
            ("/tmp/sarina-evals/", "/tmp/sarina-evals"),
            ("/a/./b/../c", "/a/c"),
            ("", "."),
            ("a/../..", ".."),
            ("/..", "/"),
            ("//x//y", "/x/y"),
        ] {
            assert_eq!(clean_path(i), o, "{i}");
        }
    }

    #[test]
    fn errors_like_go() {
        let e = std::io::Error::from_raw_os_error(13);
        assert_eq!(go_path_error("open", "/x", &e), "open /x: permission denied");
        assert_eq!(go_errno(&std::io::Error::from_raw_os_error(40)), "too many levels of symbolic links");
    }
}
