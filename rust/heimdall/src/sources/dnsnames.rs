//! Names beside addresses (HEI-47, R11 phase 1, after Zeek's DNS names): the answers NetworkManager's local DNS cache
//! (dnsmasq) logs with `log-queries` are read line by line, and the address each answer gave is remembered with the name a
//! program asked for, so the connection watch can say `name` beside `remote_addr` on a new destination.
//!
//! Privacy: the names this computer looks up are the sites I visit. They live in this map in memory only, never in a file,
//! the alert log, the journal or the API: an alert drops the event's `name` (alert.rs, `MEMORY_ONLY`). An answer nobody
//! connects to is forgotten after [`GRACE`]; one a connection uses is kept while a connection to that address is
//! established and forgotten at the first look that finds none; the map never holds more than [`CAP`] addresses.
//!
//! The feed (off unless `heimdalld dns-names on`, cli/dnsnames.rs): dnsmasq writes its log into a FIFO that systemd holds
//! open (`heimdall-dns-names.socket`) and hands to heimdalld. dnsmasq waits for every log line it writes, so while the
//! switch is on DNS depends on this daemon reading: the FIFO is read on a thread of its own ([`start`]) that waits on
//! nothing else and drops what the connection watch has not taken; when it stops, heimdalld stops too, and systemd starts
//! it again with the FIFO (the socket's `Service=`). dnsmasq's other lines (its start, its servers, its warnings) go back
//! to the journal, where they went before ([`Journal`]).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::time::{Duration, Instant};

/// How long an answer is kept while no connection uses it: a program connects within seconds of its lookup, a browser
/// may reuse an address it looked up a few minutes ago (300 s is a common TTL), and dnsmasq's log has no TTLs to go by.
pub const GRACE: Duration = Duration::from_secs(5 * 60);

/// The most addresses kept at once (a page with many trackers asks for a few hundred names).
pub const CAP: usize = 4096;

/// The longest name DNS allows.
const MAX_NAME: usize = 253;

/// One answer: the name the program asked for (the head of a CNAME chain) and an address it got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub name: String,
    pub addr: IpAddr,
}

/// Reads dnsmasq's log lines (plain, with the syslog-style prefix it writes to a file, or with `log-queries=extra`'s serial
/// and requestor) and gives the answers that carry an address. The answer lines of one reply are logged together, so a
/// CNAME chain is followed from one line to the next: `reply www.example.com is <CNAME>` then `reply cdn.example.net is
/// 192.0.2.10` gives www.example.com for 192.0.2.10.
#[derive(Default)]
pub struct Parser {
    /// The chain being followed: its serial (`extra`; empty without), its head, the last name and whether that was an alias.
    chain: Option<(String, String, String, bool)>,
}

/// The message of a line: the `Mon dd hh:mm:ss dnsmasq[pid]: ` prefix taken off, and `log-queries=extra`'s head as
/// dnsmasq writes it (cache.c, log_query: `proto`'s `UDP `/`TCP ` first, then the serial, then the requestor's
/// `address/port`, which some lines leave out); the serial, when there was one.
fn message(line: &str) -> (&str, &str) {
    let mut m = line.trim_end_matches(['\n', '\r']);
    // the prefix only where dnsmasq writes it (after the 15-character time and a space), so no name in a message can
    // pass for one
    if let Some(rest) = m.get(16..).filter(|r| r.starts_with("dnsmasq")) {
        if let Some(j) = rest.find("]: ").filter(|&j| !rest[..j].contains(' ')) {
            m = &rest[j + 3..];
        }
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let after_proto = ["UDP ", "TCP "].iter().find_map(|p| m.strip_prefix(p)).unwrap_or(m);
    let mut serial = "";
    if let Some((s, rest)) = after_proto.split_once(' ').filter(|(s, _)| digits(s)) {
        serial = s;
        m = rest;
        if let Some((from, rest)) = m.split_once(' ') {
            if from.rsplit_once('/').is_some_and(|(_, port)| digits(port)) {
                m = rest;
            }
        }
    }
    (serial, m)
}

/// Whether a message is one of `log-queries`' lines (dnsmasq's cache.c, log_query: `SOURCE NAME VERB DEST`): those carry
/// the names looked up and stay in this process. Anything else dnsmasq says (its start, its servers, a warning) goes back
/// to the journal, where it went before the switch. When in doubt a line counts as a query line: losing a line of
/// dnsmasq's from the journal costs less than a name reaching it. NetworkManager's journal filter
/// (cli/dnsnames.rs, `FILTERS`) is the same rule for when dnsmasq falls back to syslog.
pub fn is_query(msg: &str) -> bool {
    let mut words = msg.split(' ');
    let (a, b, c) = (words.next().unwrap_or(""), words.next().unwrap_or(""), words.next().unwrap_or(""));
    // query[A], dnssec-query[DS], a hosts file's name with its type
    let source = a.split('[').next().unwrap_or(a);
    matches!(source, "query" | "forwarded" | "reply" | "cached" | "cached-stale" | "config" | "DHCP" | "auth" | "validation" | "<unknown>")
        || source.starts_with("dnssec-")
        || source.starts_with('/')
        || matches!((a, b), ("ipset" | "nftset", "add") | ("non-query", "opcode"))
        || (!a.is_empty() && !b.is_empty() && matches!(c, "is" | "to" | "from"))
}

/// A DNS name as it may be kept: letters, digits, `-`, `_` and dots, lower-cased; anything else (escapes, spaces, a
/// hostile resolver's control characters) is no name.
fn clean_name(n: &str) -> Option<String> {
    let n = n.trim_end_matches('.');
    if n.is_empty() || n.len() > MAX_NAME || !n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return None;
    }
    Some(n.to_ascii_lowercase())
}

impl Parser {
    /// The answer a line gives, if it gives an address; every line is fed, so a chain ends at the first line not part of it.
    pub fn line(&mut self, line: &str) -> Option<Answer> {
        let (serial, m) = message(line);
        let parts: Vec<&str> = m.split(' ').collect();
        // "reply NAME is VALUE", "cached NAME is VALUE", "cached-stale ...", "/etc/hosts NAME is VALUE"
        let answer =
            parts.len() == 4 && parts[2] == "is" && (matches!(parts[0], "reply" | "cached" | "cached-stale") || parts[0].starts_with('/'));
        if !answer {
            self.chain = None;
            return None;
        }
        let (name, value) = (parts[1], parts[3]);
        if name.parse::<IpAddr>().is_ok() {
            // a reverse lookup's answer (address is name): not a destination
            self.chain = None;
            return None;
        }
        let Some(name) = clean_name(name) else {
            self.chain = None;
            return None;
        };
        let alias = value == "<CNAME>";
        let head = match self.chain.take() {
            Some((s, head, last, was_alias)) if s == serial && (was_alias || last == name) => head,
            _ => name.clone(),
        };
        self.chain = Some((serial.to_owned(), head.clone(), name, alias));
        let addr: IpAddr = value.parse().ok()?;
        let addr = crate::gonet::canonical(addr);
        if addr.is_unspecified() || addr.is_loopback() {
            return None; // a blocked name (0.0.0.0) or this computer: never a destination the connection watch reports
        }
        Some(Answer { name: head, addr })
    }
}

struct Entry {
    name: String,
    /// When the answer came (the last time, if it came again).
    seen: Instant,
    /// A connection to the address was established at the last look.
    in_use: bool,
}

/// The address-to-name map, in memory only and bounded: see the module's comment for how long an entry stays. Only the
/// connection watch holds it; the reader's answers reach it through a bounded queue, taken at each look.
pub struct Names {
    by_addr: HashMap<IpAddr, Entry>,
    cap: usize,
    grace: Duration,
    /// The reader thread's answers ([`start`]), each with the time it was read.
    feed: Option<Receiver<(Answer, Instant)>>,
}

impl Default for Names {
    fn default() -> Names {
        Names::new(CAP, GRACE)
    }
}

impl Names {
    pub fn new(cap: usize, grace: Duration) -> Names {
        Names { by_addr: HashMap::new(), cap: cap.max(1), grace, feed: None }
    }

    /// The map the reader's answers come into.
    fn fed(feed: Receiver<(Answer, Instant)>) -> Names {
        Names { feed: Some(feed), ..Names::default() }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_addr.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.by_addr.is_empty()
    }

    /// Remembers an answer. At the bound, answers past their grace go first, then the oldest answer no connection uses,
    /// then the oldest of all.
    pub fn learn(&mut self, a: Answer, now: Instant) {
        if let Some(e) = self.by_addr.get_mut(&a.addr) {
            e.name = a.name;
            e.seen = now;
            return;
        }
        if self.by_addr.len() >= self.cap {
            let grace = self.grace;
            self.by_addr.retain(|_, e| e.in_use || now.saturating_duration_since(e.seen) < grace);
        }
        if self.by_addr.len() >= self.cap {
            let oldest = |idle: bool| self.by_addr.iter().filter(|(_, e)| !idle || !e.in_use).min_by_key(|(_, e)| e.seen).map(|(k, _)| *k);
            if let Some(k) = oldest(true).or_else(|| oldest(false)) {
                self.by_addr.remove(&k);
            }
        }
        self.by_addr.insert(a.addr, Entry { name: a.name, seen: now, in_use: false });
    }

    /// Feeds one log line (the reader's work, for the tests of the map).
    #[cfg(test)]
    pub fn line(&mut self, p: &mut Parser, line: &str, now: Instant) {
        if let Some(a) = p.line(line) {
            self.learn(a, now);
        }
    }

    /// The name an address was given, if it is still kept.
    pub fn name(&self, addr: &IpAddr) -> Option<&str> {
        self.by_addr.get(&crate::gonet::canonical(*addr)).map(|e| e.name.as_str())
    }

    /// The connection watch's look: the answers read since the last look are taken first; `established` are the remote
    /// addresses with an established connection now. An address in it is kept as long as it stays there; one that was
    /// there and is gone is forgotten; one never used is forgotten after the grace.
    pub fn connections(&mut self, established: &HashSet<IpAddr>, now: Instant) {
        while let Some((a, read)) = self.feed.as_ref().and_then(|f| f.try_recv().ok()) {
            self.learn(a, read);
        }
        let grace = self.grace;
        self.by_addr.retain(|a, e| {
            let up = established.contains(a);
            let keep = up || (!e.in_use && now.saturating_duration_since(e.seen) < grace);
            e.in_use = up;
            keep
        });
    }
}

// ---- the feed

/// systemd's name for the FIFO it hands over (`heimdall-dns-names.socket`, `FileDescriptorName=`).
pub const FD_NAME: &str = "dns-names";

/// journald's socket for structured lines (systemd's native protocol).
pub const JOURNAL: &str = "/run/systemd/journal/socket";

/// The longest line read: dnsmasq's messages are at most 1 KiB; a longer run without a newline is dropped up to the next.
const MAX_LINE: usize = 4096;

/// The reader stopped; the daemon then ends non-zero (Restart=on-failure, and the socket starts it again too).
static FAILED: AtomicBool = AtomicBool::new(false);

/// Whether the reader stopped.
pub fn failed() -> bool {
    FAILED.load(Ordering::Relaxed)
}

/// The descriptors systemd passed (sd_listen_fds(3): `LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`, from fd 3): every one,
/// and the one named [`FD_NAME`]. None when they were meant for another process.
fn passed(pid: Option<&str>, fds: Option<&str>, names: Option<&str>, me: u32) -> (Vec<i32>, Option<i32>) {
    const FIRST: i32 = 3;
    let n = match (pid.and_then(|p| p.parse::<u32>().ok()), fds.and_then(|f| f.parse::<i32>().ok())) {
        (Some(p), Some(n)) if p == me && (1..=64).contains(&n) => n,
        _ => return (Vec::new(), None),
    };
    let ours = names.and_then(|s| s.split(':').position(|x| x == FD_NAME)).and_then(|i| i32::try_from(i).ok()).filter(|&i| i < n);
    ((FIRST..FIRST + n).collect(), ours.map(|i| FIRST + i))
}

/// The FIFO systemd handed this daemon while `heimdalld dns-names` is on. Every descriptor passed is made close-on-exec and
/// the variables are removed, so no program heimdalld starts inherits either. Called first, before the daemon opens any
/// descriptor of its own or starts a thread; a descriptor that is not a FIFO is left alone, never taken or closed.
pub fn listened() -> Option<OwnedFd> {
    let var = |k: &str| std::env::var(k).ok();
    let (all, ours) =
        passed(var("LISTEN_PID").as_deref(), var("LISTEN_FDS").as_deref(), var("LISTEN_FDNAMES").as_deref(), std::process::id());
    for k in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        std::env::remove_var(k);
    }
    for fd in all {
        // SAFETY: borrowed only for this call; on a descriptor that is not open it fails and changes nothing
        let _ = rustix::io::fcntl_setfd(unsafe { BorrowedFd::borrow_raw(fd) }, rustix::io::FdFlags::CLOEXEC);
    }
    let raw = ours?;
    // SAFETY: borrowed only to look at it; fstat of a descriptor that is not open fails
    let st = rustix::fs::fstat(unsafe { BorrowedFd::borrow_raw(raw) }).ok()?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Fifo {
        return None;
    }
    // SAFETY: an open FIFO systemd passed to this process (LISTEN_PID), which nothing else in it owns
    Some(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// dnsmasq's other lines back to the journal, as `dnsmasq` (its own lines went there before the switch). Sent without
/// waiting: a line journald cannot take at once is dropped.
pub struct Journal {
    sock: Option<UnixDatagram>,
    to: PathBuf,
}

impl Journal {
    pub fn new(to: impl Into<PathBuf>) -> Journal {
        let sock = UnixDatagram::unbound().ok().filter(|s| s.set_nonblocking(true).is_ok());
        Journal { sock, to: to.into() }
    }

    pub fn send(&self, msg: &str) {
        if let Some(s) = &self.sock {
            let rec = format!("PRIORITY={}\nSYSLOG_FACILITY=3\nSYSLOG_IDENTIFIER=dnsmasq\nMESSAGE={msg}\n", priority(msg));
            let _ = s.send_to(rec.as_bytes(), &self.to);
        }
    }
}

/// A warning (4) where dnsmasq's words say so, else information (6): the lines it writes to a file carry no level.
fn priority(msg: &str) -> u8 {
    let m = msg.to_ascii_lowercase();
    let warning = ["warning", "fail", "error", "attack", "refused", "cannot", "lost", "maximum number"].iter().any(|w| m.contains(w));
    if warning {
        4
    } else {
        6
    }
}

/// One line read: its answer to `answers` (dropped, never waited for, when the queue is full), any line that is no query
/// line to `other`. A line that is not text is no line of dnsmasq's and goes nowhere.
fn take(p: &mut Parser, raw: &[u8], answers: Option<&SyncSender<(Answer, Instant)>>, other: &mut dyn FnMut(&str)) {
    let Ok(text) = std::str::from_utf8(raw) else {
        p.line(""); // (it ends a chain)
        return;
    };
    let answer = p.line(text);
    let (_, msg) = message(text);
    if is_query(msg) {
        if let (Some(a), Some(q)) = (answer, answers) {
            let _ = q.try_send((a, Instant::now()));
        }
    } else if !msg.is_empty() {
        other(msg);
    }
}

/// Reads dnsmasq's log from the FIFO until it ends: see [`take`] for where each line goes. It waits on nothing but the
/// FIFO, so a busy daemon never holds dnsmasq up. Ok at the FIFO's end (only a read-only end has one: systemd's is
/// read-write), the error when it cannot be read.
pub fn read_feed(
    fifo: BorrowedFd<'_>,
    answers: Option<&SyncSender<(Answer, Instant)>>,
    other: &mut dyn FnMut(&str),
) -> std::io::Result<()> {
    use rustix::io::Errno;
    let mut p = Parser::default();
    let mut buf = vec![0u8; 64 << 10];
    let mut line: Vec<u8> = Vec::with_capacity(1024);
    let mut too_long = false;
    loop {
        let n = match rustix::io::read(fifo, &mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(Errno::AGAIN) => {
                // systemd's end is non-blocking: sleep in poll(2) until dnsmasq writes
                let mut fds = [rustix::event::PollFd::new(&fifo, rustix::event::PollFlags::IN)];
                match rustix::event::poll(&mut fds, None) {
                    Ok(_) | Err(Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        };
        for chunk in buf[..n].split_inclusive(|&b| b == b'\n') {
            let (part, end) = match chunk.split_last() {
                Some((b'\n', part)) => (part, true),
                _ => (chunk, false),
            };
            if !too_long {
                if line.len() + part.len() > MAX_LINE {
                    too_long = true;
                    line.clear();
                } else {
                    line.extend_from_slice(part);
                }
            }
            if end {
                if !too_long {
                    take(&mut p, &line, answers, other);
                }
                line.clear();
                too_long = false;
            }
        }
    }
}

/// Starts reading the FIFO on a thread of its own, its other lines to the journal. When the reading stops (an error, a
/// panic), heimdalld stops (SIGTERM to itself, then a non-zero exit) and systemd starts it again with the FIFO. The map
/// the connection watch reads, when it runs (`watch`); without it the lines are read all the same, since dnsmasq waits
/// for them.
pub fn start(fifo: OwnedFd, watch: bool) -> std::io::Result<Option<Names>> {
    let (tx, rx) = std::sync::mpsc::sync_channel(CAP);
    let tx = watch.then_some(tx);
    std::thread::Builder::new().name("dns-names".into()).spawn(move || {
        let journal = Journal::new(JOURNAL);
        let read =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_feed(fifo.as_fd(), tx.as_ref(), &mut |m: &str| journal.send(m))));
        let why = match read {
            Ok(Ok(())) => "it ended".to_string(),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "the reader failed".to_string(),
        };
        FAILED.store(true, Ordering::Relaxed);
        eprintln!("heimdalld-rs: stopped reading the DNS cache's query log ({why}); stopping, so systemd starts heimdalld again with it");
        let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM);
    })?;
    Ok(watch.then(|| Names::fed(rx)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A case: what it shows, the lines fed in order, the answers (name, address) expected from them.
    type Case<'a> = (&'a str, &'a [&'a str], &'a [(&'a str, &'a str)]);

    #[test]
    fn parses_dnsmasq_lines() {
        let cases: &[Case] = &[
            ("a plain reply", &["reply www.example.com is 192.0.2.10"], &[("www.example.com", "192.0.2.10")]),
            (
                "the prefix dnsmasq writes to a file",
                &["Dec  2 03:50:12 dnsmasq[812]: reply www.example.com is 2001:db8::10"],
                &[("www.example.com", "2001:db8::10")],
            ),
            (
                "an answer from the cache, upper case and a trailing dot",
                &["cached WWW.Example.COM. is 192.0.2.11"],
                &[("www.example.com", "192.0.2.11")],
            ),
            ("a stale cached answer", &["cached-stale old.example.com is 192.0.2.12"], &[("old.example.com", "192.0.2.12")]),
            ("the hosts file", &["/etc/hosts printer.example.net is 198.51.100.7"], &[("printer.example.net", "198.51.100.7")]),
            (
                "a CNAME chain gives the name asked for",
                &[
                    "query[A] www.example.com from 127.0.0.1",
                    "forwarded www.example.com to 198.51.100.53",
                    "reply www.example.com is <CNAME>",
                    "reply edge.example.net is <CNAME>",
                    "reply node.cdn.example.net is 192.0.2.20",
                    "reply node.cdn.example.net is 192.0.2.21",
                ],
                &[("www.example.com", "192.0.2.20"), ("www.example.com", "192.0.2.21")],
            ),
            (
                "a chain ends at the next query",
                &["reply a.example.com is <CNAME>", "query[A] b.example.net from 127.0.0.1", "reply b.example.net is 192.0.2.30"],
                &[("b.example.net", "192.0.2.30")],
            ),
            (
                "an unrelated answer after a finished chain is its own",
                &["reply a.example.com is <CNAME>", "reply c.example.net is 192.0.2.31", "reply d.example.org is 192.0.2.32"],
                &[("a.example.com", "192.0.2.31"), ("d.example.org", "192.0.2.32")],
            ),
            (
                "log-queries=extra: serial and requestor",
                &[
                    "Dec  2 03:50:13 dnsmasq[812]: 41 127.0.0.1/53012 query[AAAA] www.example.com from 127.0.0.1",
                    "Dec  2 03:50:13 dnsmasq[812]: 41 127.0.0.1/53012 reply www.example.com is <CNAME>",
                    "Dec  2 03:50:13 dnsmasq[812]: 41 127.0.0.1/53012 reply cdn.example.net is 2001:db8::20",
                ],
                &[("www.example.com", "2001:db8::20")],
            ),
            (
                "extra: another serial does not continue a chain",
                &["7 127.0.0.1/1000 reply a.example.com is <CNAME>", "8 127.0.0.1/1001 reply b.example.net is 192.0.2.40"],
                &[("b.example.net", "192.0.2.40")],
            ),
            (
                "log-queries=proto: the protocol first, as dnsmasq writes it",
                &["UDP 9 127.0.0.1/1002 reply p.example.com is 192.0.2.41"],
                &[("p.example.com", "192.0.2.41")],
            ),
            (
                "extra: a line without the requestor",
                &["10 reply q.example.com is <CNAME>", "10 reply r.example.net is 192.0.2.42"],
                &[("q.example.com", "192.0.2.42")],
            ),
            (
                "no address: NXDOMAIN, NODATA, other records, the block list",
                &[
                    "reply gone.example.com is NXDOMAIN",
                    "reply v6.example.com is NODATA-IPv6",
                    "reply svc.example.com is <HTTPS>",
                    "config blocked.example.com is NXDOMAIN",
                    "config blocked.example.net is 0.0.0.0",
                ],
                &[],
            ),
            (
                "a blocked name's 0.0.0.0, loopback and a reverse lookup are no destinations",
                &["reply sink.example.com is 0.0.0.0", "/etc/hosts localhost is 127.0.0.1", "reply 192.0.2.50 is host.example.com"],
                &[],
            ),
            (
                "a name with characters DNS names do not have is dropped",
                &["reply bad\u{1b}[31m.example.com is 192.0.2.60", "reply has space.example.com is 192.0.2.61"],
                &[],
            ),
            ("an IPv4-mapped address is kept as IPv4", &["reply m.example.com is ::ffff:192.0.2.70"], &[("m.example.com", "192.0.2.70")]),
            ("other lines", &["started, version 2.93 cachesize 2000", "", "reply", "reply x is"], &[]),
        ];
        for (what, lines, want) in cases {
            let mut p = Parser::default();
            let got: Vec<(String, String)> =
                lines.iter().filter_map(|l| p.line(l)).map(|a| (a.name, crate::sources::net::ip_text(&a.addr))).collect();
            let want: Vec<(String, String)> = want.iter().map(|(n, a)| (n.to_string(), a.to_string())).collect();
            assert_eq!(got, want, "{what}");
        }
        let long = format!("reply {}.example.com is 192.0.2.80", "a".repeat(250));
        assert_eq!(Parser::default().line(&long), None, "a name longer than DNS allows");
    }

    #[test]
    fn an_unused_answer_goes_after_the_grace() {
        let t0 = Instant::now();
        let mut m = Names::new(16, Duration::from_secs(300));
        m.learn(Answer { name: "a.example.com".into(), addr: ip("192.0.2.1") }, t0);
        m.connections(&HashSet::new(), t0 + Duration::from_secs(299));
        assert_eq!(m.name(&ip("192.0.2.1")), Some("a.example.com"));
        m.connections(&HashSet::new(), t0 + Duration::from_secs(300));
        assert_eq!(m.name(&ip("192.0.2.1")), None, "kept past the grace with no connection");
        assert!(m.is_empty());
    }

    #[test]
    fn a_used_answer_lives_as_long_as_its_connection() {
        let t0 = Instant::now();
        let mut m = Names::new(16, Duration::from_secs(300));
        m.learn(Answer { name: "a.example.com".into(), addr: ip("192.0.2.1") }, t0);
        let up = HashSet::from([ip("192.0.2.1")]);
        m.connections(&up, t0 + Duration::from_secs(10));
        m.connections(&up, t0 + Duration::from_secs(3600));
        assert_eq!(m.name(&ip("192.0.2.1")), Some("a.example.com"), "an hour-long connection keeps its name");
        m.connections(&HashSet::new(), t0 + Duration::from_secs(3610));
        assert_eq!(m.name(&ip("192.0.2.1")), None, "kept after its connection was gone");
        // gone at once, even within the grace
        m.learn(Answer { name: "b.example.com".into(), addr: ip("192.0.2.2") }, t0);
        m.connections(&HashSet::from([ip("192.0.2.2")]), t0 + Duration::from_secs(1));
        m.connections(&HashSet::new(), t0 + Duration::from_secs(2));
        assert_eq!(m.name(&ip("192.0.2.2")), None, "kept after its connection closed, inside the grace");
    }

    #[test]
    fn the_map_is_bounded() {
        let t0 = Instant::now();
        let s = |i: usize| t0 + Duration::from_secs(i as u64);
        let mut m = Names::new(3, Duration::from_secs(300));
        for (i, a) in ["192.0.2.1", "192.0.2.2", "192.0.2.3"].iter().enumerate() {
            m.learn(Answer { name: format!("n{i}.example.com"), addr: ip(a) }, s(i));
        }
        // the oldest is in use: the oldest idle one goes instead
        m.connections(&HashSet::from([ip("192.0.2.1")]), s(4));
        m.learn(Answer { name: "n4.example.com".into(), addr: ip("192.0.2.4") }, s(5));
        assert_eq!(m.len(), 3);
        assert_eq!(m.name(&ip("192.0.2.1")), Some("n0.example.com"), "an answer in use was dropped first");
        assert_eq!(m.name(&ip("192.0.2.2")), None, "the oldest idle answer stayed");
        // answers past their grace go before any other
        m.learn(Answer { name: "n5.example.com".into(), addr: ip("192.0.2.5") }, s(400));
        assert_eq!(m.len(), 2, "the two idle answers past the grace were not dropped: {:?}", m.by_addr.keys().collect::<Vec<_>>());
        // all in use: the oldest of all goes
        let mut m = Names::new(2, Duration::from_secs(300));
        m.learn(Answer { name: "x.example.com".into(), addr: ip("192.0.2.1") }, s(0));
        m.learn(Answer { name: "y.example.com".into(), addr: ip("192.0.2.2") }, s(1));
        m.connections(&HashSet::from([ip("192.0.2.1"), ip("192.0.2.2")]), s(2));
        m.learn(Answer { name: "z.example.com".into(), addr: ip("192.0.2.3") }, s(3));
        assert_eq!((m.len(), m.name(&ip("192.0.2.1")), m.name(&ip("192.0.2.3"))), (2, None, Some("z.example.com")));
        // a repeated answer is refreshed, not added
        let mut m = Names::new(2, Duration::from_secs(300));
        m.learn(Answer { name: "x.example.com".into(), addr: ip("192.0.2.1") }, s(0));
        m.learn(Answer { name: "w.example.com".into(), addr: ip("192.0.2.1") }, s(200));
        m.connections(&HashSet::new(), s(400));
        assert_eq!((m.len(), m.name(&ip("192.0.2.1"))), (1, Some("w.example.com")), "the refreshed answer's grace starts again");
    }

    /// The lines dnsmasq's log_query writes (cache.c, one per branch), with and without `extra`'s and `proto`'s heads, and
    /// dnsmasq's other lines: the query lines stay here, the others go back to the journal.
    const QUERY_LINES: &[&str] = &[
        "query[A] www.example.com from 127.0.0.1",
        "query[type=65] www.example.com from ::1",
        "query www.example.com from 127.0.0.1",
        "forwarded www.example.com to 198.51.100.53",
        "forwarded www.example.com to 198.51.100.53#5353",
        "dnssec-query[DS] example.com to 198.51.100.53",
        "dnssec-retry[DNSKEY] example.com to 198.51.100.53",
        "reply www.example.com is <CNAME>",
        "reply cdn.example.net is 192.0.2.10",
        "reply gone.example.com is NXDOMAIN",
        "reply error is SERVFAIL",
        "reply query is duplicate",
        "reply 192.0.2.50 is host.example.com",
        "cached www.example.com is 192.0.2.10",
        "cached-stale old.example.com is 192.0.2.12",
        "config blocked.example.net is 0.0.0.0",
        "config blocked.example.com is NXDOMAIN",
        "DHCP laptop.lan is 192.0.2.30",
        "auth zone.example.org is 192.0.2.31",
        "/etc/hosts printer.example.net is 198.51.100.7",
        "/var/lib/hosts.d/extra printer.example.net is 198.51.100.8",
        "<unknown> stray.example.net is 198.51.100.9",
        "validation example.com is SECURE",
        "ipset add blocked 192.0.2.40 tracker.example.com",
        "nftset add inet#filter#blocked 192.0.2.41 tracker.example.com",
        "non-query opcode 5 from 127.0.0.1",
        "41 127.0.0.1/53012 query[AAAA] www.example.com from 127.0.0.1",
        "41 127.0.0.1/53012 reply cdn.example.net is 2001:db8::20",
        "UDP 9 127.0.0.1/1002 reply p.example.com is 192.0.2.41",
        "TCP 12 ::1/40000 forwarded www.example.com to 198.51.100.53",
        "10 reply q.example.com is <CNAME>",
    ];

    const OTHER_LINES: &[&str] = &[
        "started, version 2.93 cachesize 2000",
        "compile time options: IPv6 GNU-getopt DBus no-UBus i18n IDN2 DHCP DHCPv6 no-Lua TFTP conntrack ipset nftset auth DNSSEC",
        "DBus support enabled: connected to system bus",
        "using nameserver 198.51.100.53#53",
        "using nameserver 198.51.100.54#53 for domain corp.example",
        "read /etc/hosts - 3 names",
        "cleared cache",
        "warning: no upstream servers configured",
        "possible DNS-rebind attack detected: rebind.example.net",
        "reducing DNS packet size for nameserver 198.51.100.53 to 1280",
        "Maximum number of concurrent DNS queries reached (max: 150)",
        "log failed: Broken pipe",
        "overflow: 3 log entries lost",
        "exiting on receipt of SIGTERM",
    ];

    #[test]
    fn tells_query_lines_from_the_others() {
        for l in QUERY_LINES {
            assert!(is_query(message(l).1), "a query line counted as another: {l}");
            let prefixed = format!("Dec  2 03:50:12 dnsmasq[812]: {l}");
            assert!(is_query(message(&prefixed).1), "a query line counted as another: {prefixed}");
        }
        for l in OTHER_LINES {
            assert!(!is_query(message(l).1), "another line counted as a query: {l}");
        }
        // NetworkManager's journal filters, for dnsmasq's fallback to syslog (whose messages have no file prefix), say the
        // same of every line, and leave NetworkManager's own lines alone
        let filters: Vec<regex::Regex> = crate::cli::dnsnames::FILTERS.iter().map(|f| regex::Regex::new(f).unwrap()).collect();
        let filtered = |m: &str| filters.iter().any(|r| r.is_match(m));
        for l in QUERY_LINES.iter().chain(OTHER_LINES) {
            assert_eq!(filtered(l), is_query(message(l).1), "the filters and the reader differ on: {l}");
        }
        for l in [
            "<info>  [1764680000.1234] dhcp4 (wlan0): state changed new lease, address=192.0.2.5",
            "<info>  [1764680000.2345] policy: set 'home' (wlan0) as default for IPv4 routing and DNS",
            "<warn>  [1764680000.3456] dns-mgr: plugin dnsmasq child quit unexpectedly; refresh DNS",
            "<info>  [1764680000.4567] dnsmasq[0x5581]: starting dnsmasq...",
        ] {
            assert!(!filtered(l), "a line of NetworkManager's filtered: {l}");
        }
        assert_eq!(priority("warning: no upstream servers configured"), 4);
        assert_eq!(priority("possible DNS-rebind attack detected: rebind.example.net"), 4);
        assert_eq!(priority("started, version 2.93 cachesize 2000"), 6);
    }

    #[test]
    fn finds_the_fifo_systemd_passed() {
        let me = 4242;
        // LISTEN_PID, LISTEN_FDS, LISTEN_FDNAMES; every descriptor passed, ours
        type Case<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>, (Vec<i32>, Option<i32>));
        let cases: &[Case] = &[
            (Some("4242"), Some("1"), Some("dns-names"), (vec![3], Some(3))),
            (Some("4242"), Some("2"), Some("other:dns-names"), (vec![3, 4], Some(4))),
            (Some("4242"), Some("1"), Some("other"), (vec![3], None)),
            (Some("4242"), Some("1"), None, (vec![3], None)),
            (Some("4243"), Some("1"), Some("dns-names"), (vec![], None)), // meant for another process
            (None, Some("1"), Some("dns-names"), (vec![], None)),
            (Some("4242"), Some("0"), Some(""), (vec![], None)),
            (Some("4242"), Some("x"), Some("dns-names"), (vec![], None)),
            (Some("4242"), Some("1"), Some("other:dns-names"), (vec![3], None)), // a name past the count
        ];
        for (pid, fds, names, want) in cases {
            assert_eq!(&passed(*pid, *fds, *names, me), want, "{pid:?} {fds:?} {names:?}");
        }
    }

    /// The feed with a fake writer: dnsmasq's lines into a FIFO, the answers out of the reader, the other lines to a
    /// stand-in journal and no name with them. With the connection watch taking nothing (a queue of 2, full), the writer
    /// still writes far more than a pipe holds without waiting: the reader drains whatever the daemon does.
    #[test]
    fn reads_the_fifo_and_never_holds_the_writer_up() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("heimdall-dnsfeed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("queries");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a plain mkfifo(3) on a path of this test's own folder
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let journal_path = dir.join("journal");
        let journal_in = UnixDatagram::bind(&journal_path).unwrap();
        journal_in.set_nonblocking(true).unwrap();
        // the reader's end read-only and non-blocking (systemd's is read-write and non-blocking): the writer's close ends it
        let rd = rustix::fs::open(&fifo, rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK, rustix::fs::Mode::empty()).unwrap();
        // the writer's end opened first: a FIFO no writer has opened yet reads as ended
        let mut w = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        let jp = journal_path.clone();
        let reader = std::thread::spawn(move || {
            let journal = Journal::new(jp);
            read_feed(rd.as_fd(), Some(&tx), &mut |m: &str| journal.send(m))
        });
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let p = "Dec  2 03:50:12 dnsmasq[812]: ";
            for l in [
                "started, version 2.93 cachesize 2000",
                "query[A] www.example.com from 127.0.0.1",
                "forwarded www.example.com to 198.51.100.53",
                "reply www.example.com is <CNAME>",
                "reply edge.example.net is 192.0.2.10",
                "using nameserver 198.51.100.53#53",
            ] {
                w.write_all(format!("{p}{l}\n").as_bytes()).unwrap();
            }
            // a line longer than any of dnsmasq's is dropped, and the next one still read
            w.write_all(format!("{p}reply {}.example.com is 192.0.2.11\n", "a".repeat(5000)).as_bytes()).unwrap();
            w.write_all(format!("{p}cleared cache\n").as_bytes()).unwrap();
            // 2 MiB of answers nobody takes
            let many: String = (0..40000).map(|i| format!("{p}reply n{i}.example.org is 192.0.2.{}\n", i % 250)).collect();
            w.write_all(many.as_bytes()).unwrap();
            let _ = done_tx.send(many.len());
        });
        let written = done_rx.recv_timeout(Duration::from_secs(60)).expect("the writer was held up: the reader stopped draining");
        assert!(written > 2 << 20, "{written}");
        reader.join().unwrap().unwrap();
        let got: Vec<(String, IpAddr)> = rx.try_iter().map(|(a, _)| (a.name, a.addr)).collect();
        assert_eq!(got.first(), Some(&("www.example.com".to_string(), "192.0.2.10".parse().unwrap())));
        assert_eq!(got.len(), 2, "the queue is bounded: {got:?}");
        let mut journal = Vec::new();
        let mut b = [0u8; 2048];
        while let Ok(n) = journal_in.recv(&mut b) {
            journal.push(String::from_utf8_lossy(&b[..n]).into_owned());
        }
        let messages: Vec<&str> = journal.iter().filter_map(|r| r.lines().find_map(|l| l.strip_prefix("MESSAGE="))).collect();
        assert_eq!(messages, ["started, version 2.93 cachesize 2000", "using nameserver 198.51.100.53#53", "cleared cache"]);
        assert!(journal.iter().all(|r| r.contains("SYSLOG_IDENTIFIER=dnsmasq\n") && !r.contains("example")), "{journal:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
