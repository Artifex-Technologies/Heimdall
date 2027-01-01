//! How it is noticed that heimdalld stands still, or ended without being told to (HEI-130).
//!
//! The word systemd waits for (WatchdogSec= in heimdall.service): the loop gives it by going on, and nothing else does, as a
//! thread beside the loop would go on giving it while the loop stands still. Without it systemd ends heimdalld and starts it
//! again. And a mark in the daemon's folder, there while it runs: the next start finds it when nobody had told the last one to
//! end.

use crate::cli::respond::parse_stat;
use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::{Duration, Instant};

/// Says something to the manager of the unit this runs in ("READY=1", "WATCHDOG=1"), through the socket it gave
/// (NOTIFY_SOCKET). False when that did not get there; a manager too busy to take it is waited for as long as `longest`.
pub fn tell(socket: &OsStr, what: &str, longest: Duration) -> bool {
    let at = match socket.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(socket),
    };
    let sent = at.and_then(|at| {
        let s = UnixDatagram::unbound()?;
        s.set_write_timeout(Some(longest))?;
        s.send_to_addr(what.as_bytes(), &at)
    });
    sent.is_ok()
}

struct Word {
    socket: OsString,
    every: Duration,
    next: Instant,
}

thread_local! {
    /// The loop's thread has it alone: what another thread does is no sign that the loop goes on.
    static WORD: RefCell<Option<Word>> = const { RefCell::new(None) };
}

/// Takes what systemd left in the environment, so that no program heimdalld starts can speak for it. From here on this thread
/// gives the word (`alive`); how often it is due, or None when nobody waits for one.
pub fn begin() -> Option<Duration> {
    let take = |name: &str| {
        let v = std::env::var(name).ok();
        std::env::remove_var(name);
        v
    };
    let (socket, usec, pid) = (take("NOTIFY_SOCKET"), take("WATCHDOG_USEC"), take("WATCHDOG_PID"));
    // (another process's: meant for a program that started this one)
    let ours = pid.is_none_or(|p| p == std::process::id().to_string());
    listen_to(&socket.filter(|_| ours)?, usec?.parse().ok()?)
}

fn listen_to(socket: &str, usec: u64) -> Option<Duration> {
    let every = Duration::from_micros(usec / 4);
    WORD.set((usec > 0).then(|| Word { socket: socket.into(), every, next: Instant::now() }));
    (usec > 0).then_some(every)
}

/// The loop goes on: systemd is told, when that is due. Said once a turn, before each source and between two alerts.
pub fn alive() {
    WORD.with_borrow_mut(|w| {
        let Some(w) = w else { return };
        if Instant::now() >= w.next {
            // (what did not get there is tried again soon, and not at the next call: each try can wait)
            let there = tell(&w.socket, "WATCHDOG=1", Duration::from_millis(100));
            let pause = if there { w.every } else { w.every / 10 };
            w.next = Instant::now() + pause;
        }
    });
}

/// The alert when the last run ended without being told to.
pub const CODE_ENDED: &str = "daemon_ended_unasked";
/// It is raised at most this often (seconds): something that ends heimdalld again and again fills no log.
const AGAIN: u64 = 3600;

/// A file in the daemon's folder while it runs: which start of the computer it belongs to, how many seconds after that an
/// unasked end was told last ("never"), and whose it is (a process's id and its start). One that is started by hand beside the
/// service, and writes to the same folder, leaves the service's alone and has none (HEI-136).
pub struct Mark {
    path: Option<String>,
    /// The last run left its own behind, and that is to be told.
    pub tell: bool,
    /// What the file says around when it was told; and this start, in seconds after the computer's.
    boot: String,
    whose: String,
    up: u64,
}

impl Mark {
    pub fn set(dir: &str) -> Mark {
        let kernel = |path: &str| crate::state::kernel_text(path).unwrap_or_default();
        let up = kernel("/proc/uptime").split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0);
        Mark::set_at(dir, kernel("/proc/sys/kernel/random/boot_id").trim(), up)
    }

    /// Left behind: this run ends because something could not start, and the next one that can go on tells it (HEI-147).
    pub fn leave(self) {
        std::mem::forget(self);
    }

    fn set_at(dir: &str, boot: &str, up: u64) -> Mark {
        let path = format!("{dir}/running");
        let left = crate::state::read_text(&path).unwrap_or_default();
        let mut words = left.split_whitespace();
        let (left_boot, left_told) = (words.next(), words.next());
        let mut number = || words.next().and_then(|w| w.parse::<u64>().ok());
        let (me, whose) = (u64::from(std::process::id()), number().zip(number()));
        if left_boot == Some(boot) && whose.is_some_and(|(pid, start)| pid != me && goes_on(pid, start)) {
            return Mark { path: None, tell: false, boot: String::new(), whose: String::new(), up };
        }
        // (one from before the computer started again says nothing: it may have lost its power)
        let told = left_told.filter(|_| left_boot == Some(boot)).map(|told| told.parse::<u64>().ok());
        let tell = told.is_some_and(|t| t.is_none_or(|t| up.saturating_sub(t) >= AGAIN));
        let start = process(me, "stat").and_then(|s| parse_stat(&s)).map_or(0, |(_, start)| start);
        let m = Mark { path: Some(path), tell, boot: boot.into(), whose: format!("{me} {start}"), up };
        m.write(told.flatten());
        m
    }

    fn write(&self, told: Option<u64>) {
        let told = told.map_or("never".to_string(), |t| t.to_string());
        if let Some(path) = &self.path {
            let _ = crate::state::write_atomic(path, format!("{} {told} {}\n", self.boot, self.whose).as_bytes(), 0o600);
        }
    }

    /// It was told. (Not before: a start that gets no further leaves it to the next.)
    pub fn told(&self) {
        self.write(Some(self.up));
    }
}

fn process(pid: u64, file: &str) -> Option<String> {
    Some(crate::gotext::lossy(&crate::state::kernel(format!("/proc/{pid}/{file}")).ok()?))
}

/// Whether the process that began at `start` still runs, and is not at its end: one that was killed while it waits for a drive
/// stays until that answers, but does nothing more.
fn goes_on(pid: u64, start: u64) -> bool {
    let now = process(pid, "stat").and_then(|s| parse_stat(&s));
    now.is_some_and(|(state, began)| began == start && !matches!(state, 'Z' | 'X')) && !killed(&process(pid, "status").unwrap_or_default())
}

/// Whether a SIGKILL waits for the process with this /proc/PID/status (signals as bits, the first is 1).
fn killed(status: &str) -> bool {
    let waiting = status.lines().filter_map(|l| l.strip_prefix("SigPnd:").or(l.strip_prefix("ShdPnd:")));
    waiting.filter_map(|set| u64::from_str_radix(set.trim(), 16).ok()).any(|set| set & (1 << (libc::SIGKILL - 1)) != 0)
}

impl Drop for Mark {
    fn drop(&mut self) {
        // (a fault in the program is no end anybody asked for)
        if let Some(path) = self.path.as_ref().filter(|_| !std::thread::panicking()) {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("heimdall-watchdog-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }

    fn heard(s: &UnixDatagram) -> Vec<String> {
        s.set_nonblocking(true).unwrap();
        let mut b = [0; 64];
        std::iter::from_fn(|| s.recv(&mut b).ok().map(|n| String::from_utf8_lossy(&b[..n]).into_owned())).collect()
    }

    #[test]
    fn the_word_is_given_when_it_is_due_and_by_the_loops_thread_alone() {
        let d = tmp("word");
        let name = format!("heimdall-watchdog-test-{}", std::process::id());
        let there = UnixDatagram::bind(format!("{d}/s")).unwrap();
        let abstract_one = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
        for (socket, at) in [(there, format!("{d}/s")), (abstract_one, format!("@{name}"))] {
            alive(); // (nobody waits for a word)
            assert_eq!(listen_to(&at, 400_000), Some(Duration::from_millis(100)));
            alive();
            alive();
            assert_eq!(heard(&socket), ["WATCHDOG=1"], "{at}: the first at once, the second not before it is due");
            std::thread::sleep(Duration::from_millis(110));
            std::thread::spawn(alive).join().unwrap();
            assert_eq!(heard(&socket), [""; 0], "{at}: another thread's word is none");
            alive();
            assert_eq!(heard(&socket), ["WATCHDOG=1"]);
            assert_eq!(listen_to(&at, 0), None);
            alive();
            assert_eq!(heard(&socket), [""; 0], "{at}: nobody waits for one");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_manager_that_does_not_listen_holds_nobody_up_and_is_told_again() {
        let d = tmp("busy");
        let at = format!("{d}/s");
        let soon = || std::thread::sleep(Duration::from_millis(210));
        listen_to(&at, 8_000_000); // every two seconds, and again after 200 ms
        alive(); // (nothing is there yet)
        let socket = UnixDatagram::bind(&at).unwrap();
        soon();
        // (each from a socket of its own: what one may have on its way is less than what the queue takes)
        let one = || {
            let from = UnixDatagram::unbound().unwrap();
            from.set_nonblocking(true).unwrap();
            from.send_to(b"x", &at).is_ok()
        };
        let full = (0..).take_while(|_| one()).count();
        let start = Instant::now();
        (0..100).for_each(|_| alive());
        assert!(start.elapsed() < Duration::from_secs(5), "waited for {:?}", start.elapsed());
        assert_eq!(heard(&socket).len(), full, "no room was left for the word");
        soon();
        alive();
        assert_eq!(heard(&socket), ["WATCHDOG=1"], "the word that did not get there is still due");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_end_nobody_asked_for_is_told_at_the_next_start() {
        let d = tmp("mark");
        let file = format!("{d}/running");
        let me = std::process::id();
        // (whose it is, is left out)
        let read = |p: &str| {
            let text = std::fs::read_to_string(p).unwrap_or_default();
            text.split_once(&format!(" {me} ")).map_or(text.clone(), |(what, _)| what.to_string())
        };
        let content = || read(&file);
        // the mark is there while it runs, and gone after an end that was asked for
        for _ in 0..2 {
            let m = Mark::set_at(&d, "boot-1", 100);
            assert!(!m.tell && content() == "boot-1 never", "{}", content());
            drop(m);
            assert_eq!(content(), "");
        }
        // (killed: nothing of it runs any more, so nothing is dropped)
        let killed = |boot: &str, up: u64| {
            let m = Mark::set_at(&d, boot, up);
            let tell = m.tell;
            if tell {
                m.told();
            }
            m.leave();
            tell
        };
        assert!(!killed("boot-1", 100));
        // (another file takes the place of the old one, which is whole as long as it is there: who reads it meanwhile finds no half)
        let old = format!("{d}/old");
        std::fs::hard_link(&file, &old).unwrap();
        assert!(killed("boot-1", 200));
        assert_eq!((content(), read(&old)), ("boot-1 200".to_string(), "boot-1 never".to_string()));
        // again and again: once an hour
        assert!(!killed("boot-1", 210) && !killed("boot-1", 200 + AGAIN - 1));
        assert!(killed("boot-1", 200 + AGAIN) && !killed("boot-1", 300 + AGAIN));
        // a start that got no further than the mark has told nobody: the next one does
        Mark::set_at(&d, "boot-1", 300 + 2 * AGAIN).leave();
        assert!(killed("boot-1", 301 + 2 * AGAIN));
        // the computer lost its power: that says nothing about heimdalld
        assert!(!killed("boot-2", 50) && killed("boot-2", 60));
        // a mark that cannot be read is one that was left
        std::fs::write(&file, "boot-2 what?").unwrap();
        assert!(killed("boot-2", 70));
        // a fault in the program leaves it too
        std::fs::remove_file(&file).unwrap();
        let at = d.clone();
        assert!(std::thread::spawn(move || {
            let _mark = Mark::set_at(&at, "boot-2", 80);
            panic!("a fault, on purpose");
        })
        .join()
        .is_err());
        assert!(killed("boot-2", 90));
        // (and so did the versions that did not write whose it is)
        std::fs::write(&file, "boot-3 never\n").unwrap();
        assert!(killed("boot-3", 10));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// HEI-136: one started by hand beside the service leaves the service's mark alone, as long as the service runs.
    #[test]
    fn a_second_one_leaves_the_mark_of_the_first_alone() {
        let d = tmp("second");
        let file = format!("{d}/running");
        let mut first = std::process::Command::new("sleep").arg("300").spawn().unwrap();
        let (_, start) = parse_stat(&process(first.id().into(), "stat").unwrap()).unwrap();
        let its = format!("boot-1 never {} {start}\n", first.id());
        std::fs::write(&file, &its).unwrap();
        let second = Mark::set_at(&d, "boot-1", 100);
        assert!(!second.tell);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), its);
        drop(second);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), its, "its end takes nothing away");
        // another process by the same number is not the first
        std::fs::write(&file, format!("boot-1 never {} {}\n", first.id(), start + 1)).unwrap();
        assert!(Mark::set_at(&d, "boot-1", 100).tell);
        // killed, and nobody has asked for its end yet: it is there, and runs no more
        std::fs::write(&file, &its).unwrap();
        first.kill().unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        while goes_on(first.id().into(), start) {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(Mark::set_at(&d, "boot-1", 100).tell);
        first.wait().unwrap();
        let status =
            |one: &str, all: &str| format!("Name:\tx\nState:\tD (disk sleep)\nSigPnd:\t{one}\nShdPnd:\t{all}\nSigCgt:\tffffffffffffffff\n");
        let (none, kill) = ("0000000000000000", "0000000000000100");
        assert!(!killed(&status(none, "0000000000000002")) && killed(&status(kill, none)) && killed(&status(none, kill)));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
