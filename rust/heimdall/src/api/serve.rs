//! The API's connections (HEI-123). One thread accepts them and finds out whose each is; an account that may use the API then
//! gets a thread for its connection, with a small stack, that ends with the answer. One rule for all: a place must be free, or
//! the answer comes at once and nothing waits.
//!
//! - `PLACES` connections of accounts that may use the API are answered beside each other, `PLACES_EACH` of one account
//!   (429 for its next, 503 when all are taken). A caller that waits for the next alert gives that place back and takes one of
//!   `WAITING` (`WAITING_EACH` of one account), so those who wait keep nobody from asking.
//! - Who may not use the API is refused. `OTHERS` of their connections, all these accounts together (each of a user's
//!   subordinate ids is an account to the kernel), are read for a moment, since GET /healthz answers everybody; when these
//!   places are taken, the refusal comes unread, without a thread.
//! - An answer of more than `LARGE` is made and sent one at a time for an account, `LARGE_ANSWERS` in all, however many
//!   connections ask: the next one waits for as long as a request may take, then it is refused (503). Whether it is one shows
//!   while it is written: what gets longer is given up, waits for its turn and begins again. So what the answers under way take of
//!   the memory has a limit, whatever is in them.
//! - `TIME` is for a whole request, however its bytes trickle, and again for its answer. Nothing is written to a caller while
//!   a lock is held that the daemon's own loop takes.
//! - A panic ends the one connection, also in the thread that accepts them, and is told: its place is given back, the locks' content
//!   stays usable.

use super::{read_request, seq_json, text, write_response, Api, Response};
use crate::alert::Alert;
use crate::event::Fields;
use crate::sources::later::{CODE_FAULT, FAULT_REMEDY};
use std::collections::HashMap;
use std::hash::Hash;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const CODE_NO_THREAD: &str = "api_no_thread";

/// How long a whole request may take to arrive, and how long its answer may take to go out.
const TIME: Duration = Duration::from_secs(10);
/// The time of a request from an account that may not use the API.
const TIME_OTHERS: Duration = Duration::from_secs(2);
/// How long the rest of a request that was not read whole is taken in after its answer (Go lingers as long).
const LINGER: Duration = Duration::from_millis(500);
const PLACES: usize = 48;
const PLACES_EACH: usize = 12;
const WAITING: usize = 16;
const WAITING_EACH: usize = 8;
const OTHERS: usize = 4;
const LARGE: usize = 1 << 20;
const LARGE_ANSWERS: usize = 2;
/// How many connections the kernel keeps for `accept` (std asks for 128, which are taken in a few milliseconds by whoever connects as
/// fast as it can; the first packet of everybody else is then dropped, and sent again a second later). The kernel's own limit
/// (net.core.somaxconn) is the same 4096.
const QUEUE: libc::c_int = 4096;
/// Enough for every handler; std's default is four times this.
const STACK: usize = 512 << 10;

/// Places that are taken and given back: so many in all, so many for one account (of the mesh: for one address).
pub(crate) struct Places<K: Eq + Hash = Option<u32>> {
    all: usize,
    each: usize,
    taken: Mutex<HashMap<K, usize>>,
    freed: Condvar,
}

/// Why there is no place.
#[derive(Debug, PartialEq)]
pub(crate) enum Full {
    /// The account has as many as it may.
    Own,
    All,
}

/// A place, given back when this goes, also when the thread that has it panics.
pub(crate) struct Place<K: Eq + Hash = Option<u32>> {
    of: Arc<Places<K>>,
    who: K,
}

impl<K: Eq + Hash + Copy> Places<K> {
    pub(crate) fn new(all: usize, each: usize) -> Arc<Places<K>> {
        Arc::new(Places { all, each, taken: Mutex::default(), freed: Condvar::new() })
    }

    pub(crate) fn take(self: &Arc<Places<K>>, who: K) -> Result<Place<K>, Full> {
        let mut taken = self.taken.lock().unwrap_or_else(|p| p.into_inner());
        if taken.get(&who).is_some_and(|n| *n >= self.each) {
            return Err(Full::Own);
        }
        if taken.values().sum::<usize>() >= self.all {
            return Err(Full::All);
        }
        *taken.entry(who).or_default() += 1;
        Ok(Place { of: self.clone(), who })
    }

    /// `take`, waiting for a place until `end`.
    fn wait(self: &Arc<Places<K>>, who: K, end: Instant) -> Option<Place<K>> {
        loop {
            if let Ok(place) = self.take(who) {
                return Some(place);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            // (one given back since is seen at the next look, a moment later)
            let taken = self.taken.lock().unwrap_or_else(|p| p.into_inner());
            drop(self.freed.wait_timeout(taken, left.min(Duration::from_millis(100))));
        }
    }
}

impl<K: Eq + Hash> Drop for Place<K> {
    fn drop(&mut self) {
        let mut taken = self.of.taken.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = taken.get_mut(&self.who) {
            *n -= 1;
            if *n == 0 {
                taken.remove(&self.who);
            }
        }
        self.of.freed.notify_all();
    }
}

/// A connection whose reads and writes all together end at one time.
pub(crate) struct Until<'a> {
    pub s: &'a TcpStream,
    pub end: Instant,
}

impl Until<'_> {
    fn left(&self) -> std::io::Result<Option<Duration>> {
        match self.end.saturating_duration_since(Instant::now()) {
            Duration::ZERO => Err(std::io::ErrorKind::TimedOut.into()),
            left => Ok(Some(left)),
        }
    }
}

impl Read for Until<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.s.set_read_timeout(self.left()?)?;
        self.s.read(b)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.s.set_write_timeout(self.left()?)?;
        self.s.write(b)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Binds `addr` (loopback only, as Go's ListenAndServeLoopback) and serves on threads of its own; returns the address bound.
pub fn serve(addr: &str, api: Api) -> std::io::Result<SocketAddr> {
    let bad = |why: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("address {addr}: {why}"));
    let (host, _) = crate::gonet::split_host_port(addr).ok_or_else(|| bad("missing port in address"))?;
    let loopback = host == "localhost" || crate::gonet::parse_ip(host).is_some_and(|ip| ip.is_loopback());
    if !loopback {
        return Err(bad("heimdalld: api_addr must be a loopback address"));
    }
    let l = listen(addr)?;
    let bound = l.local_addr()?;
    std::thread::Builder::new().name("api".into()).stack_size(STACK).spawn(move || accept(&l, api))?;
    Ok(bound)
}

fn listen(addr: &str) -> std::io::Result<TcpListener> {
    let l = TcpListener::bind(addr)?;
    // SAFETY: a valid descriptor. (Of a socket that listens already it only changes the length of the queue.)
    if unsafe { libc::listen(l.as_raw_fd(), QUEUE) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(l)
}

/// What the connections have together.
struct Shared {
    api: Api,
    places: Arc<Places>,
    others: Arc<Places>,
    waiting: Arc<Places>,
    large: Arc<Places>,
    told: Mutex<crate::daemon::LogOnce>,
}

impl Shared {
    /// An alert about the API itself, one of a kind an hour at most.
    fn tell(&self, code: &str, what: &str, remedy: &str, fields: Fields) {
        if self.told.lock().unwrap_or_else(|p| p.into_inner()).first(code, Instant::now()) {
            (self.api.alerts)(Alert::integration(code, what, remedy, &fields));
        }
    }

    /// Does `f` for one connection. A fault ends that one and is told, and the API goes on. (Another start of it, or of heimdalld,
    /// would meet the same fault with the next such caller, and everybody else would have to wait for it.) True when there was none.
    fn apart(&self, f: impl FnOnce()) -> bool {
        let went = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_ok();
        if !went {
            let what = "a fault in heimdalld ended a connection to the API without an answer; the API keeps running";
            self.tell(CODE_FAULT, what, FAULT_REMEDY, Fields::from([("path".to_string(), "the status API".to_string())]));
        }
        went
    }
}

fn accept(l: &TcpListener, api: Api) {
    let sh = Arc::new(Shared {
        api,
        places: Places::new(PLACES, PLACES_EACH),
        others: Places::new(OTHERS, OTHERS),
        waiting: Places::new(WAITING, WAITING_EACH),
        large: Places::new(LARGE_ANSWERS, 1),
        told: Mutex::default(),
    });
    for s in l.incoming() {
        if !s.is_ok_and(|s| sh.apart(|| take_in(&sh, s))) {
            // no descriptor or no memory left for it, or a fault: not again and again at full speed
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Finds out whose a new connection is, and gives it a thread or a refusal.
fn take_in(sh: &Arc<Shared>, s: TcpStream) {
    let came = Instant::now();
    let access = sh.api.access.as_ref();
    let peer = access.map_or_else(|| Err("no address".into()), |a| a.caller(&s));
    // one that is gone already gets no answer and takes no place: whoever connects and closes as fast as they can would have
    // everybody else wait for theirs
    if peer.is_err() && super::peer::hung_up(&s) {
        return;
    }
    let may = access.is_none_or(|a| peer.as_ref().is_ok_and(|u| a.allowed(*u)));
    let (room, who, time) = if may { (&sh.places, peer.clone().ok(), TIME) } else { (&sh.others, None, TIME_OTHERS) };
    let place = match room.take(who) {
        Ok(place) => place,
        Err(full) => {
            let refused = match full {
                _ if !may => super::not_allowed(),
                Full::Own => text(429, "this account has too many connections at once. Try again in a moment"),
                Full::All => text(503, "there are too many connections at once. Try again in a moment"),
            };
            return turn_away(&s, &refused);
        }
    };
    let (its, s) = (sh.clone(), Arc::new(s));
    let conn = s.clone();
    let call = move || {
        its.apart(|| answer(&its.api, &conn, peer, place, [&its.waiting, &its.large], came + time));
    };
    if let Err(e) = std::thread::Builder::new().name("api-call".into()).stack_size(STACK).spawn(call) {
        turn_away(&s, &text(503, "no thread is free for an answer. Try again in a moment"));
        sh.tell(
            CODE_NO_THREAD,
            &format!("the API can't answer because no thread could be started for it: {e}"),
            "find out what's using up the threads or the memory (systemctl status heimdall, ps -eLf)",
            Fields::new(),
        );
    }
}

/// Answers a connection that gets no thread: neither its request nor its reader is waited for.
fn turn_away(mut s: &TcpStream, resp: &Response) {
    if s.set_nonblocking(true).is_err() {
        return;
    }
    write_response(&mut s, resp);
    let _ = s.shutdown(Shutdown::Write);
    // what came already is taken in, for the reason `answer` gives; what comes later is not waited for
    let mut b = [0u8; 4096];
    for _ in 0..16 {
        if !matches!(s.read(&mut b), Ok(1..)) {
            break;
        }
    }
}

/// One connection: its request, read before `end`, and the answer.
fn answer(api: &Api, s: &TcpStream, peer: Result<u32, String>, mut place: Place, [waiting, large]: [&Arc<Places>; 2], end: Instant) {
    let request = read_request(&mut Until { s, end });
    let unread = request.as_ref().is_ok_and(|r| r.too_large) || request.is_err() && Instant::now() < end;
    let mut _turn = None; // until the answer is out
    let resp = match request {
        Err((code, msg)) => text(code, msg),
        Ok(r) => match api.wait_request(&r, peer.clone()) {
            None => api.handle_within(&r, peer.clone(), LARGE).unwrap_or_else(|| {
                _turn = large.wait(place.who, Instant::now() + TIME);
                match _turn {
                    Some(_) => api.handle(&r, peer),
                    None => text(503, "there are too many large answers at once. Try again in a moment, or ask for fewer alerts (n=10)"),
                }
            }),
            Some(Err(refused)) => refused,
            Some(Ok(w)) => match (w.at_once(), waiting.take(place.who)) {
                (Some(seq), _) => seq_json(seq),
                (None, Err(_)) => text(503, "too many apps are waiting for an alert. Use /v1/alerts instead"),
                (None, Ok(own)) => {
                    place = own; // the one it had is given back
                    seq_json(w.next())
                }
            },
        },
    };
    write_response(&mut Until { s, end: Instant::now() + TIME }, &resp);
    if unread {
        // closed with the rest unread, the kernel would tell the caller of a broken connection instead of this answer
        let _ = s.shutdown(Shutdown::Write);
        let (mut rest, mut b) = (Until { s, end: Instant::now() + LINGER }, [0u8; 4096]);
        while matches!(rest.read(&mut b), Ok(1..)) {}
    }
    drop(place);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_given_back_whatever_happens_to_who_has_it() {
        let p = Places::new(5, 2);
        let a = (p.take(Some(1)).unwrap(), p.take(Some(1)).unwrap());
        assert_eq!(p.take(Some(1)).err(), Some(Full::Own));
        let others = (p.take(Some(2)).unwrap(), p.take(Some(2)).unwrap(), p.take(None).unwrap());
        assert_eq!(p.take(Some(3)).err(), Some(Full::All));
        assert_eq!(p.take(Some(1)).err(), Some(Full::Own), "its own limit is what it is told");
        // who waits has it as soon as it is given back, and not for ever
        let soon = |ms| Instant::now() + Duration::from_millis(ms);
        assert!(p.wait(Some(3), soon(50)).is_none());
        let again = std::thread::scope(|sc| {
            let waits = sc.spawn(|| p.wait(Some(3), soon(20_000)));
            std::thread::sleep(Duration::from_millis(50));
            drop(a.0);
            waits.join().unwrap().unwrap()
        });
        let _ = std::thread::spawn(move || {
            let _held = (a.1, others, again);
            panic!("(meant to be)");
        })
        .join();
        assert!(p.taken.lock().unwrap().is_empty());
    }

    #[test]
    fn the_kernel_keeps_a_long_queue_for_us() {
        let l = listen("127.0.0.1:0").unwrap();
        // tcp_info: eight single bytes and four numbers, then of a listener how many wait and how many may
        let mut info = [0u32; 8];
        let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
        // SAFETY: a valid descriptor, and a buffer of this length.
        let r = unsafe { libc::getsockopt(l.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, info.as_mut_ptr().cast(), &mut len) };
        let most: u32 = std::fs::read_to_string("/proc/sys/net/core/somaxconn").unwrap().trim().parse().unwrap();
        assert_eq!((r, info[7]), (0, most.min(4096)));
    }

    /// The whole request has one time, however its bytes come, and so has the answer, however slowly it is taken.
    #[test]
    fn a_connection_has_one_time_for_all_its_bytes() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut far = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let near = l.accept().unwrap().0;
        let began = Instant::now();
        let trickle = std::thread::spawn(move || {
            far.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(50));
                if far.write_all(b"x").is_err() {
                    break;
                }
            }
            far
        });
        assert!(read_request(&mut Until { s: &near, end: began + Duration::from_millis(500) }).is_err());
        let took = began.elapsed();
        assert!(took >= Duration::from_millis(490) && took < Duration::from_millis(1900), "{took:?}");
        let mut far = trickle.join().unwrap();
        let began = Instant::now();
        let reader = std::thread::spawn(move || {
            let mut b = [0u8; 65536];
            while began.elapsed() < Duration::from_secs(2) && far.read(&mut b).is_ok_and(|n| n > 0) {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let much = vec![0u8; 256 << 20];
        let r = Until { s: &near, end: began + Duration::from_millis(500) }.write_all(&much);
        let took = began.elapsed();
        assert!(r.is_err() && took >= Duration::from_millis(490) && took < Duration::from_millis(1900), "{took:?}");
        drop(near);
        reader.join().unwrap();
    }
}
