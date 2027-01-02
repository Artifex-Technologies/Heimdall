//! A computer that gives heimdalld no more threads (HEI-145). Each test does its work in a process of its own, this program
//! started again, which then takes no more memory for itself: a thread needs a stack, so none can be started, for root neither.

mod alone;

use alone::alone;
use heimdall::advisor::{Advisor, SarinaError};
use heimdall::alert::{Alert, Sink};
use heimdall::response::{Limbo, LimboError, QResult, Responder, Settings, CODE_NO_THREAD};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Whether another thread can be started from now on.
fn threads(more: bool) {
    threads_of(2 << 20, more)
}

/// The same for threads with a stack of this size; half of it is left for everything else.
fn threads_of(stack: usize, more: bool) {
    let starts = || std::thread::Builder::new().stack_size(stack).spawn(|| ()).map(|t| t.join().unwrap()).is_ok();
    let calls = || {
        let all = std::fs::read_dir("/proc/self/task").unwrap().flatten();
        let names = all.filter_map(|t| std::fs::read_to_string(t.path().join("comm")).ok());
        names.filter(|n| ["limbo-call", "limbo-explain", "sarina-advice", "api-call", "mesh-conn"].contains(&n.trim())).count()
    };
    // (one that is about to end leaves room for another)
    while !more && calls() > 0 {
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    loop {
        let pages: u64 = std::fs::read_to_string("/proc/self/statm").unwrap().split(' ').next().unwrap().parse().unwrap();
        // SAFETY: a plain structure of our own, and this process's own limit
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_AS, &mut limit), 0);
            let now = pages * libc::sysconf(libc::_SC_PAGESIZE) as u64;
            limit.rlim_cur = if more { limit.rlim_max } else { now + stack as u64 / 2 };
            assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &limit), 0);
        }
        if starts() == more {
            return;
        }
    }
}

type Lines = Arc<Mutex<Vec<String>>>;

fn told(l: &Lines, what: &str) -> usize {
    l.lock().unwrap().iter().filter(|l| l.contains(what)).count()
}

/// Notes who is held, and on which thread it was asked.
struct Holds(Lines);
impl Limbo for Holds {
    fn quarantine(&self, guest: &str, _: &str, _: &str, _: &BTreeMap<String, String>, _: Instant) -> Result<QResult, LimboError> {
        self.0.lock().unwrap().push(format!("{guest} on {}", std::thread::current().name().unwrap_or_default()));
        Ok(QResult { id: format!("q-{guest}"), level: "restrict".into(), created: true, applied: true, error: String::new() })
    }
    fn advise(&self, _: &str, _: &str, _: &str, _: Instant) -> Result<(), LimboError> {
        Ok(())
    }
    fn guest_exists(&self, _: &str, _: Instant) -> Result<(bool, bool), LimboError> {
        Ok((true, true))
    }
    fn quarantine_status(&self, _: &str, _: Instant) -> Result<Option<(heimdall::quarantine::Level, heimdall::gotime::Time)>, LimboError> {
        Ok(None)
    }
}

struct Silent;
impl Advisor for Silent {
    fn advise(&self, _: &Alert, _: Instant) -> Result<String, SarinaError> {
        Ok(String::new())
    }
    fn advise_backlog(&self, _: &str, _: Instant) -> Result<String, SarinaError> {
        Ok(String::new())
    }
}

struct Null;
impl Sink for Null {
    fn write(&mut self, _: &Alert) -> std::io::Result<()> {
        Ok(())
    }
}

fn started(guest: &str) -> Alert {
    let a = format!(
        r#"{{"time":"2027-01-01T00:00:00Z","detector_id":"limbo-guest","severity":"critical","summary":"s","source":"limbo","event_kind":"guest.start","fields":{{"guest":"{guest}"}}}}"#
    );
    Alert::from_json(a.as_bytes()).unwrap()
}

#[test]
fn a_guest_is_quarantined_when_no_thread_can_be_started() {
    if !alone("a_guest_is_quarantined_when_no_thread_can_be_started") {
        return;
    }
    let (held, alerts, log) = (Lines::default(), Lines::default(), Lines::default());
    let responder = |tick| {
        let (a, l) = (alerts.clone(), log.clone());
        let out = Box::new(move |x: Alert| a.lock().unwrap().push(x.to_json()));
        let log = Box::new(move |x: &str| l.lock().unwrap().push(x.to_string()));
        Responder::new(
            Box::new(Null),
            Box::new(Holds(held.clone())),
            Some(Box::new(Silent)),
            Settings { tick, ..Default::default() },
            out,
            log,
        )
        .unwrap()
    };
    let now = || std::mem::take(&mut *held.lock().unwrap());

    // there is none for a while: it is tried again
    let (mut r, h) = responder(Duration::from_secs(3));
    threads(false);
    r.write(&started("a")).unwrap();
    threads(true);
    h.wait();
    assert_eq!(now(), ["a on limbo-call"]);
    assert_eq!((told(&log, "guest \"a\": no thread for the quarantine call"), told(&alerts, CODE_NO_THREAD)), (1, 0));

    // there is none at all: the queue's own thread does it, and says so
    let (mut r, h) = responder(Duration::from_millis(20));
    threads(false);
    r.write(&started("b")).unwrap();
    r.write(&started("c")).unwrap();
    h.wait();
    assert_eq!(now(), ["b on limbo-queue", "c on limbo-queue"]);
    assert_eq!(told(&alerts, CODE_NO_THREAD), 2, "{alerts:?}");
    assert_eq!(told(&alerts, "no advisory from Sarina, because no thread could be started for it"), 2, "{alerts:?}");
    assert_eq!(told(&log, "couldn't attach Heimdall's explanation to q-"), 2, "{log:?}");
    // the guest is not in flight for ever: the next alert about it is another request
    r.write(&started("b")).unwrap();
    h.wait();
    assert_eq!(now(), ["b on limbo-queue"]);
    threads(true);
    r.write(&started("b")).unwrap();
    h.wait();
    assert_eq!(now(), ["b on limbo-call"]);
    assert!(h.shutdown(Duration::from_secs(20)));

    // those behind the one that the queue's own thread is at are not left for another round each (here an hour)
    let (mut r, h) = responder(Duration::from_secs(3600));
    threads(false);
    let (before, limbo) = (told(&alerts, CODE_NO_THREAD), held.lock().unwrap());
    let mut sent = 0;
    let mut send = || {
        sent += 1;
        r.write(&started(&format!("g{sent}"))).unwrap();
    };
    while told(&alerts, CODE_NO_THREAD) == before {
        send();
        std::thread::sleep(Duration::from_millis(10));
    }
    send();
    send();
    drop(limbo);
    let until = Instant::now() + Duration::from_secs(20);
    while held.lock().unwrap().len() < sent && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(now().len(), sent);
    threads(true);
    assert!(h.shutdown(Duration::from_secs(20)));
}

#[test]
fn a_mesh_that_gets_no_threads_does_not_say_that_it_listens() {
    if !alone("a_mesh_that_gets_no_threads_does_not_say_that_it_listens") {
        return;
    }
    let dir = std::env::temp_dir().join(format!("heimdall-mesh-none-{}", std::process::id()));
    let id = heimdall::mesh::load_or_create(dir.to_str().unwrap()).unwrap();
    let peers = dir.join("peers.json");
    let peer = format!(r#"[{{"name":"lab","fingerprint":"hm1-{}","address":"127.0.0.1:9"}}]"#, "a".repeat(32));
    std::fs::write(&peers, peer).unwrap();
    std::fs::set_permissions(&peers, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    let (log, alerts) = (Lines::default(), Lines::default());
    let (l, a) = (log.clone(), alerts.clone());
    let node = heimdall::mesh::Node {
        id,
        peers_path: peers.to_str().unwrap().into(),
        listen: "127.0.0.1:0".into(),
        min_severity: "warning".into(),
        out: Arc::new(move |x: Alert| a.lock().unwrap().push(x.to_json())),
        log: Arc::new(move |x: &str| l.lock().unwrap().push(x.into())),
    };
    threads(false);
    assert!(node.start(Box::new(Null)).is_ok());
    threads(true);
    let said = log.lock().unwrap().clone();
    assert!(said.len() == 2 && said[0].starts_with("mesh: nothing is sent to lab "), "{said:?}");
    assert!(said[1].starts_with("mesh: not listening on 127.0.0.1:0 "), "{said:?}");
    assert_eq!(told(&alerts, r#""error_code":"daemon_part_off""#), 2, "{alerts:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// HEI-152: told once; and a fault in what hears it (the thread that takes the connections in) ends that connection, not the mesh.
#[test]
fn a_connection_of_the_mesh_that_gets_no_thread_is_told_of() {
    use heimdall::mesh;
    if !alone("a_connection_of_the_mesh_that_gets_no_thread_is_told_of") {
        return;
    }
    let dir = std::env::temp_dir().join(format!("heimdall-mesh-no-thread-{}", std::process::id()));
    let key = |name: &str| mesh::load_or_create(dir.join(name).to_str().unwrap()).unwrap();
    let (me, lab) = (key("me"), key("lab"));
    let peers = dir.join("peers.json");
    std::fs::write(&peers, format!(r#"[{{"name":"lab","fingerprint":"{}","address":"127.0.0.1:9"}}]"#, lab.fingerprint)).unwrap();
    std::fs::set_permissions(&peers, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    for faulty in [false, true] {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let at = format!("127.0.0.1:{port}");
        let alerts = Lines::default();
        let a = alerts.clone();
        let node = mesh::Node {
            id: me.clone(),
            peers_path: peers.to_str().unwrap().into(),
            listen: at.clone(),
            min_severity: "warning".into(),
            out: Arc::new(move |x: Alert| {
                assert!(!(faulty && x.fields["error_code"] == "daemon_part_off"), "a fault, on purpose");
                a.lock().unwrap().push(x.to_json());
            }),
            log: Arc::new(|_| ()),
        };
        assert!(node.start(Box::new(Null)).is_ok());
        let cfg = mesh::client_config(&lab, &me.fingerprint).unwrap();
        let post = || mesh::post(&cfg, &at, "POST", mesh::PATH, br#"{"alerts":[]}"#);
        assert_eq!(post(), Ok(204));
        threads(false);
        let without = (post(), post());
        threads(true);
        assert!(without.0.is_err() && without.1.is_err(), "{without:?}");
        assert_eq!(post(), Ok(204));
        let alerts = alerts.lock().unwrap();
        let (code, says) = if faulty {
            ("daemon_fault", "a fault in heimdalld ended a connection of the mesh ")
        } else {
            ("daemon_part_off", "a connection was rejected, because no thread could be started for it: ")
        };
        assert!(alerts.len() == 1 && alerts[0].contains(says), "{alerts:?}");
        assert!(alerts[0].contains(&format!(r#""error_code":"{code}""#)) && alerts[0].contains(r#""path":"the mesh""#), "{alerts:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_caller_of_the_api_that_gets_no_thread_is_told_so() {
    use std::io::{Read, Write};
    if !alone("a_caller_of_the_api_that_gets_no_thread_is_told_so") {
        return;
    }
    let alerts = Lines::default();
    let a = alerts.clone();
    let api = heimdall::api::Api {
        ring: Arc::new(Mutex::new(heimdall::alert::Ring::new(10))),
        incidents: Default::default(),
        reviewer: None,
        grants: None,
        access: None,
        alerts: Box::new(move |x: Alert| a.lock().unwrap().push(x.to_json())),
        files: Default::default(),
        minutes: None,
    };
    let at = heimdall::api::serve("127.0.0.1:0", api).unwrap();
    let ask = || {
        let mut s = std::net::TcpStream::connect(at).unwrap();
        let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let mut answer = String::new();
        let _ = s.read_to_string(&mut answer);
        answer
    };
    let first = ask();
    assert!(first.starts_with("HTTP/1.1 200 "), "{first:?}");
    threads_of(512 << 10, false); // (as the API's)
    for _ in 0..2 {
        let answer = ask();
        assert!(
            answer.starts_with("HTTP/1.1 503 ") && answer.ends_with("no thread is free for an answer. Try again in a moment\n"),
            "{answer:?}"
        );
    }
    threads(true);
    assert!(ask().starts_with("HTTP/1.1 200 "));
    assert_eq!(told(&alerts, r#""error_code":"api_no_thread""#), 1, "{alerts:?}");
}

/// HEI-148: a fault in the thread that takes the connections in (here in what hears that there is no thread for one) ends that
/// connection and is told; the next one is answered.
#[test]
fn a_fault_where_the_api_takes_connections_in_is_told_and_ends_one() {
    use std::io::{Read, Write};
    if !alone("a_fault_where_the_api_takes_connections_in_is_told_and_ends_one") {
        return;
    }
    let alerts = Lines::default();
    let a = alerts.clone();
    let api = heimdall::api::Api {
        ring: Arc::new(Mutex::new(heimdall::alert::Ring::new(10))),
        incidents: Default::default(),
        reviewer: None,
        grants: None,
        access: None,
        alerts: Box::new(move |x: Alert| {
            assert_ne!(x.fields["error_code"], "api_no_thread", "a fault, on purpose");
            a.lock().unwrap().push(x.to_json());
        }),
        files: Default::default(),
        minutes: None,
    };
    let at = heimdall::api::serve("127.0.0.1:0", api).unwrap();
    let ask = || {
        let mut answer = String::new();
        if let Ok(mut s) = std::net::TcpStream::connect(at) {
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let _ = s.read_to_string(&mut answer);
        }
        answer
    };
    threads_of(512 << 10, false); // (as the API's)
    ask();
    threads(true);
    let until = Instant::now() + Duration::from_secs(20);
    while told(&alerts, r#""error_code":"daemon_fault""#) == 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(told(&alerts, r#""path":"the status API""#), 1, "{alerts:?}");
    assert!(ask().starts_with("HTTP/1.1 200 "));
}

#[test]
fn tailscale_is_asked_the_next_time_when_there_is_no_thread_for_it() {
    use heimdall::sources::{tailscale, Msg, Source};
    if !alone("tailscale_is_asked_the_next_time_when_there_is_no_thread_for_it") {
        return;
    }
    let mut s = tailscale::TailscaleSource::new("/usr/bin/true", "/nonexistent/peers.json");
    let (mut out, mut now) = (Vec::new(), Instant::now());
    threads(false);
    for _ in 0..2 {
        now += tailscale::EVERY;
        s.run(now, &mut out);
        assert_eq!(s.due(), Some(now + tailscale::EVERY));
    }
    threads(true);
    assert!(matches!(&out[..], [Msg::Issue(i)] if i.code == "daemon_part_off"), "told once: {out:?}");
    s.run(now + tailscale::EVERY, &mut out);
    assert!(out.len() == 1 && s.due() < Some(now + tailscale::EVERY * 2), "it is asked now");
}
