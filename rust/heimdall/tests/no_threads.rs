//! A computer that gives heimdalld no more threads (HEI-145). Each test does its work in a process of its own, this program
//! started again, which then takes no more memory for itself: a thread needs a stack, so none can be started, for root neither.

use heimdall::advisor::{Advisor, SarinaError};
use heimdall::alert::{Alert, Sink};
use heimdall::response::{Limbo, LimboError, QResult, Responder, Settings, CODE_NO_THREAD};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// True in the process of its own; the one that the tests run in starts it and looks how it ended.
fn alone(test: &str) -> bool {
    const MARK: &str = "HEIMDALL_TEST_NO_THREADS";
    if std::env::var_os(MARK).is_some() {
        // SAFETY: a clock of this process's own: what would wait for ever fails
        unsafe { libc::alarm(120) };
        return true;
    }
    let me = std::env::current_exe().unwrap();
    let mut me = std::process::Command::new(me);
    me.args(["--exact", test, "--nocapture"]).env(MARK, "1");
    // (the C library keeps the stacks of threads that ended for the next ones)
    let out = me.env("GLIBC_TUNABLES", "glibc.pthread.stack_cache_size=0").output().unwrap();
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    false
}

/// Whether another thread can be started from now on.
fn threads(more: bool) {
    let starts = || std::thread::Builder::new().spawn(|| ()).map(|t| t.join().unwrap()).is_ok();
    let calls = || {
        let all = std::fs::read_dir("/proc/self/task").unwrap().flatten();
        let names = all.filter_map(|t| std::fs::read_to_string(t.path().join("comm")).ok());
        names.filter(|n| ["limbo-call", "limbo-explain", "sarina-advice"].contains(&n.trim())).count()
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
            limit.rlim_cur = if more { limit.rlim_max } else { now + (1 << 20) };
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
    assert_eq!(told(&alerts, "skipped the Sarina advisory: no thread could be started for it"), 2, "{alerts:?}");
    assert_eq!(told(&log, "could not attach Heimdall's explanation to q-"), 2, "{log:?}");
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
    let log = Lines::default();
    let l = log.clone();
    let node = heimdall::mesh::Node {
        id,
        peers_path: peers.to_str().unwrap().into(),
        listen: "127.0.0.1:0".into(),
        min_severity: "warning".into(),
        out: Arc::new(|_| ()),
        log: Arc::new(move |x: &str| l.lock().unwrap().push(x.into())),
    };
    threads(false);
    assert!(node.start(Box::new(Null)).is_ok());
    threads(true);
    let said = log.lock().unwrap().clone();
    assert!(said.len() == 2 && said[0].starts_with("mesh: nothing is sent to lab "), "{said:?}");
    assert!(said[1].starts_with("mesh: not listening on 127.0.0.1:0 "), "{said:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}
