//! heimdalld without file descriptors, inotify watches or disk space (HEI-147): what it could not read or write is told and tried again.
//! Each test does its work in a process of its own, with limits of its own.

mod alone;

use alone::{alone, alone_in};
use heimdall::alert::{Alert, LogSink, Sink};
use heimdall::event::Fields;
use heimdall::sources::{agent, files, fim, journal, vault, Msg, Source};
use std::time::{Duration, Instant};

fn limit(what: libc::__rlimit_resource_t, to: Option<u64>) {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: a plain structure of our own, and this process's own limit
    unsafe {
        assert_eq!(libc::getrlimit(what, &mut l), 0);
        l.rlim_cur = to.unwrap_or(l.rlim_max);
        assert_eq!(libc::setrlimit(what, &l), 0);
    }
}

/// Whether another file can be opened from now on.
fn files(more: bool) {
    limit(libc::RLIMIT_NOFILE, (!more).then_some(0));
    assert_eq!(std::fs::File::open("/proc/uptime").is_ok(), more);
}

fn folder(name: &str) -> String {
    let d = std::env::temp_dir().join(format!("heimdall-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.to_string_lossy().into_owned()
}

fn look(s: &mut dyn Source, now: Instant) -> Vec<Msg> {
    let mut out = Vec::new();
    s.run(now, &mut out);
    out
}

fn codes(out: &[Msg]) -> Vec<&str> {
    out.iter().filter_map(|m| if let Msg::Issue(i) = m { Some(i.code.as_str()) } else { None }).collect()
}

fn events(out: &[Msg]) -> Vec<String> {
    out.iter().filter_map(|m| if let Msg::Event(e) = m { Some(e.kind.clone()) } else { None }).collect()
}

#[test]
fn a_file_that_changed_while_heimdalld_was_away_is_told_when_its_state_can_be_read() {
    if !alone("a_file_that_changed_while_heimdalld_was_away_is_told_when_its_state_can_be_read") {
        return;
    }
    let d = folder("late-state");
    let (file, state) = (format!("{d}/watched"), format!("{d}/fim.json"));
    std::fs::write(&file, "before").unwrap();
    let watcher = || fim::Watcher::new(std::slice::from_ref(&file), &state);
    watcher().poll();
    std::fs::write(&file, "changed meanwhile").unwrap();
    let mut w = watcher();
    files(false);
    let found = w.look();
    assert!(found.events.is_empty() && w.waits() && found.notes.len() == 1, "{found:?}");
    files(true);
    let found = w.look();
    assert!(found.events.len() == 1 && found.events[0].kind == "file_modified" && !w.waits(), "{found:?}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_vault_that_cannot_be_watched_is_told_and_looked_at_again() {
    if !alone("a_vault_that_cannot_be_watched_is_told_and_looked_at_again") {
        return;
    }
    let d = folder("unwatched-vault");
    std::fs::create_dir(format!("{d}/v")).unwrap();
    std::fs::write(format!("{d}/v/a.md"), "one").unwrap();
    let mut s = vault::VaultSource::new(vault::Watcher::new(vec![format!("{d}/v")], ""));
    let now = Instant::now();
    files(false);
    assert_eq!(codes(&look(&mut s, now)), [vault::CODE_INCOMPLETE]);
    let again = s.due().expect("it is looked at again");
    assert!(again > now && codes(&look(&mut s, again)).is_empty(), "told once");
    files(true);
    let again = s.due().unwrap();
    assert_eq!(events(&look(&mut s, again)), ["vault_note"]);
    assert!(s.due().is_none() && s.fd().is_some(), "from now on the kernel says what changes");
    // a note that changes while none can be opened
    std::fs::write(format!("{d}/v/a.md"), "two").unwrap();
    let mut out = Vec::new();
    files(false);
    s.ready(again, &mut out);
    files(true);
    assert_eq!((codes(&out), events(&out).len()), (vec![vault::CODE_INCOMPLETE], 0));
    let due = s.due().unwrap();
    // and another one a little later: that does not put off the look at everything
    std::fs::write(format!("{d}/v/a.md"), "three").unwrap();
    files(false);
    s.ready(again + Duration::from_secs(300), &mut out);
    files(true);
    assert_eq!((events(&out).len(), s.due()), (0, Some(due)));
    let again = due;
    assert_eq!(events(&look(&mut s, again)), ["vault_note"]);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_note_whose_word_the_kernel_had_no_room_for_is_found() {
    let most: usize = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events").unwrap().trim().parse().unwrap();
    if most > 100_000 {
        eprintln!("skipped: this kernel keeps {most} events");
        return;
    }
    let d = folder("many-events");
    std::fs::create_dir(format!("{d}/v")).unwrap();
    std::fs::write(format!("{d}/v/a.md"), "one").unwrap();
    let mut s = vault::VaultSource::new(vault::Watcher::new(vec![format!("{d}/v")], ""));
    let now = Instant::now();
    assert_eq!(events(&look(&mut s, now)).len(), 1);
    let other = [format!("{d}/v/x"), format!("{d}/v/y")];
    for n in 0..most + 1000 {
        std::fs::write(&other[n % 2], "").unwrap();
    }
    std::fs::write(format!("{d}/v/a.md"), "two").unwrap();
    let mut out = Vec::new();
    s.ready(now, &mut out);
    assert_eq!((events(&out).len(), s.due()), (0, Some(now)));
    assert_eq!(events(&look(&mut s, now)).len(), 1);
    assert!(s.due().is_none());
    std::fs::remove_dir_all(&d).unwrap();
}

/// True in a process of its own that has one inotify watch and no more (a user namespace has a limit of its own).
fn with_one_watch(test: &str) -> bool {
    const FEW: &str = "echo 1 > /proc/sys/user/max_inotify_watches && exec \"$@\"";
    let usable = || std::process::Command::new("unshare").args(["-r", "sh", "-c", FEW, "sh", "true"]).output();
    if std::env::var_os("HEIMDALL_TEST_ALONE").is_none() && !usable().is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: needs unprivileged user namespaces (unshare -r)");
        return false;
    }
    alone_in(&["unshare", "-r", "sh", "-c", FEW, "sh"], test)
}

#[test]
fn a_vault_with_more_folders_than_watches_is_told() {
    if !with_one_watch("a_vault_with_more_folders_than_watches_is_told") {
        return;
    }
    let d = folder("few-watches");
    std::fs::create_dir_all(format!("{d}/v/sub")).unwrap();
    let mut v = vault::VaultSource::new(vault::Watcher::new(vec![format!("{d}/v")], ""));
    assert_eq!(codes(&look(&mut v, Instant::now())), [vault::CODE_INCOMPLETE]);
    assert!(v.due().is_some() && v.fd().is_some());
    std::fs::remove_dir_all(&d).unwrap();
}

/// The one watch is taken by Sarina's folder; most sessions are in the one in it.
#[test]
fn sessions_without_a_watch_are_looked_at_every_interval() {
    if !with_one_watch("sessions_without_a_watch_are_looked_at_every_interval") {
        return;
    }
    let d = folder("unwatched-sessions");
    std::fs::create_dir_all(format!("{d}/agent")).unwrap();
    let interval = Duration::from_secs(5);
    let mut a = agent::AgentSource::new(agent::Watcher::new(&d), interval);
    let now = Instant::now();
    look(&mut a, now);
    assert_eq!((a.fd().is_none(), a.due()), (true, Some(now + interval)));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn so_are_those_in_a_folder_made_later() {
    if !with_one_watch("so_are_those_in_a_folder_made_later") {
        return;
    }
    let d = folder("unwatched-later");
    let mut a = agent::AgentSource::new(agent::Watcher::new(&d), Duration::from_secs(5));
    let now = Instant::now();
    look(&mut a, now);
    assert!(a.fd().is_some());
    std::fs::create_dir(format!("{d}/agent")).unwrap();
    a.ready(now, &mut Vec::new());
    assert_eq!((a.fd().is_none(), a.due()), (true, Some(now)));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_remote_access_tool_installed_while_nothing_can_be_read_is_found_later() {
    if !alone("a_remote_access_tool_installed_while_nothing_can_be_read_is_found_later") {
        return;
    }
    let d = folder("late-package");
    for p in ["pacman/bash-5.3-1", "net/tun0", "proc", "root/etc/cron.d"] {
        std::fs::create_dir_all(format!("{d}/{p}")).unwrap();
    }
    std::fs::write(format!("{d}/net/tun0/tun_flags"), "0x1001\n").unwrap();
    let catalog = heimdall::remoteaccess::Catalog::builtin;
    let mut s = files::RaSource::new(catalog(), &format!("{d}/pacman"), &format!("{d}/net"));
    s.proc_dir = format!("{d}/proc");
    s.footholds.root = format!("{d}/root");
    s.bpf_list = || Ok(Vec::new());
    assert!(s.poll().is_empty());
    std::fs::create_dir(format!("{d}/pacman/anydesk-7.0-1")).unwrap();
    std::fs::write(format!("{d}/root/etc/ld.so.preload"), "/usr/lib/planted.so\n").unwrap();
    files(false);
    assert!(s.poll().is_empty());
    files(true);
    let found: Vec<String> = s.poll().iter().map(|e| e.f("signal").to_string()).collect();
    // (the tunnel was there all the time)
    assert_eq!(found, ["package", "foothold"]);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_journal_that_cannot_be_followed_is_told_once() {
    if !alone("a_journal_that_cannot_be_followed_is_told_once") {
        return;
    }
    let parser = journal::Parser { origins: None, threats: None };
    let mut s = journal::JournalSource::new("/nonexistent/cursor", parser, Duration::ZERO).with_program("/usr/bin/true");
    files(false);
    let out: Vec<Msg> = (0..4).flat_map(|_| look(&mut s, Instant::now())).collect();
    files(true);
    assert_eq!(codes(&out), [journal::CODE_UNFOLLOWED], "{out:?}");
}

/// One that ran for a while did follow the journal, also on a quiet computer: its end is none of those in a row.
#[test]
fn a_journal_that_was_quiet_for_long_was_followed() {
    let parser = journal::Parser { origins: None, threats: None };
    let mut s = journal::JournalSource::new("/nonexistent/cursor", parser, Duration::ZERO).with_program("/usr/bin/true");
    let (mut out, mut at) = (Vec::new(), Instant::now());
    let mut told_after = |lasted: u64| {
        at += Duration::from_secs(3600);
        s.run(at, &mut out);
        let until = Instant::now() + Duration::from_secs(20);
        while s.fd().is_some() {
            assert!(Instant::now() < until, "it does not end");
            s.ready(at + Duration::from_secs(lasted), &mut out);
        }
        codes(&out).len()
    };
    let told: Vec<usize> = [1, 86400, 1, 1, 1, 86400, 1, 1].map(&mut told_after).into();
    assert_eq!(told, [0, 0, 0, 1, 1, 1, 1, 2]);
}

fn alert(n: usize) -> Alert {
    Alert::integration(&format!("test-{n}"), &"x".repeat(500), "", &Fields::new())
}

#[test]
fn an_alert_log_that_could_not_be_opened_or_was_full_goes_on() {
    if !alone("an_alert_log_that_could_not_be_opened_or_was_full_goes_on") {
        return;
    }
    let d = folder("full-log");
    let path = format!("{d}/alerts.jsonl");
    files(false);
    let mut log = LogSink::open(&path);
    assert!(log.write(&alert(1)).is_err());
    files(true);
    assert_eq!(log.unwritten.lock().unwrap().take(), Some(("too many open files".into(), 1)));
    log.write(&alert(2)).unwrap();
    // the next one gets half its line in, as on a full disk
    // SAFETY: the signal of a file at its limit is not wanted, the error is
    unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    let size = std::fs::metadata(&path).unwrap().len();
    limit(libc::RLIMIT_FSIZE, Some(size + 100));
    assert!(log.write(&alert(3)).is_err() && log.write(&alert(4)).is_err());
    assert_eq!(std::fs::metadata(&path).unwrap().len(), size + 100);
    limit(libc::RLIMIT_FSIZE, None);
    assert_eq!(log.unwritten.lock().unwrap().take(), Some(("file too large".into(), 2)));
    log.write(&alert(5)).unwrap();
    log.write(&alert(6)).unwrap();
    // the next run finds a line that was cut off
    let size = std::fs::metadata(&path).unwrap().len();
    limit(libc::RLIMIT_FSIZE, Some(size + 100));
    assert!(log.write(&alert(7)).is_err());
    limit(libc::RLIMIT_FSIZE, None);
    for n in [8, 9] {
        LogSink::open(&path).write(&alert(n)).unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let read: Vec<Option<String>> =
        text.lines().map(|l| Alert::from_json(l.as_bytes()).ok().map(|a| a.fields["error_code"].clone())).collect();
    let read: Vec<&str> = read.iter().map(|code| code.as_deref().unwrap_or("cut off")).collect();
    assert_eq!(read, ["test-2", "cut off", "test-5", "test-6", "cut off", "test-8", "test-9"]);
    std::fs::remove_dir_all(&d).unwrap();
}

/// What came to the outputs: the request an alert says could not be made, or the alert's detector.
#[derive(Clone, Default)]
struct Outputs(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
impl Sink for Outputs {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        self.0.lock().unwrap().push(a.fields.get("request").unwrap_or(&a.detector_id).clone());
        Ok(())
    }
}

#[test]
fn what_root_could_not_be_asked_for_is_told() {
    if !alone("what_root_could_not_be_asked_for_is_told") {
        return;
    }
    let d = folder("not-asked");
    let (at, out) = (|f: &str| format!("{d}/{f}"), Outputs::default());
    let next = || Box::new(out.clone());
    let alert = |detector: &str, severity: &str, source: &str, kind: &str, fields: &str| {
        let a = format!(
            r#"{{"time":"2027-01-01T00:00:00Z","detector_id":"{detector}","severity":"{severity}","summary":"s","source":"{source}","event_kind":"{kind}","fields":{fields}}}"#
        );
        Alert::from_json(a.as_bytes()).unwrap()
    };
    std::fs::write(at("contain.json"), r#"{"auto_contain":true}"#).unwrap();
    std::fs::write(at("holds.json"), r#"{"auto_hold":true}"#).unwrap();
    let mut contain = heimdall::contain::Trigger::new(next(), &at("contain.json"), &at("contain-request.json"), &at("contained"));
    let mut hold = heimdall::holds::HoldTrigger::new(next(), |_| ());
    (hold.switch_path, hold.dir) = (at("holds.json"), at("holds"));
    let mut copy = heimdall::immunity::TakeHeld { next: next(), dir: at("requests"), log: |_| () };
    let sha = format!(r#"{{"sha256":"{}"}}"#, "ab".repeat(32));
    let mut all = || {
        contain.write(&alert("permission-escalation", "critical", "agent-session", "message", "{}")).unwrap();
        hold.write(&alert("remote-access", "critical", "remote-access", "remote_access", r#"{"provider":"ngrok","signal":"package"}"#))
            .unwrap();
        copy.write(&alert("limbo-exchange", "warning", "limbo", "exchange.held", &sha)).unwrap();
        std::mem::take(&mut *out.0.lock().unwrap())
    };
    files(false);
    assert_eq!(all(), ["permission-escalation", "contain", "remote-access", "hold", "limbo-exchange", "copy"]);
    // with room again each is asked for: a request that failed does not keep the next one waiting
    files(true);
    assert_eq!(all(), ["permission-escalation", "remote-access", "limbo-exchange"]);
    for asked in ["contain-request.json", "holds/ngrok.json", "requests/take-abababababababab.json"] {
        assert!(std::path::Path::new(&at(asked)).exists(), "{asked}");
    }
    // the switch can be read, but the disk takes no request
    std::fs::remove_file(at("contain-request.json")).unwrap();
    std::fs::create_dir(at("contain-request.json.tmp")).unwrap();
    let mut contain = heimdall::contain::Trigger::new(next(), &at("contain.json"), &at("contain-request.json"), &at("contained"));
    contain.write(&alert("permission-escalation", "critical", "agent-session", "message", "{}")).unwrap();
    assert_eq!(*out.0.lock().unwrap(), ["permission-escalation", "contain"]);
    std::fs::remove_dir_all(&d).unwrap();
}

/// A connection that nobody can take in for want of a descriptor lies there: the mesh's listener does not run in circles for it.
#[test]
fn the_mesh_waits_for_a_descriptor_without_a_busy_loop() {
    if !alone("the_mesh_waits_for_a_descriptor_without_a_busy_loop") {
        return;
    }
    let d = folder("mesh-full");
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let node = heimdall::mesh::Node {
        id: heimdall::mesh::load_or_create(&d).unwrap(),
        peers_path: format!("{d}/peers.json"),
        listen: format!("127.0.0.1:{port}"),
        min_severity: "warning".into(),
        out: std::sync::Arc::new(|_| ()),
        log: std::sync::Arc::new(|_| ()),
    };
    assert!(node.start(Box::new(Outputs::default())).is_ok());
    // SAFETY: plain calls with structures of our own
    let used = || unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        assert_eq!(libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t), 0);
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    };
    // SAFETY: as above
    unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        files(false);
        let mut to: libc::sockaddr_in = std::mem::zeroed();
        (to.sin_family, to.sin_port, to.sin_addr.s_addr) = (libc::AF_INET as u16, port.to_be(), u32::from_ne_bytes([127, 0, 0, 1]));
        assert_eq!(libc::connect(s, std::ptr::from_ref(&to).cast(), std::mem::size_of_val(&to) as u32), 0);
    }
    let before = used();
    std::thread::sleep(Duration::from_millis(500));
    let busy = used() - before;
    files(true);
    assert!(busy < Duration::from_millis(100), "{busy:?} of 500 ms");
    std::fs::remove_dir_all(&d).unwrap();
}
