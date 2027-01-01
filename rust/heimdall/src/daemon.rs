//! `heimdalld-rs run [--shadow]`: the daemon on one thread (and one more for the 6-hourly audits, `audit`, one for the looks at
//! the watched files, `sources::fim`, one each for the AI agents' sessions, the vaults and Limbo's log, `sources::beside`, and
//! one for the API). Every other source, the engine, the correlator and the alert writers
//! share one loop that sleeps in poll(2) until a source's descriptor is readable, a source's time comes, or SIGTERM/SIGINT
//! arrives (a signalfd). The API's alerts reach the loop as `Msg::Alert` through an `Inbox` (a channel and a pipe).
//!
//! So nothing on the loop may wait for somebody else: no open that can (clippy.toml), and what a drive or another program can
//! hold up is asked on a thread. systemd ends a loop that stands still all the same (`watchdog`).
//!
//! Shadow mode: the real sources, its own alert log and state files, no responses of any kind (no Limbo hold, no
//! containment request, no copy of a held file, nothing sent to a mesh peer, no API). It refuses to start with any state or
//! log path in the Go daemon's folder, so the two never write the same file. docs/RUST_SHADOW.md.
//!
//! In charge (no `--shadow`, for the switch): the same, plus the API on `api_addr` and the Limbo responder (`response.rs`;
//! never in shadow mode) with the Sarina advisory on a new hold (`advisor.rs`), the request to copy files Limbo held, and
//! containment requests (`contain.rs`), the remote-access hold requests (`holds.rs`, only when switched on), and the mesh
//! (`mesh.rs`). Trust (`trust.rs`) is watching, so it runs in both modes.

use crate::alert::{Alert, LogSink, MultiSink, Ring, Sink, WriterSink};
use crate::config::Config;
use crate::detect::{self, Deps};
use crate::engine::Engine;
use crate::event::Fields;
use crate::maintenance;
use crate::pkgverify::Verifier;
use crate::sources::{self, beside::Beside, later::Later, Msg, Source};
use crate::toolrules;
use crate::watchdog;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The Go daemon's own folder: a shadow daemon writes nothing there.
pub const GO_STATE_DIR: &str = "/var/lib/heimdall/";

/// (names that others chose can be in it: none of them begins a line in the journal)
fn log(m: &str) {
    eprintln!("heimdalld-rs: {}", crate::gotext::escaped(m));
}

/// The paths a shadow daemon writes, by config name, for the guard.
fn written_paths(cfg: &Config) -> Vec<(&'static str, &str)> {
    vec![
        ("alert_log_path", &cfg.alert_log_path),
        ("agent_state_path", &cfg.agent_state_path),
        ("vault_state_path", &cfg.vault_state_path),
        ("fim_state_path", &cfg.fim_state_path),
        ("limbo_state_path", &cfg.limbo_state_path),
        ("agent_baseline_state_path", &cfg.agent_baseline_state_path),
        ("conn_state_path", &cfg.conn_state_path),
        ("firewall_cursor_path", &cfg.firewall_cursor_path),
        ("package_audit_state_path", &cfg.package_audit_state_path),
        ("kernel_audit_state_path", &cfg.kernel_audit_state_path),
        ("hardening_state_path", &cfg.hardening_state_path),
    ]
}

/// Keeps a source's problem that stays from filling the journal: the same line is logged once an hour at most (a new or
/// changed line at once).
#[derive(Default)]
pub struct LogOnce {
    last: std::collections::HashMap<String, Instant>,
}

impl LogOnce {
    pub const AGAIN_AFTER: Duration = Duration::from_secs(3600);

    /// True when `line` should be logged now.
    pub fn first(&mut self, line: &str, now: Instant) -> bool {
        if let Some(t) = self.last.get(line) {
            if now.duration_since(*t) < Self::AGAIN_AFTER {
                return false;
            }
        }
        if self.last.len() >= 512 {
            self.last.retain(|_, t| now.duration_since(*t) < Self::AGAIN_AFTER);
        }
        self.last.insert(line.to_string(), now);
        true
    }
}

/// Refuses a shadow config that would share a file with the Go daemon.
pub fn check_shadow(cfg: &Config) -> Result<(), Vec<String>> {
    let mut bad = Vec::new();
    for (name, p) in written_paths(cfg) {
        if p.starts_with(GO_STATE_DIR) {
            bad.push(format!("{name} is {p}, in the Go daemon's folder; give the shadow daemon its own (e.g. /var/lib/heimdall-rs/)"));
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad)
    }
}

fn sarina_installed(cfg: &Config) -> bool {
    cfg.sarina_installed.is_empty() || std::path::Path::new(&cfg.sarina_installed).exists()
}

/// Blocks SIGTERM and SIGINT and returns a descriptor that becomes readable when one arrives.
fn signal_fd() -> std::io::Result<OwnedFd> {
    // SAFETY: plain libc calls on a local, zeroed sigset; the fd returned is owned here.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

struct Stdout;
impl std::io::Write for Stdout {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        std::io::stdout().lock().write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stdout().lock().flush()
    }
}

/// Without this the computer would seem watched and is not, or not by what holds a guest: heimdalld ends, and systemd starts it again
/// (Restart=on-failure, 5 seconds later). The next start that gets further tells of it (`daemon_ended_unasked`).
fn cannot_start(what: &str, e: &std::io::Error, mark: Option<watchdog::Mark>) -> i32 {
    log(&format!("{what} could not start: {e}"));
    if let Some(m) = mark {
        m.leave();
    }
    1
}

const RESPONSE: &str = "the Limbo quarantine response";

/// Starts the API on its own thread (Go: api.NewServer with every Set... of cmdRun) and returns the loop's end of its
/// messages and the address bound.
fn serve_api(
    cfg: &Config,
    ring: Arc<Mutex<Ring>>,
    incidents: Arc<Mutex<crate::correlate::State>>,
    minutes: crate::anomaly::Shared,
) -> std::io::Result<(sources::Inbox, std::net::SocketAddr)> {
    let (inbox, outbox) = sources::Inbox::new("api")?;
    let api = crate::api::Api {
        ring,
        incidents,
        reviewer: Some(Mutex::new(Default::default())),
        grants: Some(crate::grants::Store {
            requests: cfg.grant_requests_path.clone(),
            decisions: crate::grants::DEFAULT_DECISIONS.into(),
        }),
        access: Some(crate::api::Access::new(cfg.api_users.clone(), cfg.api_groups.clone())),
        alerts: Box::new(move |a| {
            outbox.send(Msg::Alert(a));
        }),
        files: crate::api::Files {
            audit: Some(crate::audit::report::Computer {
                tracker: cfg.security_tracker.clone(),
                pacman_db: cfg.pacman_db.clone(),
                kernel_vulns: cfg.kernel_vulns.clone(),
                modules: "/usr/lib/modules".into(),
                running: None,
                hardening_root: String::new(),
            }),
            lan_dir: (!cfg.lan_dir.is_empty()).then(|| cfg.lan_dir.clone()),
            immunity_dir: Some(std::env::var("HEIMDALL_IMMUNITY_DIR").unwrap_or_else(|_| crate::immunity::DEFAULT_DIR.into())),
            immunity_requests: Some(crate::immunity::REQUEST_DIR.into()),
            rule_drafts: Some(cfg.rule_drafts_path.clone()),
            ..Default::default()
        },
        minutes: Some(minutes),
    };
    let addr = crate::api::serve(&cfg.api_addr, api)?;
    Ok((inbox, addr))
}

/// The long audits that the config switches on.
fn audits(cfg: &Config) -> crate::audit::Audits {
    let every = Duration::from_secs(3600 * cfg.package_audit_interval_hours.max(1) as u64);
    crate::audit::Audits {
        packages: (!cfg.security_tracker.is_empty()).then(|| crate::audit::pkg::Watcher {
            tracker_path: cfg.security_tracker.clone(),
            pacman_db: cfg.pacman_db.clone(),
            state_path: cfg.package_audit_state_path.clone(),
        }),
        kernel: (!cfg.kernel_vulns.is_empty()).then(|| crate::audit::kernel::Watcher {
            list_path: cfg.kernel_vulns.clone(),
            modules_dir: "/usr/lib/modules".into(),
            state_path: cfg.kernel_audit_state_path.clone(),
            running: String::new(),
        }),
        hardening: (!cfg.hardening_state_path.is_empty()).then(|| crate::audit::hardening::Watcher {
            sys: crate::audit::hardening::System { root: String::new() },
            state_path: cfg.hardening_state_path.clone(),
        }),
        every,
        // the harness's made-up game-time tool
        gate: crate::audit::gametime::Gate { path: std::env::var("HEIMDALL_GAMETIME").unwrap_or_default(), retry: Duration::ZERO },
    }
}

/// Runs the daemon until SIGTERM or SIGINT. Exit code as the Go daemon's.
pub fn run(cfg: Config, shadow: bool) -> i32 {
    // names beside addresses (HEI-47, `heimdalld dns-names on`): the DNS cache's query log, handed over by systemd; taken
    // first, before this process opens a descriptor of its own or starts a thread (the hand-over's variables are removed)
    let dns_log = if shadow { None } else { sources::dnsnames::listened() };
    // the word systemd waits for (WatchdogSec=), given by this thread
    let word_due = watchdog::begin();
    if shadow {
        if let Err(bad) = check_shadow(&cfg) {
            log("refusing to run in shadow mode beside the Go daemon:");
            for b in bad {
                log(&format!("  {b}"));
            }
            return 2;
        }
    }
    let sig = match signal_fd() {
        Ok(fd) => fd,
        Err(e) => {
            log(&format!("cannot catch SIGTERM: {e}"));
            return 2;
        }
    };
    if shadow {
        log("shadow mode: watching beside the Go daemon, own alert log, no responses");
        if !cfg.api_addr.is_empty() {
            log(&format!("api_addr {} ignored: shadow mode serves no API (the Go daemon serves it)", cfg.api_addr));
        }
    }
    if cfg.agent_session_dir.is_empty() && cfg.limbo_event_log.is_empty() {
        log("no AI agent sessions or Limbo log to watch; watching the computer itself");
    }
    if !sarina_installed(&cfg) {
        log("Sarina is not installed: running on my own (alerts are explained with built-in text)");
    }
    // what is only heimdalld's: beside the alert log, else in its state folder (which a shadow daemon leaves alone)
    let own_dir = std::path::Path::new(&cfg.alert_log_path).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let state_dir = if own_dir.is_empty() { "/var/lib/heimdall" } else { own_dir.as_str() };
    let mark = (!shadow || !own_dir.is_empty()).then(|| watchdog::Mark::set(state_dir));

    // the alert outputs: stdout, the recent ring (for the API, step 3) and the alert log
    let mut sinks: Vec<Box<dyn Sink>> = vec![Box::new(WriterSink::new(Stdout))];
    let ring = Arc::new(Mutex::new(Ring::new(cfg.ring_size)));
    // what was critical before this start is still listed (an alert log that is not there yet has nothing to give)
    if !cfg.alert_log_path.is_empty() {
        let back = ring.lock().unwrap_or_else(|p| p.into_inner()).restore(&cfg.alert_log_path, crate::gotime::Time::now());
        if let Err(e) = back.or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }) {
            log(&format!("the critical alerts from before could not be read from {}: {e}", cfg.alert_log_path));
        }
    }
    sinks.push(Box::new(ring.clone()));
    // the telemetry's last hour, minute by minute: the baseline detector marks it, GET /v1/telemetry answers it (HEI-80)
    let minutes: crate::anomaly::Shared = Default::default();
    let mut unwritten = crate::alert::Unwritten::default();
    if !cfg.alert_log_path.is_empty() {
        let alert_log = LogSink::open(&cfg.alert_log_path);
        unwritten = alert_log.unwritten.clone();
        sinks.push(Box::new(alert_log));
    }
    let approvals = detect::Approvals::new("/etc/heimdall/remote-access-approved.json");
    // the signed list of the AI agents' behaviour files (HEIMDALL_TRUST_DIR in tests); watching only, in both modes
    let trust_store = crate::trust::Store::new(&std::env::var("HEIMDALL_TRUST_DIR").unwrap_or_else(|_| crate::trust::DEFAULT_DIR.into()));
    let peers = cfg.mesh_peers_path.clone();
    let deps = Deps {
        verifier: Some(Box::new(Verifier::new(&cfg.pacman_db))),
        trust: Some(Box::new(crate::trust::Judge { store: trust_store.clone() })),
        mesh_peer: Some(Box::new(move |ip: &str| detect::mesh_peer_at(&peers, ip))),
        approved: Some(Box::new(move |id: &str| approvals.approved(id))),
        ephemeral: None,
        held: Some(Box::new(|sha: &str| {
            crate::immunity::sample_status(
                &std::env::var("HEIMDALL_IMMUNITY_DIR").unwrap_or_else(|_| crate::immunity::DEFAULT_DIR.into()),
                sha,
            )
        })),
        minutes: Some(minutes.clone()),
    };
    // every alert passes the correlator on its way to the outputs: related alerts become one incident alert (Go: correlate)
    let raw_outputs = Arc::new(Mutex::new(MultiSink { sinks }));
    let mut base: Box<dyn Sink> = Box::new(raw_outputs.clone());
    // the owner's other computers (docs/MESH.md), in charge only: local alerts of at least mesh_min_severity go to the
    // enrolled peers, and theirs come in to the outputs only (never to the correlator, containment or quarantine)
    let mesh_says = |what: &str| {
        log(&format!("mesh: {what}"));
        let _ = raw_outputs.clone().write(&sources::later::off("the mesh", what));
    };
    let mesh_off = |e: &str| mesh_says(&format!("it is off: {e}"));
    let peers = detect::peers_and_skipped(&cfg.mesh_peers_path);
    let mesh_wanted = !cfg.mesh_listen.is_empty() || peers.as_ref().is_ok_and(|(p, _)| !p.is_empty());
    if let (false, Ok((_, skipped @ 1..))) = (shadow, &peers) {
        mesh_says(&format!("{skipped} of the peers in {} left out: no valid name, fingerprint or address", cfg.mesh_peers_path));
    }
    if shadow {
        if mesh_wanted {
            log("mesh: not in shadow mode (the Go daemon is the one in the mesh)");
        }
    } else if let Err(e) = &peers {
        // (also without mesh_listen: whoever has such a file wants its peers to be told)
        mesh_off(e);
    } else if mesh_wanted {
        match crate::mesh::load_or_create(&cfg.mesh_dir) {
            Err(e) => mesh_off(&e),
            Ok(id) => {
                let fp = id.fingerprint.clone();
                let out = raw_outputs.clone();
                let node = crate::mesh::Node {
                    id,
                    peers_path: cfg.mesh_peers_path.clone(),
                    listen: cfg.mesh_listen.clone(),
                    min_severity: cfg.mesh_min_severity.clone(),
                    out: Arc::new(move |a: Alert| {
                        let _ = out.lock().unwrap_or_else(|p| p.into_inner()).write(&a);
                    }),
                    log: Arc::new(log),
                };
                match node.start(base) {
                    Ok((sink, n)) => {
                        base = Box::new(sink);
                        log(&format!("mesh on as {fp}: {n} peer(s)"));
                    }
                    Err((e, next)) => {
                        base = next;
                        mesh_off(&e);
                    }
                }
            }
        }
    }
    let corr = crate::correlate::Correlator::new(base);
    let incidents = corr.state.clone();
    // `outputs` is Go's multiSink: the correlator and the outputs. The engine writes through it; alerts raised off the loop
    // (the API) and the sources' integration alerts go to it directly, past any response
    let outputs = Arc::new(Mutex::new(corr));
    // the Limbo responder: in charge only, never in shadow mode (it is the one thing here that acts on another project)
    let mut engine_sink: Box<dyn Sink> = Box::new(outputs.clone());
    let mut responder: Option<crate::response::Handle> = None;
    let mut responder_inbox: Option<sources::Inbox> = None;
    if !shadow && !cfg.limbo_control_socket.is_empty() && cfg.limbo_auto_quarantine {
        // Sarina's opinion on each new hold (Go: response.IfInstalled{Inner: NewSarina(...)}); a URL that is not loopback stops
        // the daemon as in Go
        let mut advisor: Option<Box<dyn crate::advisor::Advisor>> = None;
        if !cfg.sarina_url.is_empty() {
            let token = if cfg.sarina_token.is_empty() {
                std::env::var("HEIMDALL_SARINA_TOKEN").unwrap_or_default()
            } else {
                cfg.sarina_token.clone()
            };
            match crate::advisor::Sarina::new(&cfg.sarina_url, &token, &cfg.sarina_cwd) {
                Ok(s) => {
                    let c2 = cfg.clone();
                    advisor = Some(Box::new(crate::advisor::IfInstalled {
                        inner: Box::new(s),
                        installed: Box::new(move || sarina_installed(&c2)),
                    }));
                }
                // an https URL: Go would speak TLS to it; this daemon goes on without the advisory instead of stopping
                Err(e) if e.contains("only http://") => log(&format!("Sarina advisories off: {e}")),
                Err(e) => {
                    log(&e);
                    return 2;
                }
            }
        }
        let advising = advisor.is_some();
        // an advisory waits while a conversation with Sarina is open (HEI-42); the accounts' runtime folders are read only
        let conversations = if advising {
            match crate::advisor::Conversations::new(
                crate::advisor::CONVERSATION_ROOT,
                crate::advisor::CONVERSATION_DIR,
                crate::advisor::CONVERSATION_LONGEST,
            ) {
                Ok(c) => Some(Arc::new(c)),
                Err(e) => {
                    log(&format!("Sarina advisories will not wait for a conversation: {e}"));
                    None
                }
            }
        } else {
            None
        };
        let (inbox, outbox) = match sources::Inbox::new("limbo-responder") {
            Ok(both) => both,
            Err(e) => return cannot_start(RESPONSE, &e, mark),
        };
        let settings = crate::response::Settings {
            delay: if cfg.limbo_quarantine_delay_seconds > 0 {
                Duration::from_secs(cfg.limbo_quarantine_delay_seconds as u64)
            } else {
                crate::response::Settings::default().delay
            },
            backlog_threshold: if cfg.limbo_backlog_threshold > 0 {
                cfg.limbo_backlog_threshold as usize
            } else {
                crate::response::Settings::default().backlog_threshold
            },
            conversations,
            ..Default::default()
        };
        let started = crate::response::Responder::new(
            engine_sink,
            Box::new(crate::response::Client { socket: cfg.limbo_control_socket.clone() }),
            advisor,
            settings,
            Box::new(move |a| {
                outbox.send(Msg::Alert(a));
            }),
            Box::new(log),
        );
        let (r, h) = match started {
            Ok(both) => both,
            Err(e) => return cannot_start(RESPONSE, &e, mark),
        };
        engine_sink = Box::new(r);
        responder = Some(h);
        responder_inbox = Some(inbox);
        log(&format!("Limbo quarantine response enabled (control socket {}, Sarina advisories: {advising})", cfg.limbo_control_socket));
    }
    if !shadow {
        // a file Limbo held as malware is copied into immunity's store by the root unit (Go: takeHeld, outside the responder)
        engine_sink = Box::new(crate::immunity::TakeHeld { next: engine_sink, dir: crate::immunity::REQUEST_DIR.into(), log });
        // a remote-access tool the owner has not approved asks the root unit to hold it (only when switched on in
        // remote-access-holds.json; HEI-14, holds.rs)
        engine_sink = Box::new(crate::holds::HoldTrigger::new(engine_sink, log));
        // a critical finding about the AI agents asks the root unit to contain them (only when switched on in contain.json);
        // outermost, as Go's: engine -> contain.Trigger -> (holds, Rust only) -> takeHeld -> Responder -> outputs
        engine_sink = Box::new(crate::contain::Trigger::new(
            engine_sink,
            crate::contain::CONFIG_PATH,
            crate::contain::REQUEST_PATH,
            crate::contain::MARKER_PATH,
        ));
    }
    let mut eng = Engine::new(engine_sink, detect::daemon_detectors(&cfg, deps));
    eng.set_maintenance(maintenance::Watcher::new(&cfg.maintenance_path), &cfg.maintenance_soften);
    if toolrules::enabled() {
        match toolrules::builtin() {
            Ok(tools) => {
                let n = tools.len();
                let v = Verifier::new(&cfg.pacman_db);
                eng.set_tool_rules(toolrules::Policy::new(tools, Box::new(move |p: &str| v.expected(p)), toolrules::caching_hasher()));
                log(&format!("tool rules in force: {n} security tools ({})", toolrules::MARKER_PATH));
            }
            Err(e) => log(&format!("tool rules not in force: {e}")),
        }
    }
    // with trust on, the AI agents' behaviour files and folders are watched too (their changes judged against the signed list
    // after a short grace, so a change signed right after it was made stays quiet)
    let mode = trust_store.mode();
    let tw = if mode == "off" { crate::trust::WatchList::default() } else { trust_store.watch() };
    let (tw_files, tw_dirs) = (tw.files.unwrap_or_default(), tw.dirs.unwrap_or_default());
    if mode != "off" {
        log(&format!("trust {mode}: watching {} behaviour file(s) and {} folder(s) of the AI agents", tw_files.len(), tw_dirs.len()));
    }

    let secs = |ns: i64| Duration::from_nanos(ns.max(1_000_000_000) as u64);
    let mut srcs: Vec<Box<dyn Source + '_>> = vec![Box::new(sources::maintenance::MaintenanceSource::new(&cfg.maintenance_path))];
    srcs.push(Box::new(sources::telemetry::TelemetrySource::new(Default::default(), secs(cfg.telemetry_interval()))));
    if !cfg.fim_paths.is_empty() || tw_files.len() + tw_dirs.len() > 0 {
        log(&format!(
            "watching {} file(s) for integrity (poll every {})",
            cfg.fim_paths.len(),
            crate::gotext::duration(cfg.fim_poll_interval())
        ));
        let w = sources::fim::Watcher::new(&cfg.fim_paths, &cfg.fim_state_path).with_trust(&tw_files, &tw_dirs, 2 * 60 * 1_000_000_000);
        match sources::fim::FimSource::start(w, secs(cfg.fim_poll_interval())) {
            Ok(s) => srcs.push(Box::new(s)),
            Err(e) => return cannot_start("the file watch", &e, mark),
        }
    }
    // what lies where an account or the config put it: a drive that does not answer there holds up its own thread only
    let mut beside = Vec::new();
    if !cfg.limbo_event_log.is_empty() {
        log(&format!(
            "watching Limbo event log {} (poll every {})",
            cfg.limbo_event_log,
            crate::gotext::duration(cfg.limbo_poll_interval())
        ));
        let w = sources::limbo::Watcher::new(&cfg.limbo_event_log, &cfg.limbo_state_path, false);
        let s = sources::limbo::LimboSource::new(w, secs(cfg.limbo_poll_interval()));
        beside.push(Beside::start(s, "Limbo's log", &cfg.limbo_event_log));
    }
    if !cfg.vault_dirs.is_empty() {
        log(&format!("checking the notes of {} AI agent vault(s) when they change", cfg.vault_dirs.len()));
        let s = sources::vault::VaultSource::new(sources::vault::Watcher::new(cfg.vault_dirs.clone(), &cfg.vault_state_path));
        beside.push(Beside::start(s, "the AI agents' vaults", &cfg.vault_dirs.join(", ")));
    }
    if !cfg.agent_session_dir.is_empty() {
        log(&format!(
            "watching {} (read when the kernel says a session changed, at most every {} per busy session; all of it every 10 minutes)",
            cfg.agent_session_dir,
            crate::gotext::duration(cfg.poll_interval())
        ));
        let w = if cfg.agent_state_path.is_empty() {
            sources::agent::Watcher::new(&cfg.agent_session_dir)
        } else {
            sources::agent::Watcher::with_state(&cfg.agent_session_dir, &cfg.agent_state_path)
        };
        let s = sources::agent::AgentSource::new(w, secs(cfg.poll_interval()));
        beside.push(Beside::start(s, "the AI agent's sessions", &cfg.agent_session_dir));
    }
    for b in beside {
        match b {
            Ok(b) => srcs.push(Box::new(b)),
            Err(e) => return cannot_start("a watch", &e, mark),
        }
    }
    // one read of /proc/net/tcp{,6} per interval, shared by the port, connection and listener watchers
    let mut tables = sources::net::Tables::new("/proc");
    if !cfg.net_ports.is_empty() {
        log(&format!(
            "watching {} ecosystem port(s) for non-loopback exposure (poll every {})",
            cfg.net_ports.len(),
            crate::gotext::duration(cfg.net_poll_interval())
        ));
        tables.ports(sources::net::PortWatcher::new(&cfg.net_ports), secs(cfg.net_poll_interval()));
    }
    let mut origins = crate::ipintel::Resolver::new(&cfg.ip_databases);
    if origins.available() {
        log("naming where remote addresses belong from the offline IP database");
    } else {
        log("no IP database yet: remote addresses show no origin (heimdall-intel-update fetches one)");
    }
    let mut threats = crate::ipintel::Lists::new(&cfg.threat_list_dir);
    match threats.count() {
        (0, _) => log("no threat lists yet (heimdall-intel-update fetches them)"),
        (n, e) => log(&format!("checking connections against {n} threat list(s), {e} entries")),
    }
    // read on a thread of its own from here on: dnsmasq waits for every line it writes there
    let mut names = None;
    if let Some(fifo) = dns_log {
        match sources::dnsnames::start(fifo, cfg.conn_watch) {
            Ok(n) => {
                names = n;
                log("reading the DNS cache's query log: names beside addresses, in memory only (heimdalld dns-names)");
            }
            Err(e) => return cannot_start("the reader of the DNS cache's query log", &e, mark),
        }
    }
    if cfg.conn_watch {
        log(&format!("logging connections per process (poll every {})", crate::gotext::duration(cfg.conn_poll_interval())));
        let mut cw = sources::net::ConnWatcher::new("/proc", &cfg.conn_state_path, &cfg.app_network_policy);
        cw.origins = Some(origins);
        cw.threats = Some(threats);
        cw.remote_access = Some(crate::remoteaccess::Identifier::new(crate::remoteaccess::Catalog::builtin()));
        cw.names = names;
        tables.connections(cw, secs(cfg.conn_poll_interval()));
    }
    // the Wi-Fi results and the device list keep their offsets next to the results, in the Go daemon's folder; the shadow
    // daemon keeps its own beside its alert log (starting from the Go daemon's, read-only)
    let offsets = |s: sources::files::LinesSource| if own_dir.is_empty() { s } else { s.offset_in(&own_dir) };
    let standing = |name: &str| sources::standing::Standing::load(&format!("{state_dir}/standing-{name}.json"), "/proc");
    if !cfg.wifi_results.is_empty() {
        srcs.push(Box::new(offsets(sources::files::LinesSource::wifi(&cfg.wifi_results))));
        let dir = std::path::Path::new(&cfg.wifi_results).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let mut router = sources::files::RouterSource::new(&format!("{dir}/current.json"), "/proc");
        router.standing = standing("router");
        srcs.push(Box::new(router));
        // on every network: a second DHCP server or IPv6 router (the dispatcher's lines and the kernel's IPv6 table; sends nothing)
        srcs.push(Box::new(sources::rogue::RogueSource::new(
            "/run/heimdall-net/netid.jsonl",
            &format!("{dir}/current.json"),
            // a shadow daemon keeps its own memory beside its alert log, never in the Go daemon's folder
            &format!("{}/routers.json", if own_dir.is_empty() { &dir } else { &own_dir }),
            "/proc",
        )));
    }
    if !cfg.lan_dir.is_empty() {
        srcs.push(Box::new(offsets(sources::files::LinesSource::lan(&cfg.lan_dir))));
    }
    // what ClamAV found in the files of packages pacman installed (HEI-34, root's heimdall-pkgscan.service); the offset in
    // the daemon's own folder (the findings' folder is root's)
    srcs.push(Box::new(sources::files::LinesSource::pkgscan(crate::cli::pkgscan::FINDINGS, state_dir)));
    if cfg.listen_watch {
        tables.listeners(sources::net::ListenWatcher::new("/proc"), Duration::from_secs(15));
        let ra = crate::remoteaccess::Catalog::builtin();
        log(&format!(
            "watching for {} remote-access tools (installed packages and tunnel interfaces every 15s, connections by program)",
            ra.providers.len()
        ));
        let mut remote = sources::files::RaSource::new(ra, &cfg.pacman_db, "/sys/class/net");
        remote.standing = standing("remote-access");
        srcs.push(Box::new(remote));
        // Tailscale's posture where it is installed (HEI-13): SSH, Funnel, Serve, its web interface, new devices
        srcs.push(Box::new(sources::tailscale::TailscaleSource::new("/usr/bin/tailscale", sources::tailscale::PEERS_FILE)));
        // what /proc and /proc/net leave out but the kernel answers for (a rootkit's mark), every five minutes
        let sys = sources::crossview::System { proc_dir: "/proc".into(), cgroup_dir: "/sys/fs/cgroup".into() };
        let mut hidden = sources::crossview::CrossView::new(sys);
        hidden.standing = standing("crossview");
        srcs.push(Box::new(hidden));
    }
    if !tables.is_empty() {
        srcs.push(Box::new(tables));
    }
    if cfg.firewall {
        log(&format!(
            "following the firewall and SSH logins in the journal (journalctl started again {} after it ends)",
            crate::gotext::duration(cfg.firewall_poll_interval())
        ));
        let parser = sources::journal::Parser {
            origins: Some(crate::ipintel::Resolver::new(&cfg.ip_databases)),
            threats: Some(crate::ipintel::Lists::new(&cfg.threat_list_dir)),
        };
        let restart = Duration::from_nanos(cfg.firewall_poll_interval() as u64);
        let mut j = sources::journal::JournalSource::new(&cfg.firewall_cursor_path, parser, restart);
        if let Ok(p) = std::env::var("HEIMDALL_JOURNALCTL") {
            j = j.with_program(&p); // the harness's made-up journal
        }
        srcs.push(Box::new(j));
    }
    // the long audits, on a thread of their own; they wait while a game runs (Yggdrasil's game time), watching never does
    if !cfg.security_tracker.is_empty() {
        log(&format!(
            "matching installed packages against the security tracker (every {})",
            crate::gotext::duration(audits(&cfg).every.as_nanos() as i64)
        ));
    }
    if !audits(&cfg).is_empty() {
        let without = "packages with known holes, old kernels and weak settings are not looked for";
        let start = Box::new(|| Ok(Box::new(crate::audit::AuditSource::start(audits(&cfg))?) as Box<dyn Source>));
        srcs.push(Box::new(Later::start("the audits", without, start)));
    }

    if let Some(inbox) = responder_inbox.take() {
        srcs.push(Box::new(inbox));
    }
    // the API, in charge only (Go: cmdRun's api block): its own thread; the alerts it raises come to this loop as messages
    if !shadow && !cfg.api_addr.is_empty() {
        let (ring, incidents, cfg) = (ring.clone(), incidents.clone(), &cfg);
        let start = Box::new(move || {
            let (inbox, addr) = serve_api(cfg, ring.clone(), incidents.clone(), minutes.clone())?;
            log(&format!("status API listening on {addr}"));
            Ok(Box::new(inbox) as Box<dyn Source>)
        });
        let without = "the desktop shows no alerts, and Sarina's memory and requests are not checked";
        srcs.push(Box::new(Later::start("the status API", without, start)));
    }

    let session_dir = cfg.agent_session_dir.clone();
    let quiet_missing_dir = !sarina_installed(&cfg);
    let mut out = outputs.clone();
    let write_out = |out: &mut Arc<Mutex<crate::correlate::Correlator>>, a: &Alert| {
        if let Err(e) = out.write(a) {
            log(&format!("alert sink write failed: {e}"));
        }
    };
    let mut repeats = LogOnce::default();
    let mut dispatch = |eng: &mut Engine, msgs: Vec<Msg>| {
        for m in msgs {
            watchdog::alive();
            match m {
                Msg::Event(e) => eng.handle(&e),
                Msg::LimboEvent(e) => {
                    eng.handle(&e);
                    if let Some(h) = &responder {
                        h.observe(&e); // after the engine, so a trigger is ordered before what follows it
                    }
                }
                Msg::Log(l) => {
                    if repeats.first(&l, Instant::now()) {
                        log(&l);
                    }
                }
                Msg::Issue(i) => {
                    // no session folder because Sarina is not installed: nothing is wrong, nothing to read yet
                    if quiet_missing_dir
                        && i.code == sources::agent::CODE_UNREADABLE
                        && i.path == session_dir
                        && i.detail.ends_with("no such file or directory")
                    {
                        continue;
                    }
                    log(&format!("poll error: {i}"));
                    let a = Alert::integration(
                        &i.code,
                        &format!("{}: {}", i.path, i.detail),
                        &i.remedy,
                        &Fields::from([("path".to_string(), i.path.clone())]),
                    );
                    write_out(&mut out, &a);
                }
                Msg::Alert(a) => write_out(&mut out, &a),
            }
        }
    };

    if let Some(m) = mark.as_ref().filter(|m| m.tell) {
        let detail = "heimdalld's last run ended without being told to (it crashed, was killed, could not start or keep one of its \
                      watches, or stood still until systemd ended it), and until this start nothing was watched";
        let remedy = "journalctl -u heimdall -b says which; if it happens again, report it with those lines";
        log(&format!("{}: {detail}", watchdog::CODE_ENDED));
        write_out(&mut outputs.clone(), &Alert::integration(watchdog::CODE_ENDED, detail, remedy, &Fields::new()));
        m.told();
    }

    // the first trim right after the first looks (the state files read, thousands of sessions looked at)
    let mut trimmed = Instant::now().checked_sub(Duration::from_secs(61)).unwrap_or_else(Instant::now);
    let mut log_told = LogOnce::default();
    loop {
        let now = Instant::now();
        // an alert log that cannot be written is told by the outputs that are left (the API, the journal), once an hour at most
        let missing = || unwritten.lock().unwrap_or_else(|p| p.into_inner());
        if missing().is_some() && log_told.first(crate::alert::CODE_UNWRITTEN, now) {
            let (why, n) = missing().take().unwrap_or_default();
            let issue = sources::Issue {
                code: crate::alert::CODE_UNWRITTEN.into(),
                path: cfg.alert_log_path.clone(),
                detail: format!("the alert log could not be written ({why}): {n} alert(s) are missing in it"),
                remedy: "make room on the disk, or let heimdalld's user write there; the missing alerts are in: journalctl -u heimdall"
                    .into(),
            };
            dispatch(&mut eng, vec![Msg::Issue(issue)]);
            *missing() = None; // (this one may be missing there too)
        }
        for s in srcs.iter_mut() {
            watchdog::alive();
            if s.due().is_some_and(|d| d <= now) {
                let mut out = Vec::new();
                s.run(now, &mut out);
                dispatch(&mut eng, out);
            }
        }
        // a full look at thousands of sessions leaves freed heap behind; hand it back to the kernel now and then, so the
        // resident size stays what the daemon uses (cheap: a walk of a small heap, at most once a minute)
        if now.duration_since(trimmed) >= Duration::from_secs(60) {
            // SAFETY: malloc_trim only releases free memory at the top of glibc's heaps.
            unsafe { libc::malloc_trim(0) };
            trimmed = now;
        }
        let now = Instant::now();
        let wait = srcs.iter().filter_map(|s| s.due()).min().map_or(Duration::from_secs(3600), |d| d.saturating_duration_since(now));
        let wait = wait.min(word_due.unwrap_or(wait));
        let ready: Vec<usize>;
        let stop: bool;
        {
            let mut fds: Vec<rustix::event::PollFd<'_>> = vec![rustix::event::PollFd::new(&sig, rustix::event::PollFlags::IN)];
            let mut owner: Vec<usize> = Vec::new();
            for (i, s) in srcs.iter().enumerate() {
                if let Some(fd) = s.fd() {
                    fds.push(rustix::event::PollFd::from_borrowed_fd(fd, rustix::event::PollFlags::IN));
                    owner.push(i);
                }
            }
            let ts = rustix::event::Timespec {
                tv_sec: wait.as_secs().min(3600) as i64,
                tv_nsec: if wait.as_secs() >= 3600 { 0 } else { wait.subsec_nanos() as i64 },
            };
            match rustix::event::poll(&mut fds, Some(&ts)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => {
                    log(&format!("poll: {e}"));
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
            stop = !fds[0].revents().is_empty();
            ready = fds[1..].iter().zip(&owner).filter(|(f, _)| !f.revents().is_empty()).map(|(_, i)| *i).collect();
        }
        if stop {
            break;
        }
        let now = Instant::now();
        for i in ready {
            watchdog::alive();
            let mut out = Vec::new();
            srcs[i].ready(now, &mut out);
            dispatch(&mut eng, out);
        }
    }
    log("shutting down");
    if let Some(h) = &responder {
        if !h.shutdown(Duration::from_secs(3)) {
            log("abandoned in-flight Limbo quarantine or advisory calls");
        }
    }
    for s in srcs.iter_mut() {
        let mut out = Vec::new();
        s.stop(&mut out);
        dispatch(&mut eng, out);
    }
    drop((ring, incidents)); // for the API
    if sources::dnsnames::failed() {
        // the DNS log's reader stopped: systemd starts heimdalld again (Restart=on-failure), and the next start tells of it
        if let Some(m) = mark {
            m.leave();
        }
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_problem_that_stays_is_logged_once_an_hour() {
        let mut l = LogOnce::default();
        let t = Instant::now();
        assert!(l.first("wifi results: read-only file system", t));
        for s in 1..360 {
            assert!(!l.first("wifi results: read-only file system", t + Duration::from_secs(10 * s)));
        }
        assert!(l.first("device list: read-only file system", t + Duration::from_secs(5)), "another line at once");
        assert!(l.first("wifi results: read-only file system", t + LogOnce::AGAIN_AFTER));
    }

    #[test]
    fn a_shadow_config_never_shares_a_file_with_the_go_daemon() {
        // the Go defaults point into /var/lib/heimdall/: refused, each named
        let bad = check_shadow(&Config::default()).unwrap_err();
        assert!(bad.iter().any(|b| b.starts_with("agent_state_path")), "{bad:?}");
        for (_, p) in written_paths(&Config::default()) {
            assert!(p.is_empty() || p.starts_with(GO_STATE_DIR), "{p}");
        }
        let c = Config {
            agent_state_path: "/var/lib/heimdall-rs/agent-sessions.json".into(),
            vault_state_path: "/var/lib/heimdall-rs/vault-notes.json".into(),
            agent_baseline_state_path: String::new(),
            conn_state_path: String::new(),
            firewall_cursor_path: String::new(),
            package_audit_state_path: String::new(),
            kernel_audit_state_path: String::new(),
            hardening_state_path: String::new(),
            ..Config::default()
        };
        assert!(check_shadow(&c).is_ok());
    }
}
