//! `heimdalld scan --config PATH` (Go: cmd/heimdalld/main.go's cmdScan): one look at everything the daemon watches that can
//! be looked at once (Sarina's sessions, Limbo's whole log, the vaults, the watched files, the host's load, the ecosystem's
//! ports) through the daemon's detectors, the findings printed oldest first as alert lines. Exit 0 when nothing above info
//! was found, 1 when something was, 2 when the scan could not run or was incomplete (an unreadable session, vault or watched
//! file, a fault in a detector), so an audit that missed something never reads as clean.

// looks as root at what others may have left: no open that can wait (clippy.toml)
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

use super::goflag::FlagSet;
use super::golog::Logger;
use crate::alert::{Alert, Ring, Sink, WriterSink};
use crate::config::Config;
use crate::detect::{self, Deps};
use crate::engine::Engine;
use crate::event::Severity;
use crate::pkgverify::Verifier;
use crate::sources;
use crate::toolrules;
use std::sync::{Arc, Mutex};

pub fn main(args: &[String]) -> Option<i32> {
    Some(run(args))
}

/// Go's `loadConfigFlag`: `--config PATH` (flag set "heimdalld"), then the config; Go prints a flag error twice (the flag
/// package's own message and usage, then "heimdalld: " and the error).
pub fn load_config_flag(args: &[String]) -> Result<Config, String> {
    let mut fs = FlagSet::new("heimdalld");
    fs.string("config", "", "path to a JSON config file (optional)");
    if fs.parse(args).is_err() {
        return Err(fs.error());
    }
    Config::load_go(&fs.get_str("config"))
}

fn run(args: &[String]) -> i32 {
    let mut cfg = match load_config_flag(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("heimdalld: {e}");
            return 2;
        }
    };
    if cfg.agent_session_dir.is_empty() && cfg.limbo_event_log.is_empty() && cfg.vault_dirs.is_empty() {
        eprintln!("heimdalld: nothing to scan, because agent_session_dir, limbo_event_log, and vault_dirs aren't set in the config");
        return 2;
    }
    let logger = Logger::new("heimdalld: ", true);
    let ring = Arc::new(Mutex::new(Ring::new(cfg.ring_size)));
    cfg.agent_baseline_state_path = String::new(); // an audit learns nothing into the daemon's baseline
    let approvals = detect::Approvals::new("/etc/heimdall/remote-access-approved.json");
    let peers = cfg.mesh_peers_path.clone();
    let deps = Deps {
        verifier: Some(Box::new(Verifier::new(&cfg.pacman_db))),
        trust: Some(Box::new(crate::trust::Judge { store: crate::trust::Store::new(crate::trust::DEFAULT_DIR) })),
        mesh_peer: Some(Box::new(move |ip: &str| detect::mesh_peer_at(&peers, ip))),
        approved: Some(Box::new(move |id: &str| approvals.approved(id))),
        ephemeral: None,
        held: Some(Box::new(|sha: &str| {
            crate::immunity::sample_status(
                &std::env::var("HEIMDALL_IMMUNITY_DIR").unwrap_or_else(|_| crate::immunity::DEFAULT_DIR.into()),
                sha,
            )
        })),
        minutes: None,
    };
    let sink: Box<dyn Sink> = Box::new(ring.clone());
    let mut eng = Engine::new(sink, detect::daemon_detectors(&cfg, deps));
    if toolrules::enabled() {
        match toolrules::builtin() {
            Ok(tools) => {
                let n = tools.len();
                let v = Verifier::new(&cfg.pacman_db);
                eng.set_tool_rules(toolrules::Policy::new(tools, Box::new(move |p: &str| v.expected(p)), toolrules::caching_hasher()));
                logger.print(&format!("tool rules in force: {n} security tools ({})", toolrules::MARKER_PATH));
            }
            Err(e) => logger.print(&format!("tool rules not in force: {e}")),
        }
    }
    let mut incomplete = false; // some session or note could not be read

    if !cfg.agent_session_dir.is_empty() {
        let mut w = sources::agent::Watcher::new(&cfg.agent_session_dir);
        match w.poll() {
            Ok(events) => events.iter().for_each(|e| eng.handle(e)),
            Err(e) => {
                eprintln!("heimdalld: {e}");
                return 2;
            }
        }
        // a file that could not be read was not audited; that must not read as clean
        for i in w.issues() {
            eprintln!("heimdalld: warning: {i}");
            incomplete = true;
        }
    }

    // a scan is an audit: Limbo's whole log, no offset kept
    if !cfg.limbo_event_log.is_empty() {
        if let Err(e) = std::fs::metadata(&cfg.limbo_event_log) {
            if e.kind() == std::io::ErrorKind::NotFound {
                eprintln!("heimdalld: warning: limbo_event_log {} doesn't exist; nothing was checked there", cfg.limbo_event_log);
            }
        }
        let mut lw = sources::limbo::Watcher::new(&cfg.limbo_event_log, "", true);
        let all = std::fs::metadata(&cfg.limbo_event_log).map_or(0, |m| m.len());
        loop {
            let before = lw.offset();
            match lw.poll() {
                Ok(events) => events.iter().for_each(|e| eng.handle(e)),
                Err(e) => {
                    eprintln!("heimdalld: limbo event log: {}", limbo_error(&cfg.limbo_event_log, &e));
                    return 2;
                }
            }
            // (one look reads a part of it; what is written meanwhile is for the next scan)
            if lw.offset() == before || lw.offset() >= all {
                break;
            }
        }
        if lw.skipped > 0 {
            eprintln!("heimdalld: {} line(s) in the Limbo event log couldn't be read", lw.skipped);
        }
    }

    // an audit checks every note, remembering nothing
    if !cfg.vault_dirs.is_empty() {
        let mut vw = sources::vault::Watcher::new(cfg.vault_dirs.clone(), "");
        let events = vw.scan();
        for g in &vw.gone {
            eprintln!("heimdalld: warning: vault: {}", sources::go_path_error(g.op, &g.root, &g.why));
            incomplete = true;
        }
        if let Some(e) = &vw.missed {
            eprintln!("heimdalld: warning: vault: some notes weren't read: {}", sources::go_errno(e));
            incomplete = true;
        }
        events.iter().for_each(|e| eng.handle(e));
    }

    if !cfg.fim_paths.is_empty() {
        let mut fw = sources::fim::Watcher::new(&cfg.fim_paths, &cfg.fim_state_path);
        let (found, err) = fw.poll();
        if let Some(e) = err {
            eprintln!("heimdalld: fim state save error: {}", save_error(&cfg.fim_state_path, &e));
        }
        // (names that others chose are in it)
        for n in &found.notes {
            logger.print(&crate::gotext::escaped(n));
        }
        incomplete |= fw.waits();
        for (path, why) in fw.unread() {
            eprintln!("heimdalld: warning: watched files: {} is {why}: not checked", crate::gotext::escaped(&path));
            incomplete = true;
        }
        found.events.iter().for_each(|e| eng.handle(e));
    }

    // telemetry and the ports are best-effort in a one-shot scan: a missing /proc is silent, anything else printed
    match sources::telemetry::Telemetry::default().poll() {
        Ok(e) => eng.handle(&e),
        Err((why, e)) => {
            if why.is_none_or(|e| e.kind() != std::io::ErrorKind::NotFound) {
                eprintln!("heimdalld: telemetry poll error: {e}");
            }
        }
    }
    if !cfg.net_ports.is_empty() {
        let mut pw = sources::net::PortWatcher::new(&cfg.net_ports).reporting_first();
        match sources::net::read_tables(&["/proc/net/tcp".to_string(), "/proc/net/tcp6".to_string()]) {
            Ok(entries) => pw.observe(&entries).iter().for_each(|e| eng.handle(e)),
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("heimdalld: network exposure poll error: {}", crate::goerr::path("open", "/proc/net/tcp6", &e));
                }
            }
        }
    }
    incomplete |= eng.faulty; // (its alert says which detector)
    drop(eng);

    let found = ring.lock().map(|r| r.recent(0)).unwrap_or_default();
    if found.is_empty() {
        println!("heimdalld: no findings");
        return if incomplete { 2 } else { 0 };
    }
    let mut out = WriterSink::new(std::io::stdout());
    for a in found.iter().rev() {
        let _ = out.write(a);
    }
    verdict(found.iter().map(|a| &**a), incomplete)
}

/// What a scan ends with. A fault in heimdalld itself is no finding: it makes the scan incomplete.
fn verdict<'a>(mut found: impl Iterator<Item = &'a Alert>, incomplete: bool) -> i32 {
    match found.any(|a| a.severity > Severity::Info && a.detector_id != "integration") {
        true => 1,
        false if incomplete => 2,
        false => 0,
    }
}

/// Go's text for the Limbo log's read error (its open, stat, seek or read: Go names the operation and the path).
fn limbo_error(path: &str, e: &std::io::Error) -> String {
    crate::goerr::path(if e.raw_os_error() == Some(libc::EISDIR) { "read" } else { "open" }, path, e)
}

/// Go's text for the FIM state's write error: the temporary file could not be made ("open S.tmp: ...") or not renamed
/// into place ("rename S.tmp S: ...", the temporary file then still there).
fn save_error(state: &str, e: &std::io::Error) -> String {
    let tmp = format!("{state}.tmp");
    if std::fs::symlink_metadata(&tmp).is_ok_and(|m| m.is_file()) {
        crate::goerr::link("rename", &tmp, state, e)
    } else {
        crate::goerr::path("open", &tmp, e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Event, Fields, Finding};

    /// HEI-149: a scan in which a detector failed does not read as clean, nor as a finding.
    #[test]
    fn a_fault_makes_a_scan_incomplete() {
        let fault = Alert::integration("daemon_fault", "x", "y", &Fields::new());
        let of = |severity| Alert::from_finding(&Finding::new("d", severity, "s".into(), &Event::default()));
        let (info, warning) = (of(Severity::Info), of(Severity::Warning));
        for (found, incomplete, code) in [
            (vec![&info], false, 0),
            (vec![&info], true, 2),
            (vec![&info, &fault], true, 2),
            (vec![&fault, &warning], true, 1),
            (vec![&warning], false, 1),
        ] {
            assert_eq!(verdict(found.into_iter(), incomplete), code);
        }
    }
}
