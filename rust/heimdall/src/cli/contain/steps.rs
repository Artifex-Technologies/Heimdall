//! What containment does to the computer (Go: internal/contain: the Runner in contain.go, Real in system.go): the lock, the
//! evidence (`evidence.rs`), Sarina stopped, the models unloaded, the check a minute later, and the emergency step. The same
//! calls to systemctl, fuser, nvidia-smi and the model server as Go's, the same files; but Sarina is stopped as soon as the
//! evidence no longer needs her running, and nothing an ordinary account holds up is waited for without a limit (HEI-119).

use super::evidence::Evidence;
use crate::cli::apart;
use crate::cli::immunity::store;
use crate::gojson;
use crate::gotime::Time;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

/// The model server (Go: Real.Ollama's default).
const OLLAMA: &str = "127.0.0.1:11434";

/// When the containment is checked.
const CHECK: Duration = Duration::from_secs(60);
/// How long the evidence may still take after that check, and before the emergency step goes on.
const EVIDENCE_AFTER: Duration = Duration::from_secs(10 * 60);
const EVIDENCE_EMERGENCY: Duration = Duration::from_secs(2 * 60);

fn quiet(cmd: &str, args: &[&str]) -> Option<std::process::Output> {
    std::process::Command::new(cmd).args(args).stdin(std::process::Stdio::null()).output().ok()
}

/// One HTTP request to the model server; Go's url.Error text when it does not answer. While the model server is not running any
/// account can listen there, so all of it is over at `until`.
fn http(method: &str, path: &str, body: Option<&str>, until: Instant) -> Result<Vec<u8>, String> {
    let left = || Some(until.saturating_duration_since(Instant::now())).filter(|d| !d.is_zero());
    let verb = format!("{}{}", &method[..1], method[1..].to_ascii_lowercase());
    let url = format!("http://{OLLAMA}{path}");
    let addr: std::net::SocketAddr = OLLAMA.parse().unwrap();
    let late = || format!("{verb} \"{url}\": no answer in time");
    let mut s = std::net::TcpStream::connect_timeout(&addr, left().ok_or_else(late)?)
        .map_err(|e| format!("{verb} \"{url}\": dial tcp {OLLAMA}: connect: {}", crate::goerr::text(&e)))?;
    let _ = s.set_write_timeout(Some(left().ok_or_else(late)?));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {OLLAMA}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n");
    match body {
        Some(b) => req.push_str(&format!("Content-Length: {}\r\nContent-Type: application/json\r\n\r\n{b}", b.len())),
        None => req.push_str("\r\n"),
    }
    s.write_all(req.as_bytes()).map_err(|e| format!("{verb} \"{url}\": {}", crate::goerr::text(&e)))?;
    let (mut raw, mut b) = (Vec::new(), [0u8; 8192]);
    while raw.len() < 2 << 20 {
        let _ = s.set_read_timeout(Some(left().ok_or_else(late)?));
        match s.read(&mut b) {
            Ok(n) if n > 0 => raw.extend_from_slice(&b[..n]),
            _ => break,
        }
    }
    crate::response::parse_reply(&raw, 1 << 20).map(|r| r.body).ok_or_else(|| format!("{verb} \"{url}\": malformed HTTP response"))
}

/// Go's `ModelsLoaded`: the model server's loaded models (None when it does not answer).
pub fn models_loaded() -> Option<Vec<String>> {
    let b = http("GET", "/api/ps", None, Instant::now() + Duration::from_secs(5)).ok()?;
    let v = gojson::parse_first(&b).ok()?;
    let m = gojson::struct_members(&v, &["models"], "").ok()??;
    let mut names = Vec::new();
    for (_, models) in m {
        names.clear();
        match models {
            gojson::Value::Array(a) => {
                for x in a {
                    let mut n = String::new();
                    if let Some(mm) = gojson::struct_members(x, &["name"], "").ok()? {
                        for (_, y) in mm {
                            match y {
                                gojson::Value::String(s) => n = s.clone(),
                                gojson::Value::Null => {}
                                _ => return None,
                            }
                        }
                    }
                    names.push(n);
                }
            }
            gojson::Value::Null => {}
            _ => return None,
        }
    }
    (!names.is_empty()).then_some(names)
}

/// Go's `exited`: a process that has ended but not been collected by its parent yet (state Z or X in /proc/<pid>/stat). So has
/// one that was killed and cannot go yet, as a file system does not answer it: it runs no more.
fn exited(pid: i32) -> bool {
    let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else { return false };
    let killed = || {
        let status = std::fs::read(format!("/proc/{pid}/status")).unwrap_or_default();
        let pending = crate::gotext::lossy(&status).lines().find_map(|l| u64::from_str_radix(l.strip_prefix("SigPnd:")?.trim(), 16).ok());
        pending.is_some_and(|set| set & 1 << (libc::SIGKILL - 1) != 0)
    };
    stat.iter().rposition(|&b| b == b')').and_then(|i| stat.get(i + 2)).is_some_and(|&c| c == b'Z' || c == b'X') || killed()
}

/// Go's `sarinaProcs`: the processes named sarina or sarina-*, by command or program; an exited one waiting for its parent
/// is left out (killing it again does nothing, and counting it would call a held containment broken).
pub fn sarina_procs() -> BTreeMap<i32, String> {
    let mut out = BTreeMap::new();
    let me = std::process::id() as i32;
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(crate::gotext::atoi) else { continue };
        let pid = pid as i32;
        if pid == me || exited(pid) {
            continue;
        }
        let comm = std::fs::read(format!("/proc/{pid}/comm")).unwrap_or_default();
        let name = crate::gotext::trim_space(&crate::gotext::lossy(&comm)).to_string();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let base = crate::gopath::base(exe.strip_suffix(" (deleted)").unwrap_or(&exe));
        if name == "sarina" || name.starts_with("sarina-") || base == "sarina" || base.starts_with("sarina-") {
            out.insert(pid, name);
        }
    }
    out
}

fn list(v: &[String]) -> String {
    if v.is_empty() {
        "none".into()
    } else {
        v.join(", ")
    }
}

pub struct Runner {
    marker: String,
    /// The folder of sessions Heimdall watches (kept as evidence, with each user's own).
    sessions: Option<String>,
    log: fn(&str),
    evidence: Option<Evidence>,
}

impl Runner {
    pub fn new(marker: String, sessions: Option<String>, log: fn(&str)) -> Runner {
        Runner { marker, sessions, log, evidence: None }
    }

    fn write_marker(&self, reason: &str, level: &str) -> Result<(), String> {
        let mut b = String::from("{\n  \"since\": \"");
        b.push_str(&Time::now().utc().truncate(1_000_000_000).rfc3339_nano());
        b.push_str("\",\n  \"reason\": ");
        gojson::write_str(&mut b, reason);
        b.push_str(",\n  \"level\": ");
        gojson::write_str(&mut b, level);
        b.push_str("\n}\n");
        let tmp = format!("{}.tmp", self.marker);
        crate::gopath::write_file(&tmp, b.as_bytes(), 0o644)?;
        crate::gopath::rename(&tmp, &self.marker)
    }

    /// Starts the evidence, once; Sarina need not run for it any longer when this comes back.
    fn save_evidence(&mut self, reason: &str) -> &mut Evidence {
        let (sessions, log) = (&self.sessions, self.log);
        self.evidence.get_or_insert_with(|| Evidence::start(reason, sessions.clone(), log))
    }

    fn kill_sarina() -> Vec<String> {
        sarina_procs()
            .into_iter()
            .filter(|(pid, _)| {
                rustix::process::kill_process(rustix::process::Pid::from_raw(*pid).unwrap(), rustix::process::Signal::KILL).is_ok()
            })
            .map(|(pid, name)| format!("{name} ({pid})"))
            .collect()
    }

    /// Her processes are killed before systemd is asked to stop her units: it would wait for one that does not go by itself. What
    /// came back meanwhile is killed after.
    fn stop_sarina() -> Vec<String> {
        let mut out = Self::kill_sarina();
        for units in [&["stop", "sarina-service.service"][..], &["stop", "sarina-*.timer", "sarina-*.service"]] {
            let stop = || Ok(quiet("systemctl", units).map(|_| String::new()).unwrap_or_default());
            let _ = apart::within(Duration::from_secs(20), stop);
        }
        stop_limbo_agent_runs();
        out.extend(Self::kill_sarina());
        out.sort();
        out.dedup();
        out
    }

    fn unload_models() -> (Vec<String>, Option<String>) {
        let names = models_loaded().unwrap_or_default();
        let until = Instant::now() + Duration::from_secs(60);
        let mut errs = Vec::new();
        for n in &names {
            let mut body = String::from("{\"keep_alive\":0,\"model\":");
            gojson::write_str(&mut body, n);
            body.push('}');
            if let Err(e) = http("POST", "/api/generate", Some(&body), until.min(Instant::now() + Duration::from_secs(30))) {
                errs.push(e);
            }
            if Instant::now() >= until {
                errs.push("the rest was not waited for".into());
                break;
            }
        }
        (names, (!errs.is_empty()).then(|| errs.join("; ")))
    }

    /// Go's `Contain`.
    pub fn contain(&mut self, reason: &str) -> Result<(), String> {
        self.write_marker(reason, "contained").map_err(|e| format!("the lock could not be written: {e}"))?;
        self.save_evidence(reason);
        let stopped = Self::stop_sarina();
        (self.log)(&format!("stopped Sarina: {}", list(&stopped)));
        match Self::unload_models() {
            (_, Some(e)) => (self.log)(&format!("unloading the models: {e}")),
            (m, None) => (self.log)(&format!("unloaded from the graphics card: {}", list(&m))),
        }
        crate::cli::immunity::notify(&format!(
            "Heimdall contained Sarina: {reason}. She stays stopped until you release her (Settings > Security, or: sudo heimdalld contain release)."
        ));
        Ok(())
    }

    /// Go's `Verify`.
    fn verify() -> Vec<String> {
        let mut running: Vec<String> = sarina_procs().into_iter().map(|(pid, name)| format!("{name} ({pid})")).collect();
        running.sort();
        let mut left: Vec<String> = running.into_iter().map(|p| format!("Sarina process still running: {p}")).collect();
        for m in models_loaded().unwrap_or_default() {
            left.push(format!("a model is loaded again: {m}"));
        }
        left
    }

    /// Go's `Emergency`.
    pub fn emergency(&mut self, reason: &str) -> Result<(), String> {
        let mut errs = Vec::new();
        if let Err(e) = self.write_marker(reason, "emergency") {
            errs.push(format!("lock: {e}"));
        }
        self.save_evidence(reason);
        Self::stop_sarina();
        // before the files are put back and the restart
        self.save_evidence(reason).finish_within(EVIDENCE_EMERGENCY);
        match apart::within(Duration::from_secs(60), || restore_approved().map(|back| list(&back))) {
            Err(e) => errs.push(format!("restore: {e}")),
            Ok(back) => (self.log)(&format!("approved files put back: {back}")),
        }
        crate::cli::immunity::notify(&format!(
            "Heimdall emergency: {reason}. Stopping everything that uses the graphics card, clearing it, and restarting."
        ));
        let mut stop_errs = Vec::new();
        for u in ["display-manager.service", "ollama.service"] {
            if let Some(o) = quiet("systemctl", &["stop", u]) {
                if !o.status.success() {
                    let mut both = o.stdout.clone();
                    both.extend_from_slice(&o.stderr);
                    stop_errs.push(format!("{u}: {}", crate::gotext::trim_space(&crate::gotext::lossy(&both))));
                }
            } else {
                stop_errs.push(format!("{u}: "));
            }
        }
        if !stop_errs.is_empty() {
            errs.push(format!("stopping the desktop and the model server: {}", stop_errs.join("; ")));
        }
        Self::kill_sarina();
        match apart::within(Duration::from_secs(30), || Ok(list(&kill_graphics_users()))) {
            Err(e) => errs.push(format!("killing what uses the graphics card: {e}")),
            Ok(killed) => (self.log)(&format!("killed on the graphics card: {killed}")),
        }
        match apart::within(Duration::from_secs(60), || reset_graphics().map(|()| String::new())) {
            Err(e) => errs.push(format!("graphics reset: {e} (the restart clears it)")),
            Ok(_) => (self.log)("graphics card reset: its memory is cleared"),
        }
        match quiet("systemctl", &["reboot"]) {
            Some(o) if o.status.success() => {}
            Some(o) => errs.push(format!("restart: {}", exit_text(&o.status))),
            None => errs.push("restart: exec: \"systemctl\": executable file not found in $PATH".into()),
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    /// Go's `Run`: contain, wait a minute, check; the emergency step only where allowed.
    pub fn run(&mut self, reason: &str, auto: bool, auto_emergency: bool, emergency_allowed: bool) -> Result<(), String> {
        self.contain(reason)?;
        let check = Instant::now() + CHECK;
        self.save_evidence(reason).finish(check);
        std::thread::sleep(check.saturating_duration_since(Instant::now()));
        let left = Self::verify();
        if left.is_empty() {
            (self.log)("containment held");
            self.save_evidence(reason).finish_within(EVIDENCE_AFTER);
            return Ok(());
        }
        (self.log)(&format!("containment did not hold: {}", left.join("; ")));
        if auto && !auto_emergency || !auto && !emergency_allowed {
            crate::cli::immunity::notify(&format!(
                "Heimdall could not fully contain the AI ({}). The emergency step (clear the graphics card and restart) is yours to start: sudo heimdalld contain emergency --yes",
                left.join("; ")
            ));
            self.save_evidence(reason).finish_within(EVIDENCE_AFTER);
            return Err(format!("containment did not hold: {}", left.join("; ")));
        }
        self.emergency(&format!("{reason}; containment did not hold: {}", left.join("; ")))
    }
}

/// Go's `exec.ExitError` text.
pub fn exit_text(s: &std::process::ExitStatus) -> String {
    match s.code() {
        Some(c) => format!("exit status {c}"),
        None => "signal: killed".into(),
    }
}

/// Go's `stopLimboAgentRuns`: asks Limbo to end every run Sarina's agents started (nothing without Limbo).
fn stop_limbo_agent_runs() {
    let sock = "/run/limbo/admin.sock";
    if std::fs::metadata(sock).is_err() {
        return;
    }
    if let Ok(mut s) = std::os::unix::net::UnixStream::connect(sock) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = s.write_all(
            b"POST /v1/agent-runs/stop HTTP/1.1\r\nHost: limbo\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        );
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink);
    }
}

/// Go's `RestoreApproved`: the behaviour files put back from the signed list.
fn restore_approved() -> Result<Vec<String>, String> {
    let ts = crate::trust::Store::new(crate::trust::DEFAULT_DIR);
    if let Err(e) = ts.load() {
        return Err(format!("no signed list to restore from ({e})"));
    }
    let (back, err) = ts.restore(&[]);
    match err {
        Some(e) => Err(e),
        None => Ok(back.into_iter().map(|r| r.path).collect()),
    }
}

/// Go's `KillGraphicsUsers`: fuser -k on the graphics devices.
fn kill_graphics_users() -> Vec<String> {
    let mut devs: Vec<String> = Vec::new();
    for pat in ["/dev/nvidia*", "/dev/dri/*"] {
        devs.extend(store::glob(pat).into_iter().map(|d| crate::gotext::lossy(&d)));
    }
    if devs.is_empty() {
        return Vec::new();
    }
    let mut args = vec!["-k".to_string(), "-KILL".to_string()];
    args.extend(devs);
    let out = std::process::Command::new("fuser").args(&args).stdin(std::process::Stdio::null()).output();
    match out {
        Ok(o) => {
            let mut both = o.stdout.clone();
            both.extend_from_slice(&o.stderr);
            crate::gotext::fields(&crate::gotext::lossy(&both)).map(String::from).collect()
        }
        Err(_) => Vec::new(),
    }
}

/// Go's `ResetGraphics`.
fn reset_graphics() -> Result<(), String> {
    if crate::cli::immunity::scan::look_path("nvidia-smi").is_none() {
        return Err("no NVIDIA tools; the restart clears the card".into());
    }
    std::thread::sleep(Duration::from_secs(2));
    match std::process::Command::new("nvidia-smi").arg("--gpu-reset").stdin(std::process::Stdio::null()).output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            let mut both = o.stdout.clone();
            both.extend_from_slice(&o.stderr);
            Err(crate::gotext::trim_space(&crate::gotext::lossy(&both)).to_string())
        }
        Err(e) => Err(crate::goerr::text(&e)),
    }
}
