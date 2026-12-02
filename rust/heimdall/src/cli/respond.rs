//! `heimdalld respond list|on|off|release|run-requests` (HEI-14, phase 4 of docs/REMOTE_ACCESS.md; Rust only, the Go
//! heimdalld never had it): holds on a remote-access tool the owner has not approved, and their undoing.
//!
//! A hold, done by root (`heimdall-respond.service`, from the daemon's requests, `holds.rs`), only while switched on
//! (`respond on`, which also enables and starts `heimdall-respond.path` where it is not):
//! - the tool's services (the catalog's, and one whose main process is the tool) stopped and disabled;
//! - its processes' connections and listening sockets cut (`ss -K`): that cannot be undone, and need not be;
//! - its program moved into immunity's quarantine (`Store::hold`: kept with its fingerprint, mode and owner, never deleted;
//!   never a file under /usr or of a package, which the package manager owns).
//!
//! Each step is written to `/var/lib/heimdall-holds/holds.json` before it is done, with what undoes it: the unit's enabled
//! and running state, the program's path, mode and owner. `release` puts back exactly that: the program first, then the
//! services enabled and started again as they were. Approving the tool later releases nothing by itself.
//!
//! Never held: an approved tool (an implant can never be approved), the kernel's own servers, a foothold or kernel signal
//! without a tool of the catalog, and the services Heimdall or the package manager need (`PROTECTED`).

use crate::cli::immunity::store::{self, Store};
use crate::gojson::{self, Value};
use crate::gotime::Time;
use crate::holds::{self, Request};
use crate::remoteaccess::{Catalog, Identifier, Provider};
use crate::sources::net::{parse_proc_net, Socket};
use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command, Stdio};

const USAGE: &str = "heimdalld respond: hold a remote-access tool the owner has not approved, and undo it (see docs/REMOTE_ACCESS.md)
  heimdalld respond list                 the holds, and whether Heimdall holds by itself (/etc/heimdall/remote-access-holds.json)
  heimdalld respond on|off               switch automatic holds on or off (root; on starts heimdall-respond.path too)
  heimdalld respond release ID|all       put back what a hold stopped, disabled or moved (root)
  heimdalld respond run-requests         carry out the daemon's requests (root; heimdall-respond.service runs it)
";

/// The root unit that carries out the daemon's requests (packaging/arch/heimdall-respond.path).
const UNIT: &str = "heimdall-respond.path";

/// The holds and their records (root's; readable by all: unit names and program paths, as the alerts already say).
pub const HOLDS_DIR: &str = "/var/lib/heimdall-holds";
/// The owner's approvals (`heimdalld remote approve`).
const APPROVALS: &str = crate::cli::remote::APPROVALS;

/// Services never stopped, whatever runs in them: Heimdall's own, the system's manager, bus and logins, the password
/// prompts Settings needs, the package manager's.
const PROTECTED: &[&str] =
    &["heimdall", "systemd-", "dbus", "polkit", "pacman", "paccache", "archlinux-keyring", "user@", "user-runtime-dir@", "init.scope"];

const HELD: &str = "held";
const HOLDING: &str = "holding";
const RELEASED: &str = "released";

fn log(s: &str) {
    crate::cli::golog::Logger::new("heimdalld respond: ", false).print(s);
}

pub fn main(args: &[String]) -> Option<i32> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = match words.as_slice() {
        [] | ["list"] => list(&Holds::default_holds()),
        [w @ ("on" | "off")] => {
            if !root() {
                eprintln!("heimdalld respond: switching holds on or off needs root (sudo)");
                return Some(1);
            }
            switch(holds::SWITCH_PATH, *w == "on")
        }
        ["release", which] => {
            if !root() {
                eprintln!("heimdalld respond: releasing needs root (sudo)");
                return Some(1);
            }
            release(&Holds::default_holds(), &Store::default_store(), which)
        }
        ["run-requests"] => {
            if !root() {
                eprintln!("heimdalld respond: this needs root (heimdall-respond.service runs it)");
                return Some(1);
            }
            run_requests(holds::REQUEST_DIR, &Holds::default_holds(), &Store::default_store())
        }
        _ => {
            eprint!("{USAGE}");
            2
        }
    };
    Some(code)
}

fn root() -> bool {
    rustix::process::geteuid().is_root()
}

// ---- the records

/// One step of a hold, written before it is done.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Step {
    /// "unit", "connections" or "program"
    pub what: String,
    pub unit: String,
    /// `systemctl is-enabled` and `is-active` before the hold
    pub enabled: String,
    pub active: String,
    /// what the hold does, so what release undoes
    pub stop: bool,
    pub disable: bool,
    /// the program (and, for connections, the process)
    pub path: String,
    pub pid: i64,
    pub sockets: Vec<String>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// the program's fingerprint in immunity's store, once it is there
    pub sha256: String,
    pub done: bool,
    pub error: String,
}
crate::go_struct!(Step {
    what: "what",
    unit: "unit",
    enabled: "enabled",
    active: "active",
    stop: "stop",
    disable: "disable",
    path: "path",
    pid: "pid",
    sockets: "sockets",
    mode: "mode",
    uid: "uid",
    gid: "gid",
    sha256: "sha256",
    done: "done",
    error: "error",
});

/// A hold: one tool, every step taken on it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hold {
    pub id: String,
    pub provider: String,
    pub name: String,
    pub kind: String,
    pub reason: String,
    pub held: Time,
    /// "holding" while the steps are taken, then "held", "released" once undone
    pub status: String,
    pub released: Time,
    pub steps: Vec<Step>,
}
crate::go_struct!(Hold {
    id: "id",
    provider: "provider",
    name: "name",
    kind: "kind",
    reason: "reason",
    held: "held",
    status: "status",
    released: "released",
    steps: "steps",
});

#[derive(Default)]
struct HoldsFile {
    holds: Vec<Hold>,
}
crate::go_struct!(HoldsFile { holds: "holds" });

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

fn n(v: impl ToString) -> Value {
    Value::Number(v.to_string())
}

impl Step {
    fn to_value(&self) -> Value {
        let mut m = vec![("what".to_string(), s(&self.what))];
        let mut put = |k: &str, v: Value| m.push((k.to_string(), v));
        match self.what.as_str() {
            "unit" => {
                put("unit", s(&self.unit));
                put("enabled", s(&self.enabled));
                put("active", s(&self.active));
                put("stop", Value::Bool(self.stop));
                put("disable", Value::Bool(self.disable));
            }
            "connections" => {
                put("path", s(&self.path));
                put("pid", n(self.pid));
                put("sockets", Value::Array(self.sockets.iter().map(|x| s(x)).collect()));
            }
            _ => {
                put("path", s(&self.path));
                put("mode", n(self.mode));
                put("uid", n(self.uid));
                put("gid", n(self.gid));
                put("sha256", s(&self.sha256));
            }
        }
        put("done", Value::Bool(self.done));
        if !self.error.is_empty() {
            put("error", s(&self.error));
        }
        Value::Object(m)
    }
}

impl Hold {
    fn to_value(&self) -> Value {
        let mut m = vec![
            ("id".to_string(), s(&self.id)),
            ("provider".to_string(), s(&self.provider)),
            ("name".to_string(), s(&self.name)),
            ("kind".to_string(), s(&self.kind)),
            ("reason".to_string(), s(&self.reason)),
            ("held".to_string(), s(&self.held.utc().rfc3339_nano())),
            ("status".to_string(), s(&self.status)),
        ];
        if !self.released.is_zero() {
            m.push(("released".to_string(), s(&self.released.utc().rfc3339_nano())));
        }
        m.push(("steps".to_string(), Value::Array(self.steps.iter().map(Step::to_value).collect())));
        Value::Object(m)
    }
}

/// Where the holds are kept.
pub struct Holds {
    pub dir: String,
}

impl Holds {
    pub fn default_holds() -> Holds {
        Holds { dir: HOLDS_DIR.into() }
    }

    fn path(&self) -> String {
        format!("{}/holds.json", self.dir)
    }

    /// The holds (none when there is no file yet).
    pub fn load(&self) -> Result<Vec<Hold>, String> {
        let p = self.path();
        let b = match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(crate::sources::go_path_error("open", &p, &e)),
        };
        gojson::unmarshal(&b, HoldsFile::default()).map(|f| f.holds).map_err(|e| format!("{p}: {}", e.0))
    }

    fn save(&self, hs: &[Hold]) -> Result<(), String> {
        self.make_dir()?;
        let mut body = String::new();
        let v = Value::Object(vec![("holds".to_string(), Value::Array(hs.iter().map(Hold::to_value).collect()))]);
        gojson::write_indented(&mut body, &v, "  ");
        body.push('\n');
        crate::state::write_atomic(&self.path(), body.as_bytes(), 0o644)
            .map_err(|e| crate::sources::go_path_error("write", &self.path(), &e))
    }

    fn make_dir(&self) -> Result<(), String> {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().recursive(true).mode(0o755).create(&self.dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(crate::sources::go_path_error("mkdir", &self.dir, &e)),
        }
    }

    /// One hold or release at a time: an exclusive lock beside the records, held while the returned file is open.
    fn lock(&self) -> Result<std::fs::File, String> {
        self.make_dir()?;
        let p = format!("{}/.lock", self.dir);
        let f = crate::safefs::open_no_links(&p, rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CREATE, 0o600)?;
        rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive).map_err(|e| format!("{p}: {e}"))?;
        Ok(f)
    }
}

// ---- what a tool is here

/// A process: its id, its program as /proc names it (" (deleted)" when it is gone) and its name.
#[derive(Clone, Debug)]
struct Proc {
    pid: i32,
    exe: String,
    comm: String,
}

fn plain(exe: &str) -> &str {
    exe.strip_suffix(" (deleted)").unwrap_or(exe)
}

/// Every process with a program (kernel threads have none), this one left out.
fn processes() -> Vec<Proc> {
    let me = std::process::id() as i32;
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        if pid == me {
            continue;
        }
        let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else { continue };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim_end_matches('\n').to_string();
        out.push(Proc { pid, exe: exe.to_string_lossy().into_owned(), comm });
    }
    out.sort_by_key(|p| p.pid);
    out
}

/// What a request says was seen, for one tool.
#[derive(Default)]
struct Evidence {
    reason: String,
    pids: BTreeSet<i32>,
    paths: BTreeSet<String>,
}

impl Evidence {
    fn add(&mut self, r: &Request) {
        if self.reason.is_empty() {
            self.reason = crate::gotext::trim_space(&r.reason).chars().take(300).collect();
        }
        if let Ok(pid) = r.pid.parse::<i32>() {
            if pid > 1 {
                self.pids.insert(pid);
            }
        }
        for p in [plain(&r.exe), r.target.as_str()] {
            if p.starts_with('/') && p.len() < 4096 {
                self.paths.insert(crate::gopath::clean(p));
            }
        }
    }
}

/// Whether a program is this tool: by its name, or by the Go modules it is built from; code it merely contains (a warning
/// only) is not enough.
fn is_tool(id: &mut Identifier, exe: &str, comm: &str, tool: &str) -> bool {
    matches!(id.identify(exe, comm), Some((p, sig)) if p.id == tool && sig != "gomod-dep")
}

/// The service a process runs in, from its cgroup (`0::/system.slice/NAME.service/...`).
pub fn cgroup_unit(text: &str) -> Option<String> {
    for line in text.lines() {
        let Some(path) = line.strip_prefix("0::") else { continue };
        let Some(rest) = path.strip_prefix("/system.slice/") else { continue };
        let unit = rest.split('/').next().unwrap_or("");
        if unit.ends_with(".service") && unit_ok(unit) {
            return Some(unit.to_string());
        }
    }
    None
}

/// A unit name as systemd writes them (and nothing a command line could take for an option).
pub fn unit_ok(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 255
        && !u.starts_with('-')
        && u.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'@' | b'-' | b'\\'))
}

pub fn protected(u: &str) -> bool {
    PROTECTED.iter().any(|p| u.starts_with(p))
}

/// What of a tool there is to hold.
#[derive(Default, Debug)]
struct Found {
    procs: Vec<(i32, String)>,
    units: Vec<String>,
    programs: Vec<String>,
    /// programs left where they are, and why (for the journal)
    left: Vec<String>,
}

fn find(p: &Provider, ev: &Evidence, ident: &mut Identifier) -> Found {
    let all = processes();
    // the programs and processes seen (a renamed tool, an implant): only those that really are this tool
    let mut verified: BTreeSet<String> = BTreeSet::new();
    for path in &ev.paths {
        if is_tool(ident, path, "", &p.id) {
            verified.insert(path.clone());
        }
    }
    let mut f = Found::default();
    for pr in &all {
        let by_name = ident.catalog.match_exe(&pr.exe, &pr.comm).is_some_and(|c| c.id == p.id);
        let seen = ev.pids.contains(&pr.pid) && is_tool(ident, &pr.exe, &pr.comm, &p.id);
        if by_name || seen || verified.contains(plain(&pr.exe)) {
            f.procs.push((pr.pid, pr.exe.clone()));
        }
    }
    let mut units: Vec<String> = p.units.iter().filter(|u| unit_ok(u)).cloned().collect();
    for (pid, _) in &f.procs {
        let Some(u) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok().and_then(|t| cgroup_unit(&t)) else { continue };
        // a service whose main process is the tool, not one the tool merely runs inside
        if units.contains(&u) || systemctl(&["show", "-p", "MainPID", "--value", &u]).1.trim() != pid.to_string() {
            continue;
        }
        units.push(u);
    }
    for u in units {
        if protected(&u) {
            f.left.push(format!("{u} left running: Heimdall or the package manager needs it"));
        } else if !f.units.contains(&u) {
            f.units.push(u);
        }
    }
    // a process's program only when that file is the tool itself: a script named like the tool runs an interpreter, which
    // is not the tool (its sockets are still closed)
    let mut programs: BTreeSet<String> = verified;
    for (_, exe) in &f.procs {
        if !exe.ends_with(" (deleted)") && !programs.contains(exe) && is_tool(ident, exe, "", &p.id) {
            programs.insert(exe.clone());
        }
    }
    for path in programs {
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            continue;
        }
        if let Some(pre) = store::NEVER.iter().find(|pre| path.starts_with(*pre)) {
            f.left.push(format!("{path} left where it is: files under {pre} are never moved"));
        } else if let Some(pkg) = store::owned_by_package(&path) {
            f.left.push(format!("{path} left where it is: it belongs to the package {pkg} (sudo pacman -R {pkg} removes it)"));
        } else {
            f.programs.push(path);
        }
    }
    f
}

// ---- the tools Heimdall acts through

/// systemctl ARGS: (ran and succeeded, standard output, standard error).
fn systemctl(args: &[&str]) -> (bool, String, String) {
    match Command::new("systemctl").args(args).stdin(Stdio::null()).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            crate::gotext::trim_space(&String::from_utf8_lossy(&o.stderr)).to_string(),
        ),
        Err(e) => (false, String::new(), format!("systemctl: {}", crate::goerr::text(&e))),
    }
}

/// `systemctl is-enabled` and `is-active`: the first line each prints ("" when the unit is unknown).
fn unit_state(u: &str) -> (String, String) {
    let first = |o: String| o.lines().next().unwrap_or("").trim().to_string();
    (first(systemctl(&["is-enabled", u]).1), first(systemctl(&["is-active", u]).1))
}

fn running(active: &str) -> bool {
    matches!(active, "active" | "activating" | "reloading" | "refreshing")
}

/// The socket tables, each row with its protocol.
fn socket_tables() -> Vec<(&'static str, Socket)> {
    let mut out = Vec::new();
    for (proto, file) in [("tcp", "tcp"), ("tcp", "tcp6"), ("udp", "udp"), ("udp", "udp6")] {
        if let Ok(t) = std::fs::read_to_string(format!("/proc/net/{file}")) {
            out.extend(parse_proc_net(&t).into_iter().map(|s| (proto, s)));
        }
    }
    out
}

/// The sockets a process holds (its descriptors `socket:[INODE]`).
fn socket_inodes(pid: i32) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return out };
    for e in rd.flatten() {
        if let Ok(l) = std::fs::read_link(e.path()) {
            if let Some(i) = l.to_str().and_then(|t| t.strip_prefix("socket:[")).and_then(|t| t.strip_suffix(']')) {
                if let Ok(i) = i.parse() {
                    out.insert(i);
                }
            }
        }
    }
    out
}

/// An address and port as ss reads them (IPv6 in brackets).
fn endpoint(ip: &std::net::IpAddr, port: u16) -> String {
    match ip {
        std::net::IpAddr::V4(a) => format!("{a}:{port}"),
        std::net::IpAddr::V6(a) => format!("[{a}]:{port}"),
    }
}

/// A socket as the record shows it: "tcp LOCAL REMOTE" (a listening socket's far end is "*").
pub fn describe(proto: &str, s: &Socket) -> String {
    let far = if s.remote_port == 0 { "*".to_string() } else { endpoint(&s.remote, s.remote_port) };
    format!("{proto} {} {far}", endpoint(&s.local, s.local_port))
}

/// The words given to `ss -K` to close these sockets: one call for the connected ones (each by both ends), one for those that
/// listen or are not connected (by their own end), at most 32 sockets a call.
pub fn ss_close_args(socks: &[Socket]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let (connected, listening): (Vec<&Socket>, Vec<&Socket>) = socks.iter().partition(|s| s.remote_port != 0);
    let w = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<String>>();
    for chunk in connected.chunks(32) {
        let mut a = w(&["-K", "-H", "-n", "-t", "-u", "state", "connected", "exclude", "time-wait", "("]);
        for (i, s) in chunk.iter().enumerate() {
            if i > 0 {
                a.push("or".into());
            }
            a.extend(w(&["(", "src", &endpoint(&s.local, s.local_port), "and", "dst", &endpoint(&s.remote, s.remote_port), ")"]));
        }
        a.push(")".into());
        out.push(a);
    }
    for chunk in listening.chunks(32) {
        let mut a = w(&["-K", "-H", "-n", "-t", "-u", "-l", "("]);
        for (i, s) in chunk.iter().enumerate() {
            if i > 0 {
                a.push("or".into());
            }
            a.extend(w(&["src", &endpoint(&s.local, s.local_port)]));
        }
        a.push(")".into());
        out.push(a);
    }
    out
}

fn cut(socks: &[Socket]) -> Result<(), String> {
    for args in ss_close_args(socks) {
        let o = Command::new("ss").args(&args).stdin(Stdio::null()).output().map_err(|e| format!("ss: {}", crate::goerr::text(&e)))?;
        if !o.status.success() {
            return Err(format!("ss -K: {}", crate::gotext::trim_space(&String::from_utf8_lossy(&o.stderr))));
        }
    }
    Ok(())
}

// ---- holding

fn next_id(hs: &[Hold]) -> String {
    (hs.iter().filter_map(|h| h.id.parse::<u64>().ok()).max().unwrap_or(0) + 1).to_string()
}

/// What a run of `hold` did.
enum Outcome {
    /// Nothing new held (the lines say what was left alone, or brought back and stopped again).
    Nothing(Vec<String>),
    /// A hold made, or one already there extended: the hold and a line per new step.
    Held(Hold, Vec<String>),
}

/// Holds a tool: each step recorded, then done. A tool already held (and not released) gets only what is new; its record
/// keeps the state from before the first hold, which is what release puts back. No record when there is nothing to hold.
fn hold(holds: &Holds, imm: &Store, p: &Provider, ev: &Evidence) -> Result<Outcome, String> {
    let _lock = holds.lock()?;
    let mut hs = holds.load()?;
    let mut ident = Identifier::new(Catalog::builtin());
    let found = find(p, ev, &mut ident);
    let mut said = found.left.clone();
    let existing = hs.iter().position(|h| h.provider == p.id && h.status != RELEASED);
    let before = existing.map_or(0, |i| hs[i].steps.len());
    let mut at = existing;
    // the steps added to the hold (made the first time there is one), before any of them is done
    let record = |hs: &mut Vec<Hold>, at: &mut Option<usize>, steps: Vec<Step>| -> Option<(usize, usize)> {
        if steps.is_empty() {
            return None;
        }
        let i = *at.get_or_insert_with(|| {
            hs.push(Hold {
                id: next_id(hs),
                provider: p.id.clone(),
                name: p.name.clone(),
                kind: p.kind.clone(),
                reason: ev.reason.clone(),
                held: Time::now(),
                status: HOLDING.into(),
                ..Hold::default()
            });
            hs.len() - 1
        });
        let first = hs[i].steps.len();
        hs[i].steps.extend(steps);
        Some((i, first))
    };

    // 1. the services: their state recorded, then stopped and disabled
    let mut steps = Vec::new();
    for u in &found.units {
        let (enabled, active) = unit_state(u);
        let (stop, disable) = (running(&active), enabled == "enabled");
        if existing.is_some_and(|i| hs[i].steps.iter().any(|s| s.what == "unit" && &s.unit == u)) {
            // held before and brought back: stopped again, the record keeping the state from before the first hold
            if stop || disable {
                match act_unit(u, stop, disable) {
                    Ok(()) => said.push(format!("{u} was back: stopped and disabled again")),
                    Err(e) => said.push(format!("{u} was back: {e}")),
                }
            }
            continue;
        }
        if stop || disable {
            steps.push(Step { what: "unit".into(), unit: u.clone(), enabled, active, stop, disable, ..Step::default() });
        }
    }
    if let Some((i, first)) = record(&mut hs, &mut at, steps) {
        holds.save(&hs)?;
        for st in &mut hs[i].steps[first..] {
            match act_unit(&st.unit, st.stop, st.disable) {
                Ok(()) => st.done = true,
                Err(e) => st.error = e,
            }
        }
    }

    // 2. the sockets of the tool's processes still running (a stopped service took its own with it)
    let tables = socket_tables();
    let (mut steps, mut cuts) = (Vec::new(), Vec::new());
    for (pid, exe) in &found.procs {
        if std::fs::metadata(format!("/proc/{pid}")).is_err() {
            continue;
        }
        let inodes = socket_inodes(*pid);
        let mine: Vec<&(&str, Socket)> = tables.iter().filter(|(_, s)| s.inode != 0 && inodes.contains(&s.inode)).collect();
        if mine.is_empty() {
            continue;
        }
        let sockets = mine.iter().map(|(proto, s)| describe(proto, s)).collect();
        steps.push(Step { what: "connections".into(), path: plain(exe).into(), pid: *pid as i64, sockets, ..Step::default() });
        cuts.push(mine.iter().map(|(_, s)| s.clone()).collect::<Vec<Socket>>());
    }
    if let Some((i, first)) = record(&mut hs, &mut at, steps) {
        holds.save(&hs)?;
        for (k, socks) in cuts.iter().enumerate() {
            match cut(socks) {
                Ok(()) => hs[i].steps[first + k].done = true,
                Err(e) => hs[i].steps[first + k].error = e,
            }
        }
    }

    // 3. the programs: path, mode and owner recorded, then moved into quarantine
    let mut steps = Vec::new();
    for path in &found.programs {
        let Ok(md) = std::fs::symlink_metadata(path) else { continue };
        use std::os::unix::fs::MetadataExt;
        steps.push(Step {
            what: "program".into(),
            path: path.clone(),
            mode: md.mode() & 0o7777,
            uid: md.uid(),
            gid: md.gid(),
            ..Step::default()
        });
    }
    if let Some((i, first)) = record(&mut hs, &mut at, steps) {
        holds.save(&hs)?;
        let why = format!("held by Heimdall: {} is a remote-access tool the owner has not approved (hold {})", p.name, hs[i].id);
        for st in &mut hs[i].steps[first..] {
            match imm.hold(&st.path, &st.path, &why, "remote-access") {
                Ok(e) => {
                    st.sha256 = store::s(&e, "sha256");
                    st.done = true;
                }
                Err(e) => st.error = e,
            }
        }
    }

    let Some(i) = at else { return Ok(Outcome::Nothing(said)) };
    let from = if existing == Some(i) { before } else { 0 };
    if hs[i].steps.len() == from {
        return Ok(Outcome::Nothing(said));
    }
    hs[i].status = HELD.into();
    holds.save(&hs)?;
    let mut lines: Vec<String> = hs[i].steps[from..].iter().map(step_line).collect();
    lines.extend(said);
    Ok(Outcome::Held(hs[i].clone(), lines))
}

fn act_unit(u: &str, stop: bool, disable: bool) -> Result<(), String> {
    let mut errs = Vec::new();
    if stop {
        let (ok, _, e) = systemctl(&["stop", u]);
        if !ok {
            errs.push(format!("systemctl stop {u}: {e}"));
        }
    }
    if disable {
        let (ok, _, e) = systemctl(&["disable", u]);
        if !ok {
            errs.push(format!("systemctl disable {u}: {e}"));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

/// One step, as a line of the journal and the list.
fn step_line(st: &Step) -> String {
    let failed = if st.error.is_empty() { String::new() } else { format!(" (failed: {})", st.error) };
    match st.what.as_str() {
        "unit" => {
            let mut did = Vec::new();
            if st.stop {
                did.push("stopped");
            }
            if st.disable {
                did.push("disabled");
            }
            format!("{}: was {} and {}; {}{failed}", st.unit, or(&st.enabled, "unknown"), or(&st.active, "unknown"), did.join(" and "))
        }
        "connections" => format!(
            "{} (pid {}): {} connection(s) and listening socket(s) cut; that cannot be put back{failed}",
            st.path,
            st.pid,
            st.sockets.len()
        ),
        _ => {
            let at = if st.done { format!("in quarantine (sha256 {})", st.sha256) } else { "not moved".into() };
            format!("{} (mode {:04o}, owner {}:{}): {at}{failed}", st.path, st.mode, st.uid, st.gid)
        }
    }
}

fn or<'a>(s: &'a str, d: &'a str) -> &'a str {
    if s.is_empty() {
        d
    } else {
        s
    }
}

/// Carries out the daemon's requests: every file read once and removed (an empty folder is what lets the path unit rest),
/// then, only while holds are switched on, each tool held that root itself finds holdable.
fn run_requests(dir: &str, holds: &Holds, imm: &Store) -> i32 {
    let mut names: Vec<String> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect(),
        Err(_) => return 0,
    };
    names.sort();
    let mut wanted: BTreeMap<String, Evidence> = BTreeMap::new();
    for name in &names {
        let path = format!("{dir}/{name}");
        let r = read_request(&path);
        // whatever it is goes, or the path unit would start this again and again
        if std::fs::remove_file(&path).is_err() {
            let _ = std::fs::remove_dir_all(&path);
        }
        match r {
            Some(r) if holds::id_ok(&r.provider) => wanted.entry(r.provider.clone()).or_default().add(&r),
            _ => log(&format!("ignored an unreadable request ({})", crate::gotext::quote(name))),
        }
    }
    if wanted.is_empty() {
        return 0;
    }
    if !holds::switched_on(holds::SWITCH_PATH) {
        log(&format!("ignored a request to hold {}: automatic holds are off ({})", keys(&wanted), holds::SWITCH_PATH));
        return 0;
    }
    let catalog = Catalog::builtin();
    let approvals = crate::detect::Approvals::new(APPROVALS);
    let mut code = 0;
    for (id, ev) in &wanted {
        let Some(p) = catalog.providers.iter().find(|p| &p.id == id) else {
            log(&format!("ignored a request to hold {id}: not a tool Heimdall knows"));
            continue;
        };
        let approved = approvals.approved(&p.id);
        if !holds::holdable(p, approved) {
            let why = if approved { "the owner approved it" } else { "the kernel's own servers are never held" };
            log(&format!("not holding {}: {why}", p.name));
            continue;
        }
        match hold(holds, imm, p, ev) {
            Ok(Outcome::Nothing(lines)) => {
                if lines.is_empty() {
                    log(&format!(
                        "nothing of {} to hold: no service of it runs or starts by itself, no process, no program outside the packages",
                        p.name
                    ));
                } else {
                    log(&format!("nothing of {} held:", p.name));
                }
                for l in &lines {
                    log(&format!("  {l}"));
                }
            }
            Ok(Outcome::Held(h, lines)) => {
                log(&format!("hold {}: {} ({}): {}", h.id, p.name, p.kind, ev.reason));
                for l in &lines {
                    log(&format!("  {l}"));
                }
                crate::cli::immunity::notify(&format!(
                    "Heimdall held {}, a remote-access tool you have not approved. heimdalld respond list shows what it did; sudo heimdalld respond release {} puts it back.",
                    p.name, h.id
                ));
            }
            Err(e) => {
                log(&format!("holding {} failed: {e}", p.name));
                code = 1;
            }
        }
    }
    code
}

fn keys(m: &BTreeMap<String, Evidence>) -> String {
    m.keys().cloned().collect::<Vec<_>>().join(", ")
}

/// A request file, never through a link and never more than `MAX_REQUEST` bytes.
fn read_request(path: &str) -> Option<Request> {
    use std::io::Read;
    let f = crate::safefs::open_no_links(path, rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK, 0).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut b = Vec::new();
    f.take(holds::MAX_REQUEST).read_to_end(&mut b).ok()?;
    gojson::unmarshal(&b, Request::default()).ok()
}

// ---- release

fn release(holds: &Holds, imm: &Store, which: &str) -> i32 {
    let _lock = match holds.lock() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("heimdalld respond: {e}");
            return 1;
        }
    };
    let mut hs = match holds.load() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("heimdalld respond: {e}");
            return 1;
        }
    };
    let targets: Vec<usize> = if which == "all" {
        (0..hs.len()).rev().filter(|&i| hs[i].status != RELEASED).collect()
    } else {
        match hs.iter().position(|h| h.id == which) {
            Some(i) => vec![i],
            None => {
                eprintln!("heimdalld respond: no hold {} (heimdalld respond list)", crate::gotext::quote(which));
                return 2;
            }
        }
    };
    if targets.is_empty() {
        println!("nothing is held");
        return 0;
    }
    let mut code = 0;
    for i in targets {
        if hs[i].status == RELEASED {
            println!("hold {} was released on {}", hs[i].id, hs[i].released.local().format("2006-01-02 15:04"));
            continue;
        }
        let ok = release_one(&mut hs[i], imm);
        if let Err(e) = holds.save(&hs) {
            eprintln!("heimdalld respond: {e}");
            return 1;
        }
        if !ok {
            code = 1;
        }
    }
    code
}

/// Undoes one hold: the programs put back first (a service started again needs its program), then each service enabled and
/// started again as it was. The hold stays until every step is undone, so a second release finishes what the first could not.
fn release_one(h: &mut Hold, imm: &Store) -> bool {
    let mut ok = true;
    let by = format!("heimdalld respond release {}", h.id);
    for st in h.steps.iter().rev().filter(|s| s.what == "program") {
        match put_back(imm, st, &by) {
            Ok(line) => println!("{line}"),
            Err(e) => {
                eprintln!("heimdalld respond: {}: {e}", st.path);
                ok = false;
            }
        }
    }
    for st in h.steps.iter().rev().filter(|s| s.what == "unit") {
        let mut did = Vec::new();
        if st.disable {
            let (k, _, e) = systemctl(&["enable", &st.unit]);
            if k {
                did.push("enabled");
            } else {
                eprintln!("heimdalld respond: systemctl enable {}: {e}", st.unit);
                ok = false;
            }
        }
        if st.stop {
            let (k, _, e) = systemctl(&["start", &st.unit]);
            if k {
                did.push("started");
            } else {
                eprintln!("heimdalld respond: systemctl start {}: {e}", st.unit);
                ok = false;
            }
        }
        if !did.is_empty() {
            println!("{}: {} again", st.unit, did.join(" and "));
        }
    }
    for st in h.steps.iter().filter(|s| s.what == "connections") {
        println!("{} (pid {}): the connections cut stay closed; it makes new ones when it runs again", st.path, st.pid);
    }
    if ok {
        h.status = RELEASED.into();
        h.released = Time::now();
        println!("released hold {}: {}", h.id, h.name);
    } else {
        println!("hold {} is not fully released: sudo heimdalld respond release {} tries again", h.id, h.id);
    }
    ok
}

/// A program back from quarantine, exactly as it was (immunity's release: its owner, mode and time, never over a file there
/// now). One ClamAV knows as malware stays.
fn put_back(imm: &Store, st: &Step, by: &str) -> Result<String, String> {
    let es = imm.load()?.unwrap_or_default();
    // the fingerprint, or (when the hold stopped before writing it) the held copy of this path that a hold made
    let sha = if !st.sha256.is_empty() {
        st.sha256.clone()
    } else {
        match es.iter().find(|e| {
            store::s(e, "original") == st.path && store::s(e, "source") == "remote-access" && store::s(e, "status") == store::HELD
        }) {
            Some(e) => store::s(e, "sha256"),
            None => return Ok(format!("{}: was not moved", st.path)),
        }
    };
    let Some(n) = Store::find(&es, &sha) else { return Err(format!("its copy ({sha}) is not in immunity's store any more")) };
    match store::s(&es[n], "status").as_str() {
        store::HELD => {
            imm.release(&sha, by)?;
            Ok(format!("{}: put back (mode {:04o}, owner {}:{})", st.path, st.mode, st.uid, st.gid))
        }
        store::RELEASED => Ok(format!("{}: already put back", st.path)),
        store::REFERENCE => {
            Ok(format!("{}: stays in quarantine: ClamAV knows it as {} (heimdalld immunity list)", st.path, store::s(&es[n], "clamav")))
        }
        other => Ok(format!("{}: stays in quarantine ({other}; heimdalld immunity list)", st.path)),
    }
}

// ---- the switch

/// `respond on|off` (Settings runs it through pkexec, polkit's `org.heimdall.respond`). On: the root unit enabled and
/// started first where it is not, so the switch is never on with nothing to carry out the holds; when that fails the switch
/// is left as it was. Off: the switch only, the unit left running (with the switch off it takes each request and ignores
/// it); what is held stays held until released. Exit 0 done, 1 the unit or the switch could not be changed.
fn switch(path: &str, on: bool) -> i32 {
    if on {
        match start_unit() {
            Ok(line) => println!("{line}"),
            Err(e) => {
                eprintln!("heimdalld respond: {e}");
                eprintln!("heimdalld respond: the switch was not changed: {UNIT}, which carries out the holds, does not run");
                return 1;
            }
        }
    }
    if let Err(e) = holds::write_switch(path, on) {
        eprintln!("heimdalld respond: {e}");
        return 1;
    }
    if on {
        println!("automatic holds: on ({path})");
    } else {
        println!("automatic holds: off ({path}); what is held stays held until released (heimdalld respond release)");
    }
    0
}

/// The root unit enabled where it is not, and started where it does not run; says which.
fn start_unit() -> Result<String, String> {
    let (enabled, active) = unit_state(UNIT);
    let mut did = Vec::new();
    if enabled != "enabled" {
        let (ok, _, e) = systemctl(&["enable", UNIT]);
        if !ok {
            return Err(format!("systemctl enable {UNIT}: {e}"));
        }
        did.push("enabled");
    }
    if !running(&active) {
        let (ok, _, e) = systemctl(&["start", UNIT]);
        if !ok {
            return Err(format!("systemctl start {UNIT}: {e}"));
        }
        did.push("started");
    }
    Ok(if did.is_empty() { format!("{UNIT}: already enabled and running") } else { format!("{UNIT}: {}", did.join(" and ")) })
}

// ---- list

fn list(holds: &Holds) -> i32 {
    let on = holds::switched_on(holds::SWITCH_PATH);
    println!("automatic holds: {}", if on { "on".to_string() } else { format!("off ({})", holds::SWITCH_PATH) });
    let hs = match holds.load() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("heimdalld respond: {e}");
            return 1;
        }
    };
    if hs.is_empty() {
        println!("no holds");
        return 0;
    }
    let mut out = String::new();
    for h in &hs {
        let when = h.held.local().format("2006-01-02 15:04");
        let state = match h.status.as_str() {
            RELEASED => format!("released {}", h.released.local().format("2006-01-02 15:04")),
            other => other.to_string(),
        };
        out += &format!("hold {}: {} ({}), held {when}, {state}\n", h.id, h.name, h.provider);
        if !h.reason.is_empty() {
            out += &format!("  why: {}\n", h.reason);
        }
        for st in &h.steps {
            out += &format!("  {}\n", step_line(st));
        }
        if h.status != RELEASED {
            out += &format!("  sudo heimdalld respond release {} puts it back\n", h.id);
        }
    }
    print!("{out}");
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn a_service_is_found_from_its_cgroup() {
        let cases = [
            ("0::/system.slice/ngrok-tunnel.service\n", Some("ngrok-tunnel.service")),
            ("0::/system.slice/getty@tty1.service/x\n", Some("getty@tty1.service")),
            ("12:pids:/\n0::/system.slice/a.service\n", Some("a.service")),
            ("0::/user.slice/user-1000.slice/session-2.scope\n", None),
            ("0::/system.slice/docker-1.scope\n", None),
            ("0::/system.slice/-x.service\n", None),
            ("0::/system.slice/a;b.service\n", None),
            ("", None),
        ];
        for (text, want) in cases {
            assert_eq!(cgroup_unit(text).as_deref(), want, "{text:?}");
        }
    }

    #[test]
    fn what_heimdall_and_the_package_manager_need_is_protected() {
        for u in [
            "heimdall.service",
            "heimdall-respond.service",
            "systemd-journald.service",
            "dbus-broker.service",
            "polkit.service",
            "pacman-filesdb-refresh.service",
            "user@1000.service",
        ] {
            assert!(protected(u), "{u}");
        }
        for u in ["tailscaled.service", "cloudflared.service", "my-tunnel.service"] {
            assert!(!protected(u), "{u}");
        }
    }

    #[test]
    fn sockets_are_closed_by_both_ends_or_by_their_own() {
        let sock = |l: &str, lp: u16, r: &str, rp: u16| Socket {
            local: l.parse::<IpAddr>().unwrap(),
            local_port: lp,
            remote: r.parse::<IpAddr>().unwrap(),
            remote_port: rp,
            state: 1,
            uid: 0,
            inode: 1,
        };
        let socks = [sock("192.0.2.10", 41234, "198.51.100.7", 443), sock("0.0.0.0", 4040, "0.0.0.0", 0), sock("::1", 5, "::1", 6)];
        let got: Vec<String> = ss_close_args(&socks).iter().map(|a| a.join(" ")).collect();
        assert_eq!(
            got,
            [
                "-K -H -n -t -u state connected exclude time-wait ( ( src 192.0.2.10:41234 and dst 198.51.100.7:443 ) or ( src [::1]:5 and dst [::1]:6 ) )",
                "-K -H -n -t -u -l ( src 0.0.0.0:4040 )",
            ]
        );
        assert!(ss_close_args(&[]).is_empty());
        let many: Vec<Socket> = (1..=40).map(|p| sock("192.0.2.10", p, "198.51.100.7", 443)).collect();
        assert_eq!(ss_close_args(&many).len(), 2, "at most 32 a call");
        assert_eq!(describe("tcp", &socks[1]), "tcp 0.0.0.0:4040 *");
        assert_eq!(describe("udp", &socks[2]), "udp [::1]:5 [::1]:6");
    }

    #[test]
    fn unit_names_that_could_be_options_are_refused() {
        assert!(unit_ok("tailscaled.service") && unit_ok("app-dev.lizardbyte.app.Sunshine.service") && unit_ok("a@b.service"));
        assert!(!unit_ok("--now") && !unit_ok("") && !unit_ok("a b.service") && !unit_ok("a/b.service"));
    }

    #[test]
    fn the_records_read_back_as_written() {
        let h = Hold {
            id: "3".into(),
            provider: "cloudflared".into(),
            name: "Cloudflare Tunnel".into(),
            kind: "tunnel".into(),
            reason: "a \"tunnel\" <here>".into(),
            held: Time::from_unix(1_764_633_600, 5),
            status: HELD.into(),
            released: Time::default(),
            steps: vec![
                Step {
                    what: "unit".into(),
                    unit: "cloudflared.service".into(),
                    enabled: "enabled".into(),
                    active: "active".into(),
                    stop: true,
                    disable: true,
                    done: true,
                    ..Step::default()
                },
                Step {
                    what: "connections".into(),
                    path: "/opt/c".into(),
                    pid: 42,
                    sockets: vec!["tcp 1.2.3.4:5 6.7.8.9:443".into()],
                    error: "ss -K: no".into(),
                    ..Step::default()
                },
                Step {
                    what: "program".into(),
                    path: "/opt/c".into(),
                    mode: 0o750,
                    uid: 0,
                    gid: 960,
                    sha256: "ab".repeat(32),
                    done: true,
                    ..Step::default()
                },
            ],
        };
        let d = std::env::temp_dir().join(format!("heimdall-respond-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let holds = Holds { dir: d.join("holds").to_string_lossy().into_owned() };
        assert_eq!(holds.load().unwrap(), Vec::<Hold>::new(), "no file: no holds");
        holds.save(std::slice::from_ref(&h)).unwrap();
        assert_eq!(holds.load().unwrap(), vec![h.clone()]);
        assert_eq!(next_id(&[h]), "4");
        assert_eq!(next_id(&[]), "1");
        std::fs::write(holds.path(), "{").unwrap();
        assert!(holds.load().is_err(), "a damaged file is an error, never no holds");
        let _ = std::fs::remove_dir_all(&d);
    }
}
