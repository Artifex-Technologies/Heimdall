//! `heimdalld respond list|on|off|release|run-requests` (HEI-14, phase 4 of docs/REMOTE_ACCESS.md; Rust only, the Go
//! heimdalld never had it): holds on a remote-access tool the owner has not approved, and their undoing.
//!
//! A hold, done by root (`heimdall-respond.service`, from the daemon's requests, `holds.rs`), only while switched on
//! (`respond on`, which also enables and starts `heimdall-respond.path` where it is not):
//! - the tool's system services (the catalog's, and one whose main process is the tool) stopped and disabled;
//! - its processes that run outside any service (started by hand, from a terminal, in a scope) or in a user service (a
//!   person's own: `systemd-run --user`, a user unit) frozen with SIGSTOP, each recorded with its start time and the boot it
//!   ran in, so a release never continues another process given the same id;
//! - its processes' connections and listening sockets cut (`ss -K`): that cannot be undone, and need not be;
//! - its program moved into immunity's quarantine (`Store::hold`: kept with its fingerprint, mode and owner, never deleted;
//!   never a file under /usr or of a package, which the package manager owns).
//!
//! Each step is written to `/var/lib/heimdall-holds/holds.json` before it is done, with what undoes it: the unit's enabled
//! and running state, the frozen process, the program's path, mode and owner. `release` puts back exactly that: the program
//! first, then the services enabled and started again as they were, then each frozen process continued (SIGCONT) when it
//! is still that same process. Approving the tool later releases nothing by itself.
//!
//! Never held: an approved tool (an implant can never be approved), the kernel's own servers, a foothold or kernel signal
//! without a tool of the catalog, and the services Heimdall or the package manager need (`PROTECTED`).

// run by root's units on what others may have left: no open that can wait (clippy.toml)
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

use crate::cli::immunity::store::{self, Store};
use crate::gojson::{self, Value};
use crate::gotime::Time;
use crate::holds::{self, Request};
use crate::remoteaccess::{Catalog, Identifier, Provider};
use crate::sources::net::{parse_proc_net, Socket};
use rustix::process::Signal;
use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command, Stdio};

const USAGE: &str = "heimdalld respond: hold remote access tools you haven't approved, and undo it (see docs/REMOTE_ACCESS.md)
  heimdalld respond list                 the holds, and whether automatic holds are on (/etc/heimdall/remote-access-holds.json)
  heimdalld respond on|off               turn automatic holds on or off (sudo; on starts heimdall-respond.path too)
  heimdalld respond release ID|all       put back what a hold stopped, froze, disabled, or moved (sudo)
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
    crate::cli::golog::Logger::new("heimdalld respond: ", false).print(&crate::gotext::escaped(s));
}

/// A line on standard output. What it names may hold anything (a program's path).
fn say(s: &str) {
    println!("{}", crate::gotext::escaped(s));
}

pub fn main(args: &[String]) -> Option<i32> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = match words.as_slice() {
        [] | ["list"] => list(&Holds::default_holds()),
        [w @ ("on" | "off")] => {
            if !root() {
                eprintln!("heimdalld respond: this needs an administrator (use sudo)");
                return Some(1);
            }
            switch(holds::SWITCH_PATH, *w == "on")
        }
        ["release", which] => {
            if !root() {
                eprintln!("heimdalld respond: this needs an administrator (use sudo)");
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
    /// "unit", "process", "connections" or "program"
    pub what: String,
    /// the service (for a frozen process: the scope or user service it runs in, "" for none)
    pub unit: String,
    /// `systemctl is-enabled` and `is-active` before the hold
    pub enabled: String,
    pub active: String,
    /// what the hold does, so what release undoes
    pub stop: bool,
    pub disable: bool,
    /// the program (and, for a frozen process and connections, the process)
    pub path: String,
    pub pid: i64,
    /// a frozen process's start time (`/proc/PID/stat` field 22, clock ticks after boot) and the boot it ran in
    /// (`/proc/sys/kernel/random/boot_id`): together with the pid, that process and no other
    pub start: u64,
    pub boot: String,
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
    start: "start",
    boot: "boot",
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
            "process" => {
                put("path", s(&self.path));
                put("pid", n(self.pid));
                put("unit", s(&self.unit));
                put("start", n(self.start));
                put("boot", s(&self.boot));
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
        let b = match crate::state::read(&p) {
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
        let comm = crate::state::kernel_text(format!("/proc/{pid}/comm")).unwrap_or_default().trim_end_matches('\n').to_string();
        out.push(Proc { pid, exe: crate::gotext::lossy(exe.as_os_str().as_encoded_bytes()), comm });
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
/// only) is not enough. `pid`: the process that runs it; None for the file at that path.
fn is_tool(id: &mut Identifier, exe: &str, comm: &str, pid: Option<i32>, tool: &str) -> bool {
    matches!(id.identify(exe, comm, pid.map(i64::from)), Some((p, sig)) if p.id == tool && sig != "gomod-dep")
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

/// The innermost systemd unit a process runs in, from its cgroup: `0::/user.slice/user-1000.slice/session-2.scope` gives
/// `session-2.scope`, a terminal's `.../user@1000.service/app.slice/app-foot-1.scope` the app's scope (not the person's
/// service manager around it), a service's own subgroup the service. None at the top of the tree, in a slice only, or
/// where the innermost unit's name is not one systemd writes (a group a person made and named).
pub fn innermost_unit(text: &str) -> Option<String> {
    let unit = cgroup_path(text)?.rsplit('/').find(|c| c.ends_with(".service") || c.ends_with(".scope"))?;
    unit_ok(unit).then(|| unit.to_string())
}

/// A process's place in the cgroup tree: the unified tree's line, else a legacy tree's systemd line.
fn cgroup_path(text: &str) -> Option<&str> {
    text.lines().find_map(|l| l.strip_prefix("0::")).or_else(|| text.lines().find_map(|l| l.split_once(":name=systemd:").map(|(_, p)| p)))
}

/// Whether a process with this cgroup is frozen by a hold rather than left to a service. Frozen: one outside any service
/// (its innermost unit a scope, as a login session's, an app's or terminal's a person started, `systemd-run --scope`'s, or
/// no unit at all), and one anywhere under a person's own service manager (`user@UID.service`), in a user service too
/// (`systemd-run --user`, a user unit): that account starts and stops those itself, so stopping one would be no more
/// lasting than freezing it, and a stopped transient service could not be started again by release (HEI-94). Left to its
/// service: a process of a system service, which a hold stops when it is the tool's own; another program's keeps running.
pub fn frozen_by_hold(text: &str) -> bool {
    let user_manager = |c: &str| {
        c.strip_prefix("user@")
            .and_then(|r| r.strip_suffix(".service"))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    cgroup_path(text).is_some_and(|p| p.split('/').any(user_manager)) || !innermost_unit(text).is_some_and(|u| u.ends_with(".service"))
}

/// A process's state letter and start time, from `/proc/PID/stat` (fields 3 and 22, counted after the last `)`: the name
/// before it may hold spaces and brackets).
pub fn parse_stat(text: &str) -> Option<(char, u64)> {
    let rest = &text[text.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_ascii_whitespace().collect();
    Some((f.first()?.chars().next()?, f.get(19)?.parse().ok()?))
}

fn stat_of(pid: i32) -> Option<(char, u64)> {
    parse_stat(&String::from_utf8_lossy(&crate::state::kernel(format!("/proc/{pid}/stat")).ok()?))
}

/// This boot's id: a frozen process's record holds it, so a release after a restart never takes a new process with the
/// same id and start time for it.
fn boot_id() -> String {
    crate::state::kernel_text("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
}

/// What a signal to a recorded process came to.
#[derive(Debug, PartialEq)]
enum Signalled {
    Sent,
    /// it has ended (or waits, ended, for its parent)
    Ended,
    /// this computer has restarted since it was recorded
    Restarted,
    /// its id belongs to another process now
    Other,
}

/// Sends `sig` to the process recorded as `pid`, `start` and `boot`, and to no other: the same boot, and, through a pidfd
/// opened first, the same start time. An id is given to a new process once the old one has ended; the pidfd names whichever
/// process held the id when it was opened, and the start time read after it says which one that is.
fn signal_same(pid: i64, start: u64, boot: &str, sig: Signal) -> Result<Signalled, String> {
    if boot_id() != boot {
        return Ok(Signalled::Restarted);
    }
    let Some(raw) = i32::try_from(pid).ok().filter(|&p| p > 1) else { return Ok(Signalled::Other) };
    let Some(p) = rustix::process::Pid::from_raw(raw) else { return Ok(Signalled::Other) };
    let fd = match rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::SRCH) => return Ok(Signalled::Ended),
        Err(e) => return Err(format!("pidfd_open {pid}: {e}")),
    };
    match stat_of(raw) {
        None => return Ok(Signalled::Ended),
        Some((_, s)) if s != start => return Ok(Signalled::Other),
        Some(('Z' | 'X', _)) => return Ok(Signalled::Ended),
        Some(_) => {}
    }
    match rustix::process::pidfd_send_signal(&fd, sig) {
        Ok(()) => Ok(Signalled::Sent),
        Err(rustix::io::Errno::SRCH) => Ok(Signalled::Ended),
        Err(e) => Err(format!("pidfd_send_signal {pid}: {e}")),
    }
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

/// A process of the tool that runs outside any service or in a user service: frozen.
#[derive(Debug)]
struct Loose {
    pid: i32,
    exe: String,
    /// the scope or user service it runs in ("" for none)
    unit: String,
    start: u64,
}

/// How long a program may take to get into quarantine, ClamAV's answer about it included.
const HOLD_WAIT: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// What of a tool there is to hold.
#[derive(Default, Debug)]
struct Found {
    procs: Vec<(i32, String)>,
    units: Vec<String>,
    loose: Vec<Loose>,
    programs: Vec<String>,
    /// programs left where they are, and why (for the journal)
    left: Vec<String>,
}

fn find(p: &Provider, ev: &Evidence, ident: &mut Identifier) -> Found {
    let all = processes();
    // the programs and processes seen (a renamed tool, an implant): only those that really are this tool
    let mut verified: BTreeSet<String> = BTreeSet::new();
    for path in &ev.paths {
        if is_tool(ident, path, "", None, &p.id) {
            verified.insert(path.clone());
        }
    }
    let mut f = Found::default();
    for pr in &all {
        let by_name = ident.catalog.match_exe(&pr.exe, &pr.comm).is_some_and(|c| c.id == p.id);
        let seen = ev.pids.contains(&pr.pid) && is_tool(ident, &pr.exe, &pr.comm, Some(pr.pid), &p.id);
        if by_name || seen || verified.contains(plain(&pr.exe)) {
            f.procs.push((pr.pid, pr.exe.clone()));
        }
    }
    let mut units: Vec<String> = p.units.iter().filter(|u| unit_ok(u)).cloned().collect();
    for (pid, _) in &f.procs {
        let Some(u) = crate::state::kernel_text(format!("/proc/{pid}/cgroup")).ok().and_then(|t| cgroup_unit(&t)) else { continue };
        // a service whose main process is the tool, not one the tool merely runs inside
        if units.contains(&u) || systemctl(&["show", "-p", "MainPID", "--value", &u]).1.trim() != pid.to_string() {
            continue;
        }
        units.push(u);
    }
    for u in &units {
        if protected(u) {
            f.left.push(format!("{u} left running: Heimdall or the package manager needs it"));
        } else if !f.units.contains(u) {
            f.units.push(u.clone());
        }
    }
    // a process outside any service or in a user service is frozen (`frozen_by_hold`); one in a system service is left to
    // it: the tool's own is stopped, and another program's keeps running, which the journal says
    for (pid, exe) in &f.procs {
        let Ok(cg) = crate::state::kernel_text(format!("/proc/{pid}/cgroup")) else { continue };
        if !frozen_by_hold(&cg) {
            let u = innermost_unit(&cg).unwrap_or_default();
            if !units.contains(&u) {
                f.left.push(format!(
                    "{} (pid {pid}) left running: it runs inside the system service {u}, which Heimdall doesn't stop",
                    plain(exe)
                ));
            }
            continue;
        }
        let Some((_, start)) = stat_of(*pid) else { continue };
        f.loose.push(Loose { pid: *pid, exe: exe.clone(), unit: innermost_unit(&cg).unwrap_or_default(), start });
    }
    // a process's program only when that file is the tool itself: a script named like the tool runs an interpreter, which
    // is not the tool (its sockets are still closed)
    let mut programs: BTreeSet<String> = verified;
    for (_, exe) in &f.procs {
        if !exe.ends_with(" (deleted)") && !programs.contains(exe) && is_tool(ident, exe, "", None, &p.id) {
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
        if let Ok(t) = crate::state::kernel_text(format!("/proc/net/{file}")) {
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

    // 2. its processes outside any service or in a user service: each recorded with its start time and this boot, then
    // frozen (SIGSTOP); one frozen before and continued since (by its owner, with SIGCONT) is frozen again
    let boot = boot_id();
    let mut steps = Vec::new();
    for l in &found.loose {
        let same = |s: &Step| s.what == "process" && s.pid == l.pid as i64 && s.start == l.start && s.boot == boot;
        // (its program may be in quarantine by now: the record names it where it was)
        if let Some(path) = existing.and_then(|i| hs[i].steps.iter().find(|s| same(s) && s.done)).map(|s| s.path.clone()) {
            if stat_of(l.pid).is_some_and(|(state, _)| state != 'T') {
                match signal_same(l.pid as i64, l.start, &boot, Signal::STOP) {
                    Ok(Signalled::Sent) => said.push(format!("{path} (pid {}) was running again: frozen again", l.pid)),
                    Ok(_) => {}
                    Err(e) => said.push(format!("{path} (pid {}) was running again: {e}", l.pid)),
                }
            }
            continue;
        }
        if existing.is_some_and(|i| hs[i].steps.iter().any(same)) {
            continue;
        }
        steps.push(Step {
            what: "process".into(),
            unit: l.unit.clone(),
            path: plain(&l.exe).into(),
            pid: l.pid as i64,
            start: l.start,
            boot: boot.clone(),
            ..Step::default()
        });
    }
    if let Some((i, first)) = record(&mut hs, &mut at, steps) {
        holds.save(&hs)?;
        for st in &mut hs[i].steps[first..] {
            match signal_same(st.pid, st.start, &st.boot, Signal::STOP) {
                Ok(Signalled::Sent) => st.done = true,
                Ok(Signalled::Other) => st.error = "its id belongs to another process now; nothing was sent".into(),
                Ok(_) => st.error = "it ended before it was frozen".into(),
                Err(e) => st.error = e,
            }
        }
    }

    // 3. the sockets of the tool's processes still running (a stopped service took its own with it)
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

    // 4. the programs: path, mode and owner recorded, then moved into quarantine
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
        let why = format!("held by Heimdall: {} is a remote access tool you haven't approved (hold {})", p.name, hs[i].id);
        for st in &mut hs[i].steps[first..] {
            // (apart, for a limited time: the folder is an account's own, HEI-119)
            let tmp = store::Temp::new();
            let hold = || imm.hold(&st.path, &why, "remote-access", &tmp).map(|(e, _)| e);
            let held = crate::cli::immunity::held_within(imm, HOLD_WAIT, hold);
            match held {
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
        "process" => {
            let at = if st.unit.is_empty() { String::new() } else { format!(" in {}", st.unit) };
            let did = if st.done { "frozen (SIGSTOP); release continues it" } else { "not frozen" };
            format!("{} (pid {}{at}, {}): {did}{failed}", st.path, st.pid, process_place(&st.unit))
        }
        "connections" => format!(
            "{} (pid {}): {} connection(s) and listening socket(s) cut off; that can't be undone{failed}",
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

/// Where a frozen process ran, from the unit its step records: only a scope (or no unit) and a user service are frozen.
fn process_place(unit: &str) -> &'static str {
    if unit.ends_with(".service") {
        "a user service"
    } else {
        "outside any service"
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
///
/// The folder is heimdalld's, which has less than root's rights: a link in its place is not followed, or what root removes
/// here would lie elsewhere.
fn run_requests(dir: &str, holds: &Holds, imm: &Store) -> i32 {
    let Ok(opened) = crate::safefs::open_folder(dir) else { return 0 };
    let dir = &format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&opened));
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
            let why = if approved { "you approved it" } else { "the kernel's own servers are never held" };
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
                    "Heimdall is holding {}, a remote access tool you haven't approved. To see what it did: heimdalld respond list. To undo it: sudo heimdalld respond release {}",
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
    let f = crate::safefs::open_plain(path).ok()?;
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
                eprintln!("heimdalld respond: there's no hold {} (heimdalld respond list)", crate::gotext::quote(which));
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
/// started again as it was, then each frozen process continued (SIGCONT) while it is still the process that was frozen. The
/// hold stays until every step is undone, so a second release finishes what the first could not.
fn release_one(h: &mut Hold, imm: &Store) -> bool {
    let mut ok = true;
    let by = format!("heimdalld respond release {}", h.id);
    for st in h.steps.iter().rev().filter(|s| s.what == "program") {
        match put_back(imm, st, &by) {
            Ok(line) => say(&line),
            Err(e) => {
                log(&format!("{}: {e}", st.path));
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
                log(&format!("systemctl enable {}: {e}", st.unit));
                ok = false;
            }
        }
        if st.stop {
            let (k, _, e) = systemctl(&["start", &st.unit]);
            if k {
                did.push("started");
            } else {
                log(&format!("systemctl start {}: {e}", st.unit));
                ok = false;
            }
        }
        if !did.is_empty() {
            say(&format!("{}: {} again", st.unit, did.join(" and ")));
        }
    }
    for st in h.steps.iter().filter(|s| s.what == "process" && s.done) {
        let (path, pid) = (&st.path, st.pid);
        match signal_same(pid, st.start, &st.boot, Signal::CONT) {
            Ok(Signalled::Sent) => say(&format!("{path} (pid {pid}): continued (SIGCONT)")),
            Ok(Signalled::Ended) => say(&format!("{path} (pid {pid}): it has ended since it was frozen; nothing to continue")),
            Ok(Signalled::Restarted) => {
                say(&format!("{path} (pid {pid}): this computer has restarted since it was frozen; nothing to continue"))
            }
            Ok(Signalled::Other) => say(&format!("{path} (pid {pid}): that id belongs to another process now; nothing was sent")),
            Err(e) => {
                log(&format!("continuing {path} (pid {pid}): {e}"));
                ok = false;
            }
        }
    }
    for st in h.steps.iter().filter(|s| s.what == "connections") {
        say(&format!("{} (pid {}): the connections that were cut off stay closed; it makes new ones when it runs again", st.path, st.pid));
    }
    if ok {
        h.status = RELEASED.into();
        h.released = Time::now();
        println!("released hold {}: {}", h.id, h.name);
    } else {
        println!("hold {} isn't fully released. To try again: sudo heimdalld respond release {}", h.id, h.id);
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
    let Some(n) = Store::find(&es, &sha) else { return Err(format!("its copy ({sha}) isn't in immunity's store anymore")) };
    match store::s(&es[n], "status").as_str() {
        store::HELD if !store::is_from(&es[n], &st.path) => Ok(format!("{}: already put back", st.path)),
        store::HELD => {
            let mut done = crate::cli::immunity::released_within(crate::cli::immunity::RELEASE_WAIT, |until| imm.release(&sha, by, until))?;
            // the same file from another place goes back with it: that is said, but this hold is about its own
            let own = done.left.iter().position(|why| why.starts_with(&format!("{}: ", st.path))).map(|n| done.left.remove(n));
            done.back.iter().filter(|path| **path != st.path).for_each(|path| say(&format!("{path}: put back, too")));
            done.left.iter().for_each(|why| log(&format!("not put back: {why}")));
            own.map_or(Ok(()), Err)?;
            Ok(format!("{}: put back (mode {:04o}, owner {}:{})", st.path, st.mode, st.uid, st.gid))
        }
        store::RELEASED => Ok(format!("{}: already put back", st.path)),
        store::REFERENCE => Ok(format!(
            "{}: stays in quarantine, because ClamAV detects it as {} (heimdalld immunity list)",
            st.path,
            store::s(&es[n], "clamav")
        )),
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
                eprintln!("heimdalld respond: nothing was changed, because {UNIT}, which carries out the holds, isn't running");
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
        println!("automatic holds: off ({path}); what's held stays held until you release it (heimdalld respond release)");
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
            out += &format!("  why: {}\n", crate::gotext::escaped(&h.reason));
        }
        for st in &h.steps {
            out += &format!("  {}\n", crate::gotext::escaped(&step_line(st)));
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
    fn a_process_outside_any_service_or_in_a_user_service_is_frozen() {
        // (cgroup, its innermost unit, frozen by a hold)
        let cases = [
            ("0::/user.slice/user-1000.slice/session-2.scope\n", Some("session-2.scope"), true),
            ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-foot-1234.scope\n", Some("app-foot-1234.scope"), true),
            ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-u7.scope\n", Some("run-u7.scope"), true),
            ("0::/system.slice/docker-0a1b.scope\n", Some("docker-0a1b.scope"), true),
            ("0::/\n", None, true),
            ("0::/user.slice/user-1000.slice\n", None, true),
            ("", None, true),
            ("0::/system.slice/cloudflared.service\n", Some("cloudflared.service"), false),
            ("0::/system.slice/cloudflared.service/sub\n", Some("cloudflared.service"), false),
            ("0::/user.slice/user-1000.slice/user@1000.service/init.scope\n", Some("init.scope"), true),
            // a user service, whatever its name (HEI-94): a user unit, `systemd-run --user`'s, its own subgroup, a group a
            // person made and named like a service in their own tree, root's own manager's
            ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/sunshine.service\n", Some("sunshine.service"), true),
            ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-u42.service\n", Some("run-u42.service"), true),
            ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-u42.service/sub\n", Some("run-u42.service"), true),
            ("0::/user.slice/user-1000.slice/user@1000.service/my.slice/system.slice/x.service\n", Some("x.service"), true),
            ("0::/user.slice/user-0.slice/user@0.service/app.slice/tunnel.service\n", Some("tunnel.service"), true),
            ("0::/user.slice/user-1000.slice/user@1000.service\n", Some("user@1000.service"), true),
            // a system service: a name with "user" in it, or a manager-like name that is none, is not a person's manager
            ("0::/system.slice/user-backup.service\n", Some("user-backup.service"), false),
            ("0::/system.slice/user@x.service/a.service\n", Some("a.service"), false),
            ("0::/system.slice/user@.service/a.service\n", Some("a.service"), false),
            // a legacy tree: the systemd line
            ("12:pids:/user.slice\n1:name=systemd:/system.slice/frpc.service\n", Some("frpc.service"), false),
            ("1:name=systemd:/user.slice/user-1000.slice/session-3.scope\n", Some("session-3.scope"), true),
            ("1:name=systemd:/user.slice/user-1000.slice/user@1000.service/app.slice/run-u3.service\n", Some("run-u3.service"), true),
            // a group a person made with a name systemd would not write: no unit, so frozen
            ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/a b.service\n", None, true),
        ];
        for (text, unit, frozen) in cases {
            assert_eq!(innermost_unit(text).as_deref(), unit, "{text:?}");
            assert_eq!(frozen_by_hold(text), frozen, "{text:?}");
        }
    }

    #[test]
    fn the_state_and_start_time_are_read_past_the_name() {
        let line = |name: &str, state: &str| {
            format!("4242 ({name}) {state} 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 12345678 200 18446744073709551615\n")
        };
        assert_eq!(parse_stat(&line("ngrok", "S")), Some(('S', 987654)));
        assert_eq!(parse_stat(&line("a) T (b", "T")), Some(('T', 987654)), "a name with brackets and spaces");
        assert_eq!(parse_stat(&line("x", "Z")), Some(('Z', 987654)));
        assert_eq!(parse_stat("4242 (short) S 1 2 3"), None);
        assert_eq!(parse_stat(""), None);
        let me = stat_of(std::process::id() as i32).expect("this process's stat");
        // (the state is the first thread's: on a busy computer it waits for a page or for a lock on the memory, which is D)
        assert!(matches!(me.0, 'R' | 'S' | 'D'), "{me:?}");
        assert_eq!(stat_of(std::process::id() as i32).unwrap().1, me.1, "the start time stays");
    }

    #[test]
    fn a_signal_reaches_the_recorded_process_and_no_other() {
        // a child of this test only: stopped, continued, and never signalled once its record does not match
        let mut child = Command::new("sleep").arg("30").stdin(Stdio::null()).spawn().expect("sleep");
        let pid = child.id() as i32;
        let (_, start) = stat_of(pid).unwrap();
        let boot = boot_id();
        assert!(!boot.is_empty());
        let state = || stat_of(pid).map_or('?', |(s, _)| s);
        let wait_for = |want: char| {
            for _ in 0..400 {
                if state() == want {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            false
        };
        assert_eq!(signal_same(pid as i64, start, &boot, Signal::STOP), Ok(Signalled::Sent));
        assert!(wait_for('T'), "stopped: {}", state());
        // another start time (the id given to a new process) or another boot: nothing is sent
        assert_eq!(signal_same(pid as i64, start + 1, &boot, Signal::CONT), Ok(Signalled::Other));
        assert_eq!(signal_same(pid as i64, start, "another-boot", Signal::CONT), Ok(Signalled::Restarted));
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(state(), 'T', "still stopped");
        assert_eq!(signal_same(pid as i64, start, &boot, Signal::CONT), Ok(Signalled::Sent));
        assert!(wait_for('S'), "running again: {}", state());
        // never the first process, never an id that cannot be one
        assert_eq!(signal_same(1, start, &boot, Signal::CONT), Ok(Signalled::Other));
        assert_eq!(signal_same(-5, start, &boot, Signal::CONT), Ok(Signalled::Other));
        assert_eq!(signal_same(i64::MAX, start, &boot, Signal::CONT), Ok(Signalled::Other));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(signal_same(pid as i64, start, &boot, Signal::CONT), Ok(Signalled::Ended), "ended and collected");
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
                    what: "process".into(),
                    unit: "session-2.scope".into(),
                    path: "/opt/c".into(),
                    pid: 41,
                    start: 987_654,
                    boot: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into(),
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
