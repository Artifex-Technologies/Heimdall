//! Remote-access holds (HEI-14, phase 4 of docs/REMOTE_ACCESS.md): when switched on (`/etc/heimdall/remote-access-holds.json`,
//! `auto_hold`), a critical alert about a remote-access tool the owner has not approved, or about a command-and-control
//! implant, becomes a request the root unit (`heimdall-respond`) carries out: the tool's system service stopped and disabled,
//! its processes outside any service or in a user service frozen, its connections cut, its program moved into quarantine.
//! `heimdalld respond release` undoes it (`cli/respond.rs`).
//!
//! - The daemon only asks. A request names the tool and what was seen (a program, a process); root decides again from the
//!   built-in catalog, the owner's approvals and what it finds itself, so a request never makes it act on anything else.
//! - Off unless switched on; every alert is passed on first; in charge only (the shadow daemon never asks, daemon.rs).
//! - Rust only: the Go daemon never had holds, and no detector, alert or explanation changes (docs/RUST_CLI.md).

use crate::alert::{Alert, Sink};
use crate::gojson::{self, ObjectWriter};
use crate::remoteaccess::{Catalog, Provider};

/// The switch (root-owned): `{"auto_hold": true}` lets Heimdall hold by itself; missing, unreadable or anything else is off.
pub const SWITCH_PATH: &str = "/etc/heimdall/remote-access-holds.json";
/// Where the daemon leaves its requests for the root unit (in its own folder: only it and root can write there).
pub const REQUEST_DIR: &str = "/var/lib/heimdall/hold-requests";
/// More requests than this waiting means the root unit is not running: the daemon stops adding (the alerts still say it all).
pub const MAX_WAITING: usize = 64;
/// The most a request file may hold (root reads no more).
pub const MAX_REQUEST: u64 = 16 << 10;

#[derive(Default)]
struct Switch {
    auto_hold: bool,
}
crate::go_struct!(Switch { auto_hold: "auto_hold" });

/// Whether automatic holds are switched on.
pub fn switched_on(path: &str) -> bool {
    switch(path).unwrap_or(false)
}

/// The same; an error when it cannot be known now, for want of descriptors or memory.
fn switch(path: &str) -> std::io::Result<bool> {
    match crate::state::read(path) {
        Ok(b) => Ok(gojson::unmarshal(&b, Switch::default()).is_ok_and(|s| s.auto_hold)),
        Err(e) if crate::state::used_up(&e) => Err(e),
        Err(_) => Ok(false),
    }
}

/// The switch's text: `{"auto_hold": true}` or `false`, one line.
fn switch_text(on: bool) -> &'static str {
    if on {
        "{\"auto_hold\": true}\n"
    } else {
        "{\"auto_hold\": false}\n"
    }
}

/// Writes the switch, as root (`heimdalld respond on|off`): a new file in the switch's folder (made new, so no link or file
/// already there is written through), owned by root and 0644 whatever the umask, synced, then renamed over the switch and
/// the folder synced. The daemon and the root unit read the old switch or the new one, never half of one.
pub fn write_switch(path: &str, on: bool) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let p = std::path::Path::new(path);
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new("/"));
    let dir_s = dir.to_string_lossy();
    // the package makes /etc/heimdall; a system without it gets the folder as the package makes it (0755 whatever the
    // umask: the daemon reads the switch as its own account)
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
            .and_then(|()| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)))
            .map_err(|e| crate::sources::go_path_error("mkdir", &dir_s, &e))?;
    }
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}", std::process::id()));
    let tmp_s = tmp.to_string_lossy().into_owned();
    // a leftover of a run that was killed with this same process id
    let _ = std::fs::remove_file(&tmp);
    let mut f = crate::safefs::new_file(&tmp, 0o644).map_err(|e| crate::sources::go_path_error("open", &tmp_s, &e))?;
    let done = f
        .write_all(switch_text(on).as_bytes())
        .and_then(|()| std::os::unix::fs::fchown(&f, Some(0), Some(0)))
        .and_then(|()| f.set_permissions(std::fs::Permissions::from_mode(0o644)))
        .and_then(|()| f.sync_all())
        .map_err(|e| crate::sources::go_path_error("write", &tmp_s, &e))
        .and_then(|()| std::fs::rename(&tmp, p).map_err(|e| crate::sources::go_path_error("rename", path, &e)));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done?;
    // the rename itself kept across a power cut; the switch is changed by now, so a folder that cannot be synced is no error
    #[expect(clippy::disallowed_methods, reason = "root's folder, by root")]
    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    Ok(())
}

/// Whether a tool of the catalog may be held: an implant always (it can never be approved), any other tool only while the
/// owner has not approved it, and never the kernel's own servers (a module is unloaded by hand; none of the three holds fits).
pub fn holdable(p: &Provider, approved: bool) -> bool {
    match p.kind.as_str() {
        "c2" => true,
        "kernel" | "foothold" | "" => false,
        _ => !approved,
    }
}

/// What the daemon asks root to hold.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Request {
    pub time: String,
    pub provider: String,
    pub signal: String,
    pub reason: String,
    /// The process that was seen (a connection), digits only.
    pub pid: String,
    /// Its program, as /proc/PID/exe named it.
    pub exe: String,
    /// The program a foothold points at.
    pub target: String,
}
crate::go_struct!(Request {
    time: "time",
    provider: "provider",
    signal: "signal",
    reason: "reason",
    pid: "pid",
    exe: "exe",
    target: "target",
});

impl Request {
    pub fn to_json(&self) -> String {
        let mut b = String::new();
        let mut o = ObjectWriter::new(&mut b);
        o.str("time", &self.time);
        o.str("provider", &self.provider);
        o.str("signal", &self.signal);
        o.str("reason", &self.reason);
        o.str("pid", &self.pid);
        o.str("exe", &self.exe);
        o.str("target", &self.target);
        o.end();
        b
    }

    /// The request's file name: one per tool, and one per process seen (so a second process does not replace the first).
    pub fn file_name(&self) -> String {
        if self.pid.is_empty() {
            format!("{}.json", self.provider)
        } else {
            format!("{}-{}.json", self.provider, self.pid)
        }
    }
}

/// A catalog id as it may appear in a file name.
pub fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 40 && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The request an alert asks for, if any: a critical remote-access alert about a tool of the catalog. A shell on a socket,
/// a raw packet reader, an eBPF program, a kernel module, a tunnel nothing explains, a foothold that points at no tool of
/// the catalog and code a program merely contains (a warning) have no tool to hold.
pub fn wants_hold(a: &Alert, catalog: &Catalog) -> Option<Request> {
    if a.detector_id != "remote-access" || a.severity.as_str() != "critical" {
        return None;
    }
    let f = |k: &str| a.fields.get(k).map(String::as_str).unwrap_or("");
    let (provider, signal) = match a.event_kind.as_str() {
        "remote_access" => (f("provider"), f("signal").to_string()),
        "new_connection" => (f("ra_provider"), format!("connection:{}", f("ra_signal"))),
        _ => return None,
    };
    match signal.as_str() {
        "package" | "iface" | "connection:exe" | "connection:gomod" => {}
        "foothold" if f("why") == "tool" => {}
        _ => return None,
    }
    let p = catalog.providers.iter().find(|p| p.id == provider)?;
    // the alert was critical, so the tool was not approved when it was raised; root asks the approvals again
    if !id_ok(&p.id) || !holdable(p, false) {
        return None;
    }
    let pid = f("pid");
    let pid = if !pid.is_empty() && pid.len() <= 10 && pid.bytes().all(|c| c.is_ascii_digit()) { pid } else { "" };
    let connection = signal.starts_with("connection:");
    Some(Request {
        time: a.time.utc().rfc3339_nano(),
        provider: p.id.clone(),
        signal,
        reason: a.summary.chars().take(300).collect(),
        pid: if connection { pid.to_string() } else { String::new() },
        exe: if connection { f("exe").to_string() } else { String::new() },
        target: if f("signal") == "foothold" { f("target").to_string() } else { String::new() },
    })
}

/// Leaves a request for the root unit: written beside the folder, then renamed into it, so the root unit never reads half of
/// one. Nothing is added while `MAX_WAITING` wait.
pub fn queue(dir: &str, r: &Request) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(crate::sources::go_path_error("mkdir", dir, &e)),
    }
    let waiting = std::fs::read_dir(dir).map(|rd| rd.count()).unwrap_or(0);
    if waiting >= MAX_WAITING {
        return Err(format!("{waiting} requests are waiting in {dir}: is heimdall-respond.path running?"));
    }
    let parent = std::path::Path::new(dir).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| ".".into());
    let tmp = format!("{parent}/.hold-request.tmp");
    crate::state::write_mode(&tmp, r.to_json().as_bytes(), 0o600).map_err(|e| crate::sources::go_path_error("open", &tmp, &e))?;
    let to = format!("{dir}/{}", r.file_name());
    std::fs::rename(&tmp, &to).map_err(|e| crate::sources::go_path_error("rename", &to, &e))
}

/// The sink: each alert passed on, then, when holds are switched on, the request it asks for left for the root unit.
pub struct HoldTrigger {
    pub next: Box<dyn Sink>,
    pub switch_path: String,
    pub dir: String,
    pub catalog: Catalog,
    pub log: fn(&str),
}

impl HoldTrigger {
    pub fn new(next: Box<dyn Sink>, log: fn(&str)) -> HoldTrigger {
        HoldTrigger { next, switch_path: SWITCH_PATH.into(), dir: REQUEST_DIR.into(), catalog: Catalog::builtin(), log }
    }
}

impl Sink for HoldTrigger {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        let r = self.next.write(a);
        if let Some(req) = wants_hold(a, &self.catalog) {
            let on = switch(&self.switch_path).map_err(|e| crate::sources::go_path_error("open", &self.switch_path, &e));
            if on != Ok(false) {
                match on.and_then(|_| queue(&self.dir, &req)) {
                    Ok(()) => (self.log)(&format!("asked the root unit to hold {} ({})", req.provider, req.signal)),
                    Err(e) => {
                        let what = format!("{} isn't held, because root's unit couldn't be asked to do it", req.provider);
                        (self.log)(&format!("{what}: {e}"));
                        let _ =
                            self.next.write(&Alert::not_asked("hold", &what, &e, "if you don't want the tool, stop or remove it yourself"));
                    }
                }
            }
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Fields, Severity};
    use crate::gotime::Time;
    use std::sync::{Arc, Mutex};

    fn alert(sev: Severity, kind: &str, fields: &[(&str, &str)]) -> Alert {
        Alert {
            time: Time::from_unix(1_764_633_600, 0),
            detector_id: "remote-access".into(),
            severity: sev,
            summary: "seen".into(),
            source: "remote-access".into(),
            session_id: String::new(),
            event_kind: kind.into(),
            event_text: String::new(),
            fields: fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Fields>(),
            attack: Vec::new(),
            explain: None,
        }
    }

    #[test]
    fn only_a_critical_alert_about_a_catalog_tool_asks_for_a_hold() {
        let c = Catalog::builtin();
        use Severity::*;
        let ra = "remote_access";
        let nc = "new_connection";
        // (case, alert, the request's tool, pid and program; None: no request)
        type Want<'a> = Option<(&'a str, &'a str, &'a str)>;
        let cases: Vec<(&str, Alert, Want)> = vec![
            (
                "an unapproved package",
                alert(Critical, ra, &[("provider", "anydesk"), ("ra_kind", "remote-desktop"), ("signal", "package")]),
                Some(("anydesk", "", "")),
            ),
            (
                "an interface",
                alert(Critical, ra, &[("provider", "tailscale"), ("ra_kind", "mesh-vpn"), ("signal", "iface")]),
                Some(("tailscale", "", "")),
            ),
            (
                "a connection",
                alert(
                    Critical,
                    nc,
                    &[("ra_provider", "ngrok"), ("ra_kind", "tunnel"), ("ra_signal", "exe"), ("pid", "4242"), ("exe", "/opt/ngrok")],
                ),
                Some(("ngrok", "4242", "/opt/ngrok")),
            ),
            (
                "an implant",
                alert(
                    Critical,
                    nc,
                    &[("ra_provider", "sliver"), ("ra_kind", "c2"), ("ra_signal", "gomod"), ("pid", "77"), ("exe", "/tmp/.x/a")],
                ),
                Some(("sliver", "77", "/tmp/.x/a")),
            ),
            (
                "a pid that is not a number",
                alert(
                    Critical,
                    nc,
                    &[("ra_provider", "ngrok"), ("ra_kind", "tunnel"), ("ra_signal", "exe"), ("pid", "1;x"), ("exe", "/x/ngrok")],
                ),
                Some(("ngrok", "", "/x/ngrok")),
            ),
            ("an approved tool (info)", alert(Info, ra, &[("provider", "tailscale"), ("ra_kind", "mesh-vpn"), ("signal", "iface")]), None),
            (
                "code a program contains (warning)",
                alert(Warning, nc, &[("ra_provider", "ngrok"), ("ra_kind", "tunnel"), ("ra_signal", "gomod-dep")]),
                None,
            ),
            ("a kernel module", alert(Critical, ra, &[("provider", "ksmbd"), ("ra_kind", "kernel"), ("signal", "module")]), None),
            (
                "a reverse shell",
                alert(Critical, ra, &[("provider", "bash"), ("ra_kind", "kernel"), ("signal", "socket-shell"), ("pid", "9")]),
                None,
            ),
            (
                "a temporary foothold",
                alert(Critical, ra, &[("signal", "foothold"), ("why", "temporary"), ("ra_kind", "foothold"), ("target", "/tmp/x")]),
                None,
            ),
            (
                "a foothold of a tool",
                alert(
                    Critical,
                    ra,
                    &[("signal", "foothold"), ("why", "tool"), ("provider", "chisel"), ("ra_kind", "tunnel"), ("target", "/opt/c/chisel")],
                ),
                Some(("chisel", "", "")),
            ),
            ("not in the catalog", alert(Critical, ra, &[("provider", "made-up"), ("ra_kind", "tunnel"), ("signal", "package")]), None),
            (
                "a tailscale posture warning",
                alert(Critical, ra, &[("provider", "tailscale"), ("ra_kind", "mesh-vpn"), ("signal", "tailscale-ssh")]),
                None,
            ),
        ];
        for (name, a, want) in cases {
            let got = wants_hold(&a, &c);
            match (got, want) {
                (None, None) => {}
                (Some(r), Some((p, pid, exe))) => {
                    assert_eq!((r.provider.as_str(), r.pid.as_str(), r.exe.as_str()), (p, pid, exe), "{name}");
                    assert_eq!(r.time, "2025-12-02T00:00:00Z", "{name}");
                    if name == "a foothold of a tool" {
                        assert_eq!(r.target, "/opt/c/chisel");
                    }
                }
                (g, w) => panic!("{name}: got {g:?}, want {w:?}"),
            }
        }
        let mut other = alert(Critical, ra, &[("provider", "ngrok"), ("ra_kind", "tunnel"), ("signal", "package")]);
        other.detector_id = "file-integrity".into();
        assert!(wants_hold(&other, &c).is_none());
    }

    #[test]
    fn the_kernel_and_approved_tools_are_never_holdable() {
        let c = Catalog::builtin();
        let p = |id: &str| c.providers.iter().find(|p| p.id == id).unwrap();
        assert!(holdable(p("ngrok"), false) && !holdable(p("ngrok"), true));
        assert!(holdable(p("sliver"), true), "an implant cannot be approved");
        assert!(!holdable(p("nfsd"), false));
        assert!(c.providers.iter().all(|p| id_ok(&p.id)), "every catalog id can name a request file");
    }

    struct Keep(Arc<Mutex<Vec<String>>>);
    impl Sink for Keep {
        fn write(&mut self, a: &Alert) -> std::io::Result<()> {
            self.0.lock().unwrap().push(a.summary.clone());
            Ok(())
        }
    }

    #[test]
    fn a_request_is_left_only_when_switched_on() {
        let d = std::env::temp_dir().join(format!("heimdall-holds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let base = d.to_string_lossy().into_owned();
        let passed = Arc::new(Mutex::new(Vec::new()));
        let mut t = HoldTrigger::new(Box::new(Keep(passed.clone())), |_| {});
        t.switch_path = format!("{base}/switch.json");
        t.dir = format!("{base}/hold-requests");
        let a = alert(
            Severity::Critical,
            "new_connection",
            &[("ra_provider", "ngrok"), ("ra_kind", "tunnel"), ("ra_signal", "exe"), ("pid", "4242"), ("exe", "/opt/ngrok/ngrok")],
        );
        // off: no file at all, then a switch that says no, then one that does not read
        for body in [None, Some("{\"auto_hold\": false}"), Some("{\"auto_hold\": \"yes\"}"), Some("not json")] {
            if let Some(b) = body {
                std::fs::write(&t.switch_path, b).unwrap();
            }
            t.write(&a).unwrap();
            assert!(std::fs::metadata(&t.dir).is_err(), "{body:?}");
        }
        std::fs::write(&t.switch_path, "{\"auto_hold\": true}").unwrap();
        t.write(&a).unwrap();
        assert_eq!(passed.lock().unwrap().len(), 5, "every alert is passed on");
        let b = std::fs::read(format!("{}/ngrok-4242.json", t.dir)).unwrap();
        let r = gojson::unmarshal(&b, Request::default()).unwrap();
        assert_eq!(
            (r.provider.as_str(), r.signal.as_str(), r.pid.as_str(), r.exe.as_str()),
            ("ngrok", "connection:exe", "4242", "/opt/ngrok/ngrok")
        );
        assert!(std::fs::metadata(format!("{base}/.hold-request.tmp")).is_err(), "renamed into place");
        // an info alert asks for nothing
        let mut info = a.clone();
        info.severity = Severity::Info;
        std::fs::remove_file(format!("{}/ngrok-4242.json", t.dir)).unwrap();
        t.write(&info).unwrap();
        assert_eq!(std::fs::read_dir(&t.dir).unwrap().count(), 0);
        // a full folder takes no more
        for n in 0..MAX_WAITING {
            std::fs::write(format!("{}/x{n}.json", t.dir), "{}").unwrap();
        }
        assert!(queue(&t.dir, &wants_hold(&a, &t.catalog).unwrap()).unwrap_err().contains("requests are waiting"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
