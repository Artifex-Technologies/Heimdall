//! `heimdalld dns-names [status] | on | off` (HEI-47; Rust only): names beside addresses, off unless switched on. On,
//! NetworkManager's DNS cache (dnsmasq) writes its query log into a FIFO that systemd holds (`heimdall-dns-names.socket`)
//! and hands to heimdalld, which keeps each answer's name beside its address in memory (sources/dnsnames.rs), so a new
//! destination's `new_connection` event carries `name`.
//!
//! The switch is NetworkManager's drop-in [`DROPIN`] (root's): it wants the socket and orders NetworkManager after it, and
//! filters the query lines out of the journal ([`FILTERS`]) for when dnsmasq falls back to syslog. dnsmasq's own lines
//! ([`DNSMASQ_CONF`]) are written by the socket when it starts (`attach`) and removed when it stops (`detach`), never by
//! the switch: dnsmasq opening the FIFO while nothing holds it would wait for a reader forever, and every lookup with it.
//!
//! The risk, plainly: dnsmasq waits for each line it writes. The FIFO holds 1 MiB, some thousands of lookups; when
//! heimdalld is running but not reading (frozen, stopped in a debugger), lookups stop once that is full and go on when it
//! reads again. When heimdalld is not running, systemd starts it as soon as a line waits; when systemd gives up (the
//! start limit), the socket fails, the FIFO closes, and dnsmasq logs to syslog instead (the filters keep the names out of
//! the journal) and answers as before. docs/ARCHITECTURE.md, "Names beside addresses".

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

/// The switch: NetworkManager's drop-in.
pub const DROPIN: &str = "/etc/systemd/system/NetworkManager.service.d/heimdall-dns-names.conf";
/// dnsmasq's lines, there only while the socket holds the FIFO.
pub const DNSMASQ_CONF: &str = "/etc/NetworkManager/dnsmasq.d/heimdall-dns-names.conf";
/// The FIFO (`ListenFIFO=` of the socket).
pub const FIFO: &str = "/run/heimdall-dns-names/queries";
const SOCKET: &str = "heimdall-dns-names.socket";
const DAEMON: &str = "heimdall.service";
const NM: &str = "NetworkManager.service";
/// Where systemd puts a unit's journal filters for journald to read: on the unit's control group, when the unit starts.
const XATTR: &str = "user.journald_log_filter_patterns";

/// The query lines as regular expressions (the rule of sources::dnsnames::is_query), for NetworkManager's
/// `LogFilterPatterns=~`: the names never reach the journal, even when dnsmasq falls back to syslog. systemd takes them
/// as written; the first is dnsmasq's sources, the second the shape `SOURCE NAME is|to|from`.
pub const FILTERS: &[&str] = &[
    r"^((UDP |TCP )?[0-9]+ ([^ ]*/[0-9]+ )?)?(query|forwarded|reply|cached|cached-stale|config|DHCP|auth|validation|<unknown>|dnssec-[^ ]*|/[^ ]*|ipset add|nftset add|non-query opcode)(\[[^ ]*)?( |$)",
    r"^((UDP |TCP )?[0-9]+ ([^ ]*/[0-9]+ )?)?[^ ]+ [^ ]+ (is|to|from)( |$)",
];

const DNSMASQ_TEXT: &str = "\
# Heimdall: names beside addresses (heimdalld dns-names). Written when heimdall-dns-names.socket starts and removed when it
# stops: dnsmasq must never open the FIFO while nothing holds it (it would wait for a reader, and every lookup with it).
log-queries
log-facility=/run/heimdall-dns-names/queries
";

const USAGE: &str = "heimdalld dns-names: names beside addresses (off unless you turn it on; docs/ARCHITECTURE.md)
  heimdalld dns-names [status]     on or off
  heimdalld dns-names on|off       turn it on or off (sudo): heimdalld reads dnsmasq's query log, in memory only; while
                                   it's on, DNS waits whenever heimdalld runs but doesn't read
  heimdalld dns-names attach|detach  dnsmasq's lines in and out (root; heimdall-dns-names.socket runs these)
";

pub fn main(args: &[String]) -> Option<i32> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = match words.as_slice() {
        [] | ["status"] => {
            println!("names beside addresses: {}", if exists(DROPIN) { "on" } else { "off" });
            0
        }
        [w @ ("on" | "off" | "attach" | "detach")] => {
            if !rustix::process::geteuid().is_root() {
                eprintln!("heimdalld dns-names: {w} needs an administrator (use sudo)");
                return Some(1);
            }
            match *w {
                "on" => on(),
                "off" => off(),
                "attach" => attach(),
                _ => detach(),
            }
        }
        _ => {
            eprint!("{USAGE}");
            2
        }
    };
    Some(code)
}

/// The drop-in's text.
pub fn dropin_text() -> String {
    let mut t = String::from(
        "# Heimdall: names beside addresses (heimdalld dns-names on; heimdalld dns-names off removes this file).\n\
         # NetworkManager's DNS cache (dnsmasq) writes its query log into the FIFO heimdall-dns-names.socket holds, and Heimdall\n\
         # reads it (the names in memory only). The socket starts first, so the FIFO has a holder whenever dnsmasq opens it.\n\
         # The filters keep the query lines (the names looked up) out of the journal if dnsmasq falls back to syslog.\n\
         [Unit]\nWants=heimdall-dns-names.socket\nAfter=heimdall-dns-names.socket\n\n[Service]\n",
    );
    for f in FILTERS {
        t += &format!("LogFilterPatterns=~{f}\n");
    }
    t
}

fn exists(p: &str) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

/// `text` into `path`, root's and 0644, in one rename through a dot file: dnsmasq reads every other file in its folder,
/// systemd only `*.conf`, so neither ever reads a half-written one.
fn put(path: &str, text: &str) -> Result<(), String> {
    let p = Path::new(path);
    let (Some(dir), Some(name)) = (p.parent(), p.file_name()) else { return Err(format!("{path}: no folder")) };
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".{}.tmp", name.to_string_lossy()));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{path}: {e}")
    })
}

fn remove(path: &str) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{path}: {e}")),
        _ => Ok(()),
    }
}

/// Runs a program: its output when it succeeded, else what went wrong.
fn run(prog: &str, args: &[&str]) -> Result<String, String> {
    match Command::new(prog).args(args).stdin(Stdio::null()).output() {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            let why = err.lines().next().map_or_else(|| o.status.to_string(), str::to_owned);
            Err(format!("{prog} {}: {why}", args.join(" ")))
        }
        Err(e) => Err(format!("{prog}: {}", crate::goerr::text(&e))),
    }
}

/// Whether the socket runs (`systemctl is-active` says "active"; it exits non-zero otherwise).
fn socket_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", SOCKET])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
}

/// NetworkManager's DNS mode, as it answers on the bus ("dnsmasq" when its cache runs).
fn dns_mode() -> Result<String, String> {
    let out = run(
        "busctl",
        &[
            "get-property",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/DnsManager",
            "org.freedesktop.NetworkManager.DnsManager",
            "Mode",
        ],
    )?;
    let v = out.trim();
    Ok(v.strip_prefix("s \"").and_then(|v| v.strip_suffix('"')).unwrap_or(v).to_string())
}

/// Whether NetworkManager's control group carries the filters (systemd puts them there when the unit starts, not on a
/// reload).
fn filters_in_force() -> bool {
    let Ok(cg) = run("systemctl", &["show", "-p", "ControlGroup", "--value", NM]) else { return false };
    let cg = cg.trim();
    if !cg.starts_with('/') || cg.split('/').any(|c| c == "..") {
        return false;
    }
    let mut buf = vec![0u8; 16 << 10];
    match rustix::fs::getxattr(format!("/sys/fs/cgroup{cg}").as_str(), XATTR, &mut buf[..]) {
        Ok(n) => FILTERS.iter().all(|f| buf[..n].windows(f.len()).any(|w| w == f.as_bytes())),
        Err(_) => false,
    }
}

/// On (nothing is run when all of it is in place already): NetworkManager's DNS must be its dnsmasq; the drop-in, the socket (which writes dnsmasq's lines), heimdalld again
/// (to be handed the FIFO), then dnsmasq again, or NetworkManager when its filters are not in force yet. Exit 0 on, 1
/// nothing changed (not dnsmasq, or the drop-in or the socket failed) or a restart failed (on, from dnsmasq's next start).
fn on() -> i32 {
    if exists(DROPIN) && exists(DNSMASQ_CONF) && socket_active() {
        println!("names beside addresses: on (it was)");
        return 0;
    }
    match dns_mode() {
        Ok(m) if m == "dnsmasq" => {}
        Ok(m) => {
            eprintln!(
                "heimdalld dns-names: NetworkManager's DNS is \"{m}\", not its dnsmasq cache, so there's no query log to read. Nothing was changed"
            );
            return 1;
        }
        Err(e) => {
            eprintln!("heimdalld dns-names: NetworkManager isn't responding ({e}). Nothing was changed");
            return 1;
        }
    }
    let undo = || {
        let _ = remove(DROPIN);
        let _ = run("systemctl", &["daemon-reload"]);
        let _ = remove(DNSMASQ_CONF);
    };
    if let Err(e) = put(DROPIN, &dropin_text()).and_then(|()| run("systemctl", &["daemon-reload"]).map(drop)) {
        eprintln!("heimdalld dns-names: {e}. Nothing was changed");
        undo();
        return 1;
    }
    if let Err(e) = run("systemctl", &["start", SOCKET]) {
        eprintln!("heimdalld dns-names: {e}. Nothing was changed");
        undo();
        return 1;
    }
    println!("{SOCKET}: started (dnsmasq's lines: {DNSMASQ_CONF})");
    let mut code = 0;
    match run("systemctl", &["try-restart", DAEMON]) {
        Ok(_) => println!("{DAEMON}: restarted, it reads the FIFO"),
        Err(e) => eprintln!("heimdalld dns-names: {e} (systemd starts it when dnsmasq writes)"),
    }
    let restart = if filters_in_force() {
        run("nmcli", &["general", "reload", "dns-full"]).map(|_| "NetworkManager's DNS cache restarted: it logs into the FIFO")
    } else {
        run("systemctl", &["restart", NM])
            .map(|_| "NetworkManager restarted: its journal filters apply, and its DNS cache logs into the FIFO")
    };
    match restart {
        Ok(line) => println!("{line}"),
        Err(e) => {
            eprintln!("heimdalld dns-names: {e}: dnsmasq logs into the FIFO from its next start");
            code = 1;
        }
    }
    println!("names beside addresses: on ({DROPIN})");
    code
}

/// Off: the drop-in and dnsmasq's lines out, dnsmasq again (it stops writing before the FIFO goes), the socket stopped,
/// heimdalld again (without the FIFO). Nothing is restarted when nothing was on. Exit 0 off, 1 a file stayed.
fn off() -> i32 {
    if !exists(DROPIN) && !exists(DNSMASQ_CONF) && !socket_active() {
        println!("names beside addresses: off (it was)");
        return 0;
    }
    let mut code = 0;
    for p in [DROPIN, DNSMASQ_CONF] {
        if let Err(e) = remove(p) {
            eprintln!("heimdalld dns-names: {e}");
            code = 1;
        }
    }
    // (a failed step below leaves DNS answering: a dnsmasq still writing to a FIFO nobody reads falls back to syslog,
    // where NetworkManager's filters, in force since it started, keep the names out)
    for args in [&["systemctl", "daemon-reload"][..], &["nmcli", "general", "reload", "dns-full"], &["systemctl", "stop", SOCKET]] {
        if let Err(e) = run(args[0], &args[1..]) {
            eprintln!("heimdalld dns-names: {e}");
        }
    }
    if let Err(e) = run("systemctl", &["try-restart", DAEMON]) {
        eprintln!("heimdalld dns-names: {e}");
    }
    println!("names beside addresses: off");
    code
}

/// dnsmasq's lines in (the socket's `ExecStartPost`), only while switched on: a socket started by hand without the switch
/// fails rather than feed a log no filter guards.
fn attach() -> i32 {
    if !exists(DROPIN) {
        eprintln!("heimdalld dns-names: turned off ({DROPIN} isn't there): dnsmasq isn't told to log into the FIFO");
        return 1;
    }
    match put(DNSMASQ_CONF, DNSMASQ_TEXT) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("heimdalld dns-names: {e}");
            1
        }
    }
}

/// dnsmasq's lines out (the socket's `ExecStopPost`, also when it fails).
fn detach() -> i32 {
    match remove(DNSMASQ_CONF) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("heimdalld dns-names: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnsmasq_logs_into_the_fifo_of_the_socket() {
        let socket =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/net/units/heimdall-dns-names.socket")).unwrap();
        assert!(socket.contains(&format!("\nListenFIFO={FIFO}\n")), "{socket}");
        assert!(DNSMASQ_TEXT.contains(&format!("\nlog-facility={FIFO}\n")));
        assert!(socket.contains(&format!("\nFileDescriptorName={}\n", crate::sources::dnsnames::FD_NAME)));
        // the drop-in orders NetworkManager after the socket and carries every filter
        let d = dropin_text();
        assert!(d.contains("\nWants=heimdall-dns-names.socket\nAfter=heimdall-dns-names.socket\n"), "{d}");
        assert_eq!(d.matches("\nLogFilterPatterns=~^").count(), FILTERS.len(), "{d}");
    }
}
