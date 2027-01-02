//! `heimdall-net-gate`: whether this computer connects to a network before anyone signs in ("Connect before sign-in" in
//! Settings > Wi-Fi & network; docs/NET_GATE.md). Saved networks are the system's, so NetworkManager brings them up at
//! boot, before a login screen is shown. With the setting off, the gate holds NetworkManager's own "networking" switch off
//! from power-on until a person signs in, and again once the last one has signed out. With the setting on (the default
//! unless the operating system says otherwise) it changes nothing.
//!
//!   heimdall-net-gate boot         before NetworkManager starts: with the setting off, networking is marked off in
//!                                  NetworkManager's state file, so nothing connects in the seconds before a login screen
//!   heimdall-net-gate sync         someone signed in or out (heimdall-net-gate.path watches logind's session records):
//!                                  networking on when a person is signed in, off when nobody is and the setting is off
//!   heimdall-net-gate shutdown     at power-off, once NetworkManager has stopped: with the setting off, the next start is
//!                                  marked already, so that it has nothing to write
//!   heimdall-net-gate set yes|no   the setting (root: Settings asks for the administrator's password through pkexec);
//!                                  `yes` switches networking on at once, always
//!   heimdall-net-gate get          the setting, where it comes from, what the gate sees and how it holds, as JSON; any
//!                                  account
//!
//! The gate acts on a change only: it keeps one word, `gated` or `open` (whether it is the gate that holds networking off),
//! and switches networking when what it wants differs from that word. So networking a person switched off by hand during
//! their session is left off (a lock, an idle screen or a second sign-in rewrites the session records and runs `sync`
//! again), and it never fights another switch. No program stays running: a boot unit and a path unit start it.
//!
//! A disk that takes nothing, full or read-only, does not open the gate (HEI-134). What says off already is not written
//! again, and what cannot be written is kept in memory (/run/heimdall-net-gate) until the disk takes it or the computer
//! restarts: the word, and a copy of NetworkManager's folder whose state file says what the gate wants, laid over the real
//! one ([`cover`]).
//!
//! A computer whose own disk is on the network keeps that one connection ([`disk`], HEI-146). NetworkManager cannot be asked for
//! that while it runs: switched off it takes every address, and an address that is there it takes over at its own start alone.
//! So there it is stopped, told, and started again, at the sign-out and at the sign-in.
//!
//! Who counts as signed in: a session of logind's class `user` (a desktop, a console, a remote shell) that is not closing.
//! The login screen's own session (`greeter`), a user's service manager (`manager`), background and lock-screen sessions
//! do not.

mod disk;

use super::wifitools::py;
use disk::Disk;
use std::collections::BTreeSet;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ME: &str = "heimdall-net-gate";

/// The setting: `yes` or `no`, root's.
const SETTING: &str = "/etc/heimdall/net-before-signin";
/// The operating system's default for it, shipped by its Heimdall package (HEIMDALL_NETGATE_DEFAULT names another file in
/// tests); without either file the answer is yes.
const OS_DEFAULT: &str = "/usr/share/heimdall/net-before-signin";
/// logind's record of each session, one file named by the session's id.
const SESSIONS: &str = "/run/systemd/sessions";
/// What NetworkManager remembers, and its own switches among it, read at its start and written by it on every change.
const NM_DIR: &str = "/var/lib/NetworkManager";
const NM_STATE: &str = "/var/lib/NetworkManager/NetworkManager.state";
/// What NetworkManager writes about each interface, a file named by its index; there until the computer restarts.
const NM_DEVICES: &str = "/run/NetworkManager/devices";
/// The gate's one word. Kept across restarts: a computer switched off while gated starts gated.
const RECORD: &str = "/var/lib/heimdall-net-gate/state";
/// What the gate keeps in memory; a restart takes it away.
const RUN: &str = "/run/heimdall-net-gate";
/// Held by a run while it works. Root's alone to open: whoever can open a file can hold a lock on it, and the gate would wait.
const LOCK: &str = "/run/heimdall-net-gate/lock";
/// The word while the disk does not take it: it counts before the disk's. With a question mark after it, it is the word as it
/// was before a run that has not finished.
const RUN_RECORD: &str = "/run/heimdall-net-gate/state";
/// The copy of NetworkManager's folder that [`cover`] lays over it.
const COPY: &str = "/run/heimdall-net-gate/NetworkManager";
/// How networking was held off the last time, when that was not the usual way: for `get`, and for heimdall-wifi-notify, which
/// shows its message to who signs in.
const HELD: &str = "/run/heimdall-net-gate/held.json";

/// What was done about a system disk on the network when networking was last held off: for `get`, and for the sign-in after it.
const ABOUT_DISK: &str = "/run/heimdall-net-gate/disk.json";
/// There while the gate has NetworkManager stopped: a run that is cut off then must not leave it so.
const STOPPED: &str = "/run/heimdall-net-gate/stopped";
/// The interfaces that NetworkManager had in hand when it stopped before this start, by their numbers, a line each: there until a run
/// has come to its end. Started with networking off it lets go of them, addresses and all, and its own files say so.
const LEFT: &str = "/run/heimdall-net-gate/left";

/// Where the setting's answer came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Setting,
    Os,
    BuiltIn,
}

impl Source {
    fn word(self) -> &'static str {
        match self {
            Source::Setting => "setting",
            Source::Os => "os",
            Source::BuiltIn => "built-in",
        }
    }
}

/// `yes` or `no` on a file's first line (any case, spaces around it); anything else is no answer.
pub fn answer(text: &str) -> Option<bool> {
    match text.lines().next().unwrap_or_default().trim().to_ascii_lowercase().as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// A small file's text; None when it is missing, not a plain file, or longer than a setting or a record ever is.
fn small(path: &Path) -> Option<String> {
    let m = std::fs::metadata(path).ok()?;
    if !m.is_file() || m.len() > 16 * 1024 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn os_default() -> PathBuf {
    std::env::var_os("HEIMDALL_NETGATE_DEFAULT").filter(|v| !v.is_empty()).map_or_else(|| OS_DEFAULT.into(), PathBuf::from)
}

/// Whether networks may connect before a sign-in, and where that was decided: the setting, else the operating system's
/// default, else yes.
pub fn setting() -> (bool, Source) {
    if let Some(a) = small(Path::new(SETTING)).as_deref().and_then(answer) {
        return (a, Source::Setting);
    }
    if let Some(a) = small(&os_default()).as_deref().and_then(answer) {
        return (a, Source::Os);
    }
    (true, Source::BuiltIn)
}

/// Whether one of logind's session records is a person who is signed in.
pub fn person(record: &str) -> bool {
    let get = |key: &str| record.lines().find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')));
    get("CLASS").is_some_and(|c| c == "user" || c.starts_with("user-")) && get("STATE") != Some("closing")
}

/// Whether a person is signed in. No session folder yet (early in the boot) is nobody; a folder that cannot be read is an
/// error, so that a fault here never looks like "everyone signed out".
pub fn signed_in(dir: &Path) -> Result<bool, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    for e in entries {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        // a session's record is named by its id alone; logind's other files beside them have a dot
        if e.file_name().to_string_lossy().contains('.') {
            continue;
        }
        if small(&e.path()).is_some_and(|t| person(&t)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// NetworkManager's state file with networking switched: `NetworkingEnabled` in `[main]`, every other line as it was, but for one
/// that is nothing a settings file has: with it NetworkManager reads none of the file, and networking is on then.
pub fn with_networking(text: &str, on: bool) -> String {
    let line = format!("NetworkingEnabled={on}");
    let mut out: Vec<String> = Vec::new();
    let (mut in_section, mut in_main, mut seen_main, mut done) = (false, false, false, false);
    for l in text.lines() {
        let t = l.trim();
        let section = t.starts_with('[') && t.ends_with(']');
        if !(section || t.is_empty() || t.starts_with('#') || in_section && !t.starts_with('=') && t.contains('=')) {
            continue;
        }
        in_section |= section;
        if section {
            // leaving [main] without having met the key: it goes at the section's end
            if in_main && !done {
                out.push(line.clone());
                done = true;
            }
            in_main = t == "[main]";
            seen_main |= in_main;
        } else if in_main && t.split('=').next().is_some_and(|k| k.trim() == "NetworkingEnabled") {
            if !done {
                out.push(line.clone());
                done = true;
            }
            continue;
        }
        out.push(l.to_string());
    }
    if !done {
        if !seen_main {
            out.insert(0, "[main]".into());
            out.insert(1, line);
        } else {
            out.push(line);
        }
    }
    out.join("\n") + "\n"
}

/// What to do: (networking to switch on or off, or nothing; the gate's word afterwards, true for gated).
///
/// The gate wants networking held off exactly when nobody is signed in and networks may not connect before a sign-in. It
/// acts when that differs from its word. Without a word (the first run after the package arrived) and the setting off, it
/// acts as if the word were the opposite, so a computer is never left without a network by a missing file; with the
/// setting on it only writes the word.
pub fn decide(connect_before: bool, signed_in: bool, gated: Option<bool>) -> (Option<bool>, bool) {
    let want = !connect_before && !signed_in;
    let act = match gated {
        Some(g) if g == want => None,
        Some(_) => Some(!want),
        None if connect_before => None,
        None => Some(!want),
    };
    (act, want)
}

/// A word of the gate's, in the file given; None when there is none.
fn word(path: &str) -> Option<bool> {
    match small(Path::new(path))?.trim().trim_end_matches('?') {
        "gated" => Some(true),
        "open" => Some(false),
        _ => None,
    }
}

/// The gate's word: the one in memory while the disk does not take it, else the disk's.
fn record() -> Option<bool> {
    word(RUN_RECORD).or_else(|| word(RECORD))
}

/// Whether the last run did not finish: it was cut off half way, or could not do what it had to.
fn unfinished() -> bool {
    small(Path::new(RUN_RECORD)).is_some_and(|t| t.trim().ends_with('?'))
}

/// A file written whole beside its place and renamed there.
fn put(path: &Path, text: impl AsRef<[u8]>, mode: u32) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let dir = path.parent().unwrap_or(Path::new("/"));
    std::fs::create_dir_all(dir).map_err(err)?;
    let tmp = dir.join(format!(".{}.{}", path.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).map_err(err)?;
    let done = f.write_all(text.as_ref()).and_then(|()| f.sync_all()).and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done.map_err(err)
}

/// A file removed, if it is there.
fn gone(path: &str) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{path}: {e}")),
        _ => Ok(()),
    }
}

/// The gate's word on the disk; not written when it is there already.
fn put_word(gated: bool) -> Result<(), String> {
    if word(RECORD) == Some(gated) {
        return Ok(());
    }
    put(Path::new(RECORD), if gated { "gated\n" } else { "open\n" }, 0o644)
}

/// The last step of a run: the gate's word, on the disk, or in memory while the disk does not take it.
fn keep(gated: bool) -> Result<(), String> {
    if !gated {
        disk::opened();
    }
    // An "off" in NetworkManager's file on the disk is the gate's while the word beside it is `gated`; beside any other it is a
    // person's own, which every start leaves alone. So not `open` before the gate's "off" is gone from there.
    let fits = gated || word(RECORD) != Some(true) || (!covered() && file_says(true));
    let _ = gone(LEFT);
    if fits && put_word(gated).is_ok() {
        return gone(RUN_RECORD);
    }
    put(Path::new(RUN_RECORD), if gated { "gated\n" } else { "open\n" }, 0o644)
}

/// Whether NetworkManager's file says `on` for its next start. Without the file, or the switch in it, networking is on.
fn file_says(on: bool) -> bool {
    let text = small(Path::new(NM_STATE)).unwrap_or_default();
    with_networking(&text, on) == text || (on && !text.contains("NetworkingEnabled"))
}

/// Networking switched in NetworkManager's state file (it reads the file at its start), the file's mode kept.
fn switch_in_file(on: bool) -> Result<(), String> {
    let path = Path::new(NM_STATE);
    let mode = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o644);
    put(path, with_networking(&small(path).unwrap_or_default(), on), mode)
}

/// NetworkManager's next start: its file says `on` already, or is written, or, where the disk does not take it, a copy in
/// memory says it ([`cover`]). Then the answer is why the disk did not take it.
fn tell(on: bool) -> Result<Option<String>, String> {
    if file_says(on) {
        return Ok(None);
    }
    let Err(why) = switch_in_file(on) else { return Ok(None) };
    match cover(on) {
        Ok(()) => Ok(Some(why)),
        Err(e) => Err(format!("{why}; in memory: {e}")),
    }
}

/// A copy of NetworkManager's folder in memory, whose state file says `on`, laid over the real one: NetworkManager starts
/// with it and writes into it. The whole folder, not the one file: on a read-only disk there may be no file yet to lay
/// one over.
fn cover(on: bool) -> Result<(), String> {
    let copy = Path::new(COPY);
    let text = with_networking(&small(Path::new(NM_STATE)).unwrap_or_default(), on);
    // (NetworkManager's folder holds its key: root's alone)
    std::fs::DirBuilder::new().mode(0o700).create(copy).map_err(|e| format!("{COPY}: {e}"))?;
    // what cannot be read here is no use to NetworkManager either
    for e in std::fs::read_dir(NM_DIR).into_iter().flatten().flatten() {
        let to = copy.join(e.file_name());
        let Ok(m) = std::fs::metadata(e.path()) else { continue };
        if m.is_file() && std::fs::copy(e.path(), &to).is_ok() {
            // the date of its key is part of the name NetworkManager gives a DHCP server
            let _ = m.modified().and_then(|date| std::fs::File::options().append(true).open(&to)?.set_modified(date));
        }
    }
    put(&copy.join("NetworkManager.state"), &text, 0o644)?;
    outside(&["mount", "--bind", COPY, NM_DIR])
}

/// Whether the copy lies over NetworkManager's folder.
fn covered() -> bool {
    let id = |p: &str| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    id(COPY).is_some_and(|copy| id(NM_DIR) == Some(copy))
}

/// The copy taken away again; also one that was never laid over the folder, when a run was cut off.
fn uncover() -> Result<(), String> {
    if covered() {
        // lazily: NetworkManager may be writing into it
        outside(&["umount", "--lazy", NM_DIR])?;
        bring_back();
    }
    match std::fs::remove_dir_all(COPY) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{COPY}: {e}")),
        _ => Ok(()),
    }
}

/// What NetworkManager saved while it worked on the copy (a switch of a person's own, its online check), for the disk, if that
/// takes it by now. Networking stays as the disk has it: whose that is the word beside it says.
fn bring_back() {
    for e in std::fs::read_dir(COPY).into_iter().flatten().flatten() {
        let to = Path::new(NM_DIR).join(e.file_name());
        let (Ok(m), Ok(mut saved)) = (e.metadata(), std::fs::read(e.path())) else { continue };
        if to == Path::new(NM_STATE) {
            saved = with_networking(&String::from_utf8_lossy(&saved), !file_says(false)).into_bytes();
        }
        if std::fs::read(&to).ok().as_ref() != Some(&saved) {
            let _ = put(&to, &saved, m.permissions().mode() & 0o777);
        }
    }
}

/// A mount made or taken away where NetworkManager sees it. The gate's units look at the mounts from a view of their own
/// (ProtectSystem= gives them one), and nothing outside sees what is mounted in there.
fn outside(args: &[&str]) -> Result<(), String> {
    entered("--mount=/proc/1/ns/mnt", args).map(drop)
}

/// A program run in one of the computer's own namespaces: what it says, or the first line of why not.
fn entered(namespace: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new("nsenter").arg(namespace).args(args).stdin(Stdio::null()).output();
    let out = out.map_err(|e| format!("nsenter: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let failed = || format!("{} failed", args.first().unwrap_or(&"nsenter"));
    Err(String::from_utf8_lossy(&out.stderr).lines().next().map_or_else(failed, str::to_string))
}

/// The interfaces NetworkManager had in hand switched off, and their addresses taken away. It leaves both as they are when it
/// stops, and started anew with networking off it does not touch them: the computer stays on the network (HEI-135). This is
/// what its own "off" does. `disk`: the system's disk, whose interfaces stay on. `start`: the interfaces that the start itself
/// switched on, which NetworkManager leaves to others.
fn take_addresses(disk: Option<&Disk>, start: Option<&BTreeSet<String>>) -> Result<(), String> {
    let none = || !std::fs::read_dir(NM_DEVICES).is_ok_and(|mut files| files.next().is_some()) && !Path::new(LEFT).exists();
    if start.is_none() && none() {
        return Ok(());
    }
    // (the boot unit has a network of its own, PrivateNetwork=)
    let ip = |args: &[&str]| entered("--net=/proc/1/ns/net", &[&["ip"], args].concat());
    let list = || ip(&["-o", "link", "show"]);
    // (one that went by itself has no address left)
    let there = |index: &str| list().map_or(true, |t| t.lines().any(|l| l.split(": ").next() == Some(index)));
    let mut failed = None;
    let text = list()?;
    let all = disk::links(&text);
    for line in text.lines() {
        // "3: lan0: <UP,...", and "4: lan0.7@lan0: <UP,..." for one that lies on another
        let Some((index, rest)) = line.split_once(": ") else { continue };
        let Some((_, flags)) = rest.split_once(": ") else { continue };
        if flags.starts_with("<LOOPBACK") || !(managed(index) || start.is_some_and(|s| s.contains(index))) {
            continue;
        }
        let dev = disk::device(index, &all);
        let steps: &[&[&str]] = match disk {
            Some(disk) if disk.own.contains(index) => continue,
            // (the disk's connection goes through it, by another one's address: the card below a VLAN)
            Some(disk) if disk.keep.contains_key(index) => &[&["address", "flush", "dev", &dev, "scope", "global"]],
            // (off first: IPv6 would take the next address a router offers)
            _ => &[&["link", "set", "dev", &dev, "down"], &["address", "flush", "dev", &dev]],
        };
        for args in steps {
            failed = ip(args).err().filter(|_| there(index)).or(failed);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Whether NetworkManager has an interface in hand, by its number, or had it when it stopped.
fn managed(index: &str) -> bool {
    small(&Path::new(NM_DEVICES).join(index)).is_some_and(|t| t.lines().any(|l| l.trim() == "managed=true"))
        || small(Path::new(LEFT)).is_some_and(|t| t.lines().any(|l| l == index))
}

/// Noted for the next run, should this one not come to its end: systemd starts NetworkManager all the same.
fn note_left() {
    let files = std::fs::read_dir(NM_DEVICES).into_iter().flatten().flatten();
    let now: String = files.filter_map(|e| e.file_name().into_string().ok()).filter(|i| managed(i)).map(|i| i + "\n").collect();
    if !now.is_empty() {
        let _ = put(Path::new(LEFT), &(small(Path::new(LEFT)).unwrap_or_default() + &now), 0o644);
    }
}

/// A program run for its exit status alone.
fn quiet(program: &str, args: &[&str]) -> bool {
    let mut c = Command::new(program);
    c.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// What [`switch`] says when NetworkManager was there and did it.
const NM: &str = "NetworkManager";
/// ... when it was not.
const NM_FILE: &str = "NetworkManager's state file";
/// ... and what [`anew`] says.
const NM_ANEW: &str = "NetworkManager, restarted";

/// Networking switched: NetworkManager is asked when it runs (it then writes its own state file, and says nothing when it
/// cannot), and its file is made to say the same for its next start. Says which of the two it was, and what [`tell`] says.
fn switch(on: bool, running: bool) -> (&'static str, Result<Option<String>, String>) {
    let asked = running && quiet("nmcli", &["networking", if on { "on" } else { "off" }]);
    // (a copy that cannot be taken away is what NetworkManager goes on reading, so it is told like the file)
    if let Err(e) = uncover() {
        complain(&e);
    }
    (if asked { NM } else { NM_FILE }, tell(on))
}

/// Why networking could not be switched for NetworkManager's next start; `disk`: the disk took nothing.
struct Fault {
    why: String,
    disk: bool,
}

/// Whether NetworkManager runs, or has to again because the gate has stopped it. Not known is no answer: systemd waits for a disk
/// that does not answer like everybody else.
fn nm_runs() -> Result<bool, String> {
    if Path::new(STOPPED).exists() {
        return Ok(true);
    }
    let out = Command::new("systemctl").args(["is-active", "NetworkManager.service"]).stdin(Stdio::null()).stderr(Stdio::null()).output();
    match out.as_ref().map_or("", |o| std::str::from_utf8(&o.stdout).unwrap_or_default().trim()) {
        "active" | "reloading" | "refreshing" | "activating" | "deactivating" => Ok(true),
        "inactive" | "failed" | "unknown" => Ok(false),
        _ => Err("systemd didn't say whether NetworkManager is running".into()),
    }
}

/// NetworkManager started, after the gate has stopped it.
fn start_nm() -> Result<(), String> {
    // (systemd refuses a sixth start within ten seconds: a few quick sign-ins and sign-outs are no fault of NetworkManager's)
    let _ = quiet("systemctl", &["reset-failed", "NetworkManager.service"]);
    if !quiet("systemctl", &["start", "NetworkManager.service"]) {
        return Err("couldn't start NetworkManager again: the system disk keeps its connection, but there's no other network".into());
    }
    gone(STOPPED)
}

/// Networking switched where the system's disk is on the network: NetworkManager stopped, its file told, NetworkManager started.
/// It leaves every address as it is when it stops. Started with networking off it does not touch them, and started with it on it
/// takes them over without a gap. `left`: whether it can have left addresses behind. All but the disk's are taken away in between,
/// and until networking is let on for the first time what the start itself switched on goes too, when every disk's connection is
/// known.
fn anew(on: bool, running: bool, left: bool, disk: &Disk) -> (&'static str, Result<Option<String>, Fault>) {
    let other = |why: String| (NM_FILE, Err(Fault { why, disk: false }));
    let stop = match running.then(nm_runs).transpose() {
        Ok(runs) => runs == Some(true),
        Err(e) => return other(e),
    };
    if stop {
        // (stays when that fails: systemd may do it later)
        let _ = put(Path::new(STOPPED), "", 0o644);
        if !quiet("systemctl", &["stop", "NetworkManager.service"]) {
            // (asked to switch networking off it would take the disk's address too)
            return other("couldn't stop NetworkManager".into());
        }
    }
    // (once only: what another program than NetworkManager has switched on again since is that one's, as on any computer)
    let taken = match disk::up().filter(|_| disk.unclear.is_empty() && !disk::was_open()) {
        _ if on => Ok(()),
        None if !left => Ok(()),
        start => {
            let done = take_addresses(Some(disk), start.as_ref());
            if done.is_ok() && start.is_some() {
                disk.first();
            }
            done
        }
    };
    // (what is on the disk only now: its server may not answer just then, and the other networks are to be off all the same)
    if let Err(e) = uncover() {
        complain(&e);
    }
    if !on {
        let _ = put_word(true);
    }
    let told = tell(on).map_err(|why| Fault { why, disk: true });
    if let Err(e) = taken {
        // (NetworkManager stays stopped until the next run, which finds by its files what it has to take away; started with
        // networking off it would let go of them)
        return other(format!("couldn't remove the addresses that NetworkManager left behind: {e}"));
    }
    // (neither the disk nor the memory says off: started, it would connect to every saved network. It stays stopped until a run can tell it,
    // or somebody signs in, who would be without a network if that it is stopped could not be noted)
    if !on && told.is_err() && Path::new(STOPPED).exists() {
        return (NM_FILE, told);
    }
    match if stop { start_nm() } else { Ok(()) } {
        // (off it is all the same; with somebody signed in there is no network, and the next run tries again)
        Err(e) if on => return other(e),
        Err(e) => {
            complain(&e);
            return (NM_FILE, told);
        }
        Ok(()) => {}
    }
    (if stop { NM_ANEW } else { NM_FILE }, told)
}

/// The system's disk is on the network: its connection limited to the disk alone and made to last, before anything is switched
/// off. What could not be done is said, and the connection is kept all the same: without its disk the computer stands still. `left`:
/// whether what NetworkManager has in hand goes now (at the first start its files can be those of the start-up image's one). The answer is
/// why the connection is not limited.
fn keep_disk(disk: &Disk, left: bool) -> Option<String> {
    let mut unclear = disk.unclear.clone();
    let on: Vec<&str> = disk.others.iter().filter(|(index, _)| !(left && managed(index))).map(|(_, name)| name.as_str()).collect();
    if !unclear.is_empty() && !on.is_empty() {
        let on = on.join(", ");
        let what = format!("{on}: on since startup and left on without a limit, because it may carry a disk that couldn't be followed");
        complain(&format!("{what}. Your computer can be reached over it while nobody is signed in"));
        unclear.push(what);
    } else if !on.is_empty() && disk::was_open() && !disk::alone_once() {
        // (nothing has switched them off since the start: the setting was on by then, or something was unclear)
        let what = format!("{}: on since startup and left on without a limit, because NetworkManager doesn't manage it", on.join(", "));
        complain(&format!("{what}. Your computer can be reached over it while nobody is signed in"));
        unclear.push(what);
    }
    for what in &disk.unclear {
        complain(&format!("the system may need a disk on the network whose connection isn't kept: {what}. If it does, turn on \"Connect before sign-in\"."));
    }
    // (first, for a run that takes this one up)
    about_disk(disk, false, &unclear);
    if disk.keep.is_empty() {
        return None;
    }
    let limited =
        disk::limit(disk).map_err(|e| format!("the system disk's connection stays on, but couldn't be limited to its server: {e}"));
    match &limited {
        Ok(()) => about_disk(disk, true, &unclear),
        Err(why) => complain(why),
    }
    if let Err(e) = disk.make_last() {
        complain(&format!("couldn't make the address of the system disk's connection permanent: {e}"));
    }
    limited.err()
}

/// Nobody is signed in, and the connection that is kept could not be limited: tried again. That it was not is said already.
fn limit_again() {
    let Some((true, mut about)) = disk_kept().filter(|(_, d)| matches!(d.get("limited"), Some(py::Val::Bool(false)))) else { return };
    let Some(disk) = disk::look().ok().flatten().filter(|d| !d.keep.is_empty()) else { return };
    // (each that was kept: one that nothing needs by now is on all the same)
    let has_limit = |name: &py::Val| disk.keep.values().chain(disk.above.values()).any(|n| name.as_str() == Some(n));
    let Some(py::Val::List(kept)) = about.get("kept") else { return };
    let all = kept.iter().all(has_limit);
    if disk::limit(&disk).is_ok() && all {
        about.set("limited", py::Val::Bool(true));
        write_about(about);
    }
}

fn about_disk(disk: &Disk, limited: bool, unclear: &[String]) {
    let keep: BTreeSet<&String> = disk.keep.values().collect();
    let mut d = py::Dict::new();
    d.set("kept", py::Val::List(keep.iter().map(|k| py::s(k)).collect()));
    d.set("limited", py::Val::Bool(limited));
    d.set("unclear", py::Val::List(unclear.iter().map(|u| py::s(u)).collect()));
    write_about(d);
}

fn write_about(d: py::Dict) {
    let _ = put(Path::new(ABOUT_DISK), &(py::dumps(&py::Val::Dict(d), None) + "\n"), 0o644);
}

/// What [`about_disk`] wrote: whether an interface is kept, and all of it.
fn disk_kept() -> Option<(bool, py::Dict)> {
    let py::Load::Ok(py::Val::Dict(d)) = py::load_file(Path::new(ABOUT_DISK)) else { return None };
    let Some(py::Val::List(kept)) = d.get("kept") else { return None };
    Some((!kept.is_empty(), d))
}

/// What a message says when it is the disk that keeps networking from being held off in the usual way.
const DISK: &str = "Make room on the disk, or find out why it's read-only.";

const NOT_HELD: &str = "Your computer couldn't be kept off the network while nobody was signed in, so it may have been connected.";

/// The gate shut. Says how, when that was the usual way; any other way is an error to tell, and told here. `left`: whether
/// NetworkManager can have left addresses behind when it stopped.
fn shut(running: bool, left: bool) -> Result<Option<&'static str>, String> {
    // what is noted is about this time; a run that takes up one that did not finish leaves what that one had to say
    let first = !unfinished();
    if first {
        let _ = gone(HELD);
    }
    let _ = put(Path::new(RUN_RECORD), "open?\n", 0o644);
    // looked at, and made safe, before anything is switched: it is this program's own disk
    let disk = match disk::look() {
        Ok(disk) => disk,
        // (nothing that could be the disk's is switched: only NetworkManager's next start is told, and the next run tries again)
        Err(why) => {
            let _ = put_word(true);
            let _ = tell(false);
            note("nowhere", &why, NOT_HELD);
            return Err(format!("couldn't keep networking off, because it isn't known which connection the system disk needs: {why}"));
        }
    };
    let open = match &disk {
        Some(disk) => keep_disk(disk, left),
        None => {
            let _ = gone(ABOUT_DISK);
            None
        }
    };
    let kept = disk.filter(|d| !d.keep.is_empty());
    let (how, told) = match &kept {
        Some(disk) => anew(false, running, left, disk),
        None => {
            // the disk's word before its file: a power cut between the two must not leave an "off" that looks like a person's own
            let _ = put_word(true);
            let (how, told) = switch(false, running);
            (how, told.map_err(|why| Fault { why, disk: true }))
        }
    };
    let usual = match told {
        Ok(None) => Some(how),
        Ok(Some(why)) => {
            complain(&format!("the disk can't be written to ({why}), so networking is only kept off in memory until someone signs in"));
            if first || !Path::new(HELD).exists() {
                note(
                    "memory",
                    &why,
                    &format!("Your computer was kept off the network until someone signed in, but only in memory. {DISK}"),
                );
            }
            None
        }
        Err(Fault { why, disk: true }) => {
            note("nowhere", &why, &format!("{NOT_HELD} {DISK}"));
            return Err(format!("couldn't keep networking off for NetworkManager's next start: {why}"));
        }
        Err(Fault { why, .. }) => {
            note("nowhere", &why, NOT_HELD);
            return Err(format!("couldn't keep networking off: {why}"));
        }
    };
    // (the computer can be reached over the connection that is kept: whoever signs in is told)
    if let Some(why) = open {
        note("nowhere", &why, NOT_HELD);
    }
    // (one that runs takes them away itself, unless a run before this one was cut off after NetworkManager had stopped)
    if kept.is_none() && left && (how != NM || !first) {
        take_addresses(None, None).map_err(|e| {
            note("nowhere", &e, NOT_HELD);
            format!("couldn't remove the addresses NetworkManager left behind: {e}")
        })?;
    }
    // (an interface that is kept no more)
    if kept.is_none() {
        disk::no_limit()?;
    }
    keep(true)?;
    Ok(usual)
}

/// Somebody is signed in: the table away, where there may be one.
fn free_disk() {
    if let Err(e) = disk::no_limit() {
        return complain(&format!("the system disk's connection is still limited to its server: {e}"));
    }
    if let Some((_, mut about)) = disk_kept().filter(|(_, d)| matches!(d.get("limited"), Some(py::Val::Bool(true)))) {
        about.set("limited", py::Val::Bool(false));
        write_about(about);
    }
}

/// The gate let go of. Says how.
fn let_go(running: bool) -> Result<&'static str, String> {
    let gated = record() == Some(true) || unfinished();
    let noted = disk_kept();
    // (not noted: a start that was cut off before it could)
    let kept = match &noted {
        Some((kept, _)) => *kept,
        None => gated && disk::look().map_or(true, |disk| disk.is_some_and(|d| !d.keep.is_empty())),
    };
    let _ = put(Path::new(RUN_RECORD), "gated?\n", 0o644);
    let (how, told) = if gated && kept {
        anew(true, running, false, &Disk::default())
    } else {
        let (how, told) = switch(true, running);
        (how, told.map_err(|why| Fault { why, disk: true }))
    };
    // last, when NetworkManager is there again; and whatever became of that: somebody is signed in
    free_disk();
    disk::opened();
    match told {
        Ok(None) => {}
        Ok(Some(why)) => say(&format!("the disk can't be written to ({why}), so NetworkManager works on a copy of its folder in memory")),
        // networking is on; it would only be off again if NetworkManager were started anew (and has been, where the gate did just that)
        Err(Fault { why, .. }) if how == NM => complain(&why),
        Err(Fault { why, .. }) => return Err(why),
    }
    keep(false)?;
    Ok(how)
}

/// Nothing to switch. What the disk did not take the last time is tried again, as it may have room by now; that it did not was
/// said then.
fn retry(gated: bool) -> Result<(), String> {
    if gated {
        limit_again();
    } else {
        free_disk();
    }
    if Path::new(STOPPED).exists() {
        start_nm()?;
    }
    if !gated && (covered() || word(RECORD) == Some(true)) {
        // NetworkManager's folder on the disk lies under the copy, so the gate's word tries the disk (`gated`, for the "off"
        // there)
        if covered() && put(Path::new(RECORD), "gated\n", 0o644).is_err() {
            return Ok(());
        }
        if uncover().is_ok() {
            let _ = tell(true);
        }
    }
    keep(gated)
}

/// How networking is held off, when that is not the usual way: kept for `get` and for the notice at the next sign-in.
fn note(held: &str, why: &str, message: &str) {
    // (with its fractions: a computer without a clock starts at the same second again and again, and each time is a new one)
    let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
    let message = format!("{message} ({why})");
    let mut d = py::Dict::new();
    d.set("time", py::Val::Float(time));
    for (key, value) in [("in", held), ("why", why), ("message", &message)] {
        d.set(key, py::s(value));
    }
    let _ = put(Path::new(HELD), &(py::dumps(&py::Val::Dict(d), None) + "\n"), 0o644);
}

fn say(text: &str) {
    eprintln!("{ME}: {text}");
}

/// What went wrong, said with the priority of an error when the journal listens (systemd takes the `<3>` off; a terminal would
/// show it).
fn complain(text: &str) {
    let here = std::io::stderr().as_fd().try_clone_to_owned().and_then(|f| std::fs::File::from(f).metadata());
    let here = here.ok().map(|m| format!("{}:{}", m.dev(), m.ino()));
    let journal = here.is_some() && std::env::var("JOURNAL_STREAM").ok() == here;
    eprintln!("{}{ME}: {text}", if journal { "<3>" } else { "" });
}

/// `again`: the gate has run before since the computer started, so this is the way back from rescue mode, say, or a soft reboot,
/// which leaves the addresses there just the same. Otherwise nothing has an address yet, unless it is the start itself that
/// needs the network for its disk.
fn boot(again: bool) -> i32 {
    // (/run outlives a restart of the programs alone, systemctl soft-reboot: what is noted there was the last time)
    let _ = gone(HELD);
    disk::note(again);
    let done = if !setting().0 {
        if again {
            note_left();
        }
        shut(false, again).map(|usual| usual.map_or("", |_| "nothing connects until someone signs in"))
    } else if word(RECORD) == Some(true) {
        // the gate held networking off when the computer was switched off, and the setting is on now
        let_go(false).map(|_| "the setting is on again, so networking is back on")
    } else {
        keep(false).map(|()| "")
    };
    match done {
        Ok("") => 0,
        Ok(what) => {
            say(what);
            0
        }
        Err(e) => {
            complain(&e);
            1
        }
    }
}

/// `tell`: say what was switched.
fn sync(tell: bool) -> i32 {
    let mut code = 0;
    // someone may sign in or out while this runs: looked at again afterwards, some times at most
    for _ in 0..10 {
        let (before, _) = setting();
        let signed = match signed_in(Path::new(SESSIONS)) {
            Ok(s) => s,
            Err(e) => {
                complain(&format!("{e}. Nothing was changed"));
                return 1;
            }
        };
        let (act, gated) = decide(before, signed, record());
        // held off, by the gate's word, and NetworkManager's file says that it is not: the power went between the two, and the
        // next start was cut off before it could do anything (the gate's own word in memory that it is not finished: a run that
        // let go of it did not come to its end)
        if act.is_none() && gated && !unfinished() && !file_says(false) {
            let why = "NetworkManager's state file said that networking is on";
            complain(&format!("networking wasn't kept off: {why}"));
            note("nowhere", why, NOT_HELD);
            let _ = put(Path::new(RUN_RECORD), "open?\n", 0o644);
        }
        // whatever a run that did not finish has left: switched again, the way that is right now
        let act = if unfinished() { Some(!gated) } else { act };
        let done = match act {
            Some(true) => let_go(true).map(|how| {
                if tell {
                    say(&format!("someone signed in: networking is on ({how})"));
                }
            }),
            Some(false) => shut(true, true).map(|usual| {
                if let Some(how) = usual.filter(|_| tell) {
                    say(&format!("nobody is signed in: networking is off until someone signs in ({how})"));
                }
            }),
            None => retry(gated),
        };
        code = match done {
            Ok(()) => 0,
            Err(e) => {
                complain(&e);
                1
            }
        };
        if signed_in(Path::new(SESSIONS)).ok() == Some(signed) {
            break;
        }
    }
    code
}

/// Power-off, once NetworkManager has stopped. A computer switched off out of a session leaves a disk that says on and open;
/// marked now, its next start finds everything as it wants it and writes nothing.
fn shutdown() -> i32 {
    if !setting().0 {
        let file = || if file_says(false) { Ok(()) } else { switch_in_file(false) };
        if let Err(e) = uncover().and_then(|()| put_word(true)).and_then(|()| file()) {
            say(&format!("the next start isn't marked yet: {e}"));
        }
    }
    0
}

fn set(value: &str) -> i32 {
    let Some(yes) = answer(value) else {
        say("set takes yes or no");
        return 2;
    };
    let setting = Path::new(SETTING);
    let there = small(setting).as_deref().and_then(answer) == Some(yes);
    let saved = if there { Ok(()) } else { put(setting, if yes { "yes\n" } else { "no\n" }, 0o644) };
    if let (false, Err(e)) = (yes, &saved) {
        complain(&format!("couldn't save the setting, so nothing was changed: {e}"));
        return 1;
    }
    match if yes { Ok(None) } else { disk::look() } {
        Ok(disk) => {
            for what in disk.iter().flat_map(|d| &d.unclear) {
                say(&format!("the next time you log out, your computer may lose a disk that the system needs: {what}. To prevent that, turn on \"Connect before sign-in\" again."));
            }
        }
        Err(why) => say(&format!("right now, networking can't be kept off when you log out: {why}")),
    }
    // the watch on the session records, should it not run yet (the package arrived since the last start)
    quiet("systemctl", &["start", "heimdall-net-gate.path"]);
    if !yes {
        // (who asked for this is shown what is said here, and that is for what goes wrong)
        return sync(false);
    }
    // yes always switches networking on at once, whoever switched it off: nobody is left without a network by this switch
    let done = let_go(true).and_then(|how| match saved {
        Ok(()) => gone(HELD).map(|()| how),
        Err(e) => Err(format!(
            "networking is on ({how}), but the setting couldn't be saved, so networking turns off again when nobody is signed in: {e}"
        )),
    });
    match done {
        Ok(how) => {
            say(&format!("networks can connect before you sign in. Networking is on ({how})"));
            0
        }
        Err(e) => {
            complain(&e);
            1
        }
    }
}

fn get() -> i32 {
    let (before, source) = setting();
    let gated = record();
    // booleans, one of three words, and how networking is held off, or was the last time: written by hand (the daemon's
    // crate has no JSON writer for this)
    let tri = |v: Option<bool>| v.map_or("null".to_string(), |b| b.to_string());
    let held = match py::load_file(Path::new(HELD)) {
        py::Load::Ok(py::Val::Dict(d)) => {
            let part = |key: &str| py::dumps(d.get(key).unwrap_or(&py::Val::None), None);
            format!("{{\"in\":{},\"why\":{}}}", part("in"), part("why"))
        }
        _ if gated == Some(true) => "{\"in\":\"disk\",\"why\":null}".to_string(),
        _ => "null".to_string(),
    };
    let disk = disk_kept().map_or("null".to_string(), |(_, about)| py::dumps(&py::Val::Dict(about), None));
    println!(
        "{{\"connect_before_signin\":{before},\"source\":\"{}\",\"signed_in\":{},\"gated\":{},\"held\":{held},\"disk\":{disk}}}",
        source.word(),
        tri(signed_in(Path::new(SESSIONS)).ok()),
        tri(gated)
    );
    0
}

fn usage() -> i32 {
    eprintln!("usage: {ME} boot | sync | shutdown | set yes|no | get");
    2
}

/// One run at a time (`set` can meet the `sync` of a sign-in), and what it writes is there for every account to read, whatever
/// the umask of who started it.
fn alone(run: impl FnOnce() -> i32) -> i32 {
    unsafe { libc::umask(0o022) };
    let open = || std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(LOCK);
    let lock = std::fs::create_dir_all(RUN).and_then(|()| open());
    // (held until this returns; without /run there is nothing in memory that two runs could mix up)
    let _held = lock.map(|f| rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive).map(|()| f));
    run()
}

pub fn main(args: &[String]) -> i32 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let root = unsafe { libc::geteuid() } == 0;
    match words.as_slice() {
        ["get"] => get(),
        ["boot"] | ["sync"] | ["shutdown"] | ["set", _] if !root => {
            say("this turns your computer's networking on or off, so it needs an administrator (use sudo)");
            1
        }
        ["boot"] => {
            let again = Path::new(RUN).exists();
            alone(|| boot(again))
        }
        ["sync"] => alone(|| sync(true)),
        ["shutdown"] => alone(shutdown),
        ["set", value] => alone(|| set(value)),
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_yes_or_no_on_the_first_line() {
        for (text, want) in [
            ("yes\n", Some(true)),
            ("no\n", Some(false)),
            ("  No  \n", Some(false)),
            ("YES", Some(true)),
            ("no\nyes\n", Some(false)),
            ("", None),
            ("\nno\n", None),
            ("true\n", None),
            ("0\n", None),
            ("no way\n", None),
        ] {
            assert_eq!(answer(text), want, "{text:?}");
        }
    }

    #[test]
    fn a_person_is_a_user_session_that_is_not_closing() {
        for (record, want) in [
            ("ACTIVE=1\nSTATE=active\nCLASS=user\nSERVICE=greetd\n", true),
            ("STATE=online\nCLASS=user\n", true),
            ("STATE=opening\nCLASS=user\n", true),
            ("STATE=active\nCLASS=user-early\n", true),
            ("STATE=active\nCLASS=user-light\n", true),
            ("STATE=closing\nCLASS=user\n", false),
            ("STATE=active\nCLASS=greeter\n", false),
            ("STATE=active\nCLASS=manager\n", false),
            ("STATE=active\nCLASS=manager-early\n", false),
            ("STATE=active\nCLASS=lock-screen\n", false),
            ("STATE=active\nCLASS=background\n", false),
            ("STATE=active\nCLASS=users\n", false),
            ("STATE=active\nXCLASS=user\n", false),
            ("STATE=active\n", false),
            ("", false),
        ] {
            assert_eq!(person(record), want, "{record:?}");
        }
    }

    #[test]
    fn networking_is_switched_in_the_state_file_and_nothing_else_is() {
        for (before, on, after) in [
            // NetworkManager's own file
            (
                "[main]\nNetworkingEnabled=true\nWirelessEnabled=true\nWWANEnabled=true\n",
                false,
                "[main]\nNetworkingEnabled=false\nWirelessEnabled=true\nWWANEnabled=true\n",
            ),
            ("[main]\nNetworkingEnabled=false\nWirelessEnabled=false\n", true, "[main]\nNetworkingEnabled=true\nWirelessEnabled=false\n"),
            // the key missing, no file at all, another section first and last
            ("[main]\nWirelessEnabled=true\n", false, "[main]\nWirelessEnabled=true\nNetworkingEnabled=false\n"),
            ("", false, "[main]\nNetworkingEnabled=false\n"),
            ("[other]\nNetworkingEnabled=true\n", false, "[main]\nNetworkingEnabled=false\n[other]\nNetworkingEnabled=true\n"),
            (
                "[main]\nWirelessEnabled=true\n[other]\nx=1\n",
                false,
                "[main]\nWirelessEnabled=true\nNetworkingEnabled=false\n[other]\nx=1\n",
            ),
            // spaces, and the key written twice
            ("[main]\nNetworkingEnabled = true\nNetworkingEnabled=true\n", false, "[main]\nNetworkingEnabled=false\n"),
            // a line cut off, one before the first section, a section cut off: NetworkManager would read nothing of the file
            ("[main]\nNetworkingEnabled=true\nWirelessEn", false, "[main]\nNetworkingEnabled=false\n"),
            (
                "NetworkingEnabled=true\n# mine\n[main]\nWirelessEnabled=false\n[oth",
                false,
                "# mine\n[main]\nWirelessEnabled=false\nNetworkingEnabled=false\n",
            ),
            // a key that only starts the same is another key
            ("[main]\nNetworkingEnabledX=true\n", false, "[main]\nNetworkingEnabledX=true\nNetworkingEnabled=false\n"),
        ] {
            assert_eq!(with_networking(before, on), after, "{before:?} -> {on}");
        }
    }

    #[test]
    fn the_gate_acts_on_a_change_only() {
        // (connect before sign-in, signed in, the word) -> (networking, the word afterwards)
        for (before, signed, gated, want) in [
            // the setting on: never a switch, the word says open
            (true, false, Some(false), (None, false)),
            (true, true, Some(false), (None, false)),
            (true, false, None, (None, false)),
            (true, true, None, (None, false)),
            // ... except to let go of what the gate itself holds off (the setting was switched on by hand in the file)
            (true, false, Some(true), (Some(true), false)),
            (true, true, Some(true), (Some(true), false)),
            // the setting off: off when the last one signs out, on when the first one signs in
            (false, false, Some(false), (Some(false), true)),
            (false, true, Some(true), (Some(true), false)),
            // nothing changed: nothing is switched, so networking switched off by hand in a session stays off
            (false, true, Some(false), (None, false)),
            (false, false, Some(true), (None, true)),
            // no word yet: as the setting says
            (false, false, None, (Some(false), true)),
            (false, true, None, (Some(true), false)),
        ] {
            assert_eq!(decide(before, signed, gated), want, "{before} {signed} {gated:?}");
        }
    }
}
