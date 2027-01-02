//! `heimdall-wifi-notify`: shows Heimdall's verdict on the Wi-Fi network just joined
//! (/run/heimdall-wifi/last.json, written by heimdall-wifi-check) and the Wi-Fi guard's events (/run/heimdall-wifi-guard/
//! last.json, and hidden.json: a hidden network saved, once per profile) as desktop notifications. Unsafe and needs-care
//! networks always get one; a safe network only the first time it is checked. Started by the user's heimdall-wifi-notify.path
//! when one of these files changes, and once when a graphical session starts, for what came before the sign-in: then also that
//! the disk took nothing while networking was to be held off (heimdall-net-gate, HEI-134). Arguments are ignored, but for the
//! unit's `--retry SECONDS`. A notice is noted as shown only when notify-send says so: one that could not be shown is tried
//! again for so long, and then at the next run (HEI-110). The notice of an untrusted network that needs care or is not safe has
//! a "Trust this network" button (HEI-16, below).

use super::guard::{is_uuid, lock_holds, pending};
use super::py::{self, Dict, Load, PyErr, PyResult, Val};
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const PUB: &str = "/run/heimdall-wifi/last.json";
const GUARD: &str = "/run/heimdall-wifi-guard/last.json";
/// The guard's notice that a hidden network is saved (HEI-29), shown once per profile.
const HIDDEN: &str = "/run/heimdall-wifi-guard/hidden.json";
/// How networking was held off before a sign-in, there only when that was not the usual way (docs/NET_GATE.md).
const GATE: &str = "/run/heimdall-net-gate/held.json";

/// The times of the last verdict and the last guard's event that were about a network the computer had left before they could
/// be shown: they are not shown any more, on the next network neither.
const LEFT: &str = "left";
const GUARD_LEFT: &str = "guard left";

/// `os.path.expanduser("~")` without the trailing slashes: $HOME, else the account's home folder; None when neither is
/// known (Python then keeps "~/.local/state" as it is).
fn home() -> Option<Vec<u8>> {
    let h = match std::env::var_os("HOME") {
        Some(h) => h.into_vec(),
        None => {
            let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
            let mut buf = vec![0 as libc::c_char; 16384];
            let mut res: *mut libc::passwd = std::ptr::null_mut();
            let rc = unsafe { libc::getpwuid_r(libc::getuid(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut res) };
            if rc != 0 || res.is_null() || pw.pw_dir.is_null() {
                return None;
            }
            unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) }.to_bytes().to_vec()
        }
    };
    let mut h = h;
    while h.last() == Some(&b'/') {
        h.pop();
    }
    Some(h)
}

/// `os.path.join(a, b)` for a relative b.
fn join(a: &[u8], b: &str) -> Vec<u8> {
    let mut out = a.to_vec();
    if !out.is_empty() && out.last() != Some(&b'/') {
        out.push(b'/');
    }
    out.extend_from_slice(b.as_bytes());
    out
}

/// Where the notifications already shown are remembered: $XDG_STATE_HOME/heimdall/wifi-notified.json, else
/// ~/.local/state/heimdall/wifi-notified.json.
pub fn seen_path() -> PathBuf {
    let base = match std::env::var_os("XDG_STATE_HOME") {
        Some(x) if !x.is_empty() => x.into_vec(),
        _ => match home() {
            Some(h) => {
                let mut v = h;
                v.extend_from_slice(b"/.local/state");
                if v.is_empty() {
                    b"/".to_vec()
                } else {
                    v
                }
            }
            None => b"~/.local/state".to_vec(),
        },
    };
    PathBuf::from(OsString::from_vec(join(&join(&base, "heimdall"), "wifi-notified.json")))
}

/// Where they are remembered while the home folder's disk takes nothing: in memory, in the user's runtime folder. Otherwise the
/// first notice would be shown again and again, and never the next one.
fn seen_in_memory() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()).map(|d| Path::new(&d).join("heimdall-wifi-notified.json"))
}

/// `json.load` of a file the program expects a dict in: None where Python's `except (OSError, ValueError)` (or, since
/// 2026-11-11, the check that it is a dict) gives up.
fn read_dict(p: &Path) -> PyResult<Option<Dict>> {
    match py::load_file(p) {
        Load::Ok(Val::Dict(d)) => Ok(Some(d)),
        Load::Recursion => Err(PyErr::new("RecursionError", "maximum recursion depth exceeded")),
        _ => Ok(None),
    }
}

/// How long a notification may take to show: right after a sign-in it waits for the panel to start (D-Bus gives that 25
/// seconds).
const SHOW_WITHIN: Duration = Duration::from_secs(30);

/// Shows a notification; an error when it was not shown (no notification service, notify-send missing or stuck).
fn notify_send(args: &[String]) -> PyResult<()> {
    let mut argv = py::argv(&["notify-send", "-a", "Heimdall"]);
    argv.extend_from_slice(args);
    let done = py::run(&py::Run { argv: &argv, env: None, input: None, capture: false, timeout: Some(SHOW_WITHIN) })?;
    if done.code != 0 {
        return Err(PyErr::new("RuntimeError", format!("notify-send could not show it (exit {})", done.code)));
    }
    Ok(())
}

/// Whether the computer is on no Wi-Fi network and joining none: the guard keeps none, and NetworkManager has a Wi-Fi device
/// and none connected (either alone could be wrong, and a true warning must not be lost). A verdict can be hours old when a
/// session starts, and "disconnect" is no true word about a network the computer has left.
fn off_wifi() -> bool {
    let Some(st) = read_dict(Path::new(GUARD_STATE)).ok().flatten() else { return false };
    if st.get("wifi").is_none_or(Val::truthy) || !pending(&st).is_empty() {
        return false;
    }
    let argv = py::argv(&["nmcli", "-t", "-f", "TYPE,STATE", "device"]);
    let Ok(out) = py::capture(&argv, Some(Duration::from_secs(10))) else { return false };
    let mut wifi = py::splitlines(&out.stdout).into_iter().filter_map(|l| l.strip_prefix("wifi:")).peekable();
    out.code == 0 && wifi.peek().is_some() && wifi.all(|state| !state.starts_with("connect"))
}

/// The name shown: printable characters only, at most `n`, or `fallback`.
fn name(v: &Val, n: usize, fallback: &str) -> String {
    let s = py::printable_prefix(&py::str_of(v), n);
    if s.is_empty() {
        fallback.to_string()
    } else {
        s
    }
}

/// The Wi-Fi guard's events: the VPN came on, or the Wi-Fi was dropped because the VPN could not protect it; on a wired network,
/// that it uses a hardware address of its own from the next connection on. Whether there is something to note, as for the two
/// below.
fn guard(seen: &mut Dict) -> PyResult<bool> {
    let Some(g) = read_dict(Path::new(GUARD))? else { return Ok(false) };
    let time = g.get("time").cloned().unwrap_or(Val::None);
    if py::eq(seen.get("guard").unwrap_or(&Val::None), &time) || seen.get(GUARD_LEFT).is_some_and(|t| py::eq(t, &time)) {
        return Ok(false);
    }
    let ssid = name(g.get("ssid").unwrap_or(&py::s("")), 64, "Wi-Fi");
    let msg = py::prefix(&py::str_of(g.get("message").unwrap_or(&py::s(""))), 300);
    let ev = g.get("event").cloned().unwrap_or(Val::None);
    let is = |w: &str| py::eq(&ev, &py::s(w));
    if (is("vpn-up") || is("no-vpn") || is("router-changed")) && off_wifi() {
        seen.set(GUARD_LEFT, time);
        return Ok(true);
    }
    if is("dropped") {
        notify_send(&py::argv(&[
            "-u",
            "critical",
            "-i",
            "network-wireless-disconnected",
            "--",
            &format!("Disconnected from {ssid}"),
            &msg,
        ]))?;
    } else if is("vpn-up") || is("no-vpn") || is("router-changed") {
        notify_send(&py::argv(&["-u", "normal", "-i", "network-vpn", "--", &format!("Wi-Fi: {ssid}"), &msg]))?;
    } else if is("same-phone") {
        notify_send(&py::argv(&["-u", "normal", "-i", "phone", "--", &format!("Wi-Fi: {ssid}"), &msg]))?;
    } else if is("wired") {
        notify_send(&py::argv(&["-u", "normal", "-i", "network-wired", "--", &format!("Wired: {ssid}"), &msg]))?;
    }
    seen.set("guard", time);
    Ok(true)
}

/// The guard's notice that a hidden network is saved (HEI-29): the guard writes it each time such a profile comes up, and it is
/// shown once for each profile (remembered in the seen file by a digest of the profile's UUID, not the network's name).
fn hidden(seen: &mut Dict) -> PyResult<bool> {
    let Some(h) = read_dict(Path::new(HIDDEN))? else { return Ok(false) };
    let uuid = py::str_of(h.get("uuid").unwrap_or(&py::s("")));
    let key = format!("hidden {}", crate::cli::wifitools::sha16(&uuid));
    if uuid.is_empty() || seen.get(&key).is_some_and(Val::truthy) {
        return Ok(false);
    }
    let ssid = name(h.get("ssid").unwrap_or(&py::s("")), 64, "Wi-Fi");
    let msg = py::prefix(&py::str_of(h.get("message").unwrap_or(&py::s(""))), 300);
    notify_send(&py::argv(&["-u", "normal", "-i", "network-wireless", "--", &format!("Hidden network saved: {ssid}"), &msg]))?;
    seen.set(&key, Val::Bool(true));
    Ok(true)
}

/// The gate kept networking off before the sign-in without the disk, or could not (HEI-134): said once for each time.
fn gate(seen: &mut Dict) -> PyResult<bool> {
    let Some(h) = read_dict(Path::new(GATE))? else { return Ok(false) };
    let time = h.get("time").cloned().unwrap_or(Val::None);
    if py::eq(seen.get("gate").unwrap_or(&Val::None), &time) {
        return Ok(false);
    }
    let (urgency, title) = if h.get("in").is_some_and(|v| py::eq(v, &py::s("memory"))) {
        ("normal", "Couldn't write to the disk before sign-in")
    } else {
        ("critical", "Networks could connect before sign-in")
    };
    let msg = py::prefix(&py::str_of(h.get("message").unwrap_or(&py::s(""))), 300);
    notify_send(&py::argv(&["-u", urgency, "-i", "dialog-warning", "--", title, &msg]))?;
    seen.set("gate", time);
    Ok(true)
}

/// What has been shown: in memory while the disk does not take it, else on the disk.
fn read_seen(path: &Path) -> PyResult<Dict> {
    let kept = seen_in_memory().map(|p| read_dict(&p)).transpose()?.flatten();
    Ok(match kept {
        Some(seen) => seen,
        None => read_dict(path)?.unwrap_or_default(),
    })
}

fn write_seen(path: &Path, seen: &Dict) -> PyResult<()> {
    let text = py::dumps(&Val::Dict(seen.clone()), None);
    let dir = Path::new(std::ffi::OsStr::from_bytes(py::dirname_bytes(path.as_os_str().as_bytes())));
    // beside its place, then there: a full disk would leave an empty file of the one that is there
    let new = path.with_extension("new");
    let on_disk = py::makedirs(dir).and_then(|()| py::write_text(&new, &text)).and_then(|()| py::replace(&new, path));
    if on_disk.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    match seen_in_memory() {
        Some(memory) if on_disk.is_err() => py::write_text(&memory, &text).or(on_disk),
        Some(memory) => {
            let _ = std::fs::remove_file(memory);
            Ok(())
        }
        None => on_disk,
    }
}

/// A verdict as its notification shows it: its key in the seen file (the network's name as shown, hashed), the verdict, and
/// notify-send's arguments (None: nothing to show, as for a safe or protected network shown before).
struct Notice {
    key: String,
    verdict: Val,
    args: Option<Vec<String>>,
}

fn notice(r: &Dict, seen: &Dict) -> PyResult<Notice> {
    let ssid = name(r.get("ssid").unwrap_or(&py::s("")), 64, "this network");
    let key = crate::cli::wifitools::sha16(&ssid);
    let verdict = r.get("verdict").cloned().unwrap_or(Val::None);
    let reasons: Vec<String> = r.get("reasons").cloned().unwrap_or(Val::List(Vec::new())).iter()?.iter().map(py::str_of).collect();
    let reasons = reasons[..reasons.len().min(3)].iter().map(|r| crate::explain::sentence(r)).collect::<Vec<_>>().join(" ");
    let is = |w: &str| py::eq(&verdict, &py::s(w));
    // "--" in each: the network's name is chosen by whoever runs the access point; it must never be read as an option
    let args = if is("unsafe") {
        Some(py::argv(&[
            "-u",
            "critical",
            "-i",
            "network-wireless-disconnected",
            "--",
            &format!("Wi-Fi isn't safe: {ssid}"),
            &format!("{reasons}\nDisconnect, or turn on a VPN before you do anything else."),
        ]))
    } else if is("caution") {
        Some(py::argv(&[
            "-u",
            "normal",
            "-i",
            "network-wireless",
            "--",
            &format!("Be careful on {ssid}"),
            &format!("{reasons}\nIt's a good idea to use a VPN here."),
        ]))
    } else if is("safe") && !seen.get(&key).is_some_and(Val::truthy) {
        Some(py::argv(&[
            "-u",
            "low",
            "-i",
            "network-wireless",
            "--",
            &format!("Wi-Fi checked: {ssid}"),
            "No problems were found with this network.",
        ]))
    } else if is("protected") && !seen.get(&key).is_some_and(Val::truthy) {
        // other devices can see this computer, and the protections in force cover it: said once, quietly, with what is still visible
        let body = py::printable_prefix(&py::str_of(r.get("exposure").unwrap_or(&py::s(""))), 400);
        let body = if body.is_empty() { "Other devices can see your computer here, but its protections are on." } else { &body };
        Some(py::argv(&["-u", "low", "-i", "network-wireless", "--", &format!("Wi-Fi protected: {ssid}"), body]))
    } else {
        None
    };
    Ok(Notice { key, verdict, args })
}

/// The check's verdict on the network joined.
fn verdict(seen: &mut Dict) -> PyResult<bool> {
    let Some(r) = read_dict(Path::new(PUB))? else { return Ok(false) };
    let time = r.get("time").cloned().unwrap_or(Val::None);
    if py::eq(seen.get("last").unwrap_or(&Val::None), &time) || seen.get(LEFT).is_some_and(|t| py::eq(t, &time)) {
        return Ok(false); // already shown, or about a network the computer had left by then
    }
    if off_wifi() {
        seen.set(LEFT, time);
        return Ok(true);
    }
    let n = notice(&r, seen)?;
    if let Some(a) = &n.args {
        // with the button, the notification is shown by the button's side (it waits for the answer); without it, here
        if !trust_uuid(&n.verdict).is_some_and(|u| start_trust_ask(&u, &time)) {
            notify_send(a)?;
        }
    }
    seen.set(&n.key, n.verdict);
    seen.set("last", time);
    Ok(true)
}

/// Shows what is new, one after the other, and notes each as soon as it is shown; one that fails keeps none of the others
/// back. The path unit does not see a file that changes while this runs (a notice can wait for the panel to start), so it
/// goes round again until the files are as they were at the start of a round. Where nothing can show a notice yet, it tries
/// again for `retry`, after 5 seconds and then less often. (Not systemd's Restart=: its start limit would also switch off the
/// path unit, for the rest of the session, and a notice that was shown but could not be noted would come again and again.)
fn notify(retry: Duration) -> PyResult<()> {
    let path = seen_path();
    let until = Instant::now() + retry;
    let mut nap = Duration::from_secs(5);
    let files = || [GATE, GUARD, HIDDEN, PUB].map(|p| std::fs::read(p).ok());
    let mut now = files();
    loop {
        let mut failed = None;
        for show in [gate, guard, hidden, verdict] {
            let mut seen = read_seen(&path)?;
            match show(&mut seen) {
                Ok(true) => write_seen(&path, &seen)?,
                Ok(false) => {}
                Err(e) => failed = failed.or(Some(e)),
            }
        }
        let then = std::mem::replace(&mut now, files());
        if then != now {
            continue;
        }
        if failed.is_none() || Instant::now() + nap > until {
            return failed.map_or(Ok(()), Err);
        }
        std::thread::sleep(nap);
        nap = (nap * 2).min(Duration::from_secs(30));
    }
}

// ---- "Trust this network" (HEI-16)
//
// On a notice that a network needs care or is not safe, a button trusts it: `pkexec /usr/bin/heimdall-wifi-guard trust --uuid
// UUID` (the administrator's password; the guard trusts it only while it is the network connected now, and only a network with
// a password). notify-send waits until a notification with a button is answered or closed, and this program is a oneshot unit
// started by a path unit: it must end at once, and everything left in its unit is stopped when it ends (a process in a
// session of its own, setsid, too). So the notification with the button is shown by a unit of its own (systemd-run --user),
// which waits for the answer.

/// The guard's state: the Wi-Fi connection it brought up (`wifi`, its UUID) and its level. Any account may read it; the
/// check's current.json, which also names the UUID, is heimdall's alone (/var/lib/heimdall).
const GUARD_STATE: &str = "/run/heimdall-wifi-guard/state.json";
/// This program as the button's side starts it.
const ME: &str = "/usr/bin/heimdall-wifi-notify";
/// The guard, by its full path (pkexec is never left to look it up).
const GUARD_BIN: &str = "/usr/bin/heimdall-wifi-guard";
/// The button's side: `heimdall-wifi-notify trust-ask UUID STAMP` (started by the notifier, never by hand).
const TRUST_ASK: &str = "trust-ask";
/// How long the button waits for an answer: later than that, the computer has most likely left the network.
const ASK_FOR: Duration = Duration::from_secs(3600);

/// What ties the button's side to the verdict the notifier saw: a digest of the verdict's time (hex, safe on a command line).
fn stamp(time: &Val) -> String {
    crate::cli::wifitools::sha16(&py::dumps(time, None))
}

/// The Wi-Fi connection a "Trust this network" button would trust, for a verdict that needs care or is not safe: the guard's
/// connection, when the guard treats it as untrusted, its UUID is one as NetworkManager writes it (it goes on a command line)
/// and its profile has a lock that can be trusted (WPA2/WPA3-Personal; the guard refuses the rest). None: no button. Nothing
/// here stops the notification itself.
fn trust_uuid(verdict: &Val) -> Option<String> {
    if !(py::eq(verdict, &py::s("unsafe")) || py::eq(verdict, &py::s("caution"))) {
        return None;
    }
    let st = read_dict(Path::new(GUARD_STATE)).ok().flatten()?;
    let (Some(Val::Str(uuid)), Some(Val::Str(level))) = (st.get("wifi"), st.get("level")) else { return None };
    if !is_uuid(uuid) || level != "untrusted" {
        return None;
    }
    let argv = py::argv(&["nmcli", "-g", "802-11-wireless-security.key-mgmt", "connection", "show", "uuid", uuid]);
    let key = py::capture(&argv, Some(Duration::from_secs(10))).ok()?;
    (key.code == 0 && lock_holds(None, py::strip(&key.stdout))).then(|| uuid.clone())
}

/// Starts the button's side in a unit of its own, which ends with the graphical session. Only the UUID (checked) and the stamp
/// go on its command line, never the network's name: systemd expands `$NAME` there. systemd-run returns once the button's side
/// says its notification is on the screen (`ready`). False when it could not be started (no user manager, no systemd-run) or
/// could not show it: the notification is then shown without the button.
fn start_trust_ask(uuid: &str, time: &Val) -> bool {
    let st = stamp(time);
    let unit = format!("--unit=heimdall-wifi-trust-{st}");
    let within = format!("--property=TimeoutStartSec={}", SHOW_WITHIN.as_secs());
    let mut argv = py::argv(&["systemd-run", "--user", "--quiet", "--collect", "--service-type=notify", &within]);
    argv.extend(py::argv(&["--property=PartOf=graphical-session.target", &unit, "--", ME, TRUST_ASK, uuid, &st]));
    // systemd's own limit first: its unit is then gone, and nothing is shown twice
    let limit = SHOW_WITHIN + Duration::from_secs(10);
    py::run(&py::Run { argv: &argv, env: None, input: None, capture: true, timeout: Some(limit) }).is_ok_and(|d| d.code == 0)
}

/// Tells the unit's manager (`Type=notify`) that the notification is on the screen, or that none is needed.
fn ready() {
    if let Some(socket) = std::env::var_os("NOTIFY_SOCKET") {
        crate::watchdog::tell(&socket, "READY=1", std::time::Duration::from_secs(10));
    }
}

/// notify-send with a button: its answer ("" when the notification was closed), or None when it could not be shown, or was not
/// answered within the hour. `shown` is called once it is on the screen: notify-send prints its number (`-p`) then, 0 for one
/// it could not show.
fn ask(args: Vec<String>, shown: impl Fn()) -> Option<String> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use std::io::Read;
    let mut child = std::process::Command::new("notify-send")
        .args(["-a", "Heimdall", "-p", "-A", "trust=Trust this network"])
        .args(args)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let until = std::time::Instant::now() + ASK_FOR;
    let (mut said, mut buf) = (Vec::new(), [0u8; 256]);
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        let ts = Timespec { tv_sec: left.as_secs() as i64, tv_nsec: left.subsec_nanos() as i64 };
        let answered = poll(&mut [PollFd::new(&out, PollFlags::IN)], Some(&ts));
        if answered == Err(rustix::io::Errno::INTR) {
            continue;
        }
        let n = if answered == Ok(0) { None } else { out.read(&mut buf).ok() };
        let Some(n) = n else {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        if n == 0 {
            break;
        }
        let had = number(&said);
        said.extend_from_slice(&buf[..n]);
        if had.is_none() && number(&said).is_some() {
            shown();
        }
    }
    let _ = child.wait();
    number(&said).map(|(_, answer)| answer)
}

/// The number of a notification on the screen and what follows its line, from notify-send's output so far.
fn number(said: &[u8]) -> Option<(u32, String)> {
    let said = String::from_utf8_lossy(said);
    let (number, rest) = said.split_once('\n')?;
    Some((number.trim().parse().ok().filter(|&n| n != 0)?, rest.trim().to_string()))
}

/// The button's side: the verdict's notification with "Trust this network", if the verdict is still the one the notifier saw
/// (`want`, its stamp); on that answer the guard is asked through pkexec, and what it said is shown. The password dialog
/// closed: nothing changed, nothing more is said.
fn trust_ask(uuid: &str, want: &str) -> PyResult<()> {
    let Some(r) = read_dict(Path::new(PUB))? else { return Ok(()) };
    if stamp(r.get("time").unwrap_or(&Val::None)) != want {
        ready(); // a newer verdict: its own notification shows it
        return Ok(());
    }
    let n = notice(&r, &Dict::new())?;
    let Some(args) = n.args.filter(|_| py::eq(&n.verdict, &py::s("unsafe")) || py::eq(&n.verdict, &py::s("caution"))) else {
        return Ok(());
    };
    if ask(args, ready).as_deref() != Some("trust") {
        return Ok(());
    }
    let argv = py::argv(&["pkexec", GUARD_BIN, "trust", "--uuid", uuid]);
    let run = py::Run { argv: &argv, env: None, input: None, capture: true, timeout: Some(Duration::from_secs(600)) };
    let Ok(done) = py::run(&run) else { return Ok(()) };
    let ssid = name(r.get("ssid").unwrap_or(&py::s("")), 64, "this network");
    let first = |t: &str| py::printable_prefix(py::splitlines(t).first().copied().unwrap_or(""), 300);
    let (urgency, summary, body) = match done.code {
        0 => ("low", format!("Wi-Fi trusted: {ssid}"), first(&done.stdout)),
        1 => ("normal", format!("Wi-Fi not trusted: {ssid}"), first(&done.stderr)),
        _ => return Ok(()), // 126, 127: the password was not given
    };
    notify_send(&py::argv(&["-u", urgency, "-i", "network-wireless", "--", &summary, &body]))
}

/// The program: exit 0, or 1 where the Python program it replaced stopped with a traceback. Arguments are ignored, but for
/// the unit's `--retry SECONDS` and the button's side (`trust-ask UUID STAMP`).
pub fn main(args: &[String]) -> i32 {
    let res = match args {
        [ask, rest @ ..] if ask == TRUST_ASK => match rest {
            [uuid, st] if is_uuid(uuid) && st.len() == 16 && st.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => {
                trust_ask(uuid, st)
            }
            _ => {
                eprintln!("heimdall-wifi-notify: {TRUST_ASK} UUID STAMP is started by heimdall-wifi-notify itself");
                return 2;
            }
        },
        [retry, secs, ..] if retry == "--retry" => notify(Duration::from_secs(secs.parse().unwrap_or(0))),
        _ => notify(Duration::ZERO),
    };
    match res {
        Ok(()) => 0,
        Err(e) => py::traceback("heimdall-wifi-notify", &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_reason_is_a_sentence() {
        let mut r = Dict::default();
        r.set("ssid", py::s("Cafe"));
        r.set("verdict", py::s("unsafe"));
        r.set("reasons", Val::List(vec![py::s("the network has no password"), py::s("this is the second one.")]));
        let Ok(n) = notice(&r, &Dict::default()) else { panic!("no notice") };
        let body = n.args.as_deref().and_then(<[String]>::last).cloned().unwrap_or_default();
        assert_eq!(body.lines().next(), Some("The network has no password. This is the second one."));
    }
}
