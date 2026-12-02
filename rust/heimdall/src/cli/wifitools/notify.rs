//! `heimdall-wifi-notify`: shows Heimdall's verdict on the Wi-Fi network just joined
//! (/run/heimdall-wifi/last.json, written by heimdall-wifi-check) and the Wi-Fi guard's events (/run/heimdall-wifi-guard/
//! last.json, and hidden.json: a hidden network saved, once per profile) as desktop notifications. Unsafe and needs-care
//! networks always get one; a safe network only the first time it is checked. Started by the user's heimdall-wifi-notify.path
//! when one of these files changes; arguments are ignored. The notice of an untrusted network that needs care or is not safe
//! has a "Trust this network" button (HEI-16, below).

use super::guard::{is_uuid, lock_holds};
use super::py::{self, Dict, Load, PyErr, PyResult, Val};
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

const PUB: &str = "/run/heimdall-wifi/last.json";
const GUARD: &str = "/run/heimdall-wifi-guard/last.json";
/// The guard's notice that a hidden network is saved (HEI-29), shown once per profile.
const HIDDEN: &str = "/run/heimdall-wifi-guard/hidden.json";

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

/// `json.load` of a file the program expects a dict in: None where Python's `except (OSError, ValueError)` (or, since
/// 2026-11-11, the check that it is a dict) gives up.
fn read_dict(p: &Path) -> PyResult<Option<Dict>> {
    match py::load_file(p) {
        Load::Ok(Val::Dict(d)) => Ok(Some(d)),
        Load::Recursion => Err(PyErr::new("RecursionError", "maximum recursion depth exceeded")),
        _ => Ok(None),
    }
}

fn notify_send(args: &[String]) -> PyResult<()> {
    let mut argv = py::argv(&["notify-send", "-a", "Heimdall"]);
    argv.extend_from_slice(args);
    py::run(&py::Run { argv: &argv, env: None, input: None, capture: false, timeout: Some(Duration::from_secs(10)) })?;
    Ok(())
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
/// that it uses a hardware address of its own from the next connection on.
fn guard(seen: &mut Dict) -> PyResult<()> {
    let Some(g) = read_dict(Path::new(GUARD))? else { return Ok(()) };
    let time = g.get("time").cloned().unwrap_or(Val::None);
    if py::eq(seen.get("guard").unwrap_or(&Val::None), &time) {
        return Ok(());
    }
    seen.set("guard", time);
    let ssid = name(g.get("ssid").unwrap_or(&py::s("")), 64, "Wi-Fi");
    let msg = py::prefix(&py::str_of(g.get("message").unwrap_or(&py::s(""))), 300);
    let ev = g.get("event").cloned().unwrap_or(Val::None);
    let is = |w: &str| py::eq(&ev, &py::s(w));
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
    Ok(())
}

/// The guard's notice that a hidden network is saved (HEI-29): the guard writes it each time such a profile comes up, and it is
/// shown once for each profile (remembered in the seen file by a digest of the profile's UUID, not the network's name).
fn hidden(seen: &mut Dict) -> PyResult<()> {
    let Some(h) = read_dict(Path::new(HIDDEN))? else { return Ok(()) };
    let uuid = py::str_of(h.get("uuid").unwrap_or(&py::s("")));
    let key = format!("hidden {}", crate::cli::wifitools::sha16(&uuid));
    if uuid.is_empty() || seen.get(&key).is_some_and(Val::truthy) {
        return Ok(());
    }
    seen.set(&key, Val::Bool(true));
    let ssid = name(h.get("ssid").unwrap_or(&py::s("")), 64, "Wi-Fi");
    let msg = py::prefix(&py::str_of(h.get("message").unwrap_or(&py::s(""))), 300);
    notify_send(&py::argv(&["-u", "normal", "-i", "network-wireless", "--", &format!("Hidden network saved: {ssid}"), &msg]))
}

fn write_seen(path: &Path, seen: &Dict) -> PyResult<()> {
    py::makedirs(Path::new(std::ffi::OsStr::from_bytes(py::dirname_bytes(path.as_os_str().as_bytes()))))?;
    py::write_text(path, &py::dumps(&Val::Dict(seen.clone()), None))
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
    let reasons = reasons[..reasons.len().min(3)].join(" ");
    let is = |w: &str| py::eq(&verdict, &py::s(w));
    // "--" in each: the network's name is chosen by whoever runs the access point; it must never be read as an option
    let args = if is("unsafe") {
        Some(py::argv(&[
            "-u",
            "critical",
            "-i",
            "network-wireless-disconnected",
            "--",
            &format!("Wi-Fi is not safe: {ssid}"),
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
            &format!("{reasons}\nA VPN is a good idea here."),
        ]))
    } else if is("safe") && !seen.get(&key).is_some_and(Val::truthy) {
        Some(py::argv(&[
            "-u",
            "low",
            "-i",
            "network-wireless",
            "--",
            &format!("Wi-Fi checked: {ssid}"),
            "Heimdall found nothing wrong with this network.",
        ]))
    } else if is("protected") && !seen.get(&key).is_some_and(Val::truthy) {
        // other devices can see this computer, and the protections in force cover it: said once, quietly, with what is still visible
        let body = py::printable_prefix(&py::str_of(r.get("exposure").unwrap_or(&py::s(""))), 400);
        let body = if body.is_empty() { "Other devices can see this computer here, and Heimdall's protections cover it." } else { &body };
        Some(py::argv(&["-u", "low", "-i", "network-wireless", "--", &format!("Wi-Fi protected: {ssid}"), body]))
    } else {
        None
    };
    Ok(Notice { key, verdict, args })
}

fn notify() -> PyResult<()> {
    let seen_p = seen_path();
    let mut seen = read_dict(&seen_p)?.unwrap_or_default();
    guard(&mut seen)?;
    hidden(&mut seen)?;
    write_seen(&seen_p, &seen)?;
    let Some(r) = read_dict(Path::new(PUB))? else { return Ok(()) };
    let mut seen = read_dict(&seen_p)?.unwrap_or_default();
    let time = r.get("time").cloned().unwrap_or(Val::None);
    if py::eq(seen.get("last").unwrap_or(&Val::None), &time) {
        return Ok(()); // already shown
    }
    let n = notice(&r, &seen)?;
    if let Some(a) = &n.args {
        // with the button, the notification is shown by the button's side (it waits for the answer); without it, here
        if !trust_uuid(&n.verdict).is_some_and(|u| start_trust_ask(&u, &time)) {
            notify_send(a)?;
        }
    }
    seen.set(&n.key, n.verdict);
    seen.set("last", time);
    write_seen(&seen_p, &seen)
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

/// Starts the button's side in a unit of its own. Only the UUID (checked) and the stamp go on its command line, never the
/// network's name: systemd expands `$NAME` there. False when it could not be started (no user manager, no systemd-run): the
/// notification is then shown without the button.
fn start_trust_ask(uuid: &str, time: &Val) -> bool {
    let st = stamp(time);
    let unit = format!("--unit=heimdall-wifi-trust-{st}");
    let argv = py::argv(&["systemd-run", "--user", "--quiet", "--collect", &unit, "--", ME, TRUST_ASK, uuid, &st]);
    py::run(&py::Run { argv: &argv, env: None, input: None, capture: true, timeout: Some(Duration::from_secs(10)) })
        .is_ok_and(|d| d.code == 0)
}

/// The button's side: the verdict's notification with "Trust this network", if the verdict is still the one the notifier saw
/// (`want`, its stamp); on that answer the guard is asked through pkexec, and what it said is shown. The password dialog
/// closed: nothing changed, nothing more is said.
fn trust_ask(uuid: &str, want: &str) -> PyResult<()> {
    let Some(r) = read_dict(Path::new(PUB))? else { return Ok(()) };
    if stamp(r.get("time").unwrap_or(&Val::None)) != want {
        return Ok(()); // a newer verdict: its own notification shows it
    }
    let n = notice(&r, &Dict::new())?;
    let Some(args) = n.args.filter(|_| py::eq(&n.verdict, &py::s("unsafe")) || py::eq(&n.verdict, &py::s("caution"))) else {
        return Ok(());
    };
    let mut argv = py::argv(&["notify-send", "-a", "Heimdall", "-A", "trust=Trust this network"]);
    argv.extend(args);
    let run = |argv: &[String], t: Duration| py::run(&py::Run { argv, env: None, input: None, capture: true, timeout: Some(t) });
    // no answer within the hour, or no notify-send: nothing to do
    let Ok(answer) = run(&argv, ASK_FOR) else { return Ok(()) };
    if py::strip(&answer.stdout) != "trust" {
        return Ok(());
    }
    let Ok(done) = run(&py::argv(&["pkexec", GUARD_BIN, "trust", "--uuid", uuid]), Duration::from_secs(600)) else { return Ok(()) };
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
/// the button's side (`trust-ask UUID STAMP`).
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
        _ => notify(),
    };
    match res {
        Ok(()) => 0,
        Err(e) => py::traceback("heimdall-wifi-notify", &e),
    }
}
