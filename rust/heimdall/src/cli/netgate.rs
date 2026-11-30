//! `heimdall-net-gate`: whether this computer connects to a network before anyone signs in ("Connect before sign-in" in
//! Settings > Wi-Fi & Network; docs/NET_GATE.md). Saved networks are the system's, so NetworkManager brings them up at
//! boot, before a login screen is shown. With the setting off, the gate holds NetworkManager's own "networking" switch off
//! from power-on until a person signs in, and again once the last one has signed out. With the setting on (the default
//! unless the operating system says otherwise) it changes nothing.
//!
//!   heimdall-net-gate boot         before NetworkManager starts: with the setting off, networking is marked off in
//!                                  NetworkManager's state file, so nothing connects in the seconds before a login screen
//!   heimdall-net-gate sync         someone signed in or out (heimdall-net-gate.path watches logind's session records):
//!                                  networking on when a person is signed in, off when nobody is and the setting is off
//!   heimdall-net-gate set yes|no   the setting (root: Settings asks for the administrator's password through pkexec);
//!                                  `yes` switches networking on at once, always
//!   heimdall-net-gate get          the setting, where it comes from, and what the gate sees, as JSON; any account
//!
//! The gate acts on a change only: it keeps one word, `gated` or `open` (whether it is the gate that holds networking off),
//! and switches networking when what it wants differs from that word. So networking a person switched off by hand during
//! their session is left off (a lock, an idle screen or a second sign-in rewrites the session records and runs `sync`
//! again), and it never fights another switch. No program stays running: a boot unit and a path unit start it.
//!
//! Who counts as signed in: a session of logind's class `user` (a desktop, a console, a remote shell) that is not closing.
//! The login screen's own session (`greeter`), a user's service manager (`manager`), background and lock-screen sessions
//! do not.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const ME: &str = "heimdall-net-gate";

/// The setting: `yes` or `no`, root's.
const SETTING: &str = "/etc/heimdall/net-before-signin";
/// The operating system's default for it, shipped by its Heimdall package (HEIMDALL_NETGATE_DEFAULT names another file in
/// tests); without either file the answer is yes.
const OS_DEFAULT: &str = "/usr/share/heimdall/net-before-signin";
/// logind's record of each session, one file named by the session's id.
const SESSIONS: &str = "/run/systemd/sessions";
/// NetworkManager's own switches, read at its start and written by it on every change.
const NM_STATE: &str = "/var/lib/NetworkManager/NetworkManager.state";
/// The gate's one word. Kept across restarts: a computer switched off while gated starts gated.
const RECORD: &str = "/var/lib/heimdall-net-gate/state";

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

/// NetworkManager's state file with networking switched: `NetworkingEnabled` in `[main]`, every other line as it was.
pub fn with_networking(text: &str, on: bool) -> String {
    let line = format!("NetworkingEnabled={on}");
    let mut out: Vec<String> = Vec::new();
    let (mut in_main, mut seen_main, mut done) = (false, false, false);
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with('[') {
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

fn record() -> Option<bool> {
    match small(Path::new(RECORD))?.trim() {
        "gated" => Some(true),
        "open" => Some(false),
        _ => None,
    }
}

/// A file written whole beside its place and renamed there.
fn put(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let dir = path.parent().unwrap_or(Path::new("/"));
    std::fs::create_dir_all(dir).map_err(err)?;
    let tmp = dir.join(format!(".{}.{}", path.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).map_err(err)?;
    let done = f.write_all(text.as_bytes()).and_then(|()| f.sync_all()).and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done.map_err(err)
}

fn put_record(gated: bool) -> Result<(), String> {
    put(Path::new(RECORD), if gated { "gated\n" } else { "open\n" }, 0o644)
}

/// Networking switched in NetworkManager's state file (it reads the file at its start), the file's mode kept.
fn switch_in_file(on: bool) -> Result<(), String> {
    let path = Path::new(NM_STATE);
    let mode = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o644);
    put(path, &with_networking(&small(path).unwrap_or_default(), on), mode)
}

/// Networking switched: NetworkManager is asked when it runs (it then writes its own state file); when it does not, its
/// state file is, for its next start. Says which.
fn switch(on: bool) -> Result<&'static str, String> {
    let asked = std::process::Command::new("nmcli")
        .args(["networking", if on { "on" } else { "off" }])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if asked {
        return Ok("NetworkManager");
    }
    switch_in_file(on).map(|()| "NetworkManager's state file")
}

fn say(text: &str) {
    eprintln!("{ME}: {text}");
}

fn boot() -> i32 {
    let (before, _) = setting();
    let done = if !before {
        switch_in_file(false).and_then(|()| put_record(true)).map(|()| "nothing connects until someone signs in")
    } else if record() == Some(true) {
        // the gate held networking off when the computer was switched off, and the setting is on now
        switch_in_file(true).and_then(|()| put_record(false)).map(|()| "the setting is on again: networking is back on")
    } else {
        put_record(false).map(|()| "")
    };
    match done {
        Ok("") => 0,
        Ok(what) => {
            say(what);
            0
        }
        Err(e) => {
            say(&e);
            1
        }
    }
}

fn sync() -> i32 {
    // someone may sign in or out while this runs: looked at again afterwards, a few times at most
    for _ in 0..3 {
        let (before, _) = setting();
        let signed = match signed_in(Path::new(SESSIONS)) {
            Ok(s) => s,
            Err(e) => {
                say(&format!("{e}: nothing was changed"));
                return 1;
            }
        };
        let (act, gated) = decide(before, signed, record());
        if let Some(on) = act {
            match switch(on) {
                Ok(how) if on => say(&format!("someone signed in: networking is on ({how})")),
                Ok(how) => say(&format!("nobody is signed in: networking is off until someone is ({how})")),
                Err(e) => {
                    say(&e);
                    return 1;
                }
            }
        }
        if record() != Some(gated) {
            if let Err(e) = put_record(gated) {
                say(&e);
                return 1;
            }
        }
        if signed_in(Path::new(SESSIONS)).ok() == Some(signed) {
            return 0;
        }
    }
    0
}

fn set(value: &str) -> i32 {
    let Some(yes) = answer(value) else {
        say("set takes yes or no");
        return 2;
    };
    if let Err(e) = put(Path::new(SETTING), if yes { "yes\n" } else { "no\n" }, 0o644) {
        say(&e);
        return 1;
    }
    // the watch on the session records, should it not run yet (the package arrived since the last start)
    let _ = std::process::Command::new("systemctl")
        .args(["start", "heimdall-net-gate.path"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if !yes {
        return sync();
    }
    // yes always switches networking on at once, whoever switched it off: nobody is left without a network by this switch
    match switch(true).and_then(|how| put_record(false).map(|()| how)) {
        Ok(how) => {
            say(&format!("networks may connect before a sign-in; networking is on ({how})"));
            0
        }
        Err(e) => {
            say(&e);
            1
        }
    }
}

fn get() -> i32 {
    let (before, source) = setting();
    // four fixed fields, booleans and one of three words: written by hand (the daemon's crate has no JSON writer for this)
    let tri = |v: Option<bool>| v.map_or("null".to_string(), |b| b.to_string());
    println!(
        "{{\"connect_before_signin\":{before},\"source\":\"{}\",\"signed_in\":{},\"gated\":{}}}",
        source.word(),
        tri(signed_in(Path::new(SESSIONS)).ok()),
        tri(record())
    );
    0
}

fn usage() -> i32 {
    eprintln!("usage: {ME} boot | sync | set yes|no | get");
    2
}

pub fn main(args: &[String]) -> i32 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let root = unsafe { libc::geteuid() } == 0;
    match words.as_slice() {
        ["get"] => get(),
        ["boot"] | ["sync"] | ["set", _] if !root => {
            say("this changes the system's network switch: run it as root");
            1
        }
        ["boot"] => boot(),
        ["sync"] => sync(),
        ["set", value] => set(value),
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
