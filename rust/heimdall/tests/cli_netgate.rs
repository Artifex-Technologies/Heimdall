//! `heimdall-net-gate` in fake roots: whole boots, sign-ins and sign-outs with made-up session records, a stand-in `nmcli`
//! that records what it was asked, and NetworkManager's state file. Nothing here reaches this computer's network or its
//! NetworkManager (`nmcli` and `systemctl` are stand-ins in every fake root).

mod common;
use common::*;

const GATE: &str = "/usr/bin/heimdall-net-gate";
const SETTING: &str = "/etc/heimdall/net-before-signin";
const NM_STATE: &str = "/var/lib/NetworkManager/NetworkManager.state";
const WORD: &str = "/var/lib/heimdall-net-gate/state";
const NM_ON: &str = "[main]\nNetworkingEnabled=true\nWirelessEnabled=true\nWWANEnabled=true\n";
const NM_OFF: &str = "[main]\nNetworkingEnabled=false\nWirelessEnabled=true\nWWANEnabled=true\n";

/// The operating system's default is read from the fake root, never from this computer's /usr/share.
fn opts(o: Opts) -> Opts {
    o.env("HEIMDALL_NETGATE_DEFAULT", "/etc/os-default")
}

fn gate(r: &Root, args: &[&str]) -> Out {
    r.run_as(GATE, &rust_bin(), args, &opts(Opts::default()))
}

fn gate_as_user(r: &Root, args: &[&str]) -> Out {
    r.run_as(GATE, &rust_bin(), args, &opts(Opts::user()))
}

/// One of logind's session records, as it writes them.
fn session(r: &Root, id: &str, class: &str, state: &str) {
    r.write(
        &format!("/run/systemd/sessions/{id}"),
        format!("# This is private data. Do not parse.\nUID=1000\nUSER=owner\nACTIVE=1\nIS_DISPLAY=1\nSTATE={state}\nREMOTE=0\nTYPE=wayland\nCLASS={class}\n"),
    );
}

fn signed_out(r: &Root, id: &str) {
    std::fs::remove_file(r.host(&format!("/run/systemd/sessions/{id}"))).unwrap();
}

/// What `nmcli` was asked, in order.
fn asked(r: &Root) -> Vec<String> {
    r.calls().lines().filter_map(|l| l.strip_prefix("nmcli ")).map(str::to_string).collect()
}

/// A computer with NetworkManager running (its stand-in answers), networking on.
fn computer(tag: &str) -> Root {
    let r = Root::new(tag);
    r.tool("nmcli", "exit 0\n");
    r.write(NM_STATE, NM_ON);
    r.mkdir("/run/systemd/sessions", 0o755);
    r
}

#[test]
fn with_the_setting_off_nothing_connects_until_someone_signs_in() {
    let r = computer("gate-off");
    r.write(SETTING, "no\n");

    // power-on, before NetworkManager starts: its state file says off, and it is not asked (it does not run yet)
    let out = gate(&r, &["boot"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(r.read_str(NM_STATE), NM_OFF);
    assert_eq!(r.read_str(WORD), "gated\n");
    assert!(asked(&r).is_empty(), "{:?}", asked(&r));

    // the login screen is not a person
    session(&r, "1", "greeter", "active");
    session(&r, "2", "manager", "active");
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert!(asked(&r).is_empty(), "{:?}", asked(&r));
    assert_eq!(r.read_str(WORD), "gated\n");

    // someone signs in
    session(&r, "3", "user", "active");
    let out = gate(&r, &["sync"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(asked(&r), ["networking on"]);
    assert_eq!(r.read_str(WORD), "open\n");

    // the screen locks, goes idle, the record is written again: nothing more is switched
    session(&r, "3", "user", "online");
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert_eq!(asked(&r), ["networking on"]);

    // the sign-out: off as soon as the session is closing, and nothing more when its record goes
    session(&r, "3", "user", "closing");
    let out = gate(&r, &["sync"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(asked(&r), ["networking on", "networking off"]);
    assert_eq!(r.read_str(WORD), "gated\n");
    signed_out(&r, "3");
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert_eq!(asked(&r), ["networking on", "networking off"]);
}

#[test]
fn with_the_setting_on_the_gate_changes_nothing() {
    for setting in [None, Some("yes\n"), Some("perhaps\n")] {
        let r = computer("gate-on");
        if let Some(s) = setting {
            r.write(SETTING, s);
        }
        assert_eq!(gate(&r, &["boot"]).code, 0);
        assert_eq!(r.read_str(NM_STATE), NM_ON, "{setting:?}");
        assert_eq!(r.read_str(WORD), "open\n");
        session(&r, "1", "greeter", "active");
        assert_eq!(gate(&r, &["sync"]).code, 0);
        session(&r, "2", "user", "active");
        assert_eq!(gate(&r, &["sync"]).code, 0);
        signed_out(&r, "2");
        assert_eq!(gate(&r, &["sync"]).code, 0);
        assert!(asked(&r).is_empty(), "{setting:?}: {:?}", asked(&r));
        assert_eq!(r.read_str(NM_STATE), NM_ON, "{setting:?}");
        assert_eq!(r.read_str(WORD), "open\n");
    }
}

#[test]
fn networking_switched_off_by_hand_in_a_session_stays_off() {
    let r = computer("gate-hand");
    r.write(SETTING, "no\n");
    r.write(WORD, "open\n");
    session(&r, "3", "user", "active");
    // (the person switched networking off themselves: the gate's word still says open, and it is signed in)
    r.write(NM_STATE, NM_OFF);
    assert_eq!(gate(&r, &["sync"]).code, 0);
    session(&r, "4", "user", "active");
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert!(asked(&r).is_empty(), "{:?}", asked(&r));
    assert_eq!(r.read_str(NM_STATE), NM_OFF);
}

#[test]
fn the_first_run_without_a_word_never_leaves_a_signed_in_person_without_a_network() {
    let r = computer("gate-first");
    r.write(SETTING, "no\n");
    session(&r, "3", "user", "active");
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert_eq!(asked(&r), ["networking on"]);
    assert_eq!(r.read_str(WORD), "open\n");
}

#[test]
fn set_yes_switches_networking_on_at_once_and_set_no_waits_for_the_sign_out() {
    let r = computer("gate-set");
    r.write(SETTING, "no\n");
    r.write(WORD, "gated\n");
    r.write(NM_STATE, NM_OFF);

    let out = gate(&r, &["set", "yes"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(r.read_str(SETTING), "yes\n");
    assert_eq!(asked(&r), ["networking on"]);
    assert_eq!(r.read_str(WORD), "open\n");
    // the watch on the session records is started, should the package have arrived since the last start
    assert!(r.calls().contains("systemctl start heimdall-net-gate.path"), "{}", r.calls());

    // yes again, with the word already open: on all the same (whoever switched it off)
    assert_eq!(gate(&r, &["set", "yes"]).code, 0);
    assert_eq!(asked(&r), ["networking on", "networking on"]);

    // no, while I am signed in: the setting is written and nothing is switched until I sign out
    session(&r, "3", "user", "active");
    let out = gate(&r, &["set", "no"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(r.read_str(SETTING), "no\n");
    assert_eq!(asked(&r).len(), 2, "{:?}", asked(&r));
    signed_out(&r, "3");
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert_eq!(asked(&r).last().map(String::as_str), Some("networking off"));

    // anything but yes or no is refused and writes nothing
    let out = gate(&r, &["set", "maybe"]);
    assert_eq!(out.code, 2, "{out:?}");
    assert_eq!(r.read_str(SETTING), "no\n");
    assert_eq!(gate(&r, &["set"]).code, 2);
    assert_eq!(gate(&r, &[]).code, 2);
}

#[test]
fn without_networkmanager_running_its_state_file_is_switched() {
    let r = computer("gate-no-nm");
    r.tool("nmcli", "echo 'Error: NetworkManager is not running.' >&2\nexit 8\n");
    r.write(SETTING, "no\n");
    r.write(WORD, "open\n");
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert_eq!(r.read_str(NM_STATE), NM_OFF);
    assert_eq!(r.read_str(WORD), "gated\n");
    session(&r, "3", "user", "active");
    assert_eq!(gate(&r, &["sync"]).code, 0);
    assert_eq!(r.read_str(NM_STATE), NM_ON);
    assert_eq!(r.read_str(WORD), "open\n");
}

#[test]
fn boot_lets_go_when_the_setting_was_switched_on_while_the_gate_held() {
    let r = computer("gate-let-go");
    r.write(SETTING, "yes\n");
    r.write(WORD, "gated\n");
    r.write(NM_STATE, NM_OFF);
    let out = gate(&r, &["boot"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(r.read_str(NM_STATE), NM_ON);
    assert_eq!(r.read_str(WORD), "open\n");
    assert!(asked(&r).is_empty());
}

#[test]
fn boot_writes_a_state_file_networkmanager_never_wrote() {
    let r = Root::new("gate-fresh");
    r.write(SETTING, "no\n");
    assert_eq!(gate(&r, &["boot"]).code, 0);
    assert_eq!(r.read_str(NM_STATE), "[main]\nNetworkingEnabled=false\n");
    assert_eq!(r.read_str(WORD), "gated\n");
}

#[test]
fn session_records_that_cannot_be_read_change_nothing() {
    let r = Root::new("gate-unreadable");
    r.tool("nmcli", "exit 0\n");
    r.write(NM_STATE, NM_ON);
    r.write(SETTING, "no\n");
    r.write(WORD, "open\n");
    // not a folder: reading it fails, which must not look like "everyone signed out"
    r.write("/run/systemd/sessions", "");
    let out = gate(&r, &["sync"]);
    assert_eq!(out.code, 1, "{out:?}");
    assert!(out.stderr.contains("nothing was changed"), "{out:?}");
    assert!(asked(&r).is_empty());
    assert_eq!(r.read_str(WORD), "open\n");
    assert_eq!(r.read_str(NM_STATE), NM_ON);
}

#[test]
fn get_says_the_setting_and_where_it_comes_from() {
    let r = computer("gate-get");
    let read = |r: &Root| -> serde_json::Value {
        let out = gate_as_user(r, &["get"]);
        assert_eq!(out.code, 0, "{out:?}");
        serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"))
    };
    // nothing says otherwise: yes
    assert_eq!(read(&r), serde_json::json!({"connect_before_signin": true, "source": "built-in", "signed_in": false, "gated": null}));
    // the operating system's default
    r.write("/etc/os-default", "no\n");
    assert_eq!(read(&r), serde_json::json!({"connect_before_signin": false, "source": "os", "signed_in": false, "gated": null}));
    // the setting wins, and the rest of what the gate sees
    r.write(SETTING, "yes\n");
    r.write(WORD, "open\n");
    session(&r, "3", "user", "active");
    assert_eq!(read(&r), serde_json::json!({"connect_before_signin": true, "source": "setting", "signed_in": true, "gated": false}));
    // a setting that is not an answer is no setting
    r.write(SETTING, "later\n");
    assert_eq!(read(&r)["source"], "os");
    assert!(asked(&r).is_empty());
}

#[test]
fn only_root_changes_anything() {
    let r = computer("gate-user");
    r.write(SETTING, "no\n");
    session(&r, "3", "user", "closing");
    for args in [&["boot"][..], &["sync"], &["set", "yes"], &["set", "no"]] {
        let out = gate_as_user(&r, args);
        assert_eq!(out.code, 1, "{args:?}: {out:?}");
        assert!(out.stderr.contains("as root"), "{args:?}: {out:?}");
    }
    assert!(r.calls().is_empty(), "{}", r.calls());
    assert_eq!(r.read_str(SETTING), "no\n");
    assert_eq!(r.read_str(NM_STATE), NM_ON);
    assert!(r.read(WORD).is_none());
}
