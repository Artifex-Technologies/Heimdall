//! `heimdall-net-gate` in fake roots: whole boots, sign-ins and sign-outs with made-up session records, a stand-in `nmcli`
//! that records what it was asked, and NetworkManager's state file; the same on a disk that is full or read-only (HEI-134,
//! the second half). Nothing here reaches this computer's network or its NetworkManager (`nmcli`, `nsenter` and `systemctl`
//! are stand-ins in every fake root, and `ip` works on a network namespace of its own).

mod common;
use common::*;
use std::path::Path;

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
        assert_eq!(gate(&r, &["shutdown"]).code, 0);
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

    // the same with the setting on, from the gate's first run: an "off" that is not the gate's stays, at the next start too
    let r = computer("gate-hand-first");
    r.write(NM_STATE, NM_OFF);
    for run in ["boot", "sync", "sync", "shutdown", "boot", "sync"] {
        let out = gate(&r, &[run]);
        assert_eq!(out.code, 0, "{run}: {out:?}");
        assert_eq!((r.read_str(NM_STATE).as_str(), r.read_str(WORD).as_str()), (NM_OFF, "open\n"), "{run}");
    }
    assert!(asked(&r).is_empty(), "{:?}", asked(&r));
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
    assert_eq!(
        read(&r),
        serde_json::json!({"connect_before_signin": true, "source": "built-in", "signed_in": false, "gated": null, "held": null})
    );
    // the operating system's default
    r.write("/etc/os-default", "no\n");
    assert_eq!(
        read(&r),
        serde_json::json!({"connect_before_signin": false, "source": "os", "signed_in": false, "gated": null, "held": null})
    );
    // the setting wins, and the rest of what the gate sees
    r.write(SETTING, "yes\n");
    r.write(WORD, "open\n");
    session(&r, "3", "user", "active");
    assert_eq!(
        read(&r),
        serde_json::json!({"connect_before_signin": true, "source": "setting", "signed_in": true, "gated": false, "held": null})
    );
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
    for args in [&["boot"][..], &["sync"], &["shutdown"], &["set", "yes"], &["set", "no"]] {
        let out = gate_as_user(&r, args);
        assert_eq!(out.code, 1, "{args:?}: {out:?}");
        assert!(out.stderr.contains("as root"), "{args:?}: {out:?}");
    }
    assert!(r.calls().is_empty(), "{}", r.calls());
    assert_eq!(r.read_str(SETTING), "no\n");
    assert_eq!(r.read_str(NM_STATE), NM_ON);
    assert!(r.read(WORD).is_none());
}

// ---- a disk that takes nothing (HEI-134)
//
// What the gate mounts lasts as long as the run it is in, so all the steps of an evening run in one shell in the fake root.
// NetworkManager is its switch (/run/nm, there while it runs) and its file, which it reads at its start and saves when it is
// switched, silently when it cannot, as the real one. /var/lib and /etc/heimdall lie on a small disk of their own, seen a second
// time at /disk, where nothing is laid over it.

/// What becomes of the disk ($D) before the evening begins.
const GOOD: &str = ":";
const FULL: &str = "cat /dev/zero > \"$D/full\" 2>/dev/null || true";
const NO_INODES: &str = "i=0; while touch \"$D/full$i\" 2>/dev/null; do i=$((i+1)); done";
const READ_ONLY: &str = "for m in \"$D\" \"$R/var/lib\" \"$R/etc/heimdall\"; do mount -o remount,bind,ro \"$m\"; done";
const TAKES_NOTHING: [&str; 3] = [FULL, NO_INODES, READ_ONLY];

/// The steps of an evening. After each, a line says how everything stands: NetworkManager's switch | its file, where it looks
/// for it (`*`: in the copy laid over its folder) | the file on the disk, the gate's word on the disk | the gate's word in memory.
const STEPS: &str = r#"
file=NetworkManager/NetworkManager.state
says() { [ ! -e "$1" ] && echo - || { grep -q '^NetworkingEnabled=false$' "$1" && echo off || echo on; }; }
word() { cat "$1" 2>/dev/null || echo -; }
copy() { [ ! /run/heimdall-net-gate/NetworkManager -ef /var/lib/NetworkManager ] || echo '*'; }
look() { echo "$1: $(word /run/nm) | $(says /var/lib/$file)$(copy) | $(says /disk/$file) $(word /disk/heimdall-net-gate/state) | $(word /run/heimdall-net-gate/state)"; }
gate() { what=$1; shift; heimdall-net-gate "$@" 2>> /run/said || what="$what (exit $?)"; look "$what"; }
sessions=/run/systemd/sessions
power_cut() {
  [ ! -e /run/heimdall-net-gate/NetworkManager ] || /opt/real/umount -l /var/lib/NetworkManager 2>/dev/null
  rm -rf /run/nm /run/heimdall-net-gate $sessions/*
}
power_on() { power_cut; gate power-on boot; }
nm_starts() { says /var/lib/$file | sed s/-/on/ > /run/nm; look 'NetworkManager starts'; }
login_screen() { printf 'STATE=active\nCLASS=greeter\n' > $sessions/1; gate 'login screen' sync; }
sign_in() { printf 'STATE=active\nCLASS=user\n' > $sessions/3; gate sign-in sync; }
lock() { gate lock sync; }
sign_out() { rm -f $sessions/3; gate sign-out sync; }
room() { for m in /disk /var/lib /etc/heimdall; do /opt/real/mount -o remount,bind,rw $m; done; rm -f /disk/full*; }
"#;

/// Where a stand-in is told to cut the gate off (/run/cut): before or after what it was called for.
const CUT: &str = "cut_off() { [ \"$(cat /run/cut 2>/dev/null)\" != \"$1\" ] || { rm /run/cut; kill -9 $PPID; exit 1; }; }\n";
const NMCLI: &str = r#"
[ -e /run/nm ] || { echo 'Error: NetworkManager is not running.' >&2; exit 8; }
cut_off nmcli-before
if [ "$(cat /run/nm)" != "$2" ]; then
  echo "$2" > /run/nm
  [ "$2" = on ] && on=true || on=false
  cd /var/lib/NetworkManager
  { printf '[main]\nNetworkingEnabled=%s\nWirelessEnabled=true\nWWANEnabled=true\n' $on > .new && mv .new NetworkManager.state || rm .new; } 2>/dev/null
fi
cut_off nmcli-after
exit 0
"#;
const NSENTER: &str = r#"
[ "$1" != --net=/proc/1/ns/net ] || { shift; exec "$@"; }
[ "$1" = --mount=/proc/1/ns/mnt ] || exit 9
shift
cut_off "$1-before"
/opt/real/"$@" || exit
cut_off "$1-after"
"#;

/// A computer with the setting off whose disk says what is given.
fn small_disk(tag: &str, nm: &str, word: &str) -> Root {
    let r = Root::new(tag);
    r.tool("nmcli", &format!("{CUT}{NMCLI}")).tool("nsenter", &format!("{CUT}{NSENTER}")).tool("heimdall-net-gate", "");
    r.tool("ip", "exec /opt/real/ip \"$@\"\n"); // (in a network namespace of its own)
    r.write(NM_STATE, nm).write(WORD, word).write(SETTING, "no\n");
    r.mkdir("/run/systemd/sessions", 0o755).mkdir("/disk", 0o755).mkdir("/opt/real", 0o755);
    r
}

/// An evening on that computer, its disk being as given: what the steps say.
fn evening(r: &Root, disk: &str, steps: &str) -> Vec<String> {
    let setup = format!(
        "D=\"$R/disk\"\nmount -t tmpfs -o size=64k,nr_inodes=40,mode=755 none \"$D\"\ncp -a \"$R/var/lib/.\" \"$D/\"\n\
         cp -a \"$R/etc/heimdall\" \"$D/etc\"\nmount --bind \"$D\" \"$R/var/lib\"\nmount --bind \"$D/etc\" \"$R/etc/heimdall\"\n\
         cp /usr/bin/mount /usr/bin/umount \"$(command -v ip)\" \"$R/opt/real/\"\nmount --bind '{}' \"$R{GATE}\"\n{disk}\n",
        rust_bin().display()
    );
    let o = opts(Opts { setup, net: true, ..Opts::default() });
    let out = r.run_as("/usr/bin/evening", Path::new("/usr/bin/bash"), &["-c", &format!("{STEPS}\n{steps}")], &o);
    assert_eq!(out.code, 0, "{out:?}");
    out.stdout.lines().map(str::to_string).collect()
}

/// What the gate said over the evening.
fn said(r: &Root) -> String {
    r.read_str("/run/said")
}

#[test]
fn on_a_disk_that_takes_nothing_nothing_connects_until_someone_signs_in() {
    for disk in TAKES_NOTHING {
        let r = small_disk("gate-held", NM_ON, "open\n");
        // (NetworkManager may have a file open in its folder when the copy is to go)
        let steps = "power_on; nm_starts; login_screen; exec 9< /var/lib/$file; sign_in; exec 9<&-; lock; sign_out; nm_starts; sign_in; \
                     sign_out";
        assert_eq!(
            evening(&r, disk, steps),
            [
                "power-on: - | off* | on open | gated",
                "NetworkManager starts: off | off* | on open | gated",
                "login screen: off | off* | on open | gated",
                "sign-in: on | on | on open | -",
                "lock: on | on | on open | -",
                "sign-out: off | off* | on open | gated",
                "NetworkManager starts: off | off* | on open | gated",
                "sign-in: on | on | on open | -",
                "sign-out: off | off* | on open | gated",
            ],
            "{disk}"
        );
        assert_eq!(asked(&r), ["networking on", "networking off", "networking on", "networking off"], "{disk}");
        assert_eq!(said(&r).matches("networking is held off in memory until someone signs in").count(), 3, "{disk}: {}", said(&r));
        assert!(!said(&r).contains("<3>"), "the journal's mark of an error, and no journal: {}", said(&r));
    }
}

/// Most starts have nothing to write: the last sign-out, or the power-off, left it so. Then the disk is not needed.
#[test]
fn what_says_off_already_is_not_written_again() {
    for disk in TAKES_NOTHING {
        let r = small_disk("gate-marked", NM_OFF, "gated\n");
        assert_eq!(
            evening(&r, disk, "power_on; nm_starts; login_screen"),
            [
                "power-on: - | off | off gated | -",
                "NetworkManager starts: off | off | off gated | -",
                "login screen: off | off | off gated | -",
            ],
            "{disk}"
        );
        assert_eq!(said(&r), "heimdall-net-gate: nothing connects until someone signs in\n", "{disk}");
        assert_eq!(r.calls(), "", "{disk}: nothing is asked or mounted");
    }
}

/// NetworkManager writes its state file only when something is switched, so there may be none yet to lay a copy over: the copy
/// is of the whole folder.
#[test]
fn a_disk_without_networkmanagers_file_does_not_open_the_gate_either() {
    for disk in TAKES_NOTHING {
        let r = small_disk("gate-no-file", "", "");
        for file in [NM_STATE, WORD] {
            std::fs::remove_file(r.host(file)).unwrap();
        }
        assert_eq!(
            evening(&r, disk, "power_on; nm_starts; sign_in; nm_starts; sign_out"),
            [
                "power-on: - | off* | - - | gated",
                "NetworkManager starts: off | off* | - - | gated",
                "sign-in: on | - | - - | open",
                "NetworkManager starts: on | - | - - | open",
                "sign-out: off | off* | - - | gated",
            ],
            "{disk}"
        );
    }
}

/// The word cannot be written either, so it is kept in memory: a word gone stale would leave networking on after the sign-out,
/// or off for the next person.
#[test]
fn a_disk_that_takes_nothing_leaves_nobody_without_a_network() {
    for disk in TAKES_NOTHING {
        let r = small_disk("gate-session", NM_OFF, "gated\n");
        let steps = "power_on; nm_starts; sign_in; nm_starts; lock; sign_out; sign_in; room; lock; sign_out; sign_in";
        assert_eq!(
            evening(&r, disk, steps),
            [
                "power-on: - | off | off gated | -",
                "NetworkManager starts: off | off | off gated | -",
                // on, and on again when NetworkManager is started anew in the session: its file says so in memory
                "sign-in: on | on* | off gated | open",
                "NetworkManager starts: on | on* | off gated | open",
                "lock: on | on* | off gated | open",
                "sign-out: off | off | off gated | -",
                "sign-in: on | on* | off gated | open",
                // the disk has room again: the next run tells it, and nothing is kept in memory any more
                "lock: on | on | on open | -",
                "sign-out: off | off | off gated | -",
                "sign-in: on | on | on open | -",
            ],
            "{disk}"
        );
        // (laid over the folder at two sign-ins and taken away again; a lock leaves it alone)
        let mounts: Vec<String> =
            r.calls().lines().filter_map(|l| l.strip_prefix("nsenter ")?.split(' ').nth(1).map(String::from)).collect();
        assert_eq!(mounts, ["mount", "umount", "mount", "umount"], "{disk}");
        // without NetworkManager running, its next start is what counts
        assert_eq!(
            evening(&r, disk, "power_on; sign_in; nm_starts; sign_out"),
            [
                "power-on: - | off | off gated | -",
                "sign-in: - | on* | off gated | open",
                "NetworkManager starts: on | on* | off gated | open",
                "sign-out: off | off | off gated | -",
            ],
            "{disk}"
        );
    }
}

#[test]
fn a_disk_that_has_room_again_is_used_again() {
    for disk in TAKES_NOTHING {
        let r = small_disk("gate-room", NM_ON, "open\n");
        let held = [
            "power-on: - | off* | on open | gated",
            "NetworkManager starts: off | off* | on open | gated",
            // the word is told; NetworkManager works on the copy, so its file waits until the copy goes
            "login screen: off | off* | on gated | -",
        ];
        let got = evening(&r, disk, "power_on; nm_starts; room; login_screen; sign_in; sign_out; sign_in");
        assert_eq!(got[..3], held, "{disk}");
        assert_eq!(
            got[3..],
            ["sign-in: on | on | on open | -", "sign-out: off | off | off gated | -", "sign-in: on | on | on open | -"],
            "{disk}"
        );
        // and when the power goes before anybody signs in
        let got = evening(&r, disk, "power_on; nm_starts; room; login_screen; power_on; nm_starts; sign_in");
        assert_eq!(got[..3], held, "{disk}");
        assert_eq!(
            got[3..],
            ["power-on: - | off | off gated | -", "NetworkManager starts: off | off | off gated | -", "sign-in: on | on | on open | -"],
            "{disk}"
        );
        // an "off" that is a person's own is not the gate's to undo (the setting on, the gate's first start)
        let r = small_disk("gate-room-hand", NM_OFF, "");
        std::fs::remove_file(r.host(WORD)).unwrap();
        r.write(SETTING, "yes\n");
        assert_eq!(
            evening(&r, disk, "power_on; nm_starts; room; login_screen; power_on"),
            [
                "power-on: - | off | off - | open",
                "NetworkManager starts: off | off | off - | open",
                "login screen: off | off | off open | -",
                "power-on: - | off | off open | -",
            ],
            "{disk}"
        );
    }
}

/// NetworkManager works on the copy for a while after the disk has room again. What it saves there (Wi-Fi switched off by hand,
/// its online check) is on the disk once the copy goes: at a lock, at a sign-out, at the power-off.
#[test]
fn what_networkmanager_saved_on_the_copy_comes_to_the_disk() {
    let saves =
        "cd /var/lib/NetworkManager; sed -i s/WirelessEnabled=true/WirelessEnabled=false/ NetworkManager.state; echo off > check; cd /";
    for disk in TAKES_NOTHING {
        for (end, networking) in [("lock", "true"), ("sign_out", "false"), ("rm /run/nm; gate power-off shutdown", "false")] {
            let r = small_disk("gate-saved", NM_OFF, "gated\n");
            let nm = if end == "sign_out" { "[ ! -e /run/nm ] || rm /run/nm" } else { ":" }; // (the stand-in writes its file whole)
            let steps = format!("power_on; nm_starts; sign_in; room; {saves}; {nm}; {end}; cat /disk/$file /disk/NetworkManager/check");
            let got = evening(&r, disk, &steps);
            let file = format!("NetworkingEnabled={networking}");
            assert_eq!(
                got[got.len() - 5..],
                ["[main]", &file, "WirelessEnabled=false", "WWANEnabled=true", "off"],
                "{disk} {end}: {got:?}"
            );
        }
        // ... and nothing half written while it has none
        let r = small_disk("gate-saved-full", NM_OFF, "gated\n");
        let got =
            evening(&r, disk, &format!("power_on; nm_starts; sign_in; {saves}; sign_out; cat /disk/$file; ls -A /disk/NetworkManager"));
        assert_eq!(
            got[got.len() - 5..],
            ["[main]", "NetworkingEnabled=false", "WirelessEnabled=true", "WWANEnabled=true", "NetworkManager.state"],
            "{disk}"
        );
    }
}

#[test]
fn set_works_on_a_disk_that_takes_nothing() {
    for disk in TAKES_NOTHING {
        // yes: networking is on at once, also when the setting cannot be saved, and that is said
        let r = small_disk("gate-set-yes", NM_ON, "open\n");
        let steps = "power_on; nm_starts; gate yes set yes; login_screen; room; gate yes set yes; login_screen; heimdall-net-gate get";
        assert_eq!(
            evening(&r, disk, steps),
            [
                "power-on: - | off* | on open | gated",
                "NetworkManager starts: off | off* | on open | gated",
                "yes (exit 1): on | on | on open | -",
                "login screen: off | off* | on open | gated",
                "yes: on | on | on open | -",
                "login screen: on | on | on open | -",
                r#"{"connect_before_signin":true,"source":"setting","signed_in":false,"gated":false,"held":null}"#,
            ],
            "{disk}"
        );
        let text = "networking is on (NetworkManager), but the setting could not be saved, so it goes off again once nobody is signed in: \
                    /etc/heimdall/net-before-signin: ";
        assert!(said(&r).contains(text), "{disk}: {}", said(&r));

        // no: without the setting nothing is changed
        let r = small_disk("gate-set-no", NM_ON, "open\n");
        r.write(SETTING, "yes\n");
        let steps = "power_on; nm_starts; sign_in; gate no set no; sign_out; sign_in; gate yes set yes; room; gate no set no; sign_out";
        assert_eq!(
            evening(&r, disk, steps),
            [
                "power-on: - | on | on open | -",
                "NetworkManager starts: on | on | on open | -",
                "sign-in: on | on | on open | -",
                "no (exit 1): on | on | on open | -",
                "sign-out: on | on | on open | -",
                "sign-in: on | on | on open | -",
                // (what the setting says already need not be saved)
                "yes: on | on | on open | -",
                "no: on | on | on open | -",
                "sign-out: off | off | off gated | -",
            ],
            "{disk}"
        );
        assert!(said(&r).contains("the setting could not be saved, so nothing was changed: /etc/heimdall/net-before-signin: "));
    }
}

/// The setting is on again, and the disk still says what the gate held when the computer was switched off.
#[test]
fn boot_lets_go_on_a_disk_that_takes_nothing() {
    for disk in TAKES_NOTHING {
        let r = small_disk("gate-let-go-full", NM_OFF, "gated\n");
        r.write(SETTING, "yes\n");
        assert_eq!(
            evening(&r, disk, "power_on; nm_starts; login_screen; room; login_screen; power_on"),
            [
                "power-on: - | on* | off gated | open",
                "NetworkManager starts: on | on* | off gated | open",
                "login screen: on | on* | off gated | open",
                "login screen: on | on | on open | -",
                "power-on: - | on | on open | -",
            ],
            "{disk}"
        );
    }
}

/// Room for one of the two files only. `open` beside an "off" in NetworkManager's file is how a person's own switch looks, which
/// the gate leaves alone: with the setting on, networking would then stay off for good.
#[test]
fn the_word_on_the_disk_goes_with_networkmanagers_file() {
    let r = small_disk("gate-one-file", NM_OFF, "gated\n");
    let one = "N=\"$R/var/lib/NetworkManager\"; mount --bind \"$D/NetworkManager\" \"$N\"; mount -o remount,bind,ro \"$N\"";
    let steps = "power_on; nm_starts; sign_in; sign_out; sign_in; echo yes > /etc/heimdall/net-before-signin; power_on; nm_starts";
    assert_eq!(
        evening(&r, one, steps),
        [
            "power-on: - | off | off gated | -",
            "NetworkManager starts: off | off | off gated | -",
            "sign-in: on | on* | off gated | open",
            "sign-out: off | off | off gated | -",
            "sign-in: on | on* | off gated | open",
            "power-on: - | on* | off gated | open",
            "NetworkManager starts: on | on* | off gated | open",
        ]
    );
}

/// Neither the disk nor the memory (no nsenter, say): the boot unit fails, the word says that nothing is held, and every later
/// run tries again.
#[test]
fn what_cannot_be_held_is_said_and_tried_again() {
    for disk in TAKES_NOTHING {
        let r = small_disk("gate-nowhere", NM_ON, "open\n");
        r.tool("nsenter", "echo 'nsenter: not today' >&2\nexit 1\n");
        let steps = "power_on; nm_starts; login_screen; login_screen; sign_in; lock; sign_out; room; login_screen; sign_in";
        let held_in = "heimdall-net-gate get | grep -o '\"in\":[^,]*'";
        assert_eq!(
            evening(&r, disk, steps),
            [
                "power-on (exit 1): - | on | on open | open?",
                "NetworkManager starts: on | on | on open | open?",
                "login screen (exit 1): off | on | on open | open?",
                "login screen (exit 1): off | on | on open | open?",
                "sign-in: on | on | on open | -",
                "lock: on | on | on open | -",
                "sign-out (exit 1): off | on | on open | open?",
                "login screen: off | off | off gated | -",
                "sign-in: on | on | on open | -",
            ],
            "{disk}"
        );
        assert!(said(&r).contains("networking could not be held off for NetworkManager's next start: "), "{disk}: {}", said(&r));
        assert!(said(&r).contains("; in memory: nsenter: not today\n"), "{disk}: {}", said(&r));
        // someone signs in just then: looked at again, as ever
        let r = small_disk("gate-nowhere-meanwhile", NM_ON, "open\n");
        r.tool("nsenter", "[ -e /run/late ] && printf 'STATE=active\\nCLASS=user\\n' > /run/systemd/sessions/4\nexit 1\n");
        assert_eq!(
            evening(&r, disk, "power_on; nm_starts; sign_in; : > /run/late; sign_out")[2..],
            ["sign-in: on | on | on open | -", "sign-out: on | on | on open | -"],
            "{disk}"
        );
        // networks may have connected in the meantime: who signs in is told so, also when a later run could hold them
        let r = small_disk("gate-nowhere-room", NM_ON, "open\n");
        r.tool("nsenter", "exit 1\n");
        let got = evening(&r, disk, &format!("power_on; nm_starts; room; login_screen; {held_in}; sign_in; sign_out; {held_in}"));
        assert_eq!(got[2..4], ["login screen: off | off | off gated | -", "\"in\":\"nowhere\""], "{disk}");
        assert_eq!(got[5..], ["sign-out: off | off | off gated | -", "\"in\":\"disk\""], "{disk}");
        // ... in memory as much as on the disk
        let r = small_disk("gate-nowhere-memory", NM_ON, "open\n");
        r.tool("nsenter", &format!("[ -e /run/works ] || exit 1\n{CUT}{NSENTER}"));
        let steps = format!("power_on; nm_starts; : > /run/works; login_screen; {held_in}; sign_in; sign_out; {held_in}");
        let got = evening(&r, disk, &steps);
        assert_eq!(got[2..4], ["login screen: off | off* | on open | gated", "\"in\":\"nowhere\""], "{disk}");
        assert_eq!(got[5..], ["sign-out: off | off* | on open | gated", "\"in\":\"memory\""], "{disk}");
        // a person is let onto the network all the same, whatever NetworkManager's next start would read
        let r = small_disk("gate-nowhere-on", NM_OFF, "gated\n");
        r.tool("nsenter", "exit 1\n");
        assert_eq!(
            evening(&r, disk, "power_on; nm_starts; sign_in; lock; sign_out")[2..],
            ["sign-in: on | off | off gated | open", "lock: on | off | off gated | open", "sign-out: off | off | off gated | -"],
            "{disk}"
        );
    }
}

/// Each run cut off before and after everything it asks of others: the next run, for the same people or for others, leaves all as
/// it would have been.
#[test]
fn a_run_cut_off_half_way_is_put_right_by_the_next_one() {
    let points = ["nmcli-before", "nmcli-after", "mount-before", "mount-after", "umount-before", "umount-after"];
    // (what came before, the run that is cut off, what can come next: the same people, others, or the power goes too and the
    // setting is on at the next start, when an "off" on the disk must still be known as the gate's own)
    let on = "echo yes > /etc/heimdall/net-before-signin; power_on; nm_starts";
    let runs = [
        (":", "power_on", ["nm_starts; login_screen", "nm_starts; sign_in", on]),
        ("power_on; nm_starts", "sign_in", ["lock", "sign_out", on]),
        ("power_on; nm_starts; sign_in", "sign_out", ["login_screen", "sign_in", on]),
    ];
    let reached = std::sync::Mutex::new(std::collections::BTreeSet::new());
    std::thread::scope(|threads| {
        for disk in [GOOD, FULL, READ_ONLY] {
            for (nm, word) in [(NM_ON, "open\n"), (NM_OFF, "gated\n")] {
                let reached = &reached;
                threads.spawn(move || {
                    let r = small_disk("gate-cut", nm, word);
                    for (before, run, next) in runs.into_iter().flat_map(|(b, r, next)| next.map(|n| (b, r, n))) {
                        let whole = evening(&r, disk, &format!("{before}; {run}; {next}"));
                        for point in points {
                            let cut = format!("{before}; echo {point} > /run/cut; {run}; rm /run/cut && echo 'not cut off'; {next}");
                            let cut = evening(&r, disk, &cut);
                            assert_eq!(cut.last(), whole.last(), "{disk}, {word:?}: {run} cut off at {point}, then {next}: {cut:#?}");
                            if !cut.contains(&"not cut off".to_string()) {
                                reached.lock().unwrap().insert(point);
                            }
                        }
                    }
                });
            }
        }
    });
    assert_eq!(reached.into_inner().unwrap().len(), points.len(), "every point was one of a run's");
}

/// NetworkManager stops and leaves its interfaces as they are, with their addresses (HEI-135). `lan` and `lan.7`, which lies on
/// it, are its own, `mine` is not; `where` says which of them are on and have one.
const LEFT: &str = r#"
ip link add lan type veth peer name far; ip link add link lan name lan.7 type vlan id 7; ip link add mine type bridge; ip link set far up
n=1; for i in lan lan.7 mine; do ip link set $i up; ip address add 192.0.2.$n/32 dev $i; n=$((n+1)); done
mkdir -p /run/NetworkManager/devices
for i in lan lan.7 mine lo; do
  { echo '[device]'; [ $i = mine ] || echo managed=true; echo nm-owned=false; } > /run/NetworkManager/devices/$(ip -o link show dev $i | cut -d: -f1)
done
where() { for i in lan lan.7 mine; do
  ip -o link show dev $i up | grep -q . && printf '%s on ' $i; ip -o address show dev $i | grep -q 'inet ' && printf '%s has one ' $i; done; echo; }
rescue() { rm -f /run/nm $sessions/*; gate 'NetworkManager has stopped' shutdown; where; }
"#;
const ALL_LEFT: &str = "lan on lan has one lan.7 on lan.7 has one mine on mine has one ";
const TAKEN: &str = "mine on mine has one ";

/// Into rescue mode and back (`systemctl isolate`): NetworkManager comes up with networking off and touches nothing, so the gate
/// takes away what the last one left. Otherwise the computer is reached from outside with nobody signed in.
#[test]
fn no_address_is_left_when_networkmanager_starts_gated() {
    for disk in [GOOD, FULL, READ_ONLY] {
        let r = small_disk("gate-rescue", NM_OFF, "gated\n");
        let got = evening(&r, disk, &format!("power_on; nm_starts; sign_in; {LEFT} rescue; gate back boot; where; nm_starts; sign_in"));
        assert_eq!(got[3..6], [got[3].as_str(), ALL_LEFT, "back: - | off | off gated | -"], "{disk}");
        assert_eq!(got[6], TAKEN, "{disk}");
        assert!(got[8].starts_with("sign-in: on | on"), "{disk}: {got:?}");
    }
    // with the setting on nothing is taken away, there or at any other time
    let r = small_disk("gate-rescue-on", NM_ON, "open\n");
    r.write(SETTING, "yes\n");
    let got = evening(&r, GOOD, &format!("power_on; nm_starts; {LEFT} sign_in; sign_out; where; rescue; gate back boot; where"));
    assert_eq!([got[4].as_str(), &got[6], &got[8]], [ALL_LEFT; 3], "{got:?}");
}

/// What has an address before the gate ran for the first time was brought up for the start itself (a disk on the network).
#[test]
fn the_first_start_takes_no_address_away() {
    let r = small_disk("gate-first-start", NM_ON, "open\n");
    assert_eq!(evening(&r, GOOD, &format!("{LEFT} power_on; where")), ["power-on: - | off | off gated | -", ALL_LEFT]);
}

/// The last person signs out while NetworkManager does not run: nobody else takes its addresses away.
#[test]
fn a_sign_out_without_networkmanager_leaves_no_address_either() {
    let r = small_disk("gate-stopped", NM_OFF, "gated\n");
    let got = evening(&r, GOOD, &format!("power_on; nm_starts; sign_in; {LEFT} rm /run/nm; lock; where; sign_out; where"));
    assert_eq!(got[3..], ["lock: - | on | on open | -", ALL_LEFT, "sign-out: - | off | off gated | -", TAKEN]);
    // one that runs takes them away itself: it is asked, and nothing else is done
    let r = small_disk("gate-runs", NM_OFF, "gated\n");
    let got = evening(&r, GOOD, &format!("power_on; nm_starts; sign_in; {LEFT} sign_out; where"));
    assert_eq!(got[3..], ["sign-out: off | off | off gated | -", ALL_LEFT]);
    assert!(!r.calls().contains("nsenter"), "{}", r.calls());
}

#[test]
fn addresses_that_cannot_be_taken_away_are_said_and_tried_again() {
    let r = small_disk("gate-addresses", NM_OFF, "gated\n");
    r.tool("nsenter", &format!("[ ! -e /run/broken ] || {{ echo 'nsenter: not today' >&2; exit 1; }}\n{NSENTER}"));
    let held = "heimdall-net-gate get | grep -o '\"gated.*'";
    let steps = format!(
        "power_on; nm_starts; sign_in; {LEFT} rescue; : > /run/broken; gate back boot; {held}; nm_starts; rm /run/broken\n\
         login_screen; where; {held}"
    );
    assert_eq!(
        evening(&r, GOOD, &steps)[5..],
        [
            "back (exit 1): - | off | off gated | open?",
            r#""gated":false,"held":{"in":"nowhere","why":"nsenter: not today"}}"#,
            "NetworkManager starts: off | off | off gated | open?",
            "login screen: off | off | off gated | -",
            TAKEN,
            r#""gated":true,"held":{"in":"nowhere","why":"nsenter: not today"}}"#,
        ]
    );
    assert!(said(&r).contains("the addresses NetworkManager left behind could not be taken away: nsenter: not today\n"), "{}", said(&r));
}

/// The power goes between the gate's word and NetworkManager's file, and the run at the next start is ended before it does
/// anything: the word says that networking is held off, and it is not.
#[test]
fn the_word_alone_holds_nothing_off() {
    let r = small_disk("gate-word-alone", NM_ON, "gated\n");
    let held = "heimdall-net-gate get | grep -o '\"gated.*'";
    let why = "NetworkManager's state file said that networking is on";
    assert_eq!(
        evening(&r, GOOD, &format!("nm_starts; login_screen; {held}; login_screen; sign_in; sign_out; {held}")),
        [
            "NetworkManager starts: on | on | on gated | -",
            "login screen: off | off | off gated | -",
            &format!(r#""gated":true,"held":{{"in":"nowhere","why":"{why}"}}}}"#),
            "login screen: off | off | off gated | -",
            "sign-in: on | on | on open | -",
            "sign-out: off | off | off gated | -",
            r#""gated":true,"held":{"in":"disk","why":null}}"#,
        ]
    );
    assert_eq!(asked(&r), ["networking off", "networking on", "networking off"]);
}

/// Switched off out of a session, a computer leaves a disk that says on and open. Marked at power-off, its next start writes
/// nothing, so a disk that has filled up or comes up read-only does not matter to it.
#[test]
fn at_power_off_the_next_start_is_marked() {
    let r = small_disk("gate-power-off", NM_ON, "open\n");
    let steps = "power_on; nm_starts; sign_in; rm /run/nm; gate power-off shutdown; cat /dev/zero > /disk/full; power_on; nm_starts";
    assert_eq!(
        evening(&r, GOOD, steps),
        [
            "power-on: - | off | off gated | -",
            "NetworkManager starts: off | off | off gated | -",
            "sign-in: on | on | on open | -",
            "power-off: - | off | off gated | -",
            "power-on: - | off | off gated | -",
            "NetworkManager starts: off | off | off gated | -",
        ]
    );
    assert!(!said(&r).contains("takes nothing"), "{}", said(&r));
    for disk in TAKES_NOTHING {
        // the disk takes the mark no more than anything else: no error, the next start holds in memory
        let r = small_disk("gate-power-off-full", NM_ON, "open\n");
        assert_eq!(
            evening(&r, disk, "power_on; nm_starts; sign_in; rm /run/nm; gate power-off shutdown; power_on")[3..],
            ["power-off: - | on | on open | -", "power-on: - | off* | on open | gated"],
            "{disk}"
        );
        assert!(said(&r).contains("the next start is not marked yet: /var/lib/heimdall-net-gate/state: "), "{disk}: {}", said(&r));
        // a session on a copy that says on: it goes, and what is under it says off already
        let r = small_disk("gate-power-off-copy", NM_OFF, "gated\n");
        assert_eq!(
            evening(&r, disk, "power_on; nm_starts; sign_in; rm /run/nm; gate power-off shutdown")[3..],
            ["power-off: - | off | off gated | open"],
            "{disk}"
        );
    }
}

/// A restart of the programs alone (systemctl soft-reboot) keeps /run: what the last evening left there is not this one's.
#[test]
fn a_start_forgets_what_the_last_one_kept_in_memory() {
    let old =
        "mkdir -p /run/heimdall-net-gate; echo 'gated?' > /run/heimdall-net-gate/state; echo '{\"in\": \"memory\", \"why\": \"old\"}' \
               > /run/heimdall-net-gate/held.json; gate power-on boot; heimdall-net-gate get";
    let r = small_disk("gate-soft", NM_OFF, "gated\n");
    assert_eq!(
        evening(&r, READ_ONLY, old),
        [
            "power-on: - | off | off gated | -",
            r#"{"connect_before_signin":false,"source":"setting","signed_in":false,"gated":true,"held":{"in":"disk","why":null}}"#,
        ]
    );
    let r = small_disk("gate-soft-on", NM_ON, "open\n");
    r.write(SETTING, "yes\n");
    assert_eq!(
        evening(&r, READ_ONLY, old),
        [
            "power-on: - | on | on open | -",
            r#"{"connect_before_signin":true,"source":"setting","signed_in":false,"gated":false,"held":null}"#,
        ]
    );
}

/// NetworkManager's key and its date (part of what a DHCP server knows the computer by), Wi-Fi switched off, the folder's
/// mode: as on the disk. And whatever the umask of who runs the gate, every account may read what is there to be read.
#[test]
fn the_copy_is_networkmanagers_folder_as_it_was() {
    let r = small_disk("gate-copy", "[main]\nNetworkingEnabled=true\nWirelessEnabled=false\n", "open\n");
    r.mkdir("/var/lib/NetworkManager", 0o700).write_mode("/var/lib/NetworkManager/secret_key", "key", 0o600);
    r.sh("touch -d @1000000000 \"$R/var/lib/NetworkManager/secret_key\"");
    let steps =
        "umask 077; power_on; cd /var/lib/NetworkManager; stat -c '%a %n' . *; stat -c %Y secret_key; cat secret_key *.state; echo\n\
                 cd /run/heimdall-net-gate; stat -c '%a %n' . *";
    let got = evening(&r, READ_ONLY, steps);
    assert_eq!(
        got[1..],
        [
            "700 .",
            "644 NetworkManager.state",
            "600 secret_key",
            "1000000000",
            "key[main]",
            "NetworkingEnabled=false",
            "WirelessEnabled=false",
            "",
            "755 .",
            "700 NetworkManager",
            "644 held.json",
            // (whoever can open a file can hold a lock on it: this one keeps the gate waiting)
            "600 lock",
            "644 state",
        ]
    );
}

#[test]
fn one_run_waits_for_another() {
    let r = small_disk("gate-lock", NM_ON, "open\n");
    let steps = "power_on; nm_starts; flock /run/heimdall-net-gate/lock sh -c 'echo held; : > /run/held; sleep 1; echo let go of' &\n\
                 while [ ! -e /run/held ]; do sleep 0.01; done; sign_in; wait";
    assert_eq!(evening(&r, GOOD, steps)[2..], ["held", "let go of", "sign-in: on | on | on open | -"]);
}

/// Where a person sees it: `get`, for Settings (the four older fields as ever), and the journal, as an error.
#[test]
fn what_held_networking_off_is_said() {
    for (disk, why) in [(FULL, "No space left on device (os error 28)"), (READ_ONLY, "Read-only file system (os error 30)")] {
        let r = small_disk("gate-said", NM_ON, "open\n");
        let steps = "touch /run/journal; export JOURNAL_STREAM=$(stat -c %d:%i /run/journal); heimdall-net-gate boot 2> /run/journal\n\
                     cat /run/journal; tell() { gate \"$@\" > /dev/null; heimdall-net-gate get; }; nm_starts > /dev/null\n\
                     tell sync; sign_in > /dev/null; tell sync; room; sign_out > /dev/null; tell sync; sign_in > /dev/null; tell sync";
        let get = |signed_in: bool, gated: bool, held: &str| {
            format!(
                "{{\"connect_before_signin\":false,\"source\":\"setting\",\"signed_in\":{signed_in},\"gated\":{gated},\"held\":{held}}}"
            )
        };
        let file = format!("{NM_STATE}: {why}");
        let memory = format!("{{\"in\":\"memory\",\"why\":\"{file}\"}}");
        assert_eq!(
            evening(&r, disk, steps),
            [
                format!("<3>heimdall-net-gate: the disk takes nothing ({file}): networking is held off in memory until someone signs in"),
                get(false, true, &memory),
                // in the session it says how it was before the sign-in, until networking is held off the next time
                get(true, false, &memory),
                get(false, true, "{\"in\":\"disk\",\"why\":null}"),
                get(true, false, "null"),
            ],
            "{disk}"
        );
    }
    let r = small_disk("gate-said-nowhere", NM_ON, "open\n");
    r.tool("nsenter", "echo 'nsenter: not today' >&2\nexit 1\n");
    let got = evening(&r, READ_ONLY, "power_on; heimdall-net-gate get; cat /run/heimdall-net-gate/held.json");
    let why = format!("{NM_STATE}: Read-only file system (os error 30); in memory: nsenter: not today");
    assert!(got[1].ends_with(&format!(",\"gated\":false,\"held\":{{\"in\":\"nowhere\",\"why\":\"{why}\"}}}}")), "{got:?}");
    // the notice, for heimdall-wifi-notify
    let note: serde_json::Value = serde_json::from_str(&got[2]).unwrap();
    assert!(note["time"].as_f64().is_some_and(|t| t > 1.7e9), "{note}");
    assert_eq!((note["in"].as_str(), note["why"].as_str()), (Some("nowhere"), Some(why.as_str())));
    let message = "Networking could not be held off while nobody was signed in: this computer may have been on a network. Make room on \
                   the disk, or find out why it is read-only. (";
    assert!(note["message"].as_str().is_some_and(|m| m.starts_with(message)), "{note}");
}
