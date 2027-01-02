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
        serde_json::json!({"connect_before_signin": true, "source": "built-in", "signed_in": false, "gated": null, "held": null, "disk": null})
    );
    // the operating system's default
    r.write("/etc/os-default", "no\n");
    assert_eq!(
        read(&r),
        serde_json::json!({"connect_before_signin": false, "source": "os", "signed_in": false, "gated": null, "held": null, "disk": null})
    );
    // the setting wins, and the rest of what the gate sees
    r.write(SETTING, "yes\n");
    r.write(WORD, "open\n");
    session(&r, "3", "user", "active");
    assert_eq!(
        read(&r),
        serde_json::json!({"connect_before_signin": true, "source": "setting", "signed_in": true, "gated": false, "held": null, "disk": null})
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
# (started with networking off it lets go of every interface)
nm_starts() { says /var/lib/$file | sed s/-/on/ > /run/nm; [ "$(cat /run/nm)" = on ] || rm -f /run/NetworkManager/devices/*; look 'NetworkManager starts'; }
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

/// ... with this before it nothing can be mounted while /run/no-mount is there.
const NO_MOUNT: &str = "[ \"$2\" != mount ] || [ ! -e /run/no-mount ] || { cat /run/no-mount >&2; exit 32; }\n";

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
    evening_on(r, disk, steps, false)
}

/// ... `made_up`: with the /proc/1/mountinfo and the /sys that the root has of its own (a process namespace for it alone).
fn evening_on(r: &Root, disk: &str, steps: &str, made_up: bool) -> Vec<String> {
    let mounts = if made_up { "mount --bind \"$R/made/mountinfo\" \"$R/proc/1/mountinfo\"\n" } else { "" };
    let setup = format!(
        "D=\"$R/disk\"\nmount -t tmpfs -o size=64k,nr_inodes=40,mode=755 none \"$D\"\ncp -a \"$R/var/lib/.\" \"$D/\"\n\
         cp -a \"$R/etc/heimdall\" \"$D/etc\"\nmount --bind \"$D\" \"$R/var/lib\"\nmount --bind \"$D/etc\" \"$R/etc/heimdall\"\n\
         cp /usr/bin/mount /usr/bin/umount \"$(command -v ip)\" \"$R/opt/real/\"\nmount --bind '{}' \"$R{GATE}\"\n{mounts}{disk}\n",
        rust_bin().display()
    );
    let o = opts(Opts { setup, net: true, pid: made_up, ..Opts::default() });
    let out = r.run_as("/usr/bin/evening", Path::new("/usr/bin/bash"), &["-c", &format!("{STEPS}\n{steps}")], &o);
    assert_eq!(out.code, 0, "{out:?}");
    out.stdout.lines().map(str::to_string).collect()
}

/// How often the gate said something over the evening.
fn said_by(r: &Root, what: &str) -> usize {
    said(r).matches(what).count()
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
                r#"{"connect_before_signin":true,"source":"setting","signed_in":false,"gated":false,"held":null,"disk":null}"#,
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

/// `ip` takes a number for an interface only where nothing is called that.
#[test]
fn an_interface_called_by_anothers_number_is_not_taken_for_it() {
    for name in
        ["ip link property add dev mine altname if$n altname enp9s0", "ip link add if$n type dummy; ip address add 192.0.2.9/32 dev if$n"]
    {
        let r = small_disk("gate-rescue-names", NM_OFF, "gated\n");
        let steps = format!(
            "power_on; nm_starts; sign_in; {LEFT} n=$(ip -o link show dev lan | cut -d: -f1); {name}; rescue; gate back boot; where"
        );
        let got = evening(&r, GOOD, &steps);
        assert_eq!(got[4..], [ALL_LEFT, "back: - | off | off gated | -", TAKEN], "{name}");
    }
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
            r#""gated":false,"held":{"in":"nowhere","why":"nsenter: not today"},"disk":null}"#,
            "NetworkManager starts: off | off | off gated | open?",
            "login screen: off | off | off gated | -",
            TAKEN,
            r#""gated":true,"held":{"in":"nowhere","why":"nsenter: not today"},"disk":null}"#,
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
            &format!(r#""gated":true,"held":{{"in":"nowhere","why":"{why}"}},"disk":null}}"#),
            "login screen: off | off | off gated | -",
            "sign-in: on | on | on open | -",
            "sign-out: off | off | off gated | -",
            r#""gated":true,"held":{"in":"disk","why":null},"disk":null}"#,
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
            r#"{"connect_before_signin":false,"source":"setting","signed_in":false,"gated":true,"held":{"in":"disk","why":null},"disk":null}"#,
        ]
    );
    let r = small_disk("gate-soft-on", NM_ON, "open\n");
    r.write(SETTING, "yes\n");
    assert_eq!(
        evening(&r, READ_ONLY, old),
        [
            "power-on: - | on | on open | -",
            r#"{"connect_before_signin":true,"source":"setting","signed_in":false,"gated":false,"held":null,"disk":null}"#,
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
            "644 shares",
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
                "{{\"connect_before_signin\":false,\"source\":\"setting\",\"signed_in\":{signed_in},\"gated\":{gated},\"held\":{held},\"disk\":null}}"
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
    assert!(got[1].ends_with(&format!(",\"gated\":false,\"held\":{{\"in\":\"nowhere\",\"why\":\"{why}\"}},\"disk\":null}}")), "{got:?}");
    // the notice, for heimdall-wifi-notify
    let note: serde_json::Value = serde_json::from_str(&got[2]).unwrap();
    assert!(note["time"].as_f64().is_some_and(|t| t > 1.7e9), "{note}");
    assert_eq!((note["in"].as_str(), note["why"].as_str()), (Some("nowhere"), Some(why.as_str())));
    let message = "Networking could not be held off while nobody was signed in: this computer may have been on a network. Make room on \
                   the disk, or find out why it is read-only. (";
    assert!(note["message"].as_str().is_some_and(|m| m.starts_with(message)), "{note}");
}

// ---- a system disk on the network (HEI-146) ----
//
// `disk0` carries the root disk, over iSCSI, and had its address before anything of the system ran; `lan` is an ordinary network of
// NetworkManager's. `systemctl` stops and starts NetworkManager, which leaves every address as it is and reads its file when it
// starts. `nft` keeps the gate's table in /run/table while there is one.

const SYSTEMCTL: &str = r#"
case "$*" in
  is-active*) [ ! -e /run/no-answer ] || exit 1; [ -e /run/nm ] && { cat /run/nm-is 2>/dev/null || echo active; } || { echo inactive; exit 3; };;
  stop*) cut_off stop-before; [ ! -e /run/no-stop ] || exit 1; rm -f /run/nm; cut_off stop-after;;
  reset-failed*) rm -f /run/starts;;
  start*NetworkManager*) cut_off start-before; [ ! -e /run/no-start ] || exit 1
    echo >> /run/starts; [ $(wc -l < /run/starts) -le 5 ] || exit 1
    # (started with networking off it has no interface in hand)
    if grep -q '^NetworkingEnabled=false$' /var/lib/NetworkManager/NetworkManager.state; then echo off > /run/nm; rm -f /run/NetworkManager/devices/*; else echo on > /run/nm; fi; cut_off start-after;;
esac
"#;
/// What else happens at some point of a run, once: /run/at-POINT.
const AT: &str = "at() { [ ! -e /run/at-$1 ] || { mv /run/at-$1 /run/now; . /run/now; }; }\n";
const NFT: &str = r#"
[ ! -e /run/no-nft ] || { echo 'nft: not today' >&2; exit 1; }
cut_off nft-before
case "$1" in
  -f) cp "$2" /run/table;;
  'add table inet heimdall_net_gate; delete table inet heimdall_net_gate') rm -f /run/table;;
  *) echo "nft: $*" >&2; exit 1;;
esac
at nft
cut_off nft-after
"#;
/// (the interfaces of a test are no devices of a computer: that is said for two of them)
const IP: &str = r#"
[ ! -e /run/no-ip ] || { echo 'ip: not today' >&2; exit 127; }
[ "$1" != -d ] || { /opt/real/ip "$@" | sed -E "/: (disk0|other|enp0s5|if[0-9]+)[:@]/s/$/ parentbus virtio parentdev virtio4/; /: disk0:/s/\$/$(sed 's/^/ permaddr /' /run/permaddr 2>/dev/null)/"; at links; exit; }
[ "$2 $3" != "route get" ] || { cut_off route; at route; /opt/real/ip "$@"; code=$?; at answer; exit $code; }
[ "$1 $2" != "address change" ] || [ ! -e /run/no-last ] || { echo 'ip: not today' >&2; exit 2; }
step=
case "$1 $2" in
  'address change') step=last;;
  'address flush') step=flush;;
  'link set') [ -e /run/no-take ] || step=down;;
esac
[ -z "$step" ] || { cut_off $step-before; /opt/real/ip "$@"; code=$?; cut_off $step-after; exit $code; }
[ "$*" != "-o link show" ] || { /opt/real/ip "$@"; at list; exit; }
[ "$1 $2" != "link set" ] || [ ! -e /run/no-take ] || { echo 'ip: not today' >&2; exit 2; }
exec /opt/real/ip "$@"
"#;
/// The networks at power-on, and NetworkManager's own one once it has run; `net` says what has an address, and the table.
const NETS: &str = r#"
ip link add disk0 type dummy; ip link set disk0 up; ip link add other type dummy; ip link set other up
ip address add 192.0.2.7/24 dev disk0 valid_lft 500 preferred_lft 400
lan_up() {
  ip link add lan type veth peer name far1 2>/dev/null; ip link set far1 up; ip link set lan up; ip address replace 198.51.100.2/24 dev lan
  mkdir -p /run/NetworkManager/devices
  for i in lan disk0; do printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev $i | cut -d: -f1); done
}
net() {
  for i in disk0 lan other; do ip -o address show dev $i 2>/dev/null | grep -q 'inet ' && printf '%s ' $i; done
  ip -o address show dev disk0 | grep -q 'inet .*forever' && printf 'lasts '
  [ ! -e /run/table ] || printf 'limited '
  echo
}
about() { heimdall-net-gate get | sed 's/.*"disk"://; s/}$//'; }
"#;
const KEPT: &str = r#"{"kept": ["disk0"], "limited": true, "unclear": []}"#;

const SESSION: &str = "/sys/devices/platform/host6/session1";

fn disk_on_the_network(tag: &str) -> Root {
    let r = small_disk(tag, NM_ON, "open\n");
    r.tool("systemctl", &format!("{CUT}{SYSTEMCTL}")).tool("nft", &format!("{CUT}{AT}{NFT}")).tool("ip", &format!("{CUT}{AT}{IP}"));
    r.write("/made/mountinfo", "31 1 8:0 / / rw,relatime shared:1 - ext4 /dev/sda rw\n");
    r.mkdir("/sys/class/iscsi_session", 0o755);
    r.symlink("../../devices/platform/host6/session1/target6:0:0/6:0:0:0/block/sda", "/sys/dev/block/8:0");
    r.write(&format!("{SESSION}/target6:0:0/6:0:0:0/block/sda/size"), "2097152\n");
    r.write(&format!("{SESSION}/iscsi_session/session1/state"), "LOGGED_IN\n");
    r.write("/sys/devices/platform/host6/scsi_host/host6/proc_name", "iscsi_tcp\n");
    r.write("/sys/devices/platform/host6/iscsi_host/host6/ipaddress", "192.0.2.7\n");
    r.write("/sys/devices/platform/host6/iscsi_host/host6/netdev", "(null)\n");
    for (file, says) in [("address", "192.0.2.1"), ("port", "3260"), ("persistent_address", "192.0.2.1"), ("persistent_port", "3260")] {
        r.write(&format!("{SESSION}/connection1:0/iscsi_connection/connection1:0/{file}"), format!("{says}\n"));
    }
    r
}

/// The programs that changed something, in order: what NetworkManager was told, the table, the disk's address.
fn changes(r: &Root) -> Vec<&'static str> {
    let calls = r.calls();
    let of = |l: &str| match l {
        l if l.starts_with("nmcli") => Some("nmcli"),
        l if l.starts_with("nft") => Some("table"),
        l if l.starts_with("ip address change") => Some("lasting"),
        l if l.starts_with("ip address flush") => Some("others"),
        l if l.starts_with("systemctl stop") => Some("stop"),
        l if l.starts_with("systemctl start NetworkManager") => Some("start"),
        _ => None,
    };
    calls.lines().filter_map(of).collect()
}

#[test]
fn a_disk_on_the_network_keeps_its_connection_and_nothing_else_does() {
    let r = disk_on_the_network("gate-disk");
    let steps = format!(
        "{NETS} power_on; net; about; nm_starts; login_screen; net; sign_in; lan_up; net; about; lock; sign_out; net; about; lock; net; \
         sign_in; net; rm -f /run/nm $sessions/*; lan_up; gate 'soft reboot' boot; net; nm_starts"
    );
    let open = KEPT.replace("true", "false");
    assert_eq!(
        evening_on(&r, GOOD, &steps, true),
        [
            "power-on: - | off | off gated | -",
            "disk0 lasts limited ",
            KEPT,
            "NetworkManager starts: off | off | off gated | -",
            "login screen: off | off | off gated | -",
            "disk0 lasts limited ",
            "sign-in: on | on | on open | -",
            "disk0 lan lasts ",
            &open,
            "lock: on | on | on open | -",
            "sign-out: off | off | off gated | -",
            "disk0 lasts limited ",
            KEPT,
            "lock: off | off | off gated | -",
            "disk0 lasts limited ",
            "sign-in: on | on | on open | -",
            "disk0 lasts ",
            "soft reboot: - | off | off gated | -",
            "disk0 lasts limited ",
            "NetworkManager starts: off | off | off gated | -",
        ]
    );
    // the table before NetworkManager goes, and away after it is back; it is never asked to switch networking off
    let into = ["stop", "start", "table"];
    // (what the start switched on beside the disk's interface goes once)
    let (into, out) = (&into, ["table", "stop", "others", "start"]);
    let all = [&["table", "lasting", "others"][..], into, &out, into, &["table", "others"]].concat();
    assert_eq!(changes(&r), all, "{}", r.calls());
    assert!(["could not", "couldn't", "isn't kept"].iter().all(|words| !said(&r).contains(words)), "{}", said(&r));
}

/// Unlocking a disk from afar leaves an address at the start too: the disk is this computer's own, so nothing is different from
/// any other computer, and NetworkManager is never started anew.
#[test]
fn an_address_left_over_from_the_start_keeps_nothing() {
    let r = disk_on_the_network("gate-left-over");
    // (the iSCSI disk is there too, for something else)
    r.write("/made/mountinfo", "31 1 254:0 / / rw - ext4 /dev/vda rw\n57 31 8:0 / /srv rw - ext4 /dev/sda rw\n");
    r.symlink("../../devices/pci0000:00/0000:00:03.0/virtio2/block/vda", "/sys/dev/block/254:0");
    r.write("/sys/devices/pci0000:00/0000:00:03.0/virtio2/block/vda/size", "8388608\n");
    let steps =
        format!("{NETS} power_on; about; nm_starts; sign_in; lan_up; sign_out; rm /run/nm; gate back boot; net; sign_in; sign_out; about");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!((got[1].as_str(), got[6].as_str(), got.last().unwrap().as_str()), ("null", "", "null"), "{got:?}");
    assert!(!r.calls().contains("systemctl") && !r.calls().contains("nft"), "{}", r.calls());
    assert_eq!(asked(&r), ["networking on", "networking off", "networking on", "networking off"]);
    assert!(!r.calls().contains("address change"), "{}", r.calls());
}

/// A disk whose connection came later, or cannot be told: as on every other computer, and said in all places.
#[test]
fn a_disk_whose_connection_is_not_known_is_said() {
    let why = "sda (iSCSI): the interface to its server had no address yet at startup";
    let r = disk_on_the_network("gate-unclear");
    let steps = format!("{NETS} ip link set other down; ip address flush dev disk0; power_on; nm_starts; ip address add 192.0.2.7/24 dev disk0; sign_in; lan_up; sign_out; about; set_no() {{ gate no set no; }}; set_no");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3], "sign-out: off | off | off gated | -");
    assert_eq!(got[4], format!("{{\"kept\": [], \"limited\": false, \"unclear\": [\"{why}\"]}}"));
    assert_eq!(asked(&r), ["networking on", "networking off"], "{}", r.calls());
    assert!(!r.calls().contains("nft"), "{}", r.calls());
    for (words, then) in [
        ("the system may need a disk on the network whose connection isn't kept", "If it does, turn on \"Connect before sign-in\"."),
        (
            "the next time you log out, your computer may lose a disk that the system needs",
            "To prevent that, turn on \"Connect before sign-in\" again.",
        ),
    ] {
        let line = format!("heimdall-net-gate: {words}: {why}. {then}\n");
        assert!(said(&r).contains(&line), "{words}: {}", said(&r));
    }
}

#[test]
fn whatever_fails_the_disk_keeps_its_connection() {
    let evening = |tag: &str, steps: &str| {
        let r = disk_on_the_network(tag);
        let got = evening_on(&r, GOOD, &format!("{NETS} power_on; nm_starts; sign_in; lan_up; {steps}"), true);
        (got[3..].to_vec(), said(&r), asked(&r))
    };
    // no table: said, and kept all the same
    let (got, said, asked) = evening("gate-disk-nft", ": > /run/no-nft; sign_out; net; about; sign_in; net; lock");
    assert_eq!(got[..3], ["sign-out: off | off | off gated | -", "disk0 lasts ", &KEPT.replace("true", "false")]);
    assert_eq!(got[3..], ["sign-in: on | on | on open | -", "disk0 lasts ", "lock: on | on | on open | -"]);
    assert!(said.contains("the system disk's connection stays on, but couldn't be limited to its server: nft: not today\n"), "{said}");
    // (there was no table, so nobody is told in the session that there still is one)
    assert!(!said.contains("is still limited to"), "{said}");
    assert!(asked.is_empty(), "{asked:?}");
    // ... and told to whoever signs in; the next run of the evening sets it, which does not undo that it was not there
    let why = "the system disk's connection stays on, but couldn't be limited to its server: nft: not today";
    let get = "heimdall-net-gate get | sed 's/.*\"gated\"/\"gated\"/'";
    let (left, held) = (KEPT.replace("true", "false"), format!(r#"{{"in":"nowhere","why":"{why}"}}"#));
    let says = |held: &str, disk: &str| format!(r#""gated":true,"held":{held},"disk":{disk}}}"#);
    let r = disk_on_the_network("gate-disk-nft-start");
    let steps = format!(
        "{NETS} : > /run/no-nft; power_on; net; {get}; nm_starts; login_screen; {get}; rm /run/no-nft; lock; net; {get}
         grep -o '\"message\": .*' /run/heimdall-net-gate/held.json; sign_in; lan_up; sign_out; {get}"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[..3], ["power-on: - | off | off gated | -", "disk0 lasts ", &says(&held, &left)]);
    assert_eq!(got[4..6], ["login screen: off | off | off gated | -", &says(&held, &left)]);
    assert_eq!(got[6..9], ["lock: off | off | off gated | -", "disk0 lasts limited ", &says(&held, KEPT)]);
    assert!(got[9].contains("could not be held off while nobody was signed in") && got[9].contains(why), "{got:?}");
    assert_eq!(got.last().unwrap(), &says(r#"{"in":"disk","why":null}"#, KEPT));
    assert_eq!(said_by(&r, why), 1, "{}", r.read_str("/run/said"));
    // ... also while NetworkManager does not come back
    let (got, ..) = evening("gate-disk-nft-and-start", ": > /run/no-nft; : > /run/no-start; sign_out; net; rm /run/no-nft; lock; net");
    assert_eq!(got[..2], ["sign-out: - | off | off gated | -", "disk0 lasts "]);
    assert_eq!(got[2..], ["lock (exit 1): - | off | off gated | -", "disk0 lasts limited "]);
    // NetworkManager does not come back: no network but the disk's, and the next sign-in starts it again
    let (got, said, _) = evening(
        "gate-disk-start",
        ": > /run/no-start; sign_out; net; sign_in; net; lock; rm /run/no-start; lock; net; sign_out; sign_in; net",
    );
    assert_eq!(got[..2], ["sign-out: - | off | off gated | -", "disk0 lasts limited "]);
    assert_eq!(got[2..5], ["sign-in (exit 1): - | on | on gated | gated?", "disk0 lasts ", "lock (exit 1): - | on | on gated | gated?"]);
    assert_eq!(got[5..7], ["lock: on | on | on open | -", "disk0 lasts "]);
    assert_eq!(got[7..], ["sign-out: off | off | off gated | -", "sign-in: on | on | on open | -", "disk0 lasts "]);
    assert_eq!(said.matches("couldn't start NetworkManager again").count(), 3, "{said}");
    // (the sign-out after a sign-in that did not come to its end: networking was held off until then)
    let (got, said, _) =
        evening("gate-disk-start-2", "sign_out; : > /run/no-start; sign_in; rm /run/no-start; sign_out; heimdall-net-gate get");
    assert_eq!(got[2], "sign-out: off | off | off gated | -", "{got:?}");
    assert!(got[3].contains(r#""held":{"in":"disk","why":null}"#) && !said.contains("was not held off"), "{got:?} {said}");
    // it cannot be stopped: it is not asked to switch networking off, which would take the disk's address; tried again
    let (got, said, asked) = evening("gate-disk-stop", ": > /run/no-stop; sign_out; net; rm /run/no-stop; login_screen; net");
    assert_eq!(got[..2], ["sign-out (exit 1): on | on | on open | open?", "disk0 lan lasts limited "]);
    assert_eq!(got[2..], ["login screen: off | off | off gated | -", "disk0 lasts limited "]);
    assert!(said.contains("couldn't hold networking off: couldn't stop NetworkManager\n"), "{said}");
    assert!(asked.is_empty(), "{asked:?}");
}

/// Ended at any step, out of a session or into one, the next run puts it right; the disk has its address all the while.
#[test]
fn a_run_for_the_disk_cut_off_half_way_is_put_right_by_the_next_one() {
    for at in ["nft-before", "nft-after", "stop-before", "stop-after", "start-before", "start-after"] {
        let r = disk_on_the_network("gate-disk-cut");
        let steps = format!(
            "{NETS} power_on; nm_starts; sign_in; lan_up; echo {at} > /run/cut; sign_out; net; lock; net; \
             echo {at} > /run/cut; sign_in; net; lock; net"
        );
        let got = evening_on(&r, GOOD, &steps, true);
        assert!(got[3].starts_with("sign-out (exit 137)") && got[7].starts_with("sign-in (exit 137)"), "{at}: {got:?}");
        for cut in [&got[4], &got[8]] {
            assert!(cut.starts_with("disk0 "), "{at}: {got:?}");
        }
        assert_eq!(got[5..7], ["lock: off | off | off gated | -", "disk0 lasts limited "], "{at}");
        assert_eq!(got[9..], ["lock: on | on | on open | -", "disk0 lasts "], "{at}");
        assert!(asked(&r).iter().all(|a| a != "networking off"), "{at}: {}", r.calls());
    }
}

/// systemd starts no program a sixth time within ten seconds: here NetworkManager is there again all the same.
#[test]
fn quick_sign_ins_and_sign_outs_leave_networkmanager_running() {
    let r = disk_on_the_network("gate-disk-quick");
    let steps = format!("{NETS} power_on; nm_starts; for i in 1 2 3 4 5; do sign_in; sign_out; done; sign_in");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got.last().unwrap(), "sign-in: on | on | on open | -", "{got:?}");
    assert!(!said(&r).contains("couldn't start NetworkManager again"), "{}", said(&r));
}

/// Ended on the way out, and somebody signs in next; ended at the computer's start: no table in a session, and the disk is there.
#[test]
fn a_run_for_the_disk_cut_off_is_put_right_by_a_sign_in_too() {
    for at in ["nft-before", "nft-after", "stop-before", "stop-after", "start-before", "start-after"] {
        let r = disk_on_the_network("gate-disk-cut-in");
        let steps = format!("{NETS} power_on; nm_starts; sign_in; lan_up; echo {at} > /run/cut; sign_out; sign_in; net");
        let got = evening_on(&r, GOOD, &steps, true);
        assert!(got[3].starts_with("sign-out (exit 137)"), "{at}: {got:?}");
        assert_eq!(got[4], "sign-in: on | on | on open | -", "{at}");
        assert!(got[5].starts_with("disk0 ") && !got[5].contains("limited"), "{at}: {got:?}");
    }
    for at in ["nft-before", "nft-after"] {
        for next in ["login_screen; net; sign_in; net", "sign_in; net"] {
            let r = disk_on_the_network("gate-disk-cut-start");
            let got = evening_on(&r, GOOD, &format!("{NETS} echo {at} > /run/cut; power_on; nm_starts; {next}"), true);
            assert!(got[0].starts_with("power-on (exit 137)"), "{at}: {got:?}");
            assert!(got.len() < 5 || got[3] == "disk0 lasts limited ", "{at}: {got:?}");
            assert_eq!(got[got.len() - 2], "sign-in: on | on | on open | -", "{at}");
            assert!(got.last().unwrap().starts_with("disk0 ") && !got.last().unwrap().contains("limited"), "{at}: {got:?}");
            assert!(asked(&r).iter().all(|a| a != "networking off"), "{at}: {}", r.calls());
        }
    }
}

/// An address that cannot be taken away: NetworkManager waits, stopped, for the next run, which finds by its files what is to go.
#[test]
fn addresses_that_stay_are_taken_by_the_next_run() {
    let r = disk_on_the_network("gate-disk-take");
    let steps = format!(
        "{NETS} power_on; nm_starts; sign_in; lan_up; : > /run/no-take; sign_out; rm /run/no-take; net; login_screen; net; sign_in; \
         lan_up; : > /run/no-take; sign_out; rm /run/no-take; sign_in; net"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3], "sign-out (exit 1): - | off | off gated | open?");
    assert_eq!(got[5..7], ["login screen: off | off | off gated | -", "disk0 lasts limited "], "{got:?}");
    assert_eq!(got[9], "sign-in: on | on | on open | -", "{got:?}");
    assert!(said(&r).contains("couldn't hold networking off: couldn't remove the addresses that NetworkManager left behind"));
}

/// A table that cannot be taken away at a sign-in goes with the next event of the session.
#[test]
fn a_table_that_stays_is_taken_away_by_the_next_run() {
    let r = disk_on_the_network("gate-disk-table-stays");
    let steps = format!("{NETS} power_on; nm_starts; : > /run/no-nft; sign_in; net; about; rm /run/no-nft; lock; net; about; lock");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..5], ["disk0 lasts limited ", KEPT]);
    assert_eq!(got[6..8], ["disk0 lasts ", &KEPT.replace("true", "false")]);
    assert!(said(&r).contains("the system disk's connection is still limited to its server: nft: not today\n"), "{}", said(&r));
    assert_eq!(changes(&r).iter().filter(|c| **c == "table").count(), 3, "{}", r.calls());
    assert_eq!(changes(&r).iter().filter(|c| **c == "stop").count(), 1, "NetworkManager is left alone: {}", r.calls());
}

/// Another network with a better way to the server came up in the session (Wi-Fi in the same house): it goes, and the interface that
/// carried the disk from the start is the one to keep.
#[test]
fn a_better_way_that_came_later_does_not_cost_the_disk_its_connection() {
    let nfs = "31 1 0:46 / / rw - nfs4 192.0.2.1:/ rw,vers=4.2,proto=tcp,clientaddr=192.0.2.7,addr=192.0.2.1\n";
    let nfs3 = "31 1 0:46 / / rw - nfs 192.0.2.1:/ rw,vers=3,proto=tcp,addr=192.0.2.1\n";
    for root in ["31 1 8:0 / / rw - ext4 /dev/sda rw\n", nfs, nfs3] {
        let r = disk_on_the_network("gate-disk-better-way");
        r.write("/made/mountinfo", root);
        let steps = format!(
            "{NETS} ip address flush dev disk0; ip address add 192.0.2.7/24 dev disk0 metric 1024; power_on; nm_starts; sign_in; lan_up
             ip address change 192.0.2.7/24 dev disk0 metric 1024; ip link set other up; ip address add 192.0.2.50/24 dev other metric 600
             printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev other | cut -d: -f1)
             ip -o route get 192.0.2.1 | grep -o 'dev [a-z0-9]*'; sign_out; net; about"
        );
        let got = evening_on(&r, GOOD, &steps, true);
        assert_eq!(got[3..], ["dev other", "sign-out: off | off | off gated | -", "disk0 lasts limited ", KEPT], "{root}");
        assert!(asked(&r).is_empty(), "{root}: {}", r.calls());
    }
}

/// The same with a connection that is tied to its card by name, over IPv6: asked for the way from an address and out of a card at once,
/// the kernel names the better one all the same.
#[test]
fn a_better_way_does_not_cost_a_disk_tied_to_its_card_its_connection() {
    let r = disk_on_the_network("gate-disk-better-way-6");
    r.write("/sys/devices/platform/host6/iscsi_host/host6/netdev", "disk0\n");
    r.write("/sys/devices/platform/host6/iscsi_host/host6/ipaddress", "2001:db8::7\n");
    for file in ["address", "persistent_address"] {
        r.write(&format!("{SESSION}/connection1:0/iscsi_connection/connection1:0/{file}"), "2001:db8::1\n");
    }
    let steps = format!(
        "{NETS} ip address add 2001:db8::7/64 dev disk0 metric 1024 nodad; power_on; nm_starts; sign_in; lan_up
         ip link set other up; ip address add 2001:db8::50/64 dev other metric 600 nodad
         printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev other | cut -d: -f1)
         ip -o route get 2001:db8::1 from 2001:db8::7 oif disk0 | grep -o 'dev [a-z0-9]*'; sign_out; about
         ip -o -6 address show scope global | cut -d' ' -f2"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..], ["dev other", "sign-out: off | off | off gated | -", KEPT, "disk0"]);
}

/// Two cards that the start-up image both set up in one network, and a system on a share: the route names the other card once that one
/// has the better way, and the connection still comes from the first one's address.
#[test]
fn a_share_keeps_the_card_it_was_mounted_over() {
    let share = |options: &str| format!("31 1 0:46 / / rw - nfs4 192.0.2.1:/ rw,vers=4.2,proto=tcp,{options}addr=192.0.2.1\n");
    // (`clientaddr` is not always said)
    let (shorter, narrower) = (
        "ip address replace 192.0.2.50/24 dev other metric 100",
        "ip address add 192.0.2.50/24 dev other; ip route add 192.0.2.1/32 dev other",
    );
    for (options, better) in [("clientaddr=192.0.2.7,", shorter), ("clientaddr=0.0.0.0,", shorter), ("", shorter), ("", narrower)] {
        let r = disk_on_the_network("gate-disk-share-two-cards");
        r.write("/made/mountinfo", share(options));
        let steps = format!(
            "{NETS} ip address flush dev disk0; ip address add 192.0.2.7/24 dev disk0 metric 1024; ip address add 192.0.2.50/24 dev other metric 2048
             power_on; nm_starts; sign_in; lan_up; ip address change 192.0.2.7/24 dev disk0 metric 1024; ip link set other up
             {better}; ip -o route get 192.0.2.1 | grep -o 'dev [a-z0-9]*'; sign_out; net; about"
        );
        let got = evening_on(&r, GOOD, &steps, true);
        assert_eq!(got[3], "dev other", "{options} {better}");
        assert!(
            got[5].starts_with("disk0 ") && got[6].contains("\"disk0\"") && got[6].ends_with("\"unclear\": []}"),
            "{options} {better}: {got:?}"
        );
    }
    // (the best way is one that something else carries: no other card is taken for it in silence)
    let r = disk_on_the_network("gate-disk-share-tunnel");
    r.write("/made/mountinfo", share(""));
    let steps = format!("{NETS} ip link add tun1 type dummy; ip link set tun1 up; ip address change 192.0.2.7/24 dev disk0 metric 1024; ip address add 192.0.2.60/24 dev tun1 metric 9; power_on; about");
    let got = evening_on(&r, GOOD, &steps, true);
    assert!(got[1].starts_with("{\"kept\": [], ") && got[1].contains("can't tell what the interface to its server runs over"), "{got:?}");
}

/// The same address on another card by the sign-out (a profile that is tied to no card), which the kernel lists first.
#[test]
fn an_address_that_another_card_has_too_does_not_cost_the_disk_its_connection() {
    let nfs = "31 1 0:46 / / rw - nfs4 192.0.2.1:/ rw,vers=4.2,proto=tcp,clientaddr=192.0.2.7,addr=192.0.2.1\n";
    for root in ["31 1 8:0 / / rw - ext4 /dev/sda rw\n", nfs] {
        for (metric, way) in [(600, "dev early"), (2048, "dev disk0")] {
            let r = disk_on_the_network("gate-disk-same-address");
            r.write("/made/mountinfo", root);
            let steps = format!(
                "ip link add early type dummy; {NETS} ip address flush dev disk0; ip address add 192.0.2.7/24 dev disk0 metric 1024
                 power_on; nm_starts; sign_in; lan_up; ip address change 192.0.2.7/24 dev disk0 metric 1024
                 ip link set early up; ip address add 192.0.2.7/24 dev early metric {metric}
                 printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev early | cut -d: -f1)
                 ip -o route get 192.0.2.1 | grep -o 'dev [a-z0-9]*'; sign_out; net; about; ip -o -4 address show dev early"
            );
            let got = evening_on(&r, GOOD, &steps, true);
            assert_eq!(got[3..], [way, "sign-out: off | off | off gated | -", "disk0 lasts limited ", KEPT], "{root}");
        }
    }
}

/// A share that does not say its address (NFS 3), and a second card that leads to everywhere else: that one is an ordinary network, at
/// the start and at every sign-out. A narrower way that the session added does not cost the disk its card either.
#[test]
fn a_card_that_leads_everywhere_is_not_taken_for_a_shares() {
    let r = disk_on_the_network("gate-disk-share-default");
    r.write("/made/mountinfo", "31 1 0:46 / / rw - nfs 192.0.2.1:/ rw,vers=3,proto=tcp,addr=192.0.2.1\n");
    let internet = "ip link set other up; ip address replace 203.0.113.5/24 dev other valid_lft 500 preferred_lft 400; ip route replace default via 203.0.113.1 dev other
         mkdir -p /run/NetworkManager/devices; printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev other | cut -d: -f1)";
    let steps = format!(
        "{NETS} {internet}; rm -r /run/NetworkManager; power_on; net; about; nm_starts; sign_in; lan_up; {internet}; net; sign_out; net; about
         sign_in; lan_up; {internet}; ip route add 192.0.2.1/32 via 203.0.113.1 dev other; ip -o route get 192.0.2.1 | grep -o 'dev [a-z0-9]*'; sign_out; about"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[1..3], ["disk0 lasts limited ", KEPT], "{got:?}");
    assert_eq!(got[5..9], ["disk0 lan other lasts ", "sign-out: off | off | off gated | -", "disk0 lasts limited ", KEPT], "{got:?}");
    assert_eq!(got[10], "dev other", "{got:?}");
    assert!(got[12].contains("\"disk0\"") && got[12].ends_with("\"unclear\": []}"), "{got:?}");
}

/// The start-up image called the card by another name, and the kernel goes on saying that one; a card that came later can have it by now.
#[test]
fn a_card_with_a_new_name_is_found_by_the_connections_address() {
    let off = "ip link add eth9 type dummy; ip address add 203.0.113.9/24 dev eth9";
    for another in [":", "ip link add eth9 type dummy", "ip link add eth9 type dummy; ip link set eth9 up", off] {
        let r = disk_on_the_network("gate-disk-renamed");
        r.write("/sys/devices/platform/host6/iscsi_host/host6/netdev", "eth9\n");
        let got = evening_on(&r, GOOD, &format!("{NETS} {another}; power_on; about"), true);
        assert_eq!(got[1], KEPT, "{another}");
        // ... also where the server's own address names it
        let r = disk_on_the_network("gate-disk-renamed-zone");
        r.write("/sys/devices/platform/host6/iscsi_host/host6/ipaddress", "fe80::77\n");
        for (file, says) in [("address", "fe80::1"), ("persistent_address", "fe80::1%eth9")] {
            r.write(&format!("{SESSION}/connection1:0/iscsi_connection/connection1:0/{file}"), format!("{says}\n"));
        }
        let steps = format!(
            "{NETS} ip address add 203.0.113.5/24 dev other; ip address add fe80::77/64 dev other nodad; {another}; power_on; about"
        );
        assert_eq!(evening_on(&r, GOOD, &steps, true)[1], KEPT.replace("disk0", "other"), "{another}");
    }
}

/// Cards that somebody has called "if2" and the like: a number is one card's, and that name another's.
#[test]
fn a_card_called_by_anothers_number_is_not_taken_for_it() {
    // the disk's own is called by the number of the network that is switched off
    let r = disk_on_the_network("gate-disk-number-name");
    let steps = format!(
        "{NETS} power_on; nm_starts; sign_in; lan_up; d=if$(ip -o link show dev lan | cut -d: -f1); ip link set dev disk0 name $d
         sign_out; about | sed s/$d/disk0/; net; ip -o address show dev $d | grep -c 'inet 192.0.2.7.*forever'; ip -o link show up | grep -c \": $d:\""
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..], ["sign-out: off | off | off gated | -", KEPT, "limited ", "1", "1"], "{}", r.calls());
    // another one is called by the disk's
    let r = disk_on_the_network("gate-disk-name-number");
    let steps = format!(
        "{NETS} ip link property add dev other altname if$(ip -o link show dev disk0 | cut -d: -f1) altname enp9s0; power_on; net; about"
    );
    assert_eq!(evening_on(&r, GOOD, &steps, true)[1..], ["disk0 lasts limited ", KEPT], "{}", r.calls());
}

/// Cut off before it had noted anything about the disk, with networking off from the last power-off: NetworkManager is started anew
/// all the same, and not asked to switch networking on, which would begin with the disk's own interface.
#[test]
fn a_start_cut_off_before_it_knew_the_disk_is_put_right_by_a_sign_in() {
    let r = disk_on_the_network("gate-disk-cut-look");
    r.write(NM_STATE, NM_OFF);
    r.write(WORD, "gated\n");
    let got = evening_on(&r, GOOD, &format!("{NETS} echo route > /run/cut; power_on; nm_starts; sign_in; net"), true);
    assert!(got[0].starts_with("power-on (exit 137)"), "{got:?}");
    assert_eq!(got[2], "sign-in: on | on | on open | -");
    assert!(asked(&r).is_empty() && changes(&r).starts_with(&["stop", "start"]), "{}", r.calls());
}

/// What else the start gave an address goes before anybody is signed in, now that the disk's own is known; not while one is unclear.
#[test]
fn another_interface_the_start_gave_an_address_is_switched_off() {
    let steps = format!("{NETS} ip address add 203.0.113.5/24 dev other; power_on; net");
    let r = disk_on_the_network("gate-disk-other");
    assert_eq!(evening_on(&r, GOOD, &steps, true)[1], "disk0 lasts limited ");
    // (the run that takes up one that was cut off does it too, and NetworkManager has it not in hand)
    for at in ["nft-before", "nft-after"] {
        let r = disk_on_the_network("gate-disk-other-cut");
        r.write(NM_STATE, NM_OFF);
        r.write(WORD, "gated\n");
        let steps = steps.replace("power_on; net", &format!("echo {at} > /run/cut; power_on; nm_starts; net; login_screen; net"));
        let got = evening_on(&r, GOOD, &steps, true);
        assert!(got[2].contains("other") && got[3] == "login screen: off | off | off gated | -", "{at}: {got:?}");
        assert_eq!(got[4], "disk0 lasts limited ", "{at}");
    }
    let r = disk_on_the_network("gate-disk-other-unclear");
    r.write("/made/mountinfo", "31 1 8:0 / / rw - ext4 /dev/sda rw\n32 31 43:0 / /var rw - ext4 /dev/nbd0 rw\n");
    r.symlink("../../devices/virtual/block/nbd0", "/sys/dev/block/43:0");
    r.write("/sys/devices/virtual/block/nbd0/size", "8\n");
    let got = evening_on(&r, GOOD, &(steps.clone() + "; about"), true);
    assert_eq!(got[1], "disk0 other lasts limited ");
    // ... and said
    let on = "on since startup and left on without a limit, because it may carry a disk that couldn't be followed";
    let named = |r: &Root, got: &[String], who: &str| {
        let what = format!("{who}: {on}");
        assert!(got[2].contains(&what) && said(r).contains(&format!("{what}. The computer can be reached over it")), "{got:?}");
    };
    named(&r, &got, "other");
    // ... also when the start-up image had a NetworkManager of its own, whose files are still there
    let had = "mkdir -p /run/NetworkManager/devices; printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev other | cut -d: -f1)";
    let got = evening_on(&r, GOOD, &(steps.replace("power_on", &format!("{had}; power_on")) + "; about"), true);
    named(&r, &got, "other");
    // ... also without an address yet: a card that waits for its cable. Nobody else is named
    let soon = format!("{NETS} ip address flush dev other; power_on; net; about");
    let got = evening_on(&r, GOOD, &soon, true);
    assert_eq!(got[1], "disk0 lasts limited ");
    named(&r, &got, "other");
    assert!(got[2].contains("\"other: on"), "{got:?}");
    // ... and not one that somebody has switched off since
    let off = format!("{NETS} power_on; nm_starts; sign_in; ip link set other down; sign_out; about");
    let got = evening_on(&r, GOOD, &off, true);
    assert!(got[4].contains("nbd0") && !got[4].contains("other"), "{got:?}");
    // ... and when nothing of the system's can be followed
    r.write("/made/mountinfo", "31 1 43:0 / / rw - ext4 /dev/nbd0 rw\n");
    let got = evening_on(&r, GOOD, &(steps + "; about"), true);
    named(&r, &got, "disk0, other");
}

/// One that the start switched on and that has no address of a network yet can be reached over the one that it has given itself.
#[test]
fn another_interface_without_an_address_yet_is_switched_off_too() {
    let r = disk_on_the_network("gate-disk-other-soon");
    let steps = format!("{NETS} up() {{ ip -o link show up | cut -d: -f2 | grep -v lo | tr -d '\n'; echo; }}; up; power_on; up; about");
    assert_eq!(evening_on(&r, GOOD, &steps, true), [" disk0 other", "power-on: - | off | off gated | -", " disk0", KEPT]);
}

/// One that the start switched on and that another program than NetworkManager has in hand goes at power-on. Once that one has switched
/// it on again it stays, as on any computer: nobody would at the next sign-in.
#[test]
fn an_interface_of_another_program_is_switched_off_once() {
    let r = disk_on_the_network("gate-disk-other-program");
    let on = "ip link set other up; ip address add 203.0.113.5/24 dev other";
    let steps = format!("{NETS} power_on; net; nm_starts; {on}; sign_in; lan_up; sign_out; net; sign_in; net");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(
        (got[1].as_str(), got[5].as_str(), got[7].as_str()),
        ("disk0 lasts limited ", "disk0 other lasts limited ", "disk0 other lasts "),
        "{got:?}"
    );
    assert!(!said(&r).contains("left on"), "{}", said(&r));
    // (that session had begun, also when NetworkManager did not start in it)
    let r = disk_on_the_network("gate-disk-other-program-no-nm");
    let steps = format!("{NETS} power_on; nm_starts; {on}; touch /run/no-start; sign_in; rm /run/no-start; sign_out; net");
    let got = evening_on(&r, GOOD, &steps, true);
    assert!(got[2].starts_with("sign-in (exit 1)") && got.last().unwrap() == "disk0 other lasts limited ", "{got:?}");
    // (a run that takes up one that was cut off is still the first)
    let steps = format!("{NETS} {on}; echo nft-after > /run/cut; power_on; nm_starts; login_screen; net; {on}; sign_in; sign_out; net");
    let r = disk_on_the_network("gate-disk-other-program-cut");
    r.write(NM_STATE, NM_OFF);
    r.write(WORD, "gated\n");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!((got[3].as_str(), got.last().unwrap().as_str()), ("disk0 lasts limited ", "disk0 other lasts limited "), "{got:?}");
}

/// Switched on with the setting on, nothing has switched it off. It stays so at the sign-out after a `set no`, and that is said.
#[test]
fn an_interface_that_nobody_has_switched_off_is_said() {
    let r = disk_on_the_network("gate-disk-other-set-no");
    r.write(SETTING, "yes\n");
    // (the VLAN on the disk's card is on as well, and has its limit: it isn't named)
    let steps = format!(
        "{NETS} ip address add 203.0.113.5/24 dev other; ip link add link disk0 name disk0.20 type vlan id 20; ip link set disk0.20 up
         power_on; nm_starts; sign_in; gate no set no; lan_up; about; sign_out; net; about"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    let what = "other: on since startup and left on without a limit, because NetworkManager doesn't manage it";
    assert_eq!(got[got.len() - 2..], ["disk0 other lasts limited ".to_string(), KEPT.replace("[]", &format!("[\"{what}\"]"))], "{got:?}");
    assert!(said(&r).contains(&format!("{what}. The computer can be reached over it")), "{}", said(&r));
    // (not one that NetworkManager has in hand: that goes)
    let has = "printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev other | cut -d: -f1)";
    let got = evening_on(&r, GOOD, &steps.replace("; about; sign_out", &format!("; {has}; sign_out")), true);
    assert_eq!(got[got.len() - 2..], ["disk0 lasts limited ", KEPT], "{got:?}");
}

/// A share that does not say its address, mounted through a router before the second card, in the server's own network, had its address:
/// the kernel's list has the connection.
#[test]
fn a_share_keeps_the_card_that_its_connection_comes_from() {
    for (option, port) in [("", "0801"), ("port=2050,", "0802")] {
        let r = disk_on_the_network("gate-disk-share-router");
        r.write("/made/mountinfo", format!("31 1 0:46 / / rw - nfs 198.51.100.1:/ rw,vers=3,{option}proto=tcp,addr=198.51.100.1\n"));
        // (as x86 and ARM write them)
        r.write(
        "/run/net/tcp",
        format!("  sl  local_address rem_address   st\n   0: 070200C0:03E5 016433C6:{port} 01 00000000:00000000 00:00000000 00000000 0 0 4711\n"),
    );
        let steps = format!(
            "{NETS} ip route add default via 192.0.2.1 dev disk0; ip address add 198.51.100.9/24 dev other
         /opt/real/mount --bind /run/net /proc/1/net; power_on; about; net; nm_starts; sign_in; sign_out; about"
        );
        let got = evening_on(&r, GOOD, &steps, true);
        let both = KEPT.replace("\"disk0\"", "\"disk0\", \"other\"");
        assert_eq!(
            (got[1].as_str(), got[2].as_str(), got.last().unwrap().as_str()),
            (both.as_str(), "disk0 other lasts limited ", both.as_str()),
            "{got:?}"
        );
    }
}

/// Two cards in one network: the connection was made over the one that the route does not name.
#[test]
fn the_card_a_connection_was_made_over_is_kept_too() {
    let r = disk_on_the_network("gate-disk-two-cards");
    r.write("/sys/devices/platform/host6/iscsi_host/host6/ipaddress", "192.0.2.8\n");
    let steps = format!("{NETS} ip address add 192.0.2.8/24 dev other; power_on; nm_starts; about; sign_in; sign_out; net");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[2], KEPT.replace("\"disk0\"", "\"disk0\", \"other\""));
    assert!(got.last().unwrap().contains("other"), "{got:?}");
}

/// The card below the disk's VLAN is an ordinary network of its own: on, and without its own address while nobody is signed in.
#[test]
fn the_card_below_the_disks_interface_loses_its_own_address() {
    let r = disk_on_the_network("gate-disk-vlan");
    let steps = format!(
        "{NETS} ip address flush dev disk0; ip link add link disk0 name disk7 type vlan id 7; ip link set disk7 up
         ip address add 192.0.2.7/24 dev disk7
         below() {{ ip -o link show disk0 | grep -q ',UP' && ip -o address show dev disk0 | grep -c 'inet '; ip -o address show dev disk7 | grep -c 'inet '; }}
         power_on; nm_starts; about; sign_in; lan_up; ip address add 198.51.100.9/24 dev disk0 valid_lft 300 preferred_lft 300
         sign_out; below"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[2], KEPT.replace("\"disk0\"", "\"disk0\", \"disk7\""));
    assert_eq!(got[got.len() - 2..], ["0", "1"], "{got:?}");
}

/// A table of an earlier run goes when the interface is not kept any more, here after a soft reboot into a system of its own.
#[test]
fn no_table_is_left_when_the_disk_is_not_kept_any_more() {
    let r = disk_on_the_network("gate-disk-no-more");
    r.symlink("../../devices/pci0000:00/0000:00:03.0/virtio2/block/vda", "/sys/dev/block/254:0");
    r.write("/sys/devices/pci0000:00/0000:00:03.0/virtio2/block/vda/size", "8388608\n");
    r.write("/made/elsewhere", "31 1 254:0 / / rw - ext4 /dev/vda rw\n");
    let steps = format!("{NETS} power_on; net; nm_starts; rm /run/nm; cat /made/elsewhere > /proc/1/mountinfo; gate soft boot; net");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[1], "disk0 lasts limited ", "{got:?}");
    assert!(!got.last().unwrap().contains("limited"), "{got:?}");
}

/// systemd waits for the disk like everybody else: no answer is not "it does not run".
#[test]
fn an_answer_that_systemd_does_not_give_is_no_answer() {
    let r = disk_on_the_network("gate-disk-no-answer");
    let steps =
        format!("{NETS} power_on; nm_starts; sign_in; lan_up; : > /run/no-answer; sign_out; net; rm /run/no-answer; login_screen; net");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..5], ["sign-out (exit 1): on | on | on open | open?", "disk0 lan lasts limited "]);
    assert_eq!(got[5..], ["login screen: off | off | off gated | -", "disk0 lasts limited "]);
    let held = said(&r);
    assert!(held.contains("couldn't hold networking off: systemd didn't say whether NetworkManager is running\n"), "{held}");
}

/// `set yes` with nobody signed in lets go in the same way.
#[test]
fn set_yes_lets_go_of_the_disks_connection_too() {
    let r = disk_on_the_network("gate-disk-set");
    let got = evening_on(&r, GOOD, &format!("{NETS} power_on; nm_starts; gate yes set yes; net; gate again set yes; net"), true);
    assert_eq!(got[2..], ["yes: on | on | on open | -", "disk0 lasts ", "again: on | on | on open | -", "disk0 lasts "]);
    assert_eq!(changes(&r)[3..], ["stop", "start", "table", "nmcli"], "{}", r.calls());
}

/// udev gives a card its final name while the computer starts, whether it is in use or not: at every point of the run the disk's keeps its
/// address, is the one that is limited, and nothing is switched off in its place.
#[test]
fn a_card_that_gets_another_name_meanwhile_is_still_the_disks() {
    for at in ["links", "route", "answer", "nft", "list"] {
        let r = disk_on_the_network("gate-disk-renamed-now");
        let steps = format!(
            "{NETS} n=$(ip -o link show dev disk0 | cut -d: -f1); ip address add 203.0.113.5/24 dev other
             echo '/opt/real/ip link set dev disk0 name enp0s5' > /run/at-{at}; power_on; about; ls /run | grep -c at-
             ip -o address show dev enp0s5 | grep -c 'inet 192.0.2.7.*forever'; ip -o link show up | grep -c enp0s5
             ip -o address show dev other | grep -c 'inet '; grep -c \"iif != {{ $n }}\" /run/table"
        );
        let got = evening_on(&r, GOOD, &steps, true);
        // (after the table was set nobody looks any more)
        let name = if ["nft", "list"].contains(&at) { "disk0" } else { "enp0s5" };
        assert_eq!(
            got,
            ["power-on: - | off | off gated | -", &KEPT.replace("disk0", name), "0", "1", "1", "0", "1"],
            "{at}: {}",
            r.calls()
        );
    }
}

/// A connection that broke off in the session was made anew over a card that came later and had the better way: the disk's own card, there
/// from the start, is still the one to keep.
#[test]
fn a_connection_made_anew_over_a_later_card_does_not_cost_the_disk_its_own() {
    let r = disk_on_the_network("gate-disk-made-anew");
    let steps = format!(
        "{NETS} ip address flush dev disk0; ip address add 192.0.2.7/24 dev disk0 metric 1024; ip link set other down; power_on; nm_starts; sign_in; lan_up
         ip link set other up; ip address add 192.0.2.50/24 dev other metric 600
         printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev other | cut -d: -f1)
         echo 192.0.2.50 > /sys/devices/platform/host6/iscsi_host/host6/ipaddress; sign_out; net; about"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..], ["sign-out: off | off | off gated | -", "disk0 lasts limited ", KEPT]);
    assert!(asked(&r).is_empty(), "{}", r.calls());
}

/// `ip` itself does not work: that is no answer about the disk's connection, which stays, and the next run asks again.
#[test]
fn a_program_that_does_not_work_does_not_cost_the_disk_its_connection() {
    let r = disk_on_the_network("gate-disk-no-ip");
    let steps = format!(
        "{NETS} power_on; nm_starts; sign_in; lan_up; : > /run/no-ip; sign_out; heimdall-net-gate get | grep -o '\"held\":{{[^}}]*}}'
         rm /run/no-ip; net; login_screen; net; about"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(
        got[3..6],
        ["sign-out (exit 1): on | off | off gated | open?", r#""held":{"in":"nowhere","why":"ip: not today"}"#, "disk0 lan lasts "]
    );
    assert_eq!(got[6..], ["login screen: off | off | off gated | -", "disk0 lasts limited ", KEPT]);
    let why = "couldn't hold networking off, because it isn't known which connection the system disk needs: ip: not today\n";
    assert!(said(&r).contains(why) && asked(&r).is_empty(), "{} {}", said(&r), r.calls());
    // (somebody signs in before that, and nothing is known of the disk: NetworkManager is started anew, as with one)
    let r = disk_on_the_network("gate-disk-no-ip-in");
    r.write(NM_STATE, NM_OFF);
    r.write(WORD, "gated\n");
    let got = evening_on(
        &r,
        GOOD,
        &format!("{NETS} : > /run/no-ip; power_on; ls /run/heimdall-net-gate; nm_starts; sign_in; rm /run/no-ip; net"),
        true,
    );
    assert!(got[0].starts_with("power-on (exit 1)"), "{got:?}");
    // (what had an address at the start is not known, and not said to be nothing)
    assert!(!got.iter().any(|l| l == "before" || l == "up"), "{got:?}");
    assert!(got[got.len() - 2].starts_with("sign-in: on | on | on open") && got.last().unwrap() == "disk0 ", "{got:?}");
    assert!(asked(&r).is_empty() && changes(&r).starts_with(&["stop", "start"]), "{}", r.calls());
    // a disk that says on: nothing connects when NetworkManager starts
    let r = disk_on_the_network("gate-disk-no-ip-on");
    let got = evening_on(&r, GOOD, &format!("{NETS} : > /run/no-ip; power_on; nm_starts"), true);
    assert_eq!(got, ["power-on (exit 1): - | off | off gated | open?", "NetworkManager starts: off | off | off gated | open?"]);
    // where no connection could be kept anyway there is nothing to ask about
    let r = disk_on_the_network("gate-disk-no-ip-nbd");
    r.symlink("../../devices/virtual/block/nbd0", "/sys/dev/block/43:0");
    r.write("/sys/devices/virtual/block/nbd0/size", "8388608\n").write("/made/mountinfo", "31 1 43:0 / / rw - ext4 /dev/nbd0 rw\n");
    let got = evening_on(&r, GOOD, &format!("{NETS} power_on; nm_starts; sign_in; : > /run/no-ip; sign_out"), true);
    assert_eq!(got[3], "sign-out: off | off | off gated | -");
    assert_eq!(asked(&r).last().map(String::as_str), Some("networking off"), "{}", r.calls());
}

/// It did not work while the computer started, and works again: what had an address by then is never known, and the disk's connection is
/// not switched off with the others for that.
#[test]
fn a_start_that_could_not_ask_does_not_cost_the_disk_its_connection() {
    let why = "at startup the gate couldn't find out which interfaces had an address; restart your computer to fix this\n";
    for steps in ["rm /run/no-ip; login_screen; sign_in; net; lan_up; sign_out; net", "sign_in; rm /run/no-ip; net; lan_up; sign_out; net"]
    {
        let r = disk_on_the_network("gate-disk-unasked");
        let got = evening_on(&r, GOOD, &format!("{NETS} : > /run/no-ip; power_on; nm_starts; {steps}"), true);
        let end = ["disk0 ", "sign-out (exit 1): on | off | off gated | open?", "disk0 lan "];
        assert_eq!(got[got.len() - 3..], end, "{steps}: {got:?}");
        assert!(got[got.len() - 4].starts_with("sign-in: on | on | on open"), "{steps}: {got:?}");
        assert!(asked(&r).is_empty() && said(&r).contains(why), "{steps}: {} {}", said(&r), r.calls());
    }
}

/// The way back from a soft reboot did not come to its end, and NetworkManager has let go of its interfaces since: the next run still
/// knows which they were.
#[test]
fn what_networkmanager_let_go_of_is_taken_by_the_next_run() {
    let r = disk_on_the_network("gate-disk-let-go");
    let steps = format!(
        "{NETS} power_on; nm_starts; sign_in; lan_up; rm -f /run/nm $sessions/*; : > /run/no-ip; gate 'soft reboot' boot; nm_starts
         rm /run/no-ip; net; login_screen; net; ls /run/heimdall-net-gate | grep -c left || true"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3], "soft reboot (exit 1): - | off | off gated | open?");
    assert_eq!(got[5..], ["disk0 lan lasts ", "login screen: off | off | off gated | -", "disk0 lasts limited ", "0"]);
}

/// A tunnel whose program ends with NetworkManager is gone by itself before it can be switched off.
#[test]
fn an_interface_that_goes_by_itself_is_no_failure() {
    let r = disk_on_the_network("gate-disk-gone");
    let steps = format!("{NETS} power_on; nm_starts; sign_in; lan_up; echo '/opt/real/ip link del lan' > /run/at-list; sign_out; net; heimdall-net-gate get");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..5], ["sign-out: off | off | off gated | -", "disk0 lasts limited "]);
    assert!(got[5].contains("\"held\":{\"in\":\"disk\",\"why\":null}"), "{got:?}");
    assert!(!said(&r).contains("could not") && !said(&r).contains("couldn't"), "{}", said(&r));
}

/// Made to last, an address keeps what it had: its network's way stays as good as it was, and as absent.
#[test]
fn an_address_that_is_made_to_last_stays_as_it_was() {
    let r = disk_on_the_network("gate-disk-lasting");
    // (looked for at an IPv6 address first, and sent on to the other)
    r.write(&format!("{SESSION}/connection1:0/iscsi_connection/connection1:0/persistent_address"), "2001:db8:1::1\n");
    let steps = format!(
        "{NETS} ip address flush dev disk0; ip address add 192.0.2.7/24 dev disk0 metric 1024 valid_lft 500 preferred_lft 400
         ip address add 2001:db8::7/64 dev disk0 nodad noprefixroute valid_lft 500 preferred_lft 400
         ip address add 2001:db8:1::7/64 dev disk0 nodad mngtmpaddr valid_lft 500 preferred_lft 400
         ways() {{ ip route show dev disk0; ip -6 route show dev disk0 | grep ^2001 | sed 's/ expires.*//; s/ pref.*//'; }}
         ways; echo --; power_on; ways; ip -o address show dev disk0 | grep -c forever; ip -o address show dev disk0 | grep -o mngtmpaddr"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    let (before, after) = got.split_at(got.iter().position(|l| l == "--").unwrap());
    assert!(before[0].contains("metric 1024") && !before.iter().any(|l| l.starts_with("2001:db8::/64")), "{got:?}");
    assert_eq!(after[2..2 + before.len()], *before, "{got:?}");
    assert_eq!(after[2 + before.len()..], ["3", "mngtmpaddr"], "{got:?}");
}

/// An address that is good on one interface only: the kernel writes a mount's with the interface's number, and a disk's without any.
#[test]
fn an_address_that_belongs_to_an_interface_is_asked_about_there() {
    for zone in ["%$n", "%other"] {
        let r = disk_on_the_network("gate-disk-zone-share");
        let steps = format!(
            "{NETS} ip address add 203.0.113.5/24 dev other; n=$(ip -o link show dev other | cut -d: -f1)
             echo \"31 1 0:46 / / rw - nfs4 [fe80::1%eth0]:/ rw,vers=4.2,proto=tcp6,clientaddr=::,addr=fe80::1{zone}\" > /proc/1/mountinfo; power_on; about"
        );
        let got = evening_on(&r, GOOD, &steps, true);
        assert_eq!(got[1], KEPT.replace("disk0", "other"), "{zone}");
    }
    let r = disk_on_the_network("gate-disk-zone");
    r.write("/sys/devices/platform/host6/iscsi_host/host6/ipaddress", "fe80:0000:0000:0000:0000:0000:0000:0077\n");
    for (file, says) in [("address", "fe80:0000:0000:0000:0000:0000:0000:0001"), ("persistent_address", "fe80::1%other")] {
        r.write(&format!("{SESSION}/connection1:0/iscsi_connection/connection1:0/{file}"), format!("{says}\n"));
    }
    let steps = format!("{NETS} ip address add 203.0.113.5/24 dev other; ip address add fe80::77/64 dev other nodad; power_on; about");
    assert_eq!(evening_on(&r, GOOD, &steps, true)[1], KEPT.replace("disk0", "other"));
}

/// The kernel does not say which address the connection comes from: then the card it was tied to counts, of two that lead to the server,
/// and the one that the server's address names, unless nothing is called that any more.
#[test]
fn a_connection_without_an_address_of_its_own_is_found_by_its_card() {
    let two = "ip address add 192.0.2.50/24 dev other";
    let each_its_own = "ip address add 203.0.113.5/24 dev other";
    for (netdev, address, first, steps) in [
        ("other", "192.0.2.1", "192.0.2.1", two),
        ("(null)", "fe80::1", "fe80::1%other", each_its_own),
        ("other", "fe80::1", "fe80::1%eth9", each_its_own),
    ] {
        let r = disk_on_the_network("gate-disk-by-card");
        r.write("/sys/devices/platform/host6/iscsi_host/host6/ipaddress", "(null)\n");
        r.write("/sys/devices/platform/host6/iscsi_host/host6/netdev", format!("{netdev}\n"));
        for (file, says) in [("address", address), ("persistent_address", first)] {
            r.write(&format!("{SESSION}/connection1:0/iscsi_connection/connection1:0/{file}"), format!("{says}\n"));
        }
        let got = evening_on(&r, GOOD, &format!("{NETS} {steps}; power_on; about"), true);
        assert_eq!(got[1], KEPT.replace("disk0", "other"), "{netdev}, {first}: {}", r.calls());
    }
}

/// From a system on a disk of this computer's own into one on the network, and back, without a restart of the kernel.
#[test]
fn a_soft_reboot_into_another_system_looks_at_its_disk() {
    let here = |r: &Root| {
        r.symlink("../../devices/pci0000:00/0000:00:03.0/virtio2/block/vda", "/sys/dev/block/254:0");
        r.write("/sys/devices/pci0000:00/0000:00:03.0/virtio2/block/vda/size", "8388608\n");
        r.write("/made/here", "31 1 254:0 / / rw - ext4 /dev/vda rw\n");
        r.write("/made/there", "31 1 8:0 / / rw - ext4 /dev/sda rw\n");
    };
    // what has an address by now is not what had one at the start
    let r = disk_on_the_network("gate-disk-soft-into");
    here(&r);
    let steps = format!(
        "{NETS} cat /made/here > /proc/1/mountinfo; power_on; nm_starts; sign_in; lan_up; rm -f /run/nm $sessions/*
         cat /made/there > /proc/1/mountinfo; gate soft boot; about; ls /run/heimdall-net-gate"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert!(
        got[4].starts_with("{\"kept\": [], ")
            && got[4].contains("can't tell whether the interface to its server had an address at startup"),
        "{got:?}"
    );
    assert!(!got[5..].iter().any(|l| l == "before"), "{got:?}");
    // and nothing is said of a disk that is not there any more
    let r = disk_on_the_network("gate-disk-soft-out-of");
    here(&r);
    let steps = format!("{NETS} power_on; nm_starts; about; rm /run/nm; cat /made/here > /proc/1/mountinfo; gate soft boot; about");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!((got[2].as_str(), got.last().unwrap().as_str()), (KEPT, "null"), "{got:?}");
}

/// NetworkManager did not come back at a sign-out: any later event of the evening starts it, not only a sign-in.
#[test]
fn networkmanager_is_started_by_the_next_run_when_it_did_not_come_back() {
    let r = disk_on_the_network("gate-disk-start-later");
    let steps = format!("{NETS} power_on; nm_starts; sign_in; lan_up; : > /run/no-start; sign_out; rm /run/no-start; lock; net");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..], ["sign-out: - | off | off gated | -", "lock: off | off | off gated | -", "disk0 lasts limited "]);
    // (and it isn't said to have been started)
    let out = "couldn't start NetworkManager again: the system disk keeps its connection, but there's no other network\nheimdall-net-gate: nobody is \
               signed in: networking is off until someone is (NetworkManager's state file)\n";
    assert!(said(&r).contains(out), "{}", said(&r));
}

/// Neither the disk nor the memory takes the "off", and NetworkManager is stopped by then: it stays so, as it would come back with
/// networking on. A later run tells it, or somebody signs in.
#[test]
fn networkmanager_is_not_started_when_nothing_could_tell_it() {
    // (no room is found on the disk to the end of the evening, but the copy can be made again)
    let no_mount = "echo 'mount: not today' > \"$R/run/no-mount\"";
    for disk in TAKES_NOTHING {
        for (first, tag) in [("sign_out", "gate-disk-nothing-out"), ("login_screen", "gate-disk-nothing-start")] {
            for last in
                ["rm /run/no-mount; lock; net; cat /run/nm", "rm /run/no-mount; sign_in; net; cat /run/nm", "sign_in; net; cat /run/nm"]
            {
                let r = disk_on_the_network(tag);
                r.tool("nsenter", &format!("{CUT}{NO_MOUNT}{NSENTER}"));
                let begin = if first == "sign_out" { "power_on; nm_starts; sign_in; lan_up" } else { "power_on; nm_starts; lan_up" };
                let steps = format!("{NETS} {{ {begin}; }} > /dev/null; {first}; net; {last}");
                let got = evening_on(&r, &format!("{no_mount}\n{disk}"), &steps, true);
                let what = first.replace('_', if first == "sign_out" { "-" } else { " " });
                assert!(got[0].starts_with(&format!("{what} (exit 1): - | on | ")), "{disk} {last}: {got:?}");
                assert_eq!(got[1], "disk0 lasts limited ", "{disk} {last}");
                if last.contains("lock") {
                    assert!(got[2].starts_with("lock: off | off* | ") && got[3..] == ["disk0 lasts limited ", "off"], "{disk}: {got:?}");
                } else {
                    assert!(got[2].starts_with("sign-in: on | on") && got[3..] == ["disk0 lasts ", "on"], "{disk} {last}: {got:?}");
                }
                assert!(asked(&r).is_empty(), "{}", r.calls());
            }
        }
    }
}

/// An interface that lies on the disk's card stays up as the card does. With a disk of its own the computer would lose it with the card.
#[test]
fn what_lies_on_the_disks_card_is_limited_with_it() {
    let more = "ip link add link disk0 name disk0.20 type vlan id 20; ip link set disk0.20 up; ip address add 203.0.113.5/24 dev disk0.20
        ip link add link disk0.20 name mv type macvlan mode bridge; ip link set mv addrgenmode none; ip link set mv up
        ip link add br1 type bridge; ip link add br2 type bridge; ip link add link disk0 name disk0.30 type vlan id 30; ip link set disk0.30 master br1";
    let names = "grep -o 'iifname != {[^}]*}' /run/table; ip -o link show up | grep -c ': \\(disk0.20\\|mv\\)@'";
    let r = disk_on_the_network("gate-disk-above");
    let steps = format!("{NETS} power_on; nm_starts; sign_in; lan_up; {more}; sign_out; about; {names}");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..5], ["sign-out: off | off | off gated | -", KEPT], "{got:?}");
    let mut all: Vec<&str> = got[5].trim_start_matches("iifname != { ").trim_end_matches(" }").split(", ").collect();
    all.sort();
    assert_eq!(all, ["\"br1\"", "\"disk0\"", "\"disk0.20\"", "\"disk0.30\"", "\"mv\""]);
    assert_eq!(got[6], "2", "they are not switched off: {got:?}");
    assert!(!said(&r).contains("left on"), "{}", said(&r));
    // the disk is on a VLAN, and the card below it is a port of a bridge with an address of its own
    let r = disk_on_the_network("gate-disk-above-bridge");
    let steps = format!(
        "{NETS} ip address flush dev disk0; ip link add link disk0 name disk0.7 type vlan id 7; ip link set disk0.7 up; ip address add 192.0.2.7/24 dev disk0.7
         power_on; nm_starts; sign_in; ip link add br1 type bridge; ip link set br1 up; ip link set disk0 master br1; ip address add 203.0.113.5/24 dev br1
         sign_out; about; grep -o 'iifname != {{[^}}]*}}' /run/table"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[4], KEPT.replace("\"disk0\"", "\"disk0\", \"disk0.7\""), "{got:?}");
    assert!(got[5].contains("\"br1\""), "{got:?}");
    // one that was there at the start may carry a disk that could not be followed: no table may cut that one off
    let r = disk_on_the_network("gate-disk-above-unclear");
    r.write("/made/mountinfo", "31 1 8:0 / / rw - ext4 /dev/sda rw\n40 31 0:50 / /var rw - ceph 203.0.113.9:/ /var rw\n");
    let got = evening_on(&r, GOOD, &format!("{NETS} {more}; power_on; about; grep -o 'iifname != {{[^}}]*}}' /run/table"), true);
    // ... and each of them is named, with the reason, also the one without an address
    let what = "other, disk0.20, mv: on since startup and left on without a limit, because it may carry a disk that couldn't be followed";
    assert!(got[1].contains(what) && said(&r).contains(&format!("{what}. The computer can be reached over it")), "{got:?}");
    assert!(got[2].contains("\"disk0\"") && !got[2].contains("disk0.20") && !got[2].contains("mv"), "{got:?}");
    // ... none that is off by now
    let off = "nm_starts; sign_in; ip link set disk0.20 down; sign_out; about";
    let got = evening_on(&r, GOOD, &format!("{NETS} {more}; power_on; {off}"), true);
    assert!(got[4].contains("ceph") && !got[4].contains("disk0.20"), "{got:?}");
    // ... and one that was made on it in the session carries none, and is limited
    let made = "nm_starts; sign_in; ip link add link disk0.20 name late type macvlan mode bridge; ip link set late up; sign_out";
    let got = evening_on(&r, GOOD, &format!("{NETS} {more}; power_on; {made}; grep -o 'iifname != {{[^}}]*}}' /run/table"), true);
    assert!(got[4].contains("\"late\"") && !got[4].contains("disk0.20"), "{got:?}");
}

/// A USB adapter plugged in again, a driver loaded anew: the card that the disk hangs on has another number, and is the same one. A VLAN that
/// was made since has the address of its card, and is not it while that card is there.
#[test]
fn a_disks_card_that_went_and_came_back_is_still_the_disks() {
    let nfs3 = "31 1 0:46 / / rw - nfs 192.0.2.1:/ rw,vers=3,proto=tcp,addr=192.0.2.1\n";
    let again =
        "m=$(cat /sys/class/net/disk0/address 2>/dev/null || ip -o link show dev disk0 | sed 's/.*ether //; s/ .*//'); ip link del disk0
         ip link add disk0 address $m type dummy; ip link set disk0 up; ip address add 192.0.2.7/24 dev disk0";
    // (NetworkManager can show the network a made-up address: its own one is said behind that)
    let another = again.replace("address $m type", "address 02:00:00:00:00:99 type") + "; echo $m > /run/permaddr";
    for (root, again) in [("31 1 8:0 / / rw - ext4 /dev/sda rw\n", again), (nfs3, again), (nfs3, &another)] {
        let r = disk_on_the_network("gate-disk-came-back");
        r.write("/made/mountinfo", root);
        let steps = format!("{NETS} ip link set other down; power_on; nm_starts; sign_in; {again}; lan_up; sign_out; net; about");
        let got = evening_on(&r, GOOD, &steps, true);
        assert_eq!(got[3..], ["sign-out: off | off | off gated | -", "disk0 lasts limited ", KEPT], "{root}");
        assert!(asked(&r).is_empty(), "{root}: {}", r.calls());
    }
    // (the other one has the better way by now: the disk's is known by what was kept at the first start)
    let r = disk_on_the_network("gate-disk-came-back-worse");
    r.write("/made/mountinfo", nfs3);
    let steps = format!(
        "{NETS} ip link set other down; power_on; nm_starts; sign_in; {again} metric 2000; lan_up; ip address add 192.0.2.50/24 dev lan metric 10
         sign_out; net; about"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[3..], ["sign-out: off | off | off gated | -", "disk0 lasts limited ", KEPT]);
    // (on at the start, and without an address then: it is not one that carried the disk)
    let r = disk_on_the_network("gate-disk-came-back-new");
    let steps = format!("{NETS} ip address flush dev disk0; power_on; nm_starts; sign_in; {again}; sign_out; about");
    let got = evening_on(&r, GOOD, &steps, true);
    assert!(got[4].starts_with("{\"kept\": [], ") && got[4].contains("no address yet at startup"), "{got:?}");
    let r = disk_on_the_network("gate-disk-same-hardware");
    let steps = format!(
        "{NETS} power_on; nm_starts; sign_in; ip address del 192.0.2.7/24 dev disk0; ip link add link disk0 name disk0.7 type vlan id 7
         ip link set disk0.7 up; ip address add 192.0.2.7/24 dev disk0.7; sign_out; about"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert!(got[4].starts_with("{\"kept\": [], ") && got[4].contains("no address yet at startup"), "{got:?}");
    // (nor is the card taken for a VLAN on it that had the address at the start, and is gone)
    let r = disk_on_the_network("gate-disk-same-hardware-gone");
    let steps = format!(
        "{NETS} ip address flush dev disk0; ip link add link disk0 name disk0.7 type vlan id 7; ip link set disk0.7 up
         ip address add 192.0.2.7/24 dev disk0.7; power_on; nm_starts; sign_in; ip link del disk0.7; ip address add 192.0.2.7/24 dev disk0
         sign_out; about"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert!(got[4].starts_with("{\"kept\": [], ") && got[4].contains("no address yet at startup"), "{got:?}");
}

/// Two ways to the disk, each over a card of its own that NetworkManager doesn't manage, and one of them goes away in the session. Its card
/// stays on, as nobody switches it off, and has its limit with the other one's.
#[test]
fn a_card_whose_way_to_the_disk_has_gone_keeps_its_limit() {
    const SUBSYSTEM: &str = "/sys/devices/virtual/nvme-subsystem/nvme-subsys0";
    let two_ways = |tag: &str| {
        let r = disk_on_the_network(tag);
        r.write("/made/mountinfo", "31 1 259:0 / / rw - ext4 /dev/nvme0n1 rw\n");
        r.symlink("../../devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1", "/sys/dev/block/259:0");
        r.write(&format!("{SUBSYSTEM}/subsysnqn"), "nqn.2026-12.org.example:disk\n")
            .write(&format!("{SUBSYSTEM}/nvme0n1/size"), "2097152\n");
        for (name, to, from) in [("nvme0", "192.0.2.1", "192.0.2.7"), ("nvme1", "203.0.113.1", "203.0.113.5")] {
            r.write(&format!("{SUBSYSTEM}/{name}/transport"), "tcp\n");
            r.write(&format!("{SUBSYSTEM}/{name}/address"), format!("traddr={to},trsvcid=4420,src_addr={from}\n"));
        }
        r
    };
    let nets = format!("{NETS} ip address add 203.0.113.5/24 dev other;");
    let goes = format!("rm -r {SUBSYSTEM}/nvme1");
    let table = "grep -o 'iifname != {[^}]*}' /run/table";
    let both = KEPT.replace("\"disk0\"", "\"disk0\", \"other\"");
    let r = two_ways("gate-disk-way-gone");
    let got = evening_on(&r, GOOD, &format!("{nets} power_on; about; nm_starts; sign_in; lan_up; {goes}; sign_out; about; {table}"), true);
    assert_eq!((got[1].as_str(), got[5].as_str()), (both.as_str(), KEPT), "{got:?}");
    assert!(got[6].contains("\"disk0\"") && got[6].contains("\"other\""), "{got:?}");
    assert!(!said(&r).contains("left on"), "{}", said(&r));
    // no table at the start, and the way goes before the next try: both have their limit then
    let r = two_ways("gate-disk-way-gone-first");
    let steps = format!("{nets} : > /run/no-nft; power_on; about; {goes}; rm /run/no-nft; login_screen; about; {table}");
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!((&got[1], &got[3]), (&both.replace("true", "false"), &both), "{got:?}");
    assert!(got[4].contains("\"disk0\"") && got[4].contains("\"other\""), "{got:?}");
    // on with the setting, so nobody knows which were kept at the start; no table at first, and the way goes while nobody is signed in
    let r = two_ways("gate-disk-way-gone-later");
    r.write(SETTING, "yes\n");
    let steps = format!(
        "{nets} power_on; nm_starts; sign_in; gate no set no; : > /run/no-nft; sign_out; about; {goes}; rm /run/no-nft; lock; about; {table}"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    let open = both.replace("true", "false");
    assert_eq!((&got[got.len() - 4], &got[got.len() - 2]), (&open, &open), "the other one has no limit: {got:?}");
    assert!(got.last().unwrap().contains("\"disk0\""), "{got:?}");
}

/// The session's default route goes over several cards at once, and the kernel names them in the order of their routers.
#[test]
fn a_route_over_several_cards_does_not_cost_the_disk_its_connection() {
    for hops in [["203.0.113.1 dev other", "192.0.2.1 dev disk0"], ["192.0.2.1 dev disk0", "203.0.113.1 dev other"]] {
        let r = disk_on_the_network("gate-disk-several-ways");
        for file in ["address", "persistent_address"] {
            r.write(&format!("{SESSION}/connection1:0/iscsi_connection/connection1:0/{file}"), "10.99.1.1\n");
        }
        let steps = format!(
            "{NETS} ip link set other down; ip route add default via 192.0.2.1 dev disk0 metric 1024; power_on; nm_starts; sign_in; lan_up
             ip link set other up; ip address add 203.0.113.50/24 dev other
             printf '[device]\nmanaged=true\n' > /run/NetworkManager/devices/$(ip -o link show dev other | cut -d: -f1)
             ip route add default metric 50 nexthop via {} nexthop via {}
             echo 203.0.113.50 > /sys/devices/platform/host6/iscsi_host/host6/ipaddress; sign_out; net; about",
            hops[0], hops[1]
        );
        let got = evening_on(&r, GOOD, &steps, true);
        assert_eq!(got[3..], ["sign-out: off | off | off gated | -", "disk0 lasts limited ", KEPT], "{hops:?}");
        assert!(asked(&r).is_empty(), "{hops:?}: {}", r.calls());
    }
}

/// The disk is spoken to over IPv4: an IPv6 address on the same card runs out as it would have, and another IPv4 one lasts too, as the way
/// to the server can hang on it.
#[test]
fn only_addresses_of_the_disks_own_kind_are_made_to_last() {
    let r = disk_on_the_network("gate-disk-lasting-kind");
    let steps = format!(
        "{NETS} ip address add 2001:db8:a::7/64 dev disk0 nodad valid_lft 7200 preferred_lft 7200
         ip address add 198.51.100.77/24 dev disk0 valid_lft 300 preferred_lft 300; power_on; sign_in
         ip -o address show dev disk0 scope global | sed -E 's/^.* inet6? ([^ ]*) .*valid_lft ([a-z]*).*/\\1 \\2/'"
    );
    let got = evening_on(&r, GOOD, &steps, true);
    assert_eq!(got[2..], ["192.0.2.7/24 forever", "198.51.100.77/24 forever", "2001:db8:a::7/64 "]);
}

/// NetworkManager and the gate have their files in /var/lib: a disk of its own for that is the system's too.
#[test]
fn var_lib_on_the_network_keeps_its_connection() {
    let r = disk_on_the_network("gate-disk-var-lib");
    r.write("/made/mountinfo", "31 1 254:0 / / rw - ext4 /dev/vda rw\n57 31 8:0 / /var/lib rw - ext4 /dev/sda rw\n");
    r.symlink("../../devices/pci0000:00/0000:00:03.0/virtio2/block/vda", "/sys/dev/block/254:0");
    r.write("/sys/devices/pci0000:00/0000:00:03.0/virtio2/block/vda/size", "8388608\n");
    let got = evening_on(&r, GOOD, &format!("{NETS} power_on; nm_starts; sign_in; lan_up; sign_out; net; about"), true);
    assert_eq!(got[3..], ["sign-out: off | off | off gated | -", "disk0 lasts limited ", KEPT]);
}

/// Ended around any change to an interface, out of a session or at the start: the next run puts it right.
#[test]
fn a_run_cut_off_between_two_interfaces_is_put_right_by_the_next_one() {
    for step in ["last", "down", "flush"] {
        for at in [format!("{step}-before"), format!("{step}-after")] {
            let r = disk_on_the_network("gate-disk-cut-ip");
            let steps = format!(
                "{NETS} power_on; nm_starts; sign_in; lan_up; ip address change 192.0.2.7/24 dev disk0 valid_lft 500 preferred_lft 400
                 echo {at} > /run/cut; sign_out; net; lock; net"
            );
            let got = evening_on(&r, GOOD, &steps, true);
            assert!(got[3].starts_with("sign-out (exit 137)") && got[4].starts_with("disk0 "), "{at}: {got:?}");
            assert_eq!(got[5..], ["lock: off | off | off gated | -", "disk0 lasts limited "], "{at}");
            let r = disk_on_the_network("gate-disk-cut-ip-start");
            let got = evening_on(&r, GOOD, &format!("{NETS} ip address add 203.0.113.5/24 dev other; echo {at} > /run/cut; power_on; net; nm_starts; login_screen; net; ip -o link show up | grep -c ': other:' || true"), true);
            assert!(got[0].starts_with("power-on (exit 137)") && got[1].starts_with("disk0 "), "{at}: {got:?}");
            assert_eq!(got[4..], ["disk0 lasts limited ", "0"], "{at}: {got:?}");
        }
    }
}

/// A NetworkManager that is on its way up or down goes on with the networking it has read: it is stopped too.
#[test]
fn a_networkmanager_that_is_just_starting_is_stopped_too() {
    for is in ["activating", "reloading", "refreshing", "deactivating"] {
        let r = disk_on_the_network("gate-disk-nm-is");
        let steps = format!("{NETS} power_on; nm_starts; sign_in; lan_up; echo {is} > /run/nm-is; sign_out; net");
        let got = evening_on(&r, GOOD, &steps, true);
        assert_eq!(got[3..], ["sign-out: off | off | off gated | -", "disk0 lasts limited "], "{is}");
        assert_eq!(changes(&r).iter().filter(|c| **c == "stop").count(), 2, "{is}: {}", r.calls());
    }
}

#[test]
fn an_address_that_cannot_be_made_to_last_and_a_way_that_is_gone_are_said() {
    let r = disk_on_the_network("gate-disk-no-last");
    let got = evening_on(&r, GOOD, &format!("{NETS} : > /run/no-last; power_on; net; about"), true);
    assert_eq!(got[1..], ["disk0 limited ", KEPT]);
    let words = "couldn't make the address of the system disk's connection permanent: ip: not today\n";
    assert!(said(&r).contains(words), "{}", said(&r));
    let r = disk_on_the_network("gate-disk-no-way");
    let got =
        evening_on(&r, GOOD, &format!("{NETS} power_on; nm_starts; sign_in; lan_up; ip route flush dev disk0; sign_out; about"), true);
    assert!(got[4].contains("there's no route to its server now"), "{got:?}");
}

/// `set no` says beforehand what it can already know: that the system's disk will be lost, or that the setting will not work.
#[test]
fn set_no_says_what_will_come_of_it() {
    let r = disk_on_the_network("gate-disk-set-no");
    r.write(SETTING, "yes\n");
    r.symlink("../../devices/virtual/block/nbd0", "/sys/dev/block/43:0");
    r.write("/sys/devices/virtual/block/nbd0/size", "8388608\n").write("/made/mountinfo", "31 1 43:0 / / rw - ext4 /dev/nbd0 rw\n");
    let got = evening_on(&r, GOOD, &format!("{NETS} power_on; nm_starts; sign_in; lan_up; about; gate set set no; about"), true);
    assert_eq!(got[3..], ["null", "set: on | on | on open | -", "null"]);
    let line = "heimdall-net-gate: the next time you log out, your computer may lose a disk that the system needs: nbd0, a network block \
                device (NBD). To prevent that, turn on \"Connect before sign-in\" again.\n";
    assert_eq!(said(&r), line);
    // (the setting can't be saved: nothing was changed, so nothing comes of it)
    let r = disk_on_the_network("gate-disk-set-no-full");
    r.write(SETTING, "yes\n");
    r.symlink("../../devices/virtual/block/nbd0", "/sys/dev/block/43:0");
    r.write("/sys/devices/virtual/block/nbd0/size", "8388608\n").write("/made/mountinfo", "31 1 43:0 / / rw - ext4 /dev/nbd0 rw\n");
    for disk in TAKES_NOTHING {
        r.write("/run/said", "");
        let got = evening_on(&r, disk, &format!("{NETS} sign_in; gate set set no"), true);
        assert!(got[1].starts_with("set (exit 1): "), "{disk}: {got:?}");
        let said = said(&r);
        assert!(said.lines().count() == 1 && said.contains("the setting could not be saved, so nothing was changed"), "{disk}: {said}");
    }
    let r = disk_on_the_network("gate-disk-set-no-unasked");
    r.write(SETTING, "yes\n");
    let steps = format!("{NETS} : > /run/no-ip; power_on; rm /run/no-ip; nm_starts; sign_in; lan_up; gate set set no");
    assert_eq!(evening_on(&r, GOOD, &steps, true)[3], "set: on | on | on open | -");
    let line =
        "heimdall-net-gate: as things are now, networking can't be held off when you log out: at startup the gate couldn't find out \
                which interfaces had an address; restart your computer to fix this\n";
    assert_eq!(said(&r), line);
}

/// Neither the disk nor the memory takes the "on" at a sign-in: NetworkManager read the old "off" when it was started anew. That is no
/// success, and the next event of the session tries again.
#[test]
fn a_sign_in_that_could_not_tell_networkmanager_is_tried_again() {
    for disk in TAKES_NOTHING {
        let r = disk_on_the_network("gate-disk-in-nothing");
        r.write(NM_STATE, NM_OFF).write(WORD, "gated\n");
        r.tool("nsenter", &format!("{CUT}{NO_MOUNT}{NSENTER}"));
        let steps = format!("{NETS} power_on; nm_starts; sign_in; net; rm /run/no-mount; lock; net; cat /run/nm");
        let got = evening_on(&r, &format!("echo 'mount: not today' > \"$R/run/no-mount\"\n{disk}"), &steps, true);
        assert!(got[2].starts_with("sign-in (exit 1): off | off | off gated | gated?"), "{disk}: {got:?}");
        assert_eq!(got[3], "disk0 lasts ", "{disk}");
        assert!(got[4].starts_with("lock: on | on* | "), "{disk}: {got:?}");
        assert_eq!(got[5..], ["disk0 lasts ", "on"], "{disk}");
        assert!(asked(&r).is_empty(), "{}", r.calls());
    }
}

/// What `set no` says with exit 0 is a warning: on an ordinary computer it has none, also when it is the first run of all.
#[test]
fn set_no_says_nothing_when_all_is_well() {
    let r = computer("gate-set-quiet");
    session(&r, "3", "user", "active");
    let out = gate(&r, &["set", "no"]);
    assert_eq!((out.code, out.stderr.as_str()), (0, ""));
}
