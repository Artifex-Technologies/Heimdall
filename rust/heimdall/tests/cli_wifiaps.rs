//! `heimdall-wifi-aps` in fake roots (HEI-89): a stand-in `nmcli` plays NetworkManager (its device monitor says what is
//! happening, its scan list is a file the test changes), and records what it was asked. Nothing here reaches this computer's
//! NetworkManager or its Wi-Fi.

mod common;
use common::*;

const APS: &str = "/usr/bin/heimdall-wifi-aps";
const UUID: &str = "0123abcd-0000-4000-8000-00000000abcd";
/// The saved network's own access point, and another one with the same name (made-up addresses).
const OWN: &str = "02\\:00\\:00\\:00\\:00\\:01";
const TWIN: &str = "02\\:00\\:00\\:00\\:00\\:99";

/// A laptop whose Wi-Fi (wlan0) is joining the saved network UUID: `monitor` is what NetworkManager's device monitor says,
/// `/etc/scan` the scan list (nmcli -t: IN-USE:BSSID:SIGNAL:SSID).
fn laptop(tag: &str) -> Root {
    let r = Root::new(tag);
    r.tool(
        "nmcli",
        &format!(
            "case \"$*\" in\n\
             'device monitor') cat /etc/monitor ;;\n\
             '-t -g GENERAL.TYPE device show wlan0') echo wifi ;;\n\
             '-t -g GENERAL.CON-UUID device show wlan0') echo {UUID} ;;\n\
             *'device wifi list ifname wlan0'*) cat /etc/scan ;;\n\
             esac\nexit 0\n"
        ),
    );
    r
}

fn run(r: &Root, args: &[&str]) -> Out {
    r.run_as(APS, &rust_bin(), args, &Opts::default())
}

fn asked(r: &Root) -> Vec<String> {
    r.calls().lines().filter_map(|l| l.strip_prefix("nmcli ")).filter(|l| l.starts_with("connection")).map(str::to_string).collect()
}

fn joining(r: &Root, then: &str) {
    r.write("/etc/monitor", format!("wlan0: connecting (prepare)\nwlan0: connecting (configuring)\n{then}"));
}

#[test]
fn the_first_access_point_is_learned_and_another_of_the_same_name_is_held_until_i_say_yes() {
    let r = laptop("aps-learn");
    // the first join: nothing learned yet, so it goes on, and its access point is learned when it connects
    r.write("/etc/scan", format!("*:{OWN}:80:Home\n"));
    joining(&r, "wlan0: connected\n");
    let out = run(&r, &["watch"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert!(asked(&r).is_empty(), "nothing stopped or switched: {:?}", asked(&r));
    let book = r.read_str("/var/lib/heimdall-wifi-aps/book");
    assert!(book.starts_with(UUID) && book.split_whitespace().count() == 2, "one access point learned: {book}");
    assert!(!book.contains("02:00"), "the address itself is not kept: {book}");
    let mode = |p: &str| std::fs::metadata(r.host(p)).unwrap().permissions().mode() & 0o777;
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        (mode("/var/lib/heimdall-wifi-aps/book"), mode("/var/lib/heimdall-wifi-aps/key")),
        (0o644, 0o600),
        "hashes for all, the key for root"
    );

    // away from home: the same name through another access point, none of its own in range: stopped, and asked
    r.write("/etc/scan", format!("*:{TWIN}:70:Home\n"));
    joining(&r, "wlan0: disconnected\n");
    run(&r, &["watch"]);
    assert_eq!(asked(&r), [format!("connection down {UUID}")]);
    let held = r.read_str("/run/heimdall-wifi-aps/held");
    assert!(held.contains("bssid=02:00:00:00:00:99") && held.contains("ssid=Home"), "{held}");
    let ask = r.read_str("/run/heimdall-wifi-aps/ask");
    assert!(ask.contains(&format!("uuid={UUID}")) && ask.contains("ssid=Home") && !ask.contains("02:00"), "{ask}");
    assert_eq!(mode("/run/heimdall-wifi-aps/ask"), 0o644, "the user's side reads it");
    assert_eq!(mode("/run/heimdall-wifi-aps/held"), 0o600);

    // any account sees what is held (for Settings); only root may let it join
    let st = r.run_as(APS, &rust_bin(), &["status", "--json"], &Opts::user());
    assert!(st.stdout.contains("\"access_points\":1") && st.stdout.contains("\"ssid\":\"Home\""), "{st:?}");
    let refused = r.run_as(APS, &rust_bin(), &["allow", UUID], &Opts::user());
    assert_ne!(refused.code, 0);
    let out = run(&r, &["allow", UUID]);
    assert_eq!(out.code, 0, "{out:?}");
    assert!(asked(&r).contains(&format!("connection up {UUID} ifname wlan0 ap 02:00:00:00:00:99")), "{:?}", asked(&r));
    assert_eq!(r.read_str("/var/lib/heimdall-wifi-aps/book").split_whitespace().count(), 3, "now two of its own");
    assert!(r.read("/run/heimdall-wifi-aps/held").is_none() && r.read("/run/heimdall-wifi-aps/ask").is_none());
}

#[test]
fn with_one_of_its_own_in_range_the_network_is_joined_through_it_instead() {
    let r = laptop("aps-switch");
    r.write("/etc/scan", format!("*:{OWN}:80:Home\n"));
    joining(&r, "wlan0: connected\n");
    run(&r, &["watch"]);
    // NetworkManager picks the stronger one with the same name; its own is in range too
    r.write("/etc/scan", format!("*:{TWIN}:90:Home\n :{OWN}:40:Home\n :02\\:00\\:00\\:00\\:00\\:07:99:Other\n"));
    joining(&r, "");
    run(&r, &["watch"]);
    assert_eq!(asked(&r), [format!("connection up {UUID} ifname wlan0 ap 02:00:00:00:00:01")]);
    assert!(r.read("/run/heimdall-wifi-aps/held").is_none(), "nothing held");
}

#[test]
fn forget_starts_learning_again_and_bad_arguments_are_refused() {
    let r = laptop("aps-forget");
    r.write("/etc/scan", format!("*:{OWN}:80:Home\n"));
    joining(&r, "wlan0: connected\n");
    run(&r, &["watch"]);
    assert_eq!(run(&r, &["forget", UUID]).code, 0);
    assert_eq!(r.read_str("/var/lib/heimdall-wifi-aps/book").trim(), "");
    for bad in [&["forget", "../x"][..], &["allow"], &["nonsense"], &[]] {
        assert_eq!(run(&r, bad).code, 2, "{bad:?}");
    }
}
