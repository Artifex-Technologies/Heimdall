//! heimdall-wifi-guard's decisions, one test for each of its former Python tests (packaging/tests/test_heimdall_wifi_guard.py,
//! gone with the Python program, HEI-72): the Rust guard run in a made-up system (`tests/common/wifi.rs`), where nmcli, nft,
//! ip, systemctl and the rest are fakes that record their calls and answer from files under /srv, and the fake /sys holds a
//! Wi-Fi interface (wlan0) and a wired one (eth0). What happens on untrusted, trusted and home networks, when the VPN
//! connects, fails or drops later, and what trust, untrust and discoverable change. Nothing on this computer is touched;
//! every network is made up.
//!
//! Where a Python test called one of the guard's own functions (the trust level, the rules it loads, ufw's rules), the test
//! here calls the same function of the port; everything else is a whole run of the guard.

mod common;
use common::wifi::*;
use common::*;
use heimdall::cli::wifitools::{check, guard as g, py};
use serde_json::{json, Value};

/// The router's hardware address on the made-up networks (locally administered), as the guard writes it.
const MAC: &str = "02:00:00:00:00:01";
const STATE: &str = "/run/heimdall-wifi-guard/state.json";
const LAST: &str = "/run/heimdall-wifi-guard/last.json";
const NOTES: &str = "/run/heimdall-wifi-guard/notes.json";
const TRUSTED: &str = "/etc/heimdall/wifi-trusted.json";
const KEYS: &str = "/etc/heimdall/wifi-trusted-keys.json";
const CONF: &str = "/etc/heimdall/wifi-guard.json";

/// Where every test starts (the Python tests' setUp): the VPN set up, Avahi running, the router answering with MAC, nothing
/// connected yet, NetworkManager naming the profile of a connected device phone-uuid; a Wi-Fi profile is "Cafe" with a WPA2
/// password unless the test says otherwise.
fn system(tag: &str) -> Root {
    let r = new_root(&format!("wg-{tag}"));
    guard_root(&r);
    vpn_conf(&r);
    r.write("/srv/avahi-on", "");
    r.write("/srv/devices", "");
    r.write("/srv/con-uuid", "phone-uuid\n");
    router(&r, MAC);
    r
}

/// The router at 192.0.2.1 answers with `mac` ("": it does not answer, even to the guard's pings).
fn router(r: &Root, mac: &str) {
    r.write("/srv/routes", r#"[{"dst":"default","gateway":"192.0.2.1","dev":"wlan0"}]"#);
    if mac.is_empty() {
        r.write("/srv/neigh", "[]");
    } else {
        r.write("/srv/neigh", format!(r#"[{{"dst":"192.0.2.1","lladdr":"{mac}"}}]"#));
    }
}

/// NetworkManager's device list: the Wi-Fi connected to `ssid`.
fn wifi(r: &Root, ssid: &str) {
    r.write("/srv/devices", format!("wlan0:wifi:connected:{ssid}\n"));
}

/// The Wi-Fi profile's network name and its lock (key management; "" is open).
fn profile(r: &Root, ssid: &str, key: &str) {
    r.write("/srv/ssid", format!("{ssid}\n"));
    r.write("/srv/key", format!("{key}\n"));
}

/// No VPN set up.
fn no_vpn(r: &Root) {
    std::fs::remove_file(r.host(CONF)).unwrap();
}

/// On a wired network (the Python tests' `wired`): eth0 up with the profile wired-uuid's kind, no Wi-Fi, no VPN set up.
fn wired(r: &Root) {
    r.write("/srv/ctype", "802-3-ethernet\n");
    r.write("/srv/devices", "eth0:ethernet:connected:Wired connection 1\nwlan0:wifi:disconnected:--\n");
    no_vpn(r);
}

fn trusted(r: &Root, entries: Value) {
    r.write(TRUSTED, entries.to_string());
}

fn json_file(r: &Root, p: &str) -> Value {
    serde_json::from_str(&r.read_str(p)).unwrap_or_else(|e| panic!("{p}: {e}: {:?}", r.read_str(p)))
}

fn state(r: &Root) -> Value {
    json_file(r, STATE)
}

/// The last notice for the desktop.
fn note(r: &Root) -> Value {
    json_file(r, LAST)
}

/// Sets keys of the guard's state file, as the guard's `set_state` does.
fn set_state(r: &Root, kv: Value) {
    let mut st = if r.read(STATE).is_some() { state(r) } else { json!({}) };
    for (k, v) in kv.as_object().unwrap() {
        st[k] = v.clone();
    }
    r.write(STATE, st.to_string());
}

/// A run that must succeed.
fn ok(r: &Root, args: &[&str]) -> Out {
    let out = guard(r, args);
    assert_eq!(out.code, 0, "{args:?}: {out:?}");
    out
}

/// A run that must be refused (exit 1, said on standard error).
fn refused(r: &Root, args: &[&str]) -> Out {
    let out = guard(r, args);
    assert_eq!(out.code, 1, "{args:?}: {out:?}");
    assert!(!out.stderr.is_empty(), "{args:?}: said why");
    out
}

/// The tools called since the last `clear`, one line each ("nmcli connection modify ...").
fn calls(r: &Root) -> Vec<String> {
    r.calls().lines().map(str::to_string).collect()
}

fn called(r: &Root, part: &str) -> bool {
    r.calls().contains(part)
}

/// The `nmcli connection modify UUID ...` calls since the last `clear`.
fn modify(r: &Root, uuid: &str) -> Vec<String> {
    calls(r).into_iter().filter(|c| c.starts_with(&format!("nmcli connection modify {uuid} "))).collect()
}

/// Forgets the calls so far (and which lockdown was loaded).
fn clear(r: &Root) {
    r.write("/.fake-calls", "");
    r.write("/.fake-argv", "");
    let _ = std::fs::remove_file(r.host("/srv/nft-rules"));
}

/// Whether the lockdown was loaded since the last `clear`.
fn lock_loaded(r: &Root) -> bool {
    r.read("/srv/nft-rules").is_some()
}

/// Whether the lockdown is in place now.
fn locked(r: &Root) -> bool {
    r.read("/srv/table").is_some()
}

/// The quiet table: None when it is not there, Some(false) muting discovery, Some(true) letting it out (discoverable).
fn quiet(r: &Root) -> Option<bool> {
    r.read("/srv/quiet").map(|_| r.read_str("/srv/quiet-rules").contains(g::QUIET_MARK_OPEN))
}

/// The guard's trust level of an entry (JSON), for a profile's name, lock and router (None: not known yet).
fn level(entry: &str, ssid: Option<&str>, key: Option<&str>, mac: Option<&str>) -> &'static str {
    g::level_of(Some(&py::loads(entry).unwrap()), ssid, key, mac)
}

#[test]
fn an_entry_from_before_the_levels_is_home_bound_to_its_router() {
    let e = r#"{"ssid": "Home", "routers": ["00:00:5E:00:53:01"]}"#;
    assert_eq!(level(e, Some("Home"), Some("wpa-psk"), Some("00:00:5E:00:53:01")), "home");
    // the profile alone: before the link is up, and for status
    assert_eq!(level(e, None, None, None), "home");
    // a router that did not answer, or another one: recognized by the password, so trusted (protections stay), not home
    assert_eq!(level(e, Some("Home"), Some("wpa-psk"), Some("")), "trusted");
    assert_eq!(level(e, Some("Home"), Some("sae"), Some("00:00:5E:00:53:09")), "trusted");
    // ... unless the profile has no password to recognize it by
    for key in ["", "owe", "none", "wpa-eap"] {
        assert_eq!(level(e, Some("Home"), Some(key), Some("00:00:5E:00:53:09")), "untrusted", "{key}");
    }
    assert_eq!(level(e, Some("Home"), Some(""), Some("00:00:5E:00:53:01")), "home"); // as it always was
    for odd in ["null", "{}", "[]", "\"x\"", "5", r#"{"level": "admin", "ssid": "Home"}"#] {
        assert_eq!(level(odd, Some("Home"), Some("sae"), Some("00:00:5E:00:53:01")), "untrusted", "{odd}");
    }
    assert_eq!(g::level_of(None, Some("Home"), Some("sae"), Some("00:00:5E:00:53:01")), "untrusted");
}

#[test]
fn trusted_is_recognized_by_name_and_lock_not_by_router() {
    let e = r#"{"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "wpa-psk", "routers": []}"#;
    for mac in [None, Some(""), Some("02:00:00:00:00:01"), Some("06:00:00:00:00:02")] {
        // a phone hotspot's address changes on restart
        assert_eq!(level(e, Some("Example-Phone"), Some("wpa-psk"), mac), "trusted", "{mac:?}");
    }
    assert_eq!(level(e, Some("Example-Phone"), Some("sae"), Some("02:00:00:00:00:01")), "trusted"); // a stronger lock
    assert_eq!(level(e, Some("Other"), Some("wpa-psk"), None), "untrusted"); // the profile was renamed
    for key in ["", "owe", "none", "ieee8021x", "wpa-eap"] {
        assert_eq!(level(e, Some("Example-Phone"), Some(key), None), "untrusted", "{key}");
    }
    let e3 = r#"{"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "sae", "routers": []}"#;
    assert_eq!(level(e3, Some("Example-Phone"), Some("wpa-psk"), None), "untrusted"); // WPA3 trusted, WPA2 now: a downgrade
    let home = r#"{"ssid": "Example-Home", "level": "home", "key_mgmt": "sae", "routers": ["02:00:00:00:00:01"]}"#;
    assert_eq!(level(home, Some("Example-Home"), Some("sae"), Some("02:00:00:00:00:01")), "home");
    assert_eq!(level(home, Some("Example-Home"), Some("sae"), Some("02:00:00:00:00:09")), "trusted"); // router replaced
    assert_eq!(level(home, Some("Example-Home"), Some("sae"), Some("")), "trusted");
}

#[test]
fn trust_keeps_every_protection() {
    let r = system("trust-keeps");
    wifi(&r, "Example-Phone");
    profile(&r, "Example-Phone", "sae");
    ok(&r, &["trust"]);
    let e = &json_file(&r, TRUSTED)["phone-uuid"];
    assert_eq!(
        (&e["ssid"], &e["level"], &e["key_mgmt"], &e["routers"]),
        (&json!("Example-Phone"), &json!("trusted"), &json!("sae"), &json!([]))
    );
    for absent in ["permanent", "dhcp-send-hostname yes", "systemctl start avahi", "nft delete table inet"] {
        // neither the lockdown nor the quiet table is taken away
        assert!(!called(&r, absent), "{absent}: {}", r.calls());
    }
}

#[test]
fn trust_refuses_networks_without_a_password() {
    let r = system("trust-no-password");
    wifi(&r, "Free");
    r.write(TRUSTED, "{}");
    for key in ["", "owe", "none", "ieee8021x", "wpa-eap"] {
        profile(&r, "Free", key);
        refused(&r, &["trust"]);
        assert_eq!(json_file(&r, TRUSTED), json!({}), "{key}");
    }
}

#[test]
fn trust_home_with_the_real_address_opens_up() {
    let r = system("trust-home-real");
    wifi(&r, "Example-Home");
    profile(&r, "Example-Home", "wpa-psk");
    r.write("/srv/quiet", "");
    r.write(STATE, r#"{"avahi_was_on": true}"#); // Avahi stopped by a guard from before HEI-17: started again
    ok(&r, &["trust", "--home", "--real-address"]);
    let e = &json_file(&r, TRUSTED)["phone-uuid"];
    assert_eq!((&e["level"], &e["routers"]), (&json!("home"), &json!([MAC])));
    assert!(called(&r, "802-11-wireless.cloned-mac-address permanent ipv4.dhcp-send-hostname yes"), "{}", r.calls());
    assert!(called(&r, "systemctl start avahi-daemon"));
    assert_eq!(quiet(&r), None, "the quiet table goes at home");
}

#[test]
fn trust_home_without_the_real_address_stays_private() {
    let r = system("trust-home-private");
    wifi(&r, "Example-Home");
    ok(&r, &["trust", "--home"]);
    assert!(!called(&r, "permanent"), "{}", r.calls());
    refused(&r, &["trust", "--real-address"]); // only with --home
}

#[test]
fn trust_by_uuid_refuses_another_connection() {
    let r = system("trust-by-uuid");
    wifi(&r, "Example-Phone");
    refused(&r, &["trust", "--uuid", "other-uuid"]);
    assert!(r.read(TRUSTED).is_none());
    ok(&r, &["trust", "--uuid", "phone-uuid"]);
    assert!(r.read(TRUSTED).is_some());
}

#[test]
fn status_names_levels_and_what_is_in_force() {
    let r = system("status-levels");
    trusted(
        &r,
        json!({"phone-uuid": {"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "sae", "routers": []},
               "home-uuid": {"ssid": "Example-Home", "routers": ["02:00:00:00:00:01"]}, "odd": [1]}),
    );
    wifi(&r, "Example-Phone");
    profile(&r, "Example-Phone", "sae");
    r.write(
        STATE,
        r#"{"wifi": "phone-uuid", "level": "trusted", "protections": {"firewall": true, "not_announcing": true, "own_address": true, "no_name": true, "vpn": false}}"#,
    );
    let text = ok(&r, &["status"]).stdout;
    for want in [
        "  Example-Phone: trusted (WPA3-Personal)",
        "  Example-Home: home, router 02:00:00:00:00:01",
        "now on: Example-Phone, trusted (WPA3-Personal)",
        "the firewall blocks connections in: yes",
        "the VPN: no",
        "DNS isn't encrypted",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
}

#[test]
fn untrust_restores_a_private_profile() {
    let r = system("untrust-private");
    trusted(&r, json!({"home-uuid": {"ssid": "Example-Home", "level": "home", "routers": [MAC]}, "x": 5}));
    r.write("/srv/cloned", "permanent\n");
    ok(&r, &["untrust", "Example-Home"]);
    assert_eq!(json_file(&r, TRUSTED), json!({"x": 5}));
    let m = modify(&r, "home-uuid");
    assert!(!m.is_empty() && m[0].contains("dhcp-send-hostname no") && m[0].contains("cloned-mac-address stable"), "{}", r.calls());
}

#[test]
fn trusted_hotspot_is_quiet_but_keeps_its_protections() {
    let r = system("trusted-hotspot");
    trusted(&r, json!({"phone-uuid": {"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "wpa-psk", "routers": []}}));
    profile(&r, "Example-Phone", "wpa-psk");
    no_vpn(&r);
    for mac in ["02:00:00:00:00:01", "06:00:00:00:00:02"] {
        // the hotspot restarted: a new router address
        clear(&r);
        router(&r, mac);
        ok(&r, &["pre-up", "wlan0", "phone-uuid"]);
        ok(&r, &["up", "wlan0", "phone-uuid"]);
        assert!(r.read(LAST).is_none(), "no notice on a trusted network");
        assert_eq!(quiet(&r), Some(false), "the quiet table is in place");
        assert!(called(&r, "ipv4.dhcp-send-hostname no"), "still no name sent");
        assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "Avahi keeps running (HEI-17): {}", r.calls());
        let st = state(&r);
        assert_eq!((&st["level"], &st["trusted"]), (&json!("trusted"), &json!(false)));
        assert!(st["protections"].is_object());
    }
}

#[test]
fn trusted_network_keeps_the_vpn() {
    let r = system("trusted-vpn");
    trusted(&r, json!({"phone-uuid": {"ssid": "Cafe", "level": "trusted", "key_mgmt": "wpa-psk", "routers": []}}));
    ok(&r, &["pre-up", "wlan0", "phone-uuid"]);
    assert!(lock_loaded(&r));
    ok(&r, &["up", "wlan0", "phone-uuid"]);
    assert!(called(&r, "nmcli connection up vpn-uuid"));
    assert!(r.read(LAST).is_none(), "no vpn-up notice on a trusted network");
    assert_eq!(state(&r)["protections"]["vpn"], json!(true));
    // the VPN dropping later still drops the Wi-Fi: the kill switch is a protection
    clear(&r);
    ok(&r, &["down", "wg-heimdall", "vpn-uuid"]);
    assert!(called(&r, "nmcli device disconnect wlan0"), "{}", r.calls());
}

#[test]
fn trusted_name_without_its_lock_is_untrusted() {
    let r = system("trusted-lock");
    trusted(&r, json!({"phone-uuid": {"ssid": "Cafe", "level": "trusted", "key_mgmt": "sae", "routers": []}}));
    profile(&r, "Cafe", "wpa-psk");
    no_vpn(&r);
    ok(&r, &["up", "wlan0", "phone-uuid"]);
    assert_eq!(state(&r)["level"], json!("untrusted"));
    assert!(note(&r)["message"].as_str().unwrap().contains("not its security (it's WPA2-Personal now)"), "{}", note(&r));
}

#[test]
fn home_router_changed_is_trusted_with_a_note() {
    let r = system("home-router-changed");
    trusted(&r, json!({"home-uuid": {"ssid": "Cafe", "level": "home", "key_mgmt": "wpa-psk", "routers": ["02:00:00:00:00:01"]}}));
    router(&r, "02:00:00:00:00:09");
    ok(&r, &["up", "wlan0", "home-uuid"]);
    assert_eq!(state(&r)["level"], json!("trusted"));
    assert!(note(&r)["message"].as_str().unwrap().contains("device list is paused"), "{}", note(&r));
    assert_eq!(quiet(&r), Some(false), "not home: quiet");
}

#[test]
fn no_vpn_note_on_every_connection() {
    // the owner's choice (2026-11-15): an untrusted network says so on every connection; a trusted one never
    let r = system("no-vpn-note");
    no_vpn(&r);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!(note(&r)["event"], json!("no-vpn"));
    std::fs::remove_file(r.host(LAST)).unwrap();
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!(note(&r)["event"], json!("no-vpn"), "again on the next connection");
}

#[test]
fn home_takes_the_quiet_table_away_and_down_leaves_it() {
    let r = system("home-quiet");
    trusted(&r, json!({"home-uuid": {"ssid": "Cafe", "routers": [MAC]}}));
    r.write("/srv/quiet", "");
    ok(&r, &["up", "wlan0", "home-uuid"]);
    assert_eq!(quiet(&r), None);
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    assert_eq!(quiet(&r), Some(false), "loaded before an untrusted network carries traffic");
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    clear(&r);
    r.write("/srv/devices", "wlan1:wifi:connected:Other\n"); // another Wi-Fi still up
    ok(&r, &["down", "wlan0", "cafe-uuid"]);
    assert_eq!(quiet(&r), Some(false), "left in place for the next network");
    r.write("/srv/devices", "");
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    ok(&r, &["down", "wlan0", "cafe-uuid"]); // no Wi-Fi any more: the table stays, muting Wi-Fi for the next one
    assert_eq!(quiet(&r), Some(false));
    assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "Avahi keeps running (HEI-17): {}", r.calls());
}

#[test]
fn the_quiet_table_is_in_place_from_boot_and_avahi_keeps_running() {
    // heimdall-wifi-quiet.service at power-on, before NetworkManager brings any network up: the quiet table muting every
    // Wi-Fi interface, and nothing asked of NetworkManager, Avahi or anyone else (HEI-17)
    let r = system("boot");
    let out = ok(&r, &["boot"]);
    assert_eq!(calls(&r), ["nft list table inet heimdall_wifi_quiet", "nft -f -"]);
    assert_eq!((quiet(&r), r.read_str("/srv/quiet-rules")), (Some(false), g::quiet_ruleset(false)));
    assert!(out.stdout.contains("the quiet table is in place"), "{}", out.stdout);
    assert!(r.read(STATE).is_none(), "nothing written");
    // the unit again: in place already, nothing loaded
    clear(&r);
    ok(&r, &["boot"]);
    assert_eq!(calls(&r), ["nft list table inet heimdall_wifi_quiet"]);
    // the first network, untrusted: the table stays, Avahi keeps running (what it announces stays in)
    no_vpn(&r);
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!(quiet(&r), Some(false));
    assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "{}", r.calls());
    assert!(state(&r).get("avahi_was_on").is_none());
    // Avahi stopped by a guard from before HEI-17 (its note in /run, until the next restart): started again, the note gone
    std::fs::remove_file(r.host("/srv/avahi-on")).unwrap();
    set_state(&r, json!({"avahi_was_on": true}));
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert!(r.read("/srv/avahi-on").is_some() && state(&r).get("avahi_was_on").is_none(), "{}", r.calls());
    // a home network still takes the table away when it comes up
    trusted(&r, json!({"home-uuid": {"ssid": "Cafe", "routers": [MAC]}}));
    ok(&r, &["up", "wlan0", "home-uuid"]);
    assert_eq!(quiet(&r), None);
    // not loaded: said, and the unit fails; not root: refused
    r.write("/srv/nft-fails", "");
    let out = guard(&r, &["boot"]);
    assert_eq!((out.code, out.stderr.contains("couldn't load the quiet table")), (1, true), "{out:?}");
    let out = r.run_as("/usr/bin/heimdall-wifi-guard", &rust_bin(), &["boot"], &Opts { root: false, ..guard_opts() });
    assert_eq!((out.code, out.stderr.contains("this needs an administrator")), (1, true), "{out:?}");
}

#[test]
fn the_quiet_table_mutes_discovery_and_only_logs_what_comes_in() {
    let rs = g::quiet_ruleset(false);
    assert!(rs.contains("oifname != \"wl*\" accept"));
    assert!(rs.contains("iifname != \"wl*\" accept"));
    // NetBIOS, KDE Connect, SSDP, WS-Discovery, mDNS, LLMNR, Dropbox, Syncthing, Steam, Spotify Connect
    assert!(rs.contains("udp dport { 137, 138, 1714-1764, 1900, 3702, 5353, 5355, 17500, 21027, 27036, 57621 } counter drop"));
    assert!(rs.contains("tcp dport { 1714-1764, 5355 } counter drop"));
    assert!(rs.contains("log prefix \"heimdall-wifi-in: \""));
    // only what a device on the network itself starts: never a packet of a known flow, a stray one or one from the internet
    for rule in [
        "ct state != new accept",
        "tcp flags & (syn | ack) != syn accept",
        "fib daddr type != local accept",
        "ip saddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept",
        "ip6 saddr != { fc00::/7, fe80::/10 } accept",
    ] {
        assert!(rs.contains(rule), "{rule}");
    }
    assert!(rs.find("ct state != new accept").unwrap() < rs.find("log prefix").unwrap());
    let chain_in = rs.split("chain in {").nth(1).unwrap().split("}\n  chain out").next().unwrap();
    assert!(!chain_in.contains("drop"), "incoming traffic stays with ufw");
    assert!(!chain_in.contains("reject"));
    assert!(rs.starts_with("table inet heimdall_wifi_quiet {}\ndelete table inet heimdall_wifi_quiet\n"), "replaced in one go");
    // and these are the rules the guard loads before an untrusted network carries traffic
    let r = system("quiet-rules");
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    assert_eq!(r.read_str("/srv/quiet-rules"), rs);
}

#[test]
fn protections_are_checked_not_assumed() {
    let r = system("protections");
    no_vpn(&r);
    r.write("/srv/ufw-on", "");
    r.write("/etc/default/ufw", "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n");
    r.write("/etc/ufw/ufw.conf", "ENABLED=yes\n");
    let p = || state(&r)["protections"].clone();
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!(
        (&p()["firewall"], &p()["allowed_in"], &p()["not_announcing"]),
        (&json!(true), &json!([]), &json!(true)),
        "the quiet table mutes Avahi too"
    );
    // a ufw rule letting in a service that listens here: the firewall covers nothing it reaches
    let ss = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*\n\
              tcp LISTEN 0 128 [::]:8000 [::]:*\nudp UNCONN 0 0 *:51820 *:*\n";
    r.write("/srv/ss", ss);
    r.write(
        "/etc/ufw/user.rules",
        "*filter\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n### tuple ### deny tcp 8000 0.0.0.0/0 any 0.0.0.0/0 in\n\
         ### tuple ### allow udp 51820 0.0.0.0/0 any 0.0.0.0/0 out\n### tuple ### route:allow tcp 8000 0.0.0.0/0 any 0.0.0.0/0 in\n",
    );
    r.write(
        "/etc/ufw/user6.rules",
        "### tuple ### limit tcp 7990:8010 ::/0 any ::/0 in_wlan0\n### tuple ### allow any any ::/0 any ::/0 in_eth0\n",
    );
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!((&p()["firewall"], &p()["allowed_in"]), (&json!(false), &json!(["tcp/22", "tcp/8000"])));
    assert_eq!(check::listening_services(ss), ["tcp/22", "tcp/8000", "udp/51820"]);
    for (spec, port, want) in [
        ("22", "22", true),
        ("80,443", "443", true),
        ("6000:6007", "6007", true),
        ("6000:6007", "6008", false),
        ("any", "1", true),
        ("x", "1", false),
        ("22", "x", false),
        ("1:99999999", "5", false),
    ] {
        assert_eq!(g::port_in(spec, port), want, "{spec} {port}");
    }
    // ufw itself: on and dropping (or refusing) by default, or the firewall does not count
    for f in ["/srv/ss", "/etc/ufw/user.rules", "/etc/ufw/user6.rules"] {
        std::fs::remove_file(r.host(f)).unwrap();
    }
    for (policy, enabled, want) in [("ACCEPT", "yes", false), ("REJECT", "no", false), ("REJECT", "yes", true)] {
        r.write("/etc/default/ufw", format!("DEFAULT_INPUT_POLICY=\"{policy}\"\n"));
        r.write("/etc/ufw/ufw.conf", format!("ENABLED={enabled}\n")); // installed but not enabled: no
        ok(&r, &["up", "wlan0", "cafe-uuid"]);
        assert_eq!(p()["firewall"], json!(want), "{policy} {enabled}");
    }
    assert_eq!(p()["own_address"], json!(false), "ip said nothing");
}

#[test]
fn a_late_down_leaves_the_next_connection_alone() {
    // NetworkManager does not wait for the down job: the next connection's pre-up (or up) can come first
    let r = system("late-down");
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    ok(&r, &["pre-up", "wlan0", "other-uuid"]); // the next network is coming up: its lockdown is in place
    clear(&r);
    ok(&r, &["down", "wlan0", "cafe-uuid"]);
    assert!(locked(&r), "the next connection's lockdown stays");
    assert!(!called(&r, "nmcli connection down vpn-uuid"), "{}", r.calls());
    ok(&r, &["up", "wlan0", "other-uuid"]);
    ok(&r, &["down", "wlan0", "cafe-uuid"]); // ... or after its up: its state stays
    assert_eq!((&state(&r)["wifi"], &state(&r)["level"]), (&json!("other-uuid"), &json!("untrusted")));
    assert!(state(&r)["protections"].as_object().is_some_and(|p| !p.is_empty()));
    // the same network again (a reconnect): this interface is connected again by the time the old down runs
    wifi(&r, "Cafe");
    ok(&r, &["down", "wlan0", "other-uuid"]);
    assert_eq!(state(&r)["wifi"], json!("other-uuid"));
    assert!(locked(&r));
    // a mark of a pre-up long ago (its up never came) does not hold anything up
    r.write("/srv/devices", "");
    set_state(&r, json!({"pending": "other-uuid", "pending_at": "2020-01-01T00:00:00Z"}));
    ok(&r, &["down", "wlan0", "other-uuid"]);
    assert_eq!(state(&r)["wifi"], Value::Null);
    assert!(!locked(&r), "a real down still unlocks");
}

#[test]
fn trust_from_home_closes_up_now() {
    let r = system("home-to-trusted");
    trusted(&r, json!({"phone-uuid": {"ssid": "Example-Phone", "routers": [MAC]}})); // home, from before the levels
    wifi(&r, "Example-Phone");
    profile(&r, "Example-Phone", "wpa-psk");
    r.write("/srv/cloned", "permanent\n");
    set_state(&r, json!({"wifi": "phone-uuid", "level": "home", "protections": {"not_announcing": false}}));
    let out = ok(&r, &["trust"]);
    assert_eq!(quiet(&r), Some(false), "the quiet table is loaded now, not at the next connection");
    assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "Avahi keeps running (HEI-17): {}", r.calls());
    assert!(calls(&r).iter().any(|c| c.contains("cloned-mac-address stable") && c.contains("dhcp-send-hostname no")), "{}", r.calls());
    assert_eq!(state(&r)["level"], json!("trusted"));
    assert_eq!(state(&r)["protections"]["not_announcing"], json!(true));
    assert!(out.stdout.contains("Reconnect to it"), "{}", out.stdout);
}

#[test]
fn trust_refuses_unknown_options() {
    let r = system("trust-options");
    wifi(&r, "Example-Phone");
    for args in [&["trust", "--hom"][..], &["trust", "--home", "-x"], &["trust", "home"]] {
        refused(&r, args);
    }
    assert!(r.read(TRUSTED).is_none(), "nothing changed");
    ok(&r, &["trust", "--uuid", "phone-uuid", "--home"]);
    assert!(r.read(TRUSTED).is_some());
}

#[test]
fn a_trusted_profile_with_another_password_is_untrusted() {
    use std::os::unix::fs::PermissionsExt;
    let r = system("password");
    wifi(&r, "Example-Phone");
    r.write("/srv/ssid", "Example-Phone\n");
    r.write("/srv/psk", "a long made-up password\n");
    no_vpn(&r);
    ok(&r, &["trust"]);
    let pins = json_file(&r, KEYS);
    assert_eq!(pins.as_object().unwrap().keys().collect::<Vec<_>>(), ["phone-uuid"]);
    assert!(!r.read_str(KEYS).contains("made-up password"), "only a fingerprint is kept");
    assert_eq!(std::fs::metadata(r.host(KEYS)).unwrap().permissions().mode() & 0o777, 0o600);
    ok(&r, &["up", "wlan0", "phone-uuid"]);
    assert_eq!(state(&r)["level"], json!("trusted"));
    r.write("/srv/psk", "another password\n"); // the saved profile edited to join somebody else's network of the same name
    ok(&r, &["up", "wlan0", "phone-uuid"]);
    assert_eq!(state(&r)["level"], json!("untrusted"));
    assert!(note(&r)["message"].as_str().unwrap().contains("its saved password has changed since you trusted it"), "{}", note(&r));
    ok(&r, &["untrust", "Example-Phone"]);
    assert_eq!(json_file(&r, KEYS), json!({}));
}

#[test]
fn a_renamed_trusted_profile_is_untrusted_and_says_so() {
    let r = system("renamed");
    trusted(&r, json!({"phone-uuid": {"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "wpa-psk", "routers": []}}));
    no_vpn(&r);
    r.write("/srv/ssid", "Example-Other\n");
    ok(&r, &["up", "wlan0", "phone-uuid"]);
    assert_eq!(state(&r)["level"], json!("untrusted"));
    let msg = note(&r)["message"].as_str().unwrap().to_string();
    assert!(msg.contains("now has another network's name (Example-Other)") && !msg.contains("lock"), "{msg}");
}

#[test]
fn home_router_changed_is_told_once_a_day() {
    let r = system("router-once-a-day");
    // a hotspot trusted before the levels
    trusted(&r, json!({"home-uuid": {"ssid": "Example-Phone", "routers": ["02:00:00:00:00:01"]}}));
    no_vpn(&r);
    router(&r, "06:00:00:00:00:02");
    ok(&r, &["up", "wlan0", "home-uuid"]);
    assert!(note(&r)["message"].as_str().unwrap().contains("If it's a phone hotspot"), "{}", note(&r));
    std::fs::remove_file(r.host(LAST)).unwrap();
    router(&r, "0A:00:00:00:00:03");
    ok(&r, &["up", "wlan0", "home-uuid"]);
    assert!(r.read(LAST).is_none(), "said already today");
}

#[test]
fn status_says_whether_inbound_devices_are_reported() {
    let r = system("inbound");
    let watch = |r: &Root| {
        let out = ok(r, &["status"]).stdout;
        out.lines().find_map(|l| l.strip_prefix("devices reaching your computer: ")).unwrap_or_default().to_string()
    };
    assert_eq!(watch(&r), "not reported: heimdalld isn't running");
    r.write("/srv/heimdalld-on", "");
    assert!(watch(&r).contains("can't read the kernel log"), "{}", watch(&r));
    r.write("/srv/heimdalld-groups", "limbo-heimdall systemd-journal\n");
    assert!(watch(&r).starts_with("reported"), "{}", watch(&r));
    r.write("/etc/heimdall/config.json", r#"{"firewall": false}"#);
    assert!(watch(&r).contains("firewall watch is off"), "{}", watch(&r));
}

#[test]
fn ufw_rules_with_comments_logging_and_applications_are_read() {
    // as ufw writes them: a comment (hex) after the rule, logged actions, application rules, no direction, forwarded rules
    let rules = g::ufw_in_rules(
        "### tuple ### allow tcp 8931 0.0.0.0/0 any 192.168.0.7 in comment=4865696d64616c6c206d657368\n\
         ### tuple ### allow_log tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in\n\
         ### tuple ### limit_log-all tcp 2223 0.0.0.0/0 any 0.0.0.0/0 in_wlan0\n\
         ### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in\n\
         ### tuple ### allow udp 9 0.0.0.0/0 any 0.0.0.0/0\n\
         ### tuple ### route:allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n\
         ### tuple ### deny_log tcp 81 0.0.0.0/0 any 0.0.0.0/0 in\n\
         ### tuple ### allow tcp 82 0.0.0.0/0 any 0.0.0.0/0 out comment=78\n\
         ### tuple ### allow tcp 83 0.0.0.0/0 any 0.0.0.0/0 in_eth0\n",
    );
    let want: Vec<(String, String)> = [("tcp", "8931"), ("tcp", "2222"), ("tcp", "2223"), ("tcp", "22"), ("udp", "9")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    assert_eq!(rules, want);
    // the mesh port of docs/MESH.md is let in: what the guard finds on a network
    let r = system("ufw-written");
    no_vpn(&r);
    r.write("/srv/ss", "tcp LISTEN 0 128 0.0.0.0:8931 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*\n");
    r.write("/etc/ufw/user.rules", "### tuple ### allow tcp 8931 0.0.0.0/0 any 192.168.0.7 in comment=4865696d64616c6c206d657368\n");
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!(state(&r)["protections"]["allowed_in"], json!(["tcp/8931"]));
}

#[test]
fn the_quiet_table_holds_discovery_only_on_the_local_network() {
    let rs = g::quiet_ruleset(false);
    let out = rs.split("chain out {").nth(1).unwrap();
    // discovery to an internet address passes (PPTP 1723, H.323 1719/1720 share the KDE Connect ports)
    let local = "ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept";
    assert!(out.find(local).unwrap() < out.find("counter drop").unwrap());
    assert!(out.contains("ip6 daddr != { fc00::/7, fe80::/10, ff00::/8 } accept"));
    // the router: once per connection, a prefix of its own
    assert!(rs.contains("ip saddr @router4 limit rate 30/minute log prefix \"heimdall-wifi-in-router: \" level info add @seen4 { ip saddr timeout 7d } accept"));
    let opened = g::quiet_ruleset(true);
    assert!(!opened.contains("counter drop"), "a discoverable network: discovery is let out");
    assert!(opened.contains("comment \"heimdall quiet 4 discoverable\""));
    let chain_in = |s: &str| s.split("chain in {").nth(1).unwrap().split("chain out").next().unwrap().to_string();
    assert_eq!(chain_in(&rs), chain_in(&opened), "the same inbound log");
}

#[test]
fn the_router_is_told_once_per_connection() {
    let r = system("router-told");
    no_vpn(&r);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    // the last network's router and senders go first (the table stays from one network to the next)
    let c = calls(&r);
    let at = |w: &str| c.iter().position(|x| x == w).unwrap_or_else(|| panic!("{w}: {c:?}"));
    let add = at("nft add element inet heimdall_wifi_quiet router4 { 192.0.2.1 }");
    assert!(at("nft flush set inet heimdall_wifi_quiet router4") < add && at("nft flush set inet heimdall_wifi_quiet seen4") < add);
    clear(&r);
    r.write("/srv/routes", r#"[{"gateway":"fe80::1"}]"#); // not an IPv4 address: the old router forgotten, no new one
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert!(calls(&r).iter().any(|x| x == "nft flush set inet heimdall_wifi_quiet router4"));
    assert!(!called(&r, "add element"), "{}", r.calls());
    // a fresh table from trust, or from discoverable on the network connected now, learns the router again
    router(&r, MAC);
    wifi(&r, "Cafe");
    for args in [&["trust"][..], &["discoverable", "on"]] {
        set_state(&r, json!({"wifi": "phone-uuid"}));
        clear(&r);
        ok(&r, args);
        assert!(calls(&r).iter().any(|x| x == "nft add element inet heimdall_wifi_quiet router4 { 192.0.2.1 }"), "{args:?}: {}", r.calls());
    }
}

#[test]
fn discoverable_is_the_owners_choice_per_network() {
    let r = system("discoverable");
    wifi(&r, "Cafe");
    no_vpn(&r);
    ok(&r, &["pre-up", "wlan0", "phone-uuid"]);
    ok(&r, &["up", "wlan0", "phone-uuid"]); // untrusted, quiet
    assert_eq!(quiet(&r), Some(false));
    assert_eq!(ok(&r, &["discoverable"]).stdout.lines().last(), Some("Cafe: discoverable off"));
    assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "Avahi keeps running (HEI-17): {}", r.calls());
    clear(&r);
    ok(&r, &["discoverable", "on"]); // at once on the network connected now: discovery let out, Avahi's announcements too
    assert_eq!(quiet(&r), Some(true));
    assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "Avahi keeps running (HEI-17): {}", r.calls());
    let remembered = json!({"phone-uuid": {"ssid": "Cafe", "level": "untrusted", "discoverable": true}});
    assert_eq!(json_file(&r, TRUSTED), remembered);
    let p = &state(&r)["protections"];
    assert_eq!((&p["discoverable"], &p["not_announcing"]), (&json!(true), &json!(false)), "said honestly");
    assert_eq!(
        level(r#"{"ssid": "Cafe", "level": "untrusted", "discoverable": true}"#, Some("Cafe"), Some("wpa-psk"), Some("x")),
        "untrusted"
    );
    ok(&r, &["up", "wlan0", "phone-uuid"]); // the next connection: still discoverable, still untrusted (the VPN, the notices)
    assert_eq!((quiet(&r), &state(&r)["level"]), (Some(true), &json!("untrusted")));
    let msg = note(&r)["message"].as_str().unwrap().to_string();
    assert!(msg.contains("there's no VPN") && !msg.contains("not announcing"), "{msg}");
    ok(&r, &["trust"]); // trusting keeps the choice
    assert_eq!(json_file(&r, TRUSTED)["phone-uuid"]["discoverable"], json!(true));
    assert_eq!(quiet(&r), Some(true));
    ok(&r, &["untrust", "Cafe"]); // ... and so does untrusting
    assert_eq!(json_file(&r, TRUSTED), remembered);
    refused(&r, &["discoverable", "off", "--uuid", "phone-uuid"]); // only a UUID as NetworkManager writes it
    ok(&r, &["discoverable", "off"]);
    assert_eq!(quiet(&r), Some(false));
    assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "Avahi keeps running (HEI-17): {}", r.calls());
    assert_eq!(json_file(&r, TRUSTED), json!({}), "nothing left to remember");
    for args in [&["discoverable", "maybe"][..], &["discoverable", "on", "off"], &["discoverable", "on", "--uuid"]] {
        refused(&r, args);
    }
    let uuid = "0e3f5a1c-2222-4333-8444-955566667777";
    clear(&r);
    ok(&r, &["discoverable", "--uuid", uuid]);
    assert!(calls(&r).iter().any(|c| *c == format!("nmcli -g 802-11-wireless.ssid connection show uuid {uuid}")), "{}", r.calls());
    r.write("/srv/ssid", "\n"); // not a saved Wi-Fi profile
    refused(&r, &["discoverable", "on", "--uuid", uuid]);
    for odd in ["0E3F5A1C-2222-4333-8444-955566667777", "0e3f5a1c-2222-4333-8444-95556666777", "0e3f5a1c22224333844495556666777700", ""] {
        refused(&r, &["discoverable", "--uuid", odd]);
    }
}

#[test]
fn untrust_takes_effect_at_once() {
    let r = system("untrust-now");
    trusted(&r, json!({"phone-uuid": {"ssid": "Example-Phone", "routers": [MAC]}})); // home
    wifi(&r, "Example-Phone");
    r.write("/srv/ssid", "Example-Phone\n");
    ok(&r, &["up", "wlan0", "phone-uuid"]);
    assert_eq!(quiet(&r), None);
    let out = ok(&r, &["untrust", "Example-Phone"]);
    assert_eq!(quiet(&r), Some(false), "the quiet table now, not at the next connection");
    assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "Avahi keeps running (HEI-17): {}", r.calls());
    assert_eq!((&state(&r)["level"], &state(&r)["trusted"]), (&json!("untrusted"), &json!(false)));
    assert!(out.stdout.contains("Reconnect"), "{}", out.stdout);
}

#[test]
fn untrusted_network_locks_first_then_vpn() {
    let r = system("untrusted-vpn");
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    assert!(lock_loaded(&r));
    let locked_at = calls(&r).len();
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    let c = calls(&r);
    let vpn = c.iter().position(|x| x == "nmcli connection up vpn-uuid").unwrap_or_else(|| panic!("{c:?}"));
    assert!(locked_at <= vpn, "locked before the VPN");
    assert!(!called(&r, "nmcli device disconnect wlan0"));
    assert_eq!(note(&r)["event"], json!("vpn-up"));
    assert!(!called(&r, "avahi") && r.read("/srv/avahi-on").is_some(), "Avahi keeps running (HEI-17): {}", r.calls());
    assert_eq!(quiet(&r), Some(false), "what it announces stays in");
    assert!(called(&r, "ipv4.dhcp-send-hostname no"));
}

#[test]
fn vpn_failure_drops_the_wifi() {
    let r = system("vpn-fails");
    r.write("/srv/vpn-fails", "");
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert!(called(&r, "nmcli device disconnect wlan0"));
    assert_eq!(note(&r)["event"], json!("dropped"));
}

#[test]
fn vpn_dropping_later_drops_the_wifi() {
    let r = system("vpn-drops");
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    clear(&r);
    ok(&r, &["down", "wg-heimdall", "vpn-uuid"]);
    assert!(called(&r, "nmcli device disconnect wlan0"));
    assert_eq!(note(&r)["event"], json!("dropped"));
}

#[test]
fn home_network_is_left_alone_unless_its_router_differs() {
    let r = system("home-left-alone");
    trusted(&r, json!({"home-uuid": {"ssid": "Home", "routers": [MAC]}}));
    ok(&r, &["pre-up", "wlan0", "home-uuid"]);
    ok(&r, &["up", "wlan0", "home-uuid"]);
    assert!(!lock_loaded(&r));
    assert!(!called(&r, "nmcli connection up vpn-uuid"));
    // the same profile, but a different router: not home any more (recognized by its password: trusted, the VPN stays on)
    clear(&r);
    router(&r, "02:00:00:00:00:09");
    ok(&r, &["up", "wlan0", "home-uuid"]);
    assert!(lock_loaded(&r));
    assert!(called(&r, "nmcli connection up vpn-uuid"));
    r.write("/srv/key", "\n"); // ... and with no password to recognize it by: untrusted
    clear(&r);
    ok(&r, &["up", "wlan0", "home-uuid"]);
    assert!(called(&r, "nmcli connection up vpn-uuid"));
    assert_eq!(state(&r)["level"], json!("untrusted"));
}

#[test]
fn untrusted_network_gets_a_private_address_unless_one_was_chosen() {
    let r = system("private-address");
    no_vpn(&r);
    for real in ["", "permanent"] {
        clear(&r);
        r.write("/srv/cloned", format!("{real}\n"));
        ok(&r, &["up", "wlan0", "cafe-uuid"]);
        assert!(
            modify(&r, "cafe-uuid")[0].contains("802-11-wireless.cloned-mac-address stable"),
            "the real address ({real:?}) is replaced"
        );
    }
    for chosen in ["random", "stable", "02:1A:2B:3C:4D:5E"] {
        clear(&r);
        r.write("/srv/cloned", format!("{chosen}\n"));
        ok(&r, &["up", "wlan0", "cafe-uuid"]);
        let m = &modify(&r, "cafe-uuid")[0];
        assert!(!m.contains("cloned-mac-address"), "a chosen address ({chosen}) is kept");
        assert!(m.contains("ipv4.dhcp-send-hostname no"));
    }
}

#[test]
fn the_private_profile_has_dhcp_identifiers_and_ipv6_privacy() {
    let r = system("private-profile");
    no_vpn(&r);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    let m = modify(&r, "cafe-uuid");
    assert_eq!(m.len(), 2, "{}", r.calls());
    assert!(m[0].contains("ipv4.dhcp-client-id mac ipv6.dhcp-duid ll"));
    // the address NetworkManager makes up is locally administered; no mask may keep (or borrow) a maker's prefix
    assert!(m[0].ends_with("802-11-wireless.cloned-mac-address stable 802-11-wireless.generate-mac-address-mask "), "{}", m[0]);
    assert!(r.read_str("/.fake-argv").contains("[802-11-wireless.generate-mac-address-mask] []\n"), "the mask cleared");
    // IPv6 privacy in a call of its own: a profile NetworkManager refuses it for keeps the rest
    assert_eq!(m[1], "nmcli connection modify cafe-uuid ipv6.ip6-privacy 2 ipv6.addr-gen-mode stable-privacy");
}

#[test]
fn an_iphones_usb_link_keeps_its_address_but_not_its_name() {
    // the ipheth driver cannot take an address of its own (NetworkManager's made-up one made the connection fail): the rest of
    // the private profile still applies, and no "used its real address" notice, as the address is the phone's
    let r = system("iphone-link");
    wired(&r);
    // the fake /sys: eth0 is a USB device driven by ipheth
    r.mkdir("/sys/devices/usb1/1-2/1-2:1.2", 0o755);
    r.mkdir("/sys/bus/usb/drivers/ipheth", 0o755);
    r.symlink("/sys/bus/usb/drivers/ipheth", "/sys/devices/usb1/1-2/1-2:1.2/driver");
    r.symlink("/sys/devices/usb1/1-2/1-2:1.2", "/sys/class/net/eth0/device");
    ok(&r, &["pre-up", "eth0", "wired-uuid"]);
    ok(&r, &["up", "eth0", "wired-uuid"]);
    let m = modify(&r, "wired-uuid");
    assert_eq!(m.len(), 2, "{}", r.calls());
    assert!(m[0].contains("ipv4.dhcp-send-hostname no ipv6.dhcp-send-hostname no ipv4.dhcp-client-id mac ipv6.dhcp-duid ll"), "{}", m[0]);
    assert!(!m[0].contains("cloned-mac-address"), "{}", m[0]);
    assert!(m[1].contains("ipv6.ip6-privacy 2"));
    assert!(!r.read_str(LAST).contains("real hardware address"));
    // NetworkManager's own defaults exempt the same driver, and only from the made-up address
    let conf = std::fs::read_to_string(repo().join("packaging/net/heimdall-wifi-privacy.conf")).unwrap();
    assert!(conf.contains("match-device=type:ethernet,except:driver:ipheth"));
    let phone = conf.split("[connection-heimdall-phone-link-privacy]").nth(1).unwrap().split("\n[").next().unwrap();
    assert!(phone.contains("match-device=driver:ipheth"));
    assert!(phone.contains("ipv4.dhcp-send-hostname=0"));
    assert!(!phone.contains("cloned-mac-address"));
}

#[test]
fn a_name_held_back_as_nmcli_says_it() {
    use heimdall::cli::wifitools::guard::sends_no_name;
    assert!(sends_no_name("0\n") && sends_no_name("no\n"));
    for sent in ["-1\n", "1\n", "yes\n", ""] {
        assert!(!sends_no_name(sent), "{sent:?}");
    }
}

/// NetworkManager's own defaults: what it wants as a number it passes over when it is a word, without a sound (HEI-141: the computer's
/// name went out at the first connection to each network). A key that is in neither list is to be looked up first.
#[test]
fn networkmanagers_defaults_are_written_as_it_reads_them() {
    const NUMBERS: [&str; 4] = ["ipv4.dhcp-send-hostname", "ipv6.dhcp-send-hostname", "ipv6.ip6-privacy", "ipv6.addr-gen-mode"];
    const WORDS: [&str; 5] =
        ["match-device", "wifi.cloned-mac-address", "ethernet.cloned-mac-address", "ipv4.dhcp-client-id", "ipv6.dhcp-duid"];
    let conf = std::fs::read_to_string(repo().join("packaging/net/heimdall-wifi-privacy.conf")).unwrap();
    let mut names = 0;
    for (key, value) in conf.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once('=')) {
        assert!(NUMBERS.contains(&key) || WORDS.contains(&key), "{key}: a number or a word?");
        assert_eq!(NUMBERS.contains(&key), value.parse::<u8>().is_ok(), "{key}={value}");
        if key.ends_with("dhcp-send-hostname") {
            assert_eq!(value, "0", "no computer name");
            names += 1;
        }
    }
    assert_eq!(names, 6, "for IPv4 and IPv6: Wi-Fi, wired, the phone's cable");
}

#[test]
fn an_untrusted_wired_network_gets_the_private_profile_and_nothing_else() {
    let r = system("wired-untrusted");
    wired(&r);
    ok(&r, &["pre-up", "eth0", "wired-uuid"]);
    ok(&r, &["up", "eth0", "wired-uuid"]);
    let m = modify(&r, "wired-uuid");
    assert_eq!(m.len(), 2, "{}", r.calls());
    assert!(m[0].contains("ipv4.dhcp-send-hostname no ipv6.dhcp-send-hostname no ipv4.dhcp-client-id mac ipv6.dhcp-duid ll"));
    assert!(m[0].contains("802-3-ethernet.cloned-mac-address stable 802-3-ethernet.generate-mac-address-mask "), "{}", m[0]);
    assert!(!called(&r, "802-11-wireless"), "{}", r.calls());
    assert!(m[1].contains("ipv6.ip6-privacy 2"));
    // Wi-Fi's own measures are not wired's: no lockdown, no quiet table, no Avahi, no state, no VPN
    assert!(!lock_loaded(&r) && r.read("/srv/quiet-rules").is_none());
    for absent in ["systemctl stop avahi-daemon.socket avahi-daemon.service", "nmcli connection up vpn-uuid", "nft -f -"] {
        assert!(!called(&r, absent), "{absent}");
    }
    assert!(r.read(STATE).is_none());
    let n = note(&r);
    assert_eq!((&n["event"], &n["ssid"]), (&json!("wired"), &json!("Wired connection 1")));
    let msg = n["message"].as_str().unwrap();
    // at most what the notification shows
    assert!(msg.contains("trust --home --real-address") && msg.chars().count() <= 300, "{msg}");
    // once a day, and not at all once the address is its own
    std::fs::remove_file(r.host(LAST)).unwrap();
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert!(r.read(LAST).is_none());
    std::fs::remove_file(r.host(NOTES)).unwrap();
    r.write("/srv/link", r#"[{"ifname": "eth0", "address": "02:00:00:00:00:07", "permaddr": "00:00:5e:00:53:07"}]"#);
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert!(r.read(LAST).is_none());
    // a chosen address is kept, and other kinds of connection (a VPN, a bridge) are not touched
    clear(&r);
    r.write("/srv/cloned", "random\n");
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert!(!modify(&r, "wired-uuid").iter().any(|c| c.contains("cloned-mac-address")), "{}", r.calls());
    for kind in ["wireguard", "bridge", ""] {
        clear(&r);
        r.write("/srv/ctype", format!("{kind}\n"));
        ok(&r, &["up", "wg-heimdall", "vpn-uuid"]);
        assert!(!called(&r, "modify"), "{kind}: {}", r.calls());
    }
}

#[test]
fn a_home_wired_network_is_bound_to_its_router() {
    let r = system("wired-home");
    wired(&r);
    trusted(&r, json!({"wired-uuid": {"name": "Wired connection 1", "wired": true, "level": "home", "routers": [MAC]}}));
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert!(!called(&r, "modify"), "home is left as it is");
    router(&r, ""); // the router did not answer: left as it is
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert!(!called(&r, "modify"));
    // the same profile plugged in elsewhere: private again, and told it used the real address there
    let elsewhere = "02:00:00:00:00:09";
    router(&r, elsewhere);
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert!(called(&r, "802-3-ethernet.cloned-mac-address stable"), "{}", r.calls());
    assert!(note(&r)["message"].as_str().unwrap().contains("router is a different one"), "{}", note(&r));
    assert_eq!(json_file(&r, TRUSTED)["wired-uuid"]["level"], json!("home"), "the entry stays: back home it is home again");
    // an entry that is not a wired one (a Wi-Fi entry, a hand-edited one) does not make a wired profile home
    for e in [json!({"ssid": "Home", "routers": [elsewhere]}), json!({"name": "x", "wired": 1, "level": "home", "routers": [elsewhere]})] {
        trusted(&r, json!({ "wired-uuid": e.clone() }));
        clear(&r);
        ok(&r, &["up", "eth0", "wired-uuid"]);
        assert!(called(&r, "802-3-ethernet.cloned-mac-address stable"), "{e}");
    }
}

#[test]
fn trust_on_a_wired_network() {
    let r = system("wired-trust");
    wired(&r);
    let out = refused(&r, &["trust"]); // nothing to stop the notices of
    assert!(out.stderr.contains("trust --home"), "{}", out.stderr);
    assert!(r.read(TRUSTED).is_none());
    refused(&r, &["trust", "--home", "--uuid", "other-uuid"]);
    assert!(r.read(TRUSTED).is_none());
    ok(&r, &["trust", "--home", "--uuid", "phone-uuid"]); // the fake's connected device answers phone-uuid
    let e = json_file(&r, TRUSTED)["phone-uuid"].clone();
    assert_eq!(
        (&e["name"], &e["wired"], &e["level"], &e["routers"]),
        (&json!("Wired connection 1"), &json!(true), &json!("home"), &json!([MAC]))
    );
    assert!(e.get("ssid").is_none());
    assert!(!called(&r, "permanent"));
    ok(&r, &["trust", "--home", "--real-address"]);
    assert!(
        calls(&r).iter().any(|c| c
            == "nmcli connection modify phone-uuid 802-3-ethernet.cloned-mac-address permanent ipv4.dhcp-send-hostname yes ipv6.dhcp-send-hostname yes"),
        "{}",
        r.calls()
    );
    assert!(!calls(&r).iter().any(|c| c.starts_with("nft ")), "Wi-Fi's measures are not touched: {}", r.calls());
    router(&r, "");
    refused(&r, &["trust", "--home"]);
    // with Wi-Fi connected too, Wi-Fi comes first, as before; the wired one by its UUID
    r.write("/srv/devices", "wlan0:wifi:connected:Cafe\neth0:ethernet:connected:Wired connection 1\n");
    refused(&r, &["trust", "--home"]); // Wi-Fi's router did not answer either
    ok(&r, &["trust"]); // Cafe (wpa-psk): the Wi-Fi one is trusted
    let e = &json_file(&r, TRUSTED)["phone-uuid"];
    assert_eq!((&e["ssid"], &e["level"]), (&json!("Cafe"), &json!("trusted")));
}

#[test]
fn untrust_and_status_on_a_wired_network() {
    let r = system("wired-untrust");
    wired(&r);
    trusted(
        &r,
        json!({"wired-uuid": {"name": "Wired connection 1", "wired": true, "level": "home", "routers": [MAC]},
               "home-uuid": {"ssid": "Example-Home", "level": "home", "routers": [MAC]}}),
    );
    let text = ok(&r, &["status"]).stdout;
    assert!(text.contains(&format!("  Wired connection 1: home (wired), router {MAC}")), "{text}");
    // the wired profile connected now is phone-uuid, not the home one
    assert!(text.contains("wired now: Wired connection 1, untrusted; a hardware address of its own here: no"), "{text}");
    r.write("/srv/cloned", "permanent\n");
    let out = ok(&r, &["untrust", "Wired connection 1"]);
    assert_eq!(json_file(&r, TRUSTED).as_object().unwrap().keys().collect::<Vec<_>>(), ["home-uuid"]);
    let m = modify(&r, "wired-uuid");
    assert!(!m.is_empty() && m[0].contains("802-3-ethernet.cloned-mac-address stable"), "{}", r.calls());
    assert!(out.stdout.contains("Wired connection 1 (wired): from the next connection on"), "{}", out.stdout);
}

#[test]
fn no_vpn_means_quiet_but_not_locked() {
    let r = system("no-vpn-quiet");
    no_vpn(&r);
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert!(!lock_loaded(&r));
    assert_eq!(quiet(&r), Some(false));
    assert_eq!(note(&r)["event"], json!("no-vpn"));
}

#[test]
fn the_ruleset_allows_only_dhcp_and_the_vpn() {
    let vpn =
        py::loads(r#"{"iface": "wg-heimdall", "endpoints": [{"ip": "203.0.113.5", "port": 51820}, {"ip": "2001:db8::5", "port": 51820}]}"#)
            .unwrap();
    let rs = g::ruleset(&vpn).unwrap();
    assert!(rs.contains("policy drop;"));
    assert!(rs.contains("ip daddr 203.0.113.5 udp dport 51820 accept"));
    assert!(rs.contains("ip6 daddr 2001:db8::5 udp dport 51820 accept"));
    assert!(rs.contains("oifname \"wg-heimdall\" accept"));
    assert!(!rs.contains("tcp"));
}

#[test]
fn a_file_of_another_kind_counts_as_missing() {
    // JSON that is not an object (a damaged or hand-edited file) is treated as a missing file, not a traceback
    let r = system("conf-not-an-object");
    for text in ["[]", "null", "\"x\"", "5"] {
        r.write(CONF, text);
        let out = ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
        assert!(out.stderr.is_empty(), "{text}: {}", out.stderr);
    }
    assert!(!lock_loaded(&r), "no VPN, so no lockdown");
}

#[test]
fn wireguard_files_are_read() {
    let wg = "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nEndpoint = 203.0.113.1:51820\n";
    let eps = g::parse_wg(wg).unwrap();
    assert_eq!(py::dumps(&py::Val::List(eps), None), r#"[{"ip": "203.0.113.1", "port": 51820}]"#);
    // the lockdown the guard makes of such a file
    let r = system("wireguard-file");
    r.write("/srv/wg.conf", wg);
    let out = ok(&r, &["ruleset-check", "/srv/wg.conf"]);
    assert!(out.stdout.contains("ip daddr 203.0.113.1 udp dport 51820 accept"), "{}", out.stdout);
}

// ---- Wi-Fi networks: TCP timestamps and Bluetooth; a saved hidden network (HEI-29)

/// BlueZ with these adapters, each discoverable or not (/srv/bt-NAME, "true" or "false"), answering `busctl call` as BlueZ
/// does; /srv/bluez-off: BlueZ is not running. The kernel's entry of a connection (hci0:12) sits beside the adapters.
fn bluez(r: &Root, adapters: &[(&str, bool)]) {
    for (a, on) in adapters {
        r.mkdir(&format!("/sys/class/bluetooth/{a}"), 0o755);
        r.write(&format!("/srv/bt-{a}"), if *on { "true" } else { "false" });
    }
    r.mkdir("/sys/class/bluetooth/hci0:12", 0o755);
    recorder(
        r,
        "busctl",
        r#"[ -e /srv/bluez-off ] && { echo 'Call failed: Destination does not exist' >&2; exit 1; }
[ "$1" = --auto-start=no ] || { echo 'this would start BlueZ' >&2; exit 9; }
a=${5#/org/bluez/}
[ -e "/srv/bt-$a" ] || { echo 'Call failed: Unknown object' >&2; exit 1; }
case "$7" in
  Get) echo "v b $(cat "/srv/bt-$a")" ;;
  Set) printf '%s' "${12}" > "/srv/bt-$a" ;;
  *) exit 1 ;;
esac
"#,
    );
}

/// Whether BlueZ has the adapter discoverable now ("true" or "false").
fn bt(r: &Root, adapter: &str) -> String {
    r.read_str(&format!("/srv/bt-{adapter}"))
}

/// net.ipv4.tcp_timestamps as the guard left it.
fn timestamps(r: &Root) -> String {
    r.read_str(TIMESTAMPS).trim().to_string()
}

/// A key of the guard's state (None: not there).
fn kept(r: &Root, key: &str) -> Option<Value> {
    state(r).get(key).cloned()
}

#[test]
fn tcp_timestamps_steps() {
    for (on, now, was, write, keep) in [
        (true, "1\n", None, Some("0"), Some("1")),
        (true, "2", None, Some("0"), Some("2")),
        (true, "0", Some("1"), None, Some("1")), // a second untrusted connection, or the guard again after a crash
        (true, "0", None, None, None),           // off by my own choice: nothing to put back
        (true, "1", Some("2"), Some("0"), Some("1")), // set again by hand in between: that is what was there
        (false, "0", Some("1"), Some("1"), None),
        (false, "2", Some("1"), None, None), // set by hand while on the network: it stays
        (false, "0", None, None, None),
        (false, "1", None, None, None),
        (true, "", None, None, None),           // unreadable: nothing changes
        (false, "0", Some("1; x"), None, None), // a damaged state: nothing odd is written
        (true, "0", Some("1000"), None, None),
    ] {
        assert_eq!(g::timestamps_step(on, now, was), (write.map(String::from), keep.map(String::from)), "{on} {now:?} {was:?}");
    }
}

#[test]
fn bluetooth_adapters_and_busctl_answers() {
    for (name, want) in
        [("hci0", true), ("hci12", true), ("hci0:12", false), ("hci", false), ("hcix", false), ("../hci0", false), ("hci123456", false)]
    {
        assert_eq!(g::is_adapter(name), want, "{name}");
    }
    for (out, want) in
        [("v b true\n", Some(true)), ("v b false", Some(false)), ("v s \"true\"", None), ("b true", None), ("", None), ("v b true x", None)]
    {
        assert_eq!(g::busctl_bool(out), want, "{out:?}");
    }
}

#[test]
fn tcp_timestamps_are_off_on_an_untrusted_network_and_back_after_it() {
    let r = system("timestamps");
    no_vpn(&r);
    // off before the untrusted network carries traffic (pre-up), and what it was kept
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    assert_eq!((timestamps(&r), kept(&r, "tcp_timestamps_was")), ("0".into(), Some(json!("1"))));
    // up, and the guard run again (a crash, a second connection): its own 0 is never kept as what was there
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!((timestamps(&r), kept(&r, "tcp_timestamps_was")), ("0".into(), Some(json!("1"))));
    wifi(&r, "Cafe");
    r.write("/srv/con-uuid", "cafe-uuid\n");
    let text = ok(&r, &["status"]).stdout;
    assert!(text.contains("TCP timestamps: off on this Wi-Fi network (back to 1 when you leave it)"), "{text}");
    // the network goes: back as it was, nothing kept
    r.write("/srv/devices", "");
    ok(&r, &["down", "wlan0", "cafe-uuid"]);
    assert_eq!((timestamps(&r), kept(&r, "tcp_timestamps_was")), ("1".into(), None));
    // a value I set by hand while on the network stays after it
    r.write(TIMESTAMPS, "2\n");
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!((timestamps(&r), kept(&r, "tcp_timestamps_was")), ("0".into(), Some(json!("2"))));
    r.write(TIMESTAMPS, "1\n");
    ok(&r, &["down", "wlan0", "cafe-uuid"]);
    assert_eq!((timestamps(&r), kept(&r, "tcp_timestamps_was")), ("1".into(), None));
    // off by my own choice: nothing kept, and still off after the network
    r.write(TIMESTAMPS, "0\n");
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!(kept(&r, "tcp_timestamps_was"), None);
    ok(&r, &["down", "wlan0", "cafe-uuid"]);
    assert_eq!(timestamps(&r), "0");
}

#[test]
fn bluetooth_is_not_discoverable_on_an_untrusted_network() {
    let r = system("bluetooth");
    no_vpn(&r);
    bluez(&r, &[("hci0", true), ("hci1", false)]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!((bt(&r, "hci0"), bt(&r, "hci1")), ("false".into(), "false".into()));
    assert_eq!(kept(&r, "bluetooth_discoverable_was"), Some(json!(["hci0"])));
    let argv = r.read_str("/.fake-argv");
    let set = "busctl [--auto-start=no] [--timeout=5] [call] [org.bluez] [/org/bluez/hci0] [org.freedesktop.DBus.Properties] [Set] [ssv] [org.bluez.Adapter1] [Discoverable] [b] [false]";
    assert!(argv.contains(set), "over D-Bus, never starting BlueZ: {argv}");
    assert!(!argv.contains("hci0:12"), "a connection's entry is not an adapter: {argv}");
    assert!(!argv.contains("[/org/bluez/hci1] [org.freedesktop.DBus.Properties] [Set]"), "not discoverable: left alone");
    wifi(&r, "Cafe");
    r.write("/srv/con-uuid", "cafe-uuid\n");
    let text = ok(&r, &["status"]).stdout;
    assert!(text.contains("Bluetooth: not discoverable on this Wi-Fi network (hci0; discoverable again when you leave it)"), "{text}");
    // the guard again (a second connection, or after a crash): hci0 is kept once, as discoverable
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!(kept(&r, "bluetooth_discoverable_was"), Some(json!(["hci0"])));
    // the network goes: the adapter that was discoverable is again, the other one stays as it was
    r.write("/srv/devices", "");
    ok(&r, &["down", "wlan0", "cafe-uuid"]);
    assert_eq!((bt(&r, "hci0"), bt(&r, "hci1")), ("true".into(), "false".into()));
    assert_eq!(kept(&r, "bluetooth_discoverable_was"), None);
    // BlueZ not running: it is not started, nothing is kept, and the guard does the rest as always
    r.write("/srv/bluez-off", "");
    let out = ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert!(out.stderr.is_empty(), "{}", out.stderr);
    assert_eq!(kept(&r, "bluetooth_discoverable_was"), None);
    assert_eq!(note(&r)["event"], json!("no-vpn"));
    // no Bluetooth adapter at all: BlueZ is not asked (busctl asks NetworkManager about its online check, HEI-26)
    let r = system("bluetooth-none");
    no_vpn(&r);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert!(!called(&r, "org.bluez"), "{}", r.calls());
}

#[test]
fn every_wifi_network_changes_tcp_timestamps_and_bluetooth() {
    let r = system("public-levels");
    no_vpn(&r);
    bluez(&r, &[("hci0", true)]);
    trusted(
        &r,
        json!({"phone-uuid": {"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "wpa-psk", "routers": [], "kind": "phone-hotspot"},
               "home-uuid": {"ssid": "Example-Home", "level": "home", "key_mgmt": "wpa-psk", "routers": [MAC]}}),
    );
    r.write("/srv/ssid-phone-uuid", "Example-Phone\n");
    r.write("/srv/ssid-home-uuid", "Example-Home\n");
    let both = |r: &Root| (timestamps(r), bt(r, "hci0"));
    let kept_both = |r: &Root| (kept(r, "tcp_timestamps_was"), kept(r, "bluetooth_discoverable_was"));
    let leave = |r: &Root, uuid: &str| {
        r.write("/srv/devices", "");
        ok(r, &["down", "wlan0", uuid]);
    };
    // a trusted network (a phone hotspot) and home, as an untrusted one: TCP timestamps off before any traffic, Bluetooth not
    // discoverable once up, what was there kept; both back as they were when the network goes. NetworkManager's online check
    // is asked about on the trusted one, never at home, which keeps it as it is (HEI-93)
    for uuid in ["phone-uuid", "home-uuid"] {
        clear(&r);
        ok(&r, &["pre-up", "wlan0", uuid]);
        assert_eq!(timestamps(&r), "0", "{uuid}: before any traffic");
        ok(&r, &["up", "wlan0", uuid]);
        assert_eq!(both(&r), ("0".into(), "false".into()), "{uuid}");
        assert_eq!(kept_both(&r), (Some(json!("1")), Some(json!(["hci0"]))), "{uuid}");
        assert_eq!(r.read_str("/.fake-argv").contains("[ConnectivityCheckEnabled]"), uuid != "home-uuid", "{uuid}");
        leave(&r, uuid);
        assert_eq!(both(&r), ("1".into(), "true".into()), "{uuid}");
        assert_eq!(kept_both(&r), (None, None), "{uuid}");
    }
    // status says it on a trusted network too
    ok(&r, &["pre-up", "wlan0", "phone-uuid"]);
    ok(&r, &["up", "wlan0", "phone-uuid"]);
    wifi(&r, "Example-Phone");
    let text = ok(&r, &["status"]).stdout;
    for says in [
        "now on: Example-Phone, trusted",
        "TCP timestamps: off on this Wi-Fi network (back to 1 when you leave it)",
        "Bluetooth: not discoverable on this Wi-Fi network (hci0; discoverable again when you leave it)",
    ] {
        assert!(text.contains(says), "{says}: {text}");
    }
    // from one network to another without its down (it came late, or never), whatever their levels: still off, and what
    // was there before the first one stays kept
    for uuid in ["cafe-uuid", "home-uuid", "phone-uuid", "cafe-uuid"] {
        ok(&r, &["up", "wlan0", uuid]);
        assert_eq!(both(&r), ("0".into(), "false".into()), "{uuid}");
        assert_eq!(kept_both(&r), (Some(json!("1")), Some(json!(["hci0"]))), "{uuid}");
    }
    // Bluetooth: only the adapter's Discoverable is asked or set (Powered, Pairable, Connectable and paired devices are left
    // alone, so they still connect, and pairing started here still works)
    let argv = r.read_str("/.fake-argv");
    let bluez_calls: Vec<&str> = argv.lines().filter(|l| l.contains("[org.bluez]")).collect();
    assert!(!bluez_calls.is_empty());
    for c in bluez_calls {
        assert!(c.contains("[/org/bluez/hci0] [org.freedesktop.DBus.Properties]"), "{c}");
        assert!(c.contains("[org.bluez.Adapter1] [Discoverable]"), "{c}");
    }
    // trusting the network I am on, or untrusting it, changes neither
    wifi(&r, "Cafe");
    r.write("/srv/con-uuid", "cafe-uuid\n");
    clear(&r);
    ok(&r, &["trust"]);
    ok(&r, &["untrust", "Cafe"]);
    assert_eq!(both(&r), ("0".into(), "false".into()));
    assert_eq!(kept_both(&r), (Some(json!("1")), Some(json!(["hci0"]))));
    assert!(!called(&r, "org.bluez"), "{}", r.calls());
    // wired connections are not part of it: with the Wi-Fi gone, a wired one leaves both as they are
    leave(&r, "cafe-uuid");
    assert_eq!(both(&r), ("1".into(), "true".into()));
    r.write("/srv/ctype", "802-3-ethernet\n");
    clear(&r);
    ok(&r, &["pre-up", "eth0", "wired-uuid"]);
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert_eq!((both(&r), kept_both(&r)), (("1".into(), "true".into()), (None, None)));
    assert!(!called(&r, "org.bluez"), "{}", r.calls());
}

#[test]
fn a_saved_hidden_network_is_told_once_per_profile() {
    let r = system("hidden");
    no_vpn(&r);
    const HIDDEN: &str = "/run/heimdall-wifi-guard/hidden.json";
    // a network that shows its name: nothing
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert!(r.read(HIDDEN).is_none());
    // a hidden one, at any level (a hidden home network is called by name everywhere else): a notice of its own
    trusted(&r, json!({"home-uuid": {"ssid": "Example Hidden", "level": "home", "key_mgmt": "wpa-psk", "routers": [MAC]}}));
    r.write("/srv/hidden-home-uuid", "yes\n");
    r.write("/srv/ssid-home-uuid", "Example Hidden\n");
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "home-uuid"]);
    let h = json_file(&r, HIDDEN);
    assert_eq!((&h["event"], &h["uuid"], &h["ssid"]), (&json!("hidden"), &json!("home-uuid"), &json!("Example Hidden")));
    let msg = h["message"].as_str().unwrap();
    for part in ["wherever it goes", "pretend to be the network", "let the router show its name", "forget it", "typing its name"] {
        assert!(msg.contains(part), "{part}: {msg}");
    }
    assert!(msg.len() <= 300, "the notifier shows 300 characters");
    // the notifier shows it once per profile, however often the guard writes it again
    recorder(&r, "notify-send", "exit 0\n");
    let notify = || {
        let o = Opts { setup: "chown -R 1000:1000 \"$R/home/owner\"".into(), ..Opts::user() };
        let out = r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), &[], &o);
        assert_eq!(out.code, 0, "{out:?}");
    };
    let shown = |name: &str| r.read_str("/.fake-argv").matches(&format!("[Hidden network saved: {name}]")).count();
    notify();
    assert_eq!(shown("Example Hidden"), 1, "{}", r.read_str("/.fake-argv"));
    assert!(r.read_str("/.fake-argv").contains("[--] [Hidden network saved: Example Hidden] [Your computer now sends"));
    ok(&r, &["up", "wlan0", "home-uuid"]);
    notify();
    assert_eq!(shown("Example Hidden"), 1, "once per profile");
    // another hidden profile is its own; on an untrusted network the connection's own note stays beside it
    r.write("/srv/hidden-other-uuid", "yes\n");
    r.write("/srv/ssid-other-uuid", "Example Lab\n");
    std::fs::remove_file(r.host(LAST)).unwrap();
    ok(&r, &["up", "wlan0", "other-uuid"]);
    assert_eq!((&note(&r)["event"], &json_file(&r, HIDDEN)["uuid"]), (&json!("no-vpn"), &json!("other-uuid")));
    notify();
    assert_eq!((shown("Example Hidden"), shown("Example Lab")), (1, 1));
    // what the notifier remembers names no network
    let seen = r.read_str("/home/owner/.local/state/heimdall/wifi-notified.json");
    assert!(seen.contains("\"hidden ") && !seen.contains("Example"), "{seen}");
}

// ---- NetworkManager's online check on Wi-Fi (HEI-26)

/// What the guard keeps across a restart: NetworkManager's check was on before it switched it off.
const KEPT: &str = "/var/lib/heimdall-wifi-guard/kept.json";

/// NetworkManager answering `busctl` as it does for its ConnectivityCheckEnabled (/srv/nm-check, "true" or "false"; a Set
/// writes it, as NetworkManager keeps it, across a restart too); /srv/nm-off: NetworkManager is not running. `nmcli
/// networking connectivity check` (the fake in tests/common/wifi.rs) notes a check made over the network in /srv/nm-checked,
/// only while the check is on, and answers what /srv/nm-answer says ("full" without it).
fn networkmanager(r: &Root, on: bool) {
    r.write("/srv/nm-check", if on { "true" } else { "false" });
    recorder(
        r,
        "busctl",
        r#"[ -e /srv/nm-off ] && { echo 'Call failed: Destination does not exist' >&2; exit 1; }
[ "$1" = --auto-start=no ] || { echo 'this would start NetworkManager' >&2; exit 9; }
[ "$4 $5 $6 $9 ${10}" = 'org.freedesktop.NetworkManager /org/freedesktop/NetworkManager org.freedesktop.DBus.Properties org.freedesktop.NetworkManager ConnectivityCheckEnabled' ] || { echo 'Call failed: Unknown object' >&2; exit 1; }
case "$7 $8 ${11}" in
  'Get ss ') echo "v b $(cat /srv/nm-check)" ;;
  'Set ssv b') printf '%s' "${12}" > /srv/nm-check ;;
  *) exit 1 ;;
esac
"#,
    );
}

/// Whether NetworkManager's check is on now ("true" or "false").
fn nm(r: &Root) -> String {
    r.read_str("/srv/nm-check")
}

/// The checks made over the network when the guard asked for one.
fn asked(r: &Root) -> usize {
    r.read_str("/srv/nm-checked").lines().count()
}

#[test]
fn networkmanagers_online_check_runs_once_per_connection_on_an_untrusted_network() {
    let r = system("online-check");
    no_vpn(&r);
    networkmanager(&r, true);
    // each connection to an untrusted network: one check at connect, then off; back on when the network goes
    for n in 1..=2 {
        ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
        assert_eq!(nm(&r), "true", "NetworkManager's own check at connect is a real one");
        ok(&r, &["up", "wlan0", "cafe-uuid"]);
        assert_eq!((nm(&r), asked(&r)), ("false".into(), n), "connection {n}");
        assert_eq!(json_file(&r, KEPT), json!({"connectivity_check_was": true}));
        // the guard again on the same connection (after a crash): nothing asked again
        ok(&r, &["up", "wlan0", "cafe-uuid"]);
        assert_eq!((nm(&r), asked(&r)), ("false".into(), n));
        r.write("/srv/devices", "");
        ok(&r, &["down", "wlan0", "cafe-uuid"]);
        assert_eq!(nm(&r), "true");
        assert!(r.read(KEPT).is_none(), "nothing left to put back");
    }
    let argv = r.read_str("/.fake-argv");
    let off = "busctl [--auto-start=no] [--timeout=5] [call] [org.freedesktop.NetworkManager] [/org/freedesktop/NetworkManager] [org.freedesktop.DBus.Properties] [Set] [ssv] [org.freedesktop.NetworkManager] [ConnectivityCheckEnabled] [b] [false]";
    assert!(argv.contains(off) && argv.contains("nmcli [networking] [connectivity] [check]"), "over D-Bus, never starting it: {argv}");
    // a sign-in page: the check stays on (it is how NetworkManager, heimdall-wifi-check and the desktop find the page and
    // see it passed) until NetworkManager says the computer is online (the dispatcher's connectivity-change: `online`)
    for answer in ["portal", "limited"] {
        r.write("/srv/nm-answer", format!("{answer}\n"));
        ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
        ok(&r, &["up", "wlan0", "cafe-uuid"]);
        assert_eq!(nm(&r), "true", "{answer}");
        assert!(r.read(KEPT).is_none(), "{answer}");
        ok(&r, &["online"]);
        assert_eq!(nm(&r), "false", "{answer}");
        assert_eq!(json_file(&r, KEPT), json!({"connectivity_check_was": true}));
        r.write("/srv/devices", "");
        ok(&r, &["down", "wlan0", "cafe-uuid"]);
        assert_eq!(nm(&r), "true");
    }
    std::fs::remove_file(r.host("/srv/nm-answer")).unwrap();
    // status says it on the network
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    wifi(&r, "Cafe");
    r.write("/srv/con-uuid", "cafe-uuid\n");
    let text = ok(&r, &["status"]).stdout;
    let says = "NetworkManager's online check: off on this Wi-Fi network once it was found online (on again when you leave it)";
    assert!(text.contains(says), "{text}");
    // switched off on the network: /run starts empty, NetworkManager kept its check off, kept.json says it was on. The next
    // connection's pre-up puts it back, and its up checks once and switches it off again
    r.write("/srv/devices", "");
    std::fs::remove_dir_all(r.host("/run/heimdall-wifi-guard")).unwrap();
    let before = asked(&r);
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    assert_eq!(nm(&r), "true", "back on before the connection carries traffic");
    assert!(r.read(KEPT).is_none());
    // NetworkManager saying it is online while the connection is still coming up: its own up decides
    ok(&r, &["online"]);
    assert_eq!(nm(&r), "true");
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!((nm(&r), asked(&r)), ("false".into(), before + 1));
    // ... and gets it back on a wired network, when that is the first connection after the restart
    std::fs::remove_dir_all(r.host("/run/heimdall-wifi-guard")).unwrap();
    r.write("/srv/ctype", "802-3-ethernet\n");
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert_eq!(nm(&r), "true");
    assert!(r.read(KEPT).is_none());
    // a wired connection beside an untrusted Wi-Fi network leaves the Wi-Fi's setting as it is
    std::fs::remove_file(r.host("/srv/ctype")).unwrap();
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    r.write("/srv/ctype", "802-3-ethernet\n");
    ok(&r, &["up", "eth0", "wired-uuid"]);
    assert_eq!(nm(&r), "false");
}

#[test]
fn networkmanagers_online_check_changes_on_untrusted_and_trusted_networks_and_never_at_home() {
    let r = system("online-check-levels");
    networkmanager(&r, true);
    trusted(
        &r,
        json!({"phone-uuid": {"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "wpa-psk", "routers": [], "kind": "phone-hotspot"},
               "home-uuid": {"ssid": "Example-Home", "level": "home", "key_mgmt": "wpa-psk", "routers": [MAC]}}),
    );
    r.write("/srv/ssid-phone-uuid", "Example-Phone\n");
    r.write("/srv/ssid-home-uuid", "Example-Home\n");
    let leave = |r: &Root, uuid: &str| {
        r.write("/srv/devices", "");
        ok(r, &["down", "wlan0", uuid]);
    };
    // one check at connect, then off; back on when the network goes
    let once = |r: &Root, uuid: &str| {
        let before = asked(r);
        ok(r, &["pre-up", "wlan0", uuid]);
        assert_eq!(nm(r), "true", "{uuid}: NetworkManager's own check at connect is a real one");
        ok(r, &["up", "wlan0", uuid]);
        ok(r, &["online"]);
        assert_eq!((nm(r), asked(r)), ("false".into(), before + 1), "{uuid}");
        assert_eq!(json_file(r, KEPT), json!({"connectivity_check_was": true}), "{uuid}");
        leave(r, uuid);
        assert_eq!(nm(r), "true", "{uuid}");
        assert!(r.read(KEPT).is_none(), "{uuid}");
    };
    // left as NetworkManager has it: no check asked for, nothing switched, nothing kept, not even when NetworkManager says
    // the computer is online
    let untouched = |r: &Root, uuid: &str| {
        clear(r);
        let before = asked(r);
        ok(r, &["pre-up", "wlan0", uuid]);
        ok(r, &["up", "wlan0", uuid]);
        ok(r, &["online"]);
        assert_eq!((nm(r), asked(r)), ("true".into(), before), "{uuid}");
        assert!(r.read(KEPT).is_none(), "{uuid}");
        assert!(!called(r, "busctl"), "{uuid}: {}", r.calls());
        leave(r, uuid);
        assert_eq!(nm(r), "true", "{uuid}");
    };
    // with the VPN set up the lockdown keeps the check off the Wi-Fi on untrusted and trusted networks (the VPN's own
    // connection is checked through it, and sign-in waits for that check): NetworkManager's setting stays as it is there
    for uuid in ["cafe-uuid", "phone-uuid"] {
        untouched(&r, uuid);
    }
    // home has no lockdown, the VPN set up or not, and keeps NetworkManager's check as it is (HEI-93): on, it shows an outage
    // and NetworkManager moves to a link that has internet
    untouched(&r, "home-uuid");
    // without the VPN untrusted and trusted networks have no lockdown: once, then off
    no_vpn(&r);
    for uuid in ["cafe-uuid", "phone-uuid"] {
        once(&r, uuid);
    }
    untouched(&r, "home-uuid");
    // from one network to another without its down (it came late, or never): off on untrusted and trusted ones, back on at
    // home, and asked for once more only where it was on
    let mut checks = asked(&r);
    for (uuid, off, check) in [("cafe-uuid", true, 1), ("home-uuid", false, 0), ("phone-uuid", true, 1), ("cafe-uuid", true, 0)] {
        ok(&r, &["up", "wlan0", uuid]);
        checks += check;
        assert_eq!((nm(&r), asked(&r)), ((!off).to_string(), checks), "{uuid}");
        assert_eq!(r.read(KEPT).is_some(), off, "{uuid}");
    }
    // trusting the untrusted network I am on, or untrusting it, changes nothing and asks nothing
    wifi(&r, "Cafe");
    r.write("/srv/con-uuid", "cafe-uuid\n");
    let before = asked(&r);
    ok(&r, &["trust"]);
    ok(&r, &["untrust", "Cafe"]);
    assert_eq!((nm(&r), asked(&r)), ("false".into(), before));
    // made home while the guard has the check off: back on, as home has it, and status says nothing about it
    ok(&r, &["trust", "--home"]);
    assert_eq!((nm(&r), asked(&r)), ("true".into(), before));
    assert!(r.read(KEPT).is_none());
    let text = ok(&r, &["status"]).stdout;
    assert!(text.contains("now on: Cafe, home") && !text.contains("NetworkManager's online check"), "{text}");
    // home no longer, while connected (trusted, or untrusted): no lockdown until it reconnects, so the check goes out on the
    // Wi-Fi now: once, then off
    for (cmd, level) in [(&["trust"][..], "trusted"), (&["untrust", "Cafe"], "untrusted")] {
        ok(&r, &["trust", "--home"]);
        assert_eq!(nm(&r), "true", "{level}");
        let before = asked(&r);
        ok(&r, cmd);
        assert_eq!((nm(&r), asked(&r)), ("false".into(), before + 1), "{level}");
        assert_eq!(state(&r)["level"], json!(level));
    }
    // made home where the lockdown held: home lifts it, and the check, left alone under the lockdown, stays on; removing the
    // VPN at home asks nothing either
    leave(&r, "cafe-uuid");
    vpn_conf(&r);
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!((nm(&r), locked(&r)), ("true".into(), true));
    wifi(&r, "Cafe");
    let before = asked(&r);
    ok(&r, &["trust", "--home"]);
    assert_eq!((nm(&r), asked(&r), locked(&r)), ("true".into(), before, false));
    ok(&r, &["vpn-remove"]);
    assert_eq!((nm(&r), asked(&r)), ("true".into(), before));
    assert!(r.read(KEPT).is_none());
}

#[test]
fn networkmanagers_online_check_off_by_my_choice_or_not_answering() {
    // off by my own choice: no check by the guard, nothing kept, and still off after the network
    let r = system("online-check-mine");
    no_vpn(&r);
    networkmanager(&r, false);
    ok(&r, &["pre-up", "wlan0", "cafe-uuid"]);
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    ok(&r, &["online"]);
    assert_eq!((nm(&r), asked(&r)), ("false".into(), 0));
    assert!(r.read(KEPT).is_none());
    r.write("/srv/devices", "");
    ok(&r, &["down", "wlan0", "cafe-uuid"]);
    assert_eq!(nm(&r), "false");
    // NetworkManager not answering: nothing changes, and the guard does the rest as always
    let r = system("online-check-silent");
    no_vpn(&r);
    networkmanager(&r, true);
    r.write("/srv/nm-off", "");
    let out = ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert!(out.stderr.is_empty(), "{}", out.stderr);
    assert_eq!((nm(&r), asked(&r)), ("true".into(), 0));
    assert!(r.read(KEPT).is_none());
    assert_eq!(note(&r)["event"], json!("no-vpn"));
    // `online` is the dispatcher's, as root
    let out = r.run_as("/usr/bin/heimdall-wifi-guard", &rust_bin(), &["online"], &Opts { root: false, ..guard_opts() });
    assert_eq!((out.code, out.stderr.contains("this needs an administrator")), (1, true), "{out:?}");
}

#[test]
fn networkmanagers_online_check_when_the_vpn_comes_or_goes() {
    // the VPN set up while an untrusted network has the check off: sign-in puts it back first, as it waits for the check to
    // see the sign-in done
    let r = system("online-check-vpn");
    networkmanager(&r, true);
    no_vpn(&r);
    wifi(&r, "Cafe");
    r.write("/srv/con-uuid", "cafe-uuid\n");
    ok(&r, &["up", "wlan0", "cafe-uuid"]);
    assert_eq!(nm(&r), "false");
    vpn_conf(&r);
    ok(&r, &["sign-in"]);
    assert_eq!(nm(&r), "true");
    assert!(r.read(KEPT).is_none() && locked(&r));
    // the VPN removed on an untrusted network: nothing holds the check back there any more, so once now, then off
    let before = asked(&r);
    ok(&r, &["vpn-remove"]);
    assert_eq!((nm(&r), asked(&r)), ("false".into(), before + 1));
    assert_eq!(json_file(&r, KEPT), json!({"connectivity_check_was": true}));
}

// ---- a new hardware address each connection, the owner's choice per network (HEI-28)

/// The adapters' own hardware address on the made-up computer.
const PERMANENT: &str = "00:00:5e:00:53:42";
const CAFE: &str = "0a1b2c3d-1111-4222-8333-444455556666";
const LIBRARY: &str = "0a1b2c3d-7777-4888-8999-aaaabbbbcccc";

/// A made-up hardware address from `seed`: locally administered and not a group address, as NetworkManager makes them.
fn made_up(seed: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    seed.hash(&mut h);
    let b = h.finish().to_be_bytes();
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", (b[0] & 0xfc) | 2, b[1], b[2], b[3], b[4], b[5])
}

/// NetworkManager's profiles in /srv/nm (the fake nmcli keeps there what `connection modify` sets): two Wi-Fi networks, Cafe
/// and Library, and the wired profile, none with a hardware address setting of its own.
fn profiles(r: &Root) {
    for (u, kind, key, name) in [
        (CAFE, "802-11-wireless", "802-11-wireless.ssid", "Cafe"),
        (LIBRARY, "802-11-wireless", "802-11-wireless.ssid", "Library"),
        (WIRED, "802-3-ethernet", "connection.id", "Wired connection 1"),
    ] {
        r.mkdir(&format!("/srv/nm/{u}"), 0o777);
        r.write(&format!("/srv/nm/{u}/connection.type"), format!("{kind}\n"));
        r.write(&format!("/srv/nm/{u}/{key}"), format!("{name}\n"));
    }
}

/// A profile's setting as NetworkManager keeps it ("": unset).
fn setting(r: &Root, uuid: &str, key: &str) -> String {
    r.read_str(&format!("/srv/nm/{uuid}/{key}")).trim().to_string()
}

/// NetworkManager bringing the profile `uuid` up on `iface`, before its dispatcher's pre-up: the hardware address from the
/// profile's cloned-mac-address (random: a new one each connection; stable, or unset as heimdall-wifi-privacy.conf makes it:
/// one made from the profile's identity, connection.stable-id, which is its UUID unless set and a new one each connection
/// with `${RANDOM}`; permanent: the adapter's own; or one typed in), written where the fake `ip -j link` answers from.
/// Returns that address and the IPv6 interface ID stable-privacy makes from the same identity.
fn nm_connects(r: &Root, iface: &str, uuid: &str) -> (String, String) {
    let n = r.read_str("/srv/nm-connects").len();
    r.write("/srv/nm-connects", ".".repeat(n + 1));
    let id = match setting(r, uuid, "connection.stable-id").as_str() {
        "" => uuid.to_string(),
        "${RANDOM}" => format!("random {n}"),
        own => own.to_string(),
    };
    let dev = setting(r, uuid, "connection.type");
    let mac = match setting(r, uuid, &format!("{dev}.cloned-mac-address")).as_str() {
        "random" => made_up(&format!("connection {n}")),
        "stable" | "" => made_up(&format!("stable {id}")),
        "permanent" | "preserve" => PERMANENT.to_string(),
        typed => typed.to_string(),
    };
    let link = if mac == PERMANENT {
        json!([{ "ifname": iface, "address": mac }])
    } else {
        json!([{ "ifname": iface, "address": mac, "permaddr": PERMANENT }])
    };
    r.write("/srv/link", link.to_string());
    (mac, made_up(&format!("ipv6 {iface} {id}")))
}

/// On the Wi-Fi network `uuid` now, as NetworkManager's device list says it.
fn on(r: &Root, uuid: &str) {
    wifi(r, &setting(r, uuid, "802-11-wireless.ssid"));
    r.write("/srv/con-uuid", format!("{uuid}\n"));
}

/// One connection to a Wi-Fi network from start to end: NetworkManager's address, the dispatcher's pre-up and up, then down.
/// The hardware address and IPv6 interface ID it had.
fn visit(r: &Root, uuid: &str) -> (String, String) {
    on(r, uuid);
    let seen = nm_connects(r, "wlan0", uuid);
    ok(r, &["pre-up", "wlan0", uuid]);
    ok(r, &["up", "wlan0", uuid]);
    r.write("/srv/devices", "");
    ok(r, &["down", "wlan0", uuid]);
    seen
}

/// One connection of the wired profile (left up).
fn plug_in(r: &Root) -> (String, String) {
    r.write("/srv/devices", "eth0:ethernet:connected:Wired connection 1\nwlan0:wifi:disconnected:--\n");
    r.write("/srv/con-uuid", format!("{WIRED}\n"));
    let seen = nm_connects(r, "eth0", WIRED);
    ok(r, &["pre-up", "eth0", WIRED]);
    ok(r, &["up", "eth0", WIRED]);
    seen
}

#[test]
fn address_mode_names_the_profiles_setting() {
    for (value, mode) in [
        ("random\n", "random"),
        ("stable", "stable"),
        ("stable-ssid", "stable"),
        ("", "stable"), // NetworkManager's default, which heimdall-wifi-privacy.conf makes stable
        ("--", "stable"),
        ("permanent", "real"),
        ("preserve", "real"),
        ("02:1A:2B:3C:4D:5E", "typed"),
    ] {
        assert_eq!(g::address_mode(value), mode, "{value:?}");
    }
}

#[test]
fn a_new_address_each_connection_is_the_owners_choice_per_network() {
    let r = system("address");
    no_vpn(&r);
    profiles(&r);
    let cloned = |r: &Root, u: &str| setting(r, u, "802-11-wireless.cloned-mac-address");
    // the default, unchanged: a made-up address of its own for the network, the same on each connection (the guard writes
    // stable into the profile at the first)
    let first = visit(&r, CAFE);
    assert_eq!(cloned(&r, CAFE), "stable");
    assert_eq!(visit(&r, CAFE), first);
    assert_ne!(first.0, PERMANENT);
    assert_eq!(ok(&r, &["address", "--uuid", CAFE]).stdout, "Cafe: address stable\n");
    // a new one each connection, for the network connected now (root)
    on(&r, CAFE);
    let out = r.run_as("/usr/bin/heimdall-wifi-guard", &rust_bin(), &["address", "random"], &Opts { root: false, ..guard_opts() });
    assert_eq!((out.code, out.stderr.contains("this needs an administrator")), (1, true), "{out:?}");
    clear(&r);
    let out = ok(&r, &["address", "random"]);
    assert!(
        out.stdout.starts_with("Cafe: a new made-up hardware address for each connection, starting with the next one"),
        "{}",
        out.stdout
    );
    let argv = r.read_str("/.fake-argv");
    let set = format!("nmcli [connection] [modify] [{CAFE}] [802-11-wireless.cloned-mac-address] [random] [802-11-wireless.generate-mac-address-mask] [] [connection.stable-id] [${{RANDOM}}]\n");
    assert!(argv.contains(&set), "the address, no maker's prefix kept, and a new identity each connection: {argv}");
    assert_eq!(modify(&r, CAFE).len(), 1, "{}", r.calls());
    let text = ok(&r, &["status"]).stdout;
    assert!(text.contains("hardware address: random, a new made-up one for each connection\n"), "{text}");
    let out = r.run_as("/usr/bin/heimdall-wifi-guard", &rust_bin(), &["address"], &Opts { root: false, ..guard_opts() });
    assert_eq!((out.code, out.stdout.as_str()), (0, "Cafe: address random\n"), "saying it needs no root: {out:?}");
    // two connections, two addresses: the hardware address and the IPv6 interface ID made from the profile's identity
    let (a, b) = (visit(&r, CAFE), visit(&r, CAFE));
    assert!(a.0 != b.0 && a.1 != b.1, "{a:?} {b:?}");
    assert!([&a.0, &b.0].iter().all(|m| **m != first.0 && *m != PERMANENT));
    assert_eq!((cloned(&r, CAFE), setting(&r, CAFE, "connection.stable-id")), ("random".into(), "${RANDOM}".into()), "the guard keeps it");
    // per network: another one keeps its own, the same each time
    let lib = visit(&r, LIBRARY);
    assert_eq!(visit(&r, LIBRARY), lib);
    assert_ne!(lib.0, first.0);
    // back to the same one each time, by UUID while another network is connected: the address it had before
    on(&r, LIBRARY);
    let out = ok(&r, &["address", "stable", "--uuid", CAFE]);
    assert!(out.stdout.starts_with("Cafe: a made-up hardware address that's the same for each connection to it"), "{}", out.stdout);
    assert_eq!((cloned(&r, CAFE), setting(&r, CAFE, "connection.stable-id")), ("stable".into(), "".into()));
    assert_eq!(cloned(&r, LIBRARY), "stable", "the network connected now is left as it was");
    r.write("/srv/devices", "");
    assert_eq!([visit(&r, CAFE), visit(&r, CAFE)], [first.clone(), first.clone()]);
    // Settings' own "a new address every time" sets only the address: from its first connection the guard gives the profile a
    // new identity each connection too; Settings' "the same every time" gets the profile's own identity back the same way
    r.write(&format!("/srv/nm/{LIBRARY}/802-11-wireless.cloned-mac-address"), "random\n");
    visit(&r, LIBRARY);
    assert_eq!(setting(&r, LIBRARY, "connection.stable-id"), "${RANDOM}");
    let (c, d) = (visit(&r, LIBRARY), visit(&r, LIBRARY));
    assert!(c.0 != d.0 && c.1 != d.1, "{c:?} {d:?}");
    r.write(&format!("/srv/nm/{LIBRARY}/802-11-wireless.cloned-mac-address"), "stable\n");
    visit(&r, LIBRARY);
    assert_eq!(setting(&r, LIBRARY, "connection.stable-id"), "");
    assert_eq!(visit(&r, LIBRARY), lib);
    // the choice is the profile's, whatever the level: trust and untrust keep it; home with the real address replaces it, and
    // the address command does not take the real address away at home
    ok(&r, &["address", "random", "--uuid", CAFE]);
    on(&r, CAFE);
    ok(&r, &["trust"]);
    assert_eq!(cloned(&r, CAFE), "random");
    ok(&r, &["untrust", "Cafe"]);
    assert_eq!((cloned(&r, CAFE), setting(&r, CAFE, "connection.stable-id")), ("random".into(), "${RANDOM}".into()));
    ok(&r, &["trust", "--home", "--real-address"]);
    assert_eq!((cloned(&r, CAFE), setting(&r, CAFE, "connection.stable-id")), ("permanent".into(), "".into()));
    clear(&r);
    let out = refused(&r, &["address", "random"]);
    assert!(out.stderr.contains("real hardware address") && out.stderr.contains("nothing was changed"), "{}", out.stderr);
    assert!(modify(&r, CAFE).is_empty() && cloned(&r, CAFE) == "permanent");
    assert_eq!(ok(&r, &["address"]).stdout, "Cafe: address real\n");
    ok(&r, &["untrust", "Cafe"]);
    assert_eq!(cloned(&r, CAFE), "stable", "back to the default");
    // a wired profile: the same command, NetworkManager's setting for Ethernet
    let wired = |r: &Root| setting(r, WIRED, "802-3-ethernet.cloned-mac-address");
    let plugged = plug_in(&r);
    assert_eq!((wired(&r), plug_in(&r)), ("stable".into(), plugged.clone()), "the same on every network it joins, as before");
    let out = ok(&r, &["address", "random"]); // no Wi-Fi connected: the wired one
    assert!(out.stdout.starts_with("Wired connection 1 (wired): a new made-up hardware address for each connection"), "{}", out.stdout);
    assert_eq!((wired(&r), setting(&r, WIRED, "connection.stable-id")), ("random".into(), "${RANDOM}".into()));
    let (e, f) = (plug_in(&r), plug_in(&r));
    assert!(e.0 != f.0 && e.1 != f.1 && e.0 != plugged.0, "{e:?} {f:?}");
    let text = ok(&r, &["status"]).stdout;
    assert!(text.contains("wired hardware address: random, a new made-up one for each connection\n"), "{text}");
    ok(&r, &["address", "stable", "--uuid", WIRED]);
    assert_eq!([plug_in(&r), plug_in(&r)], [plugged.clone(), plugged.clone()]);
    let text = ok(&r, &["status"]).stdout;
    assert!(text.contains("wired hardware address: stable, made up, the same on every network this profile joins\n"), "{text}");
    // refused, with nothing changed: words it does not know, a name that is not a UUID, a profile with no hardware address
    // (a VPN), no network connected and none named, an iPhone's USB link (its address is the phone's)
    let vpn = "0a1b2c3d-9999-4aaa-8bbb-ccccddddeeee";
    r.mkdir(&format!("/srv/nm/{vpn}"), 0o777);
    r.write(&format!("/srv/nm/{vpn}/connection.type"), "wireguard\n");
    clear(&r);
    for args in [
        &["address", "sometimes"][..],
        &["address", "random", "stable"],
        &["address", "random", "--uuid", "Cafe"],
        &["address", "--uuid", "0A1B2C3D-1111-4222-8333-444455556666"],
        &["address", "random", "--uuid", vpn],
    ] {
        let out = refused(&r, args);
        assert!(out.stderr.contains("nothing was changed"), "{args:?}: {}", out.stderr);
    }
    r.write("/srv/devices", "");
    assert!(refused(&r, &["address", "random"]).stderr.contains("not connected"));
    r.mkdir("/sys/devices/usb1/1-2/1-2:1.2", 0o755);
    r.mkdir("/sys/bus/usb/drivers/ipheth", 0o755);
    r.symlink("/sys/bus/usb/drivers/ipheth", "/sys/devices/usb1/1-2/1-2:1.2/driver");
    r.symlink("/sys/devices/usb1/1-2/1-2:1.2", "/sys/class/net/eth0/device");
    r.write(&format!("/srv/nm/{WIRED}/connection.interface-name"), "eth0\n");
    assert!(refused(&r, &["address", "random", "--uuid", WIRED]).stderr.contains("iPhone's USB connection"));
    assert!(!called(&r, "modify"), "{}", r.calls());
    assert_eq!(wired(&r), "stable");
}
