//! The made-up system the Wi-Fi helpers run in (`tests/cli_wifitools.rs`, `tests/cli_wifi_guard.rs`): the recording fakes
//! of the tools the guard talks to (nmcli, nft, ip, ping, ss, systemctl), each answering from a file under /srv that a
//! scenario writes, a Wi-Fi interface and a wired one in the fake /sys, and a made-up Wi-Fi or wired network to be on.

use super::{Opts, Out, Root};

/// A fake tool that records its arguments exactly (one line per call in /.fake-argv: the name, then each argument in
/// brackets), then runs `body`.
pub fn recorder(r: &Root, name: &str, body: &str) {
    r.tool(name, &format!("{{ printf '%s' \"$(basename \"$0\")\"; for a in \"$@\"; do printf ' [%s]' \"$a\"; done; printf '\\n'; }} >> /.fake-argv\n{body}"));
}

/// A root with the recording files writable by everyone (the helpers run as root, heimdall or the owner).
pub fn new_root(tag: &str) -> Root {
    // the folder's name goes into mount options: letters, digits and dashes only
    let tag: String = tag.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    let r = Root::new(&tag);
    r.write_mode("/.fake-calls", "", 0o666);
    r.write_mode("/.fake-argv", "", 0o666);
    r
}

pub const GUARD: &str = "heimdall-wifi-guard";
pub const GUARD_DIRS: &[&str] = &["/etc/heimdall", "/run", "/srv", "/var/lib/heimdall-wifi-guard"];
/// The file standing in for /proc/sys/net/ipv4/tcp_timestamps in a guard's run (`guard_opts`).
pub const TIMESTAMPS: &str = "/srv/net.ipv4.tcp_timestamps";

/// How the guard is run in tests: as root, in a network namespace of its own, with /srv/net.ipv4.tcp_timestamps mounted over
/// net.ipv4.tcp_timestamps. The guard writes that setting on every Wi-Fi network (HEI-29); the mount keeps what it wrote from
/// one run to the next, and the namespace keeps even a mount gone wrong away from this computer's own setting.
pub fn guard_opts() -> Opts {
    Opts { net: true, setup: format!("mount --bind \"$R{TIMESTAMPS}\" \"$R/proc/sys/net/ipv4/tcp_timestamps\""), ..Opts::default() }
}

/// The fakes the guard talks to; what they answer is in /srv (each scenario writes it).
pub fn guard_root(r: &Root) {
    r.mkdir("/sys/class/net/wlan0/wireless", 0o755);
    r.mkdir("/sys/class/net/eth0", 0o755);
    r.mkdir("/etc/heimdall", 0o755);
    r.mkdir("/srv", 0o755);
    // net.ipv4.tcp_timestamps as the guard sees it (`guard_opts` mounts this file over it): the kernel's default
    r.write(TIMESTAMPS, "1\n");
    r.write("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n203.0.113.7 vpn.example\n2001:db8::7 vpn.example\n");
    recorder(
        r,
        "nmcli",
        r#"# with /srv/nm, NetworkManager's profiles (HEI-28, `nm_connects` in tests/cli_wifi_guard.rs): `connection modify UUID` keeps
# each setting in /srv/nm/UUID/SETTING, and `-g SETTING connection show UUID` answers from there first
if [ -d /srv/nm ]; then
  case "$1 $2" in
    "connection modify")
      [ -e /srv/modify-fails ] && { echo 'Error: unknown connection' >&2; exit 10; }
      u=$3; shift 3; mkdir -p "/srv/nm/$u"
      while [ $# -ge 2 ]; do printf '%s\n' "$2" > "/srv/nm/$u/$1"; shift 2; done
      exit 0 ;;
    "-g "*) if [ "$3 $4" = "connection show" ] && [ -e "/srv/nm/$5/$2" ]; then cat "/srv/nm/$5/$2"; exit 0; fi ;;
  esac
fi
case "$*" in
  "-t -f DEVICE,TYPE,STATE,CONNECTION device") cat /srv/devices 2>/dev/null ;;
  "-g GENERAL.CON-UUID device show "*) if [ -e "/srv/con-uuid-$5" ]; then cat "/srv/con-uuid-$5"; else cat /srv/con-uuid 2>/dev/null; fi ;;
  "-g 802-11-wireless.ssid connection show "*) if [ -e "/srv/ssid-$5" ]; then cat "/srv/ssid-$5"; elif [ -e /srv/ssid ]; then cat /srv/ssid; else echo Cafe; fi ;;
  "-t -f UUID,TYPE connection show") cat /srv/profiles 2>/dev/null ;;
  "-g connection.autoconnect connection show "*) cat "/srv/autoconnect-$5" 2>/dev/null ;;
  "-g 802-11-wireless.cloned-mac-address connection show "*) cat /srv/cloned 2>/dev/null ;;
  "-g 802-3-ethernet.cloned-mac-address connection show "*) cat /srv/cloned 2>/dev/null ;;
  "-g connection.type connection show "*) cat /srv/ctype 2>/dev/null ;;
  "-g connection.id connection show "*) if [ -e /srv/name ]; then cat /srv/name; else echo 'Wired connection 1'; fi ;;
  "-g 802-11-wireless.hidden connection show "*) cat "/srv/hidden-$5" 2>/dev/null ;;
  "-g 802-11-wireless-security.key-mgmt connection show "*) if [ -e /srv/key ]; then cat /srv/key; else echo wpa-psk; fi ;;
  "-s -g 802-11-wireless-security.psk connection show "*) cat /srv/psk 2>/dev/null ;;
  "connection up "*) [ -e /srv/vpn-fails ] && exit 4; exit 0 ;;
  "connection import type wireguard file "*)
    f=$6; { stat -c 'mode %a' "$f"; cat "$f"; } >> /srv/import-seen
    cat /srv/import-answer 2>/dev/null
    if [ -e /srv/import-fails ]; then echo 'Error: failed to import: bad file' >&2; exit 1; fi ;;
  "connection modify "*) if [ -e /srv/modify-fails ]; then echo 'Error: unknown connection' >&2; exit 10; fi ;;
  "-t -f CONNECTIVITY general") if [ -e /srv/connectivity ]; then cat /srv/connectivity; else echo full; fi ;;
  "networking connectivity check")
    # a check over the network only while NetworkManager's check is on (/srv/nm-check, which a stand-in busctl answers
    # from: tests/cli_wifi_guard.rs); with it off NetworkManager answers "full" without asking anyone
    if [ "$(cat /srv/nm-check 2>/dev/null)" = true ]; then echo made >> /srv/nm-checked; cat /srv/nm-answer 2>/dev/null || echo full; else echo full; fi ;;
  *) exit 0 ;;
esac
"#,
    );
    recorder(
        r,
        "nft",
        r#"case "$*" in
  "list table inet heimdall_wifi_guard") [ -e /srv/table ] ;;
  "delete table inet heimdall_wifi_guard") if [ -e /srv/table ]; then rm /srv/table; else echo 'Error: No such file or directory' >&2; exit 1; fi ;;
  "list table inet heimdall_wifi_quiet") [ -e /srv/quiet ] || exit 1; cat /srv/quiet-listing 2>/dev/null || { grep -o 'comment "[^"]*"' /srv/quiet-rules 2>/dev/null || echo 'comment "heimdall quiet 4"'; printf '\t\tudp dport { 137, 138 } counter packets 12 bytes 900 drop\n\t\tudp sport { 137, 138 } counter packets 3 bytes 200 drop\n'; } ;;
  "delete table inet heimdall_wifi_quiet") if [ -e /srv/quiet ]; then rm /srv/quiet; else echo 'Error: No such file or directory' >&2; exit 1; fi ;;
  "-f -") cat > /srv/nft-in
    if [ -e /srv/nft-fails ]; then echo 'Error: syntax error, unexpected junk' >&2; exit 1; fi
    if grep -q heimdall_wifi_quiet /srv/nft-in; then mv /srv/nft-in /srv/quiet-rules; touch /srv/quiet; else mv /srv/nft-in /srv/nft-rules; touch /srv/table; fi ;;
  "-c -f -") cat > /srv/nft-check; if [ -e /srv/nft-fails ]; then echo 'Error: syntax error, unexpected junk' >&2; exit 1; fi ;;
  *) exit 1 ;;
esac
"#,
    );
    recorder(
        r,
        "ip",
        r#"case "$*" in
  "-j route show default dev "*) if [ -e "/srv/routes-$6" ]; then cat "/srv/routes-$6"; else cat /srv/routes 2>/dev/null; fi ;;
  "-j neigh show "*) if [ -e "/srv/neigh-$6" ]; then cat "/srv/neigh-$6"; else cat /srv/neigh 2>/dev/null; fi ;;
  "-j link show dev "*) cat /srv/link 2>/dev/null || exit 1 ;;
  *) exit 1 ;;
esac
"#,
    );
    recorder(r, "ping", "if [ -e /srv/neigh-later ]; then mv /srv/neigh-later /srv/neigh; exit 0; fi\nexit 1\n");
    recorder(r, "ss", "cat /srv/ss 2>/dev/null\n");
    recorder(
        r,
        "systemctl",
        r#"case "$*" in
  "is-active avahi-daemon.service") if [ -e /srv/avahi-on ]; then echo active; else echo inactive; exit 3; fi ;;
  "stop avahi-daemon.socket avahi-daemon.service") rm -f /srv/avahi-on ;;
  "start avahi-daemon.socket avahi-daemon.service") touch /srv/avahi-on ;;
  "is-active ufw") if [ -e /srv/ufw-on ]; then echo active; else echo inactive; exit 3; fi ;;
  "is-active heimdall.service") if [ -e /srv/heimdalld-on ]; then echo active; else echo inactive; exit 3; fi ;;
  "show -p SupplementaryGroups --value heimdall.service") cat /srv/heimdalld-groups 2>/dev/null ;;
  *) exit 1 ;;
esac
"#,
    );
}

pub const ROUTER: &str = "00:00:5e:00:53:01";
pub const STRANGER: &str = "00:00:5e:00:53:09";

/// On Wi-Fi: wlan0 connected to the profile `uuid`, its router at 192.0.2.1 with hardware address `mac`.
pub fn on_wifi(r: &Root, uuid: &str, mac: &str) {
    r.write("/srv/devices", "wlan0:wifi:connected:Cafe\\:Free\neth0:ethernet:unavailable:--\nlo:loopback:connected (externally):lo\n");
    r.write("/srv/con-uuid", format!("{uuid}\n"));
    r.write(
        "/srv/routes",
        r#"[{"dst":"default","gateway":"192.0.2.1","dev":"wlan0","protocol":"dhcp","prefsrc":"192.0.2.10","metric":600,"flags":[]}]"#,
    );
    r.write("/srv/neigh", format!(r#"[{{"dst":"192.0.2.1","dev":"wlan0","lladdr":"{mac}","state":["REACHABLE"]}}]"#));
}

pub const WIRED: &str = "5f0c1e2d-3333-4444-8555-666677778888";

/// On a wired network: eth0 connected to the profile WIRED ("Wired connection 1"), its router at 192.0.2.1 with hardware
/// address `mac`, no Wi-Fi.
pub fn on_wired(r: &Root, mac: &str) {
    r.write(
        "/srv/devices",
        "wlan0:wifi:disconnected:--\neth0:ethernet:connected:Wired connection 1\nlo:loopback:connected (externally):lo\n",
    );
    r.write("/srv/con-uuid", format!("{WIRED}\n"));
    r.write("/srv/ctype", "802-3-ethernet\n");
    r.write(
        "/srv/routes",
        r#"[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"dhcp","prefsrc":"192.0.2.10","metric":100,"flags":[]}]"#,
    );
    r.write("/srv/neigh", format!(r#"[{{"dst":"192.0.2.1","dev":"eth0","lladdr":"{mac}","state":["REACHABLE"]}}]"#));
}

/// The VPN set up (`vpn-import` writes this): the connection vpn-uuid on wg-heimdall, one endpoint.
pub fn vpn_conf(r: &Root) {
    r.write(
        "/etc/heimdall/wifi-guard.json",
        r#"{"vpn": {"uuid": "vpn-uuid", "iface": "wg-heimdall", "endpoints": [{"ip": "203.0.113.5", "port": 51820}]}}"#,
    );
}

/// One network trusted from before the levels (home, bound to ROUTER): "Home", 0e3f5a1c-2222-4333-8444-955566667777.
pub fn trusted_home(r: &Root) {
    r.write(
        "/etc/heimdall/wifi-trusted.json",
        format!(r#"{{"0e3f5a1c-2222-4333-8444-955566667777": {{"ssid": "Home", "routers": ["{}"]}}}}"#, ROUTER.to_uppercase()),
    );
}

/// Runs the Rust guard in `r` as root (NetworkManager's dispatcher and `sudo` run it so).
pub fn guard(r: &Root, args: &[&str]) -> Out {
    r.run_as("/usr/bin/heimdall-wifi-guard", &super::rust_bin(), args, &guard_opts())
}
