//! `heimdalld report` (HEI-83; Rust only): what a person sends along when they report a problem and that a helper needs to
//! know of this computer's security: whether the firewall, the block list and Heimdall's own services run, whether a VPN is
//! on, what kind of network it is, and what was turned away and noted in the last hour, counted. Labyrinth's report names it
//! (`include.ID` of the `report` integration, docs/CONTRACTS.md).
//!
//! It says how many and of what kind, never who: no address, no network's, device's, program's or file's name, no text of an
//! alert. Every word of the output is one of this file's own, a unit's name, a detector's, or a number. It changes nothing,
//! runs as the account that asks and leaves out what that account may not read.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::wifitools::py;
use crate::alert::Alert;
use crate::gojson::{self, Value};
use crate::gotime::Time;

const USAGE: &str = "usage: heimdalld report   (your computer's security in numbers, without addresses or names, for a problem report)";
/// How long a program or the daemon may take to answer.
const PATIENCE: Duration = Duration::from_secs(10);
/// The most the daemon may answer: its own list of alerts is far smaller.
const MOST: u64 = 32 << 20;
/// The most kinds listed one by one.
const KINDS: usize = 15;
const HOUR: i64 = 3600;

pub fn main(args: &[String]) -> Option<i32> {
    if !args.is_empty() {
        eprintln!("{USAGE}");
        return Some(2);
    }
    let addr = crate::config::Config::load_go("/etc/heimdall/config.json").map(|c| c.api_addr).unwrap_or_else(|_| "127.0.0.1:8930".into());
    print!("{}", text(&said, &|path| ask(&addr, path), Time::now()));
    Some(0)
}

/// The report. `run` gives what a program prints, None when it cannot be had; `ask` what the daemon answers to a path, or
/// why it does not.
pub fn text(run: &dyn Fn(&[&str]) -> Option<String>, ask: &dyn Fn(&str) -> Result<String, String>, now: Time) -> String {
    let mut out = format!("Heimdall {}\n", super::VERSION);
    let alerts = ask("/v1/alerts?n=1000");
    out += &match &alerts {
        Ok(_) => "Its daemon is responding.\n".to_owned(),
        Err(why) => format!("Its daemon isn't responding: {why}.\n"),
    };
    out += "\n";
    let word = |argv: &[&str]| run(argv).map(|s| plain(s.trim())).filter(|s| !s.is_empty());
    let walls = ["ufw", "firewalld", "nftables"].map(|u| (u, word(&["systemctl", "is-active", u])));
    let on: Vec<&str> = walls.iter().filter(|w| w.1.as_deref() == Some("active")).map(|w| w.0).collect();
    out += &match on[..] {
        [] if walls.iter().all(|w| w.1.is_none()) => "Firewall: not known\n".to_owned(),
        [] => "Firewall: off\n".to_owned(),
        _ => format!("Firewall: on ({})\n", on.join(", ")),
    };
    out += &format!(
        "Block list of names: {}\n",
        run(&["heimdall-dns-blocklist", "status"]).map_or("not known".to_owned(), |s| block_list(&s))
    );
    let devices = run(&["nmcli", "-t", "-f", "TYPE,STATE", "device"]);
    let up = devices.as_deref().map(connected);
    let listed = |kinds: &[&str]| {
        let have: Vec<&str> = up.iter().flatten().filter(|t| kinds.contains(&t.as_str())).map(String::as_str).collect();
        up.as_ref().map_or("not known".to_owned(), |_| if have.is_empty() { "none".to_owned() } else { have.join(", ") })
    };
    out += &format!("VPN or tunnel: {}\n", listed(&["wireguard", "vpn", "tun", "ppp"]));
    out += &format!("Connected by: {}\n", listed(&["ethernet", "wifi", "gsm", "cdma", "bluetooth"]));
    if let Some(kind) =
        run(&["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SECURITY", "device", "wifi", "list", "--rescan", "no"]).and_then(|s| wifi_kind(&s))
    {
        out += &format!("The Wi-Fi network: {kind}\n");
    }
    if let Some(reach) = word(&["nmcli", "-t", "-f", "CONNECTIVITY", "general"]) {
        out += &format!("Internet: {reach}\n");
    }
    out += "\nServices\n";
    let units = run(&["systemctl", "list-units", "--all", "--plain", "--no-legend", "--no-pager", "heimdall*"])
        .map(|s| units(&s))
        .unwrap_or_default();
    out += &if units.is_empty() { "  not known\n".to_owned() } else { units };
    if let Some(n) = word(&["systemctl", "show", "--value", "-p", "NRestarts", "heimdall.service"]).filter(|n| n != "0") {
        out += &format!("  heimdall.service restarted {n} times by itself\n");
    }
    out += "\nBlocked by the firewall in the last hour: ";
    // (no line at all: the account may not read the kernel's log)
    out += &match word(&["journalctl", "-k", "-q", "-n", "1", "-o", "cat", "--no-pager"]) {
        None => "not known (this account isn't allowed to read the log)\n".to_owned(),
        Some(_) => counted(blocks(
            &run(&["journalctl", "-k", "-q", "--since=-1h", "-g", r"^\[UFW BLOCK\]", "-o", "cat", "--no-pager"]).unwrap_or_default(),
        )),
    };
    out += "\nNoted by Heimdall in the last hour: ";
    out += &alerts.ok().and_then(|a| noted(&a, now)).map_or("not known\n".to_owned(), counted);
    out
}

/// A word of another program as this one may say it: a letter, a digit or `-_.`, no more than 60 of them.
fn plain(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(60).collect()
}

/// A detector's or an event's name. One that is not written as ours are is of a rule of the owner's own, whose words are not
/// for others.
fn id(s: &str) -> &str {
    let ours = !s.is_empty() && s.len() <= 60 && s.bytes().all(|c| c.is_ascii_lowercase() || b"-_".contains(&c));
    if ours {
        s
    } else {
        "a rule of the owner's own"
    }
}

/// How often each kind came, the most frequent first.
fn counted(kinds: BTreeMap<String, usize>) -> String {
    let mut out = format!("{}\n", kinds.values().sum::<usize>());
    let more = kinds.len().saturating_sub(KINDS);
    let mut all: Vec<(String, usize)> = kinds.into_iter().collect();
    all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (kind, n) in all.into_iter().take(KINDS) {
        out += &format!("  {n:>5}  {kind}\n");
    }
    if more > 0 {
        out += &format!("         and {more} more kinds\n");
    }
    out
}

/// `heimdall-dns-blocklist status` in one line: how many names, and from which day.
fn block_list(status: &str) -> String {
    let first = status.lines().next().unwrap_or_default();
    let Some((n, updated)) = first.strip_prefix("blocked domains: ").and_then(|r| r.split_once(" (updated ")) else { return "off".into() };
    // (the day alone: a clock's offset tells where somebody is)
    format!("{} names, updated {}", plain(n), plain(updated).chars().take(10).collect::<String>())
}

/// The kinds of the devices that are connected (`TYPE:STATE` lines), each once.
fn connected(devices: &str) -> Vec<String> {
    let up = devices.lines().filter_map(|l| l.split_once(':')).filter(|(_, state)| state.starts_with("connected"));
    up.map(|(kind, _)| plain(kind)).collect::<std::collections::BTreeSet<_>>().into_iter().collect()
}

/// How the Wi-Fi network in use is locked; None without one.
fn wifi_kind(list: &str) -> Option<&'static str> {
    let net = super::wifitools::check::wifi_networks(list).into_iter().find(|n| n.active)?;
    Some(match super::wifitools::check::security_class(&net.security) {
        "open" => "open, without a password",
        "owe" => "open, encrypted without a password",
        "wep" => "locked with WEP, which is broken",
        _ if net.security.contains("802.1X") => "locked, with an account for each person",
        _ if net.security.contains("WPA3") => "locked with WPA3",
        _ => "locked with a password",
    })
}

/// Heimdall's units and how they are, one a line. What stands behind an `@` (a device's name, a network's ID) stays out.
fn units(list: &str) -> String {
    let mut out = String::new();
    for line in list.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        let [unit, _, active, sub, ..] = w[..] else { continue };
        let unit = match (unit.split_once('@'), unit.rsplit_once('.')) {
            (Some((name, _)), Some((_, kind))) => format!("{name}@.{kind}"),
            _ => unit.to_owned(),
        };
        out += &format!("  {:<40} {} ({})\n", plain_unit(&unit), plain(active), plain(sub));
    }
    out
}

fn plain_unit(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.@".contains(*c)).take(80).collect()
}

/// What ufw's lines in the log are about: which way, the protocol and the port. A port is a number of a service, no address.
fn blocks(log: &str) -> BTreeMap<String, usize> {
    let mut kinds = BTreeMap::new();
    for line in log.lines().filter(|l| l.starts_with("[UFW BLOCK]")) {
        let of = |key: &str| line.split_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('=')).unwrap_or_default();
        let to_all = |ip: std::net::IpAddr| match ip {
            std::net::IpAddr::V4(ip) => ip.is_multicast() || ip.octets()[3] == 255,
            std::net::IpAddr::V6(ip) => ip.is_multicast(),
        };
        let way = match of("DST").parse() {
            _ if of("IN").is_empty() => "sent by your computer",
            Ok(ip) if to_all(ip) => "sent to every device on the network",
            _ => "sent to your computer",
        };
        let (proto, port) = (plain(of("PROTO")), plain(of("DPT")));
        // (the kernel writes the number of one it has no name for)
        let proto = if proto.starts_with(|c: char| c.is_ascii_digit()) { format!("protocol {proto}") } else { proto };
        let kind = if port.is_empty() { format!("{proto}, {way}") } else { format!("{proto} port {port}, {way}") };
        *kinds.entry(kind).or_default() += 1;
    }
    kinds
}

/// The last hour of the daemon's list of alerts: how serious, which detector, what kind of event. None when it is no list.
fn noted(list: &str, now: Time) -> Option<BTreeMap<String, usize>> {
    let list = gojson::parse(list.as_bytes()).ok()?;
    let Value::Array(all) = &list else { return None };
    let mut kinds = BTreeMap::new();
    for one in all {
        let mut line = String::new();
        gojson::write_value(&mut line, one);
        let Ok(a) = Alert::from_json(line.as_bytes()) else { continue };
        if now.unix() - a.time.unix() > HOUR {
            continue;
        }
        *kinds.entry(format!("{}: {} ({})", a.severity.as_str(), id(&a.detector_id), id(&a.event_kind))).or_default() += 1;
    }
    Some(kinds)
}

/// What a program prints, in English; None when it cannot be started, takes too long or prints no text. A program that
/// ends with an error has often said what it knows all the same.
fn said(argv: &[&str]) -> Option<String> {
    let words: Vec<&str> = ["env", "LC_ALL=C"].iter().chain(argv).copied().collect();
    py::capture(&py::argv(&words), Some(PATIENCE)).ok().map(|d| d.stdout)
}

/// GET `path` from the daemon on this computer.
fn ask(addr: &str, path: &str) -> Result<String, String> {
    let at: SocketAddr =
        addr.parse().ok().filter(|a: &SocketAddr| a.ip().is_loopback()).ok_or("its API is turned off or isn't on your computer")?;
    let until = Instant::now() + PATIENCE;
    let plainly = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::ConnectionRefused => "nothing listens".to_owned(),
        _ => "it takes too long or closes the connection".to_owned(),
    };
    let mut s = TcpStream::connect_timeout(&at, PATIENCE).map_err(plainly)?;
    s.set_write_timeout(Some(PATIENCE)).map_err(plainly)?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n").as_bytes()).map_err(plainly)?;
    let (mut all, mut part) = (Vec::new(), [0; 1 << 16]);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || all.len() as u64 > MOST {
            return Err("it takes too long or closes the connection".into());
        }
        s.set_read_timeout(Some(left)).map_err(plainly)?;
        match s.read(&mut part).map_err(plainly)? {
            0 => break,
            n => all.extend_from_slice(&part[..n]),
        }
    }
    let all = String::from_utf8_lossy(&all);
    let (head, body) = all.split_once("\r\n\r\n").ok_or("its answer can't be read")?;
    match head.split_whitespace().nth(1) {
        Some("200") => Ok(body.to_owned()),
        Some("401" | "403") => Err("this account isn't allowed to ask it".into()),
        other => Err(format!("it answers {}", plain(other.unwrap_or("nothing")))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
[UFW BLOCK] IN=wlan0 OUT= MAC=ff:ff SRC=203.0.113.9 DST=192.0.2.20 LEN=40 PROTO=TCP SPT=51000 DPT=23 WINDOW=1
[UFW BLOCK] IN=wlan0 OUT= MAC=ff:ff SRC=203.0.113.10 DST=192.0.2.20 LEN=40 PROTO=TCP SPT=51001 DPT=23 WINDOW=1
[UFW BLOCK] IN=wlan0 OUT= SRC=192.0.2.1 DST=224.0.0.1 LEN=36 PROTO=2
[UFW BLOCK] IN=wlan0 OUT= SRC=2001:db8::1 DST=ff02:0000:0000:0000:0000:0000:0000:00fb LEN=36 PROTO=UDP SPT=5353 DPT=5353
[UFW BLOCK] IN= OUT=wlan0 SRC=192.0.2.20 DST=203.0.113.77 LEN=36 PROTO=UDP SPT=5353 DPT=53
[UFW ALLOW] IN=wlan0 OUT= SRC=203.0.113.9 DST=192.0.2.20 PROTO=TCP DPT=22
";

    fn alert(minutes: i64, detector: &str, secret: &str) -> String {
        let time = Time::from_unix(1_800_000_000 - minutes * 60, 0).rfc3339_nano();
        format!(
            r#"{{"time":"{time}","detector_id":"{detector}","severity":"warning","summary":"{secret}","source":"{secret}","session_id":"","event_kind":"new_connection","event_text":"{secret}","fields":{{"process":"{secret}","remote_addr":"203.0.113.50"}}}}"#
        )
    }

    fn computer(argv: &[&str]) -> Option<String> {
        let line = argv.join(" ");
        Some(
            match line.as_str() {
                "systemctl is-active ufw" => "active\n",
                "systemctl is-active firewalld" | "systemctl is-active nftables" => "inactive\n",
                "heimdall-dns-blocklist status" => "blocked domains: 81234 (updated 2026-12-27T05:01:02-07:00)\n  one: 5\nallowed by you: 1 (/etc/secret-name)\n",
                "nmcli -t -f TYPE,STATE device" => "wifi:connected\ntun:connected (externally)\nloopback:connected (externally)\nethernet:unavailable\nwireguard:connected\n",
                "nmcli -t -f ACTIVE,SSID,BSSID,SECURITY device wifi list --rescan no" => "no:secret-one:00\\:11\\:22\\:33\\:44\\:55:\nyes:secret-two:00\\:11\\:22\\:33\\:44\\:66:WPA2 WPA3\n",
                "nmcli -t -f CONNECTIVITY general" => "full\n",
                "systemctl list-units --all --plain --no-legend --no-pager heimdall*" => {
                    "heimdall.service loaded active running Heimdall\nheimdall-wifi-check@secret-id.service loaded failed failed Checks of secret-two\n"
                }
                "systemctl show --value -p NRestarts heimdall.service" => "3\n",
                "journalctl -k -q -n 1 -o cat --no-pager" => "a line with secret-host\n",
                "journalctl -k -q --since=-1h -g ^\\[UFW BLOCK\\] -o cat --no-pager" => LOG,
                other => panic!("not expected: {other}"),
            }
            .to_owned(),
        )
    }

    #[test]
    fn it_counts_and_names_nobody() {
        let list = [
            alert(5, "connection-watch", "secret-a"),
            alert(50, "connection-watch", "secret-b"),
            alert(59, "my rule <secret/1.2.3.4>", "secret-c"),
            alert(61, "old", "secret-d"),
        ];
        let list = format!("[{}]", list.join(","));
        let got = text(
            &computer,
            &|path| (path == "/v1/alerts?n=1000").then(|| list.clone()).ok_or("no".into()),
            Time::from_unix(1_800_000_000, 0),
        );
        let want = format!(
            "Heimdall {}
Its daemon is responding.

Firewall: on (ufw)
Block list of names: 81234 names, updated 2026-12-27
VPN or tunnel: tun, wireguard
Connected by: wifi
The Wi-Fi network: locked with WPA3
Internet: full

Services
  heimdall.service                         active (running)
  heimdall-wifi-check@.service             failed (failed)
  heimdall.service restarted 3 times by itself

Blocked by the firewall in the last hour: 5
      2  TCP port 23, sent to your computer
      1  UDP port 53, sent by your computer
      1  UDP port 5353, sent to every device on the network
      1  protocol 2, sent to every device on the network

Noted by Heimdall in the last hour: 3
      2  warning: connection-watch (new_connection)
      1  warning: a rule of the owner's own (new_connection)
",
            crate::cli::VERSION
        );
        assert_eq!(got, want);
    }

    #[test]
    fn what_cannot_be_had_is_said() {
        let got = text(&|_| None, &|_| Err("nothing listens".into()), Time::now());
        for line in [
            "Its daemon isn't responding: nothing listens.",
            "Firewall: not known",
            "Block list of names: not known",
            "VPN or tunnel: not known",
            "  not known",
        ] {
            assert!(got.lines().any(|l| l == line), "{line}: {got}");
        }
        assert!(
            got.contains("last hour: not known (this account isn't allowed to read the log)\n") && got.ends_with("last hour: not known\n"),
            "{got}"
        );
    }

    #[test]
    fn many_kinds_have_an_end() {
        let log: String = (0..40).map(|n| format!("[UFW BLOCK] IN=wlan0 SRC=203.0.113.9 DST=192.0.2.20 PROTO=TCP DPT={n}\n")).collect();
        let got = counted(blocks(&log));
        assert_eq!(got.lines().count(), 1 + KINDS + 1, "{got}");
        assert!(got.starts_with("40\n") && got.ends_with("and 25 more kinds\n"), "{got}");
    }

    #[test]
    fn only_a_daemon_on_this_computer_is_asked() {
        for addr in ["", "203.0.113.5:8930", "example.com:80"] {
            assert_eq!(ask(addr, "/v1/alerts").unwrap_err(), "its API is turned off or isn't on your computer", "{addr}");
        }
        for (answer, want) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]", Ok("[]".to_owned())),
            ("HTTP/1.1 403 Forbidden\r\n\r\nno", Err("this account isn't allowed to ask it".to_owned())),
            ("HTTP/1.1 500 X\r\n\r\n", Err("it answers 500".to_owned())),
            ("nonsense", Err("its answer can't be read".to_owned())),
        ] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap().to_string();
            let t = std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut asked = [0; 1024];
                let n = s.read(&mut asked).unwrap();
                s.write_all(answer.as_bytes()).unwrap();
                String::from_utf8_lossy(&asked[..n]).into_owned()
            });
            assert_eq!(ask(&addr, "/v1/alerts?n=1000"), want, "{answer}");
            assert!(t.join().unwrap().starts_with("GET /v1/alerts?n=1000 HTTP/1.1\r\n"));
        }
    }
}
