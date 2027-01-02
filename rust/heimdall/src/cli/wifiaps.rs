//! `heimdall-wifi-aps`: a saved Wi-Fi network is joined only through access points it has joined before (HEI-89; the owner's
//! decision of 2026-12-01, docs/WIFI_TRUST.md "Only access points it has joined"). NetworkManager knows a saved network by its
//! name, so a laptop near another network of the same name (a café's, a friend's restaurant's) kept trying it: the password
//! exchange failed again and again, and it asked for the password. Now:
//!
//! - **Learned by itself.** Each access point a saved network joins (NetworkManager says "connected") is kept as that network's
//!   own, as a keyed hash of its hardware address (HMAC-SHA256 with a key of this computer's), so the file says nothing about
//!   where this computer has been (the key is root's alone, /var/lib/heimdall-wifi-aps/key; the hashes, /var/lib/heimdall-wifi-aps/book,
//!   any account may read); on this computer only, sent nowhere.
//! - **Checked before the password.** When NetworkManager starts joining a saved network (state "prepare" or "configuring", before
//!   any password is exchanged) through an access point that network has never joined, and the network has joined one before:
//!   one of its own in range is joined instead; with none in range the join is stopped, and I am asked (a notification: Join /
//!   Not now). "Join" (`pkexec heimdall-wifi-aps allow UUID`, the administrator's password) learns that access point and joins
//!   it. While a network is held, its own access points are looked for every 30 seconds (from NetworkManager's last scan, no
//!   new scan), and it is joined as soon as one is in range.
//! - A network that has never joined anything is joined as before, and learns its first access point then.
//!
//!   heimdall-wifi-aps watch            the service (heimdall-wifi-aps.service, root): follows `nmcli device monitor`
//!   heimdall-wifi-aps status [--json]  the saved networks with access points learned, the one held now (any account)
//!   heimdall-wifi-aps allow UUID       root: the held network's access point is learned and joined
//!   heimdall-wifi-aps forget UUID      root: what that network learned is forgotten (its next join learns again)
//!   heimdall-wifi-aps ask              the user's side: the notification for the network held now (heimdall-wifi-aps-ask.path)

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const ME: &str = "heimdall-wifi-aps";
/// Each saved network's access points: `UUID HASH HASH ...`, one network a line.
const BOOK: &str = "/var/lib/heimdall-wifi-aps/book";
/// The key of the hashes: 32 random bytes, made on first use.
const KEY: &str = "/var/lib/heimdall-wifi-aps/key";
/// The network held now (stopped at an access point it has not joined): `uuid=`, `iface=`, `bssid=`, `ssid=`, `id=` lines.
const HELD: &str = "/run/heimdall-wifi-aps/held";
/// What the user's side shows (the held record without the access point's address).
const ASK: &str = "/run/heimdall-wifi-aps/ask";
/// How often a held network's own access points are looked for.
const RECHECK: Duration = Duration::from_secs(30);

/// HMAC-SHA256 (RFC 2104) of `data` with `key`.
pub fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let pad = |x: u8| k.iter().map(|b| b ^ x).collect::<Vec<u8>>();
    let inner = Sha256::new().chain_update(pad(0x36)).chain_update(data).finalize();
    Sha256::new().chain_update(pad(0x5c)).chain_update(inner).finalize().into()
}

/// An access point as kept: the first 16 bytes of its address's keyed hash, in hex (the address in capitals, as nmcli writes it).
pub fn ap_hash(key: &[u8], bssid: &str) -> String {
    hmac(key, bssid.trim().to_ascii_uppercase().as_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// One line of `nmcli -t` output split into its fields (`\:` is a colon in a field, `\\` a backslash).
pub fn terse_fields(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.last_mut().unwrap().push(n);
                }
            }
            ':' => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

/// An access point in NetworkManager's scan list.
#[derive(Clone, Debug, PartialEq)]
pub struct Ap {
    pub in_use: bool,
    pub bssid: String,
    pub signal: u32,
    pub ssid: String,
}

/// `nmcli -t -f IN-USE,BSSID,SIGNAL,SSID device wifi list` as access points.
pub fn parse_aps(text: &str) -> Vec<Ap> {
    text.lines()
        .filter_map(|l| {
            let f = terse_fields(l);
            (f.len() >= 4).then(|| Ap {
                in_use: f[0].trim() == "*",
                bssid: f[1].trim().to_ascii_uppercase(),
                signal: f[2].trim().parse().unwrap_or(0),
                ssid: f[3..].join(":"),
            })
        })
        .filter(|a| !a.bssid.is_empty())
        .collect()
}

/// Each saved network's access points, as `BOOK` keeps them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Book(pub BTreeMap<String, Vec<String>>);

impl Book {
    pub fn parse(text: &str) -> Book {
        let mut b = Book::default();
        for l in text.lines() {
            let mut w = l.split_whitespace();
            let Some(uuid) = w.next().filter(|u| valid_uuid(u)) else { continue };
            let hashes: Vec<String> = w.filter(|h| h.len() == 32 && h.bytes().all(|c| c.is_ascii_hexdigit())).map(str::to_string).collect();
            b.0.entry(uuid.to_string()).or_default().extend(hashes);
        }
        b
    }

    pub fn text(&self) -> String {
        self.0.iter().filter(|(_, h)| !h.is_empty()).map(|(u, h)| format!("{u} {}\n", h.join(" "))).collect()
    }

    pub fn known(&self, uuid: &str) -> &[String] {
        self.0.get(uuid).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Learns `hash` for `uuid`; true when it was new.
    pub fn learn(&mut self, uuid: &str, hash: &str) -> bool {
        let v = self.0.entry(uuid.to_string()).or_default();
        if v.iter().any(|h| h == hash) {
            return false;
        }
        v.push(hash.to_string());
        true
    }
}

/// A UUID as NetworkManager writes them (8-4-4-4-12 lowercase hex digits).
pub fn valid_uuid(u: &str) -> bool {
    let parts: Vec<&str> = u.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

/// What to do when a saved network starts joining through an access point.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// let it: the network has joined this one before, or has never joined anything (its first is learned when it connects)
    Go,
    /// join it through this access point of its own instead (the address)
    Switch(String),
    /// stop it and ask
    Hold,
}

/// The step for a network that has learned `known`, starting at the access point hashed `joining`, with `aps` in range (each
/// with its hash, for the same network name).
pub fn step(known: &[String], joining: &str, aps: &[(Ap, String)]) -> Step {
    if known.is_empty() || known.iter().any(|k| k == joining) {
        return Step::Go;
    }
    match aps.iter().filter(|(_, h)| known.contains(h)).max_by_key(|(a, _)| a.signal) {
        Some((a, _)) => Step::Switch(a.bssid.clone()),
        None => Step::Hold,
    }
}

/// A state line of `nmcli device monitor`: the interface and what it says ("wlan0: connecting (prepare)").
pub fn monitor_line(line: &str) -> Option<(&str, &str)> {
    let (iface, rest) = line.split_once(": ")?;
    (!iface.is_empty() && !iface.contains(' ')).then_some((iface, rest.trim()))
}

// ------------------------------------------------------------------------------------------------ the system

fn nmcli(args: &[&str]) -> Option<String> {
    let o = Command::new("nmcli").args(args).env("LANG", "C").env("LC_ALL", "C").stdin(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn key() -> Option<Vec<u8>> {
    if let Ok(k) = std::fs::read(KEY) {
        if k.len() == 32 {
            return Some(k);
        }
    }
    let mut k = vec![0u8; 32];
    std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut k).ok()?;
    write_private(KEY, &k).ok()?;
    Some(k)
}

/// Writes a root-only file in one step (a new file renamed over the old).
fn write_private(path: &str, data: &[u8]) -> std::io::Result<()> {
    let p = Path::new(path);
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension("new");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, p)
}

fn book() -> Book {
    Book::parse(&std::fs::read_to_string(BOOK).unwrap_or_default())
}

/// The book is readable by every account (Settings and `status` show how many access points each network has): it holds
/// keyed hashes only, and the key is root's.
fn save(b: &Book) {
    match write_private(BOOK, b.text().as_bytes()) {
        Ok(()) => {
            let _ = std::fs::set_permissions(BOOK, std::fs::Permissions::from_mode(0o644));
        }
        Err(e) => eprintln!("{ME}: {BOOK}: {e}"),
    }
}

/// `key=value` lines.
fn record(text: &str) -> BTreeMap<String, String> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn held() -> BTreeMap<String, String> {
    record(&std::fs::read_to_string(HELD).unwrap_or_default())
}

/// A line value without line breaks (a network's name may hold any character).
fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

fn hold(uuid: &str, iface: &str, ap: &Ap) {
    let id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let ssid = one_line(&ap.ssid);
    let held = format!("uuid={uuid}\niface={iface}\nbssid={}\nssid={ssid}\nid={id}\n", ap.bssid);
    if let Err(e) = write_private(HELD, held.as_bytes()) {
        eprintln!("{ME}: {HELD}: {e}");
    }
    // what the user's side shows: the network's name and the id, never the access point's address
    let ask = format!("uuid={uuid}\nssid={ssid}\nid={id}\n");
    if write_private(ASK, ask.as_bytes()).is_ok() {
        let _ = std::fs::set_permissions(ASK, std::fs::Permissions::from_mode(0o644));
    }
}

fn unhold() {
    let _ = std::fs::remove_file(HELD);
    let _ = std::fs::remove_file(ASK);
}

/// The scan list of `iface`, each access point with its hash (NetworkManager's last scan: no new one is started).
fn in_range(iface: &str, key: &[u8]) -> Vec<(Ap, String)> {
    let text =
        nmcli(&["-t", "-f", "IN-USE,BSSID,SIGNAL,SSID", "device", "wifi", "list", "ifname", iface, "--rescan", "no"]).unwrap_or_default();
    parse_aps(&text)
        .into_iter()
        .map(|a| {
            let h = ap_hash(key, &a.bssid);
            (a, h)
        })
        .collect()
}

fn device_field(iface: &str, field: &str) -> String {
    nmcli(&["-t", "-g", field, "device", "show", iface]).unwrap_or_default().trim().to_string()
}

fn join(uuid: &str, iface: &str, bssid: &str) -> bool {
    nmcli(&["connection", "up", uuid, "ifname", iface, "ap", bssid]).is_some()
}

/// A saved network starts joining on `iface`: go on, switch to one of its own access points, or hold it.
fn starting(iface: &str, key: &[u8]) {
    let uuid = device_field(iface, "GENERAL.CON-UUID");
    if !valid_uuid(&uuid) {
        return;
    }
    let aps = in_range(iface, key);
    let Some((current, hash)) = aps.iter().find(|(a, _)| a.in_use).cloned() else { return };
    let same: Vec<(Ap, String)> = aps.into_iter().filter(|(a, _)| a.ssid == current.ssid).collect();
    match step(book().known(&uuid), &hash, &same) {
        Step::Go => {}
        Step::Switch(bssid) => {
            println!("{ME}: a saved network started joining through an access point it has not joined; one of its own is in range, joined instead");
            join(&uuid, iface, &bssid);
        }
        Step::Hold => {
            println!("{ME}: a saved network started joining through an access point it has not joined, with none of its own in range: stopped, and asked");
            let _ = nmcli(&["connection", "down", uuid.as_str()]);
            hold(&uuid, iface, &current);
        }
    }
}

/// A saved network has joined on `iface`: its access point is learned, and a hold of it ends.
fn connected(iface: &str, key: &[u8]) {
    let uuid = device_field(iface, "GENERAL.CON-UUID");
    if !valid_uuid(&uuid) {
        return;
    }
    let Some((_, hash)) = in_range(iface, key).into_iter().find(|(a, _)| a.in_use) else { return };
    let mut b = book();
    if b.learn(&uuid, &hash) {
        save(&b);
        println!("{ME}: a saved network joined an access point for the first time: learned");
    }
    if held().get("uuid") == Some(&uuid) {
        unhold();
    }
}

/// A held network: joined through one of its own access points when one is in range now.
fn recheck(key: &[u8]) {
    let h = held();
    let (Some(uuid), Some(iface)) = (h.get("uuid"), h.get("iface")) else { return };
    let b = book();
    let own = in_range(iface, key).into_iter().filter(|(_, hash)| b.known(uuid).contains(hash)).max_by_key(|(a, _)| a.signal);
    if let Some((a, _)) = own {
        if join(uuid, iface, &a.bssid) {
            println!("{ME}: one of a held network's own access points is in range: joined");
            unhold();
        }
    }
}

fn watch() -> i32 {
    let Some(key) = key() else {
        eprintln!("{ME}: no key ({KEY})");
        return 1;
    };
    // a held network is looked at again now and then, on a thread of its own
    let k2 = key.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(RECHECK);
        if Path::new(HELD).exists() {
            recheck(&k2);
        }
    });
    let mut child =
        match Command::new("nmcli").args(["device", "monitor"]).env("LANG", "C").env("LC_ALL", "C").stdout(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{ME}: nmcli device monitor: {e}");
                return 1;
            }
        };
    let Some(out) = child.stdout.take() else { return 1 };
    // each joining is looked at once (NetworkManager says "prepare", then "configuring")
    let mut looked: BTreeMap<String, bool> = BTreeMap::new();
    for line in BufReader::new(out).lines().map_while(Result::ok) {
        let Some((iface, state)) = monitor_line(&line) else { continue };
        if state.starts_with("connecting (prepare)") || state.starts_with("connecting (configuring)") {
            if looked.insert(iface.to_string(), true).is_none() && device_field(iface, "GENERAL.TYPE") == "wifi" {
                starting(iface, &key);
            }
        } else if state == "connected" {
            looked.remove(iface);
            if device_field(iface, "GENERAL.TYPE") == "wifi" {
                connected(iface, &key);
            }
        } else if !state.starts_with("connecting") {
            looked.remove(iface);
        }
    }
    let _ = child.wait();
    0
}

fn status(json: bool) -> i32 {
    let b = Book::parse(&std::fs::read_to_string(BOOK).unwrap_or_default());
    let h = record(&std::fs::read_to_string(ASK).unwrap_or_default());
    if json {
        let esc = |s: &str| {
            s.chars()
                .map(|c| match c {
                    '"' => "\\\"".to_string(),
                    '\\' => "\\\\".to_string(),
                    c if (c as u32) < 0x20 => format!("\\u{:04x}", c as u32),
                    c => c.to_string(),
                })
                .collect::<String>()
        };
        let nets: Vec<String> = b.0.iter().map(|(u, v)| format!("{{\"uuid\":\"{u}\",\"access_points\":{}}}", v.len())).collect();
        let held = match (h.get("uuid"), h.get("ssid")) {
            (Some(u), Some(s)) => format!("{{\"uuid\":\"{}\",\"ssid\":\"{}\"}}", esc(u), esc(s)),
            _ => "null".into(),
        };
        println!("{{\"networks\":[{}],\"held\":{held}}}", nets.join(","));
        return 0;
    }
    if b.0.is_empty() {
        println!("No saved network has learned an access point yet (each learns the first one it joins).");
    }
    for (u, v) in &b.0 {
        println!("{u}: {} access point(s) of its own", v.len());
    }
    if let (Some(u), Some(s)) = (h.get("uuid"), h.get("ssid")) {
        println!("held: \"{s}\" ({u}): an access point it hasn't joined before; `pkexec {ME} allow {u}` joins it");
    }
    0
}

fn root_only() -> Option<i32> {
    // SAFETY: geteuid has no preconditions
    (unsafe { libc::geteuid() } != 0).then(|| {
        eprintln!("{ME}: this needs an administrator (pkexec {ME} ...)");
        1
    })
}

fn allow(uuid: &str) -> i32 {
    if let Some(c) = root_only() {
        return c;
    }
    let h = held();
    let (Some(held_uuid), Some(iface), Some(bssid)) = (h.get("uuid"), h.get("iface"), h.get("bssid")) else {
        eprintln!("{ME}: no network is held");
        return 1;
    };
    if held_uuid != uuid {
        eprintln!("{ME}: {uuid} isn't the network that's held now");
        return 1;
    }
    let Some(key) = key() else { return 1 };
    let mut b = book();
    b.learn(uuid, &ap_hash(&key, bssid));
    save(&b);
    unhold();
    if join(uuid, iface, bssid) {
        println!("Joined. That access point belongs to the network from now on.");
        0
    } else {
        eprintln!("{ME}: learned, but NetworkManager couldn't join it now");
        1
    }
}

fn forget(uuid: &str) -> i32 {
    if let Some(c) = root_only() {
        return c;
    }
    let mut b = book();
    b.0.remove(uuid);
    save(&b);
    if held().get("uuid").map(String::as_str) == Some(uuid) {
        unhold();
    }
    println!("Forgotten. The next time it joins, it learns its access point again.");
    0
}

/// The user's side: one notification for the network held now (shown once for each hold), with Join and Not now.
fn ask() -> i32 {
    let h = record(&std::fs::read_to_string(ASK).unwrap_or_default());
    let (Some(uuid), Some(ssid), Some(id)) = (h.get("uuid"), h.get("ssid"), h.get("id")) else { return 0 };
    if !valid_uuid(uuid) {
        return 0;
    }
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".into());
    let seen = Path::new(&runtime).join("heimdall-wifi-aps-asked");
    if std::fs::read_to_string(&seen).is_ok_and(|s| s.trim() == id) {
        return 0;
    }
    let _ = std::fs::write(&seen, id);
    let body = format!(
        "\"{ssid}\" is in range through an access point your computer has never used. It may be another network with the same name, or a new access point of yours, so your computer didn't join it."
    );
    let out = Command::new("notify-send")
        .args([
            "--app-name=Heimdall",
            "--icon=network-wireless",
            "-A",
            "join=Join",
            "-A",
            "later=Not now",
            "Didn't join a Wi-Fi network",
            &body,
        ])
        .stdin(Stdio::null())
        .output();
    if out.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "join") {
        let _ = Command::new("pkexec").args([&format!("/usr/bin/{ME}"), "allow", uuid]).status();
    }
    0
}

pub fn main(args: &[String]) -> i32 {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["watch"] => watch(),
        ["status"] => status(false),
        ["status", "--json"] => status(true),
        ["allow", u] if valid_uuid(u) => allow(u),
        ["forget", u] if valid_uuid(u) => forget(u),
        ["ask"] => ask(),
        _ => {
            eprintln!("usage: {ME} watch | status [--json] | allow UUID | forget UUID | ask");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_follows_rfc_4231() {
        // test case 2
        let h = hmac(b"Jefe", b"what do ya want for nothing?");
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        // a key longer than the block is hashed first (test case 6)
        let h = hmac(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First");
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    #[test]
    fn an_access_point_is_kept_as_a_keyed_hash_whatever_the_case_of_its_address() {
        let k = [7u8; 32];
        let a = ap_hash(&k, "aa:bb:cc:dd:ee:01");
        assert_eq!(a, ap_hash(&k, "AA:BB:CC:DD:EE:01"));
        assert_eq!(a.len(), 32);
        assert_ne!(a, ap_hash(&[8u8; 32], "AA:BB:CC:DD:EE:01"), "another computer's key, another hash");
    }

    #[test]
    fn nmcli_terse_lines_keep_colons_in_addresses_and_names() {
        let aps = parse_aps("*:AA\\:BB\\:CC\\:DD\\:EE\\:01:80:Home\n :aa\\:bb\\:cc\\:dd\\:ee\\:02:44:Home\\: upstairs\n :::\n");
        assert_eq!(aps.len(), 2);
        assert_eq!((aps[0].in_use, aps[0].bssid.as_str(), aps[0].signal, aps[0].ssid.as_str()), (true, "AA:BB:CC:DD:EE:01", 80, "Home"));
        assert_eq!((aps[1].in_use, aps[1].bssid.as_str(), aps[1].ssid.as_str()), (false, "AA:BB:CC:DD:EE:02", "Home: upstairs"));
    }

    #[test]
    fn the_book_keeps_only_well_formed_lines() {
        let u = "0123abcd-0000-4000-8000-00000000abcd";
        let h1 = "0".repeat(32);
        let text = format!("{u} {h1} nothex {}\nnot-a-uuid {h1}\n\n", "f".repeat(32));
        let b = Book::parse(&text);
        assert_eq!(b.known(u), [h1.clone(), "f".repeat(32)]);
        assert_eq!(b.0.len(), 1);
        assert_eq!(Book::parse(&b.text()), b);
        let mut b = b;
        assert!(!b.learn(u, &h1));
        assert!(b.learn(u, &"a".repeat(32)));
    }

    #[test]
    fn a_network_goes_through_its_own_access_points_and_is_held_at_another_with_none_of_them_in_range() {
        let ap = |b: &str, s: u32| Ap { in_use: false, bssid: b.into(), signal: s, ssid: "Home".into() };
        let known = vec!["h1".to_string(), "h2".to_string()];
        // never joined anything: go, and learn when it connects
        assert_eq!(step(&[], "hx", &[]), Step::Go);
        // one of its own
        assert_eq!(step(&known, "h2", &[(ap("B2", 40), "h2".into())]), Step::Go);
        // another one with the same name, two of its own in range: the stronger of them
        let range = [(ap("X", 90), "hx".to_string()), (ap("B1", 30), "h1".into()), (ap("B2", 60), "h2".into())];
        assert_eq!(step(&known, "hx", &range), Step::Switch("B2".into()));
        // another one, none of its own in range: held
        assert_eq!(step(&known, "hx", &[(ap("X", 90), "hx".into())]), Step::Hold);
    }

    #[test]
    fn monitor_lines_give_the_interface_and_its_state() {
        assert_eq!(monitor_line("wlan0: connecting (prepare)"), Some(("wlan0", "connecting (prepare)")));
        assert_eq!(monitor_line("wlp1s0: connected"), Some(("wlp1s0", "connected")));
        assert_eq!(monitor_line("Networkmanager is now in the 'connected' state"), None);
        assert_eq!(monitor_line(""), None);
    }

    #[test]
    fn uuids_are_checked() {
        assert!(valid_uuid("0123abcd-0000-4000-8000-00000000abcd"));
        assert!(!valid_uuid("0123ABCD-0000-4000-8000-00000000abcd"));
        assert!(!valid_uuid("0123abcd-0000-4000-8000-00000000abc"));
        assert!(!valid_uuid("../etc/passwd"));
    }
}
