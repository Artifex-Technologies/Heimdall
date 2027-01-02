//! The translators: detectors that turn one kind of source event into a finding, keeping no state (Go: integrity.go,
//! maintenance.go, network.go, connection.go, package.go, kernel.go, hardening.go, wifi.go, lan.go, limbonet.go).

use crate::event::{Detector, Event, Finding, Severity};
use crate::gotext::quote;

fn one(id: &str, sev: Severity, summary: String, e: &Event) -> Vec<Finding> {
    vec![Finding::new(id, sev, summary, e)]
}

/// Tells whether a package owns a file and the SHA-256 it recorded (pacman's database).
pub trait PackageVerifier: Send {
    /// (package, sha256 or "", owned)
    fn expected(&self, path: &str) -> (String, String, bool);
}

/// Says whether a change to one of the AI agents' behaviour files was approved: "approved", "unsigned" (with why), or ""
/// when it has no say.
pub trait TrustJudge: Send {
    fn judge(&self, path: &str, new_hash: &str, deleted: bool) -> (String, String);
}

/// hostsource's file events, judged against the signed list (trust) and the package database.
#[derive(Default)]
pub struct FileIntegrityDetector {
    pub verify: Option<Box<dyn PackageVerifier>>,
    pub trust: Option<Box<dyn TrustJudge>>,
}

impl FileIntegrityDetector {
    /// The package that ships the file of this event, under /usr, just as it is now.
    fn shipped(&self, e: &Event) -> Option<String> {
        crate::pkgverify::shipped(self.verify.as_deref()?, e.f("path"), e.f("new_hash"))
    }
}

fn verb(kind: &str) -> &'static str {
    match kind {
        "file_created" => "new file",
        "file_deleted" => "deleted",
        _ => "changed",
    }
}

/// The path an event is about, and where it leads if it is a link.
fn link_named(e: &Event) -> String {
    match e.f("link") {
        "" => e.f("path").into(),
        to => format!("{} (a link to {to})", e.f("path")),
    }
}

impl Detector for FileIntegrityDetector {
    fn id(&self) -> &'static str {
        "file-integrity"
    }

    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        let id = self.id();
        let path = e.f("path");
        let kind = e.kind.as_str();
        // the path as it is told; what lies there when that is no plain file (`now`), which nobody can check or approve
        let (named, now) = (link_named(e), e.f("now"));
        if let Some(t) = &self.trust {
            if matches!(kind, "file_modified" | "file_created" | "file_deleted") {
                let (verdict, why) = t.judge(path, e.f("new_hash"), kind == "file_deleted");
                match verdict.as_str() {
                    "approved" => {
                        return one(id, Severity::Info, format!("{named}: {}, approved (it matches the signed list)", verb(kind)), e)
                    }
                    "unsigned" => {
                        // what a package put under /usr needs no signature: only root can, and Sarina uses it unsigned too
                        if let Some(pkg) = self.shipped(e).filter(|_| now.is_empty()) {
                            return one(id, Severity::Info, format!("{named}: {}, as package {pkg} ships it", verb(kind)), e);
                        }
                        let why = if now.is_empty() { why } else { format!("it's now {now}, so its content can't be checked") };
                        let mut f = Finding::new(
                            id,
                            Severity::Critical,
                            format!("{named}: {} without approval ({why}). It decides how an AI agent behaves", verb(kind)),
                            e,
                        );
                        f.firm = true;
                        return vec![f];
                    }
                    _ => {}
                }
            }
        }
        match kind {
            "file_created" if !now.is_empty() => {
                let what = format!("A new file appeared in a watched folder: {path} is {now}, so its content can't be checked");
                one(id, Severity::Critical, what, e)
            }
            "file_modified" if !now.is_empty() => {
                let what = format!("A watched file changed unexpectedly: {path} is now {now}, so its content can't be checked anymore");
                one(id, Severity::Critical, what, e)
            }
            "file_created" => {
                if let Some(v) = &self.verify {
                    let (pkg, sha, owned) = v.expected(path);
                    if owned && !sha.is_empty() && sha == e.f("new_hash") {
                        return one(id, Severity::Info, format!("A new file in a watched folder, installed by package {pkg}: {named}"), e);
                    }
                }
                one(id, Severity::Critical, format!("A new file appeared in a watched folder: {named}"), e)
            }
            "file_modified" => {
                if let Some(v) = &self.verify {
                    let (pkg, sha, owned) = v.expected(path);
                    if owned {
                        if !sha.is_empty() && sha == e.f("new_hash") {
                            return one(id, Severity::Info, format!("{named} changed and now matches package {pkg} (a package update)"), e);
                        }
                        if !sha.is_empty() {
                            return one(
                                id,
                                Severity::Critical,
                                format!("{named} is different from what package {pkg} installed, and it wasn't a package update"),
                                e,
                            );
                        }
                    }
                }
                one(id, Severity::Critical, format!("A watched file changed unexpectedly: {named}"), e)
            }
            "file_deleted" => one(id, Severity::Critical, format!("A watched file was deleted: {path}"), e),
            _ => Vec::new(),
        }
    }
}

/// The opening (warning) and closing (info) of a maintenance window.
#[derive(Default)]
pub struct MaintenanceDetector;

impl Detector for MaintenanceDetector {
    fn id(&self) -> &'static str {
        "maintenance-window"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        match e.kind.as_str() {
            "maintenance_opened" => one(
                self.id(),
                Severity::Warning,
                format!(
                    "Maintenance window opened by {}: {} (until {}). Routine alerts are shown as information until then. Content checks don't change",
                    e.f("actor"),
                    quote(e.f("reason")),
                    e.f("until")
                ),
                e,
            ),
            "maintenance_closed" => one(
                self.id(),
                Severity::Info,
                format!("Maintenance window closed ({}, opened by {})", quote(e.f("reason")), e.f("actor")),
                e,
            ),
            _ => Vec::new(),
        }
    }
}

/// An ecosystem port listening or connected off loopback.
#[derive(Default)]
pub struct NetworkExposureDetector;

impl Detector for NetworkExposureDetector {
    fn id(&self) -> &'static str {
        "network-exposure"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        match e.kind.as_str() {
            "non_loopback_bind" => one(
                self.id(),
                Severity::Critical,
                format!(
                    "Port {} is listening on {}, but it should only be reachable from your computer itself",
                    e.f("port"),
                    e.f("address")
                ),
                e,
            ),
            "non_loopback_peer" => one(
                self.id(),
                Severity::Critical,
                format!(
                    "Port {} has a connection from {}:{}, and it should only be reachable from your computer itself",
                    e.f("local_port"),
                    e.f("remote_addr"),
                    e.f("remote_port")
                ),
                e,
            ),
            _ => Vec::new(),
        }
    }
}

/// The connection watcher's new connections, by rule (Go: connection.go). A connection this computer accepted (`direction`
/// "in", HEI-4) is said as one: which port took it from which address; a listed address is cut off with "deny from".
#[derive(Default)]
pub struct ConnectionDetector {
    /// The enrolled mesh peer at an address (Heimdall talking to the owner's other computers is expected).
    pub mesh_peer: Option<crate::event::MeshPeerFn>,
}

const ECOSYSTEM_PROCS: &[&str] = &["sarina", "heimdalld", "limbo", "limbod"];

impl Detector for ConnectionDetector {
    fn id(&self) -> &'static str {
        "connection-watch"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.kind != "new_connection" {
            return Vec::new();
        }
        let f = |k| e.f(k);
        let origin = if !f("remote_origin").is_empty() && f("remote_scope") == "public" {
            format!(" ({})", f("remote_origin"))
        } else {
            String::new()
        };
        let mut dest = format!("{}:{}{origin}", f("remote_addr"), f("remote_port"));
        // what happened, in words: "connected to ADDR:PORT", or for a connection this computer accepted (HEI-4) "accepted a
        // connection on port LOCAL from ADDR" (its source port changes with every connection and says nothing)
        let inbound = f("direction") == "in";
        let (mut did, mut cut) = (format!("connected to {dest}"), "deny out to");
        if inbound {
            dest = format!("{}{origin}", f("remote_addr"));
            (did, cut) = (format!("accepted a connection on port {} from {dest}", f("local_port")), "deny from");
        }
        let process = f("process");
        let mut sev = Severity::Info;
        let mut summary = format!("{process} {did} (new {} for it)", if inbound { "address" } else { "destination" });
        let peer = || self.mesh_peer.as_ref().and_then(|m| m(f("remote_addr"))).filter(|n| !n.is_empty());
        if !f("remote_listed").is_empty() {
            sev = Severity::Critical;
            summary = format!(
                "{process} {did}, an address on threat lists ({}) for known malware, botnets, or criminal networks. This was a real, completed connection. Find out why {process} uses this address before you do anything else. To block it: sudo ufw insert 1 {cut} {} comment 'blocked after a Heimdall alert'",
                f("remote_listed"),
                f("remote_addr")
            );
        } else if f("blocked") == "1" {
            sev = Severity::Critical;
            summary = format!(
                "Network access is turned off for the app {}, but {process} {did}. Restart the app so the rule applies",
                quote(f("app"))
            );
        } else if let Some(name) = (process == "heimdalld").then(peer).flatten() {
            summary = format!("heimdalld exchanged alerts with your other computer {name} (a mesh peer) at {dest}");
        } else if ECOSYSTEM_PROCS.contains(&process) {
            sev = Severity::Critical;
            summary = if inbound {
                format!("{process} {did}, but it should only connect within your computer")
            } else {
                format!("{process} connected to {dest}, but it should only connect within your computer")
            };
        } else if process == "ollama" {
            sev = Severity::Warning;
            summary = if inbound {
                format!("ollama {did}, but only your computer should use it")
            } else {
                format!(
                    "ollama connected to {dest}, outside your computer. That's normal for a model download, but nothing else should do it"
                )
            };
        } else if f("learning") == "1" {
            return Vec::new();
        }
        one(self.id(), sev, summary, e)
    }
}

/// An installed package with a known vulnerability (Arch's security tracker).
#[derive(Default)]
pub struct PackageVulnerabilityDetector;

impl Detector for PackageVulnerabilityDetector {
    fn id(&self) -> &'static str {
        "package-vulnerability"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.kind != "vulnerable_package" {
            return Vec::new();
        }
        let f = |k| e.f(k);
        let sev = match f("severity") {
            "Critical" => Severity::Critical,
            "High" => Severity::Warning,
            _ => Severity::Info,
        };
        let about = crate::audit::pkg::about(f("advisory"), f("cves"), f("type"), " ");
        let what = format!("{} {} has a known security flaw rated {} ({about})", f("package"), f("installed"), f("severity"));
        let todo = if f("no_fix") == "true" {
            format!("There's no fixed version yet. If you don't need it, remove it (sudo pacman -Rs {})", f("package"))
        } else {
            format!("It's fixed in {}. To update: sudo pacman -Syu (if that version isn't offered yet, try again tomorrow)", f("fixed"))
        };
        one(self.id(), sev, format!("{what}. {todo}"), e)
    }
}

/// HEI-34: a file an installed package put on this computer that ClamAV knows (root's `heimdalld pkgscan run` writes the
/// findings, `sources::files::pkgscan_line` reads them). Always critical: the file is on this computer, installed as root.
#[derive(Default)]
pub struct PackageMalwareDetector;

impl Detector for PackageMalwareDetector {
    fn id(&self) -> &'static str {
        "package-malware"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.kind != "package_malware" {
            return Vec::new();
        }
        let f = |k| e.f(k);
        one(
            self.id(),
            Severity::Critical,
            format!(
                "ClamAV detects {}, from package {} {}, as malware ({}). Don't run it. Check where the package came from (pacman -Qi {}) and remove it (sudo pacman -Rns {}), unless it's from Arch's own repositories and ClamAV is wrong",
                f("path"),
                f("package"),
                f("version"),
                f("signature"),
                f("package"),
                f("package")
            ),
            e,
        )
    }
}

/// An installed kernel with known holes a newer kernel fixes.
#[derive(Default)]
pub struct KernelVulnerabilityDetector;

impl Detector for KernelVulnerabilityDetector {
    fn id(&self) -> &'static str {
        "kernel-vulnerability"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.kind != "vulnerable_kernel" {
            return Vec::new();
        }
        let f = |k| e.f(k);
        let running = f("running") == "true";
        let exploited = !f("exploited").is_empty();
        let sev = if running && exploited {
            Severity::Critical
        } else if running || exploited {
            Severity::Warning
        } else {
            Severity::Info
        };
        let which = if running { "The kernel you're using" } else { "An installed kernel" };
        let mut s = format!(
            "{which} ({}) has {} known security flaw(s) fixed in newer kernels, {} of them rated high. The worst is {} ({}): {}.",
            f("kernel"),
            f("count"),
            f("high"),
            f("worst"),
            f("worst_score"),
            f("worst_summary")
        );
        if exploited {
            s += &format!(" Attackers are known to use {}.", f("exploited"));
        }
        if f("same_line") != "0" && !f("same_line").is_empty() {
            s += &format!(
                " {} of them are fixed in {} of the same kernel line: run sudo pacman -Syu when that version is offered, then restart into it.",
                f("same_line"),
                f("line_fix")
            );
        }
        if f("same_line") != f("count") {
            s += &format!(" The rest are only fixed in newer kernel lines (from {}). Start a newer kernel to get those fixes.", f("fixed"));
        }
        one(self.id(), sev, s, e)
    }
}

/// A setting that leaves a known hole open, with the fix; critical only for a hole known to be open (SSHole).
#[derive(Default)]
pub struct HardeningDetector;

impl Detector for HardeningDetector {
    fn id(&self) -> &'static str {
        "hardening"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.kind != "hardening_gap" {
            return Vec::new();
        }
        let sev = match e.f("level") {
            "warning" => Severity::Warning,
            "critical" => Severity::Critical,
            _ => Severity::Info,
        };
        one(self.id(), sev, format!("{}: {}. Fix: {}", e.f("now"), e.f("why"), e.f("fix")), e)
    }
}

/// Go's CrossViewDetector (HEI-50): something the system answers for when asked directly but leaves out of its own list
/// (a process missing from /proc's listing, a socket missing from /proc/net), reported by `sources::crossview` once it stayed
/// hidden over two looks. A rootkit's mark: always critical.
#[derive(Default)]
pub struct CrossViewDetector;

impl Detector for CrossViewDetector {
    fn id(&self) -> &'static str {
        "crossview"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.kind != "crossview" {
            return Vec::new();
        }
        one(self.id(), Severity::Critical, format!("{}. Your system is hiding it from the normal list, as a rootkit would", e.text), e)
    }
}

/// heimdall-wifi-check's verdicts.
#[derive(Default)]
pub struct WifiDetector;

impl Detector for WifiDetector {
    fn id(&self) -> &'static str {
        "wifi-safety"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.kind != "wifi_check" {
            return Vec::new();
        }
        let ssid = quote(e.f("ssid"));
        match e.f("verdict") {
            "unsafe" => one(self.id(), Severity::Critical, format!(
                "Wi-Fi {ssid} isn't safe: {}. Disconnect, or use a VPN for everything (such as Proton VPN), and don't sign in to anything without it", e.f("reasons")), e),
            "caution" => one(self.id(), Severity::Warning, format!("Be careful on Wi-Fi {ssid}: {}. It's a good idea to use a VPN here", e.f("reasons")), e),
            "safe" => one(self.id(), Severity::Info, format!("Wi-Fi {ssid} was checked, and no problems were found"), e),
            // other devices can see this computer there, but the protections the guard verified cover it: nothing to do
            "protected" => one(self.id(), Severity::Info, format!(
                "Wi-Fi {ssid} is protected. Other devices there can see your computer, but it doesn't announce itself, its firewall blocks their connections (it answers pings), and it uses a separate hardware address"), e),
            _ => Vec::new(),
        }
    }
}

/// Devices reaching for this computer over Wi-Fi are listed (info: Security's list, no notification; the owner's decision,
/// 2026-11-22: devices ask about others all the time), at most `INBOUND_LISTED_PER_HOUR` an hour; `SWEEP_DEVICES` different
/// ones within `SWEEP_WINDOW` look like a sweep (one device with made-up addresses, or someone scanning the network): a
/// warning, once an hour. One device trying many ports is the inbound detector's port scan (Go: inboundListedPerHour,
/// sweepDevices, sweepWindow).
pub const INBOUND_LISTED_PER_HOUR: usize = 30;
pub const SWEEP_DEVICES: usize = 6;
const SWEEP_WINDOW: i64 = 10 * 60_000_000_000;
const HOUR: i64 = 3_600_000_000_000;

/// The local-network watches: router impersonation, new listeners, new devices on a trusted network, and devices on Wi-Fi
/// reaching for this computer on every network but home (info, once per device an hour; a warning for a sweep; the hours are
/// kept in memory).
#[derive(Default)]
pub struct LanDetector {
    /// The Limbo guests' sinkhole responders running now (HEI-6), by the gateway address each listens on: the "proto/port"
    /// keys it serves (its DNS port over UDP and TCP, its TCP and UDP ports). A listener there is Limbo's own (Go: sinkholes).
    sinkholes: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    inbound_seen: std::collections::BTreeMap<String, crate::gotime::Time>,
    inbound_times: Vec<crate::gotime::Time>,
    /// when the sweep warning was given
    inbound_swept: Option<crate::gotime::Time>,
}

impl LanDetector {
    /// A device that started something aimed at this computer over Wi-Fi (heimdall-wifi-guard's quiet table logged it). The
    /// hour lies on either side of the event (the journal can hand lines over out of order) (Go: LANDetector.inbound).
    fn inbound(&mut self, e: &Event) -> Vec<Finding> {
        let src = e.f("src");
        if src.is_empty() {
            return Vec::new();
        }
        let within = |t: &crate::gotime::Time| {
            let a = e.time.sub(t);
            a > -HOUR && a < HOUR
        };
        if self.inbound_seen.get(src).is_some_and(within) {
            return Vec::new();
        }
        if e.f("router") == "true" {
            // the network's router (logged once per connection): routers that keep a list of their devices look at each one;
            // worth knowing, not a warning, and not counted against the devices of the hour
            self.inbound_seen.insert(src.to_string(), e.time);
            return one(self.id(), Severity::Info, format!(
                "The router of this Wi-Fi network ({src}) contacted your computer: {}. Routers that keep a list of their devices do this. You're only told once per connection",
                inbound_what(e.f("proto"), e.f("dst_port"), e.f("icmp_type"))), e);
        }
        self.inbound_times.retain(within);
        if self.inbound_seen.len() > 1024 {
            // forget devices reported long ago, so a flood of made-up senders cannot grow memory
            self.inbound_seen.retain(|_, t| within(t));
        }
        self.inbound_seen.insert(src.to_string(), e.time);
        let mut who = src.to_string();
        if !e.f("src_mac").is_empty() {
            who += &format!(", hardware address {}", e.f("src_mac"));
        }
        self.inbound_times.push(e.time);
        let near = self
            .inbound_times
            .iter()
            .filter(|t| {
                let a = e.time.sub(t);
                a > -SWEEP_WINDOW && a < SWEEP_WINDOW
            })
            .count();
        if near >= SWEEP_DEVICES && !self.inbound_swept.as_ref().is_some_and(within) {
            self.inbound_swept = Some(e.time);
            return one(self.id(), Severity::Warning, format!(
                "{near} devices on Wi-Fi tried to reach your computer within {} minutes (the latest: {who}). It may be one device that uses made-up addresses, or someone scanning the network. To see them, open the network's page in Settings (Devices on this network). If this isn't your network, disconnect or use a VPN",
                SWEEP_WINDOW / 60_000_000_000), e);
        }
        if self.inbound_times.len() > INBOUND_LISTED_PER_HOUR {
            return Vec::new();
        }
        let what = inbound_what(e.f("proto"), e.f("dst_port"), e.f("icmp_type"));
        let gate = if what == "a ping" {
            "Your computer answers pings (ufw does by default), and nothing else gets in that way"
        } else {
            "The firewall blocks it unless a rule allows it"
        };
        one(self.id(), Severity::Info, format!(
            "A device on Wi-Fi ({who}) tried to reach your computer: {what}. {gate}. If you don't know the device, check Settings > Wi-Fi & network"), e)
    }
}

/// What a device asked of this computer, from the protocol, port and ICMP type the kernel logged (Go: inboundWhat).
pub fn inbound_what(proto: &str, port: &str, icmp_type: &str) -> String {
    match (proto, port) {
        _ if (proto == "ICMP" && icmp_type == "8") || (proto == "ICMPv6" && icmp_type == "128") => "a ping".into(),
        ("UDP", "137") => "a NetBIOS question for your computer's name (port 137)".into(),
        ("UDP", "5353") => "a multicast DNS question to your computer directly (port 5353)".into(),
        (_, "5355") => "an LLMNR name question (port 5355)".into(),
        ("UDP", "1900") => "a UPnP question (port 1900)".into(),
        ("UDP", "161") => "an SNMP question for its details (port 161)".into(),
        ("TCP", "445" | "139") => format!("a connection to Windows file sharing (port {port})"),
        ("TCP", "22") => "a connection to SSH (port 22)".into(),
        (_, p) if !p.is_empty() => format!("a connection to port {p} ({proto})"),
        _ => format!("a packet ({proto})"),
    }
}

impl Detector for LanDetector {
    fn id(&self) -> &'static str {
        "lan-watch"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        let f = |k| e.f(k);
        let id = self.id();
        match e.kind.as_str() {
            "router_changed" => one(id, Severity::Critical, format!(
                "On {}, the router's hardware address changed from {} to {} while you were connected. Someone may be impersonating the router (ARP spoofing). Disconnect, or make sure your VPN is on",
                quote(f("ssid")), f("expected_mac"), f("new_mac")), e),
            "router_impersonated" => one(id, Severity::Critical, format!(
                "On {}, {} is using the router's hardware address {}. That's a sign of ARP spoofing. Disconnect, or make sure your VPN is on",
                quote(f("ssid")), f("other_ip"), f("expected_mac")), e),
            "rogue_router" => {
                // a second DHCP server or IPv6 router, or a trusted network's router fingerprint changing (sources::rogue):
                // "judged" by the source from how many signals changed at once; nothing is blocked
                let place = if f("ssid").is_empty() { format!("the network on {}", f("iface")) } else { quote(f("ssid")) };
                if f("judged") == "info" {
                    return one(id, Severity::Info, format!(
                        "On {place}, one thing about the router has changed since last time: {}. It may be a firmware update or a new setting. You'll get a warning if more changes at once",
                        f("what")), e);
                }
                let sev = if f("judged") == "critical" { Severity::Critical } else { Severity::Warning };
                let advice = if f("learned") == "true" {
                    "This doesn't match the router that's remembered for this network. If you didn't replace the router, disconnect or make sure your VPN is on (a new router is accepted after 3 connections)"
                } else {
                    "If this isn't your network, disconnect or make sure your VPN is on"
                };
                one(id, sev, format!(
                    "On {place}: {} (confidence {}). Another device may be posing as the router to see or change your traffic (man in the middle). Nothing was blocked. {advice}",
                    f("what"), f("confidence")), e)
            }
            // HEI-21 (lan::store::name_moves): both addresses private is listed, not notified (phones and laptops change their
            // private address and keep default names); a maker's address is where posing as another device pays
            "lan_device_changed" if f("change") == "name_shared" && local_mac(f("mac")) && local_mac(f("was_mac")) => one(id, Severity::Info, format!(
                "On {}, two devices with private hardware addresses use the name {}: {}, which had it first, and {} at {}, which is new. Phones, tablets, and laptops often keep a default name and change their private address from time to time",
                quote(f("ssid")), quote(f("was_name")), f("was_mac"), f("mac"), f("ip")), e),
            "lan_device_changed" if f("change") == "name_shared" => one(id, Severity::Warning, format!(
                "On {}, two devices use the name {}: {}, which had it first, and {} at {}, which is new. That happens when two devices keep the same default name, or when a device poses as another to get what's meant for it. If you don't know {}, check it in Settings > Wi-Fi & network > Devices",
                quote(f("ssid")), quote(f("was_name")), f("was_mac"), f("mac"), f("ip"), f("mac")), e),
            "lan_device_changed" if f("change") == "name_moved" && local_mac(f("mac")) && local_mac(f("was_mac")) => one(id, Severity::Info, format!(
                "On {}, {} now uses the private hardware address {} at {} (it was {}). Phones, tablets, and laptops change their private address from time to time, so it's most likely the same device",
                quote(f("ssid")), quote(f("was_name")), f("mac"), f("ip"), f("was_mac")), e),
            "lan_device_changed" if f("change") == "name_moved" => one(id, Severity::Warning, format!(
                "On {}, the name {} is now used by another device, {} at {}. {}, which had the name, isn't there. Either the device was replaced, or another one is posing as it while it's away. If you didn't replace it, check the devices in Settings > Wi-Fi & network > Devices",
                quote(f("ssid")), quote(f("was_name")), f("mac"), f("ip"), f("was_mac")), e),
            "lan_device_changed" => {
                // a known device's address answered by another device that also answers for its own (lan::store::takeovers)
                let was =
                    if f("was_name").is_empty() { f("was_mac").to_string() } else { format!("{} ({})", f("was_name"), f("was_mac")) };
                one(id, Severity::Critical, format!(
                    "On {}, the address {} of {was} is now answered by the hardware address {}, which also answers for {}. Someone can use this to get between the devices on a network (ARP spoofing). Nothing was blocked. Check the devices in Settings > Wi-Fi & network > Devices. If you don't know {}, restart the router and change the Wi-Fi password",
                    quote(f("ssid")), f("ip"), f("mac"), f("other_ip"), f("mac")), e)
            }
            "new_lan_device" => {
                let what = if f("name").is_empty() { "unknown name" } else { f("name") };
                let mut about = Vec::new();
                if !f("vendor").is_empty() {
                    about.push(format!("made by {}", f("vendor")));
                } else if f("private_mac") == "true" {
                    about.push("using a private address (usually a phone, tablet, or laptop)".to_string());
                }
                about.push(format!("at {}", f("ip")));
                one(id, Severity::Warning, format!(
                    "A new device joined {}: {what}, {}. If you don't know it, check it in Settings > Wi-Fi & network > Devices",
                    quote(f("ssid")), about.join(", ")), e)
            }
            "sinkhole.start" => {
                // Limbo starts a guest's sinkhole responder (Limbo docs/SINKHOLE.md): its listeners on the gateway are its own
                if e.source == "limbo" && !f("addr").is_empty() {
                    let ports = [format!("udp/{}", f("dns_port")), format!("tcp/{}", f("dns_port")), format!("tcp/{}", f("tcp_port")), format!("udp/{}", f("udp_port"))];
                    self.sinkholes.insert(f("addr").to_string(), ports.into_iter().collect());
                }
                Vec::new()
            }
            "sinkhole.stop" => {
                if e.source == "limbo" {
                    self.sinkholes.remove(f("addr"));
                }
                Vec::new()
            }
            "new_listener" if self.sinkholes.get(f("addr")).is_some_and(|p| p.contains(&format!("{}/{}", f("proto"), f("port")))) => {
                Vec::new() // a Limbo guest's sinkhole responder, during its run
            }
            "new_listener" => one(id, Severity::Warning, format!(
                "An app started accepting connections from the network on {}/{}. If your firewall is on, it blocks them unless a rule allows them. To see which app: sudo ss -tulpn | grep ':{} '",
                f("proto"), f("port"), f("port")), e),
            "wifi_inbound" => self.inbound(e),
            _ => Vec::new(),
        }
    }
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

fn limbo_target(e: &Event) -> String {
    let mut s = format!("{} to {}", or_dash(e.f("proto")), or_dash(e.f("dst")));
    if !e.f("dport").is_empty() {
        s += &format!(" port {}", e.f("dport"));
    }
    if !e.f("count").is_empty() {
        s += &format!(", {} time(s)", e.f("count"));
    }
    s
}

/// Limbo's net.anomaly and net.capped, and what a sealed guest tried through its sinkhole (sinkhole.dns, sinkhole.connect).
#[derive(Default)]
pub struct LimboNetworkDetector {
    /// Per guest, what it reached for through Limbo's sinkhole and was reported (HEI-5): each target once, at most
    /// `LIMBO_CALLS_HOME` a guest, until its sinkhole stops (Go: callsHome).
    calls_home: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
}

/// How many sinkhole targets of one guest are reported (Go: limboCallsHome).
pub const LIMBO_CALLS_HOME: usize = 8;

/// What a guest reached for through the sinkhole, from Limbo's fields (guest data: quoted, each cut to 120 characters), and a
/// key that is the same for the same target (Go: sinkholeTarget).
pub fn sinkhole_target(kind: &str, e: &Event) -> (String, String) {
    let cut = |k: &str| e.f(k).chars().take(120).collect::<String>();
    if kind == "sinkhole.dns" {
        let name = cut("name");
        return (format!("the name {} ({})", quote(&name), or_dash(&cut("type"))), format!("dns {name}"));
    }
    let mut what = format!("{} port {}", or_dash(&cut("proto")), or_dash(&cut("dport")));
    let dst = cut("dst");
    if !dst.is_empty() {
        what = format!("{}, {what}", quote(&dst));
    }
    let (sni, host) = (cut("sni"), cut("host"));
    if !sni.is_empty() {
        what += &format!(", TLS server name {}", quote(&sni));
    } else if !host.is_empty() {
        what += &format!(", HTTP host {}", quote(&host));
    }
    let key = format!("connect {what}");
    (what, key)
}

impl Detector for LimboNetworkDetector {
    fn id(&self) -> &'static str {
        "limbo-network"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.source != "limbo" {
            return Vec::new();
        }
        let g = quote(e.f("guest"));
        let id = self.id();
        match e.kind.as_str() {
            "net.anomaly" => {
                let w = limbo_target(e);
                match e.f("reason") {
                    "host_probe" => one(
                        id,
                        Severity::Critical,
                        format!("Limbo guest {g} tried to reach your computer itself ({w}). An app in a sandbox has no reason to do that"),
                        e,
                    ),
                    "lan_probe" => {
                        one(id, Severity::Critical, format!("Limbo guest {g} tried to reach your home network, the router, or another guest ({w})"), e)
                    }
                    "scan" => one(
                        id,
                        Severity::Warning,
                        format!("Limbo guest {g} tried many different addresses in a short time, and all were blocked ({w}). That looks like a scan"),
                        e,
                    ),
                    "ipv6" => one(
                        id,
                        Severity::Warning,
                        format!("Limbo guest {g} tried to send IPv6 traffic ({w}). It doesn't have IPv6, so nothing was sent"),
                        e,
                    ),
                    r => one(
                        id,
                        Severity::Warning,
                        format!("Limbo guest {g}: unusual network traffic was blocked (reason {}, {w})", quote(r)),
                        e,
                    ),
                }
            }
            "net.capped" => one(
                id,
                Severity::Info,
                format!(
                    "Limbo guest {g} reached its limit of {} recorded network events. New destinations won't be recorded anymore, but unusual ones will",
                    or_dash(e.f("limit"))
                ),
                e,
            ),
            "sinkhole.dns" | "sinkhole.connect" => {
                // a sealed guest (a sample's analysis, or a program vetted) reaching out: it calls home (HEI-5)
                let (target, key) = sinkhole_target(&e.kind, e);
                let seen = self.calls_home.entry(e.f("guest").to_string()).or_default();
                if seen.contains(&key) || seen.len() >= LIMBO_CALLS_HOME {
                    return Vec::new();
                }
                seen.insert(key);
                one(id, Severity::Warning, format!("Limbo guest {g} tried to reach {target}. The app in it (a file being analyzed, or a tool that the file took over) is trying to go online. Limbo's sinkhole answered, and nothing left your computer"), e)
            }
            "sinkhole.stop" => {
                self.calls_home.remove(e.f("guest"));
                Vec::new()
            }
            _ => Vec::new(),
        }
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        let mut out: String = s.chars().take(n).collect();
        out.push_str("...");
        out
    } else {
        s.to_owned()
    }
}

/// Limbo's exchange.held and exchange.fail. The guest's own path is untrusted and moves from "path" to "guest_path".
#[derive(Default)]
pub struct LimboExchangeDetector;

impl Detector for LimboExchangeDetector {
    fn id(&self) -> &'static str {
        "limbo-exchange"
    }
    fn inspect(&mut self, e: &Event) -> Vec<Finding> {
        if e.source != "limbo" || (e.kind != "exchange.held" && e.kind != "exchange.fail") {
            return Vec::new();
        }
        let g = quote(e.f("guest"));
        let mut ev = e.clone();
        ev.fields = e.fields.iter().map(|(k, v)| (if k == "path" { "guest_path".to_owned() } else { k.clone() }, v.clone())).collect();
        // Go copies the map in random order, so with both "path" and "guest_path" present either may win; "path" is the
        // guest's own and the one Go means, so it wins here
        if let Some(p) = e.fields.get("path") {
            ev.fields.insert("guest_path".into(), p.clone());
        }
        let path = quote(&clip(e.f("path"), 120));
        if e.kind == "exchange.held" {
            return one(
                self.id(),
                Severity::Warning,
                format!(
                    "Limbo guest {g} tried to hand out a file that ClamAV detects as malware ({path}, signature {}). Limbo held it back",
                    quote(&clip(e.f("signature"), 80))
                ),
                &ev,
            );
        }
        one(
            self.id(),
            Severity::Info,
            format!(
                "Limbo guest {g}: a file couldn't be scanned, so it stayed in the guest's outbox ({path}: {})",
                clip(e.f("reason"), 120)
            ),
            &ev,
        )
    }
}

/// Go's localMAC: the hardware address is locally administered (a private address a device made up, not its maker's).
fn local_mac(mac: &str) -> bool {
    // two hex digits, as Go's ParseUint takes them (from_str_radix would take a sign too)
    mac.get(..2)
        .filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
        .and_then(|h| u8::from_str_radix(h, 16).ok())
        .is_some_and(|b| b & 2 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn knock(src: &str, at_secs: i64) -> Event {
        let mut fields = crate::event::Fields::new();
        for (k, v) in [("src", src), ("proto", "TCP"), ("dst_port", "22"), ("iface", "wlan0"), ("inbound", "wifi")] {
            fields.insert(k.to_string(), v.to_string());
        }
        Event {
            source: "host-wifi".into(),
            time: crate::gotime::Time::from_unix(1_800_000_000 + at_secs, 0),
            kind: "wifi_inbound".into(),
            fields,
            ..Event::default()
        }
    }

    /// Go: TestWifiInboundIsListedOncePerDeviceAndHour, the sweep parts: every device listed (info), the sixth within ten
    /// minutes the hour's one warning, at most INBOUND_LISTED_PER_HOUR listed; six spread over fifteen minutes only listed.
    #[test]
    fn devices_reaching_in_are_listed_and_a_sweep_warns() {
        let mut d = LanDetector::default();
        let all: Vec<Finding> = (0..40).flat_map(|i| d.inspect(&knock(&format!("192.0.2.{}", 30 + i), i))).collect();
        assert_eq!(all.len(), INBOUND_LISTED_PER_HOUR);
        let warnings: Vec<(usize, &Finding)> = all.iter().enumerate().filter(|(_, f)| f.severity == Severity::Warning).collect();
        assert_eq!(warnings.len(), 1, "{all:?}");
        assert_eq!(warnings[0].0, SWEEP_DEVICES - 1);
        assert!(
            warnings[0].1.summary.contains("6 devices on Wi-Fi tried to reach your computer within 10 minutes")
                && warnings[0].1.summary.contains("192.0.2.35")
        );
        let next = d.inspect(&knock("192.0.2.99", 3660));
        assert!(next.len() == 1 && next[0].severity == Severity::Info, "the next hour: {next:?}");
        let mut d = LanDetector::default();
        for i in 0..SWEEP_DEVICES as i64 {
            let got = d.inspect(&knock(&format!("192.0.2.{}", 80 + i), 180 * i));
            assert!(got.len() == 1 && got[0].severity == Severity::Info, "spread out, device {i}: {got:?}");
        }
    }
}
