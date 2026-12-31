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
                        let why = if now.is_empty() { why } else { format!("what lies there is {now}: its content cannot be checked") };
                        let mut f = Finding::new(
                            id,
                            Severity::Critical,
                            format!("{named}: {} without approval ({why}); it decides how an AI agent behaves", verb(kind)),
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
                let what = format!("a new file appeared in a watched folder: {path} is {now}, so its content cannot be checked");
                one(id, Severity::Critical, what, e)
            }
            "file_modified" if !now.is_empty() => {
                let what = format!("watched file changed unexpectedly: {path} is now {now}, so its content cannot be checked any more");
                one(id, Severity::Critical, what, e)
            }
            "file_created" => {
                if let Some(v) = &self.verify {
                    let (pkg, sha, owned) = v.expected(path);
                    if owned && !sha.is_empty() && sha == e.f("new_hash") {
                        return one(id, Severity::Info, format!("a new file in a watched folder, installed by package {pkg}: {named}"), e);
                    }
                }
                one(id, Severity::Critical, format!("a new file appeared in a watched folder: {named}"), e)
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
                                format!("{named} differs from what package {pkg} shipped (not a package update)"),
                                e,
                            );
                        }
                    }
                }
                one(id, Severity::Critical, format!("watched file changed unexpectedly: {named}"), e)
            }
            "file_deleted" => one(id, Severity::Critical, format!("watched file was deleted: {path}"), e),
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
                    "maintenance window opened by {}: {} (until {}); routine alerts are softened to info, content checks are unchanged",
                    e.f("actor"),
                    quote(e.f("reason")),
                    e.f("until")
                ),
                e,
            ),
            "maintenance_closed" => one(
                self.id(),
                Severity::Info,
                format!("maintenance window closed ({}, opened by {})", quote(e.f("reason")), e.f("actor")),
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
                    "port {} is listening on {}, not loopback -- violates the ecosystem's loopback-only rule",
                    e.f("port"),
                    e.f("address")
                ),
                e,
            ),
            "non_loopback_peer" => one(
                self.id(),
                Severity::Critical,
                format!("port {} has a connection from {}:{}, not loopback", e.f("local_port"), e.f("remote_addr"), e.f("remote_port")),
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
                "{process} {did}, an address on threat lists ({}): known malware, botnet or criminal networks. \
                 This was a real, completed connection. Find out why {process} talks to it before anything else; to cut it off: sudo ufw insert 1 {cut} {} comment 'blocked after a Heimdall alert'",
                f("remote_listed"),
                f("remote_addr")
            );
        } else if f("blocked") == "1" {
            sev = Severity::Critical;
            summary =
                format!("app {} has its network switched off but {process} {did}: restart the app so the rule applies", quote(f("app")));
        } else if let Some(name) = (process == "heimdalld").then(peer).flatten() {
            summary = format!("heimdalld exchanged alerts with the enrolled mesh peer {name} at {dest}");
        } else if ECOSYSTEM_PROCS.contains(&process) {
            sev = Severity::Critical;
            summary = if inbound {
                format!("{process} (an ecosystem program) {did}, off the machine: the rule is loopback only")
            } else {
                format!("{process} (an ecosystem program) connected off the machine to {dest}: the rule is loopback only")
            };
        } else if process == "ollama" {
            sev = Severity::Warning;
            summary = if inbound {
                format!("ollama {did}, off the machine (its API is for this computer only)")
            } else {
                format!("ollama connected off the machine to {dest} (a model download does this; nothing else should)")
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
        let what = format!("{} {} has a known {} vulnerability ({about})", f("package"), f("installed"), f("severity"));
        let todo = if f("no_fix") == "true" {
            format!("there is no fixed version yet; if you do not need it, removing it closes the hole (sudo pacman -Rs {})", f("package"))
        } else {
            format!(
                "it is fixed in {}: update with sudo pacman -Syu (if that version is not offered yet, the repositories have not caught up; check again tomorrow)",
                f("fixed")
            )
        };
        one(self.id(), sev, format!("{what}: {todo}"), e)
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
                "{}, installed by package {} {}, is known to ClamAV as {}: do not run it; see where the package came from (pacman -Qi {}) and remove it (sudo pacman -Rns {}), unless ClamAV is wrong about a package of Arch's own repositories",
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
        let which = if running { "the running kernel" } else { "an installed kernel" };
        let mut s = format!(
            "{which} ({}) has {} known hole(s) that newer kernels fix, {} scored high; worst {} ({}): {}.",
            f("kernel"),
            f("count"),
            f("high"),
            f("worst"),
            f("worst_score"),
            f("worst_summary")
        );
        if exploited {
            s += &format!(" Known to be exploited: {}.", f("exploited"));
        }
        if f("same_line") != "0" && !f("same_line").is_empty() {
            s += &format!(
                " {} of them are fixed in {} on its own line: sudo pacman -Syu when that version is offered, then restart into it.",
                f("same_line"),
                f("line_fix")
            );
        }
        if f("same_line") != f("count") {
            s += &format!(" The rest are fixed only in newer kernel lines (from {}): booting the newer kernel closes them.", f("fixed"));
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
        one(
            self.id(),
            Severity::Critical,
            format!(
                "{}: the system answers for it when asked directly but leaves it out of its own list, which is how a rootkit hides what it runs",
                e.text
            ),
            e,
        )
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
                "Wi-Fi {ssid} is not safe: {}. Disconnect, or use a VPN for everything (Proton VPN) and do not sign in to anything without it", e.f("reasons")), e),
            "caution" => one(self.id(), Severity::Warning, format!("Wi-Fi {ssid} needs care: {}. A VPN is a good idea here", e.f("reasons")), e),
            "safe" => one(self.id(), Severity::Info, format!("Wi-Fi {ssid} checked: nothing wrong found"), e),
            // other devices can see this computer there, but the protections the guard verified cover it: nothing to do
            "protected" => one(self.id(), Severity::Info, format!(
                "Wi-Fi {ssid} is protected: other devices there can see this computer, but it does not announce itself, its firewall turns their connections away (it answers pings) and it uses its own hardware address"), e),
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
                "the router of this Wi-Fi network ({src}) reached for this computer: {}. Routers that keep a list of their devices do this; it is noted once per connection",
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
                "{near} devices on Wi-Fi tried to reach this computer within {} minutes (the latest: {who}): many at once can be one device sweeping the network with made-up addresses, or someone scanning it. They are listed on the network's page in Settings (Devices on this network); on a network you do not control, disconnect or use a VPN",
                SWEEP_WINDOW / 60_000_000_000), e);
        }
        if self.inbound_times.len() > INBOUND_LISTED_PER_HOUR {
            return Vec::new();
        }
        let what = inbound_what(e.f("proto"), e.f("dst_port"), e.f("icmp_type"));
        let gate = if what == "a ping" {
            "This computer answers pings (ufw does by default), and nothing else gets in that way"
        } else {
            "The firewall drops it unless a rule allows it"
        };
        one(self.id(), Severity::Info, format!(
            "a device on Wi-Fi ({who}) tried to reach this computer: {what}. {gate}; if you do not know the device, see Settings > Wi-Fi & Network"), e)
    }
}

/// What a device asked of this computer, from the protocol, port and ICMP type the kernel logged (Go: inboundWhat).
pub fn inbound_what(proto: &str, port: &str, icmp_type: &str) -> String {
    match (proto, port) {
        _ if (proto == "ICMP" && icmp_type == "8") || (proto == "ICMPv6" && icmp_type == "128") => "a ping".into(),
        ("UDP", "137") => "a NetBIOS question for this computer's name (port 137)".into(),
        ("UDP", "5353") => "a multicast DNS question asked of this computer directly (port 5353)".into(),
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
                "on {} the router's hardware address changed from {} to {} while you were connected: someone may be impersonating the router (ARP spoofing). Disconnect, or make sure the VPN is on",
                quote(f("ssid")), f("expected_mac"), f("new_mac")), e),
            "router_impersonated" => one(id, Severity::Critical, format!(
                "on {}, {} answers with the router's hardware address {}: a sign of ARP spoofing. Disconnect, or make sure the VPN is on",
                quote(f("ssid")), f("other_ip"), f("expected_mac")), e),
            "rogue_router" => {
                // a second DHCP server or IPv6 router, or a trusted network's router fingerprint changing (sources::rogue):
                // "judged" by the source from how many signals changed at once; nothing is blocked
                let place = if f("ssid").is_empty() { format!("the network on {}", f("iface")) } else { quote(f("ssid")) };
                if f("judged") == "info" {
                    return one(id, Severity::Info, format!(
                        "on {place}, one thing about the router changed since last time: {}. Maybe a firmware update or a new setting; Heimdall warns if more changes at once",
                        f("what")), e);
                }
                let sev = if f("judged") == "critical" { Severity::Critical } else { Severity::Warning };
                let advice = if f("learned") == "true" {
                    "This contradicts the router remembered for this network: if you did not replace the router, disconnect or make sure the VPN is on (a new router is taken as this network's own after 3 connections)"
                } else {
                    "If you do not control this network, disconnect or make sure the VPN is on"
                };
                one(id, sev, format!(
                    "on {place}, {} (confidence {}): another device may be posing as the router to see or change your traffic (man in the middle). Nothing was blocked. {advice}",
                    f("what"), f("confidence")), e)
            }
            // HEI-21 (lan::store::name_moves): both addresses private is listed, not notified (phones and laptops change their
            // private address and keep default names); a maker's address is where posing as another device pays
            "lan_device_changed" if f("change") == "name_shared" && local_mac(f("mac")) && local_mac(f("was_mac")) => one(id, Severity::Info, format!(
                "on {}, two devices with private hardware addresses answer to the name {}: {}, known by it, and {} at {}, new to it. Phones, tablets and laptops often keep one default name and change their private address from time to time",
                quote(f("ssid")), quote(f("was_name")), f("was_mac"), f("mac"), f("ip")), e),
            "lan_device_changed" if f("change") == "name_shared" => one(id, Severity::Warning, format!(
                "on {}, two devices answer to the name {}: {}, known by it, and {} at {}, new to it. Two devices left with the same default name do this; so does a device posing as another to receive what is meant for it. If you do not know {}, look at it in Settings > Wi-Fi & Network > Devices",
                quote(f("ssid")), quote(f("was_name")), f("was_mac"), f("mac"), f("ip"), f("mac")), e),
            "lan_device_changed" if f("change") == "name_moved" && local_mac(f("mac")) && local_mac(f("was_mac")) => one(id, Severity::Info, format!(
                "on {}, {} now answers from the private hardware address {} at {} (it had {}): phones, tablets and laptops change their private address from time to time, so this is most likely the same device",
                quote(f("ssid")), quote(f("was_name")), f("mac"), f("ip"), f("was_mac")), e),
            "lan_device_changed" if f("change") == "name_moved" => one(id, Severity::Warning, format!(
                "on {}, the name {} is now announced by another device, {} at {}, and {}, which had it, is not seen: the device was replaced, or another one is posing as it while it is away. If you did not replace it, look at the devices in Settings > Wi-Fi & Network > Devices",
                quote(f("ssid")), quote(f("was_name")), f("mac"), f("ip"), f("was_mac")), e),
            "lan_device_changed" => {
                // a known device's address answered by another device that also answers for its own (lan::store::takeovers)
                let was =
                    if f("was_name").is_empty() { f("was_mac").to_string() } else { format!("{} ({})", f("was_name"), f("was_mac")) };
                one(id, Severity::Critical, format!(
                    "on {}, the address {} of {was} is now answered by hardware address {}, which also answers for {}: one device answering for another is how someone gets between the devices of a network (ARP spoofing). Nothing was blocked. Look at the devices in Settings > Wi-Fi & Network > Devices; if you do not know {}, restart the router and change the Wi-Fi password",
                    quote(f("ssid")), f("ip"), f("mac"), f("other_ip"), f("mac")), e)
            }
            "new_lan_device" => {
                let what = if f("name").is_empty() { "a device" } else { f("name") };
                let mut about = Vec::new();
                if !f("vendor").is_empty() {
                    about.push(format!("made by {}", f("vendor")));
                } else if f("private_mac") == "true" {
                    about.push("using a private address (usually a phone, tablet or laptop)".to_string());
                }
                about.push(format!("at {}", f("ip")));
                one(id, Severity::Warning, format!(
                    "a new device joined {}: {what}, {}. If you do not know it, look at it in Settings > Wi-Fi & Network > Devices",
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
                "a program started listening for connections from the network on {}/{}. The firewall blocks it unless a rule allows it; to see which program: sudo ss -tulpn | grep ':{} '",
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
                        format!("guest {g} reached for this computer itself ({w}): a sandboxed program probing its host"),
                        e,
                    ),
                    "lan_probe" => {
                        one(id, Severity::Critical, format!("guest {g} reached for the home network, the router or another guest ({w})"), e)
                    }
                    "scan" => one(
                        id,
                        Severity::Warning,
                        format!("guest {g} was refused many different destinations in a short time ({w}): it looks like a scan"),
                        e,
                    ),
                    "ipv6" => one(
                        id,
                        Severity::Warning,
                        format!("guest {g} tried to send IPv6 off its own link ({w}); it has no IPv6, so this was dropped"),
                        e,
                    ),
                    r => one(
                        id,
                        Severity::Warning,
                        format!("guest {g}: Limbo reported unusual network refusals (reason {}, {w})", quote(r)),
                        e,
                    ),
                }
            }
            "net.capped" => one(
                id,
                Severity::Info,
                format!(
                    "guest {g} used its budget of {} network events; Limbo records no more new destinations for it (anomalies still are)",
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
                one(id, Severity::Warning, format!("guest {g} reached for {target} through Limbo's sinkhole: the program in it (a sample, or a tool a crafted file took over) calls out. The sinkhole answered; nothing left this computer"), e)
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
                "guest {g} tried to hand out a file ClamAV knows as malware ({path}, signature {}); Limbo held it and did not hand it out",
                quote(&clip(e.f("signature"), 80))),
                &ev,
            );
        }
        one(
            self.id(),
            Severity::Info,
            format!("guest {g}: a file could not be scanned, so it stayed in the guest's outbox ({path}: {})", clip(e.f("reason"), 120)),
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
            warnings[0].1.summary.contains("6 devices on Wi-Fi tried to reach this computer within 10 minutes")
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
