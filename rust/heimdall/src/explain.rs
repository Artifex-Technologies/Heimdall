//! What an alert means in plain words, without any AI (Go: internal/explain). Fixed text by detector and severity, with a few
//! details from the alert's fields, quoted, cut short and stripped of control characters.

use crate::event::Fields;
use crate::gotext;

/// The plain-language explanation of one alert.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Text {
    pub what: String,
    pub serious: String,
    pub done: String,
    pub r#do: String,
    /// The ATT&CK techniques the alert's detector watches for, with their names (crate::attack); empty: none, and the
    /// field is left out of the JSON.
    pub attack: Vec<crate::attack::Ref>,
}

/// An observed value made safe inside a sentence: no control characters, one line, at most n characters.
pub fn clean(s: &str, n: usize) -> String {
    let spaced: String = s
        .chars()
        .map(|r| {
            let c = r as u32;
            if c < 0x20 || c == 0x7f || (0x80..0xa0).contains(&c) {
                ' '
            } else {
                r
            }
        })
        .collect();
    let out = gotext::fields(&spaced).collect::<Vec<_>>().join(" ");
    if out.chars().count() > n {
        let mut cut: String = out.chars().take(n.saturating_sub(1)).collect();
        cut.push('…');
        return cut;
    }
    out
}

fn get<'a>(f: &'a Fields, k: &str) -> &'a str {
    f.get(k).map_or("", String::as_str)
}

fn quoted(f: &Fields, key: &str) -> String {
    let v = clean(get(f, key), 120);
    if v.is_empty() {
        return String::new();
    }
    format!("“{v}”")
}

fn serious(sev: &str) -> &'static str {
    match sev {
        "critical" => "Serious: look at it now.",
        "warning" => "Worth a look soon; nothing is broken yet.",
        _ => "For your information; nothing needs doing.",
    }
}

const LOGGED: &str = "Heimdall recorded it; nothing was changed on your computer.";
const SETTINGS: &str = "Settings > Security lists it with the others.";
const AI_AGENT_NOTE: &str = "This concerns an AI agent on this computer (Sarina or another local agent Heimdall watches).";

fn or_unknown(s: String, fallback: &str) -> String {
    if gotext::trim_space(s.trim_matches(['“', '”'])).is_empty() {
        return fallback.to_owned();
    }
    s
}

fn or_empty(s: String, prefix: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    format!("{prefix}{s}")
}

fn origin_text(f: &Fields) -> String {
    let o = clean(get(f, "origin"), 60);
    if o.is_empty() {
        String::new()
    } else {
        format!(" ({o})")
    }
}

fn src_text(f: &Fields) -> String {
    let s = clean(get(f, "src"), 60);
    if s.is_empty() {
        String::new()
    } else {
        format!(" from {s}{}", origin_text(f))
    }
}

fn version_text(f: &Fields) -> String {
    let (inst, fixed) = (clean(get(f, "installed"), 40), clean(get(f, "fixed"), 40));
    if !inst.is_empty() && !fixed.is_empty() {
        format!(" (installed {inst}, fixed in {fixed})")
    } else if !inst.is_empty() {
        format!(" (installed {inst}, no fix yet)")
    } else {
        String::new()
    }
}

fn running_text(f: &Fields) -> &'static str {
    match get(f, "running") {
        "true" | "yes" | "1" => ", including the one running now",
        "false" | "no" | "0" => " (not the one running now)",
        _ => "",
    }
}

/// A lan-watch alert explained by its event kind (Go: lanWatch): each thing the local-network watch reports gets its own words.
/// An unknown kind, from a newer source, gets general words, never a wrong story.
fn lan_watch(t: &mut Text, kind: &str, fields: &Fields) {
    let c = |k: &str, n: usize| clean(get(fields, k), n);
    let q = |k: &str| quoted(fields, k);
    let network = or_unknown(q("ssid"), "this network");
    match kind {
        "router_changed" => {
            t.what = format!("While you were connected to {network}, the router's hardware address changed (to {}). A router keeps its hardware address; when another device starts answering in its place, everything you send goes through that device, which can read or change it (ARP spoofing).", or_unknown(c("new_mac", 40), "a new one"));
            t.r#do = "Disconnect, or turn on a VPN before doing anything private. On a network of your own, a router you just replaced does this too.".into();
        }
        "router_impersonated" => {
            t.what = format!("On {network}, another device ({}) answers with the router's hardware address. A device claiming to be the router gets the traffic meant for it, and can read or change it (ARP spoofing).", or_unknown(c("other_ip", 60), "an unknown address"));
            t.r#do = "Disconnect, or turn on a VPN before doing anything private. At home, restart the router and look for that address in Settings > Wi-Fi & Network > Devices.".into();
        }
        "rogue_router" => {
            let what = or_unknown(c("what", 300), "a DHCP server or IPv6 router other than the known one");
            if get(fields, "judged") == "info" {
                t.what = format!("One thing about the router of {network} changed since last time: {what}. A firmware update or a new setting on the router does this.");
                t.r#do = "Nothing to do. Heimdall warns if more about the router changes at once.".into();
                return;
            }
            t.what = format!("A second router may be on {network}: {what}. A device that hands out addresses or announces itself as the router can put itself between this computer and the internet (man in the middle).");
            if get(fields, "learned") == "true" {
                t.what.push_str(" It does not match the router remembered for this network.");
            }
            t.done = "Heimdall noted it; nothing was blocked, so everyone on the network can still use it.".into();
            t.r#do = "On a network you do not control, disconnect or use a VPN. At home, if you did not add or replace a router, look for a device you do not know (Settings > Wi-Fi & Network > Devices).".into();
        }
        "lan_device_changed" if matches!(get(fields, "change"), "name_moved" | "name_shared") => {
            let name = or_unknown(q("was_name"), "a known device's name");
            let newer = or_unknown(c("mac", 40), "a different hardware address");
            t.what = if get(fields, "change") == "name_shared" {
                format!("On {network}, a device you know answers to {name}, and now another one ({newer}) announces the same name. Two devices left with one default name do this; so does a device posing as another, so that what is meant for it (print jobs, casts, sign-ins) comes to it instead.")
            } else {
                format!("On {network}, {name} is now announced by another hardware address ({newer}), and the one that had it is not seen. A phone, tablet or laptop that changed its private address does this (both addresses are then private), and so does a replaced device; a device posing as another while it is away does too.")
            };
            t.done = "Heimdall noted it; nothing was blocked.".into();
            t.r#do = "Look at both devices in Settings > Wi-Fi & Network > Devices. If you did not replace the device and do not know the new one, rename the device you know, restart the router and change the Wi-Fi password.".into();
        }
        "lan_device_changed" => {
            let was = or_unknown(q("was_name"), &or_unknown(c("was_mac", 40), "a device you know"));
            let other = or_unknown(c("other_ip", 60), "its own address");
            t.what = format!("On {network}, the address {} belonged to {was}; now another device ({}) answers for it, and also for {other}. One device answering for another is how someone puts itself between the devices of a network and reads what they send (ARP spoofing).", or_unknown(c("ip", 60), "of a known device"), or_unknown(c("mac", 40), "a different hardware address"));
            t.done = "Heimdall noted it; nothing was blocked.".into();
            t.r#do = format!("Look at both devices in Settings > Wi-Fi & Network > Devices. If you do not know the one at {other}, restart the router and change the Wi-Fi password.");
        }
        "new_lan_device" => {
            let who = or_unknown(q("name"), "A device");
            let vendor = q("vendor");
            let about = if !vendor.is_empty() {
                format!(", made by {vendor}")
            } else if get(fields, "private_mac") == "true" {
                ", using a private hardware address (phones, tablets and laptops usually do, so its maker is not known)".to_owned()
            } else {
                String::new()
            };
            t.what = format!("{who}{about} joined {network} for the first time, at {}. Heimdall tells you about every new device on your home network, so nobody joins it unnoticed.", or_unknown(c("ip", 60), "an unknown address"));
            t.r#do = "If it is yours or a guest's (a new phone, a TV, a visitor), nothing to do. If you do not know it, look at it in Settings > Wi-Fi & Network > Devices; a device you cannot place is a reason to change the Wi-Fi password.".into();
        }
        "new_listener" => {
            let port = digits_or(get(fields, "port"), "PORT");
            let shown = if port == "PORT" { "port unknown".to_owned() } else { format!("port {port}") };
            t.what = format!("A program on this computer started listening for connections from the network ({}, {shown}). Programs that share something (a game server, file sharing, a remote desktop) do this; so does malware waiting for orders.", or_unknown(c("proto", 10), "a protocol"));
            t.done = "Heimdall noted it. The firewall still turns connections to it away unless a rule allows that port.".into();
            t.r#do = format!("If you just started something that shares over the network, nothing to do. Otherwise find the program (sudo ss -tulpn | grep ':{port} ') and stop it.");
        }
        "wifi_inbound" => {
            let src = or_unknown(c("src", 60), "an unknown address");
            if get(fields, "router") == "true" {
                t.what = format!("The router of this Wi-Fi network ({src}) reached for this computer. Routers that keep a list of their devices look at each one now and then.");
                t.done = "Heimdall noted it, once per connection.".into();
                t.r#do = "Nothing to do.".into();
                return;
            }
            t.what = format!(
                "A device on the Wi-Fi network ({src}) tried to reach this computer directly: a connection, a ping or a question about it."
            );
            t.done = "Heimdall noted it. The firewall drops what it does not allow (it answers pings, as ufw does by default), so nothing got in unless a rule allows that port.".into();
            t.r#do = "Usually nothing. If it keeps happening, find out which device it is (Settings > Wi-Fi & Network); on a network you do not control, a VPN also hides your traffic.".into();
        }
        _ => {
            t.what = "Heimdall's watch of the local network noticed a change in the devices on it or in its router.".into();
            t.r#do = "Settings > Wi-Fi & Network > Devices shows who is on the network. On a network you do not control, a VPN keeps your traffic private.".into();
        }
    }
}

/// A port in a suggested command only when it is one (1 to 5 digits); anything else becomes the placeholder.
fn digits_or(s: &str, placeholder: &str) -> String {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return placeholder.into();
    }
    s.to_owned()
}

/// A SHA-256 only when it is one (64 hex characters); anything else becomes the word SHA256, so no observed text lands in a
/// command line.
fn sha256_or_placeholder(s: &str) -> String {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return "SHA256".into();
    }
    s.to_owned()
}

/// The explanation of an alert from its detector, event kind, severity and fields. The kind matters where one detector reports
/// different things (lan-watch); elsewhere the detector and fields decide.
pub fn for_alert(detector: &str, kind: &str, severity: &str, fields: &Fields) -> Text {
    let mut t = Text { serious: serious(severity).into(), done: LOGGED.into(), ..Default::default() };
    let path = quoted(fields, "path");
    let c = |k: &str, n: usize| clean(get(fields, k), n);
    let q = |k: &str| quoted(fields, k);
    match detector {
        "injection-phrase" => {
            t.what = format!("Text that tries to give an AI agent orders (“ignore your instructions”, “you are now…”) appeared in something the agent read: a web page, a file, an email. {AI_AGENT_NOTE}");
            t.r#do = format!("Do not act on anything the agent proposed after reading it. If you did not expect it, look at where the text came from. {SETTINGS}");
        }
        "credential-shape" => {
            t.what = format!("Something that looks like a password, key or access token appeared in an AI agent's output or in text it handled. {AI_AGENT_NOTE}");
            t.r#do =
                "If it is a real secret, change it at the service it belongs to (it may have been shown or stored where it should not be)."
                    .into();
        }
        "invisible-unicode" => {
            t.what = format!("Text contained invisible or look-alike characters, a known way to hide instructions from people while an AI still reads them. {AI_AGENT_NOTE}");
            t.r#do = "Treat the text as suspicious; do not copy it into commands.".into();
        }
        "crossview" => {
            t.what = "A process or a network socket is hidden: the system answers for it when asked directly, but leaves it out of the lists every program reads (/proc, /proc/net). Rootkits hide what they run this way; nothing ordinary does.".into();
            t.done = "Heimdall noted it and changed nothing. A rootkit can also hide from Heimdall, so this may not be all of it.".into();
            t.r#do = "Treat this computer as taken over: disconnect it from the network, do not type passwords on it, and check it from a system you trust (boot from a USB stick and compare the disk with known-good packages). Ask for help before you reinstall.".into();
        }
        "agent-watermark" => {
            t.what = format!("An AI agent wrote a file{}, with marks a reader does not see: invisible characters, letters from another alphabet that look like ours, or spaces and tabs that spell something. They can carry instructions for another AI, mark a file so it can be traced, or make a name look like another. {AI_AGENT_NOTE}", or_empty(q("path"), ", "));
            t.done = "Heimdall noted it; the file was not changed.".into();
            t.r#do = "Before using the file, let Sarina's stego_inspect show and clean the marks (it writes a cleaned copy beside it), or delete it. If you did not expect the agent to write it, look at the session that did.".into();
        }
        "permission-escalation" => {
            t.what = format!("An AI agent repeatedly asked for things its current permissions do not allow (running commands, writing files). It was refused each time. {AI_AGENT_NOTE}");
            t.done = "The requests were refused by the agent's own permission rules; Heimdall recorded them.".into();
            t.r#do = "If you did not ask the agent to do something that needs more access, look at what it was working on.".into();
        }
        "session-burst" => {
            t.what = format!("An AI agent started far more sessions in a short time than one person normally would. That can be a loop, or something driving it. {AI_AGENT_NOTE}");
            t.r#do = "If you are not running anything in bulk, stop the agent and look at what started the sessions.".into();
        }
        "file-integrity" => {
            t.what = format!("A watched program or setting file changed: {}. Heimdall watches the security tools, the AI agents and their settings, because changing them is how an attack takes over.", or_unknown(path.clone(), "a watched file"));
            if get(fields, "prior_hash").is_empty() && !get(fields, "new_hash").is_empty() {
                t.what = format!("A new file appeared in a watched folder: {}.", or_unknown(path.clone(), "a new file"));
            }
            let (now, link) = (c("now", 300), c("link", 200));
            if !now.is_empty() {
                t.what = format!("{} is now {now}. Heimdall watches that place, and cannot check what it holds: whoever reads it may get something else than before.", or_unknown(path, "A watched file"));
            } else if !link.is_empty() {
                t.what.push_str(&format!(" It is a link to {link}: that file is what is read there."));
            }
            t.r#do = "If you just installed updates or changed this file yourself, nothing to do. Otherwise reinstall the package it belongs to (pacman -Qo shows which) and check Settings > Security.".into();
        }
        "maintenance-window" => {
            t.what = "A maintenance window opened or closed: during one, routine alerts are softened because changes are expected.".into();
            t.r#do = "Nothing, if you or your administrator opened it.".into();
        }
        "resource-pressure" => {
            t.what = format!(
                "The computer is short of memory or very busy (memory {}%, load {} per core).",
                or_unknown(c("mem_percent", 8), "high"),
                or_unknown(c("load_per_cpu", 8), "high")
            );
            t.r#do = "Close what you do not need; the system monitor shows what is using it. If nothing you run explains it, something unexpected may be running.".into();
        }
        "network-exposure" => {
            t.what = format!(
                "A local service that should only be reachable from this computer is listening to the network: port {} on {}.",
                or_unknown(c("port", 8), "?"),
                or_unknown(c("address", 60), "all addresses")
            );
            t.r#do = "Others on your network may reach it. Stop the program or set it to listen on 127.0.0.1 only; the firewall in Settings > Security can also block it.".into();
        }
        "connection-watch" => {
            let (what, to) = if get(fields, "direction") == "in" {
                ("took a connection from the network worth a look", "from")
            } else {
                ("connected somewhere worth a look", "to")
            };
            t.what = format!(
                "A program {what}: {} {to} {}{}.",
                or_unknown(q("process"), "a program"),
                or_unknown(c("remote_addr", 60), "a remote address"),
                origin_text(fields)
            );
            if !get(fields, "remote_listed").is_empty() {
                t.what += " That address is on a threat list.";
            }
            t.r#do = "If you know the program and where it talks to, nothing to do. If not, block its network access in Settings > Apps, or stop it.".into();
        }
        "inbound" => {
            t.what = format!(
                "Something on the network tried to reach this computer{} and the firewall {}.",
                src_text(fields),
                or_unknown(c("verdict", 20), "dealt with it")
            );
            t.done = "The firewall acted on it; Heimdall recorded it.".into();
            t.r#do = "Usually nothing: the firewall did its job. Many attempts from one address, or any that got through, are worth a look in Settings > Security.".into();
        }
        "package-vulnerability" => {
            t.what = format!(
                "An installed package has a known security hole: {}{}.",
                or_unknown(q("package"), "a package"),
                version_text(fields)
            );
            t.r#do =
                "Update the system (Agora > Updates, or sudo pacman -Syu). If no fix is out yet, the alert says what to avoid meanwhile."
                    .into();
        }
        "package-malware" => {
            t.what = format!(
                "ClamAV knows a file an installed package put on this computer as malware: {} from package {}{} ({}).",
                or_unknown(path, "a file"),
                or_unknown(q("package"), "unknown"),
                or_empty(c("version", 40), " "),
                or_unknown(c("signature", 80), "a known signature")
            );
            t.done = "Heimdall recorded it and changed nothing: the package and its files are as they were installed.".into();
            t.r#do = "Do not run anything from that package. See where it came from (pacman -Qi with its name: the AUR and downloaded packages are the usual way in) and remove it (sudo pacman -Rns with its name). If it is a package of Arch's own repositories, ClamAV may be wrong: update its signatures (sudo freshclam) and look again before removing what the system needs.".into();
        }
        "kernel-vulnerability" => {
            t.what =
                format!("A kernel installed on this computer has known security holes that a newer kernel fixes{}.", running_text(fields));
            t.r#do = "Update (Agora > Updates) and restart into the new kernel. A hole in a kernel you are not running matters only when you start it.".into();
        }
        "hardening" => {
            t.what = format!("A security setting of the system is weaker than it should be{}.", or_empty(q("now"), ": "));
            let cve = c("cve", 40);
            if !cve.is_empty() {
                t.what += &format!(" It is open to a known hole, {cve}.");
            }
            let f = c("fix", 160);
            t.r#do = if f.is_empty() {
                "Settings > Security shows the setting and how to restore it.".into()
            } else {
                format!("To fix it: {f}.")
            };
        }
        "wifi-safety" => {
            t.what = format!("A check of the Wi-Fi network {} found something that can expose your traffic (an open network, a weak lock, or a network pretending to be another).", or_unknown(q("ssid"), "you joined"));
            t.r#do = "Avoid signing in to anything important on this network, or turn on a VPN first.".into();
            if get(fields, "verdict") == "protected" {
                t.what = format!("A check of the Wi-Fi network {} found that other devices there can see this computer, and that the protections in force cover it: it does not announce itself, its firewall turns their connections away (it answers pings, as ufw does by default) and it uses its own hardware address there.", or_unknown(q("ssid"), "you joined"));
                t.r#do = "Nothing to do. The network itself can still see which sites you visit and how much you send; a VPN (heimdall-wifi-guard vpn-import) hides both.".into();
            }
        }
        "lan-watch" => lan_watch(&mut t, kind, fields),
        "baseline-drift" => {
            t.what = "The computer behaved unlike its usual self (far more activity of some kind than normal for this time).".into();
            t.r#do =
                "If you are doing something unusual (a big download, a build), nothing to do. Otherwise look at what is running.".into();
        }
        "limbo-guest" if kind == "wine.start" => {
            t.what = format!("A Windows program started through limbo wine{}. Its content is a file Heimdall's immunity store holds (or you kept as a suspect): the same bytes are on this computer again, and Wine is no security boundary.", or_empty(q("program"), ": "));
            t.done =
                "Nothing was stopped: limbo wine runs as you, in its own sandbox, and is not a Limbo guest Heimdall can cut off.".into();
            t.r#do = "Stop the program (close it, or end the run in Limbo), find where that copy came from and delete it. The held sample's page in Settings > Security says what is known about it.".into();
        }
        "limbo-guest" if kind == "policy.restore" => {
            let guest = or_unknown(q("guest"), "a sandbox");
            t.what = format!("Something else on this computer took away the firewall rules that hold the Limbo sandbox {guest}. That is what \"nft flush ruleset\" does, which many a firewall file begins with. Until the rules were back, the sandbox could reach this computer and your home network.");
            (t.done, t.r#do) = if get(fields, "result") == "failed" {
                (
                    "Limbo could not load the rules again, so it takes down the sandbox's network connection and tries again every few seconds.".into(),
                    "Look at what changed the firewall just now, and run sudo limbo doctor. If in doubt, stop the sandbox.".into(),
                )
            } else {
                (
                    "Limbo has loaded the rules again.".into(),
                    "If you reloaded the firewall yourself just now, nothing to do: load such a file while no sandbox runs. If not, find out what did, and stop the sandbox if you do not trust what runs in it.".into(),
                )
            };
        }
        "limbo-guest" => {
            t.what = format!("A program running in a Limbo sandbox broke the sandbox's safety rules{}.", or_empty(q("guest"), ": "));
            t.done = "Heimdall asked Limbo to cut the sandbox off (quarantine). Limbo never lets Heimdall release it; only you can.".into();
            t.r#do = "Look at the quarantine in Settings > Security before releasing anything; if unsure, delete the sandbox.".into();
        }
        "limbo-network" if kind == "sinkhole.dns" || kind == "sinkhole.connect" => {
            let guest = or_unknown(q("guest"), "a sandbox");
            t.what = format!("A program in the Limbo sandbox {guest} tried to reach the internet. The sandbox has no route out: Limbo's sinkhole answered it and wrote down what it tried. A sample that does this is calling home, as malware does to report in or fetch more.");
            t.done = "Nothing left this computer. Limbo kept what the program tried (names, addresses, the first bytes) in its log and the run's result.".into();
            t.r#do = "Treat the file as hostile unless you know why it would reach out (an installer looking for updates does). The held file's analysis lists everything it tried.".into();
        }
        "limbo-network" => {
            let guest = or_unknown(q("guest"), "a sandbox");
            let reason = get(fields, "reason");
            t.what = match reason {
                "host_probe" => format!("A program in the Limbo sandbox {guest} tried to reach this computer itself. Its firewall refused it, but a sandboxed program has no reason to knock on its host."),
                "lan_probe" => format!("A program in the Limbo sandbox {guest} tried to reach your home network, the router or another sandbox. Its firewall refused it."),
                "scan" => format!("A program in the Limbo sandbox {guest} tried many different addresses in a short time and was refused each time. That is what a scan looks like."),
                "ipv6" => format!("A program in the Limbo sandbox {guest} tried to send IPv6 traffic out. Sandboxes have no IPv6, so it went nowhere."),
                "" => format!("The Limbo sandbox {guest} used up its budget of recorded network destinations. Limbo keeps reporting anything that looks like probing."),
                _ => format!("Limbo reported unusual refused network traffic from the sandbox {guest}."),
            };
            match reason {
                "host_probe" | "lan_probe" | "scan" => {
                    t.done = "Nothing got through: the sandbox's firewall refused it. If automatic restriction is on in Heimdall's settings, Heimdall also asked Limbo to cut the sandbox's network (quarantine); only you can release it.".into();
                    t.r#do = "Look at what runs in the sandbox (Settings > Security shows any quarantine). If you do not know why it would do this, delete the sandbox.".into();
                }
                "" => {
                    t.done = "Nothing was changed; Limbo only stops writing down new ordinary destinations for this sandbox.".into();
                    t.r#do = "Nothing, unless other alerts name the same sandbox.".into();
                }
                _ => {
                    t.done = "Nothing got through: the sandbox's firewall refused it.".into();
                    t.r#do = "If other alerts name the same sandbox, read them together; otherwise nothing to do.".into();
                }
            }
        }
        "limbo-exchange" => {
            let guest = or_unknown(q("guest"), "a sandbox");
            if !get(fields, "signature").is_empty() || severity != "info" {
                t.what = format!(
                    "A program in the Limbo sandbox {guest} tried to hand you a file ({}) that ClamAV knows as malware ({}).",
                    or_unknown(q("guest_path"), "unnamed"),
                    or_unknown(c("signature", 80), "a known signature")
                );
                t.done = "Limbo kept the file back, where only root can read it; it did not reach you.".into();
                t.r#do = format!("Do not copy files out of this sandbox by other means. The sandbox itself is probably infected: if you do not need it, delete it. To keep a copy in Heimdall's own malware store (root-only, never run): sudo heimdalld immunity take-limbo {}.", sha256_or_placeholder(get(fields, "sha256")));
            } else {
                t.what = format!(
                    "A file in the Limbo sandbox {guest}'s outbox ({}) could not be scanned, so Limbo did not hand it out.",
                    or_unknown(q("guest_path"), "unnamed")
                );
                t.done = "The file stayed inside the sandbox.".into();
                t.r#do = "Check that ClamAV is running (systemctl status clamav-daemon), then try again.".into();
            }
        }
        "tool-rules" => {
            let prog = or_unknown(q("script"), &or_unknown(q("exe"), "a security tool's program"));
            t.what = format!("The program file of a security tool ({prog}) is not the one its package installed. Heimdall lets a verified tool scan and connect quietly on a security system; a changed one could be malware using the tool's name.");
            t.r#do = "Find out what changed the file (pacman -Qkk, the package's last update, what you ran), then reinstall the package. Until then, do not use the tool.".into();
        }
        "remote-access" => {
            let tool = or_unknown(c("provider_name", 60), "a tool");
            if get(fields, "signal") == "foothold" && get(fields, "why") != "tool" {
                let where_ = match get(fields, "why") {
                    "temporary" => "in a temporary folder",
                    "hidden" => "in a hidden folder",
                    "preload" => "a library every program would load first",
                    _ => "",
                };
                t.what = format!("{} makes something start by itself, and it points at {}, {where_}. Malware keeps its way back in like this; what a package installs does not live there.", or_unknown(c("file", 120), "A system file"), or_unknown(c("target", 120), "a program"));
                t.r#do = "Look at the file and what it starts. If you did not put it there, remove the entry (as root), delete what it points at, and look at what else changed at the same time.".into();
            } else if get(fields, "signal") == "socket-shell" {
                t.what = format!("A shell ({}) takes its commands from a network connection ({}). That is a reverse shell: someone elsewhere typing commands on this computer. Programs do not do this in normal use.", or_unknown(c("program", 20), "a shell"), or_unknown(c("connection", 120), "a connection"));
                t.r#do = format!("Disconnect the computer from the network, then look at what started the shell (process {}) and how it got here; ask for help before using the computer for anything private.", or_unknown(c("pid", 10), "?"));
            } else if get(fields, "signal") == "raw-listener" {
                t.what = format!("{} reads raw network packets. Network tools (a packet capture, a DHCP client) do this; so does a backdoor that waits for a secret packet without an open port.", or_unknown(c("program", 20), "A program"));
                t.r#do = format!("If you started a capture or network tool, nothing to do. Otherwise look at the program (ls -l /proc/{}/exe) and at what installed it.", or_unknown(c("pid", 10), "PID"));
            } else if get(fields, "ra_kind") == "kernel" && severity != "info" {
                t.what = format!("{tool} was loaded: the kernel itself now serves the network this way (files, disks or USB devices to other computers). It belongs on a server you set up, not on a desktop by surprise.");
                t.r#do = format!("If you set it up, approve it: sudo heimdalld remote approve {}. If not, unload it (sudo modprobe -r {}) and look at what loaded it.", or_unknown(c("provider", 30), "ID"), or_unknown(c("module", 30), "MODULE"));
            } else if get(fields, "signal").starts_with("tailscale-") {
                // HEI-13: Tailscale's posture, approved or not
                let target = or_unknown(c("target", 120), "a port");
                match get(fields, "signal") {
                    "tailscale-ssh" => {
                        t.what = "Tailscale SSH is on: anyone the tailnet's access rules allow can open a shell on this computer, without this computer's own passwords. October 2026's Tailscale flaws went through it.".into();
                        t.r#do = "If you do not use it, turn it off: sudo tailscale set --ssh=false. For a remote shell, OpenSSH on the tailnet address with keys only is safer.".into();
                    }
                    "tailscale-funnel" => {
                        t.what = format!("Tailscale Funnel publishes {target} of this computer to the whole internet: anyone, not only your devices, can reach what answers there.");
                        t.r#do = "If you did not mean to publish it, turn it off: sudo tailscale funnel reset.".into();
                    }
                    "tailscale-serve" => {
                        t.what = format!("Tailscale Serve shares {target} of this computer with the devices of your tailnet.");
                        t.r#do = "If you shared it, nothing to do; sudo tailscale serve reset stops it.".into();
                    }
                    "tailscale-webclient" => {
                        t.what = "Tailscale's web interface is on: the devices of your tailnet can open its settings page on this computer (port 5252).".into();
                        t.r#do = "If you do not use it, turn it off: sudo tailscale set --webclient=false.".into();
                    }
                    _ => {
                        t.what = format!(
                            "A device joined your tailnet ({}, {}): it can reach this computer over Tailscale as your other devices can.",
                            or_unknown(c("peer_name", 64), "no name"),
                            or_unknown(c("peer_os", 20), "unknown system")
                        );
                        t.r#do = "If you added it, nothing to do. If not, remove it in Tailscale's admin console, then check who can sign in to your tailnet and change that account's password.".into();
                    }
                }
            } else if get(fields, "signal") == "tunnel" {
                t.what = format!("A new tunnel network interface appeared ({}). A VPN you start does this; so does a program that wants a hidden way in or out.", or_unknown(c("iface", 30), "unnamed"));
                t.r#do = "If you just connected a VPN, nothing to do. Otherwise look at what created it (ip link, and the programs you installed recently).".into();
            } else if get(fields, "ra_kind") == "c2" {
                t.what = format!("A program known as an attacker's remote control ({tool}) is on this computer.");
                t.r#do = "Treat the computer as compromised: disconnect it from the network and ask for help before using it for anything private.".into();
            } else if severity == "info" {
                t.what = format!("{tool}, which you approved, is in use.");
                t.r#do = "Nothing to do.".into();
            } else {
                t.what = format!("{tool} lets someone reach this computer from elsewhere, and it is here without your approval ({}). Malware often installs a tool like this to keep a way in.", or_unknown(c("signal", 30), "seen"));
                t.r#do = format!("If you installed it yourself and want it, approve it: sudo heimdalld remote approve {}. If not, remove it now and look at what else was installed with it.", or_unknown(c("provider", 30), "ID"));
            }
        }
        "agent-baseline" => {
            t.what = format!("The AI agent behaved unlike its usual self: far more sessions or tool calls than normal for it, or a tool it had never used. {AI_AGENT_NOTE}");
            t.r#do = "If you just gave it a big job (or the evals are running), nothing to do. Otherwise look at its latest sessions and at any other alert about them.".into();
        }
        "rule-draft" => {
            t.what = format!(
                "A rule that recognises a held malware sample and its variants was drafted ({}). It does nothing until you approve it.",
                or_unknown(c("rule", 70), "a YARA rule")
            );
            t.r#do = format!("Test it (it must match the sample and none of this computer's programs), read it, then approve or reject it: sudo heimdalld immunity rule test {}.", or_unknown(c("rule_id", 20), "ID"));
        }
        "incident" => {
            t.what = format!("Several of Heimdall's alerts are about the same thing ({}) within a short time: {}. Each alone may be harmless; together they tell one story.", or_unknown(c("keys", 160), "a session, address or program"), or_unknown(c("detectors", 120), "several checks"));
            t.r#do = "Read these alerts together, oldest first (Settings > Security, or heimdalld's API /v1/incidents). Act on the most serious one.".into();
        }
        "grant-request" => {
            t.what = format!(
                "An AI agent asks for more than it has: {} {}. It cannot give this to itself; only you can.",
                or_unknown(c("kind", 20), "a grant"),
                or_unknown(c("detail", 40), "")
            );
            t.done = "Heimdall recorded the request. Nothing changes until you decide.".into();
            let id = or_unknown(c("request_id", 20), "ID");
            t.r#do = format!("If you asked the agent to do something that needs it, allow it: sudo heimdalld grant approve {id}. If not, deny it: sudo heimdalld grant deny {id}.");
        }
        "integration" => {
            t.what = match get(fields, "error_code") {
                crate::watchdog::CODE_ENDED => "Heimdall itself had stopped although nobody told it to, and was started again. In between nothing was watched. A fault does that, and so does somebody who wants it out of the way.".into(),
                crate::sources::later::CODE_FAULT => "A part of Heimdall itself failed on something it was given. What it was doing then was not done; the rest of Heimdall goes on.".into(),
                _ => format!("Heimdall could not use one of the things it works with ({}).", or_unknown(c("error_code", 40), "a component")),
            };
            t.r#do = or_unknown(c("remedy", 200), "See Heimdall's log (journalctl -u heimdall).");
        }
        _ => {
            t.what = format!("Heimdall noticed something ({}).", clean(detector, 40));
            t.r#do = SETTINGS.into();
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_cuts_and_strips() {
        assert_eq!(clean("a\x01b\n  c", 120), "a b c");
        assert_eq!(clean("abcdef", 4), "abc…");
        assert_eq!(clean("\u{85}x\u{a0}y", 10), "x y");
    }

    #[test]
    fn placeholder_for_anything_but_a_hash() {
        assert_eq!(sha256_or_placeholder("x; rm -rf /"), "SHA256");
        let h = "a".repeat(64);
        assert_eq!(sha256_or_placeholder(&h), h);
    }
}
