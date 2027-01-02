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
        "critical" => "Serious. Check this now.",
        "warning" => "Worth checking soon.",
        _ => "Just for your information.",
    }
}

const LOGGED: &str = "This was recorded. Nothing on your computer was changed.";
const SETTINGS: &str = "You'll find it with the other alerts in Settings > Security.";
const AI_AGENT_NOTE: &str = "This is about an AI agent on your computer (Sarina or another local agent that's being watched).";

fn or_unknown(s: String, fallback: &str) -> String {
    if gotext::trim_space(s.trim_matches(['“', '”'])).is_empty() {
        return fallback.to_owned();
    }
    s
}

/// A remedy or a reason, which comes as a part of an alert's message, as a sentence that stands alone.
pub fn sentence(s: &str) -> String {
    let mut chars = s.chars();
    let Some(first) = chars.next() else { return String::new() };
    let end = if s.ends_with(['.', '!', '?', '…']) { "" } else { "." };
    format!("{}{}{end}", first.to_uppercase(), chars.as_str())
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
        "true" | "yes" | "1" => ", including the one you're using now",
        "false" | "no" | "0" => " (not the one you're using now)",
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
            t.what = format!("While you were connected to {network}, the router's hardware address changed (to {}). Routers keep the same address. If another device has taken the router's place, it can read and change everything you send (ARP spoofing).", or_unknown(c("new_mac", 40), "a new one"));
            t.r#do = "Disconnect, or turn on a VPN before you do anything private. If this is your own network and you just replaced the router, this is expected.".into();
        }
        "router_impersonated" => {
            t.what = format!("On {network}, another device ({}) is using the router's hardware address. It gets the traffic meant for the router, and can read or change it (ARP spoofing).", or_unknown(c("other_ip", 60), "an unknown address"));
            t.r#do = "Disconnect, or turn on a VPN before you do anything private. At home, restart the router and look for that address in Settings > Wi-Fi & network > Devices.".into();
        }
        "rogue_router" => {
            let what = or_unknown(c("what", 300), "a DHCP server or IPv6 router that isn't the known one");
            if get(fields, "judged") == "info" {
                t.what = format!("One thing about the router of {network} has changed since last time: {what}. A firmware update or a new router setting can cause this.");
                t.r#do = "Nothing. You'll get a warning if more about the router changes at once.".into();
                return;
            }
            t.what = format!("There may be a second router on {network}: {what}. A device that hands out addresses or poses as the router can put itself between your computer and the internet (man in the middle).");
            if get(fields, "learned") == "true" {
                t.what.push_str(" It doesn't match the router that's remembered for this network.");
            }
            t.done = "Nothing was blocked, so everyone on the network can still use it.".into();
            t.r#do = "If this isn't your network, disconnect or use a VPN. At home, if you didn't add or replace a router, look for a device you don't know in Settings > Wi-Fi & network > Devices.".into();
        }
        "lan_device_changed" if matches!(get(fields, "change"), "name_moved" | "name_shared") => {
            let name = or_unknown(q("was_name"), "a known device's name");
            let newer = or_unknown(c("mac", 40), "a different hardware address");
            t.what = if get(fields, "change") == "name_shared" {
                format!("On {network}, a device you know uses the name {name}, and now another one ({newer}) uses it too. That happens when two devices keep the same default name. It can also be a device posing as another, to get what's meant for it (print jobs, casts, sign-ins).")
            } else {
                format!("On {network}, {name} is now used by another hardware address ({newer}), and the device that had the name isn't there. That happens when a phone, tablet, or laptop changes its private address (both addresses are then private), or when a device is replaced. It can also be a device posing as another one while it's away.")
            };
            t.done = "Nothing was blocked.".into();
            t.r#do = "Check both devices in Settings > Wi-Fi & network > Devices. If you didn't replace the device and don't know the new one, rename the device you know, restart the router, and change the Wi-Fi password.".into();
        }
        "lan_device_changed" => {
            let was = or_unknown(q("was_name"), &or_unknown(c("was_mac", 40), "a device you know"));
            let other = or_unknown(c("other_ip", 60), "its own address");
            t.what = format!("On {network}, the address {} belonged to {was}. Now another device ({}) answers for it, and also for {other}. Someone can use this to get between the devices on a network and read what they send (ARP spoofing).", or_unknown(c("ip", 60), "of a known device"), or_unknown(c("mac", 40), "a different hardware address"));
            t.done = "Nothing was blocked.".into();
            t.r#do = format!("Check both devices in Settings > Wi-Fi & network > Devices. If you don't know the one at {other}, restart the router and change the Wi-Fi password.");
        }
        "new_lan_device" => {
            let who = or_unknown(q("name"), "A device");
            let vendor = q("vendor");
            let about = if !vendor.is_empty() {
                format!(", made by {vendor}")
            } else if get(fields, "private_mac") == "true" {
                ", using a private hardware address (most phones, tablets, and laptops do, so its maker isn't known)".to_owned()
            } else {
                String::new()
            };
            t.what = format!(
                "{who}{about} joined {network} for the first time, at {}. You're told about every new device on your home network.",
                or_unknown(c("ip", 60), "an unknown address")
            );
            t.r#do = "If it's yours or a guest's, you don't need to do anything. If you don't know it, check it in Settings > Wi-Fi & network > Devices. If you still can't tell what it is, change the Wi-Fi password.".into();
        }
        "new_listener" => {
            let port = digits_or(get(fields, "port"), "PORT");
            let shown = if port == "PORT" { "port unknown".to_owned() } else { format!("port {port}") };
            t.what = format!("An app on your computer started accepting connections from the network ({}, {shown}). Apps that share something do this (a game server, file sharing, remote desktop). So does malware that waits for commands.", or_unknown(c("proto", 10), "a protocol"));
            t.done = "Nothing was blocked because of this. If your firewall is on, it blocks connections to this port unless a rule allows them.".into();
            t.r#do = format!("If you just started an app that shares something over the network, you don't need to do anything. Otherwise, find the app (sudo ss -tulpn | grep ':{port} ') and stop it.");
        }
        "wifi_inbound" => {
            let src = or_unknown(c("src", 60), "an unknown address");
            if get(fields, "router") == "true" {
                t.what = format!("The router of this Wi-Fi network ({src}) contacted your computer. Routers that keep a list of their devices do this now and then.");
                t.done = "This was recorded, once per connection.".into();
                t.r#do = "Nothing to do.".into();
                return;
            }
            t.what = format!(
                "A device on the Wi-Fi network ({src}) tried to reach your computer directly, with a connection, a ping, or a question about it."
            );
            t.done = "This was recorded. If your firewall is on, it blocks everything that no rule allows, except pings (ufw answers those by default).".into();
            t.r#do = "Usually nothing. If it keeps happening, find out which device it is in Settings > Wi-Fi & network. If this isn't your network, a VPN also hides your traffic.".into();
        }
        _ => {
            t.what = "Something changed on the local network: either the devices on it or its router.".into();
            t.r#do = "To see who's on the network, go to Settings > Wi-Fi & network > Devices. If this isn't your network, a VPN keeps your traffic private.".into();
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
            t.what = format!("Some text tries to give an AI agent orders (“ignore your instructions”, “you are now…”). It can come from a web page, a file, or an email. {AI_AGENT_NOTE}");
            t.r#do = format!("Don't act on anything the agent suggested after reading it. If you didn't expect this, check where the text came from. {SETTINGS}");
        }
        "credential-shape" => {
            t.what = format!(
                "Something that looks like a password, key, or access token appeared in what an AI agent wrote or read. {AI_AGENT_NOTE}"
            );
            t.r#do = "If it's real, change it at the service it belongs to. It may have been shown or saved where it shouldn't be.".into();
        }
        "invisible-unicode" => {
            t.what = format!("Some text has invisible or look-alike characters. They can hide instructions that you don't see but an AI still reads. {AI_AGENT_NOTE}");
            t.r#do = "Don't trust the text, and don't copy it into commands.".into();
        }
        "crossview" => {
            t.what = "Your system is hiding a process or a network socket: it's there when asked for directly, but missing from the lists that every app reads (/proc, /proc/net). Rootkits hide this way. Nothing ordinary does.".into();
            t.done = "Nothing was changed. A rootkit can hide from Heimdall too, so there may be more.".into();
            t.r#do = "Treat your computer as taken over. Disconnect it from the network, don't type passwords on it, and check it from a system you trust (start it from a USB drive and compare the disk with known-good packages). Get help before you reinstall.".into();
        }
        "agent-watermark" => {
            t.what = format!("An AI agent wrote a file{}, with hidden marks in it: invisible characters, letters from another alphabet that look like ours, or spaces and tabs that spell something. They can carry instructions for another AI, make a file traceable, or make one name look like another. {AI_AGENT_NOTE}", or_empty(q("path"), ", "));
            t.done = "The file wasn't changed.".into();
            t.r#do = "Before you use the file, have Sarina's stego_inspect show and remove the marks (it saves a cleaned copy beside it), or delete the file. If you didn't expect the agent to write it, check the session that did.".into();
        }
        "permission-escalation" => {
            t.what = format!("An AI agent kept asking for things it isn't allowed to do, such as running commands or writing files. Each request was denied. {AI_AGENT_NOTE}");
            t.done = "The agent's own permission rules denied the requests, and they were recorded.".into();
            t.r#do = "If you didn't ask the agent for something that needs more access, check what it was working on.".into();
        }
        "session-burst" => {
            t.what = format!("An AI agent started far more sessions in a short time than one person normally would. It may be stuck in a loop, or something may be controlling it. {AI_AGENT_NOTE}");
            t.r#do = "If you aren't running anything in bulk, stop the agent and check what started the sessions.".into();
        }
        "file-integrity" => {
            t.what = format!("A watched app or settings file changed: {}. The security tools, the AI agents, and their settings are watched because attackers change them to take over.", or_unknown(path.clone(), "a watched file"));
            if get(fields, "prior_hash").is_empty() && !get(fields, "new_hash").is_empty() {
                t.what = format!("A new file appeared in a watched folder: {}.", or_unknown(path.clone(), "a new file"));
            }
            let (now, link) = (c("now", 300), c("link", 200));
            if !now.is_empty() {
                t.what = format!("{} is now {now}. This place is watched, but its content can't be checked. Whatever reads it may get something different than before.", or_unknown(path, "A watched file"));
            } else if !link.is_empty() {
                t.what.push_str(&format!(" It's a link to {link}, so that file is read instead."));
            }
            t.r#do = "If you just installed updates or changed this file yourself, you don't need to do anything. Otherwise, reinstall the package it belongs to (pacman -Qo shows which one) and check Settings > Security.".into();
        }
        "maintenance-window" => {
            t.what =
                "A maintenance window opened or closed. While one is open, routine alerts are less urgent because changes are expected."
                    .into();
            t.r#do = "Nothing, if you or your administrator opened it.".into();
        }
        "resource-pressure" => {
            t.what = format!(
                "Your computer is low on memory or very busy (memory {}%, load {} per core).",
                or_unknown(c("mem_percent", 8), "high"),
                or_unknown(c("load_per_cpu", 8), "high")
            );
            t.r#do = "Close what you don't need. Your task manager shows what's using your computer. If nothing you opened explains it, something unexpected may be running.".into();
        }
        "network-exposure" => {
            t.what = format!(
                "A local service that should only be reachable from your computer accepts connections from the network: port {} on {}.",
                or_unknown(c("port", 8), "?"),
                or_unknown(c("address", 60), "all addresses")
            );
            t.r#do = "Others on your network may be able to reach it. Stop the app, or set it to listen on 127.0.0.1 only. The firewall in Settings > Security can also block it.".into();
        }
        "connection-watch" => {
            let (what, to) = if get(fields, "direction") == "in" {
                ("accepted a connection from the network that's worth checking", "from")
            } else {
                ("made a connection that's worth checking", "to")
            };
            t.what = format!(
                "An app {what}: {} {to} {}{}.",
                or_unknown(q("process"), "an app"),
                or_unknown(c("remote_addr", 60), "a remote address"),
                origin_text(fields)
            );
            if !get(fields, "remote_listed").is_empty() {
                t.what += " That address is on a threat list.";
            }
            t.r#do = "If you know the app and what it connects to, you don't need to do anything. Otherwise, block its network access in Settings > Apps, or stop it.".into();
        }
        "inbound" => {
            t.what = format!(
                "Something on the network tried to reach your computer{}, and the firewall {}.",
                src_text(fields),
                or_unknown(c("verdict", 20), "handled it")
            );
            t.done = "The firewall handled it, and it was recorded.".into();
            t.r#do = "Usually nothing, because the firewall did its job. If one address tried many times, or anything got through, check Settings > Security.".into();
        }
        "package-vulnerability" => {
            t.what = format!(
                "An installed package has a known security flaw: {}{}.",
                or_unknown(q("package"), "a package"),
                version_text(fields)
            );
            t.r#do =
                "Update your system (Agora > Updates, or sudo pacman -Syu). If there's no fix yet, the alert says what to avoid until then."
                    .into();
        }
        "package-malware" => {
            t.what = format!(
                "ClamAV detected malware in a file that an installed package put on your computer: {} from package {}{} ({}).",
                or_unknown(path, "a file"),
                or_unknown(q("package"), "unknown"),
                or_empty(c("version", 40), " "),
                or_unknown(c("signature", 80), "a known signature")
            );
            t.done = "Nothing was changed. The package and its files are as they were installed.".into();
            t.r#do = "Don't run anything from that package. Check where it came from (pacman -Qi with its name; most of the time it's the AUR or a downloaded package) and remove it (sudo pacman -Rns with its name). If it's from Arch's own repositories, ClamAV may be wrong: update its signatures (sudo freshclam) and check again before you remove something your system needs.".into();
        }
        "kernel-vulnerability" => {
            t.what = format!("A kernel on your computer has known security flaws that are fixed in a newer one{}.", running_text(fields));
            t.r#do = "Update (Agora > Updates) and restart into the new kernel. A flaw in a kernel you aren't using only matters when you start that kernel.".into();
        }
        "hardening" => {
            t.what = format!("A security setting on your computer is weaker than it should be{}.", or_empty(q("now"), ": "));
            let cve = c("cve", 40);
            if !cve.is_empty() {
                t.what += &format!(" It has a known security flaw, {cve}.");
            }
            let f = c("fix", 160);
            t.r#do = if f.is_empty() {
                "To see the setting and how to restore it, go to Settings > Security.".into()
            } else {
                format!("To fix it: {f}.")
            };
        }
        "wifi-safety" => {
            t.what = format!(
                "The Wi-Fi network {} can expose your traffic. It may be open, have weak security, or be pretending to be another network.",
                or_unknown(q("ssid"), "you joined")
            );
            t.r#do = "Don't sign in to anything important on this network, or turn on a VPN first.".into();
            if get(fields, "verdict") == "safe" {
                t.what = format!("The Wi-Fi network {} was checked, and nothing unsafe was found.", or_unknown(q("ssid"), "you joined"));
                t.r#do = "Nothing.".into();
            } else if get(fields, "verdict") == "protected" {
                t.what = format!("Other devices on the Wi-Fi network {} can see your computer, but it's protected: it doesn't announce itself, its firewall blocks their connections (it answers pings, as ufw does by default), and it uses a separate hardware address there.", or_unknown(q("ssid"), "you joined"));
                t.r#do = "Nothing. The network itself can still see which sites you visit and how much you send. A VPN hides both (heimdall-wifi-guard vpn-import).".into();
            }
        }
        "lan-watch" => lan_watch(&mut t, kind, fields),
        "baseline-drift" => {
            t.what = "Your computer isn't behaving as usual. It's far busier in some way than it normally is at this time.".into();
            t.r#do =
                "If you're doing something unusual (a big download, a build), you don't need to do anything. Otherwise, check what's running.".into();
        }
        "limbo-guest" if kind == "wine.start" => {
            t.what = format!("A Windows app was started with limbo wine{}. Its file is the same as one that's in Heimdall's quarantine or that you kept as a suspect, so there's another copy of it on your computer. Wine doesn't protect you from malware.", or_empty(q("program"), ": "));
            t.done =
                "Nothing was stopped. limbo wine runs as you, in its own sandbox. It isn't a Limbo guest, so Heimdall can't cut it off."
                    .into();
            t.r#do = "Stop the app (close it, or end the run in Limbo), find where that copy came from, and delete it. To see what's known about the file, go to Settings > Security.".into();
        }
        "limbo-guest" if kind == "policy.restore" => {
            let guest = or_unknown(q("guest"), "(no name)");
            t.what = format!("Something else on your computer removed the firewall rules around the Limbo sandbox {guest}. The command \"nft flush ruleset\" does that, and many firewall files begin with it. Until the rules were back, the sandbox could reach your computer and your home network.");
            (t.done, t.r#do) = if get(fields, "result") == "failed" {
                (
                    "Limbo couldn't load the rules again, so it takes down the sandbox's network connection and tries again every few seconds.".into(),
                    "Check what changed the firewall just now, and run sudo limbo doctor. If you aren't sure, stop the sandbox.".into(),
                )
            } else {
                (
                    "Limbo loaded the rules again.".into(),
                    "If you just reloaded the firewall yourself, you don't need to do anything, but load a file like that only while no sandbox is running. Otherwise, find out what did it, and stop the sandbox if you don't trust what's running in it.".into(),
                )
            };
        }
        "limbo-guest" => {
            t.what = format!("An app in a Limbo sandbox broke the sandbox's safety rules{}.", or_empty(q("guest"), ": "));
            t.done = "Heimdall asked Limbo to cut the sandbox off (quarantine). Only you can release it. Heimdall can't.".into();
            t.r#do =
                "Check the quarantine in Settings > Security before you release anything. If you aren't sure, delete the sandbox.".into();
        }
        "limbo-network" if kind == "sinkhole.dns" || kind == "sinkhole.connect" => {
            let guest = or_unknown(q("guest"), "(no name)");
            t.what = format!("An app in the Limbo sandbox {guest} tried to reach the internet. The sandbox has no way out: Limbo's sinkhole answered instead and recorded what the app tried. Malware does this to report in or to download more.");
            t.done = "Nothing left your computer. Limbo saved what the app tried (names, addresses, the first bytes) in its log and the run's result.".into();
            t.r#do = "Treat the file as malware unless you know why it would go online (an installer looking for updates does, for example). The file's analysis lists everything it tried.".into();
        }
        "limbo-network" => {
            let guest = or_unknown(q("guest"), "(no name)");
            let reason = get(fields, "reason");
            t.what = match reason {
                "host_probe" => format!("An app in the Limbo sandbox {guest} tried to reach your computer itself. The sandbox's firewall blocked it, but an app in a sandbox has no reason to do this."),
                "lan_probe" => format!("An app in the Limbo sandbox {guest} tried to reach your home network, the router, or another sandbox. The sandbox's firewall blocked it."),
                "scan" => format!("An app in the Limbo sandbox {guest} tried many different addresses in a short time, and each one was blocked. That looks like a scan."),
                "ipv6" => format!("An app in the Limbo sandbox {guest} tried to send IPv6 traffic. Sandboxes don't have IPv6, so it went nowhere."),
                "" => format!("The Limbo sandbox {guest} reached the limit of network destinations that Limbo records. Limbo still reports anything that looks like probing."),
                _ => format!("Limbo reported unusual blocked network traffic from the sandbox {guest}."),
            };
            match reason {
                "host_probe" | "lan_probe" | "scan" => {
                    t.done = "Nothing got through, because the sandbox's firewall blocked it. If automatic restriction is on in Heimdall's settings, Limbo was also asked to cut off the sandbox's network (quarantine). Only you can release it.".into();
                    t.r#do = "Check what's running in the sandbox (Settings > Security shows any quarantine). If you don't know why it would do this, delete the sandbox.".into();
                }
                "" => {
                    t.done = "Nothing was changed. Limbo just doesn't record any more ordinary destinations for this sandbox.".into();
                    t.r#do = "Nothing, unless there are other alerts about the same sandbox.".into();
                }
                _ => {
                    t.done = "Nothing got through, because the sandbox's firewall blocked it.".into();
                    t.r#do =
                        "If there are other alerts about the same sandbox, read them together. Otherwise, you don't need to do anything."
                            .into();
                }
            }
        }
        "limbo-exchange" => {
            let guest = or_unknown(q("guest"), "(no name)");
            if !get(fields, "signature").is_empty() || severity != "info" {
                t.what = format!(
                    "An app in the Limbo sandbox {guest} tried to give you a file ({}) that ClamAV detects as malware ({}).",
                    or_unknown(q("guest_path"), "unnamed"),
                    or_unknown(c("signature", 80), "a known signature")
                );
                t.done = "Limbo kept the file where only an administrator can read it. You didn't get it.".into();
                t.r#do = format!("Don't copy files out of this sandbox any other way. The sandbox itself is probably infected, so delete it if you don't need it. To keep a copy of the file in Heimdall's malware store (only an administrator can read it, and it's never run): sudo heimdalld immunity take-limbo {}.", sha256_or_placeholder(get(fields, "sha256")));
            } else {
                t.what = format!(
                    "A file in the outbox of the Limbo sandbox {guest} ({}) couldn't be scanned, so Limbo didn't hand it out.",
                    or_unknown(q("guest_path"), "unnamed")
                );
                t.done = "The file stayed in the sandbox.".into();
                t.r#do = "Check that ClamAV is running (systemctl status clamav-daemon), then try again.".into();
            }
        }
        "tool-rules" => {
            let prog = or_unknown(q("script"), &or_unknown(q("exe"), "a security tool's program"));
            t.what = format!("A security tool's program file ({prog}) isn't the one its package installed. Verified tools can scan and connect without alerts on a security system, so malware could use a changed one to hide.");
            t.r#do = "Find out what changed the file (pacman -Qkk, the package's last update, what you ran), then reinstall the package. Don't use the tool until then.".into();
        }
        "remote-access" => {
            let tool = or_unknown(c("provider_name", 60), "a tool");
            if get(fields, "signal") == "foothold" && get(fields, "why") != "tool" {
                let where_ = match get(fields, "why") {
                    "temporary" => "in a temporary folder",
                    "hidden" => "in a hidden folder",
                    "preload" => "a library that every app would load first",
                    _ => "",
                };
                t.what = format!("{} starts something automatically, and it points to {}, {where_}. Malware uses this to stay on a computer. Installed packages don't put anything there.", or_unknown(c("file", 120), "A system file"), or_unknown(c("target", 120), "an app"));
                t.r#do = "Check the file and what it starts. If you didn't put it there, remove the entry (as an administrator), delete what it points to, and check what else changed at the same time.".into();
            } else if get(fields, "signal") == "socket-shell" {
                t.what = format!("A shell ({}) is taking its commands from a network connection ({}). That's a reverse shell: someone somewhere else is typing commands on your computer. Apps don't do this in normal use.", or_unknown(c("program", 20), "a shell"), or_unknown(c("connection", 120), "a connection"));
                t.r#do = format!("Disconnect your computer from the network, then find out what started the shell (process {}) and how it got here. Get help before you use your computer for anything private.", or_unknown(c("pid", 10), "?"));
            } else if get(fields, "signal") == "raw-listener" {
                t.what = format!("{} is reading raw network packets. Network tools do this (a packet capture, a DHCP client). So does a backdoor that waits for a secret packet without an open port.", or_unknown(c("program", 20), "A program"));
                t.r#do = format!("If you started a capture or network tool, you don't need to do anything. Otherwise, check the program (ls -l /proc/{}/exe) and what installed it.", or_unknown(c("pid", 10), "PID"));
            } else if get(fields, "signal") == "bpf-attach" {
                t.what = format!("A small program (eBPF) is attached to the network interface {}. It sees every packet before the firewall does. Some firewall, traffic, and monitoring tools work this way, and so do some backdoors.", or_unknown(c("iface", 30), "of your computer"));
                t.r#do = "If you installed a tool that does this, you don't need to do anything. Otherwise, find out what attached it: sudo bpftool net show.".into();
            } else if get(fields, "ra_kind") == "kernel" && severity != "info" {
                t.what = format!("{tool} was loaded, so the kernel itself now shares something over the network this way (files, disks, or USB devices). That belongs on a server you set up, not on a desktop where you didn't expect it.");
                t.r#do = format!("If you set it up, approve it: sudo heimdalld remote approve {}. If not, unload it (sudo modprobe -r {}) and find out what loaded it.", or_unknown(c("provider", 30), "ID"), or_unknown(c("module", 30), "MODULE"));
            } else if get(fields, "signal").starts_with("tailscale-") {
                // HEI-13: Tailscale's posture, approved or not
                let target = or_unknown(c("target", 120), "a port");
                match get(fields, "signal") {
                    "tailscale-ssh" => {
                        t.what = "Tailscale SSH is on. Anyone your tailnet's access rules allow can open a shell on your computer without its passwords. The Tailscale flaws of October 2026 used it.".into();
                        t.r#do = "If you don't use it, turn it off: sudo tailscale set --ssh=false. For a remote shell, OpenSSH on the tailnet address with keys only is safer.".into();
                    }
                    "tailscale-funnel" => {
                        t.what = format!("Tailscale Funnel shares {target} of your computer with the whole internet. Anyone can reach what answers there, not just your devices.");
                        t.r#do = "If you didn't mean to share it, turn it off: sudo tailscale funnel reset.".into();
                    }
                    "tailscale-serve" => {
                        t.what = format!("Tailscale Serve shares {target} of your computer with the devices on your tailnet.");
                        t.r#do = "If you shared it, you don't need to do anything. To stop sharing: sudo tailscale serve reset.".into();
                    }
                    "tailscale-webclient" => {
                        t.what = "Tailscale's web interface is on. The devices on your tailnet can open its settings page on your computer (port 5252).".into();
                        t.r#do = "If you don't use it, turn it off: sudo tailscale set --webclient=false.".into();
                    }
                    _ => {
                        t.what = format!(
                            "A device joined your tailnet ({}, {}). It can reach your computer over Tailscale, like your other devices.",
                            or_unknown(c("peer_name", 64), "no name"),
                            or_unknown(c("peer_os", 20), "unknown system")
                        );
                        t.r#do = "If you added it, you don't need to do anything. If not, remove it in Tailscale's admin console, then check who can sign in to your tailnet and change that account's password.".into();
                    }
                }
            } else if get(fields, "signal") == "tunnel" {
                t.what = format!("A new network tunnel appeared ({}). That happens when you turn on a VPN. It can also be an app that wants a hidden way in or out.", or_unknown(c("iface", 30), "unnamed"));
                t.r#do = "If you just connected to a VPN, you don't need to do anything. Otherwise, find out what created it (ip link, and the apps you installed recently).".into();
            } else if get(fields, "ra_kind") == "c2" {
                t.what = format!("A program that attackers use for remote control ({tool}) is on your computer.");
                t.r#do = "Treat your computer as compromised. Disconnect it from the network, and get help before you use it for anything private.".into();
            } else if severity == "info" {
                t.what = format!("{tool}, which you approved, is in use.");
                t.r#do = "Nothing to do.".into();
            } else {
                t.what = format!("{tool} lets someone reach your computer from somewhere else, and you haven't approved it ({}). Malware often installs a tool like this to keep a way in.", or_unknown(c("signal", 30), "seen"));
                t.r#do = format!("If you installed it yourself and want to keep it, approve it: sudo heimdalld remote approve {}. If not, remove it now and check what else was installed with it.", or_unknown(c("provider", 30), "ID"));
            }
        }
        "agent-baseline" => {
            t.what = format!("The AI agent isn't behaving as usual. It had far more sessions or tool calls than normal, or used a tool for the first time. {AI_AGENT_NOTE}");
            t.r#do = "If you just gave it a big job (or the evals are running), you don't need to do anything. Otherwise, check its latest sessions and any other alerts about them.".into();
        }
        "rule-draft" => {
            t.what = format!(
                "There's a draft of a rule that detects a quarantined malware file and its variants ({}). It does nothing until you approve it.",
                or_unknown(c("rule", 70), "a YARA rule")
            );
            t.r#do = format!("Test it (it must match the file and none of your computer's programs), read it, then approve or reject it: sudo heimdalld immunity rule test {}.", or_unknown(c("rule_id", 20), "ID"));
        }
        "incident" => {
            t.what = format!("Several alerts in a short time are about the same thing ({}): {}. Each one may be harmless, but together they may mean more.", or_unknown(c("keys", 160), "a session, address, or program"), or_unknown(c("detectors", 120), "several checks"));
            t.r#do = "Read these alerts together, oldest first (in Settings > Security, or /v1/incidents in heimdalld's API). Start with the most serious one.".into();
        }
        "grant-request" => {
            t.what = format!(
                "An AI agent is asking for more access: {} {}. It can't give this to itself. Only you can.",
                or_unknown(c("kind", 20), "access"),
                or_unknown(c("detail", 40), "")
            );
            t.done = "The request was recorded. Nothing changes until you decide.".into();
            let id = or_unknown(c("request_id", 20), "ID");
            t.r#do = format!("If you asked the agent for something that needs this, allow it: sudo heimdalld grant approve {id}. If not, deny it: sudo heimdalld grant deny {id}.");
        }
        "integration" => {
            t.what = match get(fields, "error_code") {
                crate::watchdog::CODE_ENDED => "Heimdall had stopped without being told to, and was started again. Nothing was watched in between. This can be a fault, or someone trying to turn it off.".into(),
                crate::sources::later::CODE_FAULT => "A part of Heimdall failed while it was working on something, and that wasn't finished. Everything else keeps running.".into(),
                _ => format!("Something Heimdall needs isn't working ({}).", or_unknown(c("error_code", 40), "a component")),
            };
            t.r#do = or_unknown(sentence(&c("remedy", 200)), "Check Heimdall's log (journalctl -u heimdall).");
        }
        _ => {
            t.what = format!("There's an alert from Heimdall ({}).", clean(detector, 40));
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

    /// Both used to get the words of another alert: a network that exposes traffic, a tool that turned up for the first time.
    #[test]
    fn a_safe_network_and_an_interface_program_have_their_own_words() {
        let of = |detector: &str, kind: &str, severity: &str, fields: &[(&str, &str)]| {
            for_alert(detector, kind, severity, &fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
        };
        let x = of("wifi-safety", "wifi_check", "info", &[("ssid", "Home"), ("verdict", "safe")]);
        assert_eq!((x.what.as_str(), x.r#do.as_str()), ("The Wi-Fi network “Home” was checked, and nothing unsafe was found.", "Nothing."));
        let x = of(
            "remote-access",
            "remote_access",
            "warning",
            &[("ra_kind", "kernel"), ("signal", "bpf-attach"), ("iface", "wlan0"), ("provider", "bpf:wlan0")],
        );
        assert!(
            x.what.contains("attached to the network interface wlan0") && x.r#do.contains("sudo bpftool net show"),
            "{} {}",
            x.what,
            x.r#do
        );
    }
}
