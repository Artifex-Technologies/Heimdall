// Package explain says what an alert means in plain words, without any AI: what happened, how serious it is, what Heimdall already
// did about it, and what the owner can do. It is fixed text chosen by the alert's detector and severity, with a few details (a path,
// a package, an address) taken from the alert's fields, so it is the same every time and works on a computer without Sarina. When
// Sarina is there, her advice is shown beside it, never instead of it.
//
// The fields come from what Heimdall observed (file names, network names, a session's text can be hostile). They are quoted as
// values, cut short and stripped of control characters; nothing in them is ever followed as an instruction.
package explain

import (
	"strings"
	"unicode"

	"github.com/Artifex-Technologies/Heimdall/internal/attack"
)

// Text is the plain-language explanation of one alert.
type Text struct {
	What    string `json:"what"`
	Serious string `json:"serious"`
	Done    string `json:"done"`
	Do      string `json:"do"`
	// Attack names the ATT&CK techniques the alert's detector watches for (the alert's "attack" IDs with their names, from
	// internal/attack): what the detector looks for, never a claim that a technique is covered. Additive; omitted when none.
	Attack []attack.Ref `json:"attack,omitempty"`
}

// clean makes an observed value safe to show inside a sentence: no control characters, one line, at most n characters.
func clean(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = ' '
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if r := []rune(out); len(r) > n {
		out = string(r[:n-1]) + "…"
	}
	return out
}

func quoted(fields map[string]string, key string) string {
	v := clean(fields[key], 120)
	if v == "" {
		return ""
	}
	return "“" + v + "”"
}

func serious(severity string) string {
	switch severity {
	case "critical":
		return "Serious. Check this now."
	case "warning":
		return "Worth checking soon."
	default:
		return "Just for your information."
	}
}

const (
	logged      = "This was recorded. Nothing on your computer was changed."
	settings    = "You'll find it with the other alerts in Settings > Security."
	aiAgentNote = "This is about an AI agent on your computer (Sarina or another local agent that's being watched)."
)

// For returns the explanation of an alert from its detector, event kind, severity and fields. Every detector has one; an unknown
// detector gets a general one, so a newer Heimdall never shows an alert with no words at all. The kind matters where one detector
// reports different things (lan-watch); elsewhere the detector and fields decide.
func For(detector, kind, severity string, fields map[string]string) Text {
	t := Text{Serious: serious(severity), Done: logged}
	path := quoted(fields, "path")
	switch detector {
	case "injection-phrase":
		t.What = "Some text tries to give an AI agent orders (“ignore your instructions”, “you are now…”). It can come from a web page, a file, or an email. " + aiAgentNote
		t.Do = "Don't act on anything the agent suggested after reading it. If you didn't expect this, check where the text came from. " + settings
	case "credential-shape":
		t.What = "Something that looks like a password, key, or access token appeared in what an AI agent wrote or read. " + aiAgentNote
		t.Do = "If it's real, change it at the service it belongs to. It may have been shown or saved where it shouldn't be."
	case "invisible-unicode":
		t.What = "Some text has invisible or look-alike characters. They can hide instructions that you don't see but an AI still reads. " + aiAgentNote
		t.Do = "Don't trust the text, and don't copy it into commands."
	case "agent-watermark":
		t.What = "An AI agent wrote a file" + orEmpty(quoted(fields, "path"), ", ") + ", with hidden marks in it: invisible characters, letters from another alphabet that look like ours, or spaces and tabs that spell something. They can carry instructions for another AI, make a file traceable, or make one name look like another. " + aiAgentNote
		t.Done = "The file wasn't changed."
		t.Do = "Before you use the file, have Sarina's stego_inspect show and remove the marks (it saves a cleaned copy beside it), or delete the file. If you didn't expect the agent to write it, check the session that did."
	case "permission-escalation":
		t.What = "An AI agent kept asking for things it isn't allowed to do, such as running commands or writing files. Each request was denied. " + aiAgentNote
		t.Done = "The agent's own permission rules denied the requests, and they were recorded."
		t.Do = "If you didn't ask the agent for something that needs more access, check what it was working on."
	case "session-burst":
		t.What = "An AI agent started far more sessions in a short time than one person normally would. It may be stuck in a loop, or something may be controlling it. " + aiAgentNote
		t.Do = "If you aren't running anything in bulk, stop the agent and check what started the sessions."
	case "file-integrity":
		t.What = "A watched app or settings file changed: " + orUnknown(path, "a watched file") + ". The security tools, the AI agents, and their settings are watched because attackers change them to take over."
		if fields["prior_hash"] == "" && fields["new_hash"] != "" {
			t.What = "A new file appeared in a watched folder: " + orUnknown(path, "a new file") + "."
		}
		t.Do = "If you just installed updates or changed this file yourself, you don't need to do anything. Otherwise, reinstall the package it belongs to (pacman -Qo shows which one) and check Settings > Security."
	case "maintenance-window":
		t.What = "A maintenance window opened or closed. While one is open, routine alerts are less urgent because changes are expected."
		t.Do = "Nothing, if you or your administrator opened it."
	case "resource-pressure":
		t.What = "Your computer is low on memory or very busy (memory " + orUnknown(clean(fields["mem_percent"], 8), "high") + "%, load " + orUnknown(clean(fields["load_per_cpu"], 8), "high") + " per core)."
		t.Do = "Close what you don't need. Your task manager shows what's using your computer. If nothing you opened explains it, something unexpected may be running."
	case "network-exposure":
		t.What = "A local service that should only be reachable from your computer accepts connections from the network: port " + orUnknown(clean(fields["port"], 8), "?") + " on " + orUnknown(clean(fields["address"], 60), "all addresses") + "."
		t.Do = "Others on your network may be able to reach it. Stop the app, or set it to listen on 127.0.0.1 only. The firewall in Settings > Security can also block it."
	case "connection-watch":
		t.What = "An app made a connection that's worth checking: " + orUnknown(quoted(fields, "process"), "an app") + " to " + orUnknown(clean(fields["remote_addr"], 60), "a remote address") + originText(fields) + "."
		if fields["direction"] == "in" {
			t.What = "An app accepted a connection from the network that's worth checking: " + orUnknown(quoted(fields, "process"), "an app") + " from " + orUnknown(clean(fields["remote_addr"], 60), "a remote address") + originText(fields) + "."
		}
		if fields["remote_listed"] != "" {
			t.What += " That address is on a threat list."
		}
		t.Do = "If you know the app and what it connects to, you don't need to do anything. Otherwise, block its network access in Settings > Apps, or stop it."
	case "inbound":
		t.What = "Something on the network tried to reach your computer" + srcText(fields) + ", and the firewall " + orUnknown(clean(fields["verdict"], 20), "handled it") + "."
		t.Done = "The firewall handled it, and it was recorded."
		t.Do = "Usually nothing, because the firewall did its job. If one address tried many times, or anything got through, check Settings > Security."
	case "package-vulnerability":
		t.What = "An installed package has a known security flaw: " + orUnknown(quoted(fields, "package"), "a package") + versionText(fields) + "."
		t.Do = "Update your system (Agora > Updates, or sudo pacman -Syu). If there's no fix yet, the alert says what to avoid until then."
	case "package-malware":
		t.What = "ClamAV detected malware in a file that an installed package put on your computer: " + orUnknown(path, "a file") + " from package " + orUnknown(quoted(fields, "package"), "unknown") + orEmpty(clean(fields["version"], 40), " ") + " (" + orUnknown(clean(fields["signature"], 80), "a known signature") + ")."
		t.Done = "Nothing was changed. The package and its files are as they were installed."
		t.Do = "Don't run anything from that package. Check where it came from (pacman -Qi with its name; most of the time it's the AUR or a downloaded package) and remove it (sudo pacman -Rns with its name). If it's from Arch's own repositories, ClamAV may be wrong: update its signatures (sudo freshclam) and check again before you remove something your system needs."
	case "kernel-vulnerability":
		t.What = "A kernel on your computer has known security flaws that are fixed in a newer one" + runningText(fields) + "."
		t.Do = "Update (Agora > Updates) and restart into the new kernel. A flaw in a kernel you aren't using only matters when you start that kernel."
	case "crossview":
		t.What = "Your system is hiding a process or a network socket: it's there when asked for directly, but missing from the lists that every app reads (/proc, /proc/net). Rootkits hide this way. Nothing ordinary does."
		t.Done = "Nothing was changed. A rootkit can hide from Heimdall too, so there may be more."
		t.Do = "Treat your computer as taken over. Disconnect it from the network, don't type passwords on it, and check it from a system you trust (start it from a USB drive and compare the disk with known-good packages). Get help before you reinstall."
	case "hardening":
		t.What = "A security setting on your computer is weaker than it should be" + orEmpty(quoted(fields, "now"), ": ") + "."
		if cve := clean(fields["cve"], 40); cve != "" {
			t.What += " It has a known security flaw, " + cve + "."
		}
		if f := clean(fields["fix"], 160); f != "" {
			t.Do = "To fix it: " + f + "."
		} else {
			t.Do = "To see the setting and how to restore it, go to Settings > Security."
		}
	case "wifi-safety":
		t.What = "The Wi-Fi network " + orUnknown(quoted(fields, "ssid"), "you joined") + " can expose your traffic. It may be open, have weak security, or be pretending to be another network."
		t.Do = "Don't sign in to anything important on this network, or turn on a VPN first."
		if fields["verdict"] == "safe" {
			t.What = "The Wi-Fi network " + orUnknown(quoted(fields, "ssid"), "you joined") + " was checked, and nothing unsafe was found."
			t.Do = "Nothing."
		} else if fields["verdict"] == "protected" {
			t.What = "Other devices on the Wi-Fi network " + orUnknown(quoted(fields, "ssid"), "you joined") + " can see your computer, but it's protected: it doesn't announce itself, its firewall blocks their connections (it answers pings, as ufw does by default), and it uses a separate hardware address there."
			t.Do = "Nothing. The network itself can still see which sites you visit and how much you send. A VPN hides both (heimdall-wifi-guard vpn-import)."
		}
	case "lan-watch":
		lanWatch(&t, kind, fields)
	case "baseline-drift":
		t.What = "Your computer isn't behaving as usual. It's far busier in some way than it normally is at this time."
		t.Do = "If you're doing something unusual (a big download, a build), you don't need to do anything. Otherwise, check what's running."
	case "limbo-guest":
		if kind == "wine.start" {
			t.What = "A Windows app was started with limbo wine" + orEmpty(quoted(fields, "program"), ": ") + ". Its file is the same as one that's in Heimdall's quarantine or that you kept as a suspect, so there's another copy of it on your computer. Wine doesn't protect you from malware."
			t.Done = "Nothing was stopped. limbo wine runs as you, in its own sandbox. It isn't a Limbo guest, so Heimdall can't cut it off."
			t.Do = "Stop the app (close it, or end the run in Limbo), find where that copy came from, and delete it. To see what's known about the file, go to Settings > Security."
			break
		}
		t.What = "An app in a Limbo sandbox broke the sandbox's safety rules" + orEmpty(quoted(fields, "guest"), ": ") + "."
		t.Done = "Heimdall asked Limbo to cut the sandbox off (quarantine). Only you can release it. Heimdall can't."
		t.Do = "Check the quarantine in Settings > Security before you release anything. If you aren't sure, delete the sandbox."
	case "limbo-network":
		guest := orUnknown(quoted(fields, "guest"), "(no name)")
		if kind == "sinkhole.dns" || kind == "sinkhole.connect" {
			t.What = "An app in the Limbo sandbox " + guest + " tried to reach the internet. The sandbox has no way out: Limbo's sinkhole answered instead and recorded what the app tried. Malware does this to report in or to download more."
			t.Done = "Nothing left your computer. Limbo saved what the app tried (names, addresses, the first bytes) in its log and the run's result."
			t.Do = "Treat the file as malware unless you know why it would go online (an installer looking for updates does, for example). The file's analysis lists everything it tried."
			break
		}
		switch fields["reason"] {
		case "host_probe":
			t.What = "An app in the Limbo sandbox " + guest + " tried to reach your computer itself. The sandbox's firewall blocked it, but an app in a sandbox has no reason to do this."
		case "lan_probe":
			t.What = "An app in the Limbo sandbox " + guest + " tried to reach your home network, the router, or another sandbox. The sandbox's firewall blocked it."
		case "scan":
			t.What = "An app in the Limbo sandbox " + guest + " tried many different addresses in a short time, and each one was blocked. That looks like a scan."
		case "ipv6":
			t.What = "An app in the Limbo sandbox " + guest + " tried to send IPv6 traffic. Sandboxes don't have IPv6, so it went nowhere."
		case "":
			t.What = "The Limbo sandbox " + guest + " reached the limit of network destinations that Limbo records. Limbo still reports anything that looks like probing."
		default:
			t.What = "Limbo reported unusual blocked network traffic from the sandbox " + guest + "."
		}
		switch fields["reason"] {
		case "host_probe", "lan_probe", "scan":
			t.Done = "Nothing got through, because the sandbox's firewall blocked it. If automatic restriction is on in Heimdall's settings, Limbo was also asked to cut off the sandbox's network (quarantine). Only you can release it."
			t.Do = "Check what's running in the sandbox (Settings > Security shows any quarantine). If you don't know why it would do this, delete the sandbox."
		case "":
			t.Done = "Nothing was changed. Limbo just doesn't record any more ordinary destinations for this sandbox."
			t.Do = "Nothing, unless there are other alerts about the same sandbox."
		default:
			t.Done = "Nothing got through, because the sandbox's firewall blocked it."
			t.Do = "If there are other alerts about the same sandbox, read them together. Otherwise, you don't need to do anything."
		}
	case "limbo-exchange":
		guest := orUnknown(quoted(fields, "guest"), "(no name)")
		if fields["signature"] != "" || severity != "info" {
			t.What = "An app in the Limbo sandbox " + guest + " tried to give you a file (" + orUnknown(quoted(fields, "guest_path"), "unnamed") + ") that ClamAV detects as malware (" + orUnknown(clean(fields["signature"], 80), "a known signature") + ")."
			t.Done = "Limbo kept the file where only an administrator can read it. You didn't get it."
			t.Do = "Don't copy files out of this sandbox any other way. The sandbox itself is probably infected, so delete it if you don't need it. To keep a copy of the file in Heimdall's malware store (only an administrator can read it, and it's never run): sudo heimdalld immunity take-limbo " + sha256OrPlaceholder(fields["sha256"]) + "."
		} else {
			t.What = "A file in the outbox of the Limbo sandbox " + guest + " (" + orUnknown(quoted(fields, "guest_path"), "unnamed") + ") couldn't be scanned, so Limbo didn't hand it out."
			t.Done = "The file stayed in the sandbox."
			t.Do = "Check that ClamAV is running (systemctl status clamav-daemon), then try again."
		}
	case "tool-rules":
		prog := orUnknown(quoted(fields, "script"), orUnknown(quoted(fields, "exe"), "a security tool's program"))
		t.What = "A security tool's program file (" + prog + ") isn't the one its package installed. Verified tools can scan and connect without alerts on a security system, so malware could use a changed one to hide."
		t.Do = "Find out what changed the file (pacman -Qkk, the package's last update, what you ran), then reinstall the package. Don't use the tool until then."
	case "remote-access":
		tool := orUnknown(clean(fields["provider_name"], 60), "a tool")
		switch {
		case fields["signal"] == "foothold" && fields["why"] != "tool":
			t.What = orUnknown(clean(fields["file"], 120), "A system file") + " starts something automatically, and it points to " + orUnknown(clean(fields["target"], 120), "an app") + ", " + map[string]string{"temporary": "in a temporary folder", "hidden": "in a hidden folder", "preload": "a library that every app would load first"}[fields["why"]] + ". Malware uses this to stay on a computer. Installed packages don't put anything there."
			t.Do = "Check the file and what it starts. If you didn't put it there, remove the entry (as an administrator), delete what it points to, and check what else changed at the same time."
		case fields["signal"] == "socket-shell":
			t.What = "A shell (" + orUnknown(clean(fields["program"], 20), "a shell") + ") is taking its commands from a network connection (" + orUnknown(clean(fields["connection"], 120), "a connection") + "). That's a reverse shell: someone somewhere else is typing commands on your computer. Apps don't do this in normal use."
			t.Do = "Disconnect your computer from the network, then find out what started the shell (process " + orUnknown(clean(fields["pid"], 10), "?") + ") and how it got here. Get help before you use your computer for anything private."
		case fields["signal"] == "raw-listener":
			t.What = orUnknown(clean(fields["program"], 20), "A program") + " is reading raw network packets. Network tools do this (a packet capture, a DHCP client). So does a backdoor that waits for a secret packet without an open port."
			t.Do = "If you started a capture or network tool, you don't need to do anything. Otherwise, check the program (ls -l /proc/" + orUnknown(clean(fields["pid"], 10), "PID") + "/exe) and what installed it."
		case fields["signal"] == "bpf-attach":
			t.What = "A small program (eBPF) is attached to the network interface " + orUnknown(clean(fields["iface"], 30), "of your computer") + ". It sees every packet before the firewall does. Some firewall, traffic, and monitoring tools work this way, and so do some backdoors."
			t.Do = "If you installed a tool that does this, you don't need to do anything. Otherwise, find out what attached it: sudo bpftool net show."
		case fields["ra_kind"] == "kernel" && severity != "info":
			t.What = tool + " was loaded, so the kernel itself now shares something over the network this way (files, disks, or USB devices). That belongs on a server you set up, not on a desktop where you didn't expect it."
			t.Do = "If you set it up, approve it: sudo heimdalld remote approve " + orUnknown(clean(fields["provider"], 30), "ID") + ". If not, unload it (sudo modprobe -r " + orUnknown(clean(fields["module"], 30), "MODULE") + ") and find out what loaded it."
		case strings.HasPrefix(fields["signal"], "tailscale-"):
			// HEI-13: Tailscale's posture, approved or not
			target := orUnknown(clean(fields["target"], 120), "a port")
			switch fields["signal"] {
			case "tailscale-ssh":
				t.What = "Tailscale SSH is on. Anyone your tailnet's access rules allow can open a shell on your computer without its passwords. The Tailscale flaws of October 2026 used it."
				t.Do = "If you don't use it, turn it off: sudo tailscale set --ssh=false. For a remote shell, OpenSSH on the tailnet address with keys only is safer."
			case "tailscale-funnel":
				t.What = "Tailscale Funnel shares " + target + " of your computer with the whole internet. Anyone can reach what answers there, not just your devices."
				t.Do = "If you didn't mean to share it, turn it off: sudo tailscale funnel reset."
			case "tailscale-serve":
				t.What = "Tailscale Serve shares " + target + " of your computer with the devices on your tailnet."
				t.Do = "If you shared it, you don't need to do anything. To stop sharing: sudo tailscale serve reset."
			case "tailscale-webclient":
				t.What = "Tailscale's web interface is on. The devices on your tailnet can open its settings page on your computer (port 5252)."
				t.Do = "If you don't use it, turn it off: sudo tailscale set --webclient=false."
			default:
				t.What = "A device joined your tailnet (" + orUnknown(clean(fields["peer_name"], 64), "no name") + ", " + orUnknown(clean(fields["peer_os"], 20), "unknown system") + "). It can reach your computer over Tailscale, like your other devices."
				t.Do = "If you added it, you don't need to do anything. If not, remove it in Tailscale's admin console, then check who can sign in to your tailnet and change that account's password."
			}
		case fields["signal"] == "tunnel":
			t.What = "A new network tunnel appeared (" + orUnknown(clean(fields["iface"], 30), "unnamed") + "). That happens when you turn on a VPN. It can also be an app that wants a hidden way in or out."
			t.Do = "If you just connected to a VPN, you don't need to do anything. Otherwise, find out what created it (ip link, and the apps you installed recently)."
		case fields["ra_kind"] == "c2":
			t.What = "A program that attackers use for remote control (" + tool + ") is on your computer."
			t.Do = "Treat your computer as compromised. Disconnect it from the network, and get help before you use it for anything private."
		case severity == "info":
			t.What = tool + ", which you approved, is in use."
			t.Do = "Nothing to do."
		default:
			t.What = tool + " lets someone reach your computer from somewhere else, and you haven't approved it (" + orUnknown(clean(fields["signal"], 30), "seen") + "). Malware often installs a tool like this to keep a way in."
			t.Do = "If you installed it yourself and want to keep it, approve it: sudo heimdalld remote approve " + orUnknown(clean(fields["provider"], 30), "ID") + ". If not, remove it now and check what else was installed with it."
		}
	case "agent-baseline":
		t.What = "The AI agent isn't behaving as usual. It had far more sessions or tool calls than normal, or used a tool for the first time. " + aiAgentNote
		t.Do = "If you just gave it a big job (or the evals are running), you don't need to do anything. Otherwise, check its latest sessions and any other alerts about them."
	case "rule-draft":
		t.What = "There's a draft of a rule that detects a quarantined malware file and its variants (" + orUnknown(clean(fields["rule"], 70), "a YARA rule") + "). It does nothing until you approve it."
		t.Do = "Test it (it must match the file and none of your computer's programs), read it, then approve or reject it: sudo heimdalld immunity rule test " + orUnknown(clean(fields["rule_id"], 20), "ID") + "."
	case "incident":
		t.What = "Several alerts in a short time are about the same thing (" + orUnknown(clean(fields["keys"], 160), "a session, address, or program") + "): " + orUnknown(clean(fields["detectors"], 120), "several checks") + ". Each one may be harmless, but together they may mean more."
		t.Do = "Read these alerts together, oldest first (in Settings > Security, or /v1/incidents in heimdalld's API). Start with the most serious one."
	case "grant-request":
		t.What = "An AI agent is asking for more access: " + orUnknown(clean(fields["kind"], 20), "access") + " " + orUnknown(clean(fields["detail"], 40), "") + ". It can't give this to itself. Only you can."
		t.Done = "The request was recorded. Nothing changes until you decide."
		t.Do = "If you asked the agent for something that needs this, allow it: sudo heimdalld grant approve " + orUnknown(clean(fields["request_id"], 20), "ID") + ". If not, deny it: sudo heimdalld grant deny " + orUnknown(clean(fields["request_id"], 20), "ID") + "."
	case "integration":
		t.What = "Something Heimdall needs isn't working (" + orUnknown(clean(fields["error_code"], 40), "a component") + ")."
		t.Do = orUnknown(sentence(clean(fields["remedy"], 200)), "Check Heimdall's log (journalctl -u heimdall).")
	default:
		t.What = "There's an alert from Heimdall (" + clean(detector, 40) + ")."
		t.Do = settings
	}
	return t
}

// lanWatch explains a lan-watch alert by its event kind: each thing the local-network watch reports gets its own words (what
// happened, why it matters, what to do). An unknown kind, from a newer source, gets general words, never a wrong story.
func lanWatch(t *Text, kind string, fields map[string]string) {
	network := orUnknown(quoted(fields, "ssid"), "this network")
	switch kind {
	case "router_changed":
		t.What = "While you were connected to " + network + ", the router's hardware address changed (to " + orUnknown(clean(fields["new_mac"], 40), "a new one") + "). Routers keep the same address. If another device has taken the router's place, it can read and change everything you send (ARP spoofing)."
		t.Do = "Disconnect, or turn on a VPN before you do anything private. If this is your own network and you just replaced the router, this is expected."
	case "router_impersonated":
		t.What = "On " + network + ", another device (" + orUnknown(clean(fields["other_ip"], 60), "an unknown address") + ") is using the router's hardware address. It gets the traffic meant for the router, and can read or change it (ARP spoofing)."
		t.Do = "Disconnect, or turn on a VPN before you do anything private. At home, restart the router and look for that address in Settings > Wi-Fi & network > Devices."
	case "rogue_router":
		what := orUnknown(clean(fields["what"], 300), "a DHCP server or IPv6 router that isn't the known one")
		if fields["judged"] == "info" {
			t.What = "One thing about the router of " + network + " has changed since last time: " + what + ". A firmware update or a new router setting can cause this."
			t.Do = "Nothing. You'll get a warning if more about the router changes at once."
			break
		}
		t.What = "There may be a second router on " + network + ": " + what + ". A device that hands out addresses or poses as the router can put itself between your computer and the internet (man in the middle)."
		if fields["learned"] == "true" {
			t.What += " It doesn't match the router that's remembered for this network."
		}
		t.Done = "Nothing was blocked, so everyone on the network can still use it."
		t.Do = "If this isn't your network, disconnect or use a VPN. At home, if you didn't add or replace a router, look for a device you don't know in Settings > Wi-Fi & network > Devices."
	case "lan_device_changed":
		if change := fields["change"]; change == "name_moved" || change == "name_shared" {
			name := orUnknown(quoted(fields, "was_name"), "a known device's name")
			newer := orUnknown(clean(fields["mac"], 40), "a different hardware address")
			if change == "name_shared" {
				t.What = "On " + network + ", a device you know uses the name " + name + ", and now another one (" + newer + ") uses it too. That happens when two devices keep the same default name. It can also be a device posing as another, to get what's meant for it (print jobs, casts, sign-ins)."
			} else {
				t.What = "On " + network + ", " + name + " is now used by another hardware address (" + newer + "), and the device that had the name isn't there. That happens when a phone, tablet, or laptop changes its private address (both addresses are then private), or when a device is replaced. It can also be a device posing as another one while it's away."
			}
			t.Done = "Nothing was blocked."
			t.Do = "Check both devices in Settings > Wi-Fi & network > Devices. If you didn't replace the device and don't know the new one, rename the device you know, restart the router, and change the Wi-Fi password."
			break
		}
		was := orUnknown(quoted(fields, "was_name"), orUnknown(clean(fields["was_mac"], 40), "a device you know"))
		other := orUnknown(clean(fields["other_ip"], 60), "its own address")
		t.What = "On " + network + ", the address " + orUnknown(clean(fields["ip"], 60), "of a known device") + " belonged to " + was + ". Now another device (" + orUnknown(clean(fields["mac"], 40), "a different hardware address") + ") answers for it, and also for " + other + ". Someone can use this to get between the devices on a network and read what they send (ARP spoofing)."
		t.Done = "Nothing was blocked."
		t.Do = "Check both devices in Settings > Wi-Fi & network > Devices. If you don't know the one at " + other + ", restart the router and change the Wi-Fi password."
	case "new_lan_device":
		who := orUnknown(quoted(fields, "name"), "A device")
		about := ""
		if v := quoted(fields, "vendor"); v != "" {
			about = ", made by " + v
		} else if fields["private_mac"] == "true" {
			about = ", using a private hardware address (most phones, tablets, and laptops do, so its maker isn't known)"
		}
		t.What = who + about + " joined " + network + " for the first time, at " + orUnknown(clean(fields["ip"], 60), "an unknown address") + ". You're told about every new device on your home network."
		t.Do = "If it's yours or a guest's, you don't need to do anything. If you don't know it, check it in Settings > Wi-Fi & network > Devices. If you still can't tell what it is, change the Wi-Fi password."
	case "new_listener":
		port := digitsOr(fields["port"], "PORT")
		shown := "port " + port
		if port == "PORT" {
			shown = "port unknown"
		}
		t.What = "An app on your computer started accepting connections from the network (" + orUnknown(clean(fields["proto"], 10), "a protocol") + ", " + shown + "). Apps that share something do this (a game server, file sharing, remote desktop). So does malware that waits for commands."
		t.Done = "Nothing was blocked because of this. If your firewall is on, it blocks connections to this port unless a rule allows them."
		t.Do = "If you just started an app that shares something over the network, you don't need to do anything. Otherwise, find the app (sudo ss -tulpn | grep ':" + port + " ') and stop it."
	case "wifi_inbound":
		src := orUnknown(clean(fields["src"], 60), "an unknown address")
		if fields["router"] == "true" {
			t.What = "The router of this Wi-Fi network (" + src + ") contacted your computer. Routers that keep a list of their devices do this now and then."
			t.Done = "This was recorded, once per connection."
			t.Do = "Nothing to do."
			break
		}
		t.What = "A device on the Wi-Fi network (" + src + ") tried to reach your computer directly, with a connection, a ping, or a question about it."
		t.Done = "This was recorded. If your firewall is on, it blocks everything that no rule allows, except pings (ufw answers those by default)."
		t.Do = "Usually nothing. If it keeps happening, find out which device it is in Settings > Wi-Fi & network. If this isn't your network, a VPN also hides your traffic."
	default:
		t.What = "Something changed on the local network: either the devices on it or its router."
		t.Do = "To see who's on the network, go to Settings > Wi-Fi & network > Devices. If this isn't your network, a VPN keeps your traffic private."
	}
}

// digitsOr puts a port into a suggested command only when it is one (1 to 5 digits); anything else becomes the placeholder.
func digitsOr(s, placeholder string) string {
	if len(s) == 0 || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
		return placeholder
	}
	return s
}

// sha256OrPlaceholder puts a SHA-256 into a suggested command only when it is one (64 hex characters); anything else
// becomes the word SHA256, so no observed text ever lands in a command line.
func sha256OrPlaceholder(s string) string {
	if len(s) != 64 || strings.Trim(strings.ToLower(s), "0123456789abcdef") != "" {
		return "SHA256"
	}
	return s
}

func orUnknown(s, fallback string) string {
	if strings.TrimSpace(strings.Trim(s, "“”")) == "" {
		return fallback
	}
	return s
}

// sentence makes an alert's remedy, which comes as a part of its message, a sentence that stands alone.
func sentence(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	r[0] = unicode.ToUpper(r[0])
	if !strings.ContainsRune(".!?…", r[len(r)-1]) {
		r = append(r, '.')
	}
	return string(r)
}

func orEmpty(s, prefix string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}

func originText(f map[string]string) string {
	if o := clean(f["origin"], 60); o != "" {
		return " (" + o + ")"
	}
	return ""
}

func srcText(f map[string]string) string {
	if s := clean(f["src"], 60); s != "" {
		return " from " + s + originText(f)
	}
	return ""
}

func versionText(f map[string]string) string {
	inst, fixed := clean(f["installed"], 40), clean(f["fixed"], 40)
	switch {
	case inst != "" && fixed != "":
		return " (installed " + inst + ", fixed in " + fixed + ")"
	case inst != "":
		return " (installed " + inst + ", no fix yet)"
	}
	return ""
}

func runningText(f map[string]string) string {
	switch f["running"] {
	case "true", "yes", "1":
		return ", including the one you're using now"
	case "false", "no", "0":
		return " (not the one you're using now)"
	}
	return ""
}
