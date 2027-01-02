package detect

import (
	"strings"
	"sync"
	"time"
)

// RemoteAccessDetector judges the remote-access signals (rasource's "remote_access" events, and "new_connection" events the
// connection watcher tagged with ra_provider):
//
//	critical  a remote-access, tunnel or remote-desktop tool the owner has not approved is installed, has its interface, or holds
//	          a connection; a command-and-control implant always (it can never be approved)
//	warning   a new tunnel interface that no catalog tool explains (a VPN the owner set up looks the same: approve by name later)
//	info      an approved tool doing what it does
//
// The kernel's side (HEI-12): a shell reading its commands from a network socket is critical and can never be approved (a
// reverse shell); a program outside the usual ones reading raw packets is a warning (a backdoor can wait for a secret
// packet with no open port); a kernel module that makes the kernel serve the network is critical unless approved.
//
// One alert per provider and signal (and process) per Cooldown, so a tool talking to many servers is one alert, not dozens.
type RemoteAccessDetector struct {
	Approved func(id string) bool
	Cooldown time.Duration
	mu       sync.Mutex
	last     map[string]time.Time
}

func NewRemoteAccessDetector(approved func(string) bool) *RemoteAccessDetector {
	return &RemoteAccessDetector{Approved: approved, Cooldown: time.Hour}
}

func (d *RemoteAccessDetector) ID() string { return "remote-access" }

func (d *RemoteAccessDetector) Inspect(e Event) []Finding {
	provider, kind, signal := e.Fields["provider"], e.Fields["ra_kind"], e.Fields["signal"]
	switch e.Kind {
	case "remote_access":
	case "new_connection":
		provider, kind, signal = e.Fields["ra_provider"], e.Fields["ra_kind"], "connection:"+e.Fields["ra_signal"]
		if provider == "" {
			return nil
		}
	default:
		return nil
	}
	key := provider + "|" + signal + "|" + e.Fields["iface"] + "|" + e.Fields["pid"] + "|" + e.Fields["file"] + "|" + e.Fields["target"]
	d.mu.Lock()
	if d.last == nil {
		d.last = map[string]time.Time{}
	}
	if t, ok := d.last[key]; ok && time.Since(t) < d.Cooldown {
		d.mu.Unlock()
		return nil
	}
	d.last[key] = time.Now()
	d.mu.Unlock()
	switch signal {
	case "socket-shell":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Event: e, Summary: e.Text +
			". That's a reverse shell: someone somewhere else is typing commands on your computer"}}
	case "raw-listener":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: e.Text +
			". An app that does this can wait for a secret packet without an open port, as backdoors like BPFDoor do. A packet capture or network tool you started does it too"}}
	case "bpf-attach":
		// HEI-78: an eBPF program on an interface (XDP, tc)
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: e.Text +
			". It sees every packet before the firewall does, and it can wait for a secret one without an open port, as some backdoors do. A firewall, traffic, or monitoring tool you installed (XDP or tc) does this too"}}
	// HEI-13: Tailscale's posture (the Rust daemon's sources/tailscale.rs), said whether or not Tailscale is approved: an
	// approved tool can still open more than its owner meant
	case "tailscale-ssh":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: e.Text +
			". Anyone your tailnet's rules allow can open a shell on your computer, and the Tailscale flaws of October 2026 used it. To turn it off: sudo tailscale set --ssh=false"}}
	case "tailscale-funnel":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: e.Text +
			". Anyone on the internet can reach it, not just your devices. If you didn't mean to do that, turn it off: sudo tailscale funnel reset"}}
	case "tailscale-serve":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Event: e, Summary: e.Text + ". The devices on your tailnet can reach it"}}
	case "tailscale-webclient":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: e.Text +
			". The devices on your tailnet can open Tailscale's settings page here. To turn it off: sudo tailscale set --webclient=false"}}
	case "tailscale-new-peer":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: e.Text +
			". If you didn't add it, remove it in Tailscale's admin console and check who can sign in to your tailnet"}}
	case "foothold":
		// HEI-11: what starts by itself. A catalog tool goes through the approvals below.
		switch e.Fields["why"] {
		case "temporary":
			return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Event: e, Summary: e.Text +
				". Malware uses a temporary folder like this to start automatically and stay on a computer. Installed packages don't put anything there"}}
		case "hidden":
			return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: e.Text +
				". It's unusual for something in a hidden folder to start automatically, and malware hides there"}}
		case "preload":
			return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: e.Text +
				". This library's code then runs first in every app. Few computers need that"}}
		}
	}
	if provider == "" {
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Summary: e.Text + ". It isn't from any tunnel tool that Heimdall knows", Event: e}}
	}
	name := e.Fields["provider_name"]
	if name == "" {
		name = provider
	}
	if kind != "c2" && d.Approved != nil && d.Approved(provider) {
		return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Summary: e.Text + " (" + name + ", which you approved)", Event: e}}
	}
	if kind == "c2" {
		return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Summary: e.Text + ". " + name + " is malware that lets an attacker control your computer", Event: e}}
	}
	if kind == "kernel" {
		return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Summary: e.Text + ". The kernel itself now shares something over the network this way. If you set it up, approve it: sudo heimdalld remote approve " + provider + ". If not, find out what loaded it", Event: e}}
	}
	if strings.HasSuffix(signal, "gomod-dep") {
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Summary: e.Text + ". The app contains code from " + name + ", so it may open its own " + kind + "", Event: e}}
	}
	return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Summary: e.Text + ". " + name + " is a remote access tool you haven't approved", Event: e}}
}
