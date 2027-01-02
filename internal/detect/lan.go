package detect

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Devices reaching for this computer over Wi-Fi are listed (info: Security's list, no notification; the owner's decision,
// 2026-11-22: devices ask about others all the time), at most inboundListedPerHour an hour. sweepDevices different ones
// within sweepWindow look like a sweep of the network (one device with made-up addresses, or someone scanning it): that is
// a warning, once an hour. One device trying many ports is the inbound detector's port scan (ufw's blocks).
const (
	inboundListedPerHour = 30
	sweepDevices         = 6
	sweepWindow          = 10 * time.Minute
)

// LANDetector reads the local-network watches: the router of an untrusted Wi-Fi network changing or being imitated (critical:
// ARP spoofing puts someone between this computer and the internet), and a program starting to listen for connections from the
// network (warning: the firewall blocks it unless a rule allows it, but it should be known), a device new to a trusted home
// network (warning: the owner wants to know who joins, internal/lan), and a device on a Wi-Fi network trying to reach this
// computer (on every network but home, trusted ones too: heimdall-wifi-guard's quiet table, which logs it, is not loaded at
// home; info, once per device an hour, at most inboundListedPerHour devices an hour; a warning when sweepDevices of them come
// within sweepWindow). The hours are kept in memory, so they start again when heimdalld restarts.
type LANDetector struct {
	// sinkholes are the Limbo guests' sinkhole responders running now (HEI-6), by the gateway address each listens on: the
	// "proto/port" keys it serves (its DNS port over UDP and TCP, its TCP and UDP ports). A listener there is Limbo's own.
	sinkholes      map[string]map[string]bool
	inboundSeen    map[string]time.Time // per device: when it was last reported
	inboundTimes   []time.Time          // the devices of the last hour
	inboundSwept   bool                 // the sweep warning was given, at inboundSweptAt
	inboundSweptAt time.Time
}

func NewLANDetector() *LANDetector { return &LANDetector{} }

func (d *LANDetector) ID() string { return "lan-watch" }

func (d *LANDetector) Inspect(e Event) []Finding {
	f := e.Fields
	switch e.Kind {
	case "router_changed":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Event: e, Summary: fmt.Sprintf(
			"On %q, the router's hardware address changed from %s to %s while you were connected. Someone may be impersonating the router (ARP spoofing). Disconnect, or make sure your VPN is on",
			f["ssid"], f["expected_mac"], f["new_mac"])}}
	case "router_impersonated":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Event: e, Summary: fmt.Sprintf(
			"On %q, %s is using the router's hardware address %s. That's a sign of ARP spoofing. Disconnect, or make sure your VPN is on",
			f["ssid"], f["other_ip"], f["expected_mac"])}}
	case "rogue_router":
		// a second DHCP server or IPv6 router, or a trusted network's router fingerprint changing (netsource.RogueRouterWatcher):
		// "judged" by the source from how many signals changed at once. Nothing is blocked (the owner's rule: warn and explain).
		where := "the network on " + f["iface"]
		if f["ssid"] != "" {
			where = fmt.Sprintf("%q", f["ssid"])
		}
		if f["judged"] == "info" {
			return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Event: e, Summary: fmt.Sprintf(
				"On %s, one thing about the router has changed since last time: %s. It may be a firmware update or a new setting. You'll get a warning if more changes at once",
				where, f["what"])}}
		}
		sev, advice := SeverityWarning, "If this isn't your network, disconnect or make sure your VPN is on"
		if f["judged"] == "critical" {
			sev = SeverityCritical
		}
		if f["learned"] == "true" {
			advice = "This doesn't match the router that's remembered for this network. If you didn't replace the router, disconnect or make sure your VPN is on (a new router is accepted after 3 connections)"
		}
		return []Finding{{DetectorID: d.ID(), Severity: sev, Event: e, Summary: fmt.Sprintf(
			"On %s: %s (confidence %s). Another device may be posing as the router to see or change your traffic (man in the middle). Nothing was blocked. %s",
			where, f["what"], f["confidence"], advice)}}
	case "lan_device_changed":
		if f["change"] == "name_moved" || f["change"] == "name_shared" {
			return d.nameChanged(e)
		}
		// a known device's address answered by another device that also answers for its own (internal/lan.Takeovers)
		was := f["was_mac"]
		if f["was_name"] != "" {
			was = f["was_name"] + " (" + f["was_mac"] + ")"
		}
		return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Event: e, Summary: fmt.Sprintf(
			"On %q, the address %s of %s is now answered by the hardware address %s, which also answers for %s. Someone can use this to get between the devices on a network (ARP spoofing). Nothing was blocked. Check the devices in Settings > Wi-Fi & network > Devices. If you don't know %s, restart the router and change the Wi-Fi password",
			f["ssid"], f["ip"], was, f["mac"], f["other_ip"], f["mac"])}}
	case "new_lan_device":
		what := f["name"]
		if what == "" {
			what = "unknown name"
		}
		var about []string
		if f["vendor"] != "" {
			about = append(about, "made by "+f["vendor"])
		} else if f["private_mac"] == "true" {
			about = append(about, "using a private address (usually a phone, tablet, or laptop)")
		}
		about = append(about, "at "+f["ip"])
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: fmt.Sprintf(
			"A new device joined %q: %s, %s. If you don't know it, check it in Settings > Wi-Fi & network > Devices",
			f["ssid"], what, strings.Join(about, ", "))}}
	case "sinkhole.start":
		// Limbo starts a guest's sinkhole responder (Limbo docs/SINKHOLE.md): its listeners on the gateway are its own
		if e.Source == "limbo" && f["addr"] != "" {
			if d.sinkholes == nil {
				d.sinkholes = map[string]map[string]bool{}
			}
			d.sinkholes[f["addr"]] = map[string]bool{"udp/" + f["dns_port"]: true, "tcp/" + f["dns_port"]: true,
				"tcp/" + f["tcp_port"]: true, "udp/" + f["udp_port"]: true}
		}
		return nil
	case "sinkhole.stop":
		if e.Source == "limbo" {
			delete(d.sinkholes, f["addr"])
		}
		return nil
	case "new_listener":
		if d.sinkholes[f["addr"]][f["proto"]+"/"+f["port"]] {
			return nil // a Limbo guest's sinkhole responder, during its run
		}
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: fmt.Sprintf(
			"An app started accepting connections from the network on %s/%s. If your firewall is on, it blocks them unless a rule allows them. To see which app: sudo ss -tulpn | grep ':%s '",
			f["proto"], f["port"], f["port"])}}
	case "wifi_inbound":
		return d.inbound(e)
	}
	return nil
}

// nameChanged reports a known device's name announced by another hardware address (internal/lan.NameMoves, HEI-21), once per
// hardware address and name. When both addresses are private it is listed, not notified: phones, tablets and laptops change
// their private address from time to time and often keep one default name, and posing as one of them gains little. A maker's
// address (a printer, a TV, a speaker) is where posing as another device pays: a warning.
func (d *LANDetector) nameChanged(e Event) []Finding {
	f := e.Fields
	private := localMAC(f["mac"]) && localMAC(f["was_mac"])
	if f["change"] == "name_shared" && private {
		return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Event: e, Summary: fmt.Sprintf(
			"On %q, two devices with private hardware addresses use the name %q: %s, which had it first, and %s at %s, which is new. Phones, tablets, and laptops often keep a default name and change their private address from time to time",
			f["ssid"], f["was_name"], f["was_mac"], f["mac"], f["ip"])}}
	}
	if f["change"] == "name_shared" {
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: fmt.Sprintf(
			"On %q, two devices use the name %q: %s, which had it first, and %s at %s, which is new. That happens when two devices keep the same default name, or when a device poses as another to get what's meant for it. If you don't know %s, check it in Settings > Wi-Fi & network > Devices",
			f["ssid"], f["was_name"], f["was_mac"], f["mac"], f["ip"], f["mac"])}}
	}
	if private {
		return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Event: e, Summary: fmt.Sprintf(
			"On %q, %q now uses the private hardware address %s at %s (it was %s). Phones, tablets, and laptops change their private address from time to time, so it's most likely the same device",
			f["ssid"], f["was_name"], f["mac"], f["ip"], f["was_mac"])}}
	}
	return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: fmt.Sprintf(
		"On %q, the name %q is now used by another device, %s at %s. %s, which had the name, isn't there. Either the device was replaced, or another one is posing as it while it's away. If you didn't replace it, check the devices in Settings > Wi-Fi & network > Devices",
		f["ssid"], f["was_name"], f["mac"], f["ip"], f["was_mac"])}}
}

// localMAC: the hardware address is locally administered (a private address a device made up, not its maker's).
func localMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && b&2 != 0
}

// inbound reports a device that started something aimed at this computer over Wi-Fi (heimdall-wifi-guard's quiet table logs
// it, once per device an hour; ufw decides whether it gets in). The event's time decides the hour, on either side of it (the
// journal can hand lines over out of order), so a replay gives the same alerts. The sweep warning counts every device, the
// listed ones and those past the cap alike, so a few made-up senders first cannot hide what comes after them.
func (d *LANDetector) inbound(e Event) []Finding {
	f := e.Fields
	src := f["src"]
	if src == "" {
		return nil
	}
	within := func(t time.Time) bool { a := e.Time.Sub(t); return a > -time.Hour && a < time.Hour }
	if t, ok := d.inboundSeen[src]; ok && within(t) {
		return nil
	}
	if f["router"] == "true" {
		// the network's router (the quiet table logs it once per connection): routers that keep a list of their devices look at
		// each one; worth knowing, not a warning, and not counted against the devices of the hour
		if d.inboundSeen == nil {
			d.inboundSeen = map[string]time.Time{}
		}
		d.inboundSeen[src] = e.Time
		return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Event: e, Summary: fmt.Sprintf(
			"The router of this Wi-Fi network (%s) contacted your computer: %s. Routers that keep a list of their devices do this. You're only told once per connection",
			src, inboundWhat(f["proto"], f["dst_port"], f["icmp_type"]))}}
	}
	recent := d.inboundTimes[:0]
	for _, t := range d.inboundTimes {
		if within(t) {
			recent = append(recent, t)
		}
	}
	d.inboundTimes = recent
	if d.inboundSeen == nil {
		d.inboundSeen = map[string]time.Time{}
	}
	if len(d.inboundSeen) > 1024 { // forget devices reported long ago, so a flood of made-up senders cannot grow memory
		for k, t := range d.inboundSeen {
			if !within(t) {
				delete(d.inboundSeen, k)
			}
		}
	}
	d.inboundSeen[src] = e.Time
	who := src
	if f["src_mac"] != "" {
		who += ", hardware address " + f["src_mac"]
	}
	d.inboundTimes = append(d.inboundTimes, e.Time)
	near := 0
	for _, t := range d.inboundTimes {
		if a := e.Time.Sub(t); a > -sweepWindow && a < sweepWindow {
			near++
		}
	}
	if near >= sweepDevices && !(d.inboundSwept && within(d.inboundSweptAt)) {
		d.inboundSwept, d.inboundSweptAt = true, e.Time
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: fmt.Sprintf(
			"%d devices on Wi-Fi tried to reach your computer within %d minutes (the latest: %s). It may be one device that uses made-up addresses, or someone scanning the network. To see them, open the network's page in Settings (Devices on this network). If this isn't your network, disconnect or use a VPN",
			near, int(sweepWindow/time.Minute), who)}}
	}
	if len(d.inboundTimes) > inboundListedPerHour {
		return nil
	}
	what := inboundWhat(f["proto"], f["dst_port"], f["icmp_type"])
	gate := "The firewall blocks it unless a rule allows it"
	if what == "a ping" {
		gate = "Your computer answers pings (ufw does by default), and nothing else gets in that way"
	}
	return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Event: e, Summary: fmt.Sprintf(
		"A device on Wi-Fi (%s) tried to reach your computer: %s. %s. If you don't know the device, check Settings > Wi-Fi & network",
		who, what, gate)}}
}

// inboundWhat names what a device asked of this computer, from the protocol, port and ICMP type the kernel logged.
func inboundWhat(proto, port, icmpType string) string {
	switch {
	case (proto == "ICMP" && icmpType == "8") || (proto == "ICMPv6" && icmpType == "128"):
		return "a ping"
	case proto == "UDP" && port == "137":
		return "a NetBIOS question for your computer's name (port 137)"
	case proto == "UDP" && port == "5353":
		return "a multicast DNS question to your computer directly (port 5353)"
	case port == "5355":
		return "an LLMNR name question (port 5355)"
	case proto == "UDP" && port == "1900":
		return "a UPnP question (port 1900)"
	case proto == "UDP" && port == "161":
		return "an SNMP question for its details (port 161)"
	case proto == "TCP" && (port == "445" || port == "139"):
		return "a connection to Windows file sharing (port " + port + ")"
	case proto == "TCP" && port == "22":
		return "a connection to SSH (port 22)"
	case port != "":
		return "a connection to port " + port + " (" + proto + ")"
	}
	return "a packet (" + proto + ")"
}
