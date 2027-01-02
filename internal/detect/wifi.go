package detect

import "fmt"

// WifiDetector turns heimdall-wifi-check's verdicts ("wifi_check" events) into findings: an unsafe network is critical, one to be
// careful on is a warning, a safe one is recorded as info, and so is a protected one (other devices can see this computer there,
// but the protections heimdall-wifi-guard verified cover it: nothing for the owner to do, so not a warning).
type WifiDetector struct{}

func NewWifiDetector() *WifiDetector { return &WifiDetector{} }

func (d *WifiDetector) ID() string { return "wifi-safety" }

func (d *WifiDetector) Inspect(e Event) []Finding {
	if e.Kind != "wifi_check" {
		return nil
	}
	f := e.Fields
	switch f["verdict"] {
	case "unsafe":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Event: e, Summary: fmt.Sprintf(
			"Wi-Fi %q isn't safe: %s. Disconnect, or use a VPN for everything (such as Proton VPN), and don't sign in to anything without it", f["ssid"], f["reasons"])}}
	case "caution":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityWarning, Event: e, Summary: fmt.Sprintf(
			"Be careful on Wi-Fi %q: %s. It's a good idea to use a VPN here", f["ssid"], f["reasons"])}}
	case "safe":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Event: e, Summary: fmt.Sprintf("Wi-Fi %q was checked, and no problems were found", f["ssid"])}}
	case "protected":
		return []Finding{{DetectorID: d.ID(), Severity: SeverityInfo, Event: e, Summary: fmt.Sprintf(
			"Wi-Fi %q is protected. Other devices there can see your computer, but it doesn't announce itself, its firewall blocks their connections (it answers pings), and it uses a separate hardware address", f["ssid"])}}
	}
	return nil
}
