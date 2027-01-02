package detect

import "fmt"

// ConnectionDetector turns the connection watcher's "new_connection" events
// (which process connected to which remote address, never any contents) into findings:
//
//	critical  a connection to an address on a threat list (Spamhaus DROP, FireHOL Level 1, ...): even while learning
//	critical  an app whose network the owner switched off has a connection (the rule is not in force: the app was
//	          running when it was set and needs a restart, or something is wrong with the rule)
//	critical  one of the ecosystem's own programs (Sarina, Heimdall, Limbo) connected off the machine: the
//	          ecosystem rule is loopback only
//	warning   the local model server (ollama) connected off the machine (model downloads do; anything else should not)
//	info      any other process connecting to a destination it has not used before (the record of what talks to where)
//
// Connections found on the first run (learning) are recorded only, with no finding. A connection this computer accepted
// (direction "in", HEI-4) is said as such: which port took it from which address, and a listed address is cut off with
// "deny from".
type ConnectionDetector struct {
	// MeshPeer names the enrolled mesh peer at an address (docs/MESH.md): Heimdall talking to the owner's other computers is
	// expected, not an ecosystem program breaking the loopback rule. Nil: no mesh.
	MeshPeer func(ip string) (string, bool)
}

func NewConnectionDetector() *ConnectionDetector { return &ConnectionDetector{} }

func (d *ConnectionDetector) ID() string { return "connection-watch" }

var ecosystemProcs = map[string]bool{"sarina": true, "heimdalld": true, "limbo": true, "limbod": true}

func (d *ConnectionDetector) Inspect(e Event) []Finding {
	if e.Kind != "new_connection" {
		return nil
	}
	f := e.Fields
	origin := ""
	if o := f["remote_origin"]; o != "" && f["remote_scope"] == "public" {
		origin = " (" + o + ")"
	}
	dest := fmt.Sprintf("%s:%s", f["remote_addr"], f["remote_port"]) + origin
	// what happened, in words: "connected to ADDR:PORT", or for a connection this computer accepted "accepted a connection
	// on port LOCAL from ADDR" (its source port changes with every connection and says nothing)
	in := f["direction"] == "in"
	did, cut := "connected to "+dest, "deny out to"
	if in {
		dest = f["remote_addr"] + origin
		did, cut = fmt.Sprintf("accepted a connection on port %s from %s", f["local_port"], dest), "deny from"
	}
	sev := SeverityInfo
	summary := fmt.Sprintf("%s %s (new destination for it)", f["process"], did)
	if in {
		summary = fmt.Sprintf("%s %s (new address for it)", f["process"], did)
	}
	switch {
	case f["remote_listed"] != "":
		sev = SeverityCritical
		summary = fmt.Sprintf("%s %s, an address on threat lists (%s) for known malware, botnets, or criminal networks. This was a real, completed connection. Find out why %s uses this address before you do anything else. To block it: sudo ufw insert 1 %s %s comment 'blocked after a Heimdall alert'",
			f["process"], did, f["remote_listed"], f["process"], cut, f["remote_addr"])
	case f["blocked"] == "1":
		sev = SeverityCritical
		summary = fmt.Sprintf("Network access is turned off for the app %q, but %s %s. Restart the app so the rule applies", f["app"], f["process"], did)
	case f["process"] == "heimdalld" && d.MeshPeer != nil && meshPeer(d.MeshPeer, f["remote_addr"]) != "":
		summary = fmt.Sprintf("heimdalld exchanged alerts with your other computer %s (a mesh peer) at %s", meshPeer(d.MeshPeer, f["remote_addr"]), dest)
	case ecosystemProcs[f["process"]] && in:
		sev = SeverityCritical
		summary = fmt.Sprintf("%s %s, but it should only connect within your computer", f["process"], did)
	case ecosystemProcs[f["process"]]:
		sev = SeverityCritical
		summary = fmt.Sprintf("%s connected to %s, but it should only connect within your computer", f["process"], dest)
	case f["process"] == "ollama" && in:
		sev = SeverityWarning
		summary = fmt.Sprintf("ollama %s, but only your computer should use it", did)
	case f["process"] == "ollama":
		sev = SeverityWarning
		summary = fmt.Sprintf("ollama connected to %s, outside your computer. That's normal for a model download, but nothing else should do it", dest)
	case f["learning"] == "1":
		return nil // (a listed destination is reported even while learning: the case above comes first)
	}
	return []Finding{{DetectorID: d.ID(), Severity: sev, Summary: summary, Event: e}}
}

func meshPeer(f func(string) (string, bool), ip string) string {
	if name, ok := f(ip); ok {
		return name
	}
	return ""
}
