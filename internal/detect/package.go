package detect

import "fmt"

// PackageVulnerabilityDetector turns "vulnerable_package" events (an installed package with a known vulnerability, from Arch's
// security tracker) into findings: critical for a critical one, warning for high, info for the rest. The summary says how to fix it.
type PackageVulnerabilityDetector struct{}

func NewPackageVulnerabilityDetector() *PackageVulnerabilityDetector {
	return &PackageVulnerabilityDetector{}
}

func (d *PackageVulnerabilityDetector) ID() string { return "package-vulnerability" }

func (d *PackageVulnerabilityDetector) Inspect(e Event) []Finding {
	if e.Kind != "vulnerable_package" {
		return nil
	}
	f := e.Fields
	sev := SeverityInfo
	switch f["severity"] {
	case "Critical":
		sev = SeverityCritical
	case "High":
		sev = SeverityWarning
	}
	what := fmt.Sprintf("%s %s has a known security flaw rated %s (%s %s)", f["package"], f["installed"], f["severity"], f["advisory"], f["cves"])
	var todo string
	if f["no_fix"] == "true" {
		todo = "There's no fixed version yet. If you don't need it, remove it (sudo pacman -Rs " + f["package"] + ")"
	} else {
		todo = "It's fixed in " + f["fixed"] + ". To update: sudo pacman -Syu (if that version isn't offered yet, try again tomorrow)"
	}
	return []Finding{{DetectorID: d.ID(), Severity: sev, Summary: what + ". " + todo, Event: e}}
}

// PackageMalwareDetector turns "package_malware" events (HEI-34: a file an installed package put on this computer that ClamAV
// knows, found by the Rust heimdalld's package scan, root's heimdall-pkgscan.service) into critical findings. Go has the
// detector, not the scan.
type PackageMalwareDetector struct{}

func NewPackageMalwareDetector() *PackageMalwareDetector { return &PackageMalwareDetector{} }

func (d *PackageMalwareDetector) ID() string { return "package-malware" }

func (d *PackageMalwareDetector) Inspect(e Event) []Finding {
	if e.Kind != "package_malware" {
		return nil
	}
	f := e.Fields
	summary := fmt.Sprintf("ClamAV detects %s, from package %s %s, as malware (%s). Don't run it. Check where the package came from (pacman -Qi %s) and remove it (sudo pacman -Rns %s), unless it's from Arch's own repositories and ClamAV is wrong",
		f["path"], f["package"], f["version"], f["signature"], f["package"], f["package"])
	return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Summary: summary, Event: e}}
}
