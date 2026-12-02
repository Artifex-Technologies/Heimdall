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
	what := fmt.Sprintf("%s %s has a known %s vulnerability (%s %s)", f["package"], f["installed"], f["severity"], f["advisory"], f["cves"])
	var todo string
	if f["no_fix"] == "true" {
		todo = "there is no fixed version yet; if you do not need it, removing it closes the hole (sudo pacman -Rs " + f["package"] + ")"
	} else {
		todo = "it is fixed in " + f["fixed"] + ": update with sudo pacman -Syu (if that version is not offered yet, the repositories have not caught up; check again tomorrow)"
	}
	return []Finding{{DetectorID: d.ID(), Severity: sev, Summary: what + ": " + todo, Event: e}}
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
	summary := fmt.Sprintf("%s, installed by package %s %s, is known to ClamAV as %s: do not run it; see where the package came from (pacman -Qi %s) and remove it (sudo pacman -Rns %s), unless ClamAV is wrong about a package of Arch's own repositories",
		f["path"], f["package"], f["version"], f["signature"], f["package"], f["package"])
	return []Finding{{DetectorID: d.ID(), Severity: SeverityCritical, Summary: summary, Event: e}}
}
