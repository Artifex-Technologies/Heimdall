package detect

import (
	"strings"
	"testing"
)

// HEI-34: a file ClamAV knows in an installed package is always critical, and names the package and the file.
func TestPackageMalwareIsCritical(t *testing.T) {
	d := NewPackageMalwareDetector()
	fields := map[string]string{"package": "evil", "version": "1.0-1", "path": "/opt/evil/bin/evil", "signature": "Eicar-Signature"}
	for _, tc := range []struct {
		kind string
		want int
	}{{"package_malware", 1}, {"vulnerable_package", 0}, {"package_scanned", 0}} {
		got := d.Inspect(Event{Kind: tc.kind, Fields: fields})
		if len(got) != tc.want {
			t.Fatalf("%s: %d findings", tc.kind, len(got))
		}
		if tc.want == 1 {
			s := got[0].Summary
			if got[0].Severity != SeverityCritical || !strings.HasPrefix(s, "/opt/evil/bin/evil, installed by package evil 1.0-1, is known to ClamAV as Eicar-Signature") || !strings.Contains(s, "sudo pacman -Rns evil") {
				t.Errorf("%+v", got[0])
			}
		}
	}
}
