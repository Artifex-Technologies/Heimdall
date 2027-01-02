// Package hardening looks for settings that leave a known kind of hole open when closing it costs the user nothing they would
// notice: no game, app, VM or developer tool stops working. Each gap is reported with why it matters and the exact fix; nothing
// is changed here (the owner decides, and Sarina can explain it first). Read-only: /dev, /sys and /proc, for the SSH server
// check (ssh.go) /etc/ssh, the start links and the sshd program file, and for the Bluetooth address privacy check
// (bluetooth.go) BlueZ's main.conf.
package hardening

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Artifex-Technologies/Heimdall/internal/detect"
)

// Gap is one setting that could be safer.
type Gap struct {
	ID    string `json:"id"`    // stable name
	Now   string `json:"now"`   // what it is
	Why   string `json:"why"`   // what the hole is
	Fix   string `json:"fix"`   // the commands that close it
	Level string `json:"level"` // "warning" or "info"; "critical" only for SSHole (ssh.go)
	CVE   string `json:"cve,omitempty"`
}

// System is where the checks read (a temporary tree in the tests).
type System struct{ Root string }

func (s System) read(p string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(s.Root, p))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// unreadable reports whether p exists but could not be read (permission), as opposed to missing.
func (s System) unreadable(p string) bool {
	_, err := os.ReadFile(filepath.Join(s.Root, p))
	return err != nil && errors.Is(err, fs.ErrPermission)
}

// sysctl reads one setting; ok is false when the kernel does not have it or it cannot be read.
func (s System) sysctl(name string) (string, bool) {
	return s.read(filepath.Join("/proc/sys", strings.ReplaceAll(name, ".", "/")))
}

const sysctlFile = "/etc/sysctl.d/60-heimdall-hardening.conf"

func sysctlFix(name, want string) string {
	return fmt.Sprintf("echo '%s = %s' | sudo tee -a %s && sudo sysctl -w %s=%s", name, want, sysctlFile, name, want)
}

// Check returns the gaps found now.
func (s System) Check() []Gap {
	var gaps []Gap
	// KVM: a world-writable /dev/kvm lets any program, even one without a login, reach the kernel's virtualisation code, where
	// guest-to-host escapes keep being found (Januscape, CVE-2026-53359, was an unprivileged root exploit through exactly this).
	if info, err := os.Stat(filepath.Join(s.Root, "/dev/kvm")); err == nil && info.Mode().Perm()&0o006 != 0 {
		gaps = append(gaps, Gap{ID: "kvm-world-writable", Now: fmt.Sprintf("/dev/kvm is %04o (every account)", info.Mode().Perm()), Level: "warning",
			Why: "any app can use the kernel's virtual machine code, and a flaw there (Januscape, CVE-2026-53359) can make it root. Only the kvm group needs access",
			Fix: "printf 'KERNEL==\"kvm\", GROUP=\"kvm\", MODE=\"0660\"\\n' | sudo tee /etc/udev/rules.d/65-kvm.rules && sudo usermod -aG kvm $USER && sudo udevadm control --reload && sudo udevadm trigger -s misc (log out and sign in again so the new group applies; virtual machines keep working)"})
	}
	// nested virtualisation: needed only to run a virtual machine inside a virtual machine
	for _, mod := range []string{"kvm_intel", "kvm_amd"} {
		if v, ok := s.read("/sys/module/" + mod + "/parameters/nested"); ok && (v == "Y" || v == "1") {
			gaps = append(gaps, Gap{ID: "kvm-nested", Now: mod + " nested=" + v, Level: "info",
				Why: "a guest can run its own virtual machines, and most escapes from KVM (such as Januscape) need that. Only virtual machines inside virtual machines use it",
				Fix: fmt.Sprintf("echo 'options %s nested=0' | sudo tee /etc/modprobe.d/60-heimdall-nested.conf (takes effect when you restart; to undo it, delete the file)", mod)})
		}
	}
	// sysctls with no visible cost on a desktop
	// lowerIsStricter: 0 is the safe value (ldisc_autoload); for the rest higher numbers are stricter
	type sc struct {
		name, want      string
		lowerIsStricter bool
		why             string
	}
	for _, c := range []sc{
		{"dev.tty.ldisc_autoload", "0", true, "any user can make the kernel load old serial-line modules, which attackers have often used to become root. Nothing on a desktop needs it"},
		{"kernel.kptr_restrict", "1", false, "kernel addresses aren't always hidden from apps without the syslog right, and a known address helps an attack. 1 hides them from those apps, but root still sees them"},
		{"fs.protected_fifos", "2", false, "apps can be tricked into writing to a planted pipe in shared folders like /tmp"},
		{"fs.protected_regular", "2", false, "apps can be tricked into writing to a planted file in shared folders like /tmp"},
		{"net.core.bpf_jit_harden", "2", false, "attackers can use the output of the kernel's BPF compiler to smuggle in code. Hardening it only slows BPF down a little"},
	} {
		now, ok := s.sysctl(c.name)
		if !ok && s.unreadable(filepath.Join("/proc/sys", strings.ReplaceAll(c.name, ".", "/"))) {
			// root-only settings (bpf_jit_harden): not knowing is not the same as no gap
			gaps = append(gaps, Gap{ID: "sysctl-" + c.name, Now: c.name + ": Heimdall isn't allowed to read it", Why: "it couldn't be checked: " + c.why,
				Fix: "sudo sysctl " + c.name + "   (if it isn't " + c.want + ": " + sysctlFix(c.name, c.want) + ")", Level: "info"})
			continue
		}
		if !ok || (c.lowerIsStricter && now <= c.want) || (!c.lowerIsStricter && now >= c.want) { // single digits: text order is number order
			continue
		}
		gaps = append(gaps, Gap{ID: "sysctl-" + c.name, Now: c.name + " = " + now, Why: c.why, Fix: sysctlFix(c.name, c.want), Level: "info"})
	}
	gaps = append(gaps, s.sshGaps()...)
	return append(gaps, s.bluetoothGaps()...)
}

// Watcher reports each gap once (again when it comes back after being closed).
type Watcher struct {
	Sys       System
	StatePath string
	// Hold, when set, is asked before each run and returns once it may go (heimdalld: not while a game runs, see
	// internal/gametime); false ends Run.
	Hold func(ctx context.Context) bool
}

func (w *Watcher) Poll() []detect.Event {
	seen := map[string]bool{}
	if b, err := os.ReadFile(w.StatePath); err == nil {
		_ = json.Unmarshal(b, &seen)
	}
	current := map[string]bool{}
	var events []detect.Event
	for _, g := range w.Sys.Check() {
		key := g.ID + "|" + g.Now
		current[key] = true
		if seen[key] {
			continue
		}
		fields := map[string]string{"check": g.ID, "now": g.Now, "why": g.Why, "fix": g.Fix, "level": g.Level}
		if g.CVE != "" {
			fields["cve"] = g.CVE
		}
		events = append(events, detect.Event{Source: "host-hardening", Time: time.Now(), Kind: "hardening_gap",
			Text: g.Now + ": " + g.Why, Fields: fields})
	}
	b, _ := json.Marshal(current)
	tmp := w.StatePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, w.StatePath)
	}
	return events
}

func (w *Watcher) Run(ctx context.Context, interval time.Duration, emit func(detect.Event)) {
	for {
		if w.Hold != nil && !w.Hold(ctx) {
			return
		}
		for _, e := range w.Poll() {
			emit(e)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
