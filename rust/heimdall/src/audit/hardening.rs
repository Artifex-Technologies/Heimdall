//! Settings that leave a known kind of hole open when closing it costs nothing a user would notice (Go: internal/hardening).
//! Each gap with why it matters and the exact fix; nothing is changed. Reads /dev, /sys and /proc, for the SSH server check
//! (hardening_ssh.rs) /etc/ssh, the start links and the sshd program file, and for the Bluetooth address privacy check
//! (hardening_bluetooth.rs) BlueZ's main.conf.

#[path = "hardening_bluetooth.rs"]
mod bluetooth;
#[path = "hardening_ssh.rs"]
mod ssh;
pub use ssh::SSHOLE_CVE;

use super::{read_seen, write_seen};
use crate::event::{Event, Fields};
use crate::gotext;
use crate::gotime::Time;
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

/// One setting that could be safer.
#[derive(Clone, Debug, PartialEq)]
pub struct Gap {
    pub id: String,
    pub now: String,
    pub why: String,
    pub fix: String,
    /// "warning" or "info"; "critical" only for SSHole (hardening_ssh.rs).
    pub level: String,
    /// The hole's CVE name, when the gap is a known hole (Go: omitted when empty).
    pub cve: String,
}

/// Where the checks read (a temporary tree in the tests; "" is the real system).
pub struct System {
    pub root: String,
}

const SYSCTL_FILE: &str = "/etc/sysctl.d/60-heimdall-hardening.conf";

fn sysctl_fix(name: &str, want: &str) -> String {
    format!("echo '{name} = {want}' | sudo tee -a {SYSCTL_FILE} && sudo sysctl -w {name}={want}")
}

fn sysctl_path(name: &str) -> String {
    format!("/proc/sys/{}", name.replace('.', "/"))
}

impl System {
    fn path(&self, p: &str) -> String {
        format!("{}{p}", self.root.trim_end_matches('/'))
    }

    fn read_raw(&self, p: &str) -> std::io::Result<Vec<u8>> {
        crate::state::read(self.path(p))
    }

    fn read(&self, p: &str) -> Option<String> {
        self.read_raw(p).ok().map(|b| gotext::trim_space(&gotext::lossy(&b)).to_string())
    }

    /// p exists but could not be read (permission), as opposed to missing.
    fn unreadable(&self, p: &str) -> bool {
        matches!(self.read_raw(p), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
    }

    /// The gaps found now, in Go's order.
    pub fn check(&self) -> Vec<Gap> {
        let mut gaps = Vec::new();
        if let Ok(m) = std::fs::metadata(self.path("/dev/kvm")) {
            let perm = m.permissions().mode() & 0o777;
            if perm & 0o006 != 0 {
                gaps.push(Gap {
                    id: "kvm-world-writable".into(),
                    now: format!("/dev/kvm is {perm:04o} (every account)"),
                    level: "warning".into(),
                    why: "any app can use the kernel's virtual machine code, and a flaw there (Januscape, CVE-2026-53359) can make it root. Only the kvm group needs access".into(),
                    cve: String::new(),
                    fix: "printf 'KERNEL==\"kvm\", GROUP=\"kvm\", MODE=\"0660\"\\n' | sudo tee /etc/udev/rules.d/65-kvm.rules && sudo usermod -aG kvm $USER && sudo udevadm control --reload && sudo udevadm trigger -s misc (log out and sign in again so the new group applies; virtual machines keep working)".into(),
                });
            }
        }
        for module in ["kvm_intel", "kvm_amd"] {
            if let Some(v) = self.read(&format!("/sys/module/{module}/parameters/nested")) {
                if v == "Y" || v == "1" {
                    gaps.push(Gap {
                        id: "kvm-nested".into(),
                        now: format!("{module} nested={v}"),
                        level: "info".into(),
                        why: "a guest can run its own virtual machines, and most escapes from KVM (such as Januscape) need that. Only virtual machines inside virtual machines use it".into(),
                        cve: String::new(),
                        fix: format!("echo 'options {module} nested=0' | sudo tee /etc/modprobe.d/60-heimdall-nested.conf (takes effect when you restart; to undo it, delete the file)"),
                    });
                }
            }
        }
        // (name, the safe value, lower is stricter, why)
        let sysctls: [(&str, &str, bool, &str); 5] = [
            ("dev.tty.ldisc_autoload", "0", true, "any user can make the kernel load old serial-line modules, which attackers have often used to become root. Nothing on a desktop needs it"),
            ("kernel.kptr_restrict", "1", false, "kernel addresses aren't always hidden from apps without the syslog right, and a known address helps an attack. 1 hides them from those apps, but root still sees them"),
            ("fs.protected_fifos", "2", false, "apps can be tricked into writing to a planted pipe in shared folders like /tmp"),
            ("fs.protected_regular", "2", false, "apps can be tricked into writing to a planted file in shared folders like /tmp"),
            ("net.core.bpf_jit_harden", "2", false, "attackers can use the output of the kernel's BPF compiler to smuggle in code. Hardening it only slows BPF down a little"),
        ];
        for (name, want, lower_is_stricter, why) in sysctls {
            let p = sysctl_path(name);
            let now = self.read(&p);
            if now.is_none() && self.unreadable(&p) {
                // root-only settings (bpf_jit_harden): not knowing is not the same as no gap
                gaps.push(Gap {
                    id: format!("sysctl-{name}"),
                    now: format!("{name}: Heimdall isn't allowed to read it"),
                    why: format!("it couldn't be checked: {why}"),
                    fix: format!("sudo sysctl {name}   (if it isn't {want}: {})", sysctl_fix(name, want)),
                    level: "info".into(),
                    cve: String::new(),
                });
                continue;
            }
            let Some(now) = now else { continue };
            // byte order, as Go compares the strings (single digits: text order is number order)
            if (lower_is_stricter && now.as_str() <= want) || (!lower_is_stricter && now.as_str() >= want) {
                continue;
            }
            gaps.push(Gap {
                id: format!("sysctl-{name}"),
                now: format!("{name} = {now}"),
                why: why.to_string(),
                fix: sysctl_fix(name, want),
                level: "info".into(),
                cve: String::new(),
            });
        }
        gaps.extend(self.ssh_gaps());
        gaps.extend(self.bluetooth_gaps());
        gaps
    }
}

/// Reports each gap once (again when it comes back after being closed); the state file is Go's (`hardening.json`).
pub struct Watcher {
    pub sys: System,
    pub state_path: String,
}

impl Watcher {
    pub fn poll(&self) -> Vec<Event> {
        let seen = read_seen(&self.state_path);
        let mut current = BTreeSet::new();
        let mut events = Vec::new();
        for g in self.sys.check() {
            let key = format!("{}|{}", g.id, g.now);
            let new = !seen.contains(&key);
            current.insert(key);
            if !new {
                continue;
            }
            let text = format!("{}: {}", g.now, g.why);
            let mut fields = Fields::from([
                ("check".to_string(), g.id),
                ("now".to_string(), g.now),
                ("why".to_string(), g.why),
                ("fix".to_string(), g.fix),
                ("level".to_string(), g.level),
            ]);
            if !g.cve.is_empty() {
                fields.insert("cve".to_string(), g.cve);
            }
            events.push(Event {
                source: "host-hardening".into(),
                time: Time::now(),
                kind: "hardening_gap".into(),
                text,
                fields,
                ..Default::default()
            });
        }
        write_seen(&self.state_path, &current);
        events
    }
}
