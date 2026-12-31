//! `heimdall-enable-defaults`, ported from the shell script (packaging/net/heimdall-enable-defaults): switch on what
//! Heimdall needs, once, when the package is first installed (a pacman hook runs it; it also works offline, in an
//! installer's chroot). Upgrades never run it again, so whatever the owner switched off stays off.
//!
//! When pacman is killed while it installs Heimdall, the hook never runs, and what finishes the update is an upgrade to pacman. So an
//! upgrade asks (`--if-missed`, HEI-139): Heimdall was never switched on when each of its units is off and nothing of it has ever run.
//!
//! The same upgrade starts a path unit again that had failed (HEI-144): systemd leaves such a unit off until the computer restarts,
//! and what it watches for is not carried out meanwhile.
//!
//! An operating system that ships Heimdall but leaves it off at first (LykanOS, until Heimdall has its rules for the security
//! tools there) puts an empty /etc/heimdall/defaults-off in its image: then nothing is switched on, and
//! `heimdall-enable-defaults --force` (as root) switches it all on later.

use super::coreutils::{say, warn};
use std::process::{Command, Stdio};

pub const UNITS: [&str; 10] = [
    "heimdall.service",
    "heimdall-intel-update.timer",
    "heimdall-dns-blocklist.timer",
    "heimdall-contain.path",
    "heimdall-respond.path",
    "heimdall-requests.path",
    "heimdall-inventory.timer",
    "heimdall-sarina-access.path",
    "heimdall-lan-scan.timer",
    "heimdall-pkgscan.path",
];

/// Whether the first install's hook never ran: all units off (one that is masked was somebody's choice), and no folder of Heimdall's
/// data, which its services get at their first start and which stays. When systemctl does not say it of each unit, it is not known.
fn missed() -> bool {
    let asked = Command::new("systemctl").arg("is-enabled").args(UNITS).stdin(Stdio::null()).stderr(Stdio::null()).output();
    let said = asked.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let off = said.lines().filter(|l| *l == "disabled").count() == UNITS.len() && said.lines().count() == UNITS.len();
    off && std::fs::symlink_metadata("/var/lib/heimdall").is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// `systemctl ARGS >/dev/null 2>&1`: whether it succeeded.
fn quiet(prog: &str, args: &[&str]) -> bool {
    Command::new(prog).args(args).stdin(Stdio::inherit()).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Whether systemd runs here, and this is not the inside of an installer's chroot (systemd-detect-virt's own errors on standard
/// error, as in the script).
fn running() -> bool {
    std::path::Path::new("/run/systemd/system").is_dir()
        && !Command::new("systemd-detect-virt")
            .args(["--chroot", "--quiet"])
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .is_ok_and(|s| s.success())
}

/// Starts each path unit again that is switched on and had failed.
fn start_failed() {
    let failed = |u: &&str| {
        u.ends_with(".path") && quiet("systemctl", &["is-failed", "--quiet", u]) && quiet("systemctl", &["is-enabled", "--quiet", u])
    };
    for u in UNITS.into_iter().filter(failed) {
        let service = u.replace(".path", ".service");
        quiet("systemctl", &["reset-failed", u, &service]);
        if quiet("systemctl", &["start", u]) {
            say(&format!("heimdall: {u} had failed, so it is started again"));
        } else {
            warn(&format!("heimdall: {u} had failed and could not be started again"));
        }
    }
}

pub fn main(args: &[String]) -> i32 {
    let if_missed = args.first().map(String::as_str) == Some("--if-missed");
    if if_missed && !missed() {
        if running() {
            start_failed();
        }
        return 0;
    }
    if std::path::Path::new("/etc/heimdall/defaults-off").exists() && args.first().map(String::as_str) != Some("--force") {
        // (an upgrade says nothing of it each time)
        if !if_missed {
            say("heimdall: /etc/heimdall/defaults-off is there, so nothing was switched on (heimdall-enable-defaults --force does it)");
        }
        return 0;
    }
    if if_missed {
        say("heimdall: its installation was cut short before it was switched on, so it is switched on now");
    }
    for u in UNITS {
        if !quiet("systemctl", &["enable", u]) {
            warn(&format!("heimdall: could not enable {u}"));
        }
    }
    // on a running system (Agora, an OS's first login) they start now too, not only at the next start; an installer's
    // chroot only enables them
    if running() {
        for u in UNITS {
            if !quiet("systemctl", &["start", u]) {
                warn(&format!("heimdall: could not start {u}"));
            }
        }
    }
    if !quiet("systemctl", &["--global", "enable", "heimdall-wifi-notify.path"]) {
        warn("heimdall: could not enable heimdall-wifi-notify.path");
    }
    0
}
