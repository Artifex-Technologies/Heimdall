//! `heimdalld report` (HEI-83) in a fake root, as an ordinary account: the real program with stand-ins for the programs it
//! asks, and nothing on the daemon's port. What it prints holds no address and no name.

mod common;
use common::*;

#[test]
fn a_problem_reports_section_names_nobody() {
    let r = Root::new("report");
    r.tool("systemctl", "case \"$*\" in\n'is-active ufw') echo active ;;\nlist-units*) echo 'heimdall.service loaded failed failed Heimdall of secret-host' ;;\n*) exit 3 ;;\nesac\n");
    r.tool("nmcli", "case \"$*\" in\n*TYPE,STATE*) echo wifi:connected ;;\n*SECURITY*) echo 'yes:secret-net:02\\:00\\:00\\:00\\:00\\:01:WPA2' ;;\n*) echo full ;;\nesac\n");
    r.tool(
        "journalctl",
        "echo \"$LC_ALL\" > /tmp/language\necho '[UFW BLOCK] IN=wlan0 OUT= SRC=203.0.113.9 DST=192.0.2.20 LEN=40 PROTO=TCP SPT=51000 DPT=23'\n",
    );
    r.tool("heimdall-dns-blocklist", "echo 'blocked domains: 5 (updated 2026-12-27T05:00:00-07:00)'\n");
    let o = Opts { net: true, ..Opts::user() };
    let out = r.run(&rust_bin(), &["report"], &o);
    assert_eq!((out.code, out.stderr.as_str()), (0, ""), "{out:?}");
    for line in [
        "Its daemon does not answer: nothing listens.",
        "Firewall: on (ufw)",
        "Block list of names: 5 names, updated 2026-12-27",
        "The Wi-Fi network: locked with a password",
        "  heimdall.service                         failed (failed)",
        "Turned away by the firewall in the last hour: 1",
        "      1  TCP port 23, sent to this computer",
    ] {
        assert!(out.stdout.lines().any(|l| l == line), "{line}: {}", out.stdout);
    }
    for secret in ["secret", "203.0", "192.0", "02:00", "-07:00", "testhost", "owner"] {
        assert!(!out.stdout.contains(secret), "{secret}: {}", out.stdout);
    }
    assert_eq!(r.read_str("/tmp/language"), "C\n");
    let out = r.run(&rust_bin(), &["report", "--all"], &o);
    assert_eq!((out.code, out.stdout.as_str()), (2, ""));
    assert!(out.stderr.starts_with("usage: heimdalld report"), "{out:?}");
}
