//! The one-shot commands (everything but `run`), ported from cmd/heimdalld: the same arguments, output, files and exit codes
//! as the Go heimdalld, proved command by command against the Go binary in fake roots (`tests/common`, docs/RUST_CLI.md).
//!
//! `dispatch` answers None for a command there is none of; `main` then refuses it with the usage.

pub(crate) mod apart;
pub mod goflag;
pub mod golog;
pub mod tabwriter;

pub mod attacklayer;
pub mod contain;
pub mod dnsnames;
pub mod examine;
pub mod grant;
pub mod immunity;
pub mod intel;
pub mod lan;
pub mod maintenance;
pub mod mesh;
pub mod netgate;
pub mod pkgscan;
pub mod remote;
pub mod report;
pub mod respond;
pub mod scan;
pub mod shtools;
pub mod trust;
pub mod wifiaps;
pub mod wifihealth;
pub mod wifitools;

/// Heimdall's version, as Go's heimdalld prints it: the VERSION file at the top of the repository, read when this is built
/// (Labyrinth_OS's docs/VERSIONING.md).
pub const VERSION: &str = include_str!("../../../../VERSION").trim_ascii();

/// Runs the one-shot command `cmd` with the words after it; None when there is no such command.
pub fn dispatch(cmd: &str, args: &[String]) -> Option<i32> {
    match cmd {
        "scan" => scan::main(args),
        "scan-files" => immunity::scan_files(args),
        "maintenance" => maintenance::main(args),
        "trust" => trust::main(args),
        "immunity" => immunity::main(args),
        "kernel-check" => intel::kernel_check(args),
        "contain" => contain::main(args),
        "mesh" => mesh::main(args),
        "grant" => grant::main(args),
        "origin" => intel::origin(args),
        "intel-check" => intel::intel_check(args),
        "ipdb-check" => intel::ipdb_check(args),
        "wifi-health" => wifihealth::main(args),
        "lan" => lan::main(args),
        "remote" => remote::main(args),
        "report" => report::main(args),
        "respond" => respond::main(args),
        "dns-names" => dnsnames::main(args),
        "examine" => examine::main(args),
        "pkgscan" => pkgscan::main(args),
        "attack-layer" => attacklayer::main(args),
        crate::safefs::CHILD_COMMAND => Some(match crate::safefs::child(args) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                1
            }
        }),
        "version" => {
            println!("heimdalld {VERSION}");
            Some(0)
        }
        _ => None,
    }
}

/// The helpers that become links to this program at the switch (packaging/install.sh), chosen by the name it was started
/// as; None for any other name.
pub fn tool(name: &str, args: &[String]) -> Option<i32> {
    match name {
        "heimdall-intel-update" => Some(shtools::intel_update::main(args)),
        "heimdall-dns-blocklist" => Some(shtools::dnsblock::main(args)),
        "heimdall-enable-defaults" => Some(shtools::enable_defaults::main(args)),
        "heimdall-net-gate" => Some(netgate::main(args)),
        "heimdall-wifi-aps" => Some(wifiaps::main(args)),
        DISPATCHER_NETID => Some(shtools::netid::main(args)),
        "heimdall-wifi-check" => wifitools::wifi_check(args),
        "heimdall-wifi-guard" => wifitools::wifi_guard(args),
        "heimdall-wifi-notify" => wifitools::wifi_notify(args),
        _ => None,
    }
}

/// NetworkManager's dispatcher that records each lease (its file name in /usr/lib/NetworkManager/dispatcher.d, which
/// orders it among the others).
pub const DISPATCHER_NETID: &str = "91-heimdall-netid";

/// Whether this program, started under `name` (a link's name), is one of the helpers rather than heimdalld.
pub fn is_tool(name: &str) -> bool {
    name.starts_with("heimdall-") || name == DISPATCHER_NETID
}

/// Go's usage text (cmd/heimdalld's `usage`), printed to standard error.
pub const USAGE: &str = r#"heimdalld -- Heimdall agent-behavior monitor

Usage:
  heimdalld run  --config PATH      Run the monitoring daemon in the foreground.
  heimdalld scan --config PATH      Scan once, print findings, exit non-zero on any.
  heimdalld maintenance on --for 2h --reason "why" [--config PATH]
                                    Open a maintenance window (sudo; at most 4h): routine alerts become info while it's open.
  heimdalld maintenance off|status [--config PATH]
  heimdalld origin [--config PATH] IP...
                                    Where addresses belong (country and network), from the offline IP database.
  heimdalld ipdb-check FILE...      Check downloaded IP database files (heimdall-intel-update runs this before using one).
  heimdalld intel-check list|tracker FILE | kernel ARCHIVE OUT [EXPLOITED]
                                    Check a downloaded threat list or security tracker file before it is used.
  heimdalld scan-files [--state FILE] [--exclude PATTERN]... [--max-mb N] PATH...
                                    Scan files for malware with ClamAV (must be installed). Prints one line per finding; exit 1 if
                                    anything was found, 2 if ClamAV is missing or a file couldn't be scanned. Runs as the calling
                                    user; with --state, unchanged files are skipped next time.
  heimdalld trust init|status|mode|sign|forget|restore|verify|watch ...
                                    The signed list of files that decide how AI agents behave (heimdalld trust for details).
  heimdalld immunity add|suspect|confirm|list|forget|check ...
                                    Malware that ClamAV doesn't detect by itself: ClamAV loads its fingerprints, so every scan finds copies.
  heimdalld kernel-check [--all]   Known security flaws in each installed kernel that a newer kernel fixes (offline, from the kernel's CVE list).
  heimdalld contain status|now|emergency|release
                                    Stop a compromised AI agent: unload the models, and stop and lock Sarina; the last resort clears
                                    the graphics card and restarts your computer (heimdalld contain for details).
  heimdalld mesh id|init|list|enroll|forget
                                    Share alerts with Heimdall on your other computers (only ones you enroll; off by default).
  heimdalld grant status|approve|deny|tier|revoke|off
                                    The one gate for an AI agent that asks for more: hand-offs to other models, and access tiers.
  heimdalld wifi-health [--speed] [--json]
                                    Why the Wi-Fi is slow: signal, a crowded channel, other devices, or a problem past the router
                                    (about 10 seconds; --speed adds a speed test).
  heimdalld lan scan|list|kind [--dir DIR] [MAC KIND|guess]
                                    The devices on a trusted home network: maker, name, and when they were first and last seen
                                    (heimdall-lan-scan runs the scan every 5 minutes; it does nothing on a network you
                                    haven't trusted; kind, with sudo, sets what a device is when the guess is wrong).
  heimdalld version                 Print the version and exit.

For configuration and design, see README.md and docs/ARCHITECTURE.md.
"#;

/// The commands only the Rust heimdalld has, listed after Go's usage.
pub const RUST_USAGE: &str = r#"
Only in the Rust heimdalld:
  heimdalld run --shadow --config PATH
                                    The daemon beside the Go one: real sources, its own alert log, no responses
                                    (docs/RUST_SHADOW.md). Refuses any state or log path in /var/lib/heimdall/.
  heimdalld replay --config PATH [--approvals PATH] < events.jsonl > alerts.jsonl
                                    Run event lines through the detectors (the parity and differential tests use it).
  heimdalld rules check [FILE]     Check a text rule file (default: the built-in rules); every problem is printed.
  heimdalld respond list | on|off | release ID|all
                                    Holds on remote access tools you haven't approved (off unless you turn them on: on and
                                    off write /etc/heimdall/remote-access-holds.json, on starts heimdall-respond.path too):
                                    what each stopped, froze, cut off, or moved; release puts it back (sudo; docs/REMOTE_ACCESS.md).
  heimdalld dns-names [status] | on|off
                                    Names beside addresses (off unless you turn it on): heimdalld reads dnsmasq's query log and
                                    keeps each name beside its address, in memory only, for new destinations' events; while
                                    it's on, DNS waits whenever heimdalld runs but doesn't read (sudo; docs/ARCHITECTURE.md).
  heimdalld examine FILE            Analyze a file in Limbo's sealed machine and print the report. A copy goes there: the file
                                    stays where it is, and it's never run (sudo; docs/IMMUNITY.md).
  heimdalld pkgscan queue | run | list
                                    ClamAV scans the files of each package that pacman installs or updates: the pacman hook
                                    queues the names, and heimdall-pkgscan.service scans them at idle priority after any game
                                    (root); list shows what was scanned (docs/IMMUNITY.md).
  heimdalld lan look [--wait SECONDS] [UUID]
                                    Listen to a network for a few seconds (default 8) and print who was heard, as JSON: the
                                    neighbour table and multicast DNS this computer already receives. Sends nothing, keeps
                                    nothing; any account may run it (Settings does, when a network's page opens).
  heimdalld report                  Your computer's security in numbers for a problem report: firewall, block list, VPN, the kind
                                    of network, Heimdall's services, and what was blocked and noted in the last hour; no
                                    addresses and no names. Any account can run it.
"#;

#[cfg(test)]
mod tests {
    #[test]
    fn usage_is_gos() {
        // cmd/heimdalld/main.go's usage text, word for word (TestRustUsageIsGos keeps the Go side honest)
        let go = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../cmd/heimdalld/main.go")).unwrap();
        let start = go.find("fmt.Fprint(os.Stderr, `").unwrap() + "fmt.Fprint(os.Stderr, `".len();
        let end = start + go[start..].find('`').unwrap();
        assert_eq!(&go[start..end], super::USAGE);
    }
}
