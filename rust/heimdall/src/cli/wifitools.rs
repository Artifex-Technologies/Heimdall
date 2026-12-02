//! The Wi-Fi helpers the package ships, ported from Python: `heimdall-wifi-check` (is the network just joined safe to use?),
//! `heimdall-wifi-guard` (trusted and untrusted networks, the VPN with its kill switch) and `heimdall-wifi-notify` (the desktop
//! notification of both). This program answers to their names (`cli::tool`); each is a link to it.
//!
//! Each port does what its Python program did on the same input, Python's own rules included (`py.rs`): the same arguments,
//! output, files, notifications, programs called and exit codes. The check is still run beside its Python program
//! (packaging/arch/heimdall-wifi-check) on the same made-up systems (tests/cli_wifitools.rs); the guard's and the notifier's
//! Python programs went with HEI-72, and what both did in those runs is recorded (testdata/wifitools). The parsers'
//! properties and fuzz targets: docs/RUST_CLI.md, "Wi-Fi helpers".

pub mod addr;
pub mod check;
pub mod der;
pub mod fuzzing;
pub mod guard;
pub mod net;
pub mod notify;
pub mod py;

/// `hashlib.sha256(s.encode()).hexdigest()[:16]`.
pub fn sha16(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// `hashlib.sha256(s.encode()).hexdigest()`.
pub fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn wifi_check(args: &[String]) -> Option<i32> {
    Some(check::main(args))
}

pub fn wifi_guard(args: &[String]) -> Option<i32> {
    Some(guard::main(args))
}

pub fn wifi_notify(args: &[String]) -> Option<i32> {
    Some(notify::main(args))
}

/// A fuzz target: its name and its body.
pub type FuzzTarget = (&'static str, fn(&[u8]));

/// The helpers' fuzz targets, for tests/cli_wifi_fuzz.rs.
pub fn fuzz_targets() -> Vec<FuzzTarget> {
    vec![
        ("wifi_nmcli", fuzzing::nmcli),
        ("wifi_json", fuzzing::json),
        ("wifi_wireguard", fuzzing::wireguard),
        ("wifi_cert", fuzzing::cert),
        ("wifi_http", fuzzing::http),
        ("wifi_tools", fuzzing::tools),
    ]
}
