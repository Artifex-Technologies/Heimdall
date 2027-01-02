//! The mesh (Go: internal/mesh, docs/MESH.md): alerts shared between the Heimdall instances one owner runs, and nothing
//! else. Deliberately small, as in Go:
//!
//! - One endpoint: a peer may POST alert summaries to /mesh/v1/alerts (at most 50, 64 KiB). No shell, no files, no relay,
//!   no commands. A received alert goes to the outputs (log, API) only: never to containment, quarantine or the correlator.
//! - Owner-enrolled peers only (`/etc/heimdall/mesh-peers.json`, root's): each instance has an ed25519 key, named by its
//!   fingerprint. Mutual TLS 1.3 (rustls, the `tls12` feature left out): both sides present a certificate for their key, and
//!   the key in it is checked against the enrolled fingerprints by our own verifiers; there is no certificate authority,
//!   and a certificate's names and dates mean nothing. The peers file is read on every handshake.
//! - The identity is the Go daemon's: `mesh_dir/key.pem` (PKCS#8, made by `heimdalld mesh init` or by either daemon).
//! - Off by default: no listener without `mesh_listen`, nothing sent without an enrolled peer. In charge only.
//!
//! Threads: one sender per enrolled peer (asleep until an alert is queued) and, with `mesh_listen`, one listener (a short
//! thread per connection, so many for each address). A panic ends the one connection and gives its place back, or loses the alerts
//! a sender had in hand; it is told, and the mesh goes on.

use crate::alert::{Alert, Sink};
use crate::api::{Full, Place, Places, Until};
use crate::daemon::LogOnce;
use crate::detect::{self, Peer};
use crate::event::{Event, Fields, Finding, Severity};
use crate::gojson;
use crate::gostruct::{self, Field, Ty, Val};
use crate::gotext;
use crate::gotime::Time;
use crate::sources::later::{CODE_FAULT, CODE_OFF, FAULT_REMEDY};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const DETECTOR_ID: &str = "mesh";
pub const PATH: &str = "/mesh/v1/alerts";
pub const DEFAULT_PEERS: &str = "/etc/heimdall/mesh-peers.json";

const MAX_BODY: usize = 64 << 10;
const MAX_BATCH: usize = 50;
const MAX_SUMMARY: usize = 500;
const QUEUE_LEN: usize = 256;
const RATE_PER_MIN: f64 = 120.0;
const BACKOFF_FIRST: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// So many connections are served at once, and so many from one address; more are closed (Go has no cap). A peer sends one at a time,
/// but several may stand behind one address.
const PLACES: usize = 12;
const PLACES_EACH: usize = 6;
/// More of them, for the enrolled peers' addresses alone: whoever takes all the others, from many addresses, does not keep these out.
const KEPT: usize = 4;
const KEPT_EACH: usize = 2;
/// What one of them may take, from its start to the end of the answer (a peer's `post` gives up after the same time).
const CONN_TIME: Duration = Duration::from_secs(10);

// ---- the identity ----

/// This instance's key (Go: Identity), and the self-signed certificate it presents.
#[derive(Clone)]
pub struct Identity {
    pub fingerprint: String,
    pkcs8: Vec<u8>,
    cert: Vec<u8>,
}

impl Identity {
    /// The self-signed certificate this instance presents (DER).
    pub fn certificate(&self) -> &[u8] {
        &self.cert
    }
}

/// Go's Fingerprint: "hm1-" and the first 32 base32 characters (lowercase, no padding) of the public key's SHA-256.
pub fn fingerprint(public: &[u8]) -> String {
    use sha2::Digest;
    let sum = sha2::Sha256::digest(public);
    format!("hm1-{}", &base32_lower(&sum)[..32])
}

fn base32_lower(b: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for &x in b {
        acc = (acc << 8) | x as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The PKCS#8 form Go's x509.MarshalPKCS8PrivateKey writes for an ed25519 seed (version 1, no public key).
fn pkcs8_v1(seed: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    v.extend_from_slice(seed);
    v
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(b: &[u8]) -> String {
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        if c == b'=' {
            break;
        }
        let v = B64.iter().position(|&x| x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Go's pem.Decode for the first block: its type and bytes.
fn pem_first(text: &[u8]) -> Option<(String, Vec<u8>)> {
    let s = std::str::from_utf8(text).ok()?;
    let start = s.find("-----BEGIN ")?;
    let rest = &s[start + 11..];
    let (label, rest) = rest.split_once("-----")?;
    let end = rest.find(&format!("-----END {label}-----"))?;
    // headers (Proc-Type: ...) end at an empty line; Go's mesh keys have none
    let body = &rest[..end];
    let body = if body.contains(':') { body.split_once("\n\n").map_or(body, |x| x.1) } else { body };
    Some((label.to_string(), b64_decode(body)?))
}

/// Reads the key in `dir` (key.pem) or makes one, as Go's LoadOrCreate: the key PKCS#8 in PEM (0600), the fingerprint also
/// written to `dir/fingerprint` (0644).
pub fn load_or_create(dir: &str) -> Result<Identity, String> {
    let path = format!("{}/key.pem", dir.trim_end_matches('/'));
    match crate::state::read(&path) {
        Ok(b) => {
            let Some((label, der)) = pem_first(&b) else { return Err(format!("{path} is not a key")) };
            if label != "PRIVATE KEY" {
                return Err(format!("{path} is not a key"));
            }
            identity(der).map_err(|_| {
                if der_has_ed25519(&b) {
                    format!("{path}: x509: invalid Ed25519 private key")
                } else {
                    format!("{path} is not an ed25519 key")
                }
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create(dir, &path),
        Err(e) => Err(crate::sources::go_path_error("open", &path, &e)),
    }
}

/// The identity from a known seed, its key file written as Go's `LoadOrCreate` writes one (the fixtures and the fuzz target
/// use it; a real key comes from `load_or_create`).
pub fn key_pem(seed: &[u8; 32]) -> String {
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    let b = b64_encode(&pkcs8_v1(seed));
    for line in b.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

// ---- the owner's peer list (Go: Peer.Validate and SetPeer), for `heimdalld mesh enroll|forget` ----

/// Go's `Peer.Validate`, with its messages (`detect::valid_peer` is the same rule, answering yes or no).
pub fn validate_peer(p: &Peer) -> Result<(), String> {
    let n = p.name.as_bytes();
    let name_ok = !n.is_empty()
        && n.len() <= 32
        && (n[0].is_ascii_lowercase() || n[0].is_ascii_digit())
        && n.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
    if !name_ok {
        return Err("name: 1-32 of a-z, 0-9 and -, starting with a letter or digit".into());
    }
    let f = p.fingerprint.as_bytes();
    if !(f.len() == 36 && f.starts_with(b"hm1-") && f[4..].iter().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(c))) {
        return Err("fingerprint: hm1- and 32 characters, as `heimdalld mesh id` prints it on that computer".into());
    }
    let bad = || "address: an IP address and port, e.g. 100.64.0.2:8931 (no host names)".to_string();
    let (host, port) = crate::gonet::split_host_port(&p.address).ok_or_else(bad)?;
    let ip = crate::gonet::parse_ip(host).ok_or_else(bad)?;
    if port.is_empty() || port == "0" {
        return Err(bad());
    }
    if crate::gonet::is_unspecified(&ip) || crate::gonet::is_multicast(&ip) {
        return Err("address: not a usable peer address".into());
    }
    Ok(())
}

/// The enrolled peers as `detect::load_peers_checked` reads them (the same file checks: root's or the reader's, writable by
/// nobody else, links refused), with a type error in the file named as the Go that builds the command names it (1.27, json
/// v2 underneath: "cannot unmarshal string into .0 of type mesh.Peer", "... into Go struct field .0.name of type string",
/// "... into Go value of type []mesh.Peer").
pub fn load_peers_go(path: &str) -> Result<Vec<Peer>, String> {
    let e = match detect::load_peers_checked(path) {
        Ok(ps) => return Ok(ps),
        Err(e) => e,
    };
    if !e.starts_with(&format!("{path}: json: cannot unmarshal ")) {
        return Err(e);
    }
    let Some(v) = crate::state::read(path).ok().and_then(|b| gojson::parse_first(&b).ok()) else { return Err(e) };
    let what = |x: &gojson::Value| gojson::kind(x);
    let items = match &v {
        gojson::Value::Array(items) => items,
        gojson::Value::Null => return Err(e),
        other => return Err(format!("{path}: json: cannot unmarshal {} into Go value of type []mesh.Peer", what(other))),
    };
    for (i, it) in items.iter().enumerate() {
        match it {
            gojson::Value::Null => {}
            gojson::Value::Object(members) => {
                for (k, x) in members {
                    let Some(field) = ["name", "fingerprint", "address"].into_iter().find(|f| gojson::key_matches(k, f)) else { continue };
                    if !matches!(x, gojson::Value::String(_) | gojson::Value::Null) {
                        return Err(format!("{path}: json: cannot unmarshal {} into Go struct field .{i}.{field} of type string", what(x)));
                    }
                }
            }
            other => return Err(format!("{path}: json: cannot unmarshal {} into .{i} of type mesh.Peer", what(other))),
        }
    }
    Err(e)
}

/// The peers as Go's `json.MarshalIndent(out, "", "  ")` writes them (nil, an empty list, as `null`).
pub fn peers_json(ps: &[Peer]) -> String {
    if ps.is_empty() {
        return "null".into();
    }
    let mut out = String::from("[");
    for (i, p) in ps.iter().enumerate() {
        out.push_str(if i == 0 { "\n  {\n    \"name\": " } else { ",\n  {\n    \"name\": " });
        gojson::write_str(&mut out, &p.name);
        out.push_str(",\n    \"fingerprint\": ");
        gojson::write_str(&mut out, &p.fingerprint);
        out.push_str(",\n    \"address\": ");
        gojson::write_str(&mut out, &p.address);
        out.push_str("\n  }");
    }
    out.push_str("\n]");
    out
}

/// Go's `SetPeer`: adds or replaces (by name, and any entry with the same fingerprint) one peer, or removes it, and writes
/// the file (0644) through a temporary file in the same folder and a rename. The peers now enrolled come back.
pub fn set_peer(path: &str, p: &Peer, remove: bool) -> Result<Vec<Peer>, String> {
    if !remove {
        validate_peer(p)?;
    }
    let ps = load_peers_go(path)?;
    let mut out: Vec<Peer> = ps.into_iter().filter(|o| o.name != p.name && (remove || o.fingerprint != p.fingerprint)).collect();
    if !remove {
        out.push(p.clone());
    }
    let body = peers_json(&out) + "\n";
    let dir = crate::gopath::dir(path);
    // os.CreateTemp(dir, ".mesh-peers-*"): a new name of random digits, made exclusively
    let mut f = None;
    let mut last = None;
    for _ in 0..10_000 {
        let mut r = [0u8; 4];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut r).map_err(|_| "no random numbers".to_string())?;
        let name = crate::gopath::join(&[&dir, &format!(".mesh-peers-{}", u32::from_le_bytes(r))]);
        match crate::safefs::new_file(&name, 0o600) {
            Ok(file) => {
                f = Some((file, name));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                last = Some(crate::goerr::path("open", &name, &e));
                break;
            }
        }
    }
    // Go: the open error with the name tried; "createtemp DIR/.mesh-peers-*: file exists" after 10,000 names taken
    let Some((mut file, tmp)) = f else {
        let exists = std::io::Error::from_raw_os_error(libc::EEXIST);
        return Err(last.unwrap_or_else(|| crate::goerr::path("createtemp", &crate::gopath::join(&[&dir, ".mesh-peers-*"]), &exists)));
    };
    let fail = |e: String, tmp: &str| {
        let _ = std::fs::remove_file(tmp);
        Err(e)
    };
    if let Err(e) = file.write_all(body.as_bytes()) {
        return fail(crate::goerr::path("write", &tmp, &e), &tmp);
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o644));
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, path) {
        return fail(crate::goerr::link("rename", &tmp, path, &e), &tmp);
    }
    Ok(out)
}

fn der_has_ed25519(pem: &[u8]) -> bool {
    pem_first(pem).is_some_and(|(_, d)| d.windows(5).any(|w| w == [0x06, 0x03, 0x2b, 0x65, 0x70]))
}

fn create(dir: &str, path: &str) -> Result<Identity, String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| crate::sources::go_path_error("mkdir", dir, &e))?;
    let mut seed = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed).map_err(|_| "no random numbers".to_string())?;
    let der = pkcs8_v1(&seed);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    let b = b64_encode(&der);
    for line in b.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    let mut f = crate::safefs::new_file(path, 0o600).map_err(|e| crate::sources::go_path_error("open", path, &e))?;
    f.write_all(pem.as_bytes()).map_err(|e| crate::sources::go_path_error("write", path, &e))?;
    let id = identity(der).map_err(|e| format!("{path}: {e}"))?;
    let _ =
        crate::state::write_mode(format!("{}/fingerprint", dir.trim_end_matches('/')), format!("{}\n", id.fingerprint).as_bytes(), 0o644);
    Ok(id)
}

fn identity(pkcs8: Vec<u8>) -> Result<Identity, String> {
    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8).map_err(|e| e.to_string())?;
    let cert = self_signed(&kp);
    Ok(Identity { fingerprint: fingerprint(kp.public_key().as_ref()), pkcs8, cert })
}

// a little DER, for the certificate

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 128 {
        v.push(n as u8);
    } else if n < 256 {
        v.extend_from_slice(&[0x81, n as u8]);
    } else {
        v.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend_from_slice(content);
    v
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

fn utc_time(t: Time) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = t.utc().civil();
    tlv(0x17, format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes())
}

/// A self-signed certificate for the key, as Go's mesh makes one: v3, a random serial, no names, valid from an hour ago for
/// ten years, digital signature, server and client authentication. Only its key matters to a peer.
fn self_signed(kp: &Ed25519KeyPair) -> Vec<u8> {
    let mut serial = [0u8; 8];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut serial);
    serial[0] &= 0x3f; // positive, below 2^62 as Go's
    serial[0] |= 0x01;
    let now = Time::now();
    let alg = seq(&[OID_ED25519]);
    let spki = seq(&[&alg, &tlv(0x03, &[&[0u8][..], kp.public_key().as_ref()].concat())]);
    let key_usage = seq(&[&[0x06, 0x03, 0x55, 0x1d, 0x0f], &[0x01, 0x01, 0xff], &tlv(0x04, &[0x03, 0x02, 0x07, 0x80])]);
    let server_auth = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    let client_auth = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    let ext_key_usage = seq(&[&[0x06, 0x03, 0x55, 0x1d, 0x25], &tlv(0x04, &seq(&[&server_auth, &client_auth]))]);
    let tbs = seq(&[
        &tlv(0xa0, &[0x02, 0x01, 0x02]),
        &tlv(0x02, &serial),
        &alg,
        &seq(&[]),
        &seq(&[&utc_time(now.add(-3_600_000_000_000)), &utc_time(now.add(10 * 365 * 24 * 3_600_000_000_000))]),
        &seq(&[]),
        &spki,
        &tlv(0xa3, &seq(&[&key_usage, &ext_key_usage])),
    ]);
    let sig = kp.sign(&tbs);
    seq(&[&tbs, &alg, &tlv(0x03, &[&[0u8][..], sig.as_ref()].concat())])
}

/// One DER element: (tag, content, rest).
fn der_next(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l, b) = b.split_first()?;
    let (len, b) = if l < 0x80 {
        (l as usize, b)
    } else {
        let n = (l & 0x7f) as usize;
        if n == 0 || n > 3 || b.len() < n {
            return None;
        }
        (b[..n].iter().fold(0usize, |a, &x| a << 8 | x as usize), &b[n..])
    };
    (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
}

/// The fingerprint of the ed25519 key in a presented certificate (Go: peerFingerprint); None for anything else.
pub fn cert_fingerprint(cert: &[u8]) -> Option<String> {
    let (0x30, c, _) = der_next(cert)? else { return None };
    let (0x30, mut t, _) = der_next(c)? else { return None };
    if t.first() == Some(&0xa0) {
        t = der_next(t)?.2;
    }
    for _ in 0..5 {
        t = der_next(t)?.2; // serial, signature, issuer, validity, subject
    }
    let (0x30, spki, _) = der_next(t)? else { return None };
    let (0x30, alg, rest) = der_next(spki)? else { return None };
    if alg != OID_ED25519 {
        return None;
    }
    let (0x03, bits, _) = der_next(rest)? else { return None };
    match bits {
        [0, key @ ..] if key.len() == 32 => Some(fingerprint(key)),
        _ => None,
    }
}

// ---- the peers file while the mesh runs ----

type Out = Arc<dyn Fn(Alert) + Send + Sync>;
type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// An alert about the mesh itself.
fn about(code: &str, what: &str, remedy: &str) -> Alert {
    Alert::integration(code, what, remedy, &Fields::from([("path".to_string(), "the mesh".to_string())]))
}

/// The entries of the peers file that are no peer.
pub fn left_out(n: usize, path: &str) -> String {
    format!("{n} of the peers in {path} were left out, because they have no valid name, fingerprint, or address")
}

/// The peers file as the listener reads it, for every connection. One that is refused after the start keeps every peer out, and only
/// they would notice: it is told (HEI-149).
struct PeersFile {
    path: String,
    state: Mutex<Trouble>,
    out: Out,
    log: Log,
}

/// What is wrong with the file now, and whether that was told. Each cause is told once while it lasts, and once an hour at most if it
/// comes and goes (anybody who reaches the port can have the file read, and use up the descriptors for it); one that came back within
/// the hour and is still there after it is told then.
#[derive(Default)]
struct Trouble {
    why: Option<String>,
    told: bool,
    /// Something was told since the file was last in order: the log says when it is again.
    open: bool,
    once: LogOnce,
}

impl std::fmt::Debug for PeersFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.path)
    }
}

impl PeersFile {
    /// `skipped`: the entries left out at the start, which is told already.
    fn new(path: &str, skipped: usize, out: Out, log: Log) -> PeersFile {
        let mut state = Trouble::default();
        if skipped > 0 {
            let why = left_out(skipped, path);
            state.once.first(&why, Instant::now());
            (state.why, state.told, state.open) = (Some(why), true, true);
        }
        PeersFile { path: path.into(), state: Mutex::new(state), out, log }
    }

    fn read(&self, now: Instant) -> Vec<Peer> {
        let (peers, why) = match detect::peers_and_skipped(&self.path) {
            Ok((p, 0)) => (p, None),
            Ok((p, n)) => (p, Some(left_out(n, &self.path))),
            Err(e) => (Vec::new(), Some(format!("no peer gets in: {e}"))),
        };
        let mut t = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let over = why.is_none() && std::mem::take(&mut t.open);
        if t.why != why {
            (t.why, t.told) = (why.clone(), false);
        }
        let tell = why.filter(|w| !t.told && t.once.first(w, now));
        t.told |= tell.is_some();
        t.open |= tell.is_some();
        drop(t);
        if over {
            (self.log)(&format!("mesh: {} is in order again", self.path));
        }
        if let Some(w) = tell {
            let remedy = "correct the file (sudo heimdalld mesh list shows who is in it). It's read again at the next connection, so you don't need to restart Heimdall";
            (self.out)(about(CODE_OFF, &format!("the mesh: {w}"), remedy));
        }
        peers
    }

    fn find(&self, fp: &str) -> Option<Peer> {
        self.read(Instant::now()).into_iter().find(|p| p.fingerprint == fp)
    }

    /// As whom a caller from `ip` has one of the places kept for the peers: its address when a peer is enrolled with that, or the
    /// network they share (`counted`), which a peer calls from that changes its IPv6 address. Apart from each other, so that
    /// another computer in that network does not take the places of the address itself.
    fn at(&self, ip: IpAddr) -> Option<IpAddr> {
        let peers = self.read(Instant::now());
        let at: Vec<IpAddr> = peers.iter().filter_map(|p| Some(p.address.parse::<SocketAddr>().ok()?.ip().to_canonical())).collect();
        if at.contains(&ip) {
            return Some(ip);
        }
        at.iter().any(|a| counted(*a) == counted(ip)).then(|| counted(ip))
    }
}

// ---- the verifiers: the key itself, against the owner's list ----

#[derive(Debug)]
struct PeerCheck {
    want: Want,
    provider: Arc<CryptoProvider>,
}

/// A client checks one peer's key; a server any enrolled key.
#[derive(Debug)]
enum Want {
    Key(String),
    Enrolled(Arc<PeersFile>),
}

fn general(m: String) -> rustls::Error {
    rustls::Error::General(m)
}

impl PeerCheck {
    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let fp = cert_fingerprint(end_entity.as_ref()).ok_or_else(|| general("not an ed25519 key".into()))?;
        match &self.want {
            Want::Key(w) if *w != fp => Err(general(format!("peer key {fp} is not the enrolled {w}"))),
            Want::Key(_) => Ok(()),
            Want::Enrolled(peers) => peers.find(&fp).map(|_| ()).ok_or_else(|| general(format!("key {fp} is not enrolled"))),
        }
    }

    fn tls13(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoSignatureSchemesInCommon));
        }
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
}

impl ServerCertVerifier for PeerCheck {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity).map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls13RequiredForQuic))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls13(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for PeerCheck {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity).map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls13RequiredForQuic))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls13(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn key_der(id: &Identity) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.pkcs8.clone()))
}

/// The client settings for one peer: TLS 1.3, this instance's certificate, the server's key must be `want`.
pub fn client_config(id: &Identity, want: &str) -> Result<Arc<rustls::ClientConfig>, String> {
    let p = provider();
    let c = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PeerCheck { want: Want::Key(want.into()), provider: p }))
        .with_client_auth_cert(vec![CertificateDer::from(id.cert.clone())], key_der(id))
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(c))
}

/// The server settings: TLS 1.3, a client certificate required, its key must be enrolled.
fn server_config(id: &Identity, peers: Arc<PeersFile>) -> Result<Arc<rustls::ServerConfig>, String> {
    let p = provider();
    let c = rustls::ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(Arc::new(PeerCheck { want: Want::Enrolled(peers), provider: p }))
        .with_single_cert(vec![CertificateDer::from(id.cert.clone())], key_der(id))
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(c))
}

/// One request to a peer over a fresh connection (connect 5 s, all of it 10 s, as Go's client): the status, or why not.
pub fn post(cfg: &Arc<rustls::ClientConfig>, addr: &str, method: &str, path: &str, body: &[u8]) -> Result<u16, String> {
    let sa: SocketAddr = addr.parse().map_err(|_| format!("bad address {addr}"))?;
    let by = Instant::now() + Duration::from_secs(10);
    let tcp = TcpStream::connect_timeout(&sa, Duration::from_secs(5))
        .map_err(|e| format!("dial tcp {addr}: {}", crate::sources::go_errno(&e)))?;
    let left = || by.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    let _ = tcp.set_write_timeout(Some(left()));
    let _ = tcp.set_read_timeout(Some(left()));
    let conn = rustls::ClientConnection::new(cfg.clone(), ServerName::IpAddress(sa.ip().into())).map_err(|e| e.to_string())?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(&[head.as_bytes(), body].concat()).map_err(|e| e.to_string())?;
    s.flush().map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let _ = s.sock.set_read_timeout(Some(left()));
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if !raw.is_empty() && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.to_string()),
        }
        if raw.len() > 8192 || crate::response::complete(&raw) {
            break;
        }
        if Instant::now() >= by {
            return Err("timeout".into());
        }
    }
    let line = raw.split(|c| *c == b'\r').next().unwrap_or_default();
    std::str::from_utf8(line)
        .ok()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "malformed HTTP response".into())
}

// ---- alerts on the wire ----

fn rank(s: &str) -> i32 {
    match s {
        "critical" => 2,
        "warning" => 1,
        _ => 0,
    }
}

/// Go's clip: past 500 bytes, cut and "..." (a cut letter is written as Go's encoder writes a stray byte).
fn clip_summary(s: &str) -> String {
    if s.len() > MAX_SUMMARY {
        gotext::lossy(&[&s.as_bytes()[..MAX_SUMMARY], b"..."].concat())
    } else {
        s.to_string()
    }
}

fn clip_to(s: &str, n: usize) -> String {
    gotext::lossy(&s.as_bytes()[..s.len().min(n)])
}

/// One alert as it travels (Go: Wire, JSON): time, detector, severity, summary (bounded) and source; never the event's text
/// or fields.
pub fn wire(a: &Alert) -> String {
    let mut b = String::new();
    let mut o = gojson::ObjectWriter::new(&mut b);
    o.str("time", &a.time.rfc3339_nano());
    o.str("detector_id", &a.detector_id);
    o.str("severity", a.severity.as_str());
    o.str("summary", &clip_summary(&a.summary));
    o.str("source", &a.source);
    o.end();
    b
}

static WIRE: Ty = Ty::Struct(
    "mesh.Wire",
    &[
        Field("time", &Ty::Time, false),
        Field("detector_id", &Ty::Str, false),
        Field("severity", &Ty::Str, false),
        Field("summary", &Ty::Str, false),
        Field("source", &Ty::Str, false),
    ],
);
static BATCH: Ty = Ty::Struct("mesh.batch", &[Field("alerts", &Ty::Slice(&WIRE), false)]);

/// A peer's alert as a local one (Go: received): labelled with the peer, text bounded, severity kept but never above
/// critical (anything unknown is info), only the labels it carried.
pub fn received(peer: &str, w: &Val) -> Alert {
    let s = |k: &str| gostruct::str_field(&WIRE, w, k);
    let sev = match s("severity") {
        "critical" => Severity::Critical,
        "warning" => Severity::Warning,
        _ => Severity::Info,
    };
    let t = match gostruct::field(&WIRE, w, "time") {
        Some(Val::Time(t)) => *t,
        _ => Time::default(),
    };
    let (y, mo, d, h, mi, sec) = t.utc().civil();
    let remote_time = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{sec:02}Z");
    let fields: Fields = [
        ("peer".to_string(), peer.to_string()),
        ("remote_detector".to_string(), clip_to(s("detector_id"), 40)),
        ("remote_time".to_string(), remote_time),
        ("remote_source".to_string(), clip_to(s("source"), 40)),
    ]
    .into_iter()
    .collect();
    let ev = Event { source: format!("mesh:{peer}"), kind: "mesh_alert".into(), time: Time::now(), fields, ..Default::default() };
    Alert::from_finding(&Finding::new(DETECTOR_ID, sev, format!("[{peer}] {}", clip_summary(s("summary"))), &ev))
}

/// The answer to one request from a peer whose key the handshake proved (Go: receive): the status, and the alerts to write
/// (received in order; a 429 keeps those before the limit).
pub fn receive(method: &str, path: &str, body: &[u8], peer: Option<&Peer>, bucket: &mut Bucket, now: Instant) -> (u16, Vec<Alert>) {
    if path != PATH || method != "POST" {
        return (404, Vec::new());
    }
    let Some(p) = peer else { return (403, Vec::new()) };
    // Go: json.NewDecoder(http.MaxBytesReader(body, 64 KiB)).Decode: the first value, which must end within the limit
    let body = &body[..body.len().min(MAX_BODY)];
    let Ok(v) = gojson::parse_first(body) else { return (400, Vec::new()) };
    let mut cx = gostruct::Ctx { top: "mesh.batch", first: None };
    let mut val = gostruct::zero(&BATCH);
    gostruct::read(&BATCH, &v, &mut val, "", &mut cx);
    if cx.first.is_some() || !matches!(v, gojson::Value::Object(_) | gojson::Value::Null) {
        return (400, Vec::new());
    }
    let items = match gostruct::field(&BATCH, &val, "alerts") {
        Some(Val::Slice(Some(items))) => items.clone(),
        _ => Vec::new(),
    };
    if items.len() > MAX_BATCH {
        return (400, Vec::new());
    }
    let mut out = Vec::new();
    for w in &items {
        if !bucket.take(now) {
            return (429, out);
        }
        out.push(received(&p.name, w));
    }
    (204, out)
}

/// A token bucket: 120 a minute, the burst the same (Go: bucket).
#[derive(Clone, Copy, Debug)]
pub struct Bucket {
    level: f64,
    last: Instant,
}

impl Bucket {
    pub fn new(now: Instant) -> Bucket {
        Bucket { level: RATE_PER_MIN, last: now }
    }
    pub fn take(&mut self, now: Instant) -> bool {
        self.level = (self.level + now.saturating_duration_since(self.last).as_secs_f64() / 60.0 * RATE_PER_MIN).min(RATE_PER_MIN);
        self.last = now;
        if self.level < 1.0 {
            return false;
        }
        self.level -= 1.0;
        true
    }
}

// ---- the node ----

/// The mesh's sink (Go: Node.Write): every alert passed on first, then local ones of at least the minimum severity queued
/// for each peer; a received alert or an integration alert is never sent (no loops, no relaying).
pub struct MeshSink {
    next: Box<dyn Sink>,
    min: i32,
    queues: Vec<SyncSender<String>>,
    pub dropped: Arc<Mutex<usize>>,
}

impl Sink for MeshSink {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        let r = self.next.write(a);
        if a.detector_id == DETECTOR_ID || a.detector_id == "integration" || rank(a.severity.as_str()) < self.min {
            return r;
        }
        let w = wire(a);
        for q in &self.queues {
            if let Err(TrySendError::Full(_)) = q.try_send(w.clone()) {
                *self.dropped.lock().unwrap_or_else(|p| p.into_inner()) += 1;
            }
        }
        r
    }
}

/// What the mesh needs to start (Go: Node's fields).
pub struct Node {
    pub id: Identity,
    pub peers_path: String,
    pub listen: String,
    pub min_severity: String,
    /// received alerts go here (the outputs only)
    pub out: Out,
    pub log: Log,
}

impl Node {
    fn off(&self, what: &str) {
        (self.log)(&format!("mesh: {what}"));
        (self.out)(crate::sources::later::off("the mesh", what));
    }

    /// Starts one sender per enrolled peer and, with `listen`, the listener; returns the sink to put in front of `next`
    /// (Go: Start, and the node as the sink). Errors as Go's: the peers file refused, a listen address that is not one IP.
    pub fn start(self, next: Box<dyn Sink>) -> Result<(MeshSink, usize), (String, Box<dyn Sink>)> {
        let (peers, skipped) = match detect::peers_and_skipped(&self.peers_path) {
            Ok(p) => p,
            Err(e) => return Err((e, next)),
        };
        let mut queues = Vec::new();
        for p in peers.iter().filter(|p| p.fingerprint != self.id.fingerprint) {
            let cfg = match client_config(&self.id, &p.fingerprint) {
                Ok(c) => c,
                Err(e) => return Err((e, next)),
            };
            let (tx, rx) = std::sync::mpsc::sync_channel::<String>(QUEUE_LEN);
            let (to, log, faults) = (p.clone(), self.log.clone(), Faults::new(&self.out));
            match std::thread::Builder::new().name("mesh-send".into()).spawn(move || send_on(cfg, to, rx, log, faults)) {
                Ok(_) => queues.push(tx),
                Err(e) => self.off(&format!("nothing is sent to {} until heimdalld restarts: {e}", p.name)),
            }
        }
        if !self.listen.is_empty() {
            let ok = gonet_one_ip(&self.listen);
            if !ok {
                return Err((
                    "mesh_listen must be one IP address and port of your computer (not 0.0.0.0 or ::), for example the address of its WireGuard or LAN interface".into(),
                    next,
                ));
            }
            let ln = match TcpListener::bind(&self.listen) {
                Ok(l) => l,
                Err(e) => return Err((format!("listen tcp {}: bind: {}", self.listen, crate::sources::go_errno(&e)), next)),
            };
            let file = Arc::new(PeersFile::new(&self.peers_path, skipped, self.out.clone(), self.log.clone()));
            let cfg = match server_config(&self.id, file.clone()) {
                Ok(c) => c,
                Err(e) => return Err((e, next)),
            };
            let sh = Listener::new(cfg, file, &self.out);
            let log = self.log.clone();
            let listens = std::thread::Builder::new().name("mesh-listen".into()).spawn(move || serve(ln, sh, log));
            match listens {
                Ok(_) => (self.log)(&format!("mesh: listening on {} for {} enrolled peer(s)", self.listen, peers.len())),
                Err(e) => self.off(&format!("not listening on {} until heimdalld restarts: {e}", self.listen)),
            }
        }
        let min = rank(&self.min_severity);
        Ok((MeshSink { next, min, queues, dropped: Arc::default() }, peers.len()))
    }
}

fn gonet_one_ip(hp: &str) -> bool {
    crate::gonet::split_host_port(hp).and_then(|(h, _)| crate::gonet::parse_ip(h)).is_some_and(|ip| !crate::gonet::is_unspecified(&ip))
}

/// What one computer has of addresses: one of IPv4, a whole /64 of IPv6.
fn counted(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64).into(),
    }
}

/// What goes wrong while the mesh runs. A panic ends one connection, or one turn of a sender.
struct Faults {
    out: Out,
    told: Mutex<LogOnce>,
}

impl Faults {
    fn new(out: &Out) -> Faults {
        Faults { out: out.clone(), told: Mutex::default() }
    }

    /// An alert about `what` (always the same words for the same thing), once an hour at most, whoever causes it and however often.
    fn tell(&self, code: &str, what: &str, why: &str, remedy: &str) {
        if self.told.lock().unwrap_or_else(|p| p.into_inner()).first(what, Instant::now()) {
            (self.out)(about(code, &format!("{what}{why}"), remedy));
        }
    }

    /// Does `f`. A fault in it is told. True when there was none.
    fn apart(&self, lost: &str, f: impl FnOnce()) -> bool {
        let went = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_ok();
        if !went {
            self.tell(CODE_FAULT, &format!("a fault in heimdalld {lost}; the mesh keeps running"), "", FAULT_REMEDY);
        }
        went
    }
}

/// One peer's sender for as long as heimdalld runs: a fault loses the alerts it had in hand, and the next ones are sent.
fn send_on(cfg: Arc<rustls::ClientConfig>, p: Peer, rx: Receiver<String>, log: Log, faults: Faults) {
    let lost = format!("kept alerts from being sent to {} (at most {MAX_BATCH} each time)", p.name);
    while !faults.apart(&lost, || send(&cfg, &p, &rx, &log)) {}
}

/// Waits for alerts, sends up to 50 at once, backs off while the peer is unreachable (Go: send).
fn send(cfg: &Arc<rustls::ClientConfig>, p: &Peer, rx: &Receiver<String>, log: &Log) {
    let mut backoff = BACKOFF_FIRST;
    let mut pending: Vec<String> = Vec::new();
    loop {
        if pending.is_empty() {
            match rx.recv() {
                Ok(w) => pending.push(w),
                Err(_) => return,
            }
        }
        while pending.len() < MAX_BATCH {
            match rx.try_recv() {
                Ok(w) => pending.push(w),
                Err(_) => break,
            }
        }
        let body = format!("{{\"alerts\":[{}]}}", pending.join(","));
        let r = match post(cfg, &p.address, "POST", PATH, body.as_bytes()) {
            Ok(code) if code < 300 => Ok(()),
            Ok(code) => Err(format!("answered {code}")),
            Err(e) => Err(e),
        };
        match r {
            Ok(()) => {
                pending.clear();
                backoff = BACKOFF_FIRST;
            }
            Err(e) => {
                log(&format!(
                    "mesh: could not send {} alert(s) to {} ({}): {e}; next try in {}",
                    pending.len(),
                    p.name,
                    p.address,
                    gotext::duration(backoff.as_nanos() as i64)
                ));
                // new alerts keep queueing (at most 256) while it waits
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
    }
}

/// What the listener's connections have together.
struct Listener {
    cfg: Arc<rustls::ServerConfig>,
    peers: Arc<PeersFile>,
    out: Out,
    limits: Mutex<HashMap<String, Bucket>>,
    faults: Faults,
    places: Arc<Places<IpAddr>>,
    kept: Arc<Places<IpAddr>>,
}

impl Listener {
    fn new(cfg: Arc<rustls::ServerConfig>, peers: Arc<PeersFile>, out: &Out) -> Listener {
        let (places, kept) = (Places::new(PLACES, PLACES_EACH), Places::new(KEPT, KEPT_EACH));
        Listener { cfg, peers, out: out.clone(), limits: Mutex::default(), faults: Faults::new(out), places, kept }
    }

    /// The place of a connection from `ip`. None is told when it may keep a peer out, and not when one address, which is no peer's,
    /// has as many as it may.
    fn place(&self, ip: IpAddr) -> Option<Place<IpAddr>> {
        let ip = ip.to_canonical();
        let full = match self.places.take(counted(ip)) {
            Ok(place) => return Some(place),
            Err(full) => full,
        };
        let peer = self.peers.at(ip);
        let place = peer.and_then(|who| self.kept.take(who).ok());
        if place.is_none() && (peer.is_some() || full == Full::All) {
            let what = "the mesh: there are too many connections at once, so a peer may be kept out for now";
            let remedy = "only let your peers' addresses reach the port of mesh_listen (the firewall rule in docs/MESH.md). To see who is connected: sudo ss -tnp | grep heimdalld";
            self.faults.tell(CODE_OFF, what, "", remedy);
        }
        place
    }
}

fn serve(ln: TcpListener, sh: Listener, log: Log) {
    let sh = Arc::new(sh);
    for conn in ln.incoming() {
        let Ok(tcp) = conn else {
            // (no descriptor left for it: not again and again at full speed)
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        sh.faults.apart(LOST, || take_in(&sh, tcp));
    }
    log("mesh: listener stopped");
}

const LOST: &str = "ended a connection of the mesh without an answer: what a peer sent with it may be missing";

/// Gives a new connection its place and its thread. Without one of them it is closed (a peer tries again by itself).
fn take_in(sh: &Arc<Listener>, tcp: TcpStream) {
    let Ok(from) = tcp.peer_addr() else { return }; // (gone already)
    let Some(place) = sh.place(from.ip()) else { return };
    let its = sh.clone();
    let call = move || {
        let _place = place; // given back however this ends
        its.faults.apart(LOST, || serve_one(tcp, &its, Instant::now() + CONN_TIME));
    };
    if let Err(e) = std::thread::Builder::new().name("mesh-conn".into()).spawn(call) {
        let what = "the mesh: a connection was rejected, because no thread could be started for it";
        let remedy =
            "find out what's using up the threads or the memory (systemctl status heimdall, ps -eLf); a peer tries again by itself";
        sh.faults.tell(CODE_OFF, what, &format!(": {e}"), remedy);
    }
}

/// One connection, over by `end`: who sends a byte now and then, for which no key is needed, would keep its place for good.
fn serve_one(tcp: TcpStream, sh: &Listener, end: Instant) {
    let Ok(conn) = rustls::ServerConnection::new(sh.cfg.clone()) else { return };
    let mut s = rustls::StreamOwned::new(conn, Until { s: &tcp, end });
    let req = crate::api::read_request(&mut s);
    let (status, alerts) = match req {
        Err((code, _)) => (code, Vec::new()),
        Ok(r) => {
            let peer = s
                .conn
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(|c| cert_fingerprint(c.as_ref()))
                .and_then(|fp| sh.peers.find(&fp));
            let now = Instant::now();
            let mut lim = sh.limits.lock().unwrap_or_else(|p| p.into_inner());
            let b = peer.as_ref().map(|p| *lim.entry(p.name.clone()).or_insert_with(|| Bucket::new(now)));
            let mut b = b.unwrap_or_else(|| Bucket::new(now));
            let res = receive(&r.method, &r.path, &r.body, peer.as_ref(), &mut b, now);
            if let Some(p) = &peer {
                lim.insert(p.name.clone(), b);
            }
            res
        }
    };
    for a in alerts {
        (sh.out)(a);
    }
    let text = match status {
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let body: &[u8] = match status {
        204 => b"",
        400 => b"bad batch\n",
        403 => b"forbidden\n",
        404 => b"404 page not found\n",
        429 => b"too many alerts\n",
        _ => b"",
    };
    let head = format!("HTTP/1.1 {status} {text}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = s.write_all(&[head.as_bytes(), body].concat());
    let _ = s.flush();
    s.conn.send_close_notify();
    let _ = s.flush();
}

/// The fuzz target's body: a request body from an enrolled peer, and the same bytes as a presented certificate. Whatever
/// the bytes: the answer is 204, 400 or 429, at most 50 alerts come of it, each a `mesh` alert labelled with the peer, its
/// texts bounded, never above critical; a certificate that does not read has no fingerprint.
pub fn fuzz_batch(data: &[u8]) {
    let peer = Peer { name: "lab".into(), fingerprint: format!("hm1-{}", "a".repeat(32)), address: "127.0.0.1:8931".into() };
    let now = Instant::now();
    let mut b = Bucket::new(now);
    let (status, alerts) = receive("POST", PATH, data, Some(&peer), &mut b, now);
    assert!(matches!(status, 204 | 400 | 429), "{status}");
    assert!(alerts.len() <= MAX_BATCH);
    if status == 400 {
        assert!(alerts.is_empty());
    }
    for a in &alerts {
        assert_eq!(a.detector_id, DETECTOR_ID);
        assert!(a.summary.starts_with("[lab] ") && a.summary.len() <= 6 + 3 * MAX_SUMMARY + 3, "{}", a.summary.len());
        for k in ["remote_detector", "remote_source"] {
            assert!(a.fields[k].len() <= 3 * 40);
        }
        assert_eq!(a.fields["peer"], "lab");
    }
    if let Some(fp) = cert_fingerprint(data) {
        assert!(fp.len() == 36 && fp.starts_with("hm1-"));
    }
    // the same bytes as a key file (`heimdalld mesh init` reads one): a key or refused, never a panic
    if let Some((label, der)) = pem_first(data) {
        if let (true, Ok(id)) = (label == "PRIVATE KEY", identity(der)) {
            assert!(id.fingerprint.len() == 36 && id.fingerprint.starts_with("hm1-"));
        }
    }
    // and as a peers file: the two peer rules agree, and what `enroll` writes reads back as the same peers
    if let Ok(v) = gojson::parse_first(data) {
        let mut ps: Vec<Peer> = Vec::new();
        let _ = gojson::FromGo::read_into(&mut ps, &v, "");
        for p in &ps {
            assert_eq!(validate_peer(p).is_ok(), detect::valid_peer(p), "{p:?}");
        }
        let kept: Vec<Peer> = ps.into_iter().filter(detect::valid_peer).collect();
        let back = gojson::parse(peers_json(&kept).as_bytes()).expect("the peers file reads back");
        let mut again: Vec<Peer> = Vec::new();
        gojson::FromGo::read_into(&mut again, &back, "").expect("the peers file reads back");
        assert_eq!(again, kept);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// No certificate bytes make the reader panic or read out of bounds (inputs up to 12 bytes).
    #[kani::proof]
    #[kani::unwind(14)]
    fn reading_a_certificate_never_panics() {
        let len: usize = kani::any();
        kani::assume(len <= 12);
        let b: [u8; 12] = kani::any();
        let _ = der_next(&b[..len]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer's batch nested as deep as Go reads (10,000 levels) or deeper is answered as Go's node answers it, on the stack
    /// a connection's thread has (std's 2 MiB; HEI-90): read, and refused only for a type error, up to 10,000 levels; 400
    /// ("exceeded max depth") past them, the 64 KiB cut included.
    #[test]
    fn deep_batches_are_answered_on_a_connections_stack() {
        let t = std::thread::Builder::new().name("mesh-conn".into());
        t.spawn(|| {
            let peer = Peer { name: "lab".into(), fingerprint: format!("hm1-{}", "a".repeat(32)), address: "127.0.0.1:8931".into() };
            let now = Instant::now();
            let array = |n: usize| "[".repeat(n) + &"]".repeat(n);
            for n in [9_999, 10_000, 10_001, 100_000] {
                let deep = n > 10_000;
                for (body, read) in [
                    (format!("{{\"alerts\":[{}]}}", array(n - 2)), 400),
                    (format!("{{\"x\":{}}}", array(n - 1)), 204),
                    ("[".repeat(n), 400),
                ] {
                    let mut b = Bucket::new(now);
                    let (status, alerts) = receive("POST", PATH, body.as_bytes(), Some(&peer), &mut b, now);
                    assert_eq!((status, alerts.len()), (if deep { 400 } else { read }, 0), "{n}: {}", &body[..12]);
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
    }

    #[test]
    fn fingerprints_as_go_writes_them() {
        // Go: base32.StdEncoding without padding, lowercased
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32_lower(b""), "");
        assert_eq!(base32_lower(b"f"), "my");
        let fp = fingerprint(&[0u8; 32]);
        assert!(fp.len() == 36 && fp.starts_with("hm1-") && fp[4..].bytes().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c)));
        assert_eq!(b64_decode(&b64_encode(b"any bytes \x00\xff")).unwrap(), b"any bytes \x00\xff");
    }

    /// HEI-149: what is wrong with the peers file is told once for each cause, however often the file is read, and once an hour at most
    /// when it comes and goes.
    #[test]
    fn a_peers_file_in_trouble_is_told_once_for_each_cause() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("heimdall-mesh-trouble-{}.json", std::process::id())).display().to_string();
        let peer = format!(r#"{{"name":"lab","fingerprint":"hm1-{}","address":"127.0.0.1:9"}}"#, "a".repeat(32));
        let (good, odd) = (format!("[{peer}]"), format!(r#"[{{"name":"x"}},{peer}]"#));
        let put = |text: &str, mode| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let said: Arc<Mutex<Vec<String>>> = Arc::default();
        let (o, l) = (said.clone(), said.clone());
        let out: Out = Arc::new(move |a| o.lock().unwrap().push(format!("{} {}", a.fields["error_code"], a.summary)));
        let log: Log = Arc::new(move |m| l.lock().unwrap().push(m.into()));
        let f = PeersFile::new(&path, 0, out.clone(), log.clone());
        let start = Instant::now();
        // how many peers ten reads find at that minute, and what was said of it
        let read = |f: &PeersFile, minute: u64| {
            let now = start + Duration::from_secs(60 * minute);
            let n = (0..10).map(|_| f.read(now).len()).max().unwrap();
            (n, std::mem::take(&mut *said.lock().unwrap()))
        };
        let once = |(n, said): (usize, Vec<String>), peers: usize, words: &str| {
            assert!(n == peers && said.len() == 1 && said[0].contains(words), "{words}: {n} {said:?}");
        };
        put(&good, 0o644);
        assert_eq!(read(&f, 0), (1, vec![]));
        put(&good, 0o666);
        once(read(&f, 1), 0, "daemon_part_off daemon_part_off: the mesh: no peer gets in: ");
        assert_eq!(read(&f, 300), (0, vec![]), "the same still");
        put("{", 0o644);
        once(read(&f, 301), 0, &format!("no peer gets in: {path}: "));
        put(&good, 0o644);
        once(read(&f, 302), 1, "is in order again");
        // again within the hour: not told, nor that it is over; still there after the hour: told
        put("{", 0o644);
        assert_eq!(read(&f, 303), (0, vec![]));
        put(&good, 0o644);
        assert_eq!(read(&f, 304), (1, vec![]));
        put("{", 0o644);
        assert_eq!(read(&f, 305), (0, vec![]));
        once(read(&f, 362), 0, "daemon_part_off");
        // one entry is no peer: the other gets in
        put(&odd, 0o644);
        once(read(&f, 363), 1, "1 of the peers in ");
        // another trouble, told within the hour already, in place of the one just told: the log still says that it is over
        put("{", 0o644);
        assert_eq!(read(&f, 364), (0, vec![]));
        put(&good, 0o644);
        once(read(&f, 365), 1, "is in order again");
        // as it was at the start, when the daemon told it
        put(&odd, 0o644);
        let f = PeersFile::new(&path, 1, out, log);
        assert_eq!(read(&f, 0), (1, vec![]));
        put(&good, 0o666);
        once(read(&f, 1), 0, "must be root's");
        std::fs::remove_file(&path).unwrap();
    }

    /// HEI-149: a connection that sends a byte now and then gives its place back when its time is over.
    #[test]
    fn a_connection_that_dawdles_is_ended() {
        let id = identity(pkcs8_v1(&[7; 32])).unwrap();
        let (out, log): (Out, Log) = (Arc::new(|_| ()), Arc::new(|_| ()));
        let peers = Arc::new(PeersFile::new("/nonexistent/mesh-peers.json", 0, out.clone(), log));
        let cfg = server_config(&id, peers.clone()).unwrap();
        let sh = Listener::new(cfg, peers, &out);
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut slow = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
        let (tcp, _) = ln.accept().unwrap();
        let (over, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            serve_one(tcp, &sh, Instant::now() + Duration::from_millis(300));
            over.send(()).unwrap();
        });
        // the head of a TLS record of 16 KiB, and then its bytes, one at a time
        slow.write_all(&[22, 3, 1, 0x40, 0]).unwrap();
        for _ in 0..400 {
            let _ = slow.write_all(&[1]);
            if ended.recv_timeout(Duration::from_millis(50)).is_ok() {
                return;
            }
        }
        panic!("it still has its place");
    }

    /// HEI-152: one address has its share of the places, an IPv6 /64 counts as one, and the peers' addresses have some of their own.
    /// That a peer may be kept out is told once.
    #[test]
    fn an_address_has_its_share_of_the_places() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("heimdall-mesh-places-{}.json", std::process::id())).display().to_string();
        let peer = |n: usize, at: &str| {
            format!(r#"{{"name":"p{n}","fingerprint":"hm1-{}","address":"{at}"}}"#, char::from(b'a' + n as u8).to_string().repeat(32))
        };
        let text = [peer(0, "192.0.2.1:9"), peer(1, "[2001:db8:0:1::1]:9"), peer(2, "[2001:db8:0:1::2]:9")].join(",");
        std::fs::write(&path, format!("[{text}]")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let said: Arc<Mutex<Vec<String>>> = Arc::default();
        let o = said.clone();
        let out: Out = Arc::new(move |a| o.lock().unwrap().push(format!("{} {}", a.fields["path"], a.summary)));
        let peers = Arc::new(PeersFile::new(&path, 0, out.clone(), Arc::new(|_| ())));
        let cfg = server_config(&identity(pkcs8_v1(&[7; 32])).unwrap(), peers.clone()).unwrap();
        let sh = Listener::new(cfg, peers, &out);
        let from = |ip: &str| sh.place(ip.parse().unwrap());
        // as many as it gets of 20
        let many = |ip: &str| (0..20).filter_map(|_| from(ip)).collect::<Vec<_>>();

        let a = many("198.51.100.1");
        assert_eq!((a.len(), many("::ffff:198.51.100.1").len()), (PLACES_EACH, 0), "the same address, written in two ways");
        assert!(said.lock().unwrap().is_empty(), "it keeps nobody else out");
        let mut b: Vec<_> = (0..20).filter_map(|i| from(&format!("2001:db8:0:2::{i:x}"))).collect();
        assert_eq!(b.len(), PLACES - PLACES_EACH, "one computer, whatever address of its network it takes");
        assert!(said.lock().unwrap().is_empty());

        // every open place is taken: another address gets none, which may be a peer's that changed
        assert!(from("198.51.100.2").is_none() && from("2001:db8:0:3::1").is_none());
        let told = std::mem::take(&mut *said.lock().unwrap());
        assert!(
            told.len() == 1 && told[0].starts_with("the mesh daemon_part_off: the mesh: there are too many connections at once"),
            "{told:?}"
        );
        assert!(told[0].contains("To see who is connected: "), "{told:?}");
        // a peer's own address gets one; others in its network have a share apart from it
        assert_eq!(many("2001:db8:0:1::77").len(), KEPT_EACH);
        let c = (many("2001:db8:0:1:5::7"), from("2001:db8:0:1::1").unwrap(), from("192.0.2.1").unwrap());
        assert_eq!(c.0.len(), KEPT_EACH);
        assert!(from("2001:db8:0:1::2").is_none(), "all that are kept are taken");
        drop(c);
        // what is given back is there for the next
        b.pop();
        assert!(from("198.51.100.2").is_some() && from("198.51.100.1").is_none());
        drop((a, b));
        assert!(said.lock().unwrap().is_empty(), "within the hour");
        // a peer's own address has both shares; only when those are taken may the peer be kept out, though others still get a place
        let sh = Listener::new(sh.cfg.clone(), sh.peers.clone(), &out);
        let from = |ip: &str| sh.place(ip.parse().unwrap());
        let d: Vec<_> = (0..PLACES_EACH + KEPT_EACH).map_while(|_| from("192.0.2.1")).collect();
        assert!(d.len() == PLACES_EACH + KEPT_EACH && said.lock().unwrap().is_empty());
        assert!(from("192.0.2.1").is_none() && from("192.0.2.1").is_none() && from("198.51.100.1").is_some());
        assert_eq!(said.lock().unwrap().len(), 1);
        std::fs::remove_file(&path).unwrap();
    }

    /// The Kani claim, over every input of up to 3 bytes without Kani.
    #[test]
    fn reading_a_certificate_never_panics() {
        for len in 0..=3usize {
            for n in 0..(1u32 << (8 * len)) {
                let b = n.to_le_bytes();
                let _ = der_next(&b[..len]);
                let _ = cert_fingerprint(&b[..len]);
            }
        }
    }

    #[test]
    fn the_rate_is_120_a_minute() {
        let t = Instant::now();
        let mut b = Bucket::new(t);
        assert_eq!((0..200).filter(|_| b.take(t)).count(), 120);
        assert!(!b.take(t + Duration::from_millis(400)));
        assert!(b.take(t + Duration::from_millis(500)));
        assert_eq!((0..200).filter(|_| b.take(t + Duration::from_secs(3600))).count(), 120, "the burst never exceeds 120");
    }
}
