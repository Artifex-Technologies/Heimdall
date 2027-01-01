//! /proc/net/tcp{,6} read once per interval and shared by the port, connection and listener watchers (Go:
//! internal/sources/netsource, tables.go, netsource.go, lan.go, conn.go, procinfo.go). A socket's owner is looked for once
//! (an inode not seen before), the programs that already hold connections first.

use super::{Msg, Source};
use crate::aside::Aside;
use crate::event::{Event, Fields};
use crate::gojson;
use crate::gonet;
use crate::gotime::Time;
use crate::ipintel::{Lists, Resolver};
use crate::remoteaccess::{Identifier, Tool};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

const ESTABLISHED: u8 = 0x01;
const LISTEN: u8 = 0x0A;

#[derive(Clone, Debug, PartialEq)]
pub struct Socket {
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub state: u8,
    pub uid: i64,
    pub inode: u64,
}

/// An address of /proc/net as Go's net.IP.String writes it.
pub fn ip_text(ip: &IpAddr) -> String {
    gonet::canonical(*ip).to_string()
}

fn hex_ip(s: &str) -> Option<IpAddr> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut raw = [0u8; 16];
    let n = s.len() / 2;
    if n != 4 && n != 16 {
        return None;
    }
    let hexv = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        raw[i] = hexv(pair[0]) << 4 | hexv(pair[1]);
    }
    match n {
        4 => Some(IpAddr::V4(Ipv4Addr::new(raw[3], raw[2], raw[1], raw[0]))),
        16 => {
            let mut b = [0u8; 16];
            for g in 0..4 {
                let o = g * 4;
                b[o..o + 4].copy_from_slice(&[raw[o + 3], raw[o + 2], raw[o + 1], raw[o]]);
            }
            Some(gonet::canonical(IpAddr::V6(Ipv6Addr::from(b))))
        }
        _ => None,
    }
}

fn hex_addr(f: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = f.split_once(':')?;
    Some((hex_ip(ip)?, u16::from_str_radix(port, 16).ok()?))
}

/// The rows of a /proc/net/tcp-shaped file (the header line skipped).
pub fn parse_proc_net(text: &str) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        // /proc is ASCII: splitting on ASCII white space is strings.Fields here, and much cheaper than the Unicode table
        let f: Vec<&str> = line.split_ascii_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let (Some((local, lp)), Some((remote, rp))) = (hex_addr(f[1]), hex_addr(f[2])) else { continue };
        let Ok(state) = u8::from_str_radix(f[3], 16) else { continue };
        let (mut uid, mut inode) = (0, 0);
        if f.len() > 9 {
            uid = crate::gotext::atoi(f[7]).unwrap_or(0);
            inode = f[9].parse().unwrap_or(0);
        }
        out.push(Socket { local, local_port: lp, remote, remote_port: rp, state, uid, inode });
    }
    out
}

/// Reads the socket tables (Go: readTables): the entries of every file that opened; the last error when none did.
pub fn read_tables(paths: &[String]) -> std::io::Result<Vec<Socket>> {
    let mut out = Vec::new();
    let mut last = None;
    let mut opened = 0;
    for p in paths {
        match crate::state::kernel_text(p) {
            Ok(t) => {
                opened += 1;
                out.extend(parse_proc_net(&t));
            }
            Err(e) => last = Some(e),
        }
    }
    if opened == 0 {
        return Err(last.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound)));
    }
    Ok(out)
}

fn net_event(kind: &str, text: String, f: Fields) -> Event {
    Event { source: "host-network".into(), session_id: String::new(), time: Time::now(), kind: kind.into(), text, fields: f }
}

/// The ecosystem's own ports off loopback (Go: PortWatcher).
pub struct PortWatcher {
    ports: BTreeSet<u16>,
    binds: BTreeSet<u16>,
    peers: BTreeSet<String>,
    first: bool,
}

impl PortWatcher {
    pub fn new(ports: &[i64]) -> PortWatcher {
        PortWatcher {
            ports: ports.iter().filter_map(|&p| u16::try_from(p).ok()).collect(),
            binds: BTreeSet::new(),
            peers: BTreeSet::new(),
            first: true,
        }
    }

    /// A watcher whose first look reports what it sees, as Go's `PortWatcher.Poll` does when called alone (`heimdalld scan`);
    /// the daemon's first look only learns.
    pub fn reporting_first(mut self) -> PortWatcher {
        self.first = false;
        self
    }

    pub fn observe(&mut self, entries: &[Socket]) -> Vec<Event> {
        let mut events = Vec::new();
        let (mut binds, mut peers) = (BTreeSet::new(), BTreeSet::new());
        for e in entries {
            if !self.ports.contains(&e.local_port) {
                continue;
            }
            match e.state {
                LISTEN if !e.local.is_loopback() => {
                    binds.insert(e.local_port);
                    if !self.binds.contains(&e.local_port) {
                        let a = ip_text(&e.local);
                        events.push(net_event(
                            "non_loopback_bind",
                            format!("port {} bound on {a}", e.local_port),
                            Fields::from([("port".to_string(), e.local_port.to_string()), ("address".to_string(), a)]),
                        ));
                    }
                }
                ESTABLISHED if !e.remote.is_loopback() => {
                    let r = ip_text(&e.remote);
                    let key = format!("{}|{r}|{}", e.local_port, e.remote_port);
                    peers.insert(key.clone());
                    if !self.peers.contains(&key) {
                        events.push(net_event(
                            "non_loopback_peer",
                            format!("port {} connected from {r}:{}", e.local_port, e.remote_port),
                            Fields::from([
                                ("local_port".to_string(), e.local_port.to_string()),
                                ("remote_addr".to_string(), r),
                                ("remote_port".to_string(), e.remote_port.to_string()),
                            ]),
                        ));
                    }
                }
                _ => {}
            }
        }
        self.binds = binds;
        self.peers = peers;
        // the daemon's first look only learns (Go: Tables.Ports)
        if std::mem::take(&mut self.first) {
            return Vec::new();
        }
        events
    }
}

/// Programs starting to listen off loopback (Go: ListenWatcher).
pub struct ListenWatcher {
    pub proc_root: String,
    known: BTreeSet<String>,
    learned: bool,
}

const EXPECTED_UDP: [u16; 4] = [68, 546, 5353, 1900];

impl ListenWatcher {
    pub fn new(proc_root: &str) -> ListenWatcher {
        ListenWatcher { proc_root: proc_root.into(), known: BTreeSet::new(), learned: false }
    }

    /// The listeners as "proto/port", and the address each one is bound to (the first seen: a Limbo guest's sinkhole responder
    /// on its gateway address, HEI-6).
    fn listening(&self, tcp: &[Socket]) -> (Vec<String>, std::collections::BTreeMap<String, String>) {
        let mut addrs = std::collections::BTreeMap::new();
        let mut out: Vec<String> = Vec::new();
        for e in tcp.iter().filter(|e| !e.local.is_loopback() && e.state == LISTEN) {
            let k = format!("tcp/{}", e.local_port);
            addrs.entry(k.clone()).or_insert_with(|| ip_text(&e.local));
            out.push(k);
        }
        let (mut lo, mut hi) = (32768i64, 60999i64);
        if let Ok(s) = crate::state::kernel_text(format!("{}/sys/net/ipv4/ip_local_port_range", self.proc_root)) {
            let mut it = s.split_whitespace();
            if let Some(l) = it.next().and_then(gonet::sscan_int) {
                lo = l;
                if let Some(h) = it.next().and_then(gonet::sscan_int) {
                    hi = h;
                }
            }
        }
        for f in ["net/udp", "net/udp6"] {
            let Ok(t) = crate::state::kernel_text(format!("{}/{f}", self.proc_root)) else { continue };
            for e in parse_proc_net(&t) {
                let p = e.local_port as i64;
                if e.local.is_loopback()
                    || e.state != 0x07
                    || !gonet::is_unspecified(&e.remote)
                    || EXPECTED_UDP.contains(&e.local_port)
                    || (p >= lo && p <= hi)
                {
                    continue;
                }
                let k = format!("udp/{}", e.local_port);
                addrs.entry(k.clone()).or_insert_with(|| ip_text(&e.local));
                out.push(k);
            }
        }
        out.sort();
        (out, addrs)
    }

    pub fn observe(&mut self, tcp: &[Socket]) -> Vec<Event> {
        let mut events = Vec::new();
        let (now, addrs) = self.listening(tcp);
        for k in now {
            if !self.known.insert(k.clone()) || !self.learned {
                continue;
            }
            let (proto, port) = k.split_once('/').unwrap_or((&k, ""));
            events.push(net_event(
                "new_listener",
                format!("a program started listening for connections from the network on {k}"),
                Fields::from([
                    ("proto".to_string(), proto.to_string()),
                    ("port".to_string(), port.to_string()),
                    ("addr".to_string(), addrs.get(&k).cloned().unwrap_or_default()),
                ]),
            ));
        }
        self.learned = true;
        events
    }
}

const INTERPRETERS: [&str; 8] = ["python", "python3", "ruby", "perl", "java", "node", "bash", "sh"];

fn is_interpreter(exe: &str) -> bool {
    let b = crate::remoteaccess::base(exe);
    INTERPRETERS.contains(&b) || INTERPRETERS.contains(&b.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
}

/// The file an interpreter runs (Go: scriptOf): never other arguments.
pub fn script_of(exe: &str, argv: &[String], cwd: &str) -> String {
    if !is_interpreter(exe) {
        return String::new();
    }
    let join = |a: &str, b: &str| super::clean_path(&format!("{a}/{b}"));
    let mut i = 1;
    while i < argv.len() {
        let a = &argv[i];
        if a == "-jar" && i + 1 < argv.len() {
            let j = &argv[i + 1];
            if !j.starts_with('/') && !cwd.is_empty() {
                return join(cwd, j);
            }
            return j.clone();
        }
        if a == "-m" || a == "-c" || a == "-e" {
            return String::new();
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        if a.starts_with('/') {
            return super::clean_path(a);
        }
        if cwd.starts_with('/') {
            return join(cwd, a);
        }
        return String::new();
    }
    String::new()
}

/// The AI agent among a process's parents (Go: agentAncestor).
pub fn agent_ancestor(proc_root: &str, mut pid: i64) -> String {
    for _ in 0..64 {
        if pid <= 1 {
            break;
        }
        let Ok(b) = crate::state::kernel(format!("{proc_root}/{pid}/stat")) else { return String::new() };
        let s = crate::gotext::lossy(&b);
        let (Some(open), Some(close)) = (s.find('('), s.rfind(')')) else { return String::new() };
        if close < open {
            return String::new();
        }
        let comm = &s[open + 1..close];
        if comm == "sarina" {
            return comm.to_owned();
        }
        let rest: Vec<&str> = crate::gotext::fields(&s[close + 1..]).collect();
        let Some(next) = rest.get(1).and_then(|r| crate::gotext::atoi(r)) else { return String::new() };
        if next == pid {
            return String::new();
        }
        pid = next;
    }
    String::new()
}

/// The command lines of processes. The kernel reads one out of the memory of its process, and waits for that as long as the
/// process likes: so it is asked aside, and while one is away there is none for any other process.
#[derive(Default)]
struct CommandLines(Aside<Vec<u8>>);

impl CommandLines {
    fn of(&mut self, proc_root: &str, pid: i64) -> Vec<String> {
        // (one that was late is of a connection that is told by now)
        self.0.back();
        let path = format!("{proc_root}/{pid}/cmdline");
        let read = move || {
            #[expect(clippy::disallowed_methods, reason = "it may wait here: this thread does nothing else")]
            let f = std::fs::File::open(path);
            let mut b = Vec::new();
            // (the script stands at its beginning)
            let _ = f.and_then(|f| f.take(64 << 10).read_to_end(&mut b));
            b
        };
        match self.0.ask("cmdline", read) {
            Some(b) if !b.is_empty() => crate::gotext::lossy(&b).trim_end_matches('\0').split('\0').map(str::to_owned).collect(),
            _ => Vec::new(),
        }
    }
}

/// The most connections that wait to be told what their program is built from.
const MAX_UNSURE: usize = 256;

/// Writes on a connection which remote-access tool its program is.
fn tag(f: &mut Fields, (p, signal): Tool, exe: &str) {
    for (k, v) in [("ra_provider", p.id), ("provider_name", p.name), ("ra_kind", p.kind), ("ra_signal", signal.into())] {
        f.insert(k.into(), v);
    }
    f.insert("exe".into(), exe.to_owned());
}

fn readlink(p: &str) -> String {
    std::fs::read_link(p).map(|l| crate::gotext::lossy(std::os::unix::ffi::OsStrExt::as_bytes(l.as_os_str()))).unwrap_or_default()
}

#[derive(Clone, Debug, Default)]
struct Owner {
    pid: i64,
    comm: String,
    app: String,
    exe: String,
    script: String,
    agent: String,
}

#[derive(Default)]
struct StateFile {
    known: Vec<String>,
}
crate::go_struct!(StateFile { known: "known" });

/// Which process connects to which remote address (Go: ConnWatcher). No packet contents, ever. A (process, remote address,
/// port) is reported once; a connection this computer accepted (a socket listens on its local port) is keyed by (process,
/// local port, remote address) and marked `direction` "in" instead: a client of a server here comes from a new source port
/// each time, and a known address on a new source port is not a new destination (HEI-4).
pub struct ConnWatcher {
    proc_root: String,
    state_path: String,
    policy_path: String,
    known: HashSet<String>,
    loaded: bool,
    learning: bool,
    pub origins: Option<Resolver>,
    pub threats: Option<Lists>,
    pub remote_access: Option<Identifier>,
    /// The names programs looked up (HEI-47, `super::dnsnames`): `name` on a new connection made from here, kept in memory
    /// only.
    pub names: Option<super::dnsnames::Names>,
    owned: HashMap<u64, Option<Owner>>,
    lines: CommandLines,
    /// Connections that were told before it was known what their program (the first two: its path and its process) is
    /// built from, as its file did not answer in time. The first one's is being looked at.
    unsure: VecDeque<(String, i64, Event)>,
}

/// systemd's app slice name of a cgroup line (Settings' per-app network policy), sanitised as Go does.
fn app_of(cgroup: &str) -> String {
    let Some(i) = cgroup.find("lapp_") else { return String::new() };
    let rest = &cgroup[i + 5..];
    let Some(end) = rest.find(".slice") else { return String::new() };
    let name = &rest[..end];
    if name.is_empty() || name.contains('/') {
        return String::new();
    }
    sanitize_app(name)
}

fn sanitize_app(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-') { c } else { '_' }).collect()
}

impl ConnWatcher {
    pub fn new(proc_root: &str, state_path: &str, policy_path: &str) -> ConnWatcher {
        ConnWatcher {
            proc_root: proc_root.into(),
            state_path: state_path.into(),
            policy_path: policy_path.into(),
            known: HashSet::new(),
            loaded: false,
            learning: false,
            origins: None,
            threats: None,
            remote_access: None,
            names: None,
            owned: HashMap::new(),
            lines: CommandLines::default(),
            unsure: VecDeque::new(),
        }
    }

    /// Tells the connections of `unsure` once more whose program turns out to be a remote-access tool.
    fn sure_by_now(&mut self, events: &mut Vec<Event>) {
        let Some(id) = &mut self.remote_access else { return };
        while let Some((exe, pid, _)) = self.unsure.front() {
            let Some(found) = id.by_file(exe, Some(*pid)) else { return };
            let Some((exe, _, mut e)) = self.unsure.pop_front() else { return };
            if let Some(tool) = found {
                tag(&mut e.fields, tool, &exe);
                e.time = Time::now();
                events.push(e);
            }
        }
    }

    fn load(&mut self) {
        self.loaded = true;
        match crate::state::read(&self.state_path) {
            Err(_) => self.learning = true,
            Ok(b) => {
                if let Ok(s) = gojson::unmarshal(&b, StateFile::default()) {
                    self.known.extend(s.known);
                }
            }
        }
    }

    fn save(&self) -> std::io::Result<()> {
        if self.state_path.is_empty() {
            return Ok(());
        }
        let mut keys: Vec<&String> = self.known.iter().collect();
        keys.sort();
        let mut out = String::from("{\"known\":[");
        for (i, k) in keys.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            gojson::write_str(&mut out, k);
        }
        out.push_str("]}");
        crate::state::write_atomic(&self.state_path, out.as_bytes(), 0o600)
    }

    fn blocked_apps(&self) -> HashSet<String> {
        #[derive(Default)]
        struct Policy {
            rules: BTreeMap<String, BTreeMap<String, String>>,
        }
        crate::go_struct!(Policy { rules: "rules" });
        let Ok(b) = crate::state::read(&self.policy_path) else { return HashSet::new() };
        let Ok(p) = gojson::unmarshal(&b, Policy::default()) else { return HashSet::new() };
        p.rules.values().flat_map(|apps| apps.iter().filter(|(_, m)| *m == "block").map(|(a, _)| sanitize_app(a))).collect()
    }

    fn sockets_of(&mut self, pid: i64, want: &HashSet<u64>, out: &mut HashMap<u64, Owner>) -> bool {
        let fd_dir = format!("{}/{pid}/fd", self.proc_root);
        let Ok(rd) = std::fs::read_dir(&fd_dir) else { return false };
        let mut o: Option<Owner> = None;
        for fd in rd.flatten() {
            let link = readlink(&format!("{fd_dir}/{}", fd.file_name().to_string_lossy()));
            let Some(ino) = link.strip_prefix("socket:[").and_then(|l| l.strip_suffix(']')).and_then(|n| n.parse::<u64>().ok()) else {
                continue;
            };
            if !want.contains(&ino) || out.contains_key(&ino) {
                continue;
            }
            let owner = o.get_or_insert_with(|| {
                let base = format!("{}/{pid}", self.proc_root);
                let comm = crate::state::kernel(format!("{base}/comm"))
                    .map(|b| crate::gotext::trim_space(&crate::gotext::lossy(&b)).to_owned())
                    .unwrap_or_default();
                let cg = crate::state::kernel(format!("{base}/cgroup")).map(|b| crate::gotext::lossy(&b)).unwrap_or_default();
                let exe = readlink(&format!("{base}/exe"));
                let cwd = readlink(&format!("{base}/cwd"));
                let argv = if is_interpreter(&exe) { self.lines.of(&self.proc_root, pid) } else { Vec::new() };
                let script = script_of(&exe, &argv, &cwd);
                Owner { pid, comm, app: app_of(&cg), agent: agent_ancestor(&self.proc_root, pid), exe, script }
            });
            out.insert(ino, owner.clone());
            if out.len() == want.len() {
                return true;
            }
        }
        false
    }

    fn resolve(&mut self, want: &HashSet<u64>) -> HashMap<u64, Owner> {
        let unseen: HashSet<u64> = want.iter().filter(|i| !self.owned.contains_key(i)).copied().collect();
        if !unseen.is_empty() {
            // the programs already holding connections first, busiest first
            let mut count: HashMap<i64, usize> = HashMap::new();
            for o in self.owned.values().flatten() {
                *count.entry(o.pid).or_default() += 1;
            }
            let mut hot: Vec<i64> = count.keys().copied().collect();
            hot.sort_by(|a, b| count[b].cmp(&count[a]).then(a.cmp(b)));
            let mut found = HashMap::new();
            let mut done = HashSet::new();
            let mut complete = false;
            for pid in hot {
                done.insert(pid);
                if self.sockets_of(pid, &unseen, &mut found) {
                    complete = true;
                    break;
                }
            }
            if !complete {
                if let Ok(rd) = std::fs::read_dir(&self.proc_root) {
                    for d in rd.flatten() {
                        let Some(pid) = d.file_name().to_str().and_then(crate::gotext::atoi) else { continue };
                        if done.contains(&pid) {
                            continue;
                        }
                        if self.sockets_of(pid, &unseen, &mut found) {
                            break;
                        }
                    }
                }
            }
            for ino in unseen {
                self.owned.insert(ino, found.remove(&ino));
            }
        }
        self.owned.retain(|ino, _| want.contains(ino)); // the connection is gone
        self.owned.iter().filter_map(|(i, o)| o.clone().map(|o| (*i, o))).collect()
    }

    pub fn observe(&mut self, all: &[Socket]) -> (Vec<Event>, Option<std::io::Error>) {
        if !self.loaded {
            self.load();
        }
        let entries: Vec<&Socket> =
            all.iter().filter(|e| e.state == ESTABLISHED && !e.remote.is_loopback() && !gonet::is_unspecified(&e.remote)).collect();
        let mut listening: HashMap<u16, Vec<IpAddr>> = HashMap::new();
        for e in all.iter().filter(|e| e.state == LISTEN) {
            listening.entry(e.local_port).or_default().push(e.local);
        }
        let want: HashSet<u64> = entries.iter().map(|e| e.inode).collect();
        if let Some(n) = &mut self.names {
            // a name is kept while a connection to its address is established, and no longer
            n.connections(&entries.iter().map(|e| e.remote).collect(), Instant::now());
        }
        let owners = self.resolve(&want);
        let blocked = self.blocked_apps();
        let mut events = Vec::new();
        self.sure_by_now(&mut events);
        let mut fresh = false;
        for e in entries {
            let o = owners.get(&e.inode);
            let def = Owner::default();
            let ow = o.unwrap_or(&def);
            let proc_ = if ow.comm.is_empty() { "unknown".to_string() } else { ow.comm.clone() };
            let r = ip_text(&e.remote);
            let inbound = accepted(&listening, e);
            let key = if inbound { format!("{proc_}|in:{}|{r}", e.local_port) } else { format!("{proc_}|{r}|{}", e.remote_port) };
            if !self.known.insert(key) {
                continue;
            }
            fresh = true;
            let mut f = Fields::from([
                ("process".to_string(), proc_.clone()),
                ("pid".to_string(), ow.pid.to_string()),
                ("app".to_string(), ow.app.clone()),
                ("uid".to_string(), e.uid.to_string()),
                ("remote_addr".to_string(), r.clone()),
                ("remote_port".to_string(), e.remote_port.to_string()),
                ("local_port".to_string(), e.local_port.to_string()),
            ]);
            for (k, v) in [("exe", &ow.exe), ("script", &ow.script), ("agent", &ow.agent)] {
                if !v.is_empty() {
                    f.insert(k.into(), v.clone());
                }
            }
            let mut text = format!("{proc_} (pid {}) connected to {r}:{}", ow.pid, e.remote_port);
            if inbound {
                f.insert("direction".into(), "in".into());
                text = format!("{proc_} (pid {}) accepted a connection on port {} from {r}", ow.pid, e.local_port);
            } else if let Some(name) = self.names.as_ref().and_then(|n| n.name(&e.remote)) {
                // the name the program looked up: in the event only, never in its text (alerts drop it:
                // alert::MEMORY_ONLY); a client that reached this computer was looked up by nobody here
                f.insert("name".into(), name.to_owned());
            }
            if let Some(res) = &mut self.origins {
                let og = res.lookup(&e.remote);
                f.extend(og.fields("remote_"));
                let t = og.text();
                f.insert("remote_origin".into(), t.clone());
                text += &format!(" ({t})");
            }
            if let Some(l) = &mut self.threats {
                let names = l.matching(&e.remote);
                if !names.is_empty() {
                    let joined = names.join(",");
                    text += &format!(" [on threat lists: {joined}]");
                    f.insert("remote_listed".into(), joined);
                }
            }
            if self.learning {
                f.insert("learning".into(), "1".into());
            }
            if !ow.app.is_empty() && blocked.contains(&ow.app) {
                f.insert("blocked".into(), "1".into());
            }
            let mut unsure = None;
            if let (Some(id), Some(o)) = (&mut self.remote_access, o) {
                let found = id.by_name(&o.exe, &o.comm).map(Some);
                // (while one is away no other is asked for)
                match found.or_else(|| self.unsure.is_empty().then(|| id.by_file(&o.exe, Some(o.pid))).flatten()) {
                    Some(Some(tool)) => tag(&mut f, tool, &o.exe),
                    Some(None) => {}
                    None => unsure = Some((o.exe.clone(), o.pid)),
                }
            }
            let e = net_event("new_connection", text, f);
            if let Some((exe, pid)) = unsure.filter(|_| self.unsure.len() < MAX_UNSURE) {
                self.unsure.push_back((exe, pid, e.clone()));
            }
            events.push(e);
        }
        self.learning = false;
        let err = if fresh { self.save().err() } else { None };
        (events, err)
    }
}

/// Whether an established socket is one this computer accepted (Go: accepted): a socket listens on its local port, on its
/// local address or on every address (0.0.0.0, or :: which also takes IPv4, read here as the IPv4 address). A connection made
/// from here does not get a listening port as its local port: the kernel hands out free ports only.
fn accepted(listening: &HashMap<u16, Vec<IpAddr>>, e: &Socket) -> bool {
    listening.get(&e.local_port).is_some_and(|ips| ips.iter().any(|ip| gonet::is_unspecified(ip) || *ip == e.local))
}

struct User {
    every: Duration,
    last: Option<Instant>,
    kind: UserKind,
}

enum UserKind {
    Ports(PortWatcher),
    Conns(Box<ConnWatcher>),
    Listen(ListenWatcher),
}

/// One read of the TCP tables per tick, shared by every watcher whose interval came (Go: Tables).
pub struct Tables {
    paths: Vec<String>,
    users: Vec<User>,
    next: Instant,
    first: bool,
    off: bool,
}

impl Tables {
    pub fn new(proc_root: &str) -> Tables {
        Tables {
            paths: vec![format!("{proc_root}/net/tcp"), format!("{proc_root}/net/tcp6")],
            users: Vec::new(),
            next: Instant::now(),
            first: true,
            off: false,
        }
    }
    pub fn ports(&mut self, w: PortWatcher, every: Duration) {
        self.users.push(User { every, last: None, kind: UserKind::Ports(w) });
    }
    pub fn connections(&mut self, w: ConnWatcher, every: Duration) {
        self.users.push(User { every, last: None, kind: UserKind::Conns(Box::new(w)) });
    }
    pub fn listeners(&mut self, w: ListenWatcher, every: Duration) {
        self.users.push(User { every, last: None, kind: UserKind::Listen(w) });
    }
    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }
    fn tick(&self) -> Duration {
        self.users.iter().map(|u| u.every).min().unwrap_or(Duration::from_secs(15))
    }
}

impl Source for Tables {
    fn name(&self) -> &'static str {
        "netsource"
    }
    fn due(&self) -> Option<Instant> {
        (!self.off && !self.users.is_empty()).then_some(self.next)
    }
    fn run(&mut self, now: Instant, out: &mut Vec<Msg>) {
        let tick = self.tick();
        self.next = now + tick;
        let first = std::mem::take(&mut self.first);
        let entries = match read_tables(&self.paths) {
            Ok(e) => e,
            Err(e) => {
                let text = super::go_errno(&e);
                if first && e.kind() == std::io::ErrorKind::NotFound {
                    self.off = true;
                    out.push(Msg::Log(format!("network watches unavailable, disabling: {text}")));
                } else {
                    out.push(Msg::Log(format!("network watch error: {text}")));
                }
                return;
            }
        };
        for u in &mut self.users {
            if u.last.is_some_and(|l| now.duration_since(l) + tick / 2 < u.every) {
                continue;
            }
            u.last = Some(now);
            let events = match &mut u.kind {
                UserKind::Ports(w) => w.observe(&entries),
                UserKind::Listen(w) => w.observe(&entries),
                UserKind::Conns(w) => {
                    let (ev, err) = w.observe(&entries);
                    if w.remote_access.as_mut().is_some_and(Identifier::was_late) {
                        out.push(Msg::Log(
                            "connection watch: the file of a program does not come back (it may lie on a drive that does not answer): \
                             until it does, a remote-access tool is only known by its name; what comes to light then is told then"
                                .into(),
                        ));
                    }
                    if std::mem::take(&mut w.lines.0.late) {
                        out.push(Msg::Log(
                            "connection watch: the command line of a process does not come back (its memory is held): until it \
                             does, no connection says which script made it"
                                .into(),
                        ));
                    }
                    if let Some(e) = err {
                        out.push(Msg::Log(format!("connection watch error: {}", super::go_errno(&e))));
                    }
                    ev
                }
            };
            out.extend(events.into_iter().map(Msg::Event));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_like_go() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1\n   1: 0A00000A:01BB 0500000A:C82A 01 00000000:00000000 00:00000000 00000000  1000        0 999 1\n";
        let s = parse_proc_net(t);
        assert_eq!(s.len(), 2);
        assert_eq!(ip_text(&s[0].local), "127.0.0.1");
        assert_eq!(s[0].local_port, 8080);
        assert_eq!(ip_text(&s[1].remote), "10.0.0.5");
        assert_eq!((s[1].uid, s[1].inode), (1000, 999));
        let v6 = hex_ip("00000000000000000000000001000000").unwrap();
        assert_eq!(ip_text(&v6), "::1");
        let mapped = hex_ip("0000000000000000FFFF00000100007F").unwrap();
        assert_eq!(ip_text(&mapped), "127.0.0.1");
    }

    /// A fake /proc as Go's conn_test.go builds it: pid 4242 ("curl", app slice lapp_demo) holds socket 777, established to
    /// 5.0.0.10:443; a loopback connection that must be ignored; and, in tcp6, socket 888 to the IPv4-mapped ::ffff:5.0.0.11:443.
    fn fake_proc(name: &str) -> String {
        let root = std::env::temp_dir().join(format!("heimdall-conn-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("net")).unwrap();
        std::fs::write(root.join("net/tcp"), "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:C000 0A000005:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 777 1 0000000000000000 20 4 30 10 -1\n   1: 0100007F:C001 0100007F:223D 01 00000000:00000000 00:00000000 00000000  1000        0 778 1 0000000000000000 20 4 30 10 -1\n").unwrap();
        std::fs::write(root.join("net/tcp6"), "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0000000000000000FFFF00000100007F:C002 0000000000000000FFFF00000B000005:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 888 1 0000000000000000 20 4 30 10 -1\n").unwrap();
        let pid = root.join("4242");
        std::fs::create_dir_all(pid.join("fd")).unwrap();
        std::os::unix::fs::symlink("socket:[777]", pid.join("fd/5")).unwrap();
        std::os::unix::fs::symlink("socket:[888]", pid.join("fd/6")).unwrap();
        std::fs::write(pid.join("comm"), "curl\n").unwrap();
        std::fs::write(pid.join("cgroup"), "0::/user.slice/user-1000.slice/user@1000.service/lapp_demo.slice/x.scope\n").unwrap();
        root.to_string_lossy().into_owned()
    }

    fn poll(w: &mut ConnWatcher, root: &str) -> Vec<Event> {
        let all = read_tables(&[format!("{root}/net/tcp"), format!("{root}/net/tcp6")]).unwrap();
        let (ev, err) = w.observe(&all);
        assert!(err.is_none(), "{err:?}");
        ev
    }

    /// Go: TestConnWatcherLearnsThenReportsNew, with the IPv4-mapped socket.
    #[test]
    fn learns_then_reports_new_like_go() {
        let root = fake_proc("learn");
        let state = format!("{root}/state.json");
        let policy = format!("{root}/policy.json");
        std::fs::write(&policy, r#"{"rules":{"1000":{"demo":"block"}}}"#).unwrap();
        let mut w = ConnWatcher::new(&root, &state, &policy);
        let ev = poll(&mut w, &root);
        assert_eq!(ev.len(), 2, "first poll: {:?}", ev.iter().map(|e| &e.text).collect::<Vec<_>>());
        let f = &ev[0].fields;
        for (k, v) in
            [("process", "curl"), ("app", "demo"), ("remote_addr", "5.0.0.10"), ("remote_port", "443"), ("learning", "1"), ("blocked", "1")]
        {
            assert_eq!(f.get(k).map(String::as_str), Some(v), "{k}");
        }
        assert_eq!(ev[1].fields["remote_addr"], "5.0.0.11", "an IPv4-mapped address is written as IPv4, as Go's net.IP does");
        assert!(poll(&mut w, &root).is_empty(), "a known connection must not be reported again");
        // a restart keeps the memory and is no longer learning
        assert!(poll(&mut ConnWatcher::new(&root, &state, &policy), &root).is_empty(), "state was not kept");
        std::fs::remove_file(format!("{root}/4242/fd/5")).unwrap();
        std::os::unix::fs::symlink("socket:[999]", format!("{root}/4242/fd/5")).unwrap();
        // owner now unknown: a new (process, destination) pair, and no longer learning
        let ev = poll(&mut ConnWatcher::new(&root, &state, &policy), &root);
        assert_eq!(ev.len(), 1);
        assert_eq!((ev[0].fields["process"].as_str(), ev[0].fields["pid"].as_str()), ("unknown", "0"));
        assert!(!ev[0].fields.contains_key("learning"));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The switch hands the Go daemon's connections-state.json to this one: its keys (written by Go's json.Marshal of a map,
    /// in map order, "process|address|port" with Go's address text) are what this daemon knows, so nothing is reported again
    /// and the first poll is not a learning one.
    #[test]
    fn reads_the_go_daemons_learned_destinations() {
        let root = fake_proc("handover");
        let state = format!("{root}/connections-state.json");
        std::fs::write(&state, r#"{"known":["curl|5.0.0.11|443","unknown|192.0.2.1|80","curl|5.0.0.10|443"]}"#).unwrap();
        let mut w = ConnWatcher::new(&root, &state, "");
        assert!(poll(&mut w, &root).is_empty(), "a destination in Go's state was reported again");
        std::fs::write(format!("{root}/net/tcp"), "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:C000 0C000005:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 777 1 0000000000000000 20 4 30 10 -1\n").unwrap();
        let ev = poll(&mut w, &root);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].fields["remote_addr"], "5.0.0.12");
        assert!(!ev[0].fields.contains_key("learning"), "with Go's state the watcher is not learning");
        let saved = std::fs::read_to_string(&state).unwrap();
        for k in ["curl|5.0.0.10|443", "curl|5.0.0.11|443", "curl|5.0.0.12|443", "unknown|192.0.2.1|80"] {
            assert!(saved.contains(k), "{k} not kept in {saved}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Go: TestConnWatcherKeysInboundByLocalPort (HEI-4). sshd listens on 0.0.0.0:22 with a client from 203.0.113.5; a remote
    /// desktop on [::]:47984 with an IPv6 client and an IPv4 one (::ffff:203.0.113.7 through the IPv6 socket); heimdalld
    /// listens on 10.0.0.2:8931 and also connects out to a peer's 8931; curl on local port 9000 while only another address
    /// listens on 9000.
    #[test]
    fn keys_inbound_by_local_port_like_go() {
        const LISTEN4: &str = "00000000:0016 00000000:0000 0A 100"; // 0.0.0.0:22
        const SSH1: &str = "0200000A:0016 057100CB:C351 01 201"; // 10.0.0.2:22 <- 203.0.113.5:50001
        const SSH2: &str = "0200000A:0016 057100CB:C352 01 202"; // the same client from port 50002
        const SSH3: &str = "0200000A:0016 067100CB:C353 01 203"; // another client, 203.0.113.6
        const MESH: &str = "0200000A:22E3 00000000:0000 0A 400"; // 10.0.0.2:8931 (one address only)
        const MESH_IN: &str = "0200000A:22E3 146433C6:A410 01 402"; // <- 198.51.100.20:42000
        const MESH_OUT: &str = "0200000A:A028 146433C6:22E3 01 401"; // 10.0.0.2:41000 -> 198.51.100.20:8931
        const OTHER: &str = "0300000A:2328 00000000:0000 0A 500"; // 10.0.0.3:9000 listens
        const CURL: &str = "0200000A:2328 1E6433C6:01BB 01 501"; // 10.0.0.2:9000 -> 198.51.100.30:443: not to 10.0.0.3
        const LISTEN6: &str = "00000000000000000000000000000000:BB70 00000000000000000000000000000000:0000 0A 300"; // [::]:47984
        const RDP6: &str = "B80D0120000000000000000002000000:BB70 B80D0120000000000000000005000000:9C40 01 301"; // <- [2001:db8::5]:40000
        const RDP4: &str = "0000000000000000FFFF00000200000A:BB70 0000000000000000FFFF0000077100CB:9C41 01 302"; // <- 203.0.113.7:40001
        let root = std::env::temp_dir().join(format!("heimdall-conn-inbound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("net")).unwrap();
        for (pid, comm, socks) in [
            ("11", "sshd", &["201", "202", "203"][..]),
            ("12", "sunshine", &["301", "302"]),
            ("13", "heimdalld", &["401", "402"]),
            ("14", "curl", &["501"]),
        ] {
            std::fs::create_dir_all(root.join(pid).join("fd")).unwrap();
            std::fs::write(root.join(pid).join("comm"), format!("{comm}\n")).unwrap();
            for (i, ino) in socks.iter().enumerate() {
                std::os::unix::fs::symlink(format!("socket:[{ino}]"), root.join(pid).join(format!("fd/{}", 3 + i))).unwrap();
            }
        }
        let write = |v4: &[&str], v6: &[&str]| {
            for (name, rows) in [("tcp", v4), ("tcp6", v6)] {
                let mut t =
                    String::from("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n");
                for (i, r) in rows.iter().enumerate() {
                    let (head, ino) = r.rsplit_once(' ').unwrap();
                    t += &format!(
                        "{i:4}: {head} 00000000:00000000 00:00000000 00000000  1000        0 {ino} 1 0000000000000000 20 4 30 10 -1\n"
                    );
                }
                std::fs::write(root.join("net").join(name), t).unwrap();
            }
        };
        let root_s = root.to_string_lossy().into_owned();
        let state = format!("{root_s}/state.json");
        std::fs::write(&state, r#"{"known":[]}"#).unwrap();
        let mut w = ConnWatcher::new(&root_s, &state, "");
        write(&[LISTEN4, SSH1, MESH, MESH_IN, MESH_OUT, OTHER, CURL], &[LISTEN6, RDP6, RDP4]);
        let ev = poll(&mut w, &root_s);
        let got: HashMap<String, &Event> =
            ev.iter().map(|e| (format!("{} {} {}", e.fields["process"], e.fields["remote_addr"], e.fields["local_port"]), e)).collect();
        for (k, dir) in [
            ("sshd 203.0.113.5 22", "in"),
            ("sunshine 2001:db8::5 47984", "in"),
            ("sunshine 203.0.113.7 47984", "in"),
            ("heimdalld 198.51.100.20 8931", "in"),
            ("heimdalld 198.51.100.20 41000", ""),
            ("curl 198.51.100.30 9000", ""),
        ] {
            let e = got.get(k).unwrap_or_else(|| panic!("{k} not reported: {:?}", got.keys()));
            assert_eq!(e.fields.get("direction").map_or("", String::as_str), dir, "{k}");
        }
        assert_eq!(ev.len(), 6, "{:?}", got.keys());
        let ssh = got["sshd 203.0.113.5 22"];
        assert_eq!(
            (ssh.fields["remote_port"].as_str(), ssh.text.as_str()),
            ("50001", "sshd (pid 11) accepted a connection on port 22 from 203.0.113.5")
        );
        // the same client again from a new source port: nothing new; another client: one event
        write(&[LISTEN4, SSH2, SSH3, MESH, MESH_IN, MESH_OUT, OTHER, CURL], &[LISTEN6, RDP6, RDP4]);
        let ev = poll(&mut w, &root_s);
        assert_eq!(ev.len(), 1, "{:?}", ev.iter().map(|e| &e.text).collect::<Vec<_>>());
        assert_eq!((ev[0].fields["remote_addr"].as_str(), ev[0].fields["direction"].as_str()), ("203.0.113.6", "in"));
        let saved = std::fs::read_to_string(&state).unwrap();
        for k in [
            "sshd|in:22|203.0.113.5",
            "sshd|in:22|203.0.113.6",
            "sunshine|in:47984|2001:db8::5",
            "sunshine|in:47984|203.0.113.7",
            "heimdalld|in:8931|198.51.100.20",
            "heimdalld|198.51.100.20|8931",
            "curl|198.51.100.30|443",
        ] {
            assert!(saved.contains(&format!("\"{k}\"")), "{k} not in the state: {saved}");
        }
        // with the listener gone (a restart of the server), its connections are judged as made from here, as before
        write(&[SSH2], &[]);
        let ev = poll(&mut w, &root_s);
        assert_eq!(ev.len(), 1);
        assert_eq!((ev[0].fields.get("direction"), ev[0].fields["remote_port"].as_str()), (None, "50002"));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Every file under a folder with its contents.
    fn files_under(dir: &std::path::Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for d in std::fs::read_dir(dir).unwrap().flatten() {
            let p = d.path();
            let t = d.file_type().unwrap();
            if t.is_dir() {
                files_under(&p, out);
            } else if t.is_file() {
                out.insert(p.to_string_lossy().into_owned(), std::fs::read(&p).unwrap());
            } else {
                out.insert(p.to_string_lossy().into_owned(), Vec::new());
            }
        }
    }

    /// HEI-47's acceptance: dnsmasq's answer lines and a connection in, the new-destination event carries the name the
    /// program looked up; the event's text, the alert and every file leave it out; the name goes with the connection.
    #[test]
    fn a_new_destination_carries_the_name_looked_up() {
        let root = fake_proc("names");
        let mut before = BTreeMap::new();
        files_under(std::path::Path::new(&root), &mut before);
        let mut w = ConnWatcher::new(&root, "", "");
        w.names = Some(looked_up());
        let ev = poll(&mut w, &root);
        assert_eq!(ev.len(), 2);
        let (named, other) = (&ev[0], &ev[1]);
        assert_eq!(named.fields["remote_addr"], "5.0.0.10");
        assert_eq!(named.fields.get("name").map(String::as_str), Some("www.example.com"), "the event has no name");
        assert!(!named.text.contains("example"), "the name is in the event's text: {}", named.text);
        assert_eq!(other.fields.get("name"), None, "an address nobody looked up got a name");
        let mut after = BTreeMap::new();
        files_under(std::path::Path::new(&root), &mut after);
        assert_eq!(before, after, "the fake root changed");
        // the alert the connection watch raises for it leaves the name out
        let mut d = crate::detect::simple::ConnectionDetector::default();
        let mut seen = named.clone();
        seen.fields.remove("learning"); // (as on any look after the first)
        let found = crate::event::Detector::inspect(&mut d, &seen);
        assert_eq!(found.len(), 1);
        let a = crate::alert::Alert::from_finding(&found[0]);
        assert!(!a.to_json().contains("example"), "the name reached the alert: {}", a.to_json());
        // the learned destinations on disk are addresses only
        let state = format!("{root}/state.json");
        let mut w2 = ConnWatcher::new(&root, &state, "");
        w2.names = Some(looked_up());
        assert_eq!(poll(&mut w2, &root).len(), 2);
        let saved = std::fs::read_to_string(&state).unwrap();
        assert!(saved.contains("5.0.0.10") && !saved.contains("example"), "{saved}");
        // the connection closes: its name is gone at the next look
        std::fs::write(
            format!("{root}/net/tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        )
        .unwrap();
        assert!(poll(&mut w, &root).is_empty());
        assert_eq!(w.names.as_ref().unwrap().name(&"5.0.0.10".parse().unwrap()), None, "the name outlived its connection");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The map after a program looked up www.example.com and got 5.0.0.10 through a CNAME.
    fn looked_up() -> super::super::dnsnames::Names {
        let mut names = super::super::dnsnames::Names::default();
        let mut p = super::super::dnsnames::Parser::default();
        for l in [
            "Dec  2 03:50:12 dnsmasq[812]: query[A] www.example.com from 127.0.0.1",
            "Dec  2 03:50:12 dnsmasq[812]: forwarded www.example.com to 198.51.100.53",
            "Dec  2 03:50:12 dnsmasq[812]: reply www.example.com is <CNAME>",
            "Dec  2 03:50:12 dnsmasq[812]: reply edge.example.net is 5.0.0.10",
        ] {
            names.line(&mut p, l, Instant::now());
        }
        names
    }

    /// A client this computer accepted was looked up by nobody here: its connection carries no name, even when a program
    /// here looked up a name that gave the same address.
    #[test]
    fn an_accepted_connection_carries_no_name() {
        let root = fake_proc("names-in");
        let tcp = std::fs::read_to_string(format!("{root}/net/tcp")).unwrap();
        // 127.0.0.1:C000 listens: the connection from 5.0.0.10 on that port is one this computer accepted
        let listen = "   2: 0100007F:C000 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 999 1 0000000000000000 20 4 30 10 -1\n";
        std::fs::write(format!("{root}/net/tcp"), format!("{tcp}{listen}")).unwrap();
        let mut w = ConnWatcher::new(&root, "", "");
        w.names = Some(looked_up());
        let ev = poll(&mut w, &root);
        let accepted = ev.iter().find(|e| e.fields["remote_addr"] == "5.0.0.10").expect("the accepted connection");
        assert_eq!(accepted.fields.get("direction").map(String::as_str), Some("in"));
        assert_eq!(accepted.fields.get("name"), None, "an accepted connection got the name of a lookup");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The kernel reads a process's command line out of its memory, and the process can keep that to itself for ever (HEI-130).
    /// Here a named pipe is in the file's place.
    #[test]
    fn a_command_line_that_does_not_come_holds_up_one_look_for_a_moment() {
        let root = fake_proc("held-line");
        let pid = format!("{root}/4242");
        std::os::unix::fs::symlink("/usr/bin/python3.14", format!("{pid}/exe")).unwrap();
        std::os::unix::fs::symlink("/opt/tool", format!("{pid}/cwd")).unwrap();
        let line = format!("{pid}/cmdline");
        rustix::fs::mknodat(rustix::fs::CWD, &line, rustix::fs::FileType::Fifo, rustix::fs::Mode::RWXU, 0).unwrap();
        let mut w = ConnWatcher::new(&root, "", "");
        let mut looks = |socket: u32| {
            // (another socket to another address: a new connection of the same process)
            let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
            let row = format!(
                "   0: 0100007F:C000 {socket:02X}000005:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 {socket} 1\n"
            );
            std::fs::write(format!("{root}/net/tcp"), format!("{tcp}{row}")).unwrap();
            let _ = std::fs::remove_file(format!("{pid}/fd/5"));
            std::os::unix::fs::symlink(format!("socket:[{socket}]"), format!("{pid}/fd/5")).unwrap();
            let ev = poll(&mut w, &root);
            let e = ev.iter().find(|e| e.f("remote_addr") == format!("5.0.0.{socket}")).expect("the connection is told all the same");
            (e.f("script").to_string(), std::mem::take(&mut w.lines.0.late))
        };
        let since = Instant::now();
        assert_eq!(looks(20), (String::new(), true));
        assert!(since.elapsed() < Duration::from_secs(20), "the look waited for it: {:?}", since.elapsed());
        // while that one is away nobody else is asked (that would be late as well)
        assert_eq!(looks(21), (String::new(), false));
        // it comes back: the next is asked again
        std::fs::write(&line, "too late").unwrap();
        std::fs::remove_file(&line).unwrap();
        std::fs::write(&line, "python3\0run.py\0").unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        let mut socket = 22;
        while looks(socket).0 != "/opt/tool/run.py" {
            assert!(Instant::now() < until && socket < 250, "never asked again");
            socket += 1;
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A program on a drive that does not answer holds up one look for a moment too. Its connection is told at once, and once
    /// more when it turns out to be a remote-access tool; so is that of a program nobody could look at meanwhile.
    #[test]
    fn a_program_whose_file_does_not_answer_is_recognised_later() {
        let root = fake_proc("held-program");
        let program = format!("{root}/program");
        std::os::unix::fs::symlink(&program, format!("{root}/4242/exe")).unwrap();
        rustix::fs::mknodat(rustix::fs::CWD, &program, rustix::fs::FileType::Fifo, rustix::fs::Mode::RWXU, 0).unwrap();
        let mut w = ConnWatcher::new(&root, "", "");
        w.remote_access = Some(Identifier::of_a_drive_that_does_not_answer());
        let look = |w: &mut ConnWatcher| {
            let since = Instant::now();
            let ev = poll(w, &root);
            assert!(since.elapsed() < Duration::from_secs(20), "the look waited for it: {:?}", since.elapsed());
            let told = |e: &Event| [e.f("remote_addr"), e.f("ra_provider"), e.f("ra_signal")].join(" ").trim().to_string();
            (ev.iter().map(told).collect::<Vec<_>>(), w.remote_access.as_mut().unwrap().was_late())
        };
        let (mut told, late) = look(&mut w);
        told.sort();
        assert_eq!((told, late), (vec!["5.0.0.10".to_string(), "5.0.0.11".to_string()], true));
        assert_eq!(look(&mut w), (vec![], false), "and only the first look waited");
        // the drive is back (the pipe's reader has it open still)
        std::fs::write(&program, "golang.ngrok.com/ngrok").unwrap();
        std::fs::remove_file(&program).unwrap();
        std::fs::write(&program, "golang.ngrok.com/ngrok").unwrap();
        let (mut later, until) = (Vec::new(), Instant::now() + Duration::from_secs(20));
        while later.len() < 2 {
            assert!(Instant::now() < until, "never told: {later:?}");
            later.extend(look(&mut w).0);
            std::thread::sleep(Duration::from_millis(5));
        }
        later.sort();
        assert_eq!(later, ["5.0.0.10 ngrok gomod", "5.0.0.11 ngrok gomod"]);
        assert_eq!(look(&mut w), (vec![], false));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scripts_like_go() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(script_of("/usr/bin/python3.14", &a(&["python3", "-u", "sqlmap.py"]), "/opt/sqlmap"), "/opt/sqlmap/sqlmap.py");
        assert_eq!(script_of("/usr/bin/java", &a(&["java", "-jar", "/usr/share/burp/burp.jar"]), "/"), "/usr/share/burp/burp.jar");
        assert_eq!(script_of("/usr/bin/python3", &a(&["python3", "-c", "x"]), "/"), "");
        assert_eq!(script_of("/usr/bin/curl", &a(&["curl", "x"]), "/"), "");
        assert_eq!(
            app_of("0::/user.slice/user-1000.slice/user@1000.service/app.slice/lapp_org.mozilla.firefox.slice/x.scope"),
            "org.mozilla.firefox"
        );
    }
}
