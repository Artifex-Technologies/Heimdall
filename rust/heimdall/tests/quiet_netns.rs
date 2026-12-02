//! The quiet table's input chain on real packets (HEI-19): the guard's own ruleset (`quiet_ruleset`) loaded with nft in a
//! throwaway network namespace (`unshare -rn`: an unprivileged user namespace with its own network, nothing reaches the
//! real one), a veth pair whose receiving end is named like a Wi-Fi interface, and TCP SYNs written by hand onto the other
//! end. The kernel's log of a namespace other than the first is not kept, so the log rules get a counter for the test
//! (nothing else of the ruleset changes) and the counter says how often a rule logged. The output chain the same way
//! (HEI-17): the guard's own `boot` loads the table in the namespace while a stand-in Avahi keeps announcing out of the
//! interface. Skipped where nft, python3 or unprivileged user namespaces are missing.

use heimdall::cli::wifitools::guard::{quiet_ruleset, QUIET};
use std::process::Command;

/// Writes TCP SYNs (Ethernet, IPv6, TCP with a correct checksum: conntrack drops a wrong one as invalid) onto an interface.
/// Arguments: interface, its MAC, the destination MAC, then (source, destination) pairs. (/sys still shows the first network
/// namespace's interfaces in a new one, so the MACs come from `ip`.)
const SEND: &str = r#"
import socket, struct, sys
mac = lambda m: bytes.fromhex(m.replace(":", ""))
ifname, smac, dmac, pairs = sys.argv[1], mac(sys.argv[2]), mac(sys.argv[3]), sys.argv[4:]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((ifname, 0))
def csum(b):
    if len(b) % 2:
        b += b"\0"
    t = sum(struct.unpack(f"!{len(b)//2}H", b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF
for i in range(0, len(pairs), 2):
    src, dst = socket.inet_pton(socket.AF_INET6, pairs[i]), socket.inet_pton(socket.AF_INET6, pairs[i + 1])
    tcp = struct.pack("!HHIIBBHHH", 40000 + i, 22, 1000, 0, 5 << 4, 0x02, 64240, 0, 0)
    pseudo = src + dst + struct.pack("!I3xB", len(tcp), 6)
    tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp)) + tcp[18:]
    ip6 = struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + src + dst
    s.send(dmac + smac + struct.pack("!H", 0x86DD) + ip6 + tcp)
"#;

fn usable() -> bool {
    let ok = |c: &mut Command| c.output().is_ok_and(|o| o.status.success());
    ok(Command::new("unshare").args(["-rn", "nft", "list", "tables"])) && ok(Command::new("python3").arg("-c").arg("pass"))
}

#[test]
fn an_ipv6_syn_from_a_link_local_sender_is_logged_once() {
    if !usable() {
        eprintln!("skipped: needs nft, python3 and unprivileged user namespaces (unshare -rn)");
        return;
    }
    let dir = std::env::temp_dir().join(format!("heimdall-quiet-netns-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // the log rules as loaded, each with a counter in front of its log
    let rules = quiet_ruleset(false).replace("limit rate 30/minute log ", "limit rate 30/minute counter log ");
    assert!(rules.matches("counter log").count() >= 2, "{rules}");
    std::fs::write(dir.join("quiet.nft"), &rules).unwrap();
    std::fs::write(dir.join("send.py"), SEND).unwrap();
    let script = r#"
set -e
cd "$1"
ip link add wlq0 type veth peer name src0
ip link set wlq0 up
ip link set src0 up
ip -6 addr add fe80::2/64 dev wlq0 nodad
nft -f quiet.nft
mac() { ip -br link show dev "$1" | awk '{print $3}'; }
# a device on the network (link-local) twice, then one from a global address (not the local network: not this table's)
python3 -I send.py src0 "$(mac src0)" "$(mac wlq0)" fe80::1 fe80::2 fe80::1 fe80::2 2001:db8::5 fe80::2
sleep 0.2
nft list ruleset
"#;
    let out = Command::new("unshare").args(["-rn", "sh", "-c", script, "sh"]).arg(&dir).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}\n{text}", String::from_utf8_lossy(&out.stderr));
    let v6 = text.lines().find(|l| l.contains("meta nfproto ipv6") && l.contains("heimdall-wifi-in: ")).expect("the IPv6 log rule");
    assert!(v6.contains("counter packets 1 "), "logged once, the second SYN accepted as seen: {v6}");
    let v4 = text.lines().find(|l| l.contains("meta nfproto ipv4") && l.contains("heimdall-wifi-in: ")).expect("the IPv4 log rule");
    assert!(v4.contains("counter packets 0 "), "{v4}");
    // the sender is remembered for an hour; the global address is not
    let seen6: String = text.split("set seen6").nth(1).unwrap_or("").split('}').take(2).collect();
    assert!(seen6.contains("fe80::1") && !seen6.contains("2001:db8::5"), "{seen6}");
    assert!(text.contains(&format!("table inet {QUIET}")));
}

/// A stand-in for avahi-daemon: what it announces (a DNS answer from port 5353 to mDNS's groups, IPv4 and IPv6) out of one
/// interface every 20 ms until it is stopped, and beside each a packet to a port that is not discovery's (it must get
/// through: the sender is still sending, and what arrives is still counted). A packet the quiet table drops is refused to
/// the sender (EPERM), and like a daemon it carries on. Arguments: interface, its IPv4 address.
const AVAHI: &str = r#"
import socket, sys, time
ifname, addr = sys.argv[1], sys.argv[2]
idx = socket.if_nametoindex(ifname)
def sock(family, port):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
        s.bind(("::", port))
    else:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(addr))
        s.bind(("0.0.0.0", port))
    return s
v4, v6, other = sock(socket.AF_INET, 5353), sock(socket.AF_INET6, 5353), sock(socket.AF_INET, 40000)
answer = bytes.fromhex("000084000000000100000000") + b"\x08computer\x05local\x00\x00\x01\x80\x01\x00\x00\x00\x78\x00\x04" + socket.inet_aton(addr)
def send(s, data, to):
    try:
        s.sendto(data, to)
    except PermissionError:
        pass
while True:
    send(v4, answer, ("224.0.0.251", 5353))
    send(v6, answer, ("ff02::fb", 5353, 0, idx))
    send(other, b"x", ("224.0.0.251", 9))
    time.sleep(0.02)
"#;

/// The UDP packets that arrive on an interface in half a second, by destination port: "mdns4 N mdns6 N other N".
const COUNT: &str = r#"
import socket, struct, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((sys.argv[1], 0))
s.settimeout(0.1)
n = {"mdns4": 0, "mdns6": 0, "other": 0}
end = time.time() + 0.5
while time.time() < end:
    try:
        f = s.recv(2048)
    except socket.timeout:
        continue
    kind = struct.unpack("!H", f[12:14])[0]
    if kind == 0x0800 and f[23] == 17:
        at = 14 + (f[14] & 15) * 4
        port = struct.unpack("!H", f[at + 2:at + 4])[0]
        if port == 5353:
            n["mdns4"] += 1
        elif port == 9:
            n["other"] += 1
    elif kind == 0x86DD and f[20] == 17 and struct.unpack("!H", f[56:58])[0] == 5353:
        n["mdns6"] += 1
print(" ".join(f"{k} {v}" for k, v in n.items()))
"#;

/// The counts COUNT printed on the line starting with `label`.
fn counts(text: &str, label: &str) -> (u64, u64, u64) {
    let line = text.lines().find(|l| l.starts_with(label)).unwrap_or_else(|| panic!("{label}: {text}"));
    let n: Vec<u64> = line.split_whitespace().filter_map(|w| w.parse().ok()).collect();
    (n[0], n[1], n[2])
}

#[test]
fn what_a_running_avahi_announces_stays_in_once_the_guard_boots() {
    if !usable() {
        eprintln!("skipped: needs nft, python3 and unprivileged user namespaces (unshare -rn)");
        return;
    }
    let dir = std::env::temp_dir().join(format!("heimdall-quiet-boot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("avahi.py"), AVAHI).unwrap();
    std::fs::write(dir.join("count.py"), COUNT).unwrap();
    // the guard as its unit starts it, by its own name. It calls nft as Arch installs it (/usr/bin, its PATH being
    // /usr/bin:/bin); where nft is elsewhere (Ubuntu's /usr/sbin, CI) the same rules go in with nft itself
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_heimdalld-rs"), dir.join("heimdall-wifi-guard")).unwrap();
    std::fs::write(dir.join("quiet.nft"), quiet_ruleset(false)).unwrap();
    let guard = ["/usr/bin/nft", "/bin/nft"].iter().any(|p| std::path::Path::new(p).exists());
    let load = if guard { "./heimdall-wifi-guard boot" } else { "nft -f quiet.nft" };
    // the sender never holds the output this test waits for, and goes with the shell however it ends
    let script = r#"
set -e
cd "$1"
ip link add wlq0 type veth peer name src0
ip link set wlq0 up
ip link set src0 up
ip addr add 192.0.2.2/24 dev wlq0
ip -6 addr add fe80::2/64 dev wlq0 nodad
python3 -I avahi.py wlq0 192.0.2.2 >/dev/null 2>&1 </dev/null &
avahi=$!
trap 'kill "$avahi" 2>/dev/null || true' EXIT
sleep 0.3
echo "before $(python3 -I count.py src0)"
$2
echo "after $(python3 -I count.py src0)"
kill -0 "$avahi" && echo "avahi still running"
nft list table inet heimdall_wifi_quiet
"#;
    let out = Command::new("timeout").args(["60", "unshare", "-rn", "sh", "-c", script, "sh"]).arg(&dir).arg(load).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}\n{text}", String::from_utf8_lossy(&out.stderr));
    // without the table everything the stand-in sends arrives on the network's side
    let (m4, m6, other) = counts(&text, "before");
    assert!(m4 > 0 && m6 > 0 && other > 0, "{text}");
    // with it, mDNS stays in while the sender keeps sending, and what is not discovery still gets through
    let (m4, m6, other) = counts(&text, "after");
    assert_eq!((m4, m6), (0, 0), "{text}");
    assert!(other > 0, "{text}");
    assert!(text.contains("avahi still running"), "{text}");
    assert!(!guard || text.contains("the quiet table is in place"), "{text}");
    let drop = text.lines().find(|l| l.contains("udp dport {") && l.contains("drop")).expect("the drop rule");
    assert!(!drop.contains("counter packets 0 "), "the table dropped them: {drop}");
}
