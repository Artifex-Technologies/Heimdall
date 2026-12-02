//! The small pieces that talk to the system: `ip` and `nmcli`, the two sysctls, the netlink wake-up, signals, systemd's
//! notify socket and the local date.

use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn find(names: &[&str]) -> Option<PathBuf> {
    names.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// iproute2's `ip`, by its full path (the service runs as root: never one found through PATH).
pub fn ip_path() -> PathBuf {
    find(&["/usr/bin/ip", "/usr/sbin/ip", "/sbin/ip", "/bin/ip"]).unwrap_or_else(|| PathBuf::from("/usr/bin/ip"))
}

/// Run `ip ARGS`; its output, or its error line.
pub fn ip(args: &[&str]) -> Result<String, String> {
    let o = Command::new(ip_path()).args(args).stdin(Stdio::null()).output().map_err(|e| format!("ip: {e}"))?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        Err(format!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()))
    }
}

/// iproute2's `ss`, by its full path, like `ip`.
pub fn ss_path() -> PathBuf {
    find(&["/usr/bin/ss", "/usr/sbin/ss", "/sbin/ss", "/bin/ss"]).unwrap_or_else(|| PathBuf::from("/usr/bin/ss"))
}

/// The words of `ss` that close (`-K`) the connected TCP and UDP sockets whose local address is one of `addrs`, except the
/// ones whose far end is on one of the networks `keep`.
pub fn ss_close_args(addrs: &[IpAddr], keep: &[(IpAddr, u8)]) -> Vec<String> {
    // a connection in TIME-WAIT belongs to no program any more (and every health check leaves one): left alone
    let mut a: Vec<String> = ["-K", "-H", "-n", "-t", "-u", "state", "connected", "exclude", "time-wait", "("].map(String::from).to_vec();
    for (i, ip) in addrs.iter().enumerate() {
        if i > 0 {
            a.push("or".into());
        }
        a.extend(["src".into(), prefix(*ip, if ip.is_ipv6() { 128 } else { 32 })]);
    }
    a.push(")".into());
    if !keep.is_empty() {
        a.extend(["and", "not", "("].map(String::from));
        for (i, (ip, len)) in keep.iter().enumerate() {
            if i > 0 {
                a.push("or".into());
            }
            a.extend(["dst".into(), prefix(*ip, *len)]);
        }
        a.push(")".into());
    }
    a
}

/// ADDR/LEN with the host bits cleared, in ss's spelling.
fn prefix(ip: IpAddr, len: u8) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let len = len.min(32);
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
            format!("{}/{len}", std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let len = len.min(128);
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len)) };
            format!("[{}/{len}]", std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Close the connections left on a link (HEI-88): `ss -K` asks the kernel to abort each one (SOCK_DESTROY; it needs
/// CAP_NET_ADMIN and a kernel built with CONFIG_INET_DIAG_DESTROY), so the program using it gets an error at once and
/// reconnects instead of waiting on a link that no longer answers. Returns how many were closed (ss lists the ones it closed).
pub fn close_connections(addrs: &[IpAddr], keep: &[(IpAddr, u8)]) -> Result<usize, String> {
    if addrs.is_empty() {
        return Ok(0);
    }
    let args = ss_close_args(addrs, keep);
    let o = Command::new(ss_path()).args(&args).stdin(Stdio::null()).output().map_err(|e| format!("ss: {e}"))?;
    if !o.status.success() {
        return Err(format!("ss {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).lines().filter(|l| !l.trim().is_empty()).count())
}

/// Run `nmcli ARGS` when NetworkManager's client is installed; None otherwise or on failure.
pub fn nmcli(args: &[&str]) -> Option<String> {
    let p = find(&["/usr/bin/nmcli"])?;
    let o = Command::new(p).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The kernel settings this feature changes while it runs, and the value each gets:
/// - L4 hashing (source and destination address and port), so connections to the same server can take different links;
/// - skipping a link whose gateway does not answer the neighbour check, before our own health checks notice.
pub const SYSCTLS: [(&str, &str); 3] =
    [("net/ipv4/fib_multipath_hash_policy", "1"), ("net/ipv6/fib_multipath_hash_policy", "1"), ("net/ipv4/fib_multipath_use_neigh", "1")];

fn sysctl_path(name: &str) -> PathBuf {
    Path::new("/proc/sys").join(name)
}

/// Keep the values from before (once: a restart after a crash must not keep ours as "before"), then set ours.
pub fn sysctls_set(orig: &Path) -> Result<(), String> {
    if !orig.exists() {
        let mut text = String::new();
        for (name, _) in SYSCTLS {
            if let Ok(v) = std::fs::read_to_string(sysctl_path(name)) {
                text += &format!("{name}={}\n", v.trim());
            }
        }
        write_atomic(orig, &text)?;
    }
    for (name, v) in SYSCTLS {
        // a kernel without one (no IPv6) is fine
        let _ = std::fs::write(sysctl_path(name), v);
    }
    Ok(())
}

/// Put back the values kept by `sysctls_set`, then forget them.
pub fn sysctls_restore(orig: &Path) {
    let Ok(text) = std::fs::read_to_string(orig) else { return };
    for line in text.lines() {
        let Some((name, v)) = line.split_once('=') else { continue };
        // only the ones we change, whatever the file says
        if SYSCTLS.iter().any(|(n, _)| *n == name) && v.bytes().all(|b| b.is_ascii_digit()) {
            let _ = std::fs::write(sysctl_path(name), v);
        }
    }
    let _ = std::fs::remove_file(orig);
}

/// Write a file whole: a new file renamed over the old one.
pub fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// A netlink socket that becomes readable when a link, an address, a route or a rule changes anywhere (NetworkManager
/// reconnecting, a cable pulled, a VPN starting). What it says is not read: it only wakes the loop to look again.
pub fn netlink_wake() -> Option<OwnedFd> {
    // SAFETY: a new socket, owned at once
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return None;
    }
    // SAFETY: fd is ours alone
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // links, IPv4 addresses, routes and rules, IPv6 addresses and routes (the legacy group bits)
    const GROUPS: u32 = 0x1 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400;
    // SAFETY: all-zero sockaddr_nl is valid; the fields set are plain integers
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_groups = GROUPS;
    // SAFETY: sa is a valid sockaddr_nl of the size given
    if unsafe { libc::bind(fd, (&sa as *const libc::sockaddr_nl).cast(), std::mem::size_of::<libc::sockaddr_nl>() as u32) } < 0 {
        return None;
    }
    // IPv6 rules have no legacy bit: RTNLGRP_IPV6_RULE (19)
    let g: libc::c_int = 19;
    // SAFETY: g is an int option value of the size given
    unsafe {
        libc::setsockopt(fd, libc::SOL_NETLINK, libc::NETLINK_ADD_MEMBERSHIP, (&g as *const libc::c_int).cast(), 4);
    }
    Some(sock)
}

/// The interfaces a batch of netlink messages says went away: deleted, without carrier (IFF_LOWER_UP gone), or without an
/// IPv4 address they had. IPv6 addresses are not counted: temporary ones are replaced by themselves every day.
pub fn parse_away(buf: &[u8]) -> Vec<u32> {
    const HDR: usize = 16; // struct nlmsghdr
    let u32_at = |b: &[u8], i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let mut out = Vec::new();
    let mut off = 0;
    while off + HDR <= buf.len() {
        let len = u32_at(buf, off) as usize;
        let ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if len < HDR || off + len > buf.len() {
            break;
        }
        let body = &buf[off + HDR..off + len];
        match ty {
            // struct ifinfomsg: family, pad, type, index, flags, change
            libc::RTM_NEWLINK | libc::RTM_DELLINK if body.len() >= 16 => {
                let flags = u32_at(body, 8);
                if ty == libc::RTM_DELLINK || flags & libc::IFF_LOWER_UP as u32 == 0 {
                    out.push(u32_at(body, 4));
                }
            }
            // struct ifaddrmsg: family, prefixlen, flags, scope, index
            libc::RTM_DELADDR if body.len() >= 8 && i32::from(body[0]) == libc::AF_INET && body[3] == libc::RT_SCOPE_UNIVERSE => {
                out.push(u32_at(body, 4));
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    out
}

/// Read everything waiting on the non-blocking netlink socket; the interfaces it says went away (`parse_away`).
pub fn drain(fd: &OwnedFd) -> Vec<u32> {
    let mut buf = vec![0u8; 32768];
    let mut away = Vec::new();
    loop {
        // SAFETY: buf is ours and its length is given
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n <= 0 {
            // ENOBUFS (we fell behind) is fine: the loop looks at everything again anyway
            return away;
        }
        away.extend(parse_away(&buf[..n as usize]));
    }
}

/// SIGTERM, SIGINT and SIGHUP as a descriptor the loop polls (blocked as signals, so they arrive only there).
pub fn signal_fd() -> Option<OwnedFd> {
    // SAFETY: a sigset of our own, filled by the libc calls; signalfd returns a new descriptor
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return None;
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        (fd >= 0).then(|| OwnedFd::from_raw_fd(fd))
    }
}

/// Tell systemd something (READY=1, WATCHDOG=1, STATUS=...) when it runs us as Type=notify.
pub fn notify(msg: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else { return };
    let p = path.to_string_lossy();
    if let Some(name) = p.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(a) = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()) {
            let _ = sock.send_to_addr(msg.as_bytes(), &a);
        }
    } else {
        let _ = sock.send_to(msg.as_bytes(), &*p);
    }
}

/// Today in local time, as (year, month, day).
pub fn today() -> (i32, u32, u32) {
    // SAFETY: time and localtime_r with a tm of our own
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return (1970, 1, 1);
        }
        (tm.tm_year + 1900, (tm.tm_mon + 1) as u32, tm.tm_mday as u32)
    }
}

/// Every interface's bytes received plus sent since it came up, from `/proc/net/dev` (the calling process's own network
/// namespace, one read for all of them).
pub fn counters() -> Vec<(String, u64)> {
    std::fs::read_to_string("/proc/net/dev").map(|t| parse_net_dev(&t)).unwrap_or_default()
}

pub fn parse_net_dev(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let f: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            // receive: bytes packets errs drop fifo frame compressed multicast; transmit: bytes ...
            (f.len() >= 9).then(|| (name.trim().to_string(), f[0] + f[8]))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    /// HEI-88: what `ss -K` is given: the link's addresses as the local end, its own networks kept (a printer, a game stream
    /// on the LAN), IPv6 in brackets (ss reads "ADDR/LEN" after an IPv6 address as a port otherwise).
    #[test]
    fn the_words_that_close_a_links_connections() {
        let a: Vec<std::net::IpAddr> = vec!["10.1.0.2".parse().unwrap(), "2001:db8:1::2".parse().unwrap()];
        let keep = vec![("10.1.0.2".parse().unwrap(), 24), ("2001:db8:1::2".parse().unwrap(), 64)];
        assert_eq!(
            super::ss_close_args(&a, &keep).join(" "),
            "-K -H -n -t -u state connected exclude time-wait ( src 10.1.0.2/32 or src [2001:db8:1::2/128] ) and not ( dst 10.1.0.0/24 or dst [2001:db8:1::/64] )"
        );
        assert_eq!(super::ss_close_args(&a[..1], &[]).join(" "), "-K -H -n -t -u state connected exclude time-wait ( src 10.1.0.2/32 )");
    }

    /// HEI-88: the netlink messages that say a link went away, from a made-up batch (struct layouts of rtnetlink.h).
    #[test]
    fn netlink_messages_that_say_a_link_went_away() {
        fn msg(ty: u16, body: &[u8]) -> Vec<u8> {
            let mut m = Vec::new();
            m.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
            m.extend_from_slice(&ty.to_ne_bytes());
            m.extend_from_slice(&[0u8; 10]);
            m.extend_from_slice(body);
            while m.len() % 4 != 0 {
                m.push(0);
            }
            m
        }
        fn link(index: i32, flags: u32) -> Vec<u8> {
            let mut b = vec![0u8, 0, 1, 0];
            b.extend_from_slice(&index.to_ne_bytes());
            b.extend_from_slice(&flags.to_ne_bytes());
            b.extend_from_slice(&0u32.to_ne_bytes());
            b
        }
        fn addr(family: u8, scope: u8, index: u32) -> Vec<u8> {
            let mut b = vec![family, 24, 0, scope];
            b.extend_from_slice(&index.to_ne_bytes());
            b
        }
        const UP: u32 = 0x1 | 0x40 | 0x10000; // IFF_UP, IFF_RUNNING, IFF_LOWER_UP
        let mut buf = Vec::new();
        buf.extend(msg(16, &link(3, 0x1))); // RTM_NEWLINK, up but no carrier: away
        buf.extend(msg(16, &link(4, UP))); // RTM_NEWLINK with carrier: fine
        buf.extend(msg(21, &addr(2, 0, 5))); // RTM_DELADDR of a global IPv4 address: away
        buf.extend(msg(21, &addr(10, 0, 6))); // RTM_DELADDR of an IPv6 address: not counted
        buf.extend(msg(21, &addr(2, 254, 8))); // a host-only IPv4 address: not counted
        buf.extend(msg(20, &addr(2, 0, 9))); // RTM_NEWADDR: fine
        buf.extend(msg(17, &link(7, UP))); // RTM_DELLINK: away
        buf.extend_from_slice(&[1, 2, 3]); // a cut-off end is ignored
        assert_eq!(super::parse_away(&buf), vec![3, 5, 7]);
        assert_eq!(super::parse_away(&[]), Vec::<u32>::new());
    }

    #[test]
    fn proc_net_dev() {
        let t = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:    1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0\n wlan0: 5000 40 0 0 0 0 0 0 700 9 0 0 0 0 0 0\n";
        assert_eq!(super::parse_net_dev(t), vec![("lo".to_string(), 2000), ("wlan0".to_string(), 5700)]);
    }
}
