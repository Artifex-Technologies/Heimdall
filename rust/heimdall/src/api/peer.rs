//! Whose a loopback connection is (HEI-122): the account that holds the socket at its other end, by the kernel's word.
//!
//! - Looked up right after the accept. Then our own end is asked whether it is still connected: while it is, no other socket
//!   can have been connected to it, so the one that was found is the caller's and not that of somebody who was given the same
//!   port later. A second look after the request was read would add nothing: a caller that is gone by then was itself when it
//!   was looked up, and who has its port now is not on our connection.
//! - A socket nobody holds any more (closed, whatever is still on its way) is listed with inode 0 and, by most kernels, as
//!   root's. It is nobody's. A client that ended only its sending side still holds its socket and is served.

use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::OnceLock;

/// Where the kernel's word comes from.
pub enum Sockets {
    /// The kernel is asked for the one connection (sock_diag), so the sockets others hold open cost a caller nothing, and its
    /// "no such socket" is the answer. Where it cannot be asked (no tcp_diag module), /proc/net/tcp and tcp6 are read.
    Kernel,
    /// Only these files, laid out as /proc/net/tcp.
    Tables(Vec<String>),
}

/// The state of a connected socket, and of one whose holder ended the sending side (it may still wait for the answer).
const ESTABLISHED: u8 = 1;
const FIN_WAIT1: u8 = 4;
const FIN_WAIT2: u8 = 5;
/// Our own end after the client ended its sending side.
const CLOSE_WAIT: u8 = 8;

/// One end of a connection, as the kernel describes it.
struct End {
    state: u8,
    uid: u32,
    inode: u64,
}

impl Sockets {
    /// The account that holds the client's end of the connection from `client` to `server`.
    pub fn account(&self, client: SocketAddr, server: SocketAddr) -> Result<u32, String> {
        let end = match self {
            Sockets::Tables(files) => in_tables(files, client, server),
            Sockets::Kernel => match ask(client, server) {
                Ok(Some(end)) => Some(end),
                Ok(None) if can_be_asked() => None,
                _ => in_tables(&["/proc/net/tcp", "/proc/net/tcp6"], client, server),
            },
        };
        match end {
            Some(e) if e.inode != 0 && matches!(e.state, ESTABLISHED | FIN_WAIT1 | FIN_WAIT2) => Ok(e.uid),
            Some(_) => Err(format!("{client} has closed its end")),
            None => Err(format!("no socket for {client} in the kernel's table")),
        }
    }
}

/// Whether the kernel can be asked: one that cannot look says "no such socket" of every connection. Found out once, with a listener
/// of our own. (Not by our end of the connection in question: a caller that resets it takes that away too, and each such caller
/// would have the tables read, while all others wait.)
fn can_be_asked() -> bool {
    static CAN: OnceLock<bool> = OnceLock::new();
    if let Some(can) = CAN.get() {
        return *can;
    }
    let ours = TcpListener::bind("127.0.0.1:0").and_then(|l| ask(l.local_addr()?, SocketAddr::from(([0, 0, 0, 0], 0))));
    // (a moment without a free descriptor says nothing about the kernel)
    ours.is_ok_and(|end| *CAN.get_or_init(|| end.is_some()))
}

/// Whether our own end of a connection is still connected (the client may have ended its sending side).
pub(super) fn connected(s: &TcpStream) -> bool {
    matches!(state(s), Some(ESTABLISHED | CLOSE_WAIT))
}

/// Whether the other side has said that it sends nothing more, or broken the connection off.
pub(super) fn hung_up(s: &TcpStream) -> bool {
    state(s) != Some(ESTABLISHED)
}

fn state(s: &TcpStream) -> Option<u8> {
    let mut state = 0u8; // tcp_info begins with it, and the kernel gives as much of it as there is room for
    let mut len: libc::socklen_t = 1;
    // SAFETY: a valid descriptor, and one byte that is written to.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, (&raw mut state).cast(), &mut len) };
    (r == 0).then_some(state)
}

/// The row of one end in tables laid out as /proc/net/tcp. A client that speaks IPv4 through an IPv6 socket is listed in the
/// second one, with its address written the IPv6 way. The kernel writes a table while it changes and may leave a row out, so
/// one that is missing is looked for again.
fn in_tables<P: AsRef<str>>(files: &[P], local: SocketAddr, remote: SocketAddr) -> Option<End> {
    #[cfg(test)]
    tests::READ.set(tests::READ.get() + 1);
    let is = |ip: IpAddr, port: u16, of: SocketAddr| port == of.port() && ip.to_canonical() == of.ip().to_canonical();
    (0..3).find_map(|_| {
        files.iter().find_map(|f| {
            let text = crate::state::kernel_text(f.as_ref()).ok()?;
            let rows = crate::sources::net::parse_proc_net(&text);
            let row = rows.into_iter().find(|s| is(s.local, s.local_port, local) && is(s.remote, s.remote_port, remote))?;
            Some(End { state: row.state, uid: row.uid as u32, inode: row.inode })
        })
    })
}

/// Asks the kernel for the socket whose own address is `local` and whose other end is `remote` (inet_diag, linux/inet_diag.h):
/// one look into its table of connections, however many there are. None: it knows no such socket.
fn ask(local: SocketAddr, remote: SocketAddr) -> std::io::Result<Option<End>> {
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const REQUEST: usize = 72;
    const ANSWER: usize = 88;
    let failed = std::io::Error::last_os_error;
    // an IPv4 connection of an IPv6 socket is in the kernel's table by its IPv4 addresses
    let (family, from, to) = match (local.ip().to_canonical(), remote.ip().to_canonical()) {
        (IpAddr::V4(l), IpAddr::V4(r)) => {
            let wide = |ip: std::net::Ipv4Addr| {
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&ip.octets());
                b
            };
            (libc::AF_INET, wide(l), wide(r))
        }
        (IpAddr::V6(l), IpAddr::V6(r)) => (libc::AF_INET6, l.octets(), r.octets()),
        _ => return Ok(None),
    };
    let mut q = Vec::with_capacity(REQUEST);
    // nlmsghdr: length, type, flags, number, port
    q.extend_from_slice(&(REQUEST as u32).to_ne_bytes());
    q.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    q.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    q.extend_from_slice(&[0; 8]);
    // inet_diag_req_v2: family, protocol, nothing extra, any state
    q.extend_from_slice(&[family as u8, libc::IPPROTO_TCP as u8, 0, 0]);
    q.extend_from_slice(&u32::MAX.to_ne_bytes());
    // inet_diag_sockid: both ports and addresses as they go over the wire, any interface, no cookie
    q.extend_from_slice(&local.port().to_be_bytes());
    q.extend_from_slice(&remote.port().to_be_bytes());
    q.extend_from_slice(&from);
    q.extend_from_slice(&to);
    q.extend_from_slice(&[0; 4]);
    q.extend_from_slice(&[0xff; 8]);
    debug_assert_eq!(q.len(), REQUEST);
    // SAFETY: a new descriptor, owned from here on.
    let s = unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG);
        if fd < 0 {
            return Err(failed());
        }
        OwnedFd::from_raw_fd(fd)
    };
    // SAFETY: a valid descriptor, and as many bytes as the buffer holds.
    if unsafe { libc::send(s.as_raw_fd(), q.as_ptr().cast(), q.len(), 0) } != q.len() as isize {
        return Err(failed());
    }
    // the kernel answers while it takes the question, so there is nothing to wait for
    let mut b = [0u8; 512];
    // SAFETY: a valid descriptor, and a buffer of this length.
    let n = unsafe { libc::recv(s.as_raw_fd(), b.as_mut_ptr().cast(), b.len(), libc::MSG_DONTWAIT) };
    let n = usize::try_from(n).map_err(|_| failed())?;
    let u16_at = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
    let u32_at = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    if n >= 20 && u16_at(4) == libc::NLMSG_ERROR as u16 {
        return match -(u32_at(16) as i32) {
            libc::ENOENT => Ok(None),
            e => Err(std::io::Error::from_raw_os_error(e)),
        };
    }
    if n < ANSWER || u16_at(4) != SOCK_DIAG_BY_FAMILY {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    // inet_diag_msg after the header: family, state, two more, the sockid (its second port is the other end's: 0 for a
    // listener, which the kernel offers when it has no connection), four numbers of which the last two are uid and inode
    if u16::from_be_bytes([b[22], b[23]]) != remote.port() {
        return Ok(None);
    }
    Ok(Some(End { state: b[17], uid: u32_at(80), inode: u32_at(84).into() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, Shutdown};

    thread_local! {
        /// How often this thread looked into the tables.
        pub static READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    /// What both ways say about the client of a connection, which must be the same.
    fn whose(server: &TcpStream) -> Result<u32, String> {
        let (client, own) = (server.peer_addr().unwrap(), server.local_addr().unwrap());
        let tables = Sockets::Tables(vec!["/proc/net/tcp".into(), "/proc/net/tcp6".into()]).account(client, own);
        let kernel = Sockets::Kernel.account(client, own);
        assert_eq!(kernel, tables);
        kernel
    }

    #[test]
    fn only_a_socket_somebody_holds_has_an_account() {
        let _closed = crate::cli::apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let connect = || {
            let c = TcpStream::connect(addr).unwrap();
            (c, l.accept().unwrap().0)
        };
        let (c, s) = connect();
        assert_eq!(whose(&s), Ok(me()));
        // the sending side ended: it still waits for the answer
        c.shutdown(Shutdown::Write).unwrap();
        assert_eq!(whose(&s), Ok(me()));
        assert!(connected(&s));
        // closed: the kernel still lists it (uid 0, inode 0), and it is nobody's
        drop(c);
        let listed = || {
            // (one look can miss a row, as the table changes while it is read, and a busy computer is slow with the goodbye)
            std::thread::sleep(std::time::Duration::from_millis(5));
            in_tables(&["/proc/net/tcp"], s.peer_addr().unwrap(), addr)
                .is_some_and(|r| r.inode == 0 && matches!(r.state, FIN_WAIT1 | FIN_WAIT2))
        };
        assert!((0..2000).any(|_| listed()), "the kernel lists a closed socket for a while");
        assert_eq!(whose(&s), Err(format!("{} has closed its end", s.peer_addr().unwrap())));
        assert!(connected(&s), "our own end cannot tell: it is the kernel's word that refuses it");
        // nobody at that address at all, and the listener is no caller
        let nobody: SocketAddr = "127.0.0.1:1".parse().unwrap();
        for w in [Sockets::Kernel, Sockets::Tables(vec!["/proc/net/tcp".into()])] {
            assert_eq!(w.account(nobody, addr), Err("no socket for 127.0.0.1:1 in the kernel's table".into()));
            assert!(w.account(addr, nobody).is_err());
        }
    }

    /// One thread that connects and resets at once can do it thousands of times a second: none of these connections may cost a look
    /// into the tables of all sockets, which grow with what anybody leaves behind.
    #[test]
    fn a_caller_that_is_gone_at_both_ends_costs_no_tables() {
        assert!(can_be_asked(), "the kernel of this computer has tcp_diag");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let from = c.local_addr().unwrap();
        reset(c);
        let s = l.accept().unwrap().0;
        assert!(!connected(&s));
        READ.set(0);
        assert_eq!(Sockets::Kernel.account(from, l.local_addr().unwrap()), Err(format!("no socket for {from} in the kernel's table")));
        assert_eq!(READ.get(), 0);
    }

    /// Ends a connection at once, without the usual goodbye: its port is free again.
    fn reset(c: TcpStream) {
        let now = libc::linger { l_onoff: 1, l_linger: 0 };
        // SAFETY: a valid descriptor and a linger of this size.
        let r = unsafe {
            libc::setsockopt(
                c.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const now).cast(),
                std::mem::size_of_val(&now) as libc::socklen_t,
            )
        };
        assert_eq!(r, 0);
    }

    /// IPv6, and IPv4 through an IPv6 socket: the kernel lists that one in the second table.
    #[test]
    fn a_client_is_found_whatever_socket_it_uses() {
        if let Ok(l) = TcpListener::bind("[::1]:0") {
            let _c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            assert_eq!(whose(&l.accept().unwrap().0), Ok(me()));
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let mapped = SocketAddr::from((Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, 0x7f00, 1]), l.local_addr().unwrap().port()));
            let _c = TcpStream::connect(mapped).unwrap();
            let s = l.accept().unwrap().0;
            assert_eq!(whose(&s), Ok(me()));
            let (client, own) = (s.peer_addr().unwrap(), s.local_addr().unwrap());
            assert!(in_tables(&["/proc/net/tcp"], client, own).is_none() && in_tables(&["/proc/net/tcp6"], client, own).is_some());
        }
    }

    /// The port used again by somebody else while the old request is still unread: our own end is not connected any more, and
    /// a row of a socket that is only being connected is nobody's.
    #[test]
    fn a_port_used_again_is_not_the_old_caller() {
        let _closed = crate::cli::apart::FORKS.read().unwrap_or_else(|p| p.into_inner());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        // from a loopback address of its own, or the port may go to another test meanwhile
        let [.., b, c] = std::process::id().to_be_bytes();
        let c = connect_from(SocketAddr::from(([127, 7, b, c], 0)), l.local_addr().unwrap());
        let (s, old) = l.accept().unwrap();
        assert!(connected(&s));
        let caller = |s: &TcpStream| crate::api::Access::new(vec![], vec![]).caller(s);
        assert_eq!(caller(&s), Ok(me()));
        reset(c);
        let again = connect_from(old, l.local_addr().unwrap());
        // the row is a living socket's, but not that of the caller of the old connection
        assert_eq!(Sockets::Kernel.account(old, l.local_addr().unwrap()), Ok(me()));
        assert!(!connected(&s));
        let access = crate::api::Access::new(vec![], vec![]);
        assert_eq!(access.caller_at(&s, old, l.local_addr().unwrap()), Err(format!("{old} is gone")));
        assert!(caller(&s).is_err());
        assert_eq!(caller(&l.accept().unwrap().0), Ok(me()));
        drop(again);
        // a socket that is only being connected: 2 is SYN_SENT
        let dir = std::env::temp_dir().join(format!("heimdall-peer-{}", std::process::id()));
        let row = |state: &str| {
            let text =
                format!("  sl\n   0: 0100007F:0001 0100007F:0002 {state} 00000000:00000000 00:00000000 00000000  1000        0 4242 1\n");
            std::fs::write(&dir, text).unwrap();
            let t = Sockets::Tables(vec![dir.to_string_lossy().into_owned()]);
            t.account("127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap())
        };
        assert_eq!(row("01"), Ok(1000));
        for state in ["02", "03", "06", "07", "0A"] {
            assert!(row(state).is_err(), "{state}");
        }
        std::fs::remove_file(&dir).unwrap();
    }

    /// A connection to `to` from the address `from`.
    fn connect_from(from: SocketAddr, to: SocketAddr) -> TcpStream {
        let (IpAddr::V4(f), IpAddr::V4(t)) = (from.ip(), to.ip()) else { panic!("IPv4 only") };
        let addr = |ip: std::net::Ipv4Addr, port: u16| libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from(ip).to_be() },
            sin_zero: [0; 8],
        };
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: a new descriptor, owned by the stream, and addresses of the size that is given.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0);
            let s = TcpStream::from_raw_fd(fd);
            let (own, theirs) = (addr(f, from.port()), addr(t, to.port()));
            // a program that another test starts holds a copy of every socket for a moment, the old one of this port too
            let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while libc::bind(fd, (&raw const own).cast(), len) != 0 {
                let e = std::io::Error::last_os_error();
                assert!(e.kind() == std::io::ErrorKind::AddrInUse && std::time::Instant::now() < until, "{e}");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert_eq!(libc::connect(fd, (&raw const theirs).cast(), len), 0, "{}", std::io::Error::last_os_error());
            s
        }
    }
}
