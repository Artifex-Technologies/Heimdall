//! Whether the system's own disk is on the network, and over which interfaces: what the gate must not switch off (HEI-146).
//!
//! An address that is there before a sign-in says nothing: unlocking a disk from afar leaves one too. So the question is put
//! to the disk. From `/`, `/usr`, `/var`, `/var/lib` and the swap in use it goes down through the kernel's own records
//! (/proc/1/mountinfo and /sys) to the real disks: [`behind`]. Only files are read there, none of them on a disk, and a disk that does not answer
//! holds none of them up. An interface is then kept for a disk ([`look`]) when the way to the disk's server goes out through it
//! and it had its address before NetworkManager ran for the first time ([`note`]).
//!
//! What cannot be followed is a no, and said ([`Disk::unclear`]): a wrong yes would leave a computer on a network before a
//! sign-in.

use super::{entered, gone, put, small, NM_DEVICES};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

/// The interfaces that had an address before NetworkManager ran for the first time since the computer started: their numbers, a
/// line each. Written once; /run goes with a restart, and stays over a soft reboot as the addresses do.
const BEFORE: &str = "/run/heimdall-net-gate/before";
/// The interfaces that were on by then, with or without an address, in the same way.
const UP: &str = "/run/heimdall-net-gate/up";
/// There once networking has been let on since the computer started.
const OPENED: &str = "/run/heimdall-net-gate/opened";
/// The hardware addresses of those, a line each: the number, a space, the address. A card that goes and comes back has another number.
const CARDS: &str = "/run/heimdall-net-gate/cards";
/// The interfaces that the disks' connections went out through when everything else was switched off at the first start.
const FIRST: &str = "/run/heimdall-net-gate/first";
/// There while BEFORE is not, when it was asked for at the start and no answer came.
const UNASKED: &str = "/run/heimdall-net-gate/unasked";

/// The way to one disk's server: its addresses, with the port (None: any). More than one address is the same server twice
/// (where it was first looked for, and where it sent this computer on to). Of two network cards in one network the route names one:
/// the connection may have been made over the other.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Way {
    /// in words, for a message
    pub what: String,
    pub to: Vec<Server>,
    /// this computer's side: the interface the connection is tied to, and its address
    pub over: Option<String>,
    pub from: Option<IpAddr>,
    /// the port of the connection itself, where the server may be spoken to at others as well
    pub port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Server {
    pub address: IpAddr,
    /// the interface a link-local address belongs to
    pub zone: Option<String>,
    pub port: Option<u16>,
}

impl Server {
    fn new(address: &str, port: Option<&str>) -> Option<Server> {
        let (address, zone) = address.trim().split_once('%').map_or((address.trim(), None), |(a, z)| (a, Some(z.to_string())));
        let port = match port {
            Some(p) => Some(p.trim().parse().ok().filter(|p| *p != 0)?),
            None => None,
        };
        Some(Server { address: address.trim_matches(['[', ']']).parse().ok()?, zone, port })
    }
}

/// What the system's disks are, as far as the network goes.
#[derive(Debug, Default, PartialEq)]
pub struct Behind {
    pub ways: BTreeSet<Way>,
    /// what is on a network in a way that is not known here, in words
    pub odd: BTreeSet<String>,
}

/// One line of /proc/1/mountinfo.
struct Mount {
    device: String,
    at: String,
    kind: String,
    source: String,
    options: String,
}

/// A path as mountinfo and /proc/swaps write it: a space is `\040`.
fn plain(text: &str) -> String {
    let b = text.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let octal = (b[i] == b'\\').then(|| text.get(i + 1..i + 4)).flatten().and_then(|t| u8::from_str_radix(t, 8).ok());
        out.push(octal.unwrap_or(b[i]));
        i += if octal.is_some() { 4 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mounts(text: &str) -> Vec<Mount> {
    let one = |l: &str| {
        let (left, right) = l.split_once(" - ")?;
        let (left, right): (Vec<&str>, Vec<&str>) = (left.split(' ').collect(), right.split(' ').collect());
        Some(Mount {
            device: left.get(2)?.to_string(),
            at: plain(left.get(4)?),
            kind: right.first()?.to_string(),
            source: plain(right.get(1)?),
            options: right.get(2).copied().unwrap_or_default().to_string(),
        })
    };
    text.lines().filter_map(one).collect()
}

/// An option's value: `addr=10.0.0.1`.
fn option<'a>(options: &'a str, key: &str) -> Option<&'a str> {
    options.split(',').find_map(|o| o.strip_prefix(key)?.strip_prefix('='))
}

/// File systems of a server whose connection is not known here.
const SERVERS: [&str; 12] =
    ["cifs", "smb3", "ceph", "afs", "ocfs2", "gfs2", "lustre", "beegfs", "pvfs2", "fuse.glusterfs", "fuse.sshfs", "fuse.ceph-fuse"];

/// The names of disks that are another computer's, reached in a way that is not known here.
const DISKS: [(&str, &str); 4] =
    [("nbd", "a network block device (NBD)"), ("rbd", "a Ceph disk"), ("drbd", "a DRBD disk"), ("etherd!", "an ATA over Ethernet disk")];

/// The ways to an NVMe disk that need no interface of this computer: its own ones, and a Fibre Channel card.
const HERE: [&str; 4] = ["pcie", "loop", "apple-nvme", "fc"];

struct Tree<'a> {
    /// where the computer's /proc and /sys are
    root: &'a Path,
    mounts: Vec<Mount>,
    /// the numbers of the mounts that are being followed: what lies below one of them is not in itself
    above: Vec<usize>,
    /// what was looked at already
    seen: BTreeSet<String>,
    found: Behind,
    /// what could not be followed, and says nothing about a network
    lost: BTreeSet<String>,
    /// ... when that is an overlay or a file: what lies below it may be a share, which is no disk
    lost_below: bool,
}

/// What the system's disks are: `/`, `/usr`, `/var`, `/var/lib` (NetworkManager and the gate keep their files there) and the swap in
/// use, under `root`.
pub fn behind(root: &Path) -> Behind {
    // (whatever bytes somebody's own mount has in its name)
    let read = |p: &str| std::fs::read(root.join(p)).map_or(String::new(), |b| String::from_utf8_lossy(&b).into_owned());
    let mounts = mounts(&read("proc/1/mountinfo"));
    let (above, seen, found, lost) = (vec![], BTreeSet::new(), Behind::default(), BTreeSet::new());
    let mut t = Tree { root, mounts, above, seen, found, lost, lost_below: false };
    for path in ["/", "/usr", "/var", "/var/lib"] {
        t.path(path);
    }
    for l in read("proc/swaps").lines().skip(1) {
        let mut words = l.split_whitespace();
        match (words.next().map(plain), words.next()) {
            (Some(file), Some("file")) => drop(t.path(&file)),
            (Some(device), Some("partition")) => t.named(&device),
            _ => {}
        }
    }
    // (said only where there is a network disk at all: a file system that is not known here is an ordinary thing elsewhere)
    if !t.lost.is_empty() && (t.has_network_disk() || t.lost_below && shares_at_the_start(root)) {
        t.found.odd.append(&mut t.lost);
    }
    t.found
}

impl Tree<'_> {
    /// The file system that holds a path, and is none of those that are being followed. Whether there is one.
    fn path(&mut self, path: &str) -> bool {
        let holds =
            |m: &Mount| m.at == "/" || path.strip_prefix(m.at.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        // (of two at the same place the later one lies on top)
        let all = (0..self.mounts.len()).filter(|i| !self.above.contains(i) && holds(&self.mounts[*i]));
        let Some(i) = all.max_by_key(|i| (self.mounts[*i].at.len(), *i)) else {
            return false;
        };
        if !self.seen.insert(format!("mount {i}")) {
            return true;
        }
        self.above.push(i);
        let m = &self.mounts[i];
        let (kind, source, options) = (m.kind.clone(), m.source.clone(), m.options.clone());
        match kind.as_str() {
            "nfs" | "nfs4" => self.nfs(&kind, &source, &options),
            "overlay" => {
                // the folders as they were called when it was mounted: in the start-up image, maybe, where the system was at /sysroot
                let of = |o: &str| {
                    ["lowerdir=", "lowerdir+=", "datadir+=", "upperdir="].iter().find_map(|k| o.strip_prefix(k).map(str::to_string))
                };
                let dirs: Vec<String> = options.split(',').filter_map(of).collect();
                let followed = dirs.iter().flat_map(|d| d.split(':')).filter(|d| !d.is_empty());
                let followed: Vec<bool> = followed.map(|d| d.starts_with('/') && self.path(&plain(d))).collect();
                if followed.is_empty() || followed.contains(&false) {
                    self.lost.insert(format!("the overlay at {path}, which couldn't be followed"));
                    self.lost_below = true;
                }
            }
            k if SERVERS.contains(&k) || k == "9p" && matches!(option(&options, "trans"), Some("tcp" | "rdma")) => {
                self.found.odd.insert(format!("{source}, a {kind} share"));
            }
            _ if !m.device.starts_with("0:") => {
                let link = self.root.join("sys/dev/block").join(&m.device);
                self.link(&link, &source);
            }
            "tmpfs" | "ramfs" | "rootfs" => {}
            // (one that lies on several disks has no device number of its own)
            _ => {
                let disks: Vec<&str> = source.split(':').filter(|s| s.starts_with("/dev/")).collect();
                disks.iter().for_each(|s| self.named(s));
                if disks.is_empty() {
                    self.lost.insert(format!("{source}, a {kind} file system, which couldn't be followed"));
                }
            }
        }
        self.above.pop();
        true
    }

    fn nfs(&mut self, kind: &str, source: &str, options: &str) {
        let what = format!("{source} (NFS)");
        // version 4 has one connection, to one port; before it the locks have one of their own, to a port the server chooses
        let port = match kind {
            "nfs4" => Some(option(options, "port").unwrap_or("2049")),
            _ => None,
        };
        let server = option(options, "addr").and_then(|a| Server::new(a, port));
        match server {
            Some(s) if matches!(option(options, "proto"), Some("tcp" | "tcp6")) => {
                // (this computer's address as version 4 told it to the server; "0.0.0.0" when it did not, which no interface has)
                let from = option(options, "clientaddr").and_then(|a| a.split('%').next()?.parse().ok());
                // (an ordinary share's is not said)
                let port = option(options, "port").and_then(|p| p.parse().ok()).filter(|p| *p != 0).or(Some(2049));
                self.found.ways.insert(Way { what, to: vec![s], from, port, ..Way::default() });
            }
            _ => {
                self.found.odd.insert(what);
            }
        }
    }

    /// A disk by its name in /dev: the kernel's, or a link to that (/dev/mapper/root).
    fn named(&mut self, device: &str) {
        let real = std::fs::read_link(self.root.join(device.trim_start_matches('/')));
        let name = real.ok().and_then(|to| Some(to.file_name()?.to_string_lossy().into_owned()));
        let name = name.unwrap_or_else(|| device.rsplit('/').next().unwrap_or_default().to_string());
        // all the disks of a btrfs: each lists them all
        let all = std::fs::read_dir(self.root.join("sys/fs/btrfs")).into_iter().flatten().flatten().map(|e| e.path().join("devices"));
        let mut of_it = all.filter(|d| d.join(&name).symlink_metadata().is_ok());
        if let Some(devices) = of_it.next() {
            self.each(&devices, device);
            return;
        }
        // (a slash in a disk's name is a ! in /sys)
        self.link(&self.root.join("sys/class/block").join(name), device);
    }

    /// Every disk a folder has links to.
    fn each(&mut self, folder: &Path, what: &str) -> bool {
        let links: Vec<PathBuf> = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|e| e.path()).collect();
        links.iter().for_each(|l| self.link(l, what));
        !links.is_empty()
    }

    /// The disk a link in /sys leads to. Followed by hand: /proc/1/root is a link of its own that a whole path must not go through.
    fn link(&mut self, link: &Path, what: &str) {
        let Ok(to) = std::fs::read_link(link) else {
            self.lost.insert(format!("{what}, which couldn't be followed"));
            return;
        };
        let mut dir = link.parent().unwrap_or(Path::new("/")).to_path_buf();
        for c in to.components() {
            match c {
                Component::ParentDir => drop(dir.pop()),
                Component::Normal(name) => dir.push(name),
                _ => {}
            }
        }
        self.disk(&dir);
    }

    /// A disk by its folder in /sys, down to what it lies on.
    fn disk(&mut self, dir: &Path) {
        // a partition's folder is in its disk's
        let dir = if dir.join("partition").exists() { dir.parent().unwrap_or(dir) } else { dir };
        if !self.seen.insert(dir.display().to_string()) {
            return;
        }
        let name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if let Some((_, what)) = DISKS.iter().find(|(start, _)| name.starts_with(start)) {
            self.found.odd.insert(format!("{name}, {what}"));
            // (one of DRBD's lies on a disk here as well)
        }
        // encrypted, a logical volume, a RAID, several ways to one disk
        if self.each(&dir.join("slaves"), &name) {
            return;
        }
        if let Some(file) = small(&dir.join("loop/backing_file")) {
            if !self.path(file.trim_end().trim_end_matches(" (deleted)")) {
                self.lost.insert(format!("{name}, whose file couldn't be followed"));
                self.lost_below = true;
            }
            return;
        }
        // (compressed memory that has a disk to put its pages on)
        if let Some(device) = small(&dir.join("backing_dev")).filter(|d| d.trim() != "none") {
            return self.named(device.trim());
        }
        for above in dir.ancestors().skip(1).take_while(|a| a.file_name().is_some_and(|n| n != "devices")) {
            let called = above.file_name().unwrap_or_default().to_string_lossy();
            if above.join("transport").exists() {
                return self.nvme(&name, above);
            }
            // (an NVMe disk with a name of its own, over every way there is to it)
            if above.join("subsysnqn").exists() {
                let to: Vec<PathBuf> = std::fs::read_dir(above).into_iter().flatten().flatten().map(|e| e.path()).collect();
                return to.iter().filter(|c| c.join("transport").exists()).for_each(|c| self.nvme(&name, c));
            }
            if called.starts_with("session") && self.iscsi(&name, above) {
                return;
            }
            if above.parent().is_some_and(|p| p.ends_with("net")) {
                self.found.odd.insert(format!("{name}, a disk of the network card {called}"));
                return;
            }
        }
        // one that a program or a file system makes, and says nothing of
        let made = dir.parent().is_some_and(|p| p.ends_with("devices/virtual/block"));
        if made && !["zram", "ram", "loop"].iter().chain(DISKS.iter().map(|(start, _)| start)).any(|start| name.starts_with(start)) {
            self.lost.insert(format!("{name}, which couldn't be followed"));
        }
    }

    fn nvme(&mut self, disk: &str, controller: &Path) {
        let read = |f: &str| small(&controller.join(f)).unwrap_or_default();
        let (transport, address) = (read("transport"), read("address"));
        match transport.trim() {
            t if HERE.contains(&t) => {}
            "tcp" => {
                let what = format!("{disk} (NVMe over TCP)");
                let says = |key: &str| option(address.trim(), key);
                let over = says("host_iface").map(str::to_string);
                let from = says("src_addr").or_else(|| says("host_traddr")).and_then(|a| a.split('%').next()?.parse().ok());
                match says("traddr").and_then(|a| Server::new(a, says("trsvcid"))) {
                    Some(s) => drop(self.found.ways.insert(Way { what, to: vec![s], over, from, port: None })),
                    None => drop(self.found.odd.insert(what)),
                }
            }
            other => drop(self.found.odd.insert(format!("{disk}, NVMe over {other}"))),
        }
    }

    /// Whether a session is iSCSI's (SAS has sessions too); its connections are then ways to the disk.
    fn iscsi(&mut self, disk: &str, session: &Path) -> bool {
        if !session.join("iscsi_session").exists() {
            return false;
        }
        let what = format!("{disk} (iSCSI)");
        // the computer's own connection, or one of a card that has an address of its own and needs no interface; what is
        // in between uses an interface in a way that the gate's table would not let through
        let host = session.parent().unwrap_or(session);
        let about_host = |class: &str, f: &str| {
            let text = small(&host.join(class).join(host.file_name()?).join(f))?;
            Some(text.trim().to_string()).filter(|t| !["", "(null)", "<NULL>", "default"].contains(&t.as_str()))
        };
        match about_host("scsi_host", "proc_name").as_deref() {
            Some("iscsi_tcp") => {}
            Some("qla4xxx" | "be2iscsi" | "qedi") => return true,
            by => {
                self.found.odd.insert(format!("{what} by {}", by.unwrap_or("an unknown driver")));
                return true;
            }
        }
        let over = about_host("iscsi_host", "netdev");
        let from: Option<IpAddr> = about_host("iscsi_host", "ipaddress").and_then(|a| a.split('%').next()?.parse().ok());
        let before = self.found.ways.len();
        for c in std::fs::read_dir(session).into_iter().flatten().flatten() {
            let about = c.path().join("iscsi_connection").join(c.file_name());
            let read = |f: &str| small(&about.join(f));
            let mut to: Vec<Server> = [("persistent_address", "persistent_port"), ("address", "port")]
                .into_iter()
                .filter_map(|(a, p)| Server::new(&read(a)?, Some(&read(p)?)))
                .collect();
            // (one that belongs to an interface is written without it in `address`)
            if let Some(zone) = to.iter().find_map(|s| s.zone.clone()) {
                let bare = |s: &&mut Server| s.zone.is_none() && link_local(s.address);
                to.iter_mut().filter(bare).for_each(|s| s.zone = Some(zone.clone()));
            }
            to.dedup();
            if !to.is_empty() {
                self.found.ways.insert(Way { what: what.clone(), to, over: over.clone(), from, port: None });
            }
        }
        if self.found.ways.len() == before && !self.found.ways.iter().any(|w| w.what == what) {
            self.found.odd.insert(what);
        }
        true
    }

    fn has_network_disk(&self) -> bool {
        let any = |folder: &str, ok: &dyn Fn(&Path) -> bool| {
            std::fs::read_dir(self.root.join(folder)).into_iter().flatten().flatten().any(|e| ok(&e.path()))
        };
        any("sys/class/iscsi_session", &|_| true)
            || any("sys/class/nvme", &|c| small(&c.join("transport")).is_some_and(|t| !HERE.contains(&t.trim())))
            || any("sys/class/block", &|d| {
                let name = d.file_name().unwrap_or_default().to_string_lossy().into_owned();
                DISKS.iter().any(|(start, _)| name.starts_with(start)) && small(&d.join("size")).is_some_and(|s| s.trim() != "0")
            })
    }
}

/// One of the computer's interfaces.
#[derive(Debug, PartialEq)]
pub struct Link {
    index: String,
    name: String,
    /// what else it is called (`altname`)
    also: Vec<String>,
    /// the one it is a part of (a bond, a bridge)
    master: Option<String>,
    /// the one it lies on (a VLAN's)
    on: Option<String>,
    /// a device of this computer
    real: bool,
    /// its own hardware address, whatever NetworkManager shows the network in its place
    hardware: Option<String>,
    /// switched on now, and not the loopback, which is the computer's alone
    on_now: bool,
}

/// The kinds of interface that lie right on another and put their packets into that one's as they are. (A tunnel tied to a card
/// names one too, and wraps its packets up for somebody else's address.)
const ON_A_CARD: [&str; 7] = ["vlan", "macvlan", "macvtap", "ipvlan", "ipvtap", "macsec", "dsa"];

/// `ip -d -o link show`, or without -d: then only the numbers, the names and the hardware addresses are right.
pub fn links(text: &str) -> Vec<Link> {
    let one = |l: &str| {
        let (index, rest) = l.split_once(": ")?;
        let (name, rest) = rest.split_once(": ")?;
        let (name, on) = name.split_once('@').map_or((name, None), |(n, on)| (n, Some(on.to_string())));
        // (without -d the last word of a line has the \ that stands for its end)
        let after = |key: &str| rest.split_whitespace().skip_while(|w| *w != key).nth(1).map(|w| w.trim_end_matches('\\').to_string());
        let on = on.filter(|_| rest.split_whitespace().any(|w| ON_A_CARD.contains(&w)));
        // (a line of its own each, and a \ right behind it where that line ended)
        let also = rest.split('\\').filter_map(|part| part.trim().strip_prefix("altname ")).map(str::to_string).collect();
        let (master, real, hardware) = (after("master"), after("parentdev").is_some(), after("permaddr").or_else(|| after("link/ether")));
        let flags: Vec<&str> = rest.split_whitespace().next()?.trim_matches(['<', '>']).split(',').collect();
        let on_now = flags.contains(&"UP") && !flags.contains(&"LOOPBACK");
        Some(Link { index: index.into(), name: name.into(), also, master, on, real, hardware, on_now })
    };
    text.lines().filter_map(one).collect()
}

/// An interface and everything below it. None when no device of this computer is down there: then something else carries it (a
/// tunnel, say), and what that is is not known here.
fn with_below(links: &[Link], name: &str) -> Option<BTreeSet<String>> {
    let (mut all, mut next, mut real) = (BTreeSet::new(), vec![name.to_string()], false);
    while let Some(name) = next.pop() {
        let Some(link) = links.iter().find(|l| l.name == name) else { continue };
        if all.insert(name.clone()) {
            real |= link.real;
            next.extend(link.on.clone());
            next.extend(links.iter().filter(|l| l.master.as_ref() == Some(&name)).map(|l| l.name.clone()));
        }
    }
    real.then_some(all)
}

/// The interface in what `ip -o route get` says; None for an address of this computer's own.
fn out_through(route: &str) -> Option<String> {
    let mut words = route.split_whitespace();
    (words.next()? != "local").then(|| words.skip_while(|w| *w != "dev").nth(1).map(str::to_string)).flatten()
}

/// How narrow the network is that a route leads to, in what `ip -o route get fibmatch` says: the length of its prefix.
fn narrow(route: &str) -> u8 {
    match route.split_whitespace().next() {
        Some("default") | None => 0,
        // (one computer alone is written without)
        Some(to) => to.split_once('/').map_or(u8::MAX, |(_, length)| length.parse().unwrap_or(0)),
    }
}

/// The interfaces that have an address, in what `ip -o address show` says.
fn holders(text: &str, address: IpAddr) -> Vec<String> {
    let one = |l: &str| {
        let mut words = l.split_whitespace().skip(1);
        let (name, _, its) = (words.next()?, words.next()?, words.next()?);
        (its.split('/').next()?.parse() == Ok(address)).then(|| name.to_string())
    };
    text.lines().filter_map(one).collect()
}

/// This computer's addresses that a connection of root's to the SERVER's PORT comes from now, in the kernel's list of them
/// (/proc/net/tcp, tcp6): the kernel's own are root's, and anybody can make one.
fn connected(text: &str, server: IpAddr, port: u16) -> Vec<IpAddr> {
    // (in groups of four bytes, each written as a number of this computer's)
    fn end(text: &str) -> Option<(IpAddr, u16)> {
        let (address, port) = text.split_once(':')?;
        let group = |i: usize| Some(u32::from_str_radix(address.get(i * 8..i * 8 + 8)?, 16).ok()?.to_ne_bytes());
        let address = match address.len() {
            8 => IpAddr::from(group(0)?),
            32 => IpAddr::from(<[u8; 16]>::try_from([group(0)?, group(1)?, group(2)?, group(3)?].concat()).ok()?).to_canonical(),
            _ => return None,
        };
        Some((address, u16::from_str_radix(port, 16).ok()?))
    }
    let one = |l: &str| {
        let w: Vec<&str> = l.split_whitespace().take(8).collect();
        let [_, here, there, "01", _, _, _, "0"] = w[..] else { return None };
        (end(there)? == (server, port)).then(|| end(here))?
    };
    text.lines().filter_map(one).map(|(address, _)| address).collect()
}

/// Whether others can reach an interface over an address, in the same. (The loopback's own are the computer's alone.)
fn has_address(text: &str, name: &str) -> bool {
    text.lines().any(|l| l.split_whitespace().nth(1) == Some(name) && !l.contains(" scope host"))
}

/// An address of an interface with a limited life, from `ip -o address show`.
#[derive(Debug, PartialEq)]
struct Limited<'a> {
    /// its interface's number
    index: &'a str,
    /// with its length
    address: &'a str,
    /// still used for new connections
    used: bool,
    /// what has to be said again, or it goes: that the kernel makes temporary ones from it, that the network it is in is not on the
    /// wire, and how good the way to that network is
    makes: bool,
    alone: bool,
    metric: Option<&'a str>,
}

fn limited(text: &str) -> Vec<Limited<'_>> {
    fn one(l: &str) -> Option<Limited<'_>> {
        let w: Vec<&str> = l.split_whitespace().collect();
        let after = |key: &str| w.iter().skip_while(|x| **x != key).nth(1).copied();
        let address = after("inet").or_else(|| after("inet6"))?;
        // (the kernel makes the temporary ones itself, and makes new ones)
        let lasts = after("valid_lft")? == "forever" || w.contains(&"temporary") || after("scope") == Some("link");
        let (used, makes, alone) = (after("preferred_lft") != Some("0sec"), w.contains(&"mngtmpaddr"), w.contains(&"noprefixroute"));
        (!lasts).then(|| Limited { index: w[0].trim_end_matches(':'), address, used, makes, alone, metric: after("metric") })
    }
    text.lines().filter_map(one).collect()
}

/// What the gate must leave on, and what there is to say about it.
#[derive(Debug, Default, PartialEq)]
pub struct Disk {
    /// the interfaces to keep, with everything below them: each one's number, and its name
    pub keep: BTreeMap<String, String>,
    /// the ones that lie on those, in the same way: no disk needs them, and one that is not switched off (NetworkManager leaves it to others)
    /// stays on as the card below it does, so they are limited with it. And those that were kept at the first start and are not needed now
    pub above: BTreeMap<String, String>,
    /// the numbers of those that the disks' connections go out through: their addresses are kept too
    pub own: BTreeSet<String>,
    /// who may be spoken to over them
    pub servers: BTreeSet<Server>,
    /// the disks, or the ways to one, that are on a network and for which nothing is kept, and why
    pub unclear: Vec<String>,
    /// the other interfaces that the start itself switched on, and that are still on: number and name
    pub others: Vec<(String, String)>,
}

/// Whether a server's share was mounted before anything of this system ran: yes or no.
const SHARES: &str = "/run/heimdall-net-gate/shares";

/// Whether the kernel has a share of a server now.
fn shares(root: &Path) -> bool {
    small(&root.join("proc/1/net/nfsfs/servers")).is_some_and(|t| t.lines().any(|l| l.starts_with('v')))
}

/// Whether the system can lie on one: one that was mounted since is somebody's own. Not known where this came with an update since
/// the start; then one of now counts.
fn shares_at_the_start(root: &Path) -> bool {
    small(&root.join(&SHARES[1..])).map_or_else(|| shares(root), |t| t.trim() == "yes")
}

/// Where the computer's own /proc and /sys are: the boot unit has a network of its own, and a /sys that shows that one.
fn computer() -> &'static Path {
    let its = Path::new("/proc/1/root");
    if its.join("sys/class").is_dir() {
        its
    } else {
        Path::new("/")
    }
}

fn ip(args: &[&str]) -> Result<String, String> {
    entered("--net=/proc/1/ns/net", &[&["ip"], args].concat())
}

/// Which interfaces have an address, and which are on at all, before this system's NetworkManager has run, where the system's disk is
/// on the network. `again`: this is not the first run since the computer started, so that one may have run by now. (Its files alone
/// say nothing: one that the start-up image had leaves them too.)
pub fn note(again: bool) {
    if !again {
        let _ = put(Path::new(SHARES), if shares(computer()) { "yes\n" } else { "no\n" }, 0o644);
    }
    if Path::new(BEFORE).exists() || (again && Path::new(NM_DEVICES).exists()) || behind(computer()) == Behind::default() {
        return;
    }
    // (first: one that is cut off here, or gets no answer, leaves it unknown)
    let _ = put(Path::new(UNASKED), "", 0o644);
    let (Ok(up), Ok(before)) = (ip(&["-o", "link", "show", "up"]), ip(&["-o", "address", "show", "scope", "global"])) else { return };
    let cards = links(&up).into_iter().filter_map(|l| Some(format!("{} {}\n", l.index, l.hardware?)));
    let _ = put(Path::new(CARDS), cards.collect::<String>(), 0o644);
    // (the second one last: with that there this does nothing any more)
    for (file, text) in [(UP, up), (BEFORE, before)] {
        let numbers: BTreeSet<&str> = text.lines().filter_map(|l| l.split_once(": ")).map(|(index, _)| index.trim()).collect();
        let _ = put(Path::new(file), numbers.into_iter().map(|n| format!("{n}\n")).collect::<String>(), 0o644);
    }
    if Path::new(BEFORE).exists() {
        let _ = gone(UNASKED);
    }
}

/// Networking is let on, for the first time since the computer started: from now on NetworkManager and others set up what they have
/// in hand, and nothing is as the start left it any more.
pub fn opened() {
    if Path::new(UP).exists() && !was_open() {
        let _ = put(Path::new(OPENED), "", 0o644);
    }
}

/// Whether the disks' connections were once all that was left on since the computer started.
pub fn alone_once() -> bool {
    Path::new(FIRST).exists()
}

pub fn was_open() -> bool {
    Path::new(OPENED).exists()
}

fn noted(file: &str) -> Option<BTreeSet<String>> {
    Some(small(Path::new(file))?.lines().map(str::to_string).collect())
}

/// The NOTED numbers, with those that such a card has now when it went away and came back: a USB adapter plugged in again, a driver loaded
/// anew. Only one that is new since the start can be it: a VLAN has the hardware address of the card it lies on.
fn come_back(mut noted: BTreeSet<String>, all: &[Link]) -> BTreeSet<String> {
    let text = small(Path::new(CARDS)).unwrap_or_default();
    let cards: BTreeMap<&str, &str> = text.lines().filter_map(|l| l.split_once(' ')).collect();
    for (index, hardware) in &cards {
        if noted.contains(*index) && !all.iter().any(|l| l.index == *index) {
            let back = all.iter().filter(|l| l.hardware.as_deref() == Some(hardware) && !cards.contains_key(l.index.as_str()));
            noted.extend(back.map(|l| l.index.clone()));
        }
    }
    noted
}

/// The interfaces that the start itself switched on. One without an address of a network can be reached over the one that it gives itself.
pub fn up() -> Option<BTreeSet<String>> {
    noted(UP)
}

/// What to call an interface for `ip`. By its number: while the computer starts, udev gives a card its final name, also one that is in
/// use. By its name where another one of ALL is called just that ("if2"), as `ip` looks for a name first.
pub fn device(index: &str, all: &[Link]) -> String {
    let number = format!("if{index}");
    if !all.iter().any(|l| l.index != index && (l.name == number || l.also.contains(&number))) {
        return number;
    }
    // (empty for one that is gone: an error, and not another one's address)
    all.iter().find(|l| l.index == index).map(|l| l.name.clone()).unwrap_or_default()
}

/// Whether an address is good on one interface only.
fn link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80)
}

/// The system's disk as it is now. None: it is not on a network, which is most computers; nothing but files was looked at then.
/// Err: the interfaces cannot be asked about, so nobody knows which one its connection needs.
pub fn look() -> Result<Option<Disk>, String> {
    let found = behind(computer());
    if found == Behind::default() {
        return Ok(None);
    }
    // (none of them would be found to have had an address then, and the disk's would be switched off with the others)
    if !found.ways.is_empty() && Path::new(UNASKED).exists() && !Path::new(BEFORE).exists() {
        return Err("at startup the gate couldn't find out which interfaces had an address; restart your computer to fix this".into());
    }
    // (where nothing can be kept anyway, no answer costs nothing)
    let asked = |args: &[&str]| ip(args).or_else(|why| if found.ways.is_empty() { Ok(String::new()) } else { Err(why) });
    let interfaces = || asked(&["-d", "-o", "link", "show"]).map(|t| links(&t));
    let (mut all, mut tries) = (interfaces()?, 0);
    loop {
        let disk = decide(&found, &all, &asked(&["-o", "address", "show"])?);
        // (the kernel answers with names: looked at again when one of them was changed meanwhile)
        let now = interfaces()?;
        let renamed = all.iter().any(|l| now.iter().any(|n| n.index == l.index && n.name != l.name));
        if !renamed || tries == 5 {
            return Ok(Some(disk));
        }
        (all, tries) = (now, tries + 1);
    }
}

/// Which of the interfaces ALL, with their ADDRESSES, the ways that were FOUND need.
fn decide(found: &Behind, all: &[Link], addresses: &str) -> Disk {
    let mut disk = Disk { unclear: found.odd.iter().cloned().collect(), ..Disk::default() };
    let before = noted(BEFORE).map(|b| come_back(b, all));
    let among = |numbers: &BTreeSet<String>, name: &str| all.iter().any(|l| l.name == name && numbers.contains(&l.index));
    let at_the_start = |name: &str| before.as_ref().is_some_and(|b| among(b, name));
    let (first, as_it_started) = (noted(FIRST).map(|f| come_back(f, all)), !was_open());
    let can_be = |name: &String| at_the_start(name) && with_below(all, name).is_some();
    let number = |name: &str| all.iter().find(|l| l.name == name).map(|l| l.index.clone());
    for way in &found.ways {
        // an address that is on no interface any more is no help: the connection is made anew. Nor is one that came later: a connection
        // that broke off in the session was made anew over whatever had the best way by then, and is made over the disk's own
        // interface again when that is what is left
        let holder = way.from.and_then(|from| {
            let name = holders(addresses, from).into_iter().find(|name| at_the_start(name))?;
            Some((from.to_string(), name))
        });
        // (a card can have another name by now than the one it was called by then)
        let over = way.over.as_ref().and_then(|name| number(name));
        let mut through: BTreeSet<String> = BTreeSet::new();
        for server in &way.to {
            let address = server.address.to_string();
            let ask = |tied: &Option<String>| {
                let dev = tied.as_ref().map(|index| device(index, all));
                let mut args = vec!["-o", "route", "get", &address];
                // (not both: for IPv6 the kernel then names the interface with the best way, and not the one it was asked about)
                args.extend(holder.iter().filter(|_| tied.is_none()).flat_map(|(from, _)| ["from", from.as_str()]));
                args.extend(dev.iter().flat_map(|dev| ["oif", dev.as_str()]));
                ip(&args).ok().and_then(|t| out_through(&t))
            };
            // (a mount's has the interface's number there, as the kernel writes it)
            let present = |z: &String| number(z).or_else(|| all.iter().any(|l| l.index == *z).then(|| z.clone()));
            // what the connection was tied to is a name of that time, and can be another card's by now. One that came later, or has no
            // way there, is not it where the connection's own address says which one is
            let meant = |index: &String| holder.is_none() || before.as_ref().is_some_and(|b| b.contains(index));
            let named = server.zone.as_ref().and_then(present).filter(meant).or_else(|| over.clone().filter(meant));
            let by_address = holder.as_ref().filter(|_| link_local(server.address)).and_then(|(_, name)| number(name));
            let mut tied = named.or_else(|| by_address.clone());
            let mut routed = ask(&tied);
            if routed.is_none() && holder.is_some() && tied != by_address {
                tied = by_address;
                routed = ask(&tied);
            }
            let routed_then = routed.as_ref().is_some_and(|name| at_the_start(name));
            if tied.is_none() && (holder.is_none() || !routed_then) {
                // another network with a better way there came up since (Wi-Fi in the same house), and goes now: what is left is
                // the connection's own interface. Where that is not known it is each one that was there and has a way of its own,
                // also when the best one was there too: it may have become the best since
                // (`fibmatch`: without it the answer is yes for an interface that has none)
                let its_way = |name: String| {
                    let dev = device(&number(&name).filter(|_| at_the_start(&name))?, all);
                    let way = ip(&["-o", "route", "get", "fibmatch", &address, "oif", &dev]).ok()?;
                    // (a route over several cards names them all)
                    let words: Vec<&str> = way.split_whitespace().collect();
                    let out = words.first() != Some(&"local") && words.windows(2).any(|w| w == ["dev", name.as_str()]);
                    out.then(|| (narrow(&way), name))
                };
                // (the kernel lists the connection while there is one: an idle share has none)
                let lists = ["tcp", "tcp6"].map(|t| std::fs::read_to_string(computer().join("proc/1/net").join(t)).unwrap_or_default());
                // (by its port: somebody's shell on the same server is not the disk's)
                let port = server.port.or(way.port).filter(|_| holder.is_none());
                let from = port.map_or(vec![], |port| lists.iter().flat_map(|t| connected(t, server.address, port)).collect());
                let used: Vec<String> = from.into_iter().flat_map(|from| holders(addresses, from)).filter(can_be).collect();
                if !used.is_empty() {
                    through.extend(used);
                    through.extend(routed.filter(|_| routed_then));
                    continue;
                }
                let own: Vec<String> = match &holder {
                    Some((_, name)) => vec![name.clone()],
                    None => {
                        // (what was switched off at the first start carries nothing)
                        let can = |name: &String| first.as_ref().is_none_or(|f| among(f, name)) && can_be(name);
                        all.iter().map(|l| l.name.clone()).filter(can).collect()
                    }
                };
                let own: Vec<(u8, String)> = own.into_iter().filter_map(its_way).collect();
                // as long as the routes are those of the start, one that leads everywhere is not how a server in a network of this
                // computer's own was reached. A session can add a narrower one than the disk's
                let narrowest = own.iter().map(|(n, _)| *n).max().filter(|_| as_it_started).unwrap_or(0);
                let own: Vec<String> = own.into_iter().filter(|(n, _)| *n >= narrowest).map(|(_, name)| name).collect();
                if !own.is_empty() {
                    through.extend(own);
                    through.extend(routed.filter(|_| routed_then));
                    continue;
                }
            }
            through.extend(routed);
        }
        let why = if through.is_empty() {
            Some("there's no route to its server now")
        } else {
            // (the address may be on another interface than the one its packets leave by)
            through.extend(holder.map(|(_, name)| name));
            let mut why = None;
            for name in &through {
                let (link, below) = (all.iter().find(|l| l.name == *name), with_below(all, name));
                why = why.or(match (link, below, &before) {
                    (None, ..) | (_, None, _) => Some("can't tell what the interface to its server runs over"),
                    (_, _, None) => {
                        Some("can't tell whether the interface to its server had an address at startup (if you still see this after a restart, it had none)")
                    }
                    (Some(l), _, Some(b)) if !b.contains(&l.index) => {
                        Some("the interface to its server had no address yet at startup")
                    }
                    _ => None,
                });
            }
            why
        };
        if let Some(why) = why {
            disk.unclear.push(format!("{}: {why}", way.what));
            continue;
        }
        let kept: BTreeSet<String> = through.iter().filter_map(|name| with_below(all, name)).flatten().collect();
        disk.keep.extend(all.iter().filter(|l| kept.contains(&l.name)).map(|l| (l.index.clone(), l.name.clone())));
        disk.own.extend(through.iter().filter_map(|name| number(name)));
        disk.servers.extend(way.to.iter().cloned());
    }
    let up = up().unwrap_or_default();
    // a card that was kept at the first start, and that no way to a disk needs by now: nothing has switched it off
    let then = all.iter().filter(|l| first.as_ref().is_some_and(|f| f.contains(&l.index)));
    let then: BTreeSet<String> = then.filter_map(|l| with_below(all, &l.name)).flatten().collect();
    let gone_by = all.iter().filter(|l| then.contains(&l.name) && !disk.keep.contains_key(&l.index));
    let mut lies_there: BTreeSet<&str> = gone_by.map(|l| l.name.as_str()).collect();
    let stays = |name: &str, lie: &BTreeSet<&str>| lie.contains(name) || disk.keep.values().any(|k| k == name);
    // (a VLAN, a bridge that has one of them as a port, and what lies on those in turn)
    while let Some(l) = all.iter().find(|l| {
        let has_one = || all.iter().any(|port| port.master.as_ref() == Some(&l.name) && stays(&port.name, &lies_there));
        !stays(&l.name, &lies_there) && (l.on.as_ref().is_some_and(|on| stays(on, &lies_there)) || has_one())
    }) {
        lies_there.insert(&l.name);
    }
    // (not limited: one that may carry a disk which could not be followed)
    let may_be_needed = |l: &Link| !disk.unclear.is_empty() && up.contains(&l.index);
    let above = all.iter().filter(|l| lies_there.contains(l.name.as_str()) && !may_be_needed(l));
    disk.above = above.map(|l| (l.index.clone(), l.name.clone())).collect();
    let free = |l: &&Link| !disk.keep.contains_key(&l.index) && !disk.above.contains_key(&l.index);
    // (without an address yet too: it can have one the next moment, when a cable is plugged in. A part of another one has none of its own,
    // and that one is named)
    let reached = |l: &&Link| {
        let itself = l.master.is_none() || lies_there.contains(l.name.as_str()) || has_address(addresses, &l.name);
        up.contains(&l.index) && l.on_now && itself
    };
    disk.others = all.iter().filter(free).filter(reached).map(|l| (l.index.clone(), l.name.clone())).collect();
    disk
}

/// The gate's firewall table, there while nobody is signed in and an interface is kept.
const TABLE: &str = "inet heimdall_net_gate";

impl Disk {
    /// The rules for the kept interfaces: this computer speaks with the disk's servers and nobody else, and nobody begins to speak
    /// with it. Without the kernel's tracking of connections, which does not know the ones that were there before it. What goes out is
    /// looked at last of all, at `postrouting`: a rule of somebody's own (DNAT) can still send it elsewhere before that.
    pub fn rules(&self) -> String {
        // (a card can get another name while the table is there, and one that goes and comes back has another number)
        let all = || self.keep.iter().chain(&self.above);
        // (nft has no way to write a name with a quotation mark, and a star stands for any name. No interface is called ".", so the number
        // alone stands for such a one)
        let sayable = |n: &String| if n.contains(['"', '*']) { "\".\"".to_string() } else { format!("\"{n}\"") };
        let names = all().map(|(_, n)| sayable(n)).collect::<Vec<_>>().join(", ");
        let numbers = all().map(|(number, _)| number.as_str()).collect::<Vec<_>>().join(", ");
        let (mut from, mut to) = (String::new(), String::new());
        for s in &self.servers {
            let family = if s.address.is_ipv4() { "ip" } else { "ip6" };
            let port = |way: &str| s.port.map_or(String::new(), |p| format!("tcp {way} {p} "));
            // (an answer, never a first packet)
            from += &format!("    {family} saddr {} {}tcp flags & (syn | ack) != syn accept\n", s.address, port("sport"));
            to += &format!("    {family} daddr {} {}meta l4proto tcp accept\n", s.address, port("dport"));
        }
        const NEIGHBORS: &str = "nd-neighbor-solicit, nd-neighbor-advert";
        format!(
            "add table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\n  chain in {{\n    type filter hook input priority -10; policy accept;\n    \
             iif != {{ {numbers} }} iifname != {{ {names} }} accept\n{from}    icmp type {{ destination-unreachable, time-exceeded }} accept\n    \
             icmpv6 type {{ {NEIGHBORS}, nd-router-advert, mld-listener-query, destination-unreachable, packet-too-big, time-exceeded }} accept\n    \
             udp sport 67 udp dport 68 accept\n    udp sport 547 udp dport 546 accept\n    drop\n  }}\n  chain out {{\n    \
             type filter hook postrouting priority -10; policy accept;\n    oif != {{ {numbers} }} oifname != {{ {names} }} accept\n{to}    \
             icmpv6 type {{ {NEIGHBORS}, nd-router-solicit, mld-listener-report, mld2-listener-report }} accept\n    \
             udp sport 68 udp dport 67 accept\n    udp sport 546 udp dport 547 accept\n    drop\n  }}\n  chain through {{\n    \
             type filter hook forward priority -10; policy accept;\n    iif {{ {numbers} }} drop\n    oif {{ {numbers} }} drop\n    \
             iifname {{ {names} }} drop\n    oifname {{ {names} }} drop\n  }}\n}}\n"
        )
    }

    /// Noted: at the first start everything but these was switched off.
    pub fn first(&self) {
        let _ = put(Path::new(FIRST), self.own.iter().map(|n| format!("{n}\n")).collect::<String>(), 0o644);
    }

    /// The addresses of the disks' connections made to last: nobody is there to ask for them again before they run out.
    pub fn make_last(&self) -> Result<(), String> {
        let (text, all, mut failed) = (ip(&["-o", "address", "show"])?, links(&ip(&["-d", "-o", "link", "show"])?), None);
        // (an IPv6 address is none of a disk's over IPv4, nor the other way round. The others of its own family last too: the way to the
        // server can hang on one)
        let needed = |a: &Limited| self.servers.iter().any(|s| s.address.is_ipv6() == a.address.contains(':'));
        for a in limited(&text).into_iter().filter(|a| self.own.contains(a.index) && needed(a)) {
            let preferred = if a.used { "forever" } else { "0" };
            let dev = device(a.index, &all);
            let mut args = vec!["address", "change", a.address, "dev", &dev, "valid_lft", "forever", "preferred_lft", preferred];
            args.extend(a.makes.then_some("mngtmpaddr"));
            args.extend(a.alone.then_some("noprefixroute"));
            args.extend(a.metric.iter().flat_map(|m| ["metric", *m]));
            failed = ip(&args).err().or(failed);
        }
        failed.map_or(Ok(()), Err)
    }
}

/// The table as it was last set. There while the table may be, whatever became of the run that set it.
const RULES: &str = "/run/heimdall-net-gate/rules.nft";

/// The table set.
pub fn limit(disk: &Disk) -> Result<(), String> {
    let there = Path::new(RULES).exists();
    put(Path::new(RULES), disk.rules(), 0o600)?;
    let set = entered("--net=/proc/1/ns/net", &["nft", "-f", RULES]).map(drop);
    if set.is_err() && !there {
        // (all of it or nothing: there is no table then)
        let _ = gone(RULES);
    }
    set
}

/// The table taken away, where there may be one.
pub fn no_limit() -> Result<(), String> {
    if !Path::new(RULES).exists() {
        return Ok(());
    }
    // (without a file: /run may be full)
    entered("--net=/proc/1/ns/net", &["nft", &format!("add table {TABLE}; delete table {TABLE}")])?;
    gone(RULES)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A computer's /proc and /sys, made up. Each line is a file (`path = what it says`) or a link (`path -> where to`); the
    /// shapes are those of a real computer with such disks (Linux 7.3, HEI-146).
    struct Made(PathBuf);

    impl Made {
        fn new(tag: &str, mounts: &[&str], lines: &str) -> Made {
            let root = std::env::temp_dir().join(format!("heimdall-disk-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let made = Made(root);
            made.file("proc/1/mountinfo", &(mounts.join("\n") + "\n"));
            for l in lines.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if let Some((path, to)) = l.split_once(" -> ") {
                    let path = made.0.join(path);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::os::unix::fs::symlink(to, path).unwrap();
                } else {
                    let (path, says) = l.split_once(" = ").unwrap();
                    made.file(path, &(says.replace("\\n", "\n").replace("\\t", "\t") + "\n"));
                }
            }
            made
        }
        fn file(&self, path: &str, says: &str) {
            let path = self.0.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            // (`é` as one byte: a name in another alphabet than UTF-8)
            let bytes: Vec<u8> = says.bytes().filter(|b| *b != 0xc3).map(|b| if b == 0xa9 { 0xe9 } else { b }).collect();
            std::fs::write(path, bytes).unwrap();
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const LOCAL: &str = "
        sys/dev/block/254:2 -> ../../devices/pci0000:00/0000:00:03.0/virtio2/block/vda/vda2
        sys/class/block/vda2 -> ../../devices/pci0000:00/0000:00:03.0/virtio2/block/vda/vda2
        sys/devices/pci0000:00/0000:00:03.0/virtio2/block/vda/size = 8388608
        sys/devices/pci0000:00/0000:00:03.0/virtio2/block/vda/vda2/partition = 2";
    /// sda: a disk over iSCSI, whose server sent this computer on to another address; sda2 is a partition of it.
    const ISCSI: &str = "
        sys/dev/block/8:0 -> ../../devices/platform/host6/session1/target6:0:0/6:0:0:0/block/sda
        sys/dev/block/8:2 -> ../../devices/platform/host6/session1/target6:0:0/6:0:0:0/block/sda/sda2
        sys/class/block/sda2 -> ../../devices/platform/host6/session1/target6:0:0/6:0:0:0/block/sda/sda2
        sys/devices/platform/host6/session1/target6:0:0/6:0:0:0/block/sda/size = 2097152
        sys/devices/platform/host6/session1/target6:0:0/6:0:0:0/block/sda/sda2/partition = 2
        sys/devices/platform/host6/session1/iscsi_session/session1/state = LOGGED_IN
        sys/devices/platform/host6/scsi_host/host6/proc_name = iscsi_tcp
        sys/devices/platform/host6/iscsi_host/host6/netdev = (null)
        sys/devices/platform/host6/iscsi_host/host6/ipaddress = 10.99.1.2
        sys/class/iscsi_session/session1 -> ../../devices/platform/host6/session1/iscsi_session/session1
        sys/devices/platform/host6/session1/connection1:0/iscsi_connection/connection1:0/address = 10.99.1.7
        sys/devices/platform/host6/session1/connection1:0/iscsi_connection/connection1:0/port = 3261
        sys/devices/platform/host6/session1/connection1:0/iscsi_connection/connection1:0/persistent_address = 10.99.1.1
        sys/devices/platform/host6/session1/connection1:0/iscsi_connection/connection1:0/persistent_port = 3260";
    const NVME: &str = "
        sys/dev/block/259:1 -> ../../devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1
        sys/class/block/nvme0n1 -> ../../devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1
        sys/devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1/size = 2097152
        sys/devices/virtual/nvme-subsystem/nvme-subsys0/subsysnqn = lab-disk
        sys/devices/virtual/nvme-subsystem/nvme-subsys0/nvme0 -> ../../nvme-fabrics/ctl/nvme0
        sys/devices/virtual/nvme-subsystem/nvme-subsys0/nvme1 -> ../../nvme-fabrics/ctl/nvme1
        sys/devices/virtual/nvme-fabrics/ctl/nvme0/transport = tcp
        sys/devices/virtual/nvme-fabrics/ctl/nvme0/address = traddr=10.99.1.1,trsvcid=4420,src_addr=10.99.1.2
        sys/devices/virtual/nvme-fabrics/ctl/nvme1/transport = tcp
        sys/devices/virtual/nvme-fabrics/ctl/nvme1/address = traddr=fd99::1,trsvcid=4421
        sys/class/nvme/nvme0 -> ../../devices/virtual/nvme-fabrics/ctl/nvme0";
    /// dm-0 is encrypted sda2, dm-1 and dm-2 are logical volumes on it.
    const LVM: &str = "
        sys/dev/block/253:1 -> ../../devices/virtual/block/dm-1
        sys/class/block/dm-2 -> ../../devices/virtual/block/dm-2
        sys/devices/virtual/block/dm-2/slaves/dm-0 -> ../../dm-0
        sys/devices/virtual/block/dm-1/slaves/dm-0 -> ../../dm-0
        sys/devices/virtual/block/dm-0/slaves/sda2 -> ../../../../platform/host6/session1/target6:0:0/6:0:0:0/block/sda/sda2";

    const LOCAL_ROOT: &str = "31 1 254:2 / / rw,relatime shared:1 - ext4 /dev/vda2 rw";

    /// The ways as `disk (kind) address:port ... from ADDRESS over INTERFACE`, and what is odd.
    fn says(tag: &str, mounts: &[&str], lines: &[&str]) -> (Vec<String>, Vec<String>) {
        let made = Made::new(tag, mounts, &lines.join("\n"));
        let found = behind(&made.0);
        let server = |s: &Server| format!(" {}:{}", s.address, s.port.map_or("any".into(), |p| p.to_string()));
        let way = |w: &Way| {
            let from = w.from.map_or(String::new(), |f| format!(" from {f}"));
            let over = w.over.as_ref().map_or(String::new(), |o| format!(" over {o}"));
            w.what.clone() + &w.to.iter().map(server).collect::<String>() + &from + &over
        };
        let ways = found.ways.iter().map(way).collect();
        (ways, found.odd.into_iter().collect())
    }

    const SDA: &str = "sda (iSCSI) 10.99.1.1:3260 10.99.1.7:3261 from 10.99.1.2";
    const NVME0: &str = "nvme0n1 (NVMe over TCP) 10.99.1.1:4420 from 10.99.1.2";
    const NVME1: &str = "nvme0n1 (NVMe over TCP) fd99::1:4421";

    #[test]
    fn the_systems_disk_is_followed_down_to_the_network() {
        let root = |device: &str, rest: &str| format!("31 1 {device} / / rw,relatime shared:1 - {rest} rw");
        let nfs = |opts: &str| format!("31 1 0:46 / / rw - nfs4 10.99.1.1:/ rw,vers=4.2,{opts}clientaddr=10.99.1.2,addr=10.99.1.1");
        let swap = |line: &str| format!("proc/swaps = Filename\\t\\tType\\t\\tSize\\n{line}");
        let (sda, sda2, lvm) = (root("8:0", "ext4 /dev/sda"), root("8:2", "ext4 /dev/sda2"), root("253:1", "ext4 /dev/mapper/lab-root"));
        let (nvme, btrfs) = (root("259:1", "ext4 /dev/nvme0n1"), root("0:31", "btrfs /dev/vda2"));
        let btrfs_disks = "
            sys/fs/btrfs/68014b60/devices/vda2 -> ../../../../devices/pci0000:00/0000:00:03.0/virtio2/block/vda/vda2
            sys/fs/btrfs/68014b60/devices/nvme0n1 -> ../../../../devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1
            sys/fs/btrfs/features/extref = 0";
        let (plain_nfs, other_port, udp) = (nfs("proto=tcp,"), nfs("proto=tcp,port=2050,"), nfs("proto=rdma,"));
        let v3 = "31 1 0:49 / / rw - nfs 10.99.1.1:/srv rw,vers=3,proto=tcp,mountport=20048,addr=fd99::1";
        let (sw, sf) = (swap("/dev/dm-2   partition\\t204796\\t0\\t-1"), swap("/var/my\\040swap   file\\t204796\\t0\\t-1"));
        let paths = "
            sys/dev/block/253:1 -> ../../devices/virtual/block/dm-1
            sys/devices/virtual/block/dm-1/slaves/sda -> ../../../../platform/host6/session1/target6:0:0/6:0:0:0/block/sda
            sys/devices/virtual/block/dm-1/slaves/sdb -> ../../../../platform/host7/session2/target7:0:0/7:0:0:0/block/sdb
            sys/devices/platform/host7/session2/target7:0:0/7:0:0:0/block/sdb/size = 2097152
            sys/devices/platform/host7/session2/iscsi_session/session2/state = FAILED
            sys/devices/platform/host7/scsi_host/host7/proc_name = iscsi_tcp
            sys/devices/platform/host7/iscsi_host/host7/netdev = eth1
            sys/devices/platform/host7/session2/connection2:0/iscsi_connection/connection2:0/address = (null)
            sys/devices/platform/host7/session2/connection2:0/iscsi_connection/connection2:0/port = 0
            sys/devices/platform/host7/session2/connection2:0/iscsi_connection/connection2:0/persistent_address = 10.99.2.1
            sys/devices/platform/host7/session2/connection2:0/iscsi_connection/connection2:0/persistent_port = 3260";
        let mirror = "
            sys/dev/block/9:0 -> ../../devices/virtual/block/md0
            sys/devices/virtual/block/md0/slaves/vda2 -> ../../../../pci0000:00/0000:00:03.0/virtio2/block/vda/vda2
            sys/devices/virtual/block/md0/slaves/sda2 -> ../../../../platform/host6/session1/target6:0:0/6:0:0:0/block/sda/sda2";
        let (md, nbd, usr) = (root("9:0", "ext4 /dev/md0"), root("43:0", "ext4 /dev/nbd0"), "40 31 8:2 / /usr rw - ext4 /dev/sda2 rw");
        let nbd0 = "sys/dev/block/43:0 -> ../../devices/virtual/block/nbd0\nsys/devices/virtual/block/nbd0/size = 102400";
        // two connections to one address, each tied to its card
        let tied = NVME
            .replace("src_addr=10.99.1.2", "host_iface=eth0,src_addr=10.99.1.2")
            .replace("traddr=fd99::1,trsvcid=4421", "traddr=10.99.1.1,trsvcid=4420,host_traddr=10.99.1.3,host_iface=eth1");
        let (own_card, in_between) = (ISCSI.replace("iscsi_tcp", "qla4xxx"), ISCSI.replace("iscsi_tcp", "iser"));
        let zvol = swap("/dev/zd0   partition\\t204796\\t0\\t-1")
            + "\nsys/class/block/zd0 -> ../../devices/virtual/block/zd0\nsys/devices/virtual/block/zd0/size = 8";
        let drbd = format!(
            "{LOCAL}\nsys/dev/block/147:0 -> ../../devices/virtual/block/drbd0
            sys/devices/virtual/block/drbd0/slaves/vda2 -> ../../../../pci0000:00/0000:00:03.0/virtio2/block/vda/vda2"
        );
        let shares = "proc/1/net/nfsfs/servers = NV SERVER   PORT USE HOSTNAME\\nv4 0a630101  801   2 10.99.1.1";
        let loop0 = "31 1 7:0 / / rw - ext4 /dev/loop0 rw";
        let file = "sys/dev/block/7:0 -> ../../devices/virtual/block/loop0
            sys/devices/virtual/block/loop0/loop/backing_file = /srv/root.img"
            .to_string();
        let zram = |disk: &str| {
            swap("/dev/zram0   partition\\t204796\\t0\\t100")
                + "\nsys/class/block/zram0 -> ../../devices/virtual/block/zram0\nsys/devices/virtual/block/zram0/backing_dev = "
                + disk
        };
        // (the case, its mounts, its /sys; the ways to servers, what is odd)
        type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str], &'a [&'a str]);
        let cases: &[Case] = &[
            // an address left over from unlocking from afar is none of this: the disk is this computer's own
            ("local", &[LOCAL_ROOT], &[LOCAL], &[], &[]),
            ("iscsi", &[&sda], &[ISCSI], &[SDA], &[]),
            ("partition", &[&sda2], &[ISCSI], &[SDA], &[]),
            ("luks-lvm", &[&lvm], &[ISCSI, LVM], &[SDA], &[]),
            ("mirror", &[&md], &[LOCAL, ISCSI, mirror], &[SDA], &[]),
            ("nvme", &[&nvme], &[NVME], &[NVME0, NVME1], &[]),
            ("btrfs", &[&btrfs], &[LOCAL, NVME, btrfs_disks], &[NVME0, NVME1], &[]),
            ("multipath", &[&lvm], &[ISCSI, paths], &[SDA, "sdb (iSCSI) 10.99.2.1:3260 over eth1"], &[]),
            ("nfs", &[&plain_nfs], &[], &["10.99.1.1:/ (NFS) 10.99.1.1:2049 from 10.99.1.2"], &[]),
            ("nfs-port", &[&other_port], &[], &["10.99.1.1:/ (NFS) 10.99.1.1:2050 from 10.99.1.2"], &[]),
            ("nfs-3", &[v3], &[], &["10.99.1.1:/srv (NFS) fd99::1:any"], &[]),
            ("nfs-rdma", &[&udp], &[], &[], &["10.99.1.1:/ (NFS)"]),
            // the parts that do not have to be there
            ("share", &[LOCAL_ROOT, "57 31 0:46 / /mnt/n rw - nfs4 10.99.1.1:/ rw,proto=tcp,addr=10.99.1.1"], &[LOCAL], &[], &[]),
            ("home", &[LOCAL_ROOT, "57 31 8:2 / /home rw - ext4 /dev/sda2 rw"], &[LOCAL, ISCSI], &[], &[]),
            ("varlib", &[LOCAL_ROOT, "57 31 8:2 / /var/lib/x rw - ext4 /dev/sda2 rw"], &[LOCAL, ISCSI], &[], &[]),
            // and those that do
            ("usr", &[LOCAL_ROOT, usr], &[LOCAL, ISCSI], &[SDA], &[]),
            ("usr-covered", &[LOCAL_ROOT, usr, "41 40 254:2 /u /usr rw - ext4 /dev/vda2 rw"], &[LOCAL, ISCSI], &[], &[]),
            ("swap", &[LOCAL_ROOT], &[LOCAL, ISCSI, LVM, &sw], &[SDA], &[]),
            ("swap-file", &[LOCAL_ROOT, "57 31 8:2 / /var rw - ext4 /dev/sda2 rw"], &[LOCAL, ISCSI, &sf], &[SDA], &[]),
            ("nbd", &[&nbd], &[nbd0], &[], &["nbd0, a network block device (NBD)"]),
            ("cifs", &["31 1 0:46 / / rw - cifs //10.99.1.1/root rw,addr=10.99.1.1"], &[], &[], &["//10.99.1.1/root, a cifs share"]),
            // what is not known is said where there is a network disk, and is nothing to speak of elsewhere
            ("unknown", &["31 1 0:46 / / rw - zzfs /dev/pool rw"], &[LOCAL], &[], &[]),
            ("unknown-net", &["31 1 0:46 / / rw - zzfs /dev/pool rw"], &[ISCSI], &[], &["/dev/pool, which couldn't be followed"]),
            ("zfs", &["31 1 0:31 / / rw - zfs rpool/root rw"], &[LOCAL], &[], &[]),
            (
                "zfs-net",
                &["31 1 0:31 / / rw - zfs rpool/root rw"],
                &[ISCSI],
                &[],
                &["rpool/root, a zfs file system, which couldn't be followed"],
            ),
            ("zvol-net", &[LOCAL_ROOT], &[LOCAL, ISCSI, &zvol], &[], &["zd0, which couldn't be followed"]),
            ("drbd", &["31 1 147:0 / / rw - ext4 /dev/drbd0 rw"], &[&drbd], &[], &["drbd0, a DRBD disk"]),
            // somebody's own mount, whatever it is called
            ("bytes", &[&sda, "57 31 0:50 / /home/a/café rw - fuse.sshfs é: rw"], &[ISCSI], &[SDA], &[]),
            (
                "tied",
                &[&nvme],
                &[&tied],
                &[
                    "nvme0n1 (NVMe over TCP) 10.99.1.1:4420 from 10.99.1.2 over eth0",
                    "nvme0n1 (NVMe over TCP) 10.99.1.1:4420 from 10.99.1.3 over eth1",
                ],
                &[],
            ),
            // a card that has the connection for itself needs no interface of the computer's
            ("own-card", &[&sda], &[&own_card], &[], &[]),
            ("iser", &[&sda], &[&in_between], &[], &["sda (iSCSI) by iser"]),
            // an overlay over what was called /sysroot then, and is not in the list any more
            ("sysroot", &["31 1 0:40 / / rw - overlay overlay rw,lowerdir=/sysroot,upperdir=/run/u"], &[LOCAL], &[], &[]),
            (
                "sysroot-nfs",
                &["31 1 0:40 / / rw - overlay overlay rw,lowerdir=/sysroot,upperdir=/run/u"],
                &[LOCAL, shares],
                &[],
                &["the overlay at /, which couldn't be followed"],
            ),
            // ... and the only share there is one of the session's
            (
                "sysroot-share-since",
                &["31 1 0:40 / / rw - overlay overlay rw,lowerdir=/sysroot,upperdir=/run/u"],
                &[LOCAL, shares, "run/heimdall-net-gate/shares = no"],
                &[],
                &[],
            ),
            (
                "sysroot-share-then",
                &["31 1 0:40 / / rw - overlay overlay rw,lowerdir=/sysroot,upperdir=/run/u"],
                &[LOCAL, shares, "run/heimdall-net-gate/shares = yes"],
                &[],
                &["the overlay at /, which couldn't be followed"],
            ),
            (
                "layers",
                &[
                    "31 1 254:2 / / rw - ext4 /dev/vda2 rw",
                    "40 31 0:40 / /usr ro - overlay o ro,lowerdir+=/run/ext,lowerdir+=/usr",
                    "41 31 8:2 / /run/ext ro - ext4 /dev/sda2 ro",
                ],
                &[LOCAL, ISCSI],
                &[SDA],
                &[],
            ),
            // a system that runs from a file, from a stick or over the network
            (
                "overlay",
                &[
                    "31 1 0:40 / / rw - overlay airootfs rw,lowerdir=/run/a/root,upperdir=/run/a/new/u,workdir=/run/a/new/w",
                    "32 31 7:0 / /run/a/root ro - squashfs /dev/loop0 ro",
                    "33 31 0:41 / /run/a/new rw - tmpfs tmpfs rw",
                    "34 31 0:46 / /run/a/boot ro - nfs4 10.99.1.1:/ ro,proto=tcp,addr=10.99.1.1",
                ],
                &["sys/dev/block/7:0 -> ../../devices/virtual/block/loop0
                   sys/devices/virtual/block/loop0/loop/backing_file = /run/a/boot/airootfs.sfs"],
                &["10.99.1.1:/ (NFS) 10.99.1.1:2049"],
                &[],
            ),
            // two on one place: the disk lies below both
            (
                "two-overlays",
                &[
                    LOCAL_ROOT,
                    usr,
                    "41 40 0:50 / /usr ro - overlay a ro,lowerdir=/run/x:/usr",
                    "42 41 0:51 / /usr ro - overlay b ro,lowerdir=/run/y:/usr",
                ],
                &[LOCAL, ISCSI],
                &[SDA],
                &[],
            ),
            // a file whose place is not in the list any more: it is not in the file system that it holds
            ("file-gone", &[loop0], &[&file], &[], &[]),
            ("file-gone-share", &[loop0], &[&file, shares], &[], &["loop0, whose file couldn't be followed"]),
            ("file-gone-net", &[loop0], &[&file, ISCSI], &[], &["loop0, whose file couldn't be followed"]),
            ("pvfs2", &["31 1 0:46 / / rw - pvfs2 tcp://10.99.1.1:3334/root rw"], &[], &[], &["tcp://10.99.1.1:3334/root, a pvfs2 share"]),
            ("9p", &["31 1 0:46 / / rw - 9p 10.99.1.1 rw,trans=tcp,port=564"], &[], &[], &["10.99.1.1, a 9p share"]),
            ("9p-guest", &["31 1 0:46 / / rw - 9p rootfs rw,trans=virtio"], &[], &[], &[]),
            ("zram", &[LOCAL_ROOT], &[LOCAL, ISCSI, &zram("/dev/sda2")], &[SDA], &[]),
            ("zram-alone", &[LOCAL_ROOT], &[LOCAL, ISCSI, &zram("none")], &[], &[]),
            ("nothing", &[], &[], &[], &[]),
        ];
        for (tag, mounts, lines, ways, odd) in cases {
            let want: (Vec<String>, Vec<String>) =
                (ways.iter().map(|w| w.to_string()).collect(), odd.iter().map(|o| o.to_string()).collect());
            assert_eq!(says(tag, mounts, lines), want, "{tag}");
        }
    }

    /// A session whose server is not in the kernel's record, an NVMe disk over another network, one in this computer.
    #[test]
    fn a_disk_whose_server_is_not_known_is_said() {
        let root = "31 1 8:0 / / rw - ext4 /dev/sda rw";
        let no_address: String = ISCSI.lines().filter(|l| !l.contains("address")).collect::<Vec<_>>().join("\n");
        assert_eq!(says("no-address", &[root], &[&no_address]), (vec![], vec!["sda (iSCSI)".to_string()]));
        let root = "31 1 259:1 / / rw - ext4 /dev/nvme0n1 rw";
        let one = |transport: &str| {
            format!(
                "
            sys/dev/block/259:1 -> ../../devices/pci0000:00/0000:01:00.0/nvme/nvme0/nvme0n1
            sys/devices/pci0000:00/0000:01:00.0/nvme/nvme0/nvme0n1/size = 1
            sys/devices/pci0000:00/0000:01:00.0/nvme/nvme0/address = 0000:01:00.0
            sys/devices/pci0000:00/0000:01:00.0/nvme/nvme0/transport = {transport}"
            )
        };
        assert_eq!(says("pcie", &[root], &[&one("pcie")]), (vec![], vec![]));
        // (a card of its own, as for a SCSI disk over Fibre Channel)
        assert_eq!(says("fc", &[root], &[&one("fc")]), (vec![], vec![]));
        assert_eq!(says("rdma", &[root], &[&one("rdma")]), (vec![], vec!["nvme0n1, NVMe over rdma".to_string()]));
        assert_eq!(says("tcp", &[root], &[&one("tcp")]), (vec![], vec!["nvme0n1 (NVMe over TCP)".to_string()]));
    }

    const LINKS: &str = r"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT\    link/loopback 00:00:00:00:00:00 promiscuity 0
2: eth0: <BROADCAST,UP> mtu 1500 state UP\    link/ether 52:54:00:99:00:02 promiscuity 0 parentbus virtio parentdev virtio4
3: eth1: <BROADCAST,UP> mtu 1500 master bond0 state UP\    link/ether 52:54:00:99:01:02 promiscuity 0 parentbus virtio parentdev virtio5
4: bond0: <BROADCAST,UP> mtu 1500 state UP\    link/ether a6:10:75:bb:83:86 promiscuity 0 bond mode active-backup
5: v7@bond0: <BROADCAST,UP> mtu 1500 master br0 state UP\    link/ether 52:54:00:99:00:02 promiscuity 0 vlan protocol 802.1Q id 7
6: br0: <BROADCAST,UP> mtu 1500 state UP\    link/ether 5e:4d:50:16:4d:32 promiscuity 0 bridge
7: vnet0: <BROADCAST,UP> mtu 1500 master br0 state UP\    link/ether fe:54:00:99:00:02 promiscuity 1 tun type tap
8: wg0: <POINTOPOINT,NOARP,UP> mtu 1420 state UNKNOWN\    link/none promiscuity 0 wireguard
9: veth1@if4: <BROADCAST,UP> mtu 1500 state UP\    link/ether 5e:4d:50:16:4d:33 promiscuity 0 veth
10: gre1@eth0: <POINTOPOINT,NOARP,UP> mtu 1476 state UNKNOWN\    link/gre 10.99.1.2 peer 10.99.9.1 promiscuity 0 gre remote 10.99.9.1 dev eth0
11: tap1@eth0: <BROADCAST,UP> mtu 1462 state UNKNOWN\    link/ether 5e:4d:50:16:4d:34 promiscuity 0 gretap remote 10.99.9.1 dev eth0
12: mv0@eth0: <BROADCAST,UP> mtu 1500 state UP\    link/ether 5e:4d:50:16:4d:35 promiscuity 0 macvlan mode bridge";

    #[test]
    fn an_interface_is_kept_with_everything_below_it() {
        let links = links(LINKS);
        for (name, want) in [
            ("eth0", Some(vec!["eth0"])),
            ("bond0", Some(vec!["bond0", "eth1"])),
            ("mv0", Some(vec!["eth0", "mv0"])),
            ("br0", Some(vec!["bond0", "br0", "eth1", "v7", "vnet0"])),
            // carried by something else
            ("wg0", None),
            ("veth1", None),
            ("gre1", None),
            ("tap1", None),
            ("gone", None),
        ] {
            let below = with_below(&links, name).map(|b| b.into_iter().collect::<Vec<_>>());
            assert_eq!(below, want.map(|w| w.into_iter().map(str::to_string).collect()), "{name}");
        }
    }

    /// As `ip` 7.4 writes them, with more than one other name.
    #[test]
    fn an_interface_is_called_by_its_number_unless_that_is_anothers_name() {
        let all = links(
            "9: lan0: <BROADCAST,UP> mtu 1500 state UP\\    link/ether 5e:4d:50:16:4d:31 brd ff:ff:ff:ff:ff:ff promiscuity 0\n\
             10: lan1@lan0: <BROADCAST,UP> mtu 1500 state UP\\    link/ether 5e:4d:50:16:4d:32\\    altname if9\\    altname enp9s0\n\
             11: if10: <BROADCAST,UP> mtu 1500\n12: if12: <BROADCAST,UP> mtu 1500",
        );
        assert_eq!(all[1].also, ["if9", "enp9s0"]);
        assert_eq!(all[1].hardware.as_deref(), Some("5e:4d:50:16:4d:32"));
        let shown_another =
            "13: lan2: <BROADCAST,UP> mtu 1500\\    link/ether 02:00:00:00:00:99 brd ff:ff:ff:ff:ff:ff permaddr 02:00:00:00:00:01\\    \
                             altname enp0s3";
        assert_eq!(links(shown_another)[0].hardware.as_deref(), Some("02:00:00:00:00:01"));
        // (14 is gone, and its number is nobody's name)
        assert_eq!(["9", "10", "11", "12", "14"].map(|n| device(n, &all)), ["lan0", "lan1", "if11", "if12", "if14"]);
        assert_eq!(device("9", &all[1..]), "", "gone, and its number is another one's name");
    }

    #[test]
    fn a_connection_says_which_address_it_comes_from() {
        // (written as this computer would)
        let hex = |a: &str| match a.parse().unwrap() {
            IpAddr::V4(a) => format!("{:08X}", u32::from_ne_bytes(a.octets())),
            IpAddr::V6(a) => a.octets().chunks(4).map(|c| format!("{:08X}", u32::from_ne_bytes(c.try_into().unwrap()))).collect(),
        };
        let line = |here: &str, there: &str, port: u16, state: &str| {
            format!(
                "   0: {}:03E5 {}:{port:04X} {state} 00000000:00000000 00:00000000 00000000     0        0 4711 1 0 20 4 30 10 -1\n",
                hex(here),
                hex(there)
            )
        };
        let text = "  sl  local_address rem_address   st tx_queue rx_queue\n".to_string()
            + &line("192.0.2.7", "192.0.2.1", 2049, "01")
            + &line("192.0.2.8", "192.0.2.1", 22, "01")
            + &line("192.0.2.9", "192.0.2.1", 2049, "06")
            + &line("192.0.2.10", "192.0.2.3", 2049, "01")
            // (somebody's own program)
            + &line("192.0.2.12", "192.0.2.1", 2049, "01").replace("     0        0 4711", "  1000        0 4711")
            + &line("2001:db8::7", "2001:db8::1", 2049, "01")
            + &line("::ffff:192.0.2.11", "::ffff:192.0.2.1", 2049, "01")
            + "cut off\n   1: 0A:1 0B:2 01\n";
        for (server, port, want) in [
            ("192.0.2.1", 2049, &["192.0.2.7", "192.0.2.11"][..]),
            ("192.0.2.1", 22, &["192.0.2.8"]),
            ("2001:db8::1", 2049, &["2001:db8::7"]),
            ("192.0.2.4", 2049, &[]),
        ] {
            let want: Vec<IpAddr> = want.iter().map(|a| a.parse().unwrap()).collect();
            assert_eq!(connected(&text, server.parse().unwrap(), port), want, "{server} {port}");
        }
    }

    #[test]
    fn a_route_says_how_narrow_it_is() {
        for (route, want) in [
            ("default via 203.0.113.1 dev other metric 100", 0),
            ("192.0.2.0/24 dev disk0 proto kernel scope link src 192.0.2.7", 24),
            ("2001:db8::/64 dev disk0 proto kernel metric 256 pref medium", 64),
            ("192.0.2.1 via 198.51.100.1 dev lan", u8::MAX),
            ("", 0),
        ] {
            assert_eq!(narrow(route), want, "{route}");
        }
    }

    #[test]
    fn a_route_names_the_interface() {
        for (route, want) in [
            (r"10.99.1.1 dev enp0s5 src 10.99.1.2 uid 0 \    cache", Some("enp0s5")),
            (r"10.0.0.9 via 10.99.1.1 dev eth0 src 10.99.1.2 uid 0 \    cache", Some("eth0")),
            ("fd99::1 from :: dev eth0 proto kernel src fd99::2 metric 256 pref medium", Some("eth0")),
            (r"local 10.99.1.2 dev lo src 10.99.1.2 uid 0 \    cache <local>", None),
            ("", None),
        ] {
            assert_eq!(out_through(route).as_deref(), want, "{route}");
        }
    }

    #[test]
    fn an_address_with_a_limited_life_is_seen() {
        let text = r"2: eth0    inet 10.99.1.2/24 brd 10.99.1.255 scope global dynamic eth0\       valid_lft 3567sec preferred_lft 3567sec
2: eth0    inet6 fd99::2/64 scope global deprecated dynamic \       valid_lft 30sec preferred_lft 0sec
2: eth0    inet6 fd99::4/64 scope global dynamic mngtmpaddr \       valid_lft 30sec preferred_lft 20sec
2: eth0    inet6 fd99::3/64 scope global temporary dynamic \       valid_lft 30sec preferred_lft 20sec
2: eth0    inet6 fe80::2/64 scope link \       valid_lft forever preferred_lft forever
12: eth2    inet 10.99.3.2/24 metric 1024 brd 10.99.3.255 scope global dynamic eth2\       valid_lft 30sec preferred_lft 20sec
12: eth2    inet6 fd99:3::2/64 metric 300 scope global dynamic noprefixroute \       valid_lft 30sec preferred_lft 20sec
3: eth1    inet 10.99.2.2/24 scope global eth1\       valid_lft forever preferred_lft forever";
        let one = |address, used, makes| Limited { index: "2", address, used, makes, alone: false, metric: None };
        let (v4, v6) = (one("10.99.3.2/24", true, false), one("fd99:3::2/64", true, false));
        let want = [
            one("10.99.1.2/24", true, false),
            one("fd99::2/64", false, false),
            one("fd99::4/64", true, true),
            Limited { index: "12", metric: Some("1024"), ..v4 },
            Limited { index: "12", metric: Some("300"), alone: true, ..v6 },
        ];
        assert_eq!(limited(text), want);
        for (address, name) in [("10.99.1.2", Some("eth0")), ("fd99::3", Some("eth0")), ("10.99.2.2", Some("eth1")), ("10.99.1.9", None)] {
            assert_eq!(holders(text, address.parse().unwrap()).first().map(String::as_str), name, "{address}");
        }
    }

    /// Word for word: nothing else reads them before a computer does.
    #[test]
    fn the_rules_let_through_the_disks_server_and_what_an_address_needs() {
        let rules = |keep: &[(&str, &str)], servers: &[(&str, Option<&str>)]| {
            let keep = keep.iter().map(|(n, name)| (n.to_string(), name.to_string())).collect();
            Disk { keep, servers: servers.iter().map(|(a, p)| Server::new(a, *p).unwrap()).collect(), ..Disk::default() }.rules()
        };
        let want = |numbers: &str, names: &str, from: &str, to: &str| {
            format!(
                "add table inet heimdall_net_gate
delete table inet heimdall_net_gate
table inet heimdall_net_gate {{
  chain in {{
    type filter hook input priority -10; policy accept;
    iif != {{ {numbers} }} iifname != {{ {names} }} accept
{from}
    icmp type {{ destination-unreachable, time-exceeded }} accept
    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, mld-listener-query, destination-unreachable, packet-too-big, time-exceeded }} accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    drop
  }}
  chain out {{
    type filter hook postrouting priority -10; policy accept;
    oif != {{ {numbers} }} oifname != {{ {names} }} accept
{to}
    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report }} accept
    udp sport 68 udp dport 67 accept
    udp sport 546 udp dport 547 accept
    drop
  }}
  chain through {{
    type filter hook forward priority -10; policy accept;
    iif {{ {numbers} }} drop
    oif {{ {numbers} }} drop
    iifname {{ {names} }} drop
    oifname {{ {names} }} drop
  }}
}}
"
            )
        };
        assert_eq!(
            rules(&[("2", "eth0")], &[("10.99.1.1", Some("3260"))]),
            want(
                "2",
                "\"eth0\"",
                "    ip saddr 10.99.1.1 tcp sport 3260 tcp flags & (syn | ack) != syn accept",
                "    ip daddr 10.99.1.1 tcp dport 3260 meta l4proto tcp accept",
            )
        );
        assert_eq!(
            rules(&[("2", "eth0"), ("3", "eth0.7")], &[("fd99::1", Some("4420"))]),
            want(
                "2, 3",
                "\"eth0\", \"eth0.7\"",
                "    ip6 saddr fd99::1 tcp sport 4420 tcp flags & (syn | ack) != syn accept",
                "    ip6 daddr fd99::1 tcp dport 4420 meta l4proto tcp accept",
            )
        );
        assert_eq!(
            rules(&[("2", "eth0")], &[("10.99.1.1", None)]),
            want(
                "2",
                "\"eth0\"",
                "    ip saddr 10.99.1.1 tcp flags & (syn | ack) != syn accept",
                "    ip daddr 10.99.1.1 meta l4proto tcp accept",
            )
        );
        // (the kernel takes names that nft has no way to write: the number stands for such a one)
        assert_eq!(
            rules(&[("2", "br0"), ("8", "*"), ("9", "x\"y")], &[("10.99.1.1", Some("3260"))]),
            want(
                "2, 8, 9",
                "\"br0\", \".\", \".\"",
                "    ip saddr 10.99.1.1 tcp sport 3260 tcp flags & (syn | ack) != syn accept",
                "    ip daddr 10.99.1.1 tcp dport 3260 meta l4proto tcp accept",
            )
        );
    }
}
