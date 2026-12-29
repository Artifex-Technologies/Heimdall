//! Sarina's processes, as the containment finds them (Go: sarinaProcs in internal/contain/system.go), and whose the others are.
//!
//! Her services come first, by the place systemd gave them in the cgroup tree: what they consist of is known without a look at
//! anybody else's processes, and they are killed whole. What was started by hand under her name is found in /proc, among
//! everybody's processes, of which any account can have many; so that comes after (HEI-119).
//!
//! A look that failed is not a look that found nothing: what could not be read is said, and counts against "containment held",
//! but only when the process may be hers. No account can make that happen with a process of its own.

use crate::api::Access;
use crate::sources::inotify::{Inotify, Mask, IN_CREATE, IN_ISDIR, IN_MODIFY, IN_Q_OVERFLOW};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::process::{kill_process, pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};
use std::io::{Error, ErrorKind, Result, Write};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

/// Where systemd puts the computer's own services: only root puts a process there, or takes one out.
const SERVICES: &str = "/sys/fs/cgroup/system.slice";

/// Whose something is. What accounts can multiply is counted by this, so that no other account takes what looking after
/// Sarina and the owner needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Whose {
    /// Sarina's, or the system's own.
    Hers,
    /// An account that may use Heimdall (`api_users`, `api_groups`: the owner's, Sarina's), or one of the system.
    Account(u32),
    /// Any other account's.
    Stranger,
}

/// The accounts of this computer: who may use Heimdall, and whose the home folders are.
pub struct Accounts {
    access: Access,
    homes: Vec<(String, u32)>,
}

impl Accounts {
    pub fn load() -> Accounts {
        let cfg = crate::config::Config::load_go("/etc/heimdall/config.json").unwrap_or_default();
        let passwd = crate::state::read("/etc/passwd").unwrap_or_default();
        Accounts { access: Access::new(cfg.api_users, cfg.api_groups), homes: homes(&crate::gotext::lossy(&passwd)) }
    }

    fn ours(&self, uid: u32) -> bool {
        self.access.allowed(uid)
    }

    pub fn whose(&self, uid: u32) -> Whose {
        if uid < 1000 || self.ours(uid) {
            Whose::Account(uid)
        } else {
            Whose::Stranger
        }
    }

    /// By the home folder a path is in: who owns a file there is the account's own say.
    pub fn whose_path(&self, path: &str) -> Whose {
        let within = |home: &str| path.strip_prefix(home).is_some_and(|rest| rest.starts_with('/'));
        match self.homes.iter().filter(|(home, _)| within(home)).max_by_key(|(home, _)| home.len()) {
            Some(&(_, uid)) => self.whose(uid),
            None if path.starts_with("/home/") => Whose::Stranger,
            None => Whose::Hers,
        }
    }
}

fn homes(passwd: &str) -> Vec<(String, u32)> {
    let home = |l: &str| {
        let f: Vec<&str> = l.split(':').collect();
        let home = crate::gopath::clean(f.get(5)?);
        (home.len() > 1).then_some((home, f[2].parse().ok()?))
    };
    passwd.lines().filter_map(home).collect()
}

/// A process that is named like her: `sarina` or `sarina-*`, by its command or its program.
#[derive(Debug)]
pub struct Named {
    pub pid: i32,
    name: String,
    /// The account of one that is not hers, but carries her name.
    pub stranger: Option<u32>,
    /// Where /proc shows it: its first thread, or, when that one has ended, one that still runs.
    pub at: String,
}

#[cfg(test)]
impl Named {
    pub fn like_her(pid: i32, stranger: Option<u32>, at: &str) -> Named {
        Named { pid, name: "sarina".into(), stranger, at: at.into() }
    }
}

impl std::fmt::Display for Named {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} ({})", self.name, self.pid)?;
        self.stranger.map_or(Ok(()), |uid| write!(f, " of uid {uid}"))
    }
}

/// A process by a descriptor: its number is another's as soon as it has ended, this never is.
pub struct Handle {
    pid: Pid,
    /// None: there is no descriptor to be had (a kernel or a sandbox without them), the number has to do.
    fd: Option<OwnedFd>,
}

impl Handle {
    /// None: the process has ended.
    pub fn open(pid: i32) -> Option<Handle> {
        let pid = Pid::from_raw(pid)?;
        match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => Some(Handle { pid, fd: Some(fd) }),
            // (the last two: the number is a thread's of another process by now)
            Err(rustix::io::Errno::SRCH | rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => None,
            Err(_) => Some(Handle { pid, fd: None }),
        }
    }

    /// Whether it has ended. If not, everything that /proc showed under its number was its own.
    pub fn ended(&self) -> bool {
        let Some(fd) = &self.fd else { return false };
        poll(&mut [PollFd::new(fd, PollFlags::IN)], Some(&Timespec { tv_sec: 0, tv_nsec: 0 })).is_ok_and(|n| n > 0)
    }

    pub fn kill(&self) -> bool {
        match &self.fd {
            Some(fd) => pidfd_send_signal(fd, Signal::KILL).is_ok(),
            None => kill_process(self.pid, Signal::KILL).is_ok(),
        }
    }
}

/// A running service of hers (a scope is one too): its place in the cgroup tree.
pub struct Service {
    pub name: String,
    dir: String,
}

/// Her services: the system units named `sarina*`. Only systemd's slices are looked into: below a service may be groups that its
/// account made and named itself.
pub fn services() -> std::result::Result<Vec<Service>, String> {
    services_in(SERVICES, &|_| Ok(()))
}

/// `enter` is told of each slice before it is looked into.
fn services_in(top: &str, enter: &dyn Fn(&str) -> Result<()>) -> std::result::Result<Vec<Service>, String> {
    let (mut out, mut slices) = (Vec::new(), vec![top.to_string()]);
    while let Some(slice) = slices.pop() {
        let rd = match enter(&slice).and_then(|()| std::fs::read_dir(&slice)) {
            Err(e) if ended(&e) && slice != top => continue,
            other => other.map_err(|e| crate::goerr::path("open", &slice, &e))?,
        };
        for e in rd {
            let e = e.map_err(|e| crate::goerr::path("readdir", &slice, &e))?;
            let (name, dir) = (e.file_name().to_string_lossy().into_owned(), format!("{slice}/{}", e.file_name().to_string_lossy()));
            if name.ends_with(".slice") {
                slices.push(dir);
            } else if name.starts_with("sarina") && e.file_type().is_ok_and(|t| t.is_dir()) {
                out.push(Service { name, dir });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

impl Service {
    /// The numbers of its processes, those in groups of its own included.
    fn numbers(&self) -> Vec<i32> {
        let (mut out, mut groups) = (Vec::new(), vec![self.dir.clone()]);
        while let Some(group) = groups.pop() {
            let procs = crate::state::kernel_text(format!("{group}/cgroup.procs")).unwrap_or_default();
            // (0: in a container this one does not see into)
            out.extend(procs.lines().filter_map(|l| l.parse::<i32>().ok()).filter(|&pid| pid > 0));
            let below = std::fs::read_dir(&group).into_iter().flatten().flatten();
            groups.extend(below.filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path().to_string_lossy().into_owned()));
        }
        out
    }

    /// Kills everything in it at once, however fast it starts more: how many processes that were.
    pub fn kill(&self) -> std::result::Result<usize, String> {
        let numbers = self.numbers();
        if numbers.contains(&(std::process::id() as i32)) {
            return Err("this containment was started inside of it".into());
        }
        // (asked also when it looks empty: what it had may be starting another right now)
        let kill = format!("{}/cgroup.kill", self.dir);
        #[expect(clippy::disallowed_methods, reason = "the kernel's own file")]
        let opened = std::fs::File::options().write(true).open(&kill);
        opened.and_then(|mut f| f.write_all(b"1")).map_err(|e| crate::goerr::path("open", &kill, &e))?;
        Ok(numbers.len())
    }
}

/// Watches her services for `limit`: in which of them something was started, should it be one. What was killed and cannot end yet
/// is no start.
pub fn started_within(limit: Duration) -> std::result::Result<Option<String>, String> {
    started_in(SERVICES, limit)
}

fn started_in(top: &str, limit: Duration) -> std::result::Result<Option<String>, String> {
    let until = Instant::now() + limit;
    let notify = Inotify::new().map_err(|e| crate::goerr::syscall("inotify_init1", &e))?;
    // her services by their watch, and whether each was empty when it was looked at last
    let mut known: BTreeMap<i32, (Service, bool)> = BTreeMap::new();
    let mut again = false;
    loop {
        // (each is watched before it is looked at, so nothing is missed in between)
        for s in services_in(top, &|slice| notify.add(slice, Mask::CREATE).map(drop))? {
            let events = format!("{}/cgroup.events", s.dir);
            let watch = match notify.add(&events, Mask::MODIFY) {
                Err(e) if ended(&e) => continue,
                other => other.map_err(|e| crate::goerr::path("inotify_add_watch", &events, &e))?,
            };
            if let Entry::Vacant(new) = known.entry(watch) {
                let numbers = s.numbers();
                if again || numbers.iter().any(|pid| !gone(&format!("/proc/{pid}"))) {
                    return Ok(Some(s.name));
                }
                new.insert((s, numbers.is_empty()));
            }
        }
        again = false;
        while !again {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            let left = Timespec { tv_sec: left.as_secs() as i64, tv_nsec: left.subsec_nanos().into() };
            let _ = poll(&mut [PollFd::new(&notify.fd(), PollFlags::IN)], Some(&left));
            for e in notify.read().map_err(|e| crate::goerr::syscall("read", &e))? {
                if e.mask & IN_Q_OVERFLOW != 0 {
                    return Err("more happened than could be looked at".into());
                }
                // systemd removes the group of a service that has ended, and makes a new one for its next start
                let new = e.mask & (IN_CREATE | IN_ISDIR) == IN_CREATE | IN_ISDIR;
                if new && e.name.ends_with(".slice") {
                    again = true;
                } else if new && e.name.starts_with("sarina") {
                    return Ok(Some(e.name));
                }
                if let Some((s, empty)) = known.get_mut(&e.wd).filter(|_| e.mask & IN_MODIFY != 0) {
                    let numbers = s.numbers();
                    if *empty || numbers.iter().any(|pid| !gone(&format!("/proc/{pid}"))) {
                        return Ok(Some(s.name.clone()));
                    }
                    *empty = numbers.is_empty();
                }
            }
        }
    }
}

/// What a look found.
#[derive(Default)]
pub struct Look {
    /// Hers first.
    pub found: Vec<Named>,
    /// Processes of hers that had ended before they could be looked at.
    pub gone: BTreeSet<i32>,
    /// Those of them that a service listed, which it does only while they run: another may run on in their place.
    pub slipped: BTreeSet<i32>,
    /// Why not all of them could be looked at.
    pub trouble: Option<String>,
}

impl Look {
    pub fn hers(&self) -> impl Iterator<Item = &Named> {
        self.found.iter().filter(|n| n.stranger.is_none())
    }

    pub fn strangers(&self) -> impl Iterator<Item = &Named> {
        self.found.iter().filter(|n| n.stranger.is_some())
    }
}

/// The processes of her services, whatever they are named, as far as there is time for them. Each is given to `see` as soon as it
/// is found.
pub fn look_at_services(until: Option<Instant>, see: &mut dyn FnMut(&Named, Handle)) -> Look {
    let services = services().unwrap_or_default();
    look_into(services.iter().flat_map(Service::numbers), until, see)
}

/// The same for one of them that was looked at before: what started last comes first. Comes back with what there was no time for.
pub fn look_again(service: &Service, until: Instant, see: &mut dyn FnMut(&Named, Handle)) -> Option<String> {
    look_into(service.numbers().into_iter().rev(), Some(until), see).trouble
}

fn look_into(numbers: impl Iterator<Item = i32>, until: Option<Instant>, see: &mut dyn FnMut(&Named, Handle)) -> Look {
    let (mut look, mut late) = (Look::default(), 0);
    let me = std::process::id() as i32;
    for pid in numbers.filter(|&pid| pid != me) {
        // (they are hers: she can have as many as she likes, too)
        if until.is_some_and(|until| Instant::now() >= until) {
            late += 1;
            continue;
        }
        let base = format!("/proc/{pid}");
        let one = Handle::open(pid).and_then(|h| {
            let at = running(&base).ok()??;
            Some((Named { pid, name: name_of(&base).unwrap_or_default(), stranger: None, at }, h))
        });
        match one {
            Some((n, h)) if !h.ended() => {
                see(&n, h);
                look.found.push(n);
            }
            _ => drop(look.gone.insert(pid)),
        }
    }
    look.slipped = look.gone.clone();
    look.trouble = (late > 0).then(|| format!("there was no time left for {late} processes of Sarina's services"));
    look
}

/// The processes of her services, then every other one but this that carries her name. Each is given to `see` as soon as it is
/// found, not after the others: these can be any number.
pub fn look(accounts: &Accounts, see: &mut dyn FnMut(&Named, Handle)) -> Look {
    let mut look = look_at_services(None, see);
    let known: BTreeSet<i32> = look.found.iter().map(|n| n.pid).collect();
    let me = std::process::id() as i32;
    let mut failed = Vec::new();
    let numbers = numbers().unwrap_or_else(|e| {
        failed.push(("/proc".to_string(), e));
        Vec::new()
    });
    if !numbers.contains(&me) && failed.is_empty() {
        failed.push(("/proc".into(), Error::other("it does not show every process")));
    }
    for pid in numbers.into_iter().filter(|pid| *pid != me && !known.contains(pid)) {
        let Some(h) = Handle::open(pid) else { continue };
        match named(pid, accounts) {
            Ok(None) => {}
            Ok(Some(n)) if h.ended() => look.gone.extend(n.stranger.is_none().then_some(pid)),
            Err(_) if h.ended() => {}
            Ok(Some(n)) => {
                see(&n, h);
                look.found.push(n);
            }
            Err(e) if ended(&e) => {}
            Err(e) => failed.push((format!("/proc/{pid}"), e)),
        }
    }
    look.found.sort_by_key(|n: &Named| (n.stranger.is_some(), n.pid));
    look.trouble = failed.first().map(|(what, e)| {
        let more = if failed.len() > 1 { format!(" and {} more", failed.len() - 1) } else { String::new() };
        format!("{what}: {}{more}", crate::goerr::text(e))
    });
    look
}

/// The numbers of all processes. The list is read whole before anything is done with it: /proc gives it in the order of the
/// numbers, and whoever takes his time over it is led on by those that start meanwhile.
pub fn numbers() -> Result<Vec<i32>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc")? {
        out.extend(e?.file_name().to_str().and_then(|n| n.parse::<i32>().ok()));
    }
    Ok(out)
}

/// Whether an error only says that the process has ended meanwhile.
fn ended(e: &Error) -> bool {
    e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// Whether nothing of a process runs any more, by its place in /proc.
pub fn gone(at: &str) -> bool {
    running(at).map_or_else(|e| ended(&e), |at| at.is_none())
}

/// The name of a process's command.
fn name_of(base: &str) -> Result<String> {
    let comm = crate::gotext::lossy(&crate::state::kernel(format!("{base}/comm"))?);
    // (the journal's lines are ours: a name may hold anything)
    Ok(comm.trim().chars().map(|c| if c.is_control() { '?' } else { c }).collect())
}

fn like_her(name: &str) -> bool {
    name == "sarina" || name.starts_with("sarina-")
}

/// The process, if it runs and is named like her. An error only when it may be hers: neither its name nor its program's can be
/// read, and it is not a stranger's.
fn named(pid: i32, accounts: &Accounts) -> Result<Option<Named>> {
    let base = format!("/proc/{pid}");
    let name = name_of(&base);
    let program = |at: &str| match std::fs::read_link(format!("{at}/exe")) {
        Err(e) if ended(&e) => Ok(None), // a kernel's thread has none, nor has a thread that ended
        // (a path of more than 4096 characters cannot be read, by root neither: then there is the other name)
        other => other.map(|p| Some(crate::gotext::lossy(p.as_os_str().as_encoded_bytes()))),
    };
    let hers_by = |exe: &Result<Option<String>>| {
        let exe = exe.as_ref().ok().and_then(|p| p.as_deref()).unwrap_or_default();
        name.as_deref().is_ok_and(like_her) || like_her(&crate::gopath::base(exe.strip_suffix(" (deleted)").unwrap_or(exe)))
    };
    let mut exe = program(&base);
    if !hers_by(&exe) && (matches!(exe, Ok(Some(_))) || exe.is_err() && name.is_ok()) {
        return Ok(None);
    }
    let stranger = || {
        let read = |file: &str| crate::gotext::lossy(&crate::state::kernel(format!("{base}/{file}")).unwrap_or_default());
        // (the first of the four: a program that takes another's rights keeps it)
        let uid = read("status").lines().find_map(|l| l.strip_prefix("Uid:")?.split_whitespace().next()?.parse().ok())?;
        stranger(uid, &read("cgroup"), read("loginuid").trim().parse().ok(), |uid| accounts.ours(uid))
    };
    let at = match running(&base) {
        Ok(Some(at)) => at,
        Ok(None) => return Ok(None),
        Err(e) if ended(&e) || stranger().is_none() => return Err(e),
        Err(_) => base.clone(),
    };
    if matches!(exe, Ok(None)) {
        exe = program(&at);
    }
    if hers_by(&exe) {
        // (whose it is cannot be told: hers, as far as the containment goes)
        return Ok(Some(Named { pid, name: name.unwrap_or_default(), stranger: stranger(), at }));
    }
    match name {
        Err(e) if !matches!(exe, Ok(Some(_))) && stranger().is_none() => Err(e),
        _ => Ok(None),
    }
}

/// Where a process still runs: gone is one of which no thread is left (Go looked at the first alone, which can end while others
/// go on). A thread that was killed and cannot end yet, as a file system does not answer it, runs no more.
fn running(base: &str) -> Result<Option<String>> {
    let gone = |at: &str| -> Result<bool> {
        let stat = crate::state::kernel(format!("{at}/stat"))?;
        let state = stat.iter().rposition(|&b| b == b')').and_then(|i| stat.get(i + 2));
        if matches!(state, Some(b'Z' | b'X')) {
            return Ok(true);
        }
        let status = crate::gotext::lossy(&crate::state::kernel(format!("{at}/status"))?);
        let pending = status.lines().find_map(|l| u64::from_str_radix(l.strip_prefix("SigPnd:")?.trim(), 16).ok());
        Ok(pending.is_some_and(|set| set & 1 << (libc::SIGKILL - 1) != 0))
    };
    if !gone(base)? {
        return Ok(Some(base.into()));
    }
    for t in std::fs::read_dir(format!("{base}/task"))? {
        let at = format!("{base}/task/{}", t?.file_name().to_string_lossy());
        match gone(&at) {
            Ok(false) => return Ok(Some(at)),
            Err(e) if !ended(&e) => return Err(e),
            _ => {}
        }
    }
    Ok(None)
}

/// The account of a process that carries her name but is not hers, by what an account cannot choose: the account itself, one that
/// may use Heimdall as she and the owner do, and its place in the cgroup tree, in a service of hers or in such an account's session
/// (its containers have other ids). Root's are hers unless a stranger logged in and started them: anybody can start a program that
/// becomes root (sudo, which then asks for a password), under any name. Anybody can start programs with her name again and again;
/// that must not make every containment one that did not hold.
fn stranger(uid: u32, cgroup: &str, login: Option<u32>, ours: impl Fn(u32) -> bool) -> Option<u32> {
    let mut place = cgroup.lines().find_map(|l| l.strip_prefix("0::/system.slice/")).unwrap_or_default().split('/');
    if place.find(|p| !p.ends_with(".slice")).is_some_and(|p| p.starts_with("sarina")) {
        return None;
    }
    let session = cgroup.lines().find_map(|l| l.strip_prefix("0::/user.slice/user-")?.split_once(".slice")?.0.parse().ok());
    if uid == 0 {
        // (a job of cron has no session, but whose it is, is known too; u32::MAX: nobody logged in)
        return session.or(login.filter(|&uid| uid != u32::MAX)).filter(|&uid| !ours(uid));
    }
    (!ours(uid) && !session.is_some_and(ours)).then_some(uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_an_account_cannot_choose_says_whose_a_process_is() {
        let ours = |uid| uid == 0 || uid == 1000;
        let is_hers = |uid, cgroup: &str| stranger(uid, &format!("{cgroup}\n"), None, ours).is_none();
        assert!(is_hers(1000, "0::/user.slice/user-1000.slice/session-2.scope") && is_hers(0, ""));
        // her service's account, or whatever runs inside her service
        assert!(is_hers(960, "0::/system.slice/sarina-service.service") && is_hers(960, "0::/system.slice/sarina-service.service/sub"));
        // the owner's container: another id, his session
        assert!(is_hers(100_000, "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope"));
        for cgroup in [
            "0::/user.slice/user-1002.slice/user@1002.service/app.slice/sarina-service.service",
            "0::/user.slice/user-1002.slice/user@1002.service/user.slice/user-1000.slice/x.scope",
            "0::/system.slice/nginx.service/sarina-service.service",
            "0::/system.slice/sshd.service",
            "0::/user.slice/user-.slice",
            "",
        ] {
            assert!(!is_hers(1002, cgroup), "{cgroup}");
        }
        // systemd's own groups on the way (a unit of a template) are no service
        assert!(is_hers(960, "0::/system.slice/system-sarina\\x2dx.slice/sarina-x@1.service"));
        assert!(!is_hers(1002, "0::/system.slice/system-x.slice/x@1.service/sarina.service"));
    }

    /// Finding 10 of the check of HEI-119: sudo, started under her name, is root's as soon as it runs.
    #[test]
    fn roots_program_in_a_strangers_session_is_the_strangers() {
        let ours = |uid| uid == 0 || uid == 1000;
        let of = |cgroup: &str, login| stranger(0, cgroup, login, ours);
        assert_eq!(of("0::/user.slice/user-1002.slice/session-5.scope\n", Some(1002)), Some(1002));
        assert_eq!(of("0::/user.slice/user-1002.slice/user@1002.service/app.slice/x.scope\n", None), Some(1002));
        assert_eq!(of("0::/user.slice/user-1000.slice/session-2.scope\n", Some(1000)), None);
        // a job of cron, a service of the system, and what was started inside her service
        assert_eq!(of("0::/system.slice/cronie.service\n", Some(1002)), Some(1002));
        assert_eq!((of("0::/system.slice/x.service\n", Some(u32::MAX)), of("", None)), (None, None));
        assert_eq!(of("0::/system.slice/sarina-service.service\n", Some(1002)), None);
    }

    /// Her services are found by their folders, wherever systemd put them, and by nothing an account could have made itself.
    #[test]
    fn her_services_are_the_units_named_like_her() {
        let top = std::env::temp_dir().join(format!("heimdall-services-{}", std::process::id()));
        let group = |at: &str, procs: &str| {
            std::fs::create_dir_all(top.join(at)).unwrap();
            std::fs::write(top.join(at).join("cgroup.procs"), procs).unwrap();
            std::fs::write(top.join(at).join("cgroup.kill"), "").unwrap();
        };
        group("sarina-service.service", "12\n0\n");
        group("sarina-service.service/tools", "14\n");
        group("system-sarina\\x2dx.slice/sarina-x@1.service", "15\n");
        group("nginx.service/sarina-y.service", "16\n");
        std::fs::write(top.join("sarina.note"), "17\n").unwrap();
        let services_in = |top: &std::path::Path| services_in(top.to_str().unwrap(), &|_| Ok(()));
        let found = services_in(&top).unwrap();
        let of: Vec<(&str, Vec<i32>)> = found.iter().map(|s| (s.name.as_str(), s.numbers())).collect();
        assert_eq!(of, [("sarina-service.service", vec![12, 14]), ("sarina-x@1.service", vec![15])]);
        assert_eq!((found[0].kill(), found[1].kill()), (Ok(2), Ok(1)));
        assert_eq!(std::fs::read(top.join("sarina-service.service/cgroup.kill")).unwrap(), b"1");
        assert_eq!(std::fs::read(top.join("nginx.service/sarina-y.service/cgroup.kill")).unwrap(), b"");
        // (an old kernel has no such file)
        std::fs::remove_file(top.join("system-sarina\\x2dx.slice/sarina-x@1.service/cgroup.kill")).unwrap();
        assert!(found[1].kill().is_err_and(|e| e.ends_with("/cgroup.kill: no such file or directory")));
        // she can have more processes than there is time for: she runs on for none of them
        let here = Service { name: String::new(), dir: top.join("crowd").to_str().unwrap().into() };
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        group("crowd", &format!("{}\n", child.id()));
        let look = |until| look_into(here.numbers().into_iter(), until, &mut |_, _| {});
        assert_eq!((look(None).found.len(), look(None).trouble), (1, None));
        let late = look(Some(Instant::now()));
        assert!(late.found.is_empty() && late.trouble.is_some_and(|t| t == "there was no time left for 1 processes of Sarina's services"));
        child.kill().unwrap();
        child.wait().unwrap();
        // what one is inside of is not killed whole
        group("sarina-service.service", &std::process::id().to_string());
        assert_eq!(found[0].kill(), Err("this containment was started inside of it".into()));
        std::fs::remove_dir_all(&top).unwrap();
        assert!(services_in(&top).is_err_and(|e| e.ends_with("no such file or directory")));
    }

    /// Finding 1 of the last check of HEI-119: systemd's word that a unit of hers runs is no proof, a start in one of her services is.
    #[test]
    fn a_start_in_one_of_her_services_is_seen() {
        let top = std::env::temp_dir().join(format!("heimdall-starts-{}", std::process::id()));
        let says = |group: &str, file: &str, text: &str| std::fs::write(top.join(group).join(file), text).unwrap();
        let group = |at: &str, procs: &str| {
            std::fs::create_dir_all(top.join(at)).unwrap();
            says(at, "cgroup.procs", procs);
            says(at, "cgroup.events", "populated 0\n");
        };
        let watched = |limit: u64| started_in(top.to_str().unwrap(), Duration::from_millis(limit));
        // `change` happens again and again while her services are watched
        let seen = |limit, change: &dyn Fn()| {
            std::thread::scope(|s| {
                let watched = s.spawn(move || watched(limit));
                while !watched.is_finished() {
                    change();
                    std::thread::sleep(Duration::from_millis(5));
                }
                watched.join().unwrap()
            })
        };
        let comes_and_goes = |at: &str, whole: &str| {
            if top.join(whole).exists() {
                std::fs::remove_dir_all(top.join(whole)).unwrap();
            } else {
                group(at, "");
            }
        };
        let hers = |name: &str| Ok(Some(name.to_string()));
        group("sarina-a.service", "");
        // (one that was killed and cannot end yet)
        group("sarina-b.service", "999999999\n");
        assert_eq!(seen(300, &|| comes_and_goes("nginx.service", "nginx.service")), Ok(None));
        assert_eq!(seen(300, &|| says("sarina-b.service", "cgroup.events", "populated 1\n")), Ok(None));
        // it runs no more when it is looked at, but it was started
        assert_eq!(seen(60_000, &|| says("sarina-a.service", "cgroup.events", "populated 0\n")), hers("sarina-a.service"));
        assert_eq!(seen(60_000, &|| comes_and_goes("sarina-c.service", "sarina-c.service")), hers("sarina-c.service"));
        let of_a_template = "system-sarina\\x2dd.slice";
        assert_eq!(
            seen(60_000, &|| comes_and_goes(&format!("{of_a_template}/sarina-d@1.service"), of_a_template)),
            hers("sarina-d@1.service")
        );
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let beside_it = || {
            says("sarina-b.service", "cgroup.procs", &format!("999999999\n{}\n", child.id()));
            says("sarina-b.service", "cgroup.events", "populated 1\n");
        };
        assert_eq!(seen(60_000, &beside_it), hers("sarina-b.service"));
        beside_it();
        assert_eq!(watched(60_000), hers("sarina-b.service"), "it runs already");
        child.kill().unwrap();
        child.wait().unwrap();
        std::fs::remove_dir_all(&top).unwrap();
        assert!(watched(60_000).is_err_and(|e| e.ends_with("no such file or directory")));
    }

    #[test]
    fn a_path_is_whose_home_it_is_in() {
        let mut access = Access::new(vec!["one".into()], vec![]);
        access.passwd = format!("{}/heimdall-hers-{}", std::env::temp_dir().display(), std::process::id());
        let passwd =
            "root:x:0:0::/root:\none:x:70001:1::/home/one:\nservice:x:960:1::/:\nin:x:70003:1::/home/one/in/:\ntwo:x:70002:1::/home/two:\n";
        std::fs::write(&access.passwd, passwd).unwrap();
        let a = Accounts { access, homes: homes(passwd) };
        for (path, whose) in [
            ("/home/one/.sarina/x", Whose::Account(70001)),
            ("/home/one/in/x", Whose::Stranger),
            ("/home/two/x", Whose::Stranger),
            ("/home/onelike/x", Whose::Stranger),
            ("/root/x", Whose::Account(0)),
            ("/etc/x", Whose::Hers),
        ] {
            assert_eq!(a.whose_path(path), whose, "{path}");
        }
        assert_eq!((a.whose(960), a.whose(70002)), (Whose::Account(960), Whose::Stranger));
        std::fs::remove_file(&a.access.passwd).unwrap();
    }

    /// Finding 13: a number is another process's as soon as this one has ended. What is held is never another.
    #[test]
    fn who_is_held_is_never_another() {
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let held = Handle::open(child.id() as i32).unwrap();
        assert!(!held.ended());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(held.ended() && !held.kill() && Handle::open(child.id() as i32).is_none());
    }

    /// A process of which the first thread has ended runs on (its /proc entry says Z).
    #[test]
    fn a_process_runs_as_long_as_one_thread_does() {
        let _alone = crate::cli::apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        assert_eq!(running(&format!("/proc/{}", std::process::id())).unwrap(), Some(format!("/proc/{}", std::process::id())));
        // SAFETY: the child calls only what may be called after a fork: its first thread ends, or all of it does
        let start = |threads: bool| unsafe {
            extern "C" fn second(_: *mut libc::c_void) -> *mut libc::c_void {
                unsafe { libc::sleep(60) };
                std::ptr::null_mut()
            }
            let pid = libc::fork();
            if pid == 0 {
                if threads {
                    let mut t = std::mem::zeroed();
                    libc::pthread_create(&mut t, std::ptr::null(), second, std::ptr::null_mut());
                    libc::syscall(libc::SYS_exit, 0);
                }
                libc::_exit(0);
            }
            pid
        };
        for threads in [true, false] {
            let pid = start(threads);
            let base = format!("/proc/{pid}");
            while !std::fs::read_to_string(format!("{base}/stat")).unwrap().contains(") Z ") {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let at = running(&base).unwrap();
            assert_eq!(at.is_some(), threads, "{at:?}");
            assert!(at.is_none_or(|at| at.starts_with(&format!("{base}/task/")) && !at.ends_with(&format!("/{pid}"))));
            // SAFETY: the child this test started
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
            assert!(running(&base).is_err_and(|e| ended(&e)));
        }
    }
}
