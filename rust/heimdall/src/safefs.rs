//! How Heimdall, running as root, touches files in places other users can write (Go: internal/safefs): never through a link,
//! and a user's files only as that user (heimdalld started again as them, the hidden `__write-as-owner` command). Trust's
//! restore and immunity's hold and release go through it. The error texts are Go's.
//!
//! And how it reads there (HEI-130): only what is a plain file, without waiting for anybody, and never more than a limit.
//! Whoever may write in a folder can lay a named pipe in the place of a file, and the open of one waits until somebody writes
//! into it. clippy.toml refuses the other ways to open a file that Rust code takes; each exception says why it is one.
//!
//! One difference from Go, on purpose: the child started as the file's owner has no supplementary groups (Rust's
//! `Command::uid` drops root's), where Go's `NoSetGroups` let it keep root's. The file written is the same (its owner and
//! group come from the user and group given); the child only has fewer rights while it writes.

use crate::goerr;
use rustix::fs::{AtFlags, Mode, OFlags, ResolveFlags, StatxFlags, CWD};
use std::ffi::{OsStr, OsString};
use std::fs::File as StdFile;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::{Duration, Instant};

/// The hidden command that does a write already running as the file's owner (`write_as`).
pub const CHILD_COMMAND: &str = "__write-as-owner";

fn dir_of(p: &str) -> String {
    crate::gopath::dir(p)
}

/// Opens `path` refusing a link anywhere on it (openat2 with RESOLVE_NO_SYMLINKS and RESOLVE_NO_MAGICLINKS). On a kernel
/// without openat2 it falls back to O_NOFOLLOW on the last part and a check of every folder on the way. It waits for nobody.
#[expect(clippy::disallowed_methods, reason = "one of the doors: with O_NONBLOCK, or O_PATH, which opens nothing")]
pub fn open_no_links(path: &str, flags: OFlags, mode: u32) -> Result<StdFile, String> {
    let flags = if flags.contains(OFlags::PATH) { flags } else { flags | OFlags::NONBLOCK };
    let how = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    match rustix::fs::openat2(CWD, path, flags | OFlags::CLOEXEC, Mode::from_raw_mode(mode & 0o777), how) {
        Ok(fd) => Ok(StdFile::from(fd)),
        Err(e) if e == rustix::io::Errno::NOSYS => {
            no_links_above(&dir_of(path))?;
            rustix::fs::openat(CWD, path, flags | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::from_raw_mode(mode & 0o777))
                .map(StdFile::from)
                .map_err(|e| goerr::path("open", path, &e.into()))
        }
        Err(e) => Err(goerr::path("open", path, &e.into())),
    }
}

/// Opens a plain file somebody with fewer rights left for root: the last part no link, nothing that waits (a FIFO).
#[expect(clippy::disallowed_methods, reason = "one of the doors: with O_NONBLOCK")]
pub fn open_plain(path: impl AsRef<std::path::Path>) -> std::io::Result<StdFile> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = StdFile::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)?;
    let m = f.metadata()?;
    if !m.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    not_in_proc(path.as_ref(), &f, m.len())?;
    Ok(f)
}

/// Refuses what a link that somebody laid leads to in /proc: a process's command line is a plain file there too (of size 0), and
/// is read from the memory of the process, which can keep it to itself for ever.
fn not_in_proc(path: &std::path::Path, f: &StdFile, size: u64) -> std::io::Result<()> {
    if size == 0 && !path.starts_with("/proc") && rustix::fs::fstatfs(f)?.f_type == rustix::fs::PROC_SUPER_MAGIC {
        return Err(std::io::Error::other("it lies in /proc"));
    }
    Ok(())
}

/// Opens a regular file, wherever a link leads, and its size. What it is gets known before it is opened to be read: opening a
/// device or a FIFO can do something, or wait.
#[expect(clippy::disallowed_methods, reason = "one of the doors: O_PATH opens nothing")]
pub fn open_file(path: impl AsRef<std::path::Path>) -> std::io::Result<(StdFile, u64)> {
    let f = StdFile::from(rustix::fs::open(path.as_ref(), OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?);
    let m = f.metadata()?;
    if !m.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    not_in_proc(path.as_ref(), &f, m.len())?;
    Ok((reopen(&f)?, m.len()))
}

/// Opens a plain file that was seen in the open folder `dir` (`name`: its path from there), and its size: by no link on the way,
/// as whoever may write there can have laid one since.
#[expect(clippy::disallowed_methods, reason = "one of the doors: with O_NONBLOCK")]
pub fn open_in(dir: &StdFile, name: &std::path::Path) -> std::io::Result<(StdFile, u64)> {
    let how = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let f = StdFile::from(rustix::fs::openat2(dir, name, flags, Mode::empty(), how)?);
    let m = f.metadata()?;
    if !m.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok((f, m.len()))
}

/// The plain file `f` (opened with O_PATH), to be read. (Its owner may hold a lease on it, which another open waits for.)
#[expect(clippy::disallowed_methods, reason = "one of the doors: with O_NONBLOCK")]
pub fn reopen(f: &StdFile) -> std::io::Result<StdFile> {
    use std::os::unix::fs::OpenOptionsExt;
    let at = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(f));
    StdFile::options().read(true).custom_flags(libc::O_NONBLOCK).open(at)
}

/// Makes a new file. What lies at the path already, a pipe or a link too, is an error and stays as it is.
#[expect(clippy::disallowed_methods, reason = "one of the doors: O_EXCL opens nothing that was there")]
pub fn new_file(path: impl AsRef<std::path::Path>, mode: u32) -> std::io::Result<StdFile> {
    use std::os::unix::fs::OpenOptionsExt;
    StdFile::options().write(true).create_new(true).mode(mode).open(path)
}

/// Opens a folder, the last part of its path no link: O_DIRECTORY refuses all else before it is opened.
#[expect(clippy::disallowed_methods, reason = "one of the doors: O_DIRECTORY never waits")]
pub fn open_folder(path: impl AsRef<std::path::Path>) -> std::io::Result<StdFile> {
    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::open(path.as_ref(), how, Mode::empty())?.into())
}

/// A plain file as a whole, wherever a link leads; one that holds more than `most`, or grows to it, is an error that says so.
pub fn read_file(path: impl AsRef<std::path::Path>, most: u64) -> std::io::Result<Vec<u8>> {
    read_open(open_file(path)?, most)
}

/// The same of a file that is open already (with its size).
pub fn read_open((f, size): (StdFile, u64), most: u64) -> std::io::Result<Vec<u8>> {
    let mut b = Vec::new();
    if size <= most {
        f.take(most + 1).read_to_end(&mut b)?;
    }
    if size > most || b.len() as u64 > most {
        return Err(larger_than(most));
    }
    Ok(b)
}

/// The most of a file that its hash is made of: a larger one is not read, however long somebody would like that to take.
pub const MAX_HASHED: u64 = 1 << 30;

/// The SHA-256 of a file (hex); None when it is larger than `most` (by now: an account can make it grow).
pub fn hash(f: StdFile, most: u64) -> std::io::Result<Option<String>> {
    use sha2::Digest;
    let (mut sum, mut f, mut b, mut size) = (sha2::Sha256::new(), f.take(most + 1), vec![0; 64 << 10], 0);
    loop {
        match f.read(&mut b) {
            Ok(0) => return Ok((size <= most).then(|| crate::state::hex(&sum.finalize()))),
            Ok(n) => {
                sum.update(&b[..n]);
                size += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// What is said of a file of which more than `most` would have to be read.
pub fn larger_than(most: u64) -> std::io::Error {
    let (n, unit) = if most >= 1 << 30 { (most >> 30, "GiB") } else { (most >> 20, "MiB") };
    std::io::Error::other(format!("larger than {n} {unit}"))
}

/// What lies at a path.
#[derive(Debug)]
pub enum Lies {
    /// Nothing, not even a link.
    Nothing,
    /// A plain file, there or where a link leads.
    File(std::fs::Metadata),
    /// Something else, in plain words: "a named pipe", "a link to /x, where nothing is".
    Thing(String),
    /// Nobody can say: a folder on the way may not be entered, a drive does not answer.
    Hidden(std::io::Error),
}

/// Looks at what lies at a path, without opening it.
pub fn lies_at(path: impl AsRef<std::path::Path>) -> Lies {
    let path = path.as_ref();
    let nothing = |e: &std::io::Error| matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR));
    let what = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => return Lies::File(m),
        Ok(m) => what_it_is(m.file_type()).into(),
        Err(e) => match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_symlink() => match e.raw_os_error() {
                Some(libc::ELOOP) => return Lies::Thing("a link that leads in a circle".into()),
                _ if nothing(&e) => "where nothing is".into(),
                _ => format!("which cannot be looked at ({})", goerr::text(&e)),
            },
            Err(_) if nothing(&e) => return Lies::Nothing,
            _ => return Lies::Hidden(e),
        },
    };
    Lies::Thing(match link_at(path) {
        Some(to) => format!("a link to {to}, {what}"),
        None => what,
    })
}

/// The words for a folder; for a link to one they are the last.
pub const A_FOLDER: &str = "a folder";

fn what_it_is(t: std::fs::FileType) -> &'static str {
    use std::os::unix::fs::FileTypeExt;
    match t {
        t if t.is_dir() => A_FOLDER,
        t if t.is_fifo() => "a named pipe",
        t if t.is_socket() => "a socket",
        _ => "a device",
    }
}

/// Where the link at `path` leads, for a line of text: what does not print escaped, and cut where somebody made it long.
pub fn link_at(path: impl AsRef<std::path::Path>) -> Option<String> {
    let to = std::fs::read_link(path).ok()?;
    let mut to = crate::gotext::escaped(&crate::gotext::lossy(to.as_os_str().as_encoded_bytes()));
    if let Some((cut, _)) = to.char_indices().nth(200) {
        to.truncate(cut);
        to.push_str("...");
    }
    Some(to)
}

/// What `walk` comes across.
#[derive(Debug)]
pub enum Found<'a> {
    /// A folder it is about to go into.
    Folder,
    File,
    /// A link: where it leads is not looked at.
    Link,
    /// A named pipe, a socket or a device.
    Other,
    /// A folder it cannot list to the end, and why.
    Unread(&'a std::io::Error),
}

/// The most names of one folder that `walk` keeps in memory, to sort them.
const MAX_NAMES: usize = 100_000;

/// Goes through a folder in the order of Go's filepath.WalkDir (the names in each folder sorted) and tells `f` what is there,
/// until that says false. The folders it is in are a list, not calls: an account can nest more of them than a stack holds.
pub fn walk(top: &[u8], f: &mut dyn FnMut(&[u8], Found) -> bool) {
    let mut at = top.to_vec();
    if !f(&at, Found::Folder) {
        return;
    }
    // the folders it is in: how long the path of each is, what is still to be seen in it, and what went wrong in it
    let (names, trouble) = names_in(&at);
    let mut within = vec![(at.len(), names, trouble)];
    while let Some((len, names, trouble)) = within.last_mut() {
        at.truncate(*len);
        let Some((name, kind)) = names.next() else {
            if trouble.take().is_some_and(|e| !f(&at, Found::Unread(&e))) {
                return;
            }
            within.pop();
            continue;
        };
        if !at.ends_with(b"/") {
            at.push(b'/');
        }
        at.extend_from_slice(&name);
        let found = match kind {
            t if t.is_dir() => Found::Folder,
            t if t.is_file() => Found::File,
            t if t.is_symlink() => Found::Link,
            _ => Found::Other,
        };
        let folder = matches!(found, Found::Folder);
        if !f(&at, found) {
            return;
        }
        if folder {
            let (names, trouble) = names_in(&at);
            within.push((at.len(), names, trouble));
        }
    }
}

type Names = std::vec::IntoIter<(Vec<u8>, std::fs::FileType)>;

/// What is in a folder, sorted by name, and why that is not everything.
fn names_in(dir: &[u8]) -> (Names, Option<std::io::Error>) {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let (mut names, mut trouble) = (Vec::new(), None);
    match std::fs::read_dir(OsStr::from_bytes(dir)) {
        // (gone since it was seen)
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => trouble = Some(e),
        Ok(rd) => {
            for e in rd {
                if names.len() == MAX_NAMES {
                    trouble = Some(std::io::Error::other(format!("more than {MAX_NAMES} names are in it")));
                    break;
                }
                match e.and_then(|e| Ok((e.file_name().into_vec(), e.file_type()?))) {
                    Ok(x) => names.push(x),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => trouble = Some(e),
                }
            }
        }
    }
    names.sort_by(|a: &(Vec<u8>, _), b| a.0.cmp(&b.0));
    (names.into_iter(), trouble)
}

/// Which file something is: its file system and inode as stat gives them (/proc/PID/maps has other numbers on btrfs and
/// overlays), asked without waiting for the file system's own word (a user's need never answer).
fn which(at: impl std::os::fd::AsFd, name: &std::ffi::OsStr, flags: AtFlags) -> rustix::io::Result<(u32, u32, u64)> {
    let s = rustix::fs::statx(at, name, flags | AtFlags::STATX_DONT_SYNC, StatxFlags::INO)?;
    Ok((s.stx_dev_major, s.stx_dev_minor, s.stx_ino))
}

/// Which file an open one is, and its size, as far as the kernel knows them already.
pub fn known(f: &StdFile) -> std::io::Result<((u32, u32, u64), u64)> {
    let s = rustix::fs::statx(f, "", AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC, StatxFlags::INO | StatxFlags::SIZE)?;
    Ok(((s.stx_dev_major, s.stx_dev_minor, s.stx_ino), s.stx_size))
}

/// The open file `f` where it lies in this computer's view: its folder, opened, and its name there.
pub struct Place {
    folder: StdFile,
    name: OsString,
    of: (u32, u32, u64),
}

/// Whether the open file `f` is what lies at `path`; else why not. A path an ordinary account had a hand in (its process may
/// see other folders there, and it can swap a folder or a link at any time) says nothing by itself: the folder is opened
/// without following a link on the way, and the name in it must be the very file.
pub fn place(path: &str, f: &StdFile) -> Result<Place, String> {
    let of = which(f, OsStr::new(""), AtFlags::EMPTY_PATH).map_err(|e| goerr::path("stat", path, &e.into()))?;
    let folder = open_no_links(&dir_of(path), OFlags::PATH | OFlags::DIRECTORY, 0)?;
    let place = Place { folder, name: OsString::from(crate::gopath::base(path)), of };
    match place.is_there() {
        Ok(true) => Ok(place),
        Ok(false) => Err("another file is at that path".into()),
        Err(e) => Err(goerr::path("lstat", path, &e.into())),
    }
}

impl Place {
    fn is_there(&self) -> rustix::io::Result<bool> {
        Ok(which(&self.folder, &self.name, AtFlags::SYMLINK_NOFOLLOW)? == self.of)
    }

    /// Removes the file from its folder, if it is still the one there.
    pub fn remove(&self) -> std::io::Result<()> {
        if !self.is_there()? {
            return Err(std::io::Error::other("another file is there now"));
        }
        Ok(rustix::fs::unlinkat(&self.folder, &self.name, AtFlags::empty())?)
    }
}

/// Takes the lock of `f` (flock), tried for `limit`: whoever holds it and hangs does not hold this up for ever.
pub fn lock_within(f: &StdFile, limit: Duration) -> std::io::Result<()> {
    let until = Instant::now() + limit;
    loop {
        match rustix::fs::flock(f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Err(rustix::io::Errno::WOULDBLOCK) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(std::io::Error::other(format!("another program has held its lock for {} seconds", limit.as_secs())))
            }
            Err(rustix::io::Errno::INTR) => {}
            other => return Ok(other?),
        }
    }
}

/// Refuses a folder path that includes a link.
pub fn no_links_above(dir: &str) -> Result<(), String> {
    let mut d = crate::gopath::clean(dir);
    loop {
        match std::fs::symlink_metadata(&d) {
            Ok(m) if m.file_type().is_symlink() => return Err(format!("{d} is a link: not going through it")),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(goerr::path("lstat", &d, &e)),
        }
        if d == "/" || d == "." {
            return Ok(());
        }
        d = dir_of(&d);
    }
}

/// The owner of the closest folder above `path` that exists, looked at without following links; a link anywhere on the
/// way is refused.
pub fn owner_of(path: &str) -> Result<(u32, u32), String> {
    let mut dir = dir_of(&crate::gopath::clean(path));
    loop {
        match std::fs::symlink_metadata(&dir) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Err(format!("{dir} is a link: not going through it"));
                }
                if !m.is_dir() {
                    return Err(format!("{dir} is not a folder"));
                }
                no_links_above(&dir)?;
                return Ok((m.uid(), m.gid()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(goerr::path("lstat", &dir, &e)),
        }
        let parent = dir_of(&dir);
        if parent == dir {
            return Err(format!("no existing folder above {path}"));
        }
        dir = parent;
    }
}

/// Why root may not write into `dir`: every existing folder from / down to it must be root's, not a link, and writable by
/// nobody else, or a user could swap something in on the way.
pub fn root_only(dir: &str) -> Result<(), String> {
    let mut d = crate::gopath::clean(dir);
    loop {
        match std::fs::symlink_metadata(&d) {
            Ok(m) => {
                if !m.is_dir() || m.file_type().is_symlink() || m.uid() != 0 || m.permissions().mode() & 0o022 != 0 {
                    return Err(format!("{d} is not a root-only folder: not writing there as root"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(goerr::path("lstat", &d, &e)),
        }
        if d == "/" {
            return Ok(());
        }
        d = dir_of(&d);
    }
}

/// What to write: the bytes, the mode, an optional modification time, and whether an existing file may be replaced.
#[derive(Clone, Debug, Default)]
pub struct File {
    pub data: Vec<u8>,
    pub mode: u32,
    /// Nanoseconds since the Unix epoch; None: now.
    pub mtime: Option<i64>,
    /// Never replace a file (or link) already there.
    pub exclusive: bool,
}

/// Writes `path` as uid/gid: this program started again with that user and group (the kernel drops root before it runs). It ends
/// with this one, and is told how much to write: of what somebody was stopped at handing it, it makes no file (HEI-131).
pub fn write_as(path: &str, f: &File, uid: u32, gid: u32) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| goerr::text(&e))?;
    let mt = f.mtime.unwrap_or(0);
    let parent = std::process::id();
    let mut cmd = std::process::Command::new(&exe);
    cmd.args([CHILD_COMMAND, path, &format!("{:o}", f.mode & 0o777), &mt.to_string(), &f.exclusive.to_string(), &f.data.len().to_string()])
        .uid(uid)
        .gid(gid)
        .env_clear()
        .env("PATH", "/usr/bin")
        .current_dir("/")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let with_its_parent = move || {
        // (after the change of the user, which would take it back)
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
        if std::os::unix::process::parent_id() != parent {
            return Err(rustix::io::Errno::SRCH.into());
        }
        Ok(())
    };
    // SAFETY: two system calls between fork and exec, and nothing that takes memory or a lock.
    unsafe { cmd.pre_exec(with_its_parent) };
    // Go: "writing PATH as uid N: fork/exec EXE: ERR " (the output, empty here, after the space)
    let mut child = cmd.spawn().map_err(|e| format!("writing {path} as uid {uid}: fork/exec {}: {} ", exe.display(), goerr::text(&e)))?;
    let stdin = child.stdin.take();
    let out = std::thread::scope(|s| {
        s.spawn(move || stdin.map(|mut stdin| stdin.write_all(&f.data)));
        child.wait_with_output()
    });
    let out = out.map_err(|e| goerr::text(&e))?;
    if !out.status.success() {
        // Go's CombinedOutput: both streams, in the order written; the child writes only to standard error
        let mut both = out.stdout.clone();
        both.extend_from_slice(&out.stderr);
        let status = match out.status.code() {
            Some(c) => format!("exit status {c}"),
            None => {
                use std::os::unix::process::ExitStatusExt;
                format!("signal: {}", signal_name(out.status.signal().unwrap_or(0)))
            }
        };
        return Err(format!("writing {path} as uid {uid}: {status} {}", crate::gotext::trim_space(&crate::gotext::lossy(&both))));
    }
    Ok(())
}

/// Go's names for the signals a child may die of (`syscall.Signal.String`).
fn signal_name(s: i32) -> String {
    match s {
        1 => "hangup".into(),
        2 => "interrupt".into(),
        6 => "aborted".into(),
        9 => "killed".into(),
        11 => "segmentation fault".into(),
        13 => "broken pipe".into(),
        15 => "terminated".into(),
        n => format!("signal {n}"),
    }
}

/// The child's side of `write_as` (args: path, octal mode, mtime in ns or 0, exclusive, how many bytes): it runs as the owner already.
pub fn child(args: &[String]) -> Result<(), String> {
    if args.len() != 5 {
        return Err(format!("usage: {CHILD_COMMAND} PATH MODE MTIME EXCLUSIVE SIZE"));
    }
    let mode = u32::from_str_radix(&args[1], 8).ok().filter(|_| !args[1].is_empty() && !args[1].starts_with(['+', '-']));
    let mt = crate::gotext::atoi(&args[2]);
    let excl = crate::cli::goflag::parse_bool(&args[3]);
    let (Some(mode), Some(mt), Some(excl), Some(size)) = (mode, mt, excl, crate::gotext::atoi(&args[4])) else {
        return Err("bad arguments".into());
    };
    let data = all_of(std::io::stdin().lock(), size)?;
    let me = (rustix::process::geteuid().as_raw(), rustix::process::getegid().as_raw());
    write(&args[0], &File { data, mode, mtime: (mt != 0).then_some(mt), exclusive: excl }, me)
}

/// The `size` bytes that `from` has, however many they are, and not one more or less.
fn all_of(from: impl Read, size: i64) -> Result<Vec<u8>, String> {
    let size = size.max(0) as u64;
    // (room for them at once, and for what tells that no more come: a list that grows takes up to twice as much)
    let mut data = Vec::with_capacity((size.min(MAX_HASHED) + 1) as usize);
    from.take(size + 1).read_to_end(&mut data).map_err(|e| goerr::path("read", "/dev/stdin", &e))?;
    if data.len() as u64 != size {
        return Err(format!("{} of {size} bytes came: nothing is written", data.len()));
    }
    Ok(data)
}

/// Puts `f` at `path` as a file of `owner`'s (uid and gid; whoever is not root names itself): folders made as needed, never through
/// a link. The file gets its name when it is whole, with all that belongs to it: who is stopped before that leaves nothing at `path`.
/// And when this comes back it is on the disk under that name: whoever has another copy may let go of it.
pub fn write(path: &str, f: &File, owner: (u32, u32)) -> Result<(), String> {
    let dir = dir_of(path);
    let mut above = dir.clone();
    while std::fs::symlink_metadata(&above).is_err() && above != "/" && above != "." {
        above = dir_of(&above);
    }
    crate::gopath::mkdir_all(&dir, 0o755)?;
    no_links_above(&dir)?;
    if f.exclusive { write_new(path, f, owner) } else { write_over(path, f, owner) }?;
    // (each new folder is a name in the one above it)
    let mut at = dir;
    keep_names(&at)?;
    while at != above {
        at = dir_of(&at);
        keep_names(&at)?;
    }
    Ok(())
}

/// Waits until what is in an open file, or which names are in a folder, is on the disk.
fn keep(f: &StdFile, path: &str) -> Result<(), String> {
    match f.sync_all() {
        // (a file system that knows no such thing)
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP | libc::EROFS)) => Ok(()),
        other => other.map_err(|e| goerr::path("fsync", path, &e)),
    }
}

/// `keep` for the names in a folder. Its own account may be one that must not list it: then they get there when the kernel writes.
fn keep_names(dir: &str) -> Result<(), String> {
    open_no_links(dir, OFlags::RDONLY | OFlags::DIRECTORY, 0).map_or(Ok(()), |f| keep(&f, dir))
}

/// The same for a file that lies there already: whoever wrote it may have been stopped before he saw to that.
pub fn keep_there(path: &str) -> Result<(), String> {
    keep(&open_no_links(path, OFlags::RDONLY, 0)?, path)?;
    keep_names(&dir_of(path))
}

fn write_over(path: &str, f: &File, owner: (u32, u32)) -> Result<(), String> {
    let target = format!("{path}.heimdall-tmp");
    let _ = std::fs::remove_file(&target);
    let out = open_no_links(&target, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, f.mode)?;
    fill(&out, &target, f, owner)
        .and_then(|()| keep(&out, &target))
        .and_then(|()| std::fs::rename(&target, path).map_err(|e| goerr::link("rename", &target, path, &e)))
        .inspect_err(|_| drop(std::fs::remove_file(&target)))
}

/// `write` where nothing is replaced: the file is made without a name in its folder, and what has the name by then keeps it.
#[expect(clippy::disallowed_methods, reason = "one of the doors: O_TMPFILE opens nothing that was there")]
fn write_new(path: &str, f: &File, owner: (u32, u32)) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let taken = || Err(goerr::path("open", path, &rustix::io::Errno::EXIST.into()));
    let folder = open_no_links(&dir_of(path), OFlags::PATH | OFlags::DIRECTORY, 0)?;
    let name = crate::gopath::base(path);
    if rustix::fs::statat(&folder, &name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
        return taken();
    }
    if let Ok(new) = rustix::fs::openat(&folder, ".", OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC, Mode::RUSR | Mode::WUSR) {
        let new = StdFile::from(new);
        fill(&new, path, f, owner)?;
        // (before it has the name, so that a power cut leaves no empty file there; and after, as btrfs keeps no file without one)
        keep(&new, path)?;
        let at = format!("/proc/self/fd/{}", new.as_raw_fd());
        match rustix::fs::linkat(CWD, at, &folder, &name, AtFlags::SYMLINK_FOLLOW) {
            Ok(()) => return keep(&new, path).inspect_err(|_| drop(std::fs::remove_file(path))),
            Err(rustix::io::Errno::EXIST) => return taken(),
            Err(_) => {}
        }
    }
    // a file system that knows no file without a name (exFAT, NFS): straight into the new one
    let out = open_no_links(path, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, f.mode)?;
    fill(&out, path, f, owner).and_then(|()| keep(&out, path)).inspect_err(|_| drop(std::fs::remove_file(path)))
}

/// What `f` holds into the new file `out`, and its owner, mode and time.
fn fill(mut out: &StdFile, path: &str, f: &File, owner: (u32, u32)) -> Result<(), String> {
    out.write_all(&f.data).map_err(|e| goerr::path("write", path, &e))?;
    let m = out.metadata().map_err(|e| goerr::path("stat", path, &e))?;
    if (m.uid(), m.gid()) != owner {
        // (a folder can give what is made in it a group of its own)
        std::os::unix::fs::fchown(out, Some(owner.0), Some(owner.1)).map_err(|e| goerr::path("chown", path, &e))?;
    }
    out.set_permissions(std::fs::Permissions::from_mode(f.mode & 0o777)).map_err(|e| goerr::path("chmod", path, &e))?;
    let Some(mt) = f.mtime else { return Ok(()) };
    let t = std::time::UNIX_EPOCH.checked_add(Duration::from_nanos(mt.max(0) as u64)).unwrap_or(std::time::UNIX_EPOCH);
    let times = std::fs::FileTimes::new().set_accessed(t).set_modified(t);
    out.set_times(times).map_err(|e| goerr::path("chtimes", path, &e))
}

/// What is said when a file is not put back as its folder is not there.
pub const MOUNTED: &str = "is the disk or the home it belongs to mounted?";

/// Why a file of an account's does not go back to `path` now, if so: where the folder is root's alone, root would make a home that is
/// gone or fill the place of a disk, and whatever is mounted there later hides the file.
pub fn folder_is_there(path: &str, uid: u32) -> Result<(), String> {
    let dir = dir_of(path);
    if uid == 0 || root_only(&dir).is_err() {
        return Ok(());
    }
    match std::fs::read_dir(&dir).map(|mut names| names.next().is_some()) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("{dir} is empty: {MOUNTED}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!("{dir} is not there: {MOUNTED}")),
        Err(e) => Err(goerr::path("open", &dir, &e)),
    }
}

/// Writes `path` as uid/gid: as that account, or as root where nobody else can write; a file of root's nowhere else.
pub fn put_as(path: &str, f: &File, uid: u32, gid: u32) -> Result<(), String> {
    match root_only(&dir_of(path)) {
        Err(why) if uid == 0 => Err(why),
        Err(_) => write_as(path, f, uid, gid),
        Ok(()) => write(path, f, (uid, gid)),
    }
}

/// The modification time of a file in nanoseconds, as Go's `fi.ModTime().UnixNano()`.
pub fn mtime_nanos(m: &std::fs::Metadata) -> i64 {
    m.mtime() * 1_000_000_000 + m.mtime_nsec()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("heimdall-safefs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }

    #[test]
    fn writes_never_through_a_link() {
        let d = tmp("links");
        std::fs::create_dir(format!("{d}/real")).unwrap();
        std::os::unix::fs::symlink(format!("{d}/real"), format!("{d}/link")).unwrap();
        let me = std::fs::metadata(&d).map(|m| (m.uid(), m.gid())).unwrap();
        let f = File { data: b"hi".to_vec(), mode: 0o640, mtime: Some(1_700_000_000_123_456_789), exclusive: false };
        assert_eq!(write(&format!("{d}/link/x"), &f, me), Err(format!("{d}/link is a link: not going through it")));
        write(&format!("{d}/real/sub/x"), &f, me).unwrap();
        let m = std::fs::metadata(format!("{d}/real/sub/x")).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o640);
        assert_eq!(mtime_nanos(&m), 1_700_000_000_123_456_789);
        // exclusive: never replaces
        let ex = File { exclusive: true, ..f.clone() };
        assert!(write(&format!("{d}/real/sub/x"), &ex, me).unwrap_err().starts_with(&format!("open {d}/real/sub/x: file exists")));
        std::os::unix::fs::symlink("/etc/passwd", format!("{d}/real/l")).unwrap();
        assert!(write(&format!("{d}/real/l"), &ex, me).is_err());
        assert_eq!(std::fs::read(format!("{d}/real/sub/x")).unwrap(), b"hi");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn owners_and_root_only_folders() {
        let d = tmp("owner");
        let me = std::fs::metadata(&d).unwrap();
        assert_eq!(owner_of(&format!("{d}/a/b/c")), Ok((me.uid(), me.gid())));
        if me.uid() != 0 {
            assert!(root_only(&d).unwrap_err().ends_with("is not a root-only folder: not writing there as root"));
        }
        assert_eq!(root_only("/etc"), Ok(())); // (/usr is not, in a container that has the computer's)
        assert_eq!(child(&["a".into()]), Err("usage: __write-as-owner PATH MODE MTIME EXCLUSIVE SIZE".into()));
        assert_eq!(child(&["/x".into(), "9".into(), "0".into(), "false".into(), "1".into()]), Err("bad arguments".into()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What it is given is written whole, however large it is (HEI-131: more than 256 MiB of a signed file never came back), and what is
    /// not whole not at all.
    #[test]
    fn a_file_of_any_size_is_read_and_no_part_of_one() {
        let large = (256 << 20) + 1;
        assert_eq!(all_of(std::io::repeat(7).take(large), large as i64).map(|b| b.len() as u64), Ok(large));
        for (come, size) in [(4, 5), (6, 5), (1, 0), (1, -1)] {
            let e = all_of(std::io::repeat(7).take(come), size).unwrap_err();
            assert!(e.ends_with(" bytes came: nothing is written"), "{come} of {size}: {e}");
        }
        assert_eq!(all_of(std::io::empty(), 0), Ok(Vec::new()));
    }

    /// Runs `f` on a thread for which the kernel refuses these system calls (only with these bits in the third argument, if any).
    pub fn refused<T: Send>(calls: &[(libc::c_long, libc::c_int)], f: impl FnOnce() -> T + Send) -> T {
        refused_as(libc::EIO, calls, f)
    }

    fn refused_as<T: Send>(errno: libc::c_int, calls: &[(libc::c_long, libc::c_int)], f: impl FnOnce() -> T + Send) -> T {
        let op = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter { code: code as u16, jt, jf, k };
        let load = |at: u32| op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, at);
        let mut filter = Vec::new();
        for (call, bits) in calls {
            // (struct seccomp_data: the call's number, and at 32 its third argument)
            filter.extend([
                load(0),
                op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 3, *call as u32),
                load(32),
                op(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K, 0, u8::from(*bits != 0), *bits as u32),
                op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ERRNO | errno as u32),
            ]);
        }
        filter.push(op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW));
        std::thread::scope(|s| {
            let thread = s.spawn(|| {
                let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_mut_ptr() };
                // SAFETY: the filter is there while the kernel copies it, and counts for this thread only
                unsafe {
                    assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
                    assert_eq!(libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program), 0);
                }
                f()
            });
            thread.join().unwrap()
        })
    }

    /// Also on a file system that knows no file without a name (exFAT, NFS): what came to the place after the look stays, and what could
    /// not be written to the end, or not be told to be on the disk, leaves nothing there.
    #[test]
    fn whatever_fails_leaves_no_part_and_nothing_overwritten() {
        let d = tmp("refused");
        let me = std::fs::metadata(&d).map(|m| (m.uid(), m.gid())).unwrap();
        let (p, names) = (format!("{d}/f"), || std::fs::read_dir(&d).unwrap().count());
        let f = |exclusive| File { data: b"new".to_vec(), mode: 0o600, mtime: None, exclusive };
        let no_nameless = (libc::SYS_openat, libc::O_TMPFILE & !libc::O_DIRECTORY);
        // (without the look before it)
        let no_look = (libc::SYS_newfstatat, 0);
        for calls in [&[no_nameless][..], &[no_look], &[no_nameless, no_look]] {
            refused(calls, || write(&p, &f(true), me)).unwrap();
            assert_eq!((std::fs::read(&p).unwrap(), names()), (b"new".to_vec(), 1));
            std::fs::write(&p, "his").unwrap();
            let e = refused(calls, || write(&p, &f(true), me)).unwrap_err();
            assert!(e.ends_with("file exists") && std::fs::read(&p).unwrap() == b"his" && names() == 1, "{e}");
            std::fs::remove_file(&p).unwrap();
        }
        for (fails, what, of) in
            [(libc::SYS_fchmod, "chmod", me), (libc::SYS_fsync, "fsync", me), (libc::SYS_fchown, "chown", (me.0 + 1, me.1))]
        {
            for calls in [&[(fails, 0)][..], &[(fails, 0), no_nameless]] {
                for exclusive in [true, false] {
                    let e = refused(calls, || write(&p, &f(exclusive), of)).unwrap_err();
                    assert!(e.starts_with(what) && names() == 0, "{what}, exclusive: {exclusive}: {e}");
                }
            }
        }
        std::fs::write(&p, "his").unwrap();
        assert!(refused(&[(libc::SYS_fsync, 0)], || keep_there(&p)).is_err() && keep_there(&p).is_ok());
        // (a file system that has no such thing, or is not written to, has nothing to wait for)
        for errno in [libc::EINVAL, libc::EOPNOTSUPP, libc::EROFS] {
            assert_eq!(refused_as(errno, &[(libc::SYS_fsync, 0)], || keep_there(&p)), Ok(()));
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// HEI-124: between the look and the removal the file is replaced: what is there now stays.
    #[test]
    fn a_file_swapped_after_the_look_stays() {
        let d = tmp("place");
        let (p, aside) = (format!("{d}/f"), format!("{d}/aside"));
        std::fs::write(&p, "one").unwrap();
        let f = StdFile::open(&p).unwrap();
        let found = place(&p, &f).unwrap();
        std::fs::rename(&p, &aside).unwrap();
        std::fs::write(&p, "two").unwrap();
        assert_eq!(found.remove().unwrap_err().to_string(), "another file is there now");
        std::fs::rename(&aside, &p).unwrap();
        // the folder moved away: the file goes from where it was found, not from the folder that has its name now
        std::fs::rename(&d, format!("{d}-moved")).unwrap();
        std::fs::create_dir(&d).unwrap();
        std::fs::write(&p, "three").unwrap();
        found.remove().unwrap();
        assert!(std::fs::read(&p).unwrap() == b"three" && !std::path::Path::new(&format!("{d}-moved/f")).exists());
        for d in [d.clone(), format!("{d}-moved")] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    /// Runs `f` on a thread: a door that waits fails the test, and does not hang it.
    fn at_once<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || tell.send(f()));
        told.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("{what} waited"))
    }

    fn fifo(p: &str) {
        rustix::fs::mknodat(CWD, p, rustix::fs::FileType::Fifo, Mode::RWXU, 0).unwrap();
    }

    /// HEI-130: a named pipe in the place of a file held up whoever opened it, for ever.
    #[test]
    fn only_a_plain_file_is_opened_and_nobody_is_waited_for() {
        use std::os::unix::fs::symlink;
        let d = tmp("doors");
        let at = |name: &str| format!("{d}/{name}");
        std::fs::write(at("plain"), "what is in it").unwrap();
        symlink("plain", at("link")).unwrap();
        fifo(&at("pipe"));
        std::fs::create_dir(at("folder")).unwrap();
        drop(std::os::unix::net::UnixListener::bind(at("socket")).unwrap());
        for (name, to) in [("to-pipe", "pipe"), ("dead", "nowhere"), ("circle", "circle"), ("to-device", "/dev/zero")] {
            symlink(to, at(name)).unwrap();
        }
        let things = [
            ("pipe", "a named pipe"),
            ("folder", "a folder"),
            ("socket", "a socket"),
            ("to-pipe", "a link to pipe, a named pipe"),
            ("dead", "a link to nowhere, where nothing is"),
            ("circle", "a link that leads in a circle"),
            ("to-device", "a link to /dev/zero, a device"),
        ];
        for (name, words) in things {
            let p = at(name);
            assert!(matches!(lies_at(&p), Lies::Thing(w) if w == words), "{name}: {:?}", lies_at(&p));
            assert!(at_once(name, move || open_file(&p).is_err() && open_plain(&p).is_err() && read_file(&p, 9).is_err()), "{name}");
            // (to be written too: a pipe's other end waits as well)
            let p = at(name);
            for flags in [OFlags::RDONLY, OFlags::WRONLY] {
                let p = p.clone();
                let _ = at_once(name, move || open_no_links(&p, flags, 0));
            }
            assert!(new_file(at(name), 0o600).is_err(), "{name}: something is there");
            assert_eq!(open_folder(at(name)).is_ok(), name == "folder", "{name}");
        }
        assert!(matches!(lies_at(at("plain")), Lies::File(_)) && matches!(lies_at(at("link")), Lies::File(_)));
        assert!(matches!(lies_at(at("none")), Lies::Nothing) && matches!(lies_at(at("plain/none")), Lies::Nothing));
        assert_eq!(read_file(at("link"), 99).unwrap(), b"what is in it");
        // a command line in /proc is a plain file, and its process can keep it to itself: not by way of a link that somebody laid
        symlink(format!("/proc/{}/cmdline", std::process::id()), at("to-process")).unwrap();
        assert_eq!(open_file(at("to-process")).unwrap_err().to_string(), "it lies in /proc");
        symlink("/proc/self", at("to-processes-folder")).unwrap();
        assert_eq!(open_plain(at("to-processes-folder/cmdline")).unwrap_err().to_string(), "it lies in /proc");
        assert!(!read_file("/proc/self/cmdline", 1 << 20).unwrap().is_empty(), "nor one that is asked for by its own name");
        assert!(open_plain(at("plain")).is_ok() && open_plain(at("link")).is_err(), "the last part no link");
        symlink("folder", at("to-folder")).unwrap();
        assert!(open_folder(at("to-folder")).is_err());
        // what was seen in a folder, and is by now a link, or lies behind one
        std::fs::write(at("folder/in"), "x").unwrap();
        let here = open_folder(&d).unwrap();
        let there = |name: &str| open_in(&here, std::path::Path::new(name)).map(|(_, size)| size).ok();
        assert_eq!(
            [there("plain"), there("folder/in"), there("link"), there("to-folder/in"), there("pipe")],
            [Some(13), Some(1), None, None, None]
        );
        // its owner has it for himself: an open waits 45 seconds for that to end (/proc/sys/fs/lease-break-time)
        let mine = StdFile::options().write(true).open(at("plain")).unwrap();
        let fcntl = |what, with: libc::c_int| {
            // SAFETY: plain calls on a descriptor that is open here.
            unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&mine), what, with) }
        };
        const F_SETSIG: libc::c_int = 10; // (not in libc)
        assert_eq!(fcntl(F_SETSIG, libc::SIGURG), 0, "(the signal of a lease about to end would end this program)");
        assert_eq!(fcntl(libc::F_SETLEASE, libc::F_WRLCK as libc::c_int), 0);
        let p = at("plain");
        let e = at_once("a lease", move || read_file(p, 99)).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
        drop(mine);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// HEI-132, point 2: nobody makes heimdalld read for as long as he likes.
    #[test]
    fn nothing_is_read_past_its_limit() {
        let d = tmp("limits");
        let p = format!("{d}/f");
        let mib = 1 << 20;
        std::fs::write(&p, vec![b'x'; mib]).unwrap();
        let open = || open_file(&p).unwrap().0;
        assert_eq!(read_file(&p, mib as u64).unwrap().len(), mib);
        let whole = hash(open(), mib as u64).unwrap().unwrap();
        assert_eq!(whole, "8f990ba0b577b51cf009ea049368c16bbda1b21e1b93be07a824758bb253c39b");
        std::fs::write(&p, vec![b'x'; mib + 1]).unwrap();
        assert_eq!(read_file(&p, mib as u64).unwrap_err().to_string(), "larger than 1 MiB");
        assert_eq!(hash(open(), mib as u64).unwrap(), None);
        assert_eq!(larger_than(MAX_HASHED).to_string(), "larger than 1 GiB");
        // one that says it is small, and has no end (one that grows while it is read)
        assert_eq!(at_once("a file without an end", move || hash(StdFile::open("/dev/zero").unwrap(), mib as u64)).unwrap(), None);
        assert!(read_file("/proc/self/status", 9).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// In the order of Go's filepath.WalkDir, whatever is there, and a folder that cannot be listed is not left out.
    #[test]
    fn a_walk_tells_of_everything_that_is_there() {
        let d = tmp("walk");
        for f in ["b/two", "b/a/one", "b.x", "c/closed/unseen"] {
            std::fs::create_dir_all(format!("{d}/{}", dir_of(f))).unwrap();
            std::fs::write(format!("{d}/{f}"), "").unwrap();
        }
        std::os::unix::fs::symlink("b", format!("{d}/a-link")).unwrap();
        fifo(&format!("{d}/b/pipe"));
        std::fs::set_permissions(format!("{d}/c/closed"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let go = |until: &str| {
            let mut met = Vec::new();
            walk(d.as_bytes(), &mut |p, found| {
                let p = String::from_utf8_lossy(p).replacen(&d, "", 1);
                met.push(format!("{p} {}", format!("{found:?}").split('(').next().unwrap()));
                p != until
            });
            met
        };
        let mut want =
            vec![" Folder", "/a-link Link", "/b Folder", "/b/a Folder", "/b/a/one File", "/b/pipe Other", "/b/two File", "/b.x File"];
        assert_eq!(go("/b.x"), want, "and no further than the caller wants");
        // (root can read it, unless it lacks the right to read what is closed)
        let open = std::fs::read_dir(format!("{d}/c/closed")).is_ok();
        let closed = if open { "/c/closed/unseen File" } else { "/c/closed Unread" };
        want.extend(["/c Folder", "/c/closed Folder", closed]);
        assert_eq!(go("-"), want);
        std::fs::set_permissions(format!("{d}/c/closed"), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(go("-"), [" Folder"], "gone: nothing is in it");
        // nested deeper than a path can be long
        std::fs::create_dir(&d).unwrap();
        let (name, mut at) = ("n".repeat(250), open_folder(&d).unwrap());
        for _ in 0..20 {
            rustix::fs::mkdirat(&at, &*name, Mode::RWXU).unwrap();
            at = rustix::fs::openat(&at, &*name, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap().into();
        }
        let met = go("-");
        assert!(met.len() < 20 && met.last().unwrap().ends_with("n Unread"), "{} of 20, then {:?}", met.len(), met.last());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
