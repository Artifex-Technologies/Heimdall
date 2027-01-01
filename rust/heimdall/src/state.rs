//! Small file helpers for the state files: written whole (a temporary file renamed into place, so a crash never leaves half a
//! file) with the modes the Go daemon uses. And the two ways to read what nobody else can write: our files and root's, and what
//! the kernel says in /proc and /sys (what others may have put there is read through `safefs`).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// More than any file of ours holds.
const MAX_OWN: u64 = 256 << 20;

/// A file of our own or of root's (settings, state, results) as a whole. Only a plain one, as everywhere: a pipe there would be
/// root's or our own doing, and must not stop the daemon either.
pub fn read(path: impl AsRef<Path>) -> std::io::Result<Vec<u8>> {
    crate::safefs::read_file(path, MAX_OWN)
}

/// [`read`] as text.
pub fn read_text(path: impl AsRef<Path>) -> std::io::Result<String> {
    String::from_utf8(read(path)?).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "it is not text (UTF-8)"))
}

/// A file of /proc or /sys: nobody can lay anything else there, and the kernel answers at once. (Not so for a process's
/// cmdline, environ and maps: they are read from its memory, which it can keep to itself for as long as it likes.)
#[expect(clippy::disallowed_methods, reason = "only the kernel's files, thousands a look: no more calls than one needs")]
pub fn kernel(path: impl AsRef<Path>) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

/// [`kernel`] as text.
#[expect(clippy::disallowed_methods, reason = "as `kernel`")]
pub fn kernel_text(path: impl AsRef<Path>) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

/// Whether it failed because something is used up (descriptors, threads, memory, inotify watches, disk space): it may work later.
pub fn used_up(e: &std::io::Error) -> bool {
    use libc::{EAGAIN, EDQUOT, EMFILE, ENFILE, ENOMEM, ENOSPC};
    matches!(e.raw_os_error(), Some(EAGAIN | EDQUOT | EMFILE | ENFILE | ENOMEM | ENOSPC))
}

/// Writes `b` to `path` with mode 0600 (created or truncated).
pub fn write_private(path: impl AsRef<Path>, b: &[u8]) -> std::io::Result<()> {
    write_mode(path, b, 0o600)
}

#[expect(clippy::disallowed_methods, reason = "written in our own folders only")]
pub fn write_mode(path: impl AsRef<Path>, b: &[u8], mode: u32) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(path)?;
    f.write_all(b)
}

/// Writes `b` to `path` atomically: `path.tmp`, then a rename over it (the Go daemon's pattern).
pub fn write_atomic(path: &str, b: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = format!("{path}.tmp");
    write_mode(&tmp, b, mode)?;
    std::fs::rename(&tmp, path)
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}
