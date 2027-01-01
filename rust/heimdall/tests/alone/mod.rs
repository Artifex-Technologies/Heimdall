//! A test that takes something from the whole process (threads, descriptors) does its work in one of its own: this program started again
//! for that test alone. And a file that cannot be read for now.

#![allow(dead_code)] // (not every file of tests needs all)

/// True in the process of its own; the one that the tests run in starts it and looks how it ended.
pub fn alone(test: &str) -> bool {
    alone_in(&[], test)
}

/// The same, with the program started through another one (`before`: it and its arguments).
pub fn alone_in(before: &[&str], test: &str) -> bool {
    const MARK: &str = "HEIMDALL_TEST_ALONE";
    if std::env::var_os(MARK).is_some() {
        // SAFETY: a clock of this process's own: what would wait for ever fails
        unsafe { libc::alarm(120) };
        return true;
    }
    let me = std::env::current_exe().unwrap();
    let mut all = before.iter().map(std::ffi::OsString::from).chain([me.into_os_string()]);
    let mut me = std::process::Command::new(all.next().unwrap());
    me.args(all).args(["--exact", test, "--nocapture"]).env(MARK, "1");
    // (the C library keeps the stacks of threads that ended for the next ones)
    let out = me.env("GLIBC_TUNABLES", "glibc.pthread.stack_cache_size=0").output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&out.stderr));
    false
}

/// Keeps whoever opens the file waiting, or tells them to come again (EAGAIN), as when something is used up. None: not on this disk.
pub fn held(path: &str) -> Option<std::fs::File> {
    use std::os::fd::AsRawFd;
    let f = std::fs::File::options().write(true).open(path).unwrap();
    // SAFETY: the signal that asks for the file is not wanted (it would end this process)
    unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) };
    for _ in 0..200 {
        // SAFETY: a lease on a file of our own
        if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK) } == 0 {
            return Some(f);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN) {
            return None;
        }
        // (a program that another test starts right now has the file open too, for a moment)
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    None
}
