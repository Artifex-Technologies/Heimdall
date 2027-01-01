//! A test that takes something from the whole process (threads, descriptors) does its work in one of its own: this program started again
//! for that test alone.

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
