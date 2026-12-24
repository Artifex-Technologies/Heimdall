//! Work that touches what ordinary accounts control (their files and folders, the memory of their processes), in a process of
//! its own that nobody waits for longer than a set time (HEI-119). Behind such a thing can be a file system whose program never
//! answers, or a lock that is never let go. Whoever waits there cannot be stopped, not even by SIGKILL, and a process does not end
//! as long as one of its threads does; so the work is forked off, says what it found in messages, and is left behind when it
//! takes too long. A SIGKILL is sent then: should the wait end one day, nothing more happens.
//!
//! For the one-shot commands only: they have one thread, so the fork is a whole program.

use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// Work in a process of its own. Dropped, it is killed.
pub struct Apart {
    pid: rustix::process::Pid,
    from: UnixStream,
    got: Vec<u8>,
}

/// What `Apart::next` waited for.
#[derive(Debug, PartialEq)]
pub enum Next {
    Said(String),
    /// The work ended and has said everything.
    Ended,
    TimeUp,
}

/// The work's side: its messages go here, as its standard output and error lead nowhere (a program that waits for their end
/// would otherwise wait for the work).
pub struct Say(UnixStream);

impl Say {
    pub fn say(&mut self, msg: &str) {
        // each ends with a NUL; whoever does not listen any more has left this behind
        let _ = self.0.write_all(format!("{}\0", msg.replace('\0', " ")).as_bytes());
    }
}

impl Apart {
    pub fn start(work: impl FnOnce(&mut Say)) -> std::io::Result<Apart> {
        let (from, to) = UnixStream::pair()?;
        let null = std::fs::File::options().read(true).write(true).open("/dev/null")?;
        let parent = std::process::id();
        // SAFETY: this program has one thread, so nothing is left half done in the child
        match unsafe { libc::fork() } {
            -1 => Err(std::io::Error::last_os_error()),
            0 => {
                // whatever the work does, this never goes back into the caller's code
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    drop(from);
                    let _ = rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL));
                    if std::os::unix::process::parent_id() != parent {
                        return; // it ended before that was said
                    }
                    for fd in 0..3 {
                        // SAFETY: both descriptors are open
                        unsafe { libc::dup2(null.as_raw_fd(), fd) };
                    }
                    work(&mut Say(to));
                }));
                // SAFETY: ends the child at once
                unsafe { libc::_exit(0) }
            }
            pid => Ok(Apart { pid: rustix::process::Pid::from_raw(pid).expect("a child's id"), from, got: Vec::new() }),
        }
    }

    /// The next message, or that the work ended, whichever comes until `until`.
    pub fn next(&mut self, until: Instant) -> Next {
        loop {
            if let Some(n) = self.got.iter().position(|&b| b == 0) {
                let msg: Vec<u8> = self.got.drain(..=n).collect();
                return Next::Said(String::from_utf8_lossy(&msg[..n]).into_owned());
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || self.from.set_read_timeout(Some(left)).is_err() {
                return Next::TimeUp;
            }
            let mut b = [0u8; 4096];
            match self.from.read(&mut b) {
                Ok(0) => return Next::Ended,
                Ok(n) => self.got.extend_from_slice(&b[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(_) => return Next::Ended,
            }
        }
    }
}

impl Drop for Apart {
    fn drop(&mut self) {
        let _ = rustix::process::kill_process(self.pid, rustix::process::Signal::KILL);
        // (it ends at once, or it waits for what never answers and is not waited for)
        for _ in 0..20 {
            match rustix::process::waitpid(Some(self.pid), rustix::process::WaitOptions::NOHANG) {
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                _ => return,
            }
        }
    }
}

/// Work with one answer.
pub struct Asked(Apart);

impl Asked {
    pub fn start(work: impl FnOnce() -> Result<String, String>) -> Result<Asked, String> {
        let answer = |say: &mut Say| match work() {
            Ok(text) => say.say(&format!("+{text}")),
            Err(e) => say.say(&format!("-{e}")),
        };
        Apart::start(answer).map(Asked).map_err(|e| crate::goerr::text(&e))
    }

    pub fn pid(&self) -> i32 {
        self.0.pid.as_raw_nonzero().get()
    }

    /// The answer; None when there is none until `until`.
    pub fn answer(&mut self, until: Instant) -> Option<Result<String, String>> {
        match self.0.next(until) {
            Next::Said(m) => Some(m.strip_prefix('+').map(String::from).ok_or_else(|| m[1..].to_string())),
            Next::Ended => Some(Err("it ended without an answer".into())),
            Next::TimeUp => None,
        }
    }
}

/// The answer of `work`, done apart, or that there is none within `limit`.
pub fn within(limit: Duration, work: impl FnOnce() -> Result<String, String>) -> Result<String, String> {
    let answer = Asked::start(work)?.answer(Instant::now() + limit);
    answer.unwrap_or_else(|| Err(no_answer(limit)))
}

/// The same for work that has to be done: here, when there can be no other process.
pub fn soon(limit: Duration, work: impl Fn() -> Result<String, String>) -> Result<String, String> {
    match Asked::start(&work) {
        Ok(mut asked) => asked.answer(Instant::now() + limit).unwrap_or_else(|| Err(no_answer(limit))),
        Err(_) => work(),
    }
}

/// What `within` says of work that took too long.
pub fn no_answer(limit: Duration) -> String {
    format!("no answer within {} seconds", limit.as_secs())
}

/// The tests of one program run at once, and whatever is forked off holds every descriptor the others have open: a test that forks
/// writes this, one that needs a descriptor of its own to be really closed reads it.
#[cfg(test)]
pub static FORKS: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_apart_says_what_it_found_and_is_left_behind() {
        let _alone = FORKS.write().unwrap_or_else(|p| p.into_inner());
        let soon = || Instant::now() + Duration::from_secs(20);
        let mut a = Apart::start(|say| {
            say.say("one\ntwo");
            say.say(&"x".repeat(100_000));
            println!("nobody hears this");
            panic!("nor does it come back");
        })
        .unwrap();
        assert_eq!(a.next(soon()), Next::Said("one\ntwo".into()));
        assert_eq!(a.next(soon()), Next::Said("x".repeat(100_000)));
        assert_eq!(a.next(soon()), Next::Ended);

        let since = Instant::now();
        let mut a = Apart::start(|say| {
            say.say("begun");
            std::thread::sleep(Duration::from_secs(300));
            say.say("done");
        })
        .unwrap();
        assert_eq!(a.next(soon()), Next::Said("begun".into()));
        assert_eq!(a.next(Instant::now() + Duration::from_millis(200)), Next::TimeUp);
        let pid = a.pid;
        drop(a);
        while !matches!(
            rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::NOHANG),
            Err(rustix::io::Errno::CHILD) | Ok(Some(_))
        ) {
            assert!(since.elapsed() < Duration::from_secs(60), "it was killed");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(within(Duration::from_secs(20), || Ok("an answer".into())), Ok("an answer".into()));
        assert_eq!(within(Duration::from_secs(20), || Err("a refusal".into())), Err("a refusal".into()));
        let never = || {
            std::thread::sleep(Duration::from_secs(300));
            Ok(String::new())
        };
        assert_eq!(within(Duration::from_secs(1), never), Err("no answer within 1 seconds".into()));
    }

    /// The program of the test below: its work holds what this one's standard input was.
    #[test]
    #[ignore = "a helper of the test below, which starts it"]
    fn a_program_with_work_that_does_not_end() {
        use std::os::fd::AsFd;
        if std::env::var_os("HEIMDALL_TEST_APART").is_none() {
            return;
        }
        let mut keep = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
        let _work = Apart::start(|_| {
            let _ = keep.write_all(b"begun");
            std::thread::sleep(Duration::from_secs(300));
        });
        std::thread::sleep(Duration::from_secs(300));
    }

    /// Work that is left behind ends with the program, also when that is killed: nothing of it goes on unseen.
    #[test]
    fn work_does_not_outlive_its_program() {
        let (mut ours, its) = UnixStream::pair().unwrap();
        let mut program = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "cli::apart::tests::a_program_with_work_that_does_not_end"])
            .env("HEIMDALL_TEST_APART", "1")
            .stdin(std::os::fd::OwnedFd::from(its))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        ours.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut begun = [0; 5];
        ours.read_exact(&mut begun).unwrap();
        program.kill().unwrap();
        program.wait().unwrap();
        // the other end closes when the last who holds it is gone
        ours.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        assert_eq!(ours.read(&mut begun).expect("the work ended too"), 0);
    }
}
