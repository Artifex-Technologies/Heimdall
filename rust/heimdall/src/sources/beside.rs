//! A source on a thread of its own (HEI-136): what it looks at may lie on a drive that does not answer, and there even a `stat`
//! waits. Its thread does what the daemon's loop does with the others: it sleeps until the kernel or the clock wakes the source,
//! lets it look, and hands the loop what it found. The loop never waits for it. It waits for the loop: that something was read is
//! kept, and the next look made, once the loop has taken what was found. So nothing is lost when the loop stands still until
//! systemd ends it, or when the end leaves a look behind: the next start finds it again.
//!
//! Only for what an account or a configuration can put anywhere (Sarina's sessions, the vaults, Limbo's log). What the kernel
//! answers for needs no thread. The watched files have their own (`fim`).

use super::{Issue, Msg, Source};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const CODE_HANGS: &str = "source_look_hangs";

/// How long a look may take before it is told that it has not come back, and how often that is told of one source at most.
const HANGS: Duration = super::fim::HANGS;
const HANGS_AGAIN: Duration = super::fim::HANGS_AGAIN;
/// How long a look may take once the daemon is told to end.
const AT_THE_END: Duration = Duration::from_secs(2);

/// Since when the thread has been at a look; None while it sleeps.
type AtIt = Arc<Mutex<Option<Instant>>>;

pub struct Beside {
    name: &'static str,
    /// What it looks at, in words, and where that is: for the alert when a look does not come back.
    what: &'static str,
    place: String,
    /// What a look found, and a byte in a pipe that wakes the loop for it.
    found: mpsc::Receiver<Vec<Msg>>,
    wake: OwnedFd,
    /// The thread waits here, after each look that found something, for the word that the loop has it. Closed: nothing is kept.
    taken: Option<mpsc::Sender<()>>,
    at_it: AtIt,
    /// The look that was told last as one that does not come back (by its beginning), and when.
    told: Option<(Instant, Instant)>,
    /// None once it has ended.
    thread: Option<std::thread::JoinHandle<()>>,
    /// Closed, it tells the thread to end.
    go_on: Option<OwnedFd>,
}

impl Beside {
    pub fn start(source: impl Source + Send + 'static, what: &'static str, place: &str) -> std::io::Result<Beside> {
        let name = source.name();
        let (wake, ready) = crate::audit::pipe()?;
        let ((tell, found), (taken, is_taken)) = (mpsc::channel(), mpsc::channel());
        let (end, go_on) = crate::audit::pipe()?;
        let at_it = AtIt::default();
        let busy = at_it.clone();
        let (tell, hear) = ((tell, ready), (is_taken, end));
        let thread = std::thread::Builder::new().name(name.into()).spawn(move || turn(source, what, &tell, &hear, &busy))?;
        let (taken, thread, go_on) = (Some(taken), Some(thread), Some(go_on));
        Ok(Beside { name, what, place: place.into(), found, wake, taken, at_it, told: None, thread, go_on })
    }

    fn since(&self) -> Option<Instant> {
        *self.at_it.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// When the look it is at is to be told as one that does not come back.
    fn tell_at(&self) -> Option<Instant> {
        let since = self.since()?;
        match self.told {
            None => Some(since + HANGS),
            Some((look, _)) if look == since => None,
            Some((_, when)) => Some((since + HANGS).max(when + HANGS_AGAIN)),
        }
    }
}

/// The thread: as the daemon's loop, for one source.
fn turn(
    mut s: impl Source,
    what: &str,
    (tell, wake): &(mpsc::Sender<Vec<Msg>>, OwnedFd),
    (is_taken, end): &(mpsc::Receiver<()>, OwnedFd),
    at_it: &AtIt,
) {
    let busy = |since| *at_it.lock().unwrap_or_else(|p| p.into_inner()) = since;
    loop {
        let wait = s.due().map(|d| d.saturating_duration_since(Instant::now()));
        let wait = wait.map(|w| Timespec { tv_sec: w.as_secs() as i64, tv_nsec: w.subsec_nanos() as i64 });
        let woken = {
            let mut fds = vec![PollFd::new(end, PollFlags::IN)];
            fds.extend(s.fd().map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN)));
            fds.extend(s.mounts().map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::PRI)));
            if let Err(e) = poll(&mut fds, wait.as_ref()) {
                if e != rustix::io::Errno::INTR {
                    std::thread::sleep(Duration::from_secs(1));
                }
                continue;
            }
            if !fds[0].revents().is_empty() {
                return;
            }
            fds[1..].iter().any(|f| !f.revents().is_empty())
        };
        let now = Instant::now();
        let mut found = Vec::new();
        busy(Some(now));
        if s.due().is_some_and(|d| d <= now) {
            s.run(now, &mut found);
        }
        if woken {
            s.ready(now, &mut found);
        }
        busy(None);
        let took = now.elapsed();
        if took >= HANGS {
            let took = crate::gotext::duration(took.as_secs() as i64 * 1_000_000_000);
            found.insert(0, Msg::Log(format!("the look at {what} is back, after {took}")));
        }
        if !found.is_empty() {
            if tell.send(found).is_err() {
                return;
            }
            let _ = rustix::io::write(wake, &[1]);
            if is_taken.recv().is_err() {
                return;
            }
        }
        s.taken();
    }
}

impl Source for Beside {
    fn name(&self) -> &'static str {
        self.name
    }
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.thread.as_ref().map(|_| self.wake.as_fd())
    }
    /// (A look begins without a word to the loop, which asks here whenever it is awake: the telemetry wakes it all the time.)
    fn due(&self) -> Option<Instant> {
        self.tell_at()
    }
    fn run(&mut self, now: Instant, out: &mut Vec<Msg>) {
        let Some(since) = self.since().filter(|_| self.tell_at().is_some_and(|t| t <= now)) else { return };
        self.told = Some((since, now));
        out.push(Msg::Issue(Issue {
            code: CODE_HANGS.into(),
            path: self.place.clone(),
            detail: format!(
                "the check of {} hasn't come back for {} minutes. Nothing new is seen there until it does (everything else keeps running)",
                self.what,
                now.saturating_duration_since(since).as_secs() / 60
            ),
            remedy: "check whether that place responds at all (a network drive, or a failing disk)".into(),
        }));
    }
    fn ready(&mut self, _now: Instant, out: &mut Vec<Msg>) {
        let mut buf = [0u8; 16];
        while matches!(rustix::io::read(&self.wake, &mut buf), Ok(n) if n > 0) {}
        match self.found.try_recv() {
            Ok(found) => {
                out.extend(found);
                let _ = self.taken.as_ref().map(|t| t.send(()));
            }
            Err(mpsc::TryRecvError::Empty) => {}
            // (it ends by itself only by a fault, and that ends the daemon as one on the loop does: systemd starts it again)
            Err(mpsc::TryRecvError::Disconnected) => {
                if let Some(Err(fault)) = self.thread.take().map(|t| t.join()) {
                    std::panic::resume_unwind(fault);
                }
            }
        }
    }
    fn stop(&mut self, out: &mut Vec<Msg>) {
        drop(self.go_on.take());
        let until = self.since().unwrap_or_else(Instant::now) + AT_THE_END;
        // (None once it has ended, or when the look does not come back: that is left behind, and nothing of it kept)
        let found = self.found.recv_timeout(until.saturating_duration_since(Instant::now())).ok();
        let taken = self.taken.take().filter(|_| found.is_some());
        out.extend(found.into_iter().flatten());
        if taken.is_some_and(|t| t.send(()).is_ok()) {
            let _ = self.found.recv_timeout(AT_THE_END); // (it ends once that is kept)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A source that looks when the test lets it: each word it is given is what a look finds. It counts what it may
    /// keep.
    struct StandIn(mpsc::Receiver<&'static str>, Instant, Arc<AtomicUsize>);

    impl Source for StandIn {
        fn name(&self) -> &'static str {
            "stand-in"
        }
        fn due(&self) -> Option<Instant> {
            Some(self.1)
        }
        fn run(&mut self, _now: Instant, out: &mut Vec<Msg>) {
            match self.0.recv() {
                Ok("fault") => panic!("a fault, on purpose"),
                Ok(found) => out.push(Msg::Log(found.into())),
                Err(_) => self.1 += Duration::from_secs(3600), // (the test has nothing more for it)
            }
        }
        fn taken(&mut self) {
            self.2.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn start_counted() -> (mpsc::Sender<&'static str>, Beside, Arc<AtomicUsize>) {
        let ((back, wait), kept) = (mpsc::channel(), Arc::default());
        let b = Beside::start(StandIn(wait, Instant::now(), Arc::clone(&kept)), "a place", "/mnt/drive").unwrap();
        (back, b, kept)
    }

    fn start() -> (mpsc::Sender<&'static str>, Beside) {
        let (back, b, _) = start_counted();
        (back, b)
    }

    fn said(out: Vec<Msg>) -> Vec<String> {
        let one = |m: Msg| match m {
            Msg::Log(l) => l,
            Msg::Issue(i) => format!("{} {}: {}", i.code, i.path, i.detail),
            m => panic!("{m:?}"),
        };
        out.into_iter().map(one).collect()
    }

    fn wakes(b: &Beside) -> bool {
        let mut fds = [PollFd::from_borrowed_fd(b.fd().unwrap(), PollFlags::IN)];
        poll(&mut fds, Some(&Timespec { tv_sec: 20, tv_nsec: 0 })).unwrap() == 1
    }

    /// When the look it is at now began; another one than `before`.
    fn looks(b: &Beside, before: Option<Instant>) -> Instant {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            match b.since() {
                Some(since) if Some(since) != before => return since,
                _ => assert!(Instant::now() < until, "it never looks"),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_look_that_hangs_is_told_and_what_is_found_comes_to_the_loop() {
        let (back, mut b) = start();
        let first = looks(&b, None);
        let run = |b: &mut Beside, now: Instant| {
            let mut out = Vec::new();
            b.run(now, &mut out);
            said(out)
        };
        assert_eq!(b.due(), Some(first + HANGS));
        assert!(run(&mut b, first).is_empty(), "not before");
        let told = run(&mut b, first + HANGS);
        assert!(
            told.len() == 1 && told[0].starts_with("source_look_hangs /mnt/drive: the check of a place hasn't come back for 5 minutes"),
            "{told:?}"
        );
        assert!(b.due().is_none() && run(&mut b, first + HANGS * 2).is_empty(), "once");
        // it is back, and the next hangs too: told when the hour is over
        back.send("found").unwrap();
        assert!(wakes(&b));
        let mut out = Vec::new();
        b.ready(Instant::now(), &mut out);
        assert_eq!(said(out), ["found"]);
        looks(&b, Some(first));
        assert_eq!(b.due(), Some(first + HANGS + HANGS_AGAIN));
        assert_eq!(run(&mut b, first + HANGS + HANGS_AGAIN).len(), 1);
    }

    #[test]
    fn the_daemon_ends_while_a_look_hangs_and_hears_what_came_back() {
        let (back, mut b) = start();
        back.send("found").unwrap();
        assert!(wakes(&b));
        let (began, mut out) = (Instant::now(), Vec::new());
        b.stop(&mut out);
        assert_eq!(said(out), ["found"]);
        assert!(began.elapsed() < AT_THE_END * 5, "it took {:?}", began.elapsed());
        // one that sleeps ends at once, by itself
        let (back, mut b) = start();
        drop(back);
        let until = Instant::now() + Duration::from_secs(20);
        while !b.thread.as_ref().unwrap().is_finished() {
            b.stop(&mut Vec::new());
            assert!(Instant::now() < until, "the thread goes on");
        }
    }

    /// What the loop has not taken is found again at the next start: nothing says that it was read.
    #[test]
    fn what_the_loop_has_not_taken_is_not_kept() {
        let ends = |mut b: Beside| {
            let thread = b.thread.take().unwrap();
            drop(b);
            thread.join().unwrap();
        };
        // the loop stands still, and what was found lies there until the daemon is ended
        let (back, b, kept) = start_counted();
        back.send("found").unwrap();
        back.send("more").unwrap();
        assert!(wakes(&b));
        std::thread::sleep(Duration::from_millis(50));
        ends(b);
        assert_eq!((kept.load(Ordering::SeqCst), back.send("?").is_err()), (0, true), "nor is there another look before");
        // the end leaves a look behind, which comes back before the process is gone
        let (back, mut b, kept) = start_counted();
        let mut out = Vec::new();
        looks(&b, None);
        b.stop(&mut out);
        back.send("found").unwrap();
        ends(b);
        assert_eq!((said(out).len(), kept.load(Ordering::SeqCst)), (0, 0));
        // taken, by the loop or at the end: kept by the time `stop` is back
        let (back, mut b, kept) = start_counted();
        back.send("found").unwrap();
        assert!(wakes(&b));
        let mut out = Vec::new();
        b.ready(Instant::now(), &mut out);
        back.send("last").unwrap();
        assert!(wakes(&b));
        b.stop(&mut out);
        assert_eq!((said(out), kept.load(Ordering::SeqCst)), (vec!["found".to_string(), "last".to_string()], 2));
    }

    #[test]
    fn a_fault_in_a_look_ends_the_daemon_as_one_on_the_loop_does() {
        let (back, mut b) = start();
        back.send("fault").unwrap();
        let fault = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            while wakes(&b) {
                b.ready(Instant::now(), &mut Vec::new());
            }
        }));
        assert_eq!(fault.unwrap_err().downcast_ref::<&str>(), Some(&"a fault, on purpose"));
    }
}
