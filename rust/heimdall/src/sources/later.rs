//! A part of heimdalld that the rest can do without, and that could not start (HEI-147): it is told, tried again once a minute, and
//! works from then on. Ending for it, as heimdalld does for its watches and the responder, could leave the computer without any
//! watch for as long as the cause lasts (another program has the API's port).

use super::{Issue, Msg, Source};
use crate::alert::Alert;
use crate::event::Fields;
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

pub const CODE_OFF: &str = "daemon_part_off";
/// A fault in the program itself, in a part that goes on after it (HEI-148).
pub const CODE_FAULT: &str = "daemon_fault";
/// Where the fault is: the library writes the place of each there.
pub const FAULT_REMEDY: &str = "report it with the lines that say \"panicked\" in: journalctl -u heimdall -b";

const AGAIN: Duration = Duration::from_secs(60);

/// The alert for a part that is not there until heimdalld starts anew.
pub fn off(part: &str, why: &str) -> Alert {
    let fields = Fields::from([("path".to_string(), part.to_string())]);
    Alert::integration(CODE_OFF, &format!("{part}: {why}"), "see what the message says, then: sudo systemctl restart heimdall", &fields)
}

type Start<'a> = Box<dyn FnMut() -> std::io::Result<Box<dyn Source>> + 'a>;

pub struct Later<'a> {
    /// What it is, in words, and what is missing without it.
    what: &'static str,
    without: &'static str,
    start: Start<'a>,
    runs: Option<Box<dyn Source>>,
    /// Why the first try failed, until that is told.
    failed: Option<std::io::Error>,
    next: Instant,
}

impl<'a> Later<'a> {
    /// Starts it, if it can be.
    pub fn start(what: &'static str, without: &'static str, mut start: Start<'a>) -> Later<'a> {
        let (runs, failed) = match start() {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e)),
        };
        Later { what, without, start, runs, failed, next: Instant::now() }
    }
}

impl Source for Later<'_> {
    fn name(&self) -> &'static str {
        self.runs.as_ref().map_or(self.what, |s| s.name())
    }
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.runs.as_ref()?.fd()
    }
    fn due(&self) -> Option<Instant> {
        self.runs.as_ref().map_or(Some(self.next), |s| s.due())
    }
    fn ready(&mut self, now: Instant, out: &mut Vec<Msg>) {
        if let Some(s) = &mut self.runs {
            s.ready(now, out);
        }
    }
    fn run(&mut self, now: Instant, out: &mut Vec<Msg>) {
        if let Some(s) = &mut self.runs {
            return s.run(now, out);
        }
        self.next = now + AGAIN;
        if let Some(e) = self.failed.take() {
            out.push(Msg::Issue(Issue {
                code: CODE_OFF.into(),
                path: self.what.into(),
                detail: format!("it couldn't start ({}): {}", super::go_errno(&e), self.without),
                remedy:
                    "it's tried again every minute. If it still doesn't start, see what the message says, then: sudo systemctl restart heimdall"
                        .into(),
            }));
        } else if let Ok(s) = (self.start)() {
            self.runs = Some(s);
            out.push(Msg::Log(format!("{} could start now", self.what)));
        }
    }
    fn stop(&mut self, out: &mut Vec<Msg>) {
        if let Some(s) = &mut self.runs {
            s.stop(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_that_cannot_start_is_told_once_and_tried_again() {
        let mut tries = 0;
        let start = Box::new(|| {
            tries += 1;
            if tries < 3 {
                return Err(std::io::Error::from_raw_os_error(libc::EMFILE));
            }
            let (inbox, to) = super::super::Inbox::new("part")?;
            to.send(Msg::Log("from the part".into()));
            Ok(Box::new(inbox) as Box<dyn Source>)
        });
        let mut l = Later::start("the part", "nothing of it is seen", start);
        let now = Instant::now();
        assert!(l.due().unwrap() <= now && l.fd().is_none());
        let mut out = Vec::new();
        l.run(now, &mut out);
        let Some(Msg::Issue(i)) = out.pop() else { panic!("not told") };
        assert_eq!(
            (i.code.as_str(), i.path.as_str(), i.detail.as_str()),
            (CODE_OFF, "the part", "it couldn't start (too many open files): nothing of it is seen")
        );
        assert_eq!(l.due(), Some(now + AGAIN));
        l.run(now + AGAIN, &mut out);
        assert!(out.is_empty() && l.due() == Some(now + 2 * AGAIN), "told once");
        l.run(now + 2 * AGAIN, &mut out);
        assert!(matches!(&out[..], [Msg::Log(t)] if t == "the part could start now"), "{out:?}");
        // from here on it is the part itself
        assert!(l.due().is_none() && l.fd().is_some() && l.name() == "part");
        l.ready(now, &mut out);
        assert!(matches!(&out[1..], [Msg::Log(t)] if t == "from the part"), "{out:?}");
    }
}
