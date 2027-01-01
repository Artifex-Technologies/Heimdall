//! Runs each event through every detector in order, then verification, the tool rules and maintenance softening, and hands
//! the alerts to the sink (Go: internal/engine). One thread owns the engine: sources send their events to it, so every
//! detector sees one event at a time, in the order they arrived, with no locks.

use crate::alert::{Alert, Sink};
use crate::daemon::LogOnce;
use crate::event::{Detector, Event, Fields, Finding, Severity};
use crate::gotext::quote;
use crate::maintenance;
use crate::sources::later::{CODE_FAULT, FAULT_REMEDY};
use crate::toolrules::Policy;
use crate::verify;
use std::time::Instant;

pub struct Engine {
    detectors: Vec<Box<dyn Detector>>,
    sink: Box<dyn Sink>,
    window: Option<maintenance::Watcher>,
    softened: Vec<String>,
    tools: Option<Policy>,
    /// The detectors whose fault was told.
    told: LogOnce,
    /// A detector panicked: not everything was checked.
    pub faulty: bool,
    /// Where a failed write or a detector that panicked is reported (the daemon's log).
    pub log: Box<dyn FnMut(&str) + Send>,
}

impl Engine {
    pub fn new(sink: Box<dyn Sink>, detectors: Vec<Box<dyn Detector>>) -> Engine {
        Engine {
            detectors,
            sink,
            window: None,
            softened: Vec::new(),
            tools: None,
            told: LogOnce::default(),
            faulty: false,
            log: Box::new(|m| eprintln!("heimdalld-rs: {m}")),
        }
    }

    /// Softens findings of the named detectors to info while a maintenance window is open.
    pub fn set_maintenance(&mut self, w: maintenance::Watcher, detectors: &[String]) {
        self.window = Some(w);
        self.softened = detectors.to_vec();
    }

    /// Puts the security-tool rules in force (after verification, before softening).
    pub fn set_tool_rules(&mut self, p: Policy) {
        self.tools = Some(p);
    }

    /// One event through every detector, in registration order.
    pub fn handle(&mut self, ev: &Event) {
        for i in 0..self.detectors.len() {
            // A detector that panics on some input loses that event, not the daemon (Go would crash the whole process), and it is told.
            //
            // It gets the next event as it is, not made anew. What it remembers are counters, times and names, each valid by itself
            // wherever it stopped, and the one lock it shares goes on after a panic. Made anew it would forget which guests run without
            // their policy, what it has learned and what it has told, and whoever can make it panic could have that wiped.
            let d = &mut self.detectors[i];
            let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| d.inspect(ev)));
            let found = match found {
                Ok(f) => f,
                Err(_) => {
                    let id = self.detectors[i].id();
                    self.fault(id, &ev.kind);
                    continue;
                }
            };
            for f in found {
                let f = verify::apply(f);
                match &mut self.tools {
                    None => self.write(f),
                    Some(p) => {
                        for g in p.apply(f) {
                            self.write(g);
                        }
                    }
                }
            }
        }
    }

    /// Every fault is in the log; the alert comes once an hour at most for each detector, however many such events somebody sends.
    fn fault(&mut self, id: &str, kind: &str) {
        self.faulty = true;
        (self.log)(&format!("detector {id} panicked on an event of kind {}; the event was skipped for it", quote(kind)));
        if !self.told.first(id, Instant::now()) {
            return;
        }
        let what = format!(
            "a fault in heimdalld kept the detector {id} from checking an event of kind {}: what it looks for may be missed there; \
             every other detector has the event, and this one goes on with the next",
            quote(kind)
        );
        let path = Fields::from([("path".to_string(), format!("the detector {id}"))]);
        self.put(&Alert::integration(CODE_FAULT, &what, FAULT_REMEDY, &path));
    }

    fn write(&mut self, mut f: Finding) {
        crate::watchdog::alive(); // (one message can be 32 MiB, and each alert about it takes a second)
        if f.severity != Severity::Info && !f.firm && self.softened.contains(&f.detector_id) {
            if let Some(w) = self.window.as_ref().and_then(maintenance::Watcher::active) {
                f.severity = Severity::Info;
                f.summary = format!("[maintenance: {}] {}", w.reason, f.summary);
            }
        }
        self.put(&Alert::from_finding(&f));
    }

    fn put(&mut self, a: &Alert) {
        if let Err(e) = self.sink.write(a) {
            (self.log)(&format!("alert sink write failed: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Counts the messages and has a finding for each; panics on "bad", after it has counted.
    struct Made(&'static str, usize);
    impl Detector for Made {
        fn id(&self) -> &'static str {
            self.0
        }
        fn inspect(&mut self, e: &Event) -> Vec<Finding> {
            self.1 += 1;
            assert!(e.text != "bad" || self.0 == "sound", "a fault, on purpose");
            vec![Finding::new(self.0, Severity::Info, format!("{} {}", e.text, self.1), e)]
        }
    }

    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<Alert>>>);
    impl Sink for Kept {
        fn write(&mut self, a: &Alert) -> std::io::Result<()> {
            self.0.lock().unwrap().push(a.clone());
            Ok(())
        }
    }

    /// HEI-149: the others have the event, the fault is told once of each detector, and what the detector remembers stays.
    #[test]
    fn a_detector_that_panics_is_told_and_goes_on() {
        let kept = Kept::default();
        let mut eng =
            Engine::new(Box::new(kept.clone()), vec![Box::new(Made("one", 0)), Box::new(Made("two", 0)), Box::new(Made("sound", 0))]);
        let lines: Arc<Mutex<usize>> = Arc::default();
        let l = lines.clone();
        eng.log = Box::new(move |_| *l.lock().unwrap() += 1);
        let mut handle = |text: &str| {
            eng.handle(&Event { kind: "message".into(), text: text.into(), ..Default::default() });
            let said = std::mem::take(&mut *kept.0.lock().unwrap());
            (said, eng.faulty)
        };
        let words = |said: &[Alert]| said.iter().map(|a| format!("{}: {}", a.detector_id, a.summary)).collect::<Vec<_>>();
        let (said, faulty) = handle("good");
        assert_eq!((words(&said), faulty), (vec!["one: good 1".into(), "two: good 1".into(), "sound: good 1".into()], false));

        let (said, faulty) = handle("bad");
        assert!(faulty);
        assert_eq!(said.iter().map(|a| a.detector_id.as_str()).collect::<Vec<_>>(), ["integration", "integration", "sound"]);
        for (a, id) in said.iter().zip(["one", "two"]) {
            assert_eq!(
                (a.fields["error_code"].as_str(), a.fields["path"].as_str()),
                ("daemon_fault", format!("the detector {id}").as_str())
            );
            assert!(a.severity == Severity::Warning && a.summary.contains("an event of kind \"message\""), "{}", a.summary);
            assert!(a.explain.as_ref().unwrap().what.starts_with("A part of Heimdall itself failed"), "{:?}", a.explain);
        }
        for n in 3..50 {
            assert_eq!(words(&handle("bad").0), [format!("sound: bad {n}")], "told once");
        }
        assert_eq!(*lines.lock().unwrap(), 2 * 48, "the log has each");
        assert_eq!(words(&handle("good").0), ["one: good 50", "two: good 50", "sound: good 50"]);
    }
}
