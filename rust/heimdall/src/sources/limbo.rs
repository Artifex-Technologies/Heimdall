//! Limbo's events.jsonl (Go: internal/sources/limbosource): complete lines only, from a kept offset (the Go daemon's offset
//! file, a decimal number), back to the top when the file shrinks.

use super::{Msg, Source};
use crate::event::{Event, Fields};
use crate::gojson::{self, FromGo};
use crate::gotime::Time;
use std::io::{Read, Seek, SeekFrom};
use std::time::{Duration, Instant};

const MAX_LINE: usize = 1 << 20;
/// The most read in one look; the rest is for the next.
const MAX_LOOK: u64 = 4 << 20;

#[derive(Default)]
struct Record {
    time: Time,
    kind: String,
    guest: String,
    detail: Fields,
}
crate::go_struct!(Record { time: "time", kind: "kind", guest: "guest", detail: "detail" });

/// What Limbo says about the password and not of one: in the text these stand without "=", so that the search for written-down
/// passwords doesn't take them for one. Only these exact values: anything else in the same place is looked at.
const NO_PASSWORD: [(&str, &str); 3] = [("password", "not asked: no network"), ("ask_password", "true"), ("ask_password", "false")];

/// One line of Limbo's log as an event; None for a line that does not read or lacks a kind or guest.
pub fn parse_line(line: &[u8]) -> Option<Event> {
    if line.len() > MAX_LINE {
        return None;
    }
    let mut r = Record::default();
    r.read_into(&gojson::parse(line).ok()?, "").ok()?;
    if r.kind.is_empty() || r.guest.is_empty() {
        return None;
    }
    let mut text = format!("limbo {} guest={}", r.kind, r.guest);
    for (k, v) in &r.detail {
        let is = if NO_PASSWORD.contains(&(k.as_str(), v.as_str())) { ' ' } else { '=' };
        text.push_str(&format!(" {k}{is}{v}"));
    }
    let mut fields = r.detail;
    fields.insert("guest".into(), r.guest); // set last so a detail key can never spoof it
    Some(Event { source: "limbo".into(), session_id: String::new(), time: r.time, kind: r.kind, text, fields })
}

pub struct Watcher {
    path: String,
    state_path: String,
    offset: u64,
    started: bool,
    from_start: bool,
    pub skipped: usize,
    /// The offset file does not have the offset yet.
    dirty: bool,
    /// The last failure to write the offset file, reported after the events of the next look.
    pub save_error: Option<std::io::Error>,
}

impl Watcher {
    pub fn new(path: &str, state_path: &str, from_start: bool) -> Watcher {
        let mut w = Watcher {
            path: path.into(),
            state_path: state_path.into(),
            offset: 0,
            started: false,
            from_start,
            skipped: 0,
            dirty: false,
            save_error: None,
        };
        if !state_path.is_empty() {
            if let Ok(s) = crate::state::read_text(state_path) {
                if let Some(n) = crate::gotext::atoi(crate::gotext::trim_space(&s)).filter(|n| *n >= 0) {
                    w.offset = n as u64;
                    w.started = true;
                }
            }
        }
        w
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    fn save(&mut self) -> std::io::Result<()> {
        if !std::mem::take(&mut self.dirty) || self.state_path.is_empty() {
            return Ok(());
        }
        if let Some(dir) = std::path::Path::new(&self.state_path).parent() {
            std::fs::create_dir_all(dir)?;
        }
        crate::state::write_atomic(&self.state_path, self.offset.to_string().as_bytes(), 0o600)
    }

    pub fn poll(&mut self) -> std::io::Result<Vec<Event>> {
        let found = self.look();
        self.keep();
        found
    }

    /// Writes how far it was read. As in Go, what was read counts even when that could not be written.
    fn keep(&mut self) {
        if let Err(e) = self.save() {
            self.save_error = Some(e);
        }
    }

    /// As `poll`, and how far it came is not kept yet.
    fn look(&mut self) -> std::io::Result<Vec<Event>> {
        let (mut f, size) = match crate::safefs::open_file(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        if !self.started {
            self.started = true;
            if !self.from_start {
                self.offset = size;
                self.dirty = true;
                return Ok(Vec::new());
            }
        }
        if size < self.offset {
            self.offset = 0;
        }
        if size == self.offset {
            return Ok(Vec::new());
        }
        f.seek(SeekFrom::Start(self.offset))?;
        let mut buf = Vec::new();
        f.take((size - self.offset).min(MAX_LOOK)).read_to_end(&mut buf)?;
        let mut events = Vec::new();
        let end = match buf.iter().rposition(|&c| c == b'\n') {
            Some(end) => end,
            // a line without an end, longer than any of Limbo's: passed over piece by piece, or nothing after it would be read
            None if buf.len() as u64 == MAX_LOOK => {
                self.skipped += 1;
                self.offset += MAX_LOOK;
                self.dirty = true;
                return Ok(events);
            }
            None => return Ok(events),
        };
        for line in buf[..end].split(|&c| c == b'\n') {
            if crate::gotext::trim_space(&crate::gotext::lossy(line)).is_empty() {
                continue;
            }
            match parse_line(line) {
                Some(e) => events.push(e),
                None => self.skipped += 1,
            }
        }
        self.offset += end as u64 + 1;
        self.dirty = true;
        Ok(events)
    }
}

/// Limbo's log on the daemon's loop, looked at every interval (Limbo bounds how often it writes).
pub struct LimboSource {
    pub w: Watcher,
    interval: Duration,
    next: Instant,
}

impl LimboSource {
    pub fn new(w: Watcher, interval: Duration) -> LimboSource {
        LimboSource { w, interval, next: Instant::now() }
    }
}

impl Source for LimboSource {
    fn name(&self) -> &'static str {
        "limbo"
    }
    fn due(&self) -> Option<Instant> {
        Some(self.next)
    }
    fn run(&mut self, now: Instant, out: &mut Vec<Msg>) {
        self.next = now + self.interval;
        match self.w.look() {
            Ok(events) => {
                out.extend(events.into_iter().map(Msg::LimboEvent));
                if let Some(e) = self.w.save_error.take() {
                    out.push(Msg::Log(format!("limbo event log poll error: {}", super::go_errno(&e))));
                }
            }
            Err(e) => out.push(Msg::Log(format!("limbo event log poll error: {}", super::go_errno(&e)))),
        }
    }
    fn taken(&mut self) {
        self.w.keep();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::text::CredentialDetector;
    use crate::event::Detector;

    #[test]
    fn a_start_that_asked_for_no_password_is_not_a_password() {
        let line = |key: &str, value: &str| {
            let detail = serde_json::json!({"action": "start", key: value, "user": "ada"});
            let record = serde_json::json!({"time": "2027-01-01T20:00:00Z", "kind": "instance.request", "guest": "lab", "detail": detail});
            parse_line(record.to_string().as_bytes()).unwrap()
        };
        let found = |e: &Event| CredentialDetector::new().inspect(e).len();
        let e = line("password", "not asked: no network");
        assert_eq!(e.text, "limbo instance.request guest=lab action=start password not asked: no network user=ada");
        assert_eq!(e.fields["password"], "not asked: no network");
        assert_eq!(found(&e), 0);
        for value in ["true", "false"] {
            assert_eq!(found(&line("ask_password", value)), 0);
        }
        for value in ["correct-horse", "not asked: no network correct-horse", "true"] {
            assert_eq!(found(&line("password", value)), 1, "{value}");
        }
        assert_eq!(found(&line("ask_password", "correct-horse")), 1);
    }
}
