//! Findings become alerts: timestamped, redacted, explained, written one JSON object per line exactly as the Go daemon
//! writes them (Go: internal/alert).

use crate::attack;
use crate::detect::text::redact_credentials;
use crate::event::{Fields, Finding, Severity};
use crate::explain::{self, Text};
use crate::gojson::{self, FromGo, ObjectWriter, Value};
use crate::gotime::Time;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::Arc;

/// The `error_code`s of the alerts when root's unit could not be asked for something, and when the alert log is not written.
pub const CODE_NOT_ASKED: &str = "root_request_failed";
pub const CODE_UNWRITTEN: &str = "alert_log_unwritable";

/// A finding plus the time Heimdall raised it.
#[derive(Clone, Debug, PartialEq)]
pub struct Alert {
    pub time: Time,
    pub detector_id: String,
    pub severity: Severity,
    pub summary: String,
    pub source: String,
    pub session_id: String,
    pub event_kind: String,
    pub event_text: String,
    pub fields: Fields,
    /// ATT&CK technique IDs the detector watches for (crate::attack): what it looks for, never that a technique is covered
    pub attack: Vec<String>,
    pub explain: Option<Text>,
}

/// The fixed explanation and the ATT&CK tags (with their names in the explanation).
fn explained(mut a: Alert) -> Alert {
    let mut t = explain::for_alert(&a.detector_id, &a.event_kind, a.severity.as_str(), &a.fields);
    a.attack = attack::tags_for(&a.detector_id, &a.event_kind, &a.fields);
    t.attack = attack::names(&a.attack);
    a.explain = Some(t);
    a
}

/// Event fields that stay in memory: the detectors see them, no alert carries them into the log, the journal, the API or
/// the mesh. A new connection's `name` is the name the program looked up (sources::dnsnames, HEI-47): the sites I visit.
pub const MEMORY_ONLY: &[(&str, &str)] = &[("new_connection", "name")];

impl Alert {
    /// The alert for a finding, every text redacted (a detected secret must not travel into the log, journal or API), the
    /// memory-only fields left out.
    pub fn from_finding(f: &Finding) -> Alert {
        let kept = |k: &str| !MEMORY_ONLY.contains(&(f.event.kind.as_str(), k));
        let fields = f.event.fields.iter().filter(|(k, _)| kept(k)).map(|(k, v)| (k.clone(), redact_credentials(v))).collect();
        explained(Alert {
            time: Time::now(),
            detector_id: f.detector_id.clone(),
            severity: f.severity,
            summary: redact_credentials(&f.summary),
            source: f.event.source.clone(),
            session_id: f.event.session_id.clone(),
            event_kind: f.event.kind.clone(),
            event_text: redact_credentials(&f.event.text),
            fields,
            attack: Vec::new(),
            explain: None,
        })
    }

    /// An alert about Heimdall's own integration with another component (detector "integration").
    pub fn integration(code: &str, summary: &str, remedy: &str, fields: &Fields) -> Alert {
        let mut f = Fields::from([("error_code".to_string(), code.to_string()), ("remedy".to_string(), remedy.to_string())]);
        f.extend(fields.iter().map(|(k, v)| (k.clone(), v.clone())));
        explained(Alert {
            time: Time::now(),
            detector_id: "integration".into(),
            severity: Severity::Warning,
            summary: format!("{code}: {summary} (remedy: {remedy})"),
            source: "heimdall".into(),
            session_id: String::new(),
            event_kind: "integration_error".into(),
            event_text: String::new(),
            fields: f,
            attack: Vec::new(),
            explain: None,
        })
    }

    /// The alert when root's unit could not be asked for what heimdalld may not do itself (`request`: contain, hold or copy).
    pub fn not_asked(request: &str, what: &str, why: &str, remedy: &str) -> Alert {
        let fields = Fields::from([("request".to_string(), request.to_string())]);
        Alert::integration(CODE_NOT_ASKED, &format!("{what}: {why}"), remedy, &fields)
    }

    /// One line of the alert log, as Go's json.Encoder writes it (without the newline).
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512 + self.event_text.len());
        let mut w = ObjectWriter::new(&mut out);
        w.str("time", &self.time.rfc3339_nano());
        w.str("detector_id", &self.detector_id);
        w.str("severity", self.severity.as_str());
        w.str("summary", &self.summary);
        w.str("source", &self.source);
        if !self.session_id.is_empty() {
            w.str("session_id", &self.session_id);
        }
        w.str("event_kind", &self.event_kind);
        w.str("event_text", &self.event_text);
        if !self.fields.is_empty() {
            w.map("fields", &self.fields);
        }
        if !self.attack.is_empty() {
            let o = w.key("attack");
            o.push('[');
            for (i, id) in self.attack.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                gojson::write_str(o, id);
            }
            o.push(']');
        }
        if let Some(t) = &self.explain {
            let o = w.key("explain");
            let mut e = ObjectWriter::new(o);
            e.str("what", &t.what);
            e.str("serious", &t.serious);
            e.str("done", &t.done);
            e.str("do", &t.r#do);
            if !t.attack.is_empty() {
                let o = e.key("attack");
                o.push('[');
                for (i, r) in t.attack.iter().enumerate() {
                    if i > 0 {
                        o.push(',');
                    }
                    let mut ro = ObjectWriter::new(o);
                    ro.str("id", &r.id);
                    ro.str("name", &r.name);
                    ro.end();
                }
                o.push(']');
            }
            e.end();
        }
        w.end();
        out
    }

    /// Whether both say the same thing: an alert about something that stands (`since`) comes again at every start of heimdalld.
    fn repeats(&self, o: &Alert) -> bool {
        let of = |a: &Alert| a.fields.get("since").cloned().unwrap_or_else(|| a.time.rfc3339_nano());
        self.detector_id == o.detector_id
            && self.event_kind == o.event_kind
            && self.session_id == o.session_id
            && self.summary == o.summary
            && self.event_text == o.event_text
            && of(self) == of(o)
    }

    /// Reads one alert line (as the Go daemon or this one wrote it).
    pub fn from_json(line: &[u8]) -> Result<Alert, gojson::Error> {
        let mut r = AlertJson::default();
        r.read_into(&gojson::parse(line)?, "")?;
        let severity = Severity::parse(&r.severity).ok_or_else(|| gojson::Error(format!("unknown severity {:?}", r.severity)))?;
        let explain = match &r.explain {
            Value::Null => None,
            v => {
                let mut t = TextJson::default();
                t.read_into(v, "explain")?;
                Some(Text { what: t.what, serious: t.serious, done: t.done, r#do: t.r#do, attack: t.attack })
            }
        };
        Ok(Alert {
            time: r.time,
            detector_id: r.detector_id,
            severity,
            summary: r.summary,
            source: r.source,
            session_id: r.session_id,
            event_kind: r.event_kind,
            event_text: r.event_text,
            fields: r.fields,
            attack: r.attack,
            explain,
        })
    }
}

#[derive(Default)]
struct AlertJson {
    time: Time,
    detector_id: String,
    severity: String,
    summary: String,
    source: String,
    session_id: String,
    event_kind: String,
    event_text: String,
    fields: Fields,
    attack: Vec<String>,
    explain: Value,
}
crate::go_struct!(AlertJson {
    time: "time",
    detector_id: "detector_id",
    severity: "severity",
    summary: "summary",
    source: "source",
    session_id: "session_id",
    event_kind: "event_kind",
    event_text: "event_text",
    fields: "fields",
    attack: "attack",
    explain: "explain",
});

#[derive(Default)]
struct TextJson {
    what: String,
    serious: String,
    done: String,
    r#do: String,
    attack: Vec<attack::Ref>,
}
crate::go_struct!(TextJson { what: "what", serious: "serious", done: "done", r#do: "do", attack: "attack" });

/// Receives every alert the engine raises.
pub trait Sink: Send {
    fn write(&mut self, a: &Alert) -> std::io::Result<()>;
}

/// One JSON object per line to a writer (stdout, or the alert log opened for appending).
pub struct WriterSink<W: Write + Send> {
    w: W,
}

impl<W: Write + Send> WriterSink<W> {
    pub fn new(w: W) -> Self {
        WriterSink { w }
    }
}

impl<W: Write + Send> Sink for WriterSink<W> {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        let mut line = a.to_json();
        line.push('\n');
        // one write per line, so a reader following the file never sees half an alert
        self.w.write_all(line.as_bytes())?;
        self.w.flush()
    }
}

/// The alert log could not be written: why, and how many alerts are not in it since that was last asked. None: it works.
pub type Unwritten = Arc<std::sync::Mutex<Option<(String, usize)>>>;

/// The alert log: a line for each alert. One that cannot be written is missing there, and `unwritten` says so; the next is tried
/// again, with the log opened anew when it is not open (HEI-147).
pub struct LogSink {
    path: String,
    log: Option<std::fs::File>,
    /// The last line was cut off (a full disk): the next one begins on a line of its own.
    torn: bool,
    pub unwritten: Unwritten,
}

impl LogSink {
    pub fn open(path: &str) -> LogSink {
        let mut s = LogSink { path: path.into(), log: None, torn: false, unwritten: Unwritten::default() };
        if let Err(e) = s.ready() {
            s.failed(&e, 0);
        }
        s
    }

    fn ready(&mut self) -> std::io::Result<&mut std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        if self.log.is_none() {
            #[expect(clippy::disallowed_methods, reason = "in our own folder, or where root's config says")]
            let log = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&self.path)?;
            self.log = Some(log);
            self.torn |= cut_off(&self.path);
        }
        Ok(self.log.as_mut().expect("just opened"))
    }

    fn failed(&self, e: &std::io::Error, more: usize) {
        let mut u = self.unwritten.lock().unwrap_or_else(|p| p.into_inner());
        let missing = u.take().map_or(0, |(_, n)| n);
        *u = Some((crate::sources::go_errno(e), missing + more));
    }

    fn append(&mut self, line: &str) -> std::io::Result<()> {
        let torn = self.torn;
        let log = self.ready()?;
        let whole = if torn { format!("\n{line}") } else { line.to_string() };
        let mut left = whole.as_bytes();
        while !left.is_empty() {
            match log.write(left) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => left = &left[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.torn = torn || left.len() < whole.len();
                    return Err(e);
                }
            }
        }
        self.torn = false;
        Ok(())
    }
}

/// Whether the log's last line has no end: the run before could not write it whole.
fn cut_off(path: &str) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut last = *b"\n";
    let _ = crate::safefs::open_file(path).and_then(|(mut f, _)| {
        f.seek(SeekFrom::End(-1))?; // (an empty one has none)
        f.read_exact(&mut last)
    });
    last != *b"\n"
}

impl Sink for LogSink {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        let done = self.append(&(a.to_json() + "\n"));
        if let Err(e) = &done {
            self.failed(e, 1);
        }
        done
    }
}

/// How many alerts were raised since the start, and the bell rung at each: whoever waits for the next alert waits on this,
/// not on the ring (GET /v1/alerts/wait).
pub type Watch = std::sync::Arc<(std::sync::Mutex<u64>, std::sync::Condvar)>;

/// What of the alert log comes back into the list when heimdalld starts: critical alerts only, so many, no older, and looked for in the
/// log's last bytes alone (it is never cut, and an alert can be long).
const BACK: usize = 100;
const BACK_DAYS: i64 = 30;
const BACK_BYTES: u64 = 8 << 20;

/// The last N alerts, newest first on reading (for the status API).
pub struct Ring {
    buf: VecDeque<Arc<Alert>>,
    size: usize,
    watch: Watch,
}

impl Ring {
    pub fn new(size: i64) -> Ring {
        let size = size.max(1) as usize;
        Ring { buf: VecDeque::with_capacity(size.min(64)), size, watch: Watch::default() }
    }

    /// The count of alerts raised and its bell, to wait on without holding the ring.
    pub fn watch(&self) -> Watch {
        self.watch.clone()
    }

    /// Puts back the critical alerts from before this start, out of the alert log: one raised while nobody was signed in is still
    /// listed after a restart of the computer (HEI-127). They were raised before, so they do not count for `watch`. Sarina's evals'
    /// (practice) stay away, and a damaged line is passed over.
    pub fn restore(&mut self, log: &str, now: Time) -> std::io::Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        let (mut f, size) = crate::safefs::open_file(log)?;
        let from = size.saturating_sub(BACK_BYTES);
        f.seek(SeekFrom::Start(from))?;
        let mut text = Vec::new();
        f.take(BACK_BYTES).read_to_end(&mut text)?;
        // the first line is cut off, unless the log begins with it
        let whole = if from == 0 { 0 } else { text.iter().position(|b| *b == b'\n').map_or(text.len(), |i| i + 1) };
        let day = 86_400 * 1_000_000_000;
        let (oldest, newest) = (now.add(-BACK_DAYS * day), now.add(day));
        let mut back: Vec<Alert> = Vec::new();
        for line in text[whole..].rsplit(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            if back.len() == BACK.min(self.size) {
                break;
            }
            let Ok(a) = Alert::from_json(line) else { continue };
            let wanted = a.severity == Severity::Critical && a.fields.get("practice").map(String::as_str) != Some("1");
            if wanted && a.time.after(&oldest) && a.time.before(&newest) && !back.iter().any(|b| b.repeats(&a)) {
                back.push(a);
            }
        }
        for a in back {
            self.buf.push_front(Arc::new(a));
        }
        while self.buf.len() > self.size {
            self.buf.pop_front();
        }
        Ok(())
    }

    /// Up to n most recent alerts, newest first (n <= 0: all). They are the ring's own: each may hold 64 KiB of text.
    pub fn recent(&self, n: i64) -> Vec<Arc<Alert>> {
        let n = if n <= 0 || n as usize > self.buf.len() { self.buf.len() } else { n as usize };
        self.buf.iter().rev().take(n).cloned().collect()
    }
}

impl Sink for Ring {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        // what still stands is told again after a start, and may be back from before it
        if a.fields.contains_key("since") {
            self.buf.retain(|o| !o.repeats(a));
        }
        if self.buf.len() == self.size {
            self.buf.pop_front();
        }
        self.buf.push_back(Arc::new(a.clone()));
        let (count, bell) = &*self.watch;
        *count.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        bell.notify_all();
        Ok(())
    }
}

/// Fans one alert out to several sinks, going on past a failed one.
pub struct MultiSink {
    pub sinks: Vec<Box<dyn Sink>>,
}

impl Sink for MultiSink {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        let mut first = None;
        for s in &mut self.sinks {
            if let Err(e) = s.write(a) {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }
}

impl<S: Sink + ?Sized> Sink for std::sync::Arc<std::sync::Mutex<S>> {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        match self.lock() {
            Ok(mut s) => s.write(a),
            Err(p) => p.into_inner().write(a),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;

    #[test]
    fn writes_go_field_order_and_omits_empty() {
        let e = Event { source: "agent-session".into(), kind: "message".into(), text: "hi <b>".into(), ..Default::default() };
        let mut a = Alert::from_finding(&Finding::new("invisible-unicode", Severity::Warning, "s".into(), &e));
        a.time = Time::parse_rfc3339("2026-11-10T01:02:03.5Z").unwrap();
        let j = a.to_json();
        assert!(j.starts_with(r#"{"time":"2026-11-10T01:02:03.5Z","detector_id":"invisible-unicode","severity":"warning","summary":"s","source":"agent-session","event_kind":"message","event_text":"hi "#), "{j}");
        assert!(j.contains(concat!("hi ", "\\u003cb", "\\u003e", r#"","explain":{"what":"#)), "{j}");
        let back = Alert::from_json(j.as_bytes()).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn redacts_every_text() {
        let e = Event {
            text: "aws AKIAABCDEFGHIJKLMNOP".into(),
            fields: Fields::from([("k".to_string(), "AKIAABCDEFGHIJKLMNOP".to_string())]),
            ..Default::default()
        };
        let a = Alert::from_finding(&Finding::new("credential-shape", Severity::Critical, "AKIAABCDEFGHIJKLMNOP".into(), &e));
        assert_eq!(a.event_text, "aws AKIA…[redacted]");
        assert_eq!(a.summary, "AKIA…[redacted]");
        assert_eq!(a.fields["k"], "AKIA…[redacted]");
    }

    /// HEI-47: a new connection's looked-up name stays in memory; another event's `name` (a device on the network) is kept.
    #[test]
    fn leaves_memory_only_fields_out() {
        let fields = Fields::from([("name".to_string(), "www.example.com".to_string()), ("remote_addr".to_string(), "192.0.2.10".into())]);
        let e = Event { kind: "new_connection".into(), fields: fields.clone(), ..Default::default() };
        let a = Alert::from_finding(&Finding::new("connection-watch", Severity::Info, "curl connected to 192.0.2.10:443".into(), &e));
        assert!(!a.fields.contains_key("name") && !a.to_json().contains("example.com"), "{}", a.to_json());
        assert_eq!(a.fields["remote_addr"], "192.0.2.10");
        let e = Event { kind: "lan_device_changed".into(), fields, ..Default::default() };
        let a = Alert::from_finding(&Finding::new("lan-watch", Severity::Info, "s".into(), &e));
        assert_eq!(a.fields["name"], "www.example.com", "another event's name was dropped");
    }

    /// HEI-127: what comes back out of the log, and what does not.
    #[test]
    fn critical_alerts_come_back_after_a_restart() {
        let log = std::env::temp_dir().join(format!("heimdall-alerts-back-{}", std::process::id())).display().to_string();
        let now = Time::parse_rfc3339("2026-12-28T20:00:00Z").unwrap();
        let raised = |summary: &str, severity, time: &str, fields: &[(&str, &str)]| {
            let fields = fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let mut a = Alert::from_finding(&Finding::new("d", severity, summary.into(), &Event { fields, ..Default::default() }));
            a.time = Time::parse_rfc3339(time).unwrap();
            a
        };
        let critical = |summary: &str, time: &str, fields: &[(&str, &str)]| raised(summary, Severity::Critical, time, fields);
        let since = [("since", "2026-12-20T00:00:00Z")];
        let alerts = [
            critical("too old", "2026-11-27T20:00:00Z", &[]),
            critical("two weeks", "2026-12-14T20:00:00Z", &[]),
            critical("stands", "2026-12-20T00:00:00Z", &since),
            raised("a warning", Severity::Warning, "2026-12-27T20:00:00Z", &[]),
            critical("an eval", "2026-12-27T20:00:01Z", &[("practice", "1")]),
            critical("stands", "2026-12-28T08:00:00Z", &since),
            critical("today", "2026-12-28T09:00:00Z", &[]),
            critical("a clock far ahead", "2027-12-28T09:00:00Z", &[]),
        ];
        let lines: Vec<String> = alerts.iter().map(|a| a.to_json()).collect();
        // cut off by a crash, and gone on after it
        std::fs::write(&log, format!("{}\n{}\n{{\"time\":\"2026-12-2\n", lines.join("\n"), "no JSON")).unwrap();
        let listed = |r: &Ring| r.recent(0).iter().map(|a| a.summary.clone()).collect::<Vec<_>>();
        let mut r = Ring::new(500);
        r.restore(&log, now).unwrap();
        assert_eq!(listed(&r), ["today", "stands", "two weeks"]);
        assert_eq!(*r.watch().0.lock().unwrap(), 0, "none was raised since the start");
        assert_eq!(*r.recent(0)[0], alerts[6], "as it was");
        // found again at this start, it is there once; one that stands anew is another one
        r.write(&critical("stands", "2026-12-28T20:01:00Z", &since)).unwrap();
        assert_eq!(listed(&r), ["stands", "today", "two weeks"]);
        r.write(&critical("stands", "2026-12-28T21:00:00Z", &[("since", "2026-12-28T21:00:00Z")])).unwrap();
        assert_eq!(listed(&r), ["stands", "stands", "today", "two weeks"]);
        // the newest of many, in their order; a small list takes no more than it holds
        let many: Vec<String> = (0..60 * 24)
            .map(|m| critical(&format!("{m}"), &format!("2026-12-28T{:02}:{:02}:00Z", m / 60 % 20, m % 60), &[]).to_json())
            .collect();
        std::fs::write(&log, many.join("\n") + "\n").unwrap();
        for (size, back) in [(500, 100), (7, 7)] {
            let mut r = Ring::new(size);
            r.restore(&log, now).unwrap();
            assert_eq!(listed(&r), (1440 - back..1440).rev().map(|m| m.to_string()).collect::<Vec<_>>());
        }
        // of a long log only the end is read, from the first whole line on
        let long = "x".repeat(60_000);
        let far: Vec<String> = (0..200).map(|m| critical(&format!("{m} {long}"), "2026-12-28T09:00:00Z", &[]).to_json()).collect();
        std::fs::write(&log, far.join("\n") + "\n").unwrap();
        let mut r = Ring::new(500);
        r.restore(&log, now).unwrap();
        let back = listed(&r);
        assert!(back[0].starts_with("199 ") && (50..=100).contains(&back.len()), "{}", back.len());
        std::fs::remove_file(&log).unwrap();
        assert!(r.restore(&log, now).is_err());
    }

    #[test]
    fn ring_keeps_the_newest() {
        let mut r = Ring::new(2);
        for d in ["a", "b", "c"] {
            let mut a = Alert::integration(d, "x", "y", &Fields::new());
            a.detector_id = d.into();
            r.write(&a).unwrap();
        }
        let ids: Vec<_> = r.recent(0).iter().map(|a| a.detector_id.clone()).collect();
        assert_eq!(ids, ["c", "b"]);
    }
}
