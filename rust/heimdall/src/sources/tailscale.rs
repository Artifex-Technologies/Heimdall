//! Tailscale's posture (HEI-13, the remote-access watch's phase 3). Where Tailscale is installed, every five minutes Heimdall
//! asks it (`tailscale status --json`, `tailscale debug prefs`, `tailscale serve status --json`, on a thread of their own, so
//! a CLI that hangs never holds the daemon) and says:
//! - **Tailscale SSH on** (`RunSSH`): anyone the tailnet's rules allow can open a shell here; October 2026's flaws needed it.
//! - **Funnel**: a port of this computer published to the whole internet (`AllowFunnel` in the serve settings).
//! - **Serve**: a port shared with the tailnet.
//! - **The web interface** on (`RunWebClient`): Tailscale's settings page served to the tailnet.
//! - **A device new to the tailnet** (by its node id): on the first look the devices there are only remembered.
//!
//! Each is one `remote_access` event (provider tailscale) when it starts, and again only after it stopped and came back.
//! Nothing is changed in Tailscale; nothing leaves this computer. The version against Tailscale's advisories is not read.

use super::{Issue, Msg, Source};
use crate::event::{Event, Fields};
use crate::gojson::{self, Value};
use crate::gotime::Time;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

/// How often Tailscale is asked.
pub const EVERY: Duration = Duration::from_secs(5 * 60);
/// How long each of its commands may take.
const ANSWER_IN: Duration = Duration::from_secs(5);
/// The devices of the tailnet seen so far (their node ids), kept across restarts.
pub const PEERS_FILE: &str = "/var/lib/heimdall/tailscale-peers.json";

/// What Tailscale answered: its three documents (None where a command did not answer).
#[derive(Clone, Debug, Default)]
pub struct Answers {
    pub status: Option<String>,
    pub prefs: Option<String>,
    pub serve: Option<String>,
}

/// A device of the tailnet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub os: String,
}

/// Tailscale's posture, read from its answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Posture {
    pub ssh: bool,
    pub web_client: bool,
    /// Host:port published to the internet, and shared with the tailnet only.
    pub funnel: Vec<String>,
    pub serve: Vec<String>,
    /// The tailnet's other devices; None when the status did not read (then no device is new or gone).
    pub peers: Option<Vec<Peer>>,
}

fn member<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) => m.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// A device's name as it may go into an alert: chosen by whoever set the device up, so only letters, digits, spaces and
/// `-_.()'`, at most 64.
fn plain(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric() || " -_.()'".contains(*c)).take(64).collect()
}

fn truthy(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(true)))
}

/// The serve settings' host:ports: those Funnel publishes, and every one served (TCP ports and web handlers), with the
/// foreground sessions' (`tailscale serve` in a terminal) folded in.
fn serve_parts(v: &Value, funnel: &mut BTreeSet<String>, served: &mut BTreeSet<String>) {
    if let Some(Value::Object(m)) = member(v, "AllowFunnel") {
        for (hp, on) in m {
            if matches!(on, Value::Bool(true)) {
                funnel.insert(hp.clone());
            }
        }
    }
    if let Some(Value::Object(m)) = member(v, "TCP") {
        served.extend(m.iter().map(|(port, _)| format!("port {port}")));
    }
    if let Some(Value::Object(m)) = member(v, "Web") {
        served.extend(m.iter().map(|(hp, _)| hp.clone()));
    }
    if let Some(Value::Object(m)) = member(v, "Foreground") {
        for (_, sub) in m {
            serve_parts(sub, funnel, served);
        }
    }
}

/// Reads Tailscale's answers. A document that does not read counts as saying nothing.
pub fn posture(a: &Answers) -> Posture {
    let doc = |t: &Option<String>| t.as_deref().and_then(|t| gojson::parse(t.as_bytes()).ok());
    let mut p = Posture::default();
    if let Some(prefs) = doc(&a.prefs) {
        p.ssh = truthy(member(&prefs, "RunSSH"));
        p.web_client = truthy(member(&prefs, "RunWebClient"));
    }
    if let Some(serve) = doc(&a.serve) {
        let (mut funnel, mut served) = (BTreeSet::new(), BTreeSet::new());
        serve_parts(&serve, &mut funnel, &mut served);
        p.funnel = funnel.into_iter().collect();
        // what Funnel publishes is said as Funnel; Serve is what only the tailnet reaches
        p.serve = served.into_iter().filter(|s| !p.funnel.iter().any(|f| f == s)).collect();
    }
    if let Some(status) = doc(&a.status) {
        let mut peers = vec![];
        if let Some(Value::Object(m)) = member(&status, "Peer") {
            for (key, v) in m {
                let id = text(member(v, "ID"));
                let name = plain(&text(member(v, "HostName")));
                peers.push(Peer { id: if id.is_empty() { key.clone() } else { id }, name, os: text(member(v, "OS")) });
            }
        }
        p.peers = Some(peers);
    }
    p
}

/// Asks Tailscale's CLI, each command within ANSWER_IN.
fn ask(program: &str) -> Answers {
    let run = |args: &[&str]| -> Option<String> {
        let mut c = Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let until = Instant::now() + ANSWER_IN;
        loop {
            match c.try_wait() {
                Ok(Some(s)) if s.success() => break,
                Ok(Some(_)) | Err(_) => return None,
                Ok(None) if Instant::now() >= until => {
                    let _ = c.kill();
                    let _ = c.wait();
                    return None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        let mut out = String::new();
        std::io::Read::read_to_string(&mut c.stdout.take()?, &mut out).ok()?;
        Some(out)
    };
    Answers { status: run(&["status", "--json"]), prefs: run(&["debug", "prefs"]), serve: run(&["serve", "status", "--json"]) }
}

/// The source: asks every EVERY while Tailscale is installed, and turns what changed into events.
pub struct TailscaleSource {
    /// Tailscale's CLI (a stand-in in tests).
    pub program: String,
    pub peers_file: PathBuf,
    next: Instant,
    pending: Option<Receiver<Answers>>,
    /// What is on now (so each is said once while it lasts).
    on: BTreeSet<String>,
    known: Option<BTreeSet<String>>,
    /// That it could not be asked was told, and it still cannot.
    told: bool,
}

impl TailscaleSource {
    pub fn new(program: &str, peers_file: &str) -> TailscaleSource {
        TailscaleSource {
            program: program.into(),
            peers_file: peers_file.into(),
            next: Instant::now() + Duration::from_secs(30),
            pending: None,
            on: BTreeSet::new(),
            known: None,
            told: false,
        }
    }

    fn load_known(&mut self) {
        if self.known.is_none() {
            self.known = crate::state::read(&self.peers_file).ok().and_then(|b| gojson::parse(&b).ok()).map(|v| match &v {
                Value::Array(a) => a.iter().map(|x| text(Some(x))).filter(|s| !s.is_empty()).collect(),
                _ => BTreeSet::new(),
            });
        }
    }

    fn save_known(&self) {
        if let Some(k) = &self.known {
            let mut out = String::new();
            gojson::write_value(&mut out, &Value::Array(k.iter().map(|id| Value::String(id.clone())).collect()));
            out.push('\n');
            let _ = crate::state::write_private(&self.peers_file, out.as_bytes());
        }
    }

    /// What changed since the last look, as events. The first time the devices are read they are only remembered.
    pub fn observe(&mut self, p: &Posture) -> Vec<Event> {
        let mut out = vec![];
        let mut now_on = BTreeSet::new();
        let mut say = |key: String, signal: &str, text: String, extra: &[(&str, &str)]| {
            if !self.on.contains(&key) {
                out.push(event(signal, text, extra));
            }
            now_on.insert(key);
        };
        if p.ssh {
            say("ssh".into(), "tailscale-ssh", "Tailscale SSH is on".into(), &[]);
        }
        if p.web_client {
            say("web".into(), "tailscale-webclient", "Tailscale's web interface is on (port 5252, for the tailnet)".into(), &[]);
        }
        for f in &p.funnel {
            say(format!("funnel|{f}"), "tailscale-funnel", format!("Tailscale Funnel publishes {f} to the internet"), &[("target", f)]);
        }
        for s in &p.serve {
            say(format!("serve|{s}"), "tailscale-serve", format!("Tailscale Serve shares {s} with the tailnet"), &[("target", s)]);
        }
        self.on = now_on;
        if let Some(peers) = &p.peers {
            self.load_known();
            match &mut self.known {
                None => {
                    // the first look: what is there is the owner's tailnet as it was
                    self.known = Some(peers.iter().map(|x| x.id.clone()).collect());
                }
                Some(known) => {
                    let new: Vec<&Peer> = peers.iter().filter(|x| !known.contains(&x.id)).collect();
                    for x in new {
                        let name = if x.name.is_empty() { "a device with no name".to_string() } else { x.name.clone() };
                        let os = if x.os.is_empty() { String::new() } else { format!(" ({})", x.os) };
                        out.push(event(
                            "tailscale-new-peer",
                            format!("A device joined the tailnet: {name}{os}"),
                            &[("target", &x.id), ("peer_name", &x.name), ("peer_os", &x.os)],
                        ));
                        known.insert(x.id.clone());
                    }
                }
            }
            self.save_known();
        }
        out
    }
}

fn event(signal: &str, text: String, extra: &[(&str, &str)]) -> Event {
    let mut f = Fields::new();
    f.insert("provider".into(), "tailscale".into());
    f.insert("provider_name".into(), "Tailscale".into());
    f.insert("ra_kind".into(), "mesh-vpn".into());
    f.insert("signal".into(), signal.into());
    for (k, v) in extra {
        f.insert((*k).into(), (*v).into());
    }
    Event { source: "remote-access".into(), session_id: String::new(), time: Time::now(), kind: "remote_access".into(), text, fields: f }
}

impl Source for TailscaleSource {
    fn name(&self) -> &'static str {
        "tailscale"
    }
    fn due(&self) -> Option<Instant> {
        Some(self.next)
    }
    fn run(&mut self, now: Instant, out: &mut Vec<Msg>) {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(a) => {
                    self.pending = None;
                    self.next = now + EVERY;
                    let p = posture(&a);
                    out.extend(self.observe(&p).into_iter().map(Msg::Event));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => self.next = now + Duration::from_secs(2),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.next = now + EVERY;
                }
            }
            return;
        }
        self.next = now + EVERY;
        // only where Tailscale is installed
        if !std::path::Path::new(&self.program).exists() {
            return;
        }
        let (tx, rx) = channel();
        let program = self.program.clone();
        // (no thread for it: asked the next time, and nothing else ends for it)
        if let Err(e) = std::thread::Builder::new().name("tailscale".into()).spawn(move || drop(tx.send(ask(&program)))) {
            if !std::mem::replace(&mut self.told, true) {
                out.push(Msg::Issue(Issue {
                    code: super::later::CODE_OFF.into(),
                    path: "the watch over Tailscale's settings".into(),
                    detail: format!(
                        "Tailscale couldn't be asked ({}), so changes to its settings and new devices aren't seen",
                        super::go_errno(&e)
                    ),
                    remedy: "it's tried again every five minutes. To find out what's using up the threads or the memory: systemctl status heimdall"
                        .into(),
                }));
            }
            return;
        }
        self.told = false;
        self.pending = Some(rx);
        self.next = now + Duration::from_secs(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = r#"{"Version":"1.104.7","BackendState":"Running","Self":{"ID":"n100","HostName":"this","OS":"linux"},
        "Peer":{"nodekey:aa":{"ID":"n1","HostName":"tablet","OS":"iOS"},"nodekey:bb":{"ID":"n2","HostName":"phone","OS":"android"}}}"#;

    fn answers(status: &str, prefs: &str, serve: &str) -> Answers {
        Answers { status: Some(status.into()), prefs: Some(prefs.into()), serve: Some(serve.into()) }
    }

    #[test]
    fn a_recorded_posture_is_read() {
        let p = posture(&answers(
            STATUS,
            r#"{"RunSSH":true,"RunWebClient":false,"ShieldsUp":false}"#,
            r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"this.example.ts.net:443":{}},"AllowFunnel":{"this.example.ts.net:443":true},
                "Foreground":{"s1":{"TCP":{"8080":{}},"Web":{"this.example.ts.net:8080":{}}}}}"#,
        ));
        assert!(p.ssh && !p.web_client);
        assert_eq!(p.funnel, ["this.example.ts.net:443"]);
        assert_eq!(p.serve, ["port 443", "port 8080", "this.example.ts.net:8080"]);
        let names: Vec<&str> = p.peers.as_ref().unwrap().iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["tablet", "phone"]);
        // nothing served, and a status that does not read: no devices to compare
        let quiet = posture(&Answers { status: Some("not json".into()), prefs: Some("{}".into()), serve: Some("{}".into()) });
        assert_eq!(quiet, Posture::default());
    }

    #[test]
    fn a_funnel_or_a_new_device_gives_an_alert_once() {
        let d = std::env::temp_dir().join(format!("heimdall-tailscale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut s = TailscaleSource::new("/nonexistent/tailscale", d.join("peers.json").to_str().unwrap());
        let signals = |ev: &[Event]| ev.iter().map(|e| e.f("signal").to_string()).collect::<Vec<_>>();

        // the first look: the two devices are remembered, nothing is on
        let quiet = posture(&answers(STATUS, r#"{"RunSSH":false}"#, "{}"));
        assert!(s.observe(&quiet).is_empty());
        assert_eq!(std::fs::read_to_string(d.join("peers.json")).unwrap(), "[\"n1\",\"n2\"]\n");

        // Funnel turned on, and a third device: one event each
        let status3 =
            STATUS.replace(r#""nodekey:bb""#, r#""nodekey:cc":{"ID":"n3","HostName":"unknown-laptop","OS":"windows"},"nodekey:bb""#);
        let open = posture(&answers(&status3, r#"{"RunSSH":false}"#, r#"{"AllowFunnel":{"this.example.ts.net:443":true}}"#));
        let ev = s.observe(&open);
        assert_eq!(signals(&ev), ["tailscale-funnel", "tailscale-new-peer"]);
        assert_eq!(ev[1].text, "A device joined the tailnet: unknown-laptop (windows)");
        assert_eq!(ev[0].f("provider"), "tailscale");
        // the same again: nothing new
        assert!(s.observe(&open).is_empty());
        // Funnel off, then on again: said again; the device is known now (also after a restart)
        assert!(s.observe(&posture(&answers(&status3, "{}", "{}"))).is_empty());
        assert_eq!(signals(&s.observe(&open)), ["tailscale-funnel"]);
        let mut restarted = TailscaleSource::new("/nonexistent/tailscale", d.join("peers.json").to_str().unwrap());
        assert_eq!(signals(&restarted.observe(&open)), ["tailscale-funnel"], "a restart says what is on, not the known devices");
        // SSH and the web interface
        let ssh = posture(&answers(&status3, r#"{"RunSSH":true,"RunWebClient":true}"#, "{}"));
        assert_eq!(signals(&s.observe(&ssh)), ["tailscale-ssh", "tailscale-webclient"]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
