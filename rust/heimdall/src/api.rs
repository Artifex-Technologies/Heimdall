//! The loopback API (Go: internal/api): a thread of its own with a plain HTTP/1.1 server over std's TcpListener (one request
//! per connection, no async). Guards as Go's: only a loopback Host and no browser headers (Origin, Sec-Fetch-Site); every
//! endpoint but /healthz only for the accounts `Access` allows, identified by the kernel from /proc/net/tcp{,6}.
//!
//! Served: GET /healthz, GET /v1/alerts?n=N, POST /v1/review (governance), GET /v1/incidents, GET and POST /v1/requests
//! (grants), GET /v1/audit (`audit::report`), GET /v1/lan/devices (only with `lan_dir`), GET /v1/quarantine (immunity's
//! index), POST /v1/quarantine/requests (a release root proves), GET and POST /v1/rules/drafts. Alerts the API raises (reviews, grant requests, rule drafts) go to the daemon's
//! loop as messages, so they pass the correlator and every output like any other alert. Shadow mode serves no API.

use crate::alert::{Alert, Ring};
use crate::correlate;
use crate::event::{Event, Finding, Severity};
use crate::gojson::{self, FromGo};
use crate::gostruct::{self, Field, Ty, Val};
use crate::gotime::Time;
use crate::governance::{Request as ReviewRequest, Reviewer};
use crate::grants;
use crate::immunity;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One request, as far as the handlers need it.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub method: String,
    /// The path without the query.
    pub path: String,
    pub query: String,
    pub host: String,
    /// Header names in lowercase.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    /// The body was larger than the endpoint's limit (Go: MaxBytesReader).
    pub too_large: bool,
}

/// One answer.
#[derive(Clone, Debug, PartialEq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

fn text(status: u16, msg: &str) -> Response {
    // Go's http.Error: the message and a newline, as plain text
    Response { status, content_type: "text/plain; charset=utf-8", body: format!("{msg}\n") }
}

fn json(body: String) -> Response {
    Response { status: 200, content_type: "application/json", body: body + "\n" }
}

/// A Host header naming this computer's loopback (127.0.0.1, ::1 or localhost, any port).
pub fn loopback_host(host: &str) -> bool {
    let h = match crate::gonet::split_host_port(host) {
        Some((h, _)) => h,
        None => host,
    };
    let h = h.trim_matches(|c| c == '[' || c == ']');
    if h == "localhost" {
        return true;
    }
    crate::gonet::parse_ip(h)
        .is_some_and(|ip| ip.is_loopback() || matches!(ip, IpAddr::V6(v) if v.to_ipv4_mapped().is_some_and(|x| x.is_loopback())))
}

/// Which local accounts may use the API: root, Heimdall's own account, `users`, and members of `groups`.
pub struct Access {
    pub users: Vec<String>,
    pub groups: Vec<String>,
    /// The account database (tests: a made-up one).
    pub passwd: String,
    pub group: String,
    /// The kernel's socket tables.
    pub proc_tcp: Vec<String>,
    cache: Mutex<HashMap<u32, (bool, Instant)>>,
}

const CACHE_FOR: Duration = Duration::from_secs(60);

impl Access {
    pub fn new(users: Vec<String>, groups: Vec<String>) -> Access {
        Access {
            users,
            groups,
            passwd: "/etc/passwd".into(),
            group: "/etc/group".into(),
            proc_tcp: vec!["/proc/net/tcp".into(), "/proc/net/tcp6".into()],
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The account that owns the client end of a loopback connection: the socket whose local end is the client's address
    /// and whose remote end is the server's.
    pub fn peer_uid(&self, client: SocketAddr, server: SocketAddr) -> Result<u32, String> {
        let canon = |ip: IpAddr| ip.to_canonical();
        for path in &self.proc_tcp {
            let Ok(text) = std::fs::read_to_string(path) else { continue };
            for s in crate::sources::net::parse_proc_net(&text) {
                if s.local_port == client.port()
                    && s.remote_port == server.port()
                    && canon(s.local) == canon(client.ip())
                    && canon(s.remote) == canon(server.ip())
                {
                    return Ok(s.uid as u32);
                }
            }
        }
        Err(format!("no socket for {}:{} in the kernel's table", client.ip(), client.port()))
    }

    /// Whether `uid` may use the API (the answer about an account is kept a minute).
    pub fn allowed(&self, uid: u32) -> bool {
        // SAFETY: getuid has no preconditions.
        if uid == 0 || uid == unsafe { libc::getuid() } {
            return true;
        }
        let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((ok, when)) = c.get(&uid) {
            if when.elapsed() < CACHE_FOR {
                return *ok;
            }
        }
        let ok = self.member(uid);
        c.insert(uid, (ok, Instant::now()));
        ok
    }

    /// The account database's answer (Go: os/user, pure Go: /etc/passwd and /etc/group).
    fn member(&self, uid: u32) -> bool {
        let Ok(pw) = std::fs::read_to_string(&self.passwd) else { return false };
        let Some((name, gid)) = pw.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 4 && f[2].parse::<u32>().ok() == Some(uid)).then(|| (f[0].to_string(), f[3].to_string()))
        }) else {
            return false;
        };
        if self.users.contains(&name) {
            return true;
        }
        if self.groups.is_empty() {
            return false;
        }
        let Ok(gr) = std::fs::read_to_string(&self.group) else { return false };
        for want in &self.groups {
            for l in gr.lines() {
                let f: Vec<&str> = l.split(':').collect();
                if f.len() >= 4 && f[0] == want && (f[2] == gid || f[3].split(',').any(|m| m == name)) {
                    return true;
                }
            }
        }
        false
    }
}

/// What the API reads and where its alerts go.
pub struct Api {
    pub ring: Arc<Mutex<Ring>>,
    pub incidents: Arc<Mutex<correlate::State>>,
    pub reviewer: Option<Mutex<Reviewer>>,
    pub grants: Option<grants::Store>,
    pub access: Option<Access>,
    /// Alerts for the daemon's loop.
    pub alerts: Box<dyn Fn(Alert) + Send + Sync>,
    /// The files the read-only endpoints answer from (None: that endpoint is not served).
    pub files: Files,
    /// The telemetry's last hour, minute by minute (HEI-80): GET /v1/telemetry; None: not served.
    pub minutes: Option<crate::anomaly::Shared>,
}

/// Where GET /v1/audit, /v1/lan/devices, /v1/quarantine and /v1/rules/drafts read, and POST /v1/quarantine/requests writes.
#[derive(Default)]
pub struct Files {
    pub audit: Option<crate::audit::report::Computer>,
    /// `lan_dir` (devices.json in it); Go serves /v1/lan/devices only when it is set.
    pub lan_dir: Option<String>,
    /// immunity's store (its index, immunity.json).
    pub immunity_dir: Option<String>,
    /// Where requests wait for the root unit (immunity::REQUEST_DIR).
    pub immunity_requests: Option<String>,
    pub rule_drafts: Option<String>,
    /// YARA-X's checker for the drafts ("": HEIMDALL_YARA_CHECK, else /usr/bin/heimdall-yara-check).
    pub yara_check: String,
}

static DEVICE: Ty = Ty::Struct(
    "lan.Device",
    &[
        Field("mac", &Ty::Str, false),
        Field("ip", &Ty::Str, false),
        Field("name", &Ty::Str, true),
        Field("names", &Ty::Slice(&Ty::Str), true),
        Field("vendor", &Ty::Str, true),
        Field("model", &Ty::Str, true),
        Field("kind", &Ty::Str, false),
        Field("owner_kind", &Ty::Str, true),
        Field("services", &Ty::Slice(&Ty::Str), true),
        Field("private_mac", &Ty::Bool, true),
        Field("first_seen", &Ty::Time, false),
        Field("last_seen", &Ty::Time, false),
    ],
);
static NETWORK: Ty = Ty::Struct(
    "lan.Network",
    &[
        Field("uuid", &Ty::Str, false),
        Field("ssid", &Ty::Str, false),
        Field("first_scan", &Ty::Time, false),
        Field("last_scan", &Ty::Time, false),
        Field("devices", &Ty::Slice(&DEVICE), false),
    ],
);
/// The device list (Go: lan.Store, devices.json, written by `heimdalld lan scan`).
static LAN_STORE: Ty = Ty::Struct(
    "lan.Store",
    &[
        Field("networks", &Ty::Slice(&NETWORK), false),
        Field("status", &Ty::Str, false),
        Field("status_uuid", &Ty::Str, true),
        Field("status_time", &Ty::Time, false),
    ],
);

/// Go's Store.ApplyKinds on the read device list: each device's owner_kind (field 7) from the owner's corrections, by its
/// hardware address (field 0) in any case.
fn apply_kinds(store: &mut Val, kinds: Option<&std::collections::BTreeMap<String, String>>) {
    let Val::Struct(f) = store else { return };
    let Val::Slice(Some(nets)) = &mut f[0] else { return };
    for n in nets {
        let Val::Struct(nf) = n else { continue };
        let Val::Slice(Some(devs)) = &mut nf[4] else { continue };
        for d in devs {
            let Val::Struct(df) = d else { continue };
            let mac = match &df[0] {
                Val::Str(s) => s.to_ascii_uppercase(),
                _ => String::new(), // not UTF-8: no hardware address matches it
            };
            df[7] = Val::Str(kinds.and_then(|k| k.get(&mac)).cloned().unwrap_or_default());
        }
    }
}

/// Go's Encoder.Encode of a value: the JSON and a newline, or nothing at all when it cannot be written.
fn encoded(t: &Ty, v: &Val) -> Response {
    Response { status: 200, content_type: "application/json", body: gostruct::to_json(t, v).map(|s| s + "\n").unwrap_or_default() }
}

/// The path a caller waits on for the next alert.
const WAIT_PATH: &str = "/v1/alerts/wait";
/// How long a caller waits when it does not say, and the longest it may ask for (seconds).
const WAIT_DEFAULT: u64 = 25;
const WAIT_MAX: u64 = 60;
/// How many callers may wait at once (each holds a thread and a connection until an alert or its time).
const WAITING_MAX: usize = 8;

/// A caller waiting for the next alert: the count it has (None: it only asks for the count), for how long, and what to
/// wait on.
pub struct Wait {
    pub after: Option<u64>,
    pub timeout: Duration,
    pub watch: crate::alert::Watch,
}

fn seq_json(n: u64) -> Response {
    json(format!("{{\"seq\":{n}}}"))
}

impl Api {
    /// Who asks, when they may: the account (None where no access list is kept, and for /healthz), or the refusal. A
    /// browser's page (an Origin or Sec-Fetch-Site header) and a Host that is not this computer's loopback are refused.
    fn admit(&self, r: &Request, peer: Result<u32, String>) -> Result<Option<u32>, Response> {
        if !loopback_host(&r.host) || r.headers.contains_key("origin") || r.headers.contains_key("sec-fetch-site") {
            return Err(text(403, "forbidden"));
        }
        if let Some(a) = &self.access {
            if r.path != "/healthz" {
                return match peer {
                    Ok(u) if a.allowed(u) => Ok(Some(u)),
                    _ => Err(text(403, "forbidden: this account may not use Heimdall's API (api_users, api_groups)")),
                };
            }
        }
        Ok(None)
    }

    /// `GET /v1/alerts/wait?after=N&timeout=S`: what to wait for, or the refusal; None for any other path. `handle` never
    /// waits (it answers the count as it is); `serve` waits, on a thread of its own, so the other callers are not held up.
    pub fn wait_request(&self, r: &Request, peer: Result<u32, String>) -> Option<Result<Wait, Response>> {
        if r.path != WAIT_PATH {
            return None;
        }
        if let Err(refused) = self.admit(r, peer) {
            return Some(Err(refused));
        }
        if r.method != "GET" {
            return Some(Err(text(405, "method not allowed")));
        }
        let number = |key: &str| match query_get(&r.query, key) {
            None => Ok(None),
            Some(v) => v.parse::<u64>().map(Some).map_err(|_| text(400, &format!("{key} must be a whole number, zero or more"))),
        };
        let (after, timeout) = match (number("after"), number("timeout")) {
            (Ok(a), Ok(t)) => (a, t.unwrap_or(WAIT_DEFAULT).min(WAIT_MAX)),
            (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
        };
        let watch = self.ring.lock().unwrap_or_else(|p| p.into_inner()).watch();
        Some(Ok(Wait { after, timeout: Duration::from_secs(timeout), watch }))
    }

    /// Answers one request from `peer` (the account behind it, or why it could not be found).
    pub fn handle(&self, r: &Request, peer: Result<u32, String>) -> Response {
        if r.path == WAIT_PATH {
            // without the waiting (`serve` does that): the count as it is
            return match self.wait_request(r, peer) {
                Some(Ok(w)) => seq_json(*w.watch.0.lock().unwrap_or_else(|p| p.into_inner())),
                Some(Err(refused)) => refused,
                None => text(404, "404 page not found"),
            };
        }
        let uid = match self.admit(r, peer) {
            Ok(uid) => uid,
            Err(refused) => return refused,
        };
        match r.path.as_str() {
            "/healthz" => Response { status: 200, content_type: "text/plain; charset=utf-8", body: "ok\n".into() },
            "/v1/alerts" => self.alerts_list(r),
            "/v1/review" => self.review(r),
            "/v1/incidents" => {
                let mut b = String::from("[");
                for (i, inc) in self.incidents.lock().unwrap_or_else(|p| p.into_inner()).incidents().iter().enumerate() {
                    if i > 0 {
                        b.push(',');
                    }
                    inc.to_json(&mut b);
                }
                b.push(']');
                json(b)
            }
            "/v1/requests" if self.grants.is_some() => self.requests(r, uid.unwrap_or(0)),
            "/v1/audit" if self.files.audit.is_some() => json(crate::audit::report::build(self.files.audit.as_ref().expect("checked"))),
            "/v1/lan/devices" if self.files.lan_dir.is_some() => {
                let path = format!("{}/devices.json", self.files.lan_dir.as_deref().unwrap_or_default());
                // Go's lan.Load: a missing file is an empty store; anything else that goes wrong is {"status":"unreadable"}
                let read = match std::fs::read(&path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(gostruct::zero(&LAN_STORE)),
                    Err(_) => None,
                    Ok(b) => match gostruct::unmarshal(&LAN_STORE, &b) {
                        (v, None) => Some(v),
                        _ => None,
                    },
                };
                let kinds = crate::cli::lan::store::load_kinds(&format!(
                    "{}/{}",
                    self.files.lan_dir.as_deref().unwrap_or_default(),
                    crate::cli::lan::store::KINDS_FILE
                ));
                let read = read.map(|mut v| {
                    apply_kinds(&mut v, kinds.as_ref());
                    v
                });
                let v = read.unwrap_or_else(|| {
                    let mut z = gostruct::zero(&LAN_STORE);
                    if let Val::Struct(f) = &mut z {
                        f[1] = Val::Str("unreadable".into());
                    }
                    z
                });
                encoded(&LAN_STORE, &v)
            }
            "/v1/quarantine" if self.files.immunity_dir.is_some() => {
                let v = match immunity::load_entries(self.files.immunity_dir.as_deref().unwrap_or_default()) {
                    Ok(Some(v)) => v,
                    _ => Val::Slice(Some(Vec::new())),
                };
                encoded(&immunity::ENTRIES, &v)
            }
            "/v1/quarantine/requests" if self.files.immunity_requests.is_some() => self.ask_release(r, uid.unwrap_or(0)),
            "/v1/rules/drafts" if self.files.rule_drafts.is_some() => self.rule_drafts(r, uid.unwrap_or(0)),
            "/v1/telemetry" if self.minutes.is_some() => {
                let m = self.minutes.as_ref().expect("checked").lock().unwrap_or_else(|p| p.into_inner());
                json(m.to_json(crate::gotime::Time::now().unix()))
            }
            _ => text(404, "404 page not found"),
        }
    }

    /// `POST /v1/quarantine/requests`: an account asks for the release of a held file (HEI-113). Only the form is checked, and
    /// how much waits; whether the file is held and was there before, root looks at itself (`heimdalld immunity run-requests`),
    /// so the answer says nothing about the file.
    fn ask_release(&self, r: &Request, uid: u32) -> Response {
        if r.method != "POST" {
            return text(405, "method not allowed, use POST");
        }
        let q = match body(r, ReleaseRequest::default()) {
            Ok(q) => q,
            Err(refused) => return refused,
        };
        if [&q.analyze, &q.take_limbo, &q.sarina].iter().any(|v| !v.is_empty()) {
            return text(400, "only release_if_proven can be asked for here: analyze, take_limbo and sarina are Heimdall's own");
        }
        // the kernel's word for the account, never the body's
        match immunity::queue_release(self.files.immunity_requests.as_deref().unwrap_or_default(), &q.sha, &q.why, uid) {
            Ok(()) => {
                let mut b = String::new();
                let mut o = gojson::ObjectWriter::new(&mut b);
                o.str("status", "pending");
                o.end();
                json(b)
            }
            Err(immunity::NotAsked::Bad(why)) => text(400, why),
            Err(immunity::NotAsked::TooMany) => {
                text(429, &format!("{} requests of this account wait already: ask again when they are done", immunity::MAX_ASKED_BY_ONE))
            }
            Err(immunity::NotAsked::Full) => {
                text(503, &format!("{} requests wait already: ask again when they are done", immunity::MAX_ASKED))
            }
            Err(immunity::NotAsked::Failed(e)) => text(500, &e),
        }
    }

    fn rule_drafts(&self, r: &Request, uid: u32) -> Response {
        let rules = immunity::Rules { path: self.files.rule_drafts.clone().unwrap_or_default(), check: self.files.yara_check.clone() };
        match r.method.as_str() {
            "GET" => match rules.load() {
                Err(e) => text(500, &e),
                Ok(v) => encoded(&immunity::RULES, &v.unwrap_or(Val::Slice(Some(Vec::new())))),
            },
            "POST" => {
                let q = match body(r, DraftRequest::default()) {
                    Ok(q) => q,
                    Err(refused) => return refused,
                };
                let dir = self.files.immunity_dir.as_deref().unwrap_or_default();
                if !immunity::held_hashes(dir).contains(&q.sample) {
                    return text(400, "sample_sha256 is not a sample Heimdall holds (GET /v1/quarantine)");
                }
                let d = match rules.draft(&q.sample, &q.rule, &q.note, uid, Time::now()) {
                    Ok(d) => d,
                    Err(e) => return text(400, &e),
                };
                let next = format!("sudo heimdalld immunity rule test {}", d.id);
                let ev = Event {
                    source: "immunity".into(),
                    kind: "rule_draft".into(),
                    time: Time::now(),
                    fields: [("rule_id", d.id.clone()), ("rule", d.name.clone()), ("sample", d.sample.clone()), ("uid", uid.to_string())]
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), v))
                        .collect(),
                    ..Default::default()
                };
                let short: String = d.sample.chars().take(12).collect();
                let summary = format!("a YARA rule ({}) was drafted for the held sample {short}; test it: {next}", d.name);
                (self.alerts)(Alert::from_finding(&Finding::new("rule-draft", Severity::Info, summary, &ev)));
                // Go writes a map[string]string: keys sorted
                let mut b = String::new();
                let mut o = gojson::ObjectWriter::new(&mut b);
                o.str("id", &d.id);
                o.str("next", &next);
                o.str("status", &d.status);
                if !d.warnings.is_empty() {
                    // the lint's and YARA-X's notes; the draft is kept anyway
                    let mut a = String::from("[");
                    for (i, w) in d.warnings.iter().enumerate() {
                        if i > 0 {
                            a.push(',');
                        }
                        gojson::write_str(&mut a, w);
                    }
                    a.push(']');
                    o.raw("warnings", &a);
                }
                o.end();
                json(b)
            }
            _ => text(405, "method not allowed"),
        }
    }

    fn alerts_list(&self, r: &Request) -> Response {
        let mut n: i64 = 50;
        if let Some(raw) = query_get(&r.query, "n") {
            if let Some(p) = crate::gotext::atoi(&raw) {
                if p > 0 {
                    n = p;
                }
            }
        }
        let n = n.min(500);
        let recent = self.ring.lock().unwrap_or_else(|p| p.into_inner()).recent(n);
        let mut b = String::from("[");
        for (i, a) in recent.iter().enumerate() {
            if i > 0 {
                b.push(',');
            }
            b.push_str(&a.to_json());
        }
        b.push(']');
        json(b)
    }

    fn review(&self, r: &Request) -> Response {
        if r.method != "POST" {
            return text(405, "method not allowed, use POST");
        }
        let Some(rev) = &self.reviewer else { return text(503, "governance review is not enabled on this server") };
        let req = match body(r, ReviewRequest::default()) {
            Ok(q) => q,
            Err(refused) => return refused,
        };
        if req.text.is_empty() {
            return text(400, "text is required");
        }
        let mut alerts = Vec::new();
        let mut collect = Collect(&mut alerts);
        let v = rev.lock().unwrap_or_else(|p| p.into_inner()).review(&req, Some(&mut collect));
        for a in alerts {
            (self.alerts)(a);
        }
        json(v.to_json())
    }

    fn requests(&self, r: &Request, uid: u32) -> Response {
        let st = self.grants.as_ref().expect("checked");
        match r.method.as_str() {
            "GET" => {
                let pending = match st.pending() {
                    Ok(p) => p,
                    Err(e) => return text(500, &e),
                };
                let (decisions, on) = st.load();
                let mut b = String::from("{\"decisions\":");
                decisions.write_json(&mut b);
                b.push_str(",\"gate_on\":");
                b.push_str(if on { "true" } else { "false" });
                b.push_str(",\"pending\":");
                // Go's Sorted copies into a nil slice: no requests, or an empty list, is written null
                let sorted = pending.as_deref().map(grants::sorted).filter(|s| !s.is_empty());
                grants::requests_json(sorted.as_deref(), &mut b);
                b.push('}');
                json(b)
            }
            "POST" => {
                let mut req = match body(r, grants::Request::default()) {
                    Ok(q) => q,
                    Err(refused) => return refused,
                };
                req.id.clear();
                req.count = 0;
                req.uid = uid; // the kernel's word, never the body's
                let filed = match st.file(req, Time::now()) {
                    Ok(f) => f,
                    Err(e) => return text(400, &e),
                };
                let approve = format!("sudo heimdalld grant approve {}", filed.id);
                let what = if filed.kind == grants::KIND_ACCESS_TIER {
                    format!("access tier {}", filed.detail)
                } else {
                    format!("handing the conversation to the model tier {}", filed.detail)
                };
                let ev = Event {
                    source: "governance-request".into(),
                    kind: "grant_request".into(),
                    session_id: filed.session_id.clone(),
                    time: Time::now(),
                    text: filed.reason.clone(),
                    fields: [
                        ("request_id", filed.id.clone()),
                        ("kind", filed.kind.clone()),
                        ("detail", filed.detail.clone()),
                        ("uid", filed.uid.to_string()),
                    ]
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
                };
                let summary = format!("an AI agent asks for {what}; only you can allow it: {approve} (or deny)");
                (self.alerts)(Alert::from_finding(&Finding::new("grant-request", Severity::Warning, summary, &ev)));
                let mut b = String::new();
                let mut o = gojson::ObjectWriter::new(&mut b);
                o.str("approve", &approve);
                o.raw("count", &filed.count.to_string());
                o.str("id", &filed.id);
                o.str("status", grants::STATUS_PENDING);
                o.end();
                json(b)
            }
            _ => text(405, "method not allowed"),
        }
    }
}

/// A POST's body read into `into` as Go's handlers read it, `json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
/// .Decode(&into)`: the decoder reads at most the limit and stops at the first value's end or error, so a body past the
/// limit is refused as too large only when that value goes on past it. No tree is made: a body may nest 10,000 levels deep
/// (Go's limit), and the recursive reader this replaced needed more stack for that than the API's thread has (HEI-90).
fn body<T: FromGo>(r: &Request, into: T) -> Result<T, Response> {
    gojson::decode(&r.body, r.too_large.then_some("http: request body too large"), into)
        .map_err(|e| text(400, &format!("invalid request body: {e}")))
}

/// The body of POST /v1/rules/drafts.
#[derive(Default)]
struct DraftRequest {
    sample: String,
    rule: String,
    note: String,
}
crate::go_struct!(DraftRequest { sample: "sample_sha256", rule: "rule", note: "note" });

/// The body of POST /v1/quarantine/requests. The last three are what else a request to root can ask for, to refuse it by name.
#[derive(Default)]
struct ReleaseRequest {
    sha: String,
    why: String,
    analyze: String,
    take_limbo: String,
    sarina: String,
}
crate::go_struct!(ReleaseRequest { sha: "release_if_proven", why: "why", analyze: "analyze", take_limbo: "take_limbo", sarina: "sarina" });

struct Collect<'a>(&'a mut Vec<Alert>);
impl crate::alert::Sink for Collect<'_> {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        self.0.push(a.clone());
        Ok(())
    }
}

/// The first value of a query parameter, percent-decoded (Go: URL.Query().Get).
pub fn query_get(query: &str, key: &str) -> Option<String> {
    for part in query.split('&') {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        if unescape(k)? == key {
            return unescape(v);
        }
    }
    None
}

fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    Some(crate::gotext::lossy(&out))
}

/// The body limit of an endpoint (Go: MaxBytesReader).
fn limit(path: &str) -> usize {
    match path {
        "/v1/review" => 64 * 1024,
        "/v1/requests" | "/v1/quarantine/requests" => 8 * 1024,
        "/v1/rules/drafts" => 32 * 1024,
        _ => 64 * 1024,
    }
}

/// Reads one request from a connection: the head (at most 16 KiB) and a Content-Length body.
pub fn read_request(s: &mut impl Read) -> Result<Request, (u16, &'static str)> {
    let mut buf = Vec::with_capacity(1024);
    let mut b = [0u8; 4096];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 16 * 1024 {
            return Err((431, "Request Header Fields Too Large"));
        }
        match s.read(&mut b) {
            Ok(0) | Err(_) => return Err((400, "Bad Request")),
            Ok(n) => buf.extend_from_slice(&b[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(proto)) = (parts.next(), parts.next(), parts.next()) else { return Err((400, "Bad Request")) };
    if !proto.starts_with("HTTP/1.") {
        return Err((505, "HTTP Version Not Supported"));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut r = Request { method: method.into(), path: path.into(), query: query.into(), ..Default::default() };
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            r.headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    r.host = r.headers.get("host").cloned().unwrap_or_default();
    if r.headers.get("transfer-encoding").is_some_and(|t| !t.eq_ignore_ascii_case("identity")) {
        return Err((411, "Length Required")); // Heimdall's clients send a length
    }
    let len: usize = match r.headers.get("content-length") {
        Some(v) => v.parse().map_err(|_| (400, "Bad Request"))?,
        None => 0,
    };
    let max = limit(&r.path);
    let mut body = buf[end + 4..].to_vec();
    let want = len.min(max + 1);
    while body.len() < want {
        match s.read(&mut b) {
            Ok(0) | Err(_) => return Err((400, "Bad Request")),
            Ok(n) => body.extend_from_slice(&b[..n]),
        }
    }
    body.truncate(want);
    if len > max {
        r.too_large = true;
        body.truncate(max);
    }
    r.body = body;
    Ok(r)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

fn write_response(s: &mut TcpStream, resp: &Response) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    if resp.content_type.starts_with("text/plain") && resp.status != 200 {
        head.push_str("X-Content-Type-Options: nosniff\r\n");
    }
    head.push_str("\r\n");
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(resp.body.as_bytes());
}

/// Binds `addr` (loopback only, as Go's ListenAndServeLoopback) and serves on a thread of its own; returns the address bound.
pub fn serve(addr: &str, api: Api) -> std::io::Result<SocketAddr> {
    let (host, _) = crate::gonet::split_host_port(addr)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("address {addr}: missing port in address")))?;
    let loopback = host == "localhost" || crate::gonet::parse_ip(host).is_some_and(|ip| ip.is_loopback());
    if !loopback {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("address {addr}: heimdalld: api_addr must be a loopback address"),
        ));
    }
    let l = TcpListener::bind(addr)?;
    let bound = l.local_addr()?;
    let waiting = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _ = std::thread::Builder::new().name("api".into()).spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
            let resp = match read_request(&mut s) {
                Ok(r) => {
                    let peer = match (s.peer_addr(), s.local_addr(), &api.access) {
                        (Ok(p), Ok(l), Some(a)) => a.peer_uid(p, l),
                        _ => Err("no address".into()),
                    };
                    match api.wait_request(&r, peer.clone()) {
                        Some(Ok(w)) => match wait_elsewhere(s, w, &waiting) {
                            // it waits on a thread of its own, which answers it
                            None => continue,
                            Some((back, resp)) => {
                                s = back;
                                resp
                            }
                        },
                        Some(Err(refused)) => refused,
                        None => api.handle(&r, peer),
                    }
                }
                Err((code, msg)) => text(code, msg),
            };
            write_response(&mut s, &resp);
        }
    })?;
    Ok(bound)
}

/// A caller waiting for the next alert. When there is nothing to wait for (it has another count than the one now, or gave
/// none), or no room to wait, the connection comes back with the answer. Otherwise a thread of its own waits for the bell
/// or the caller's time, answers, and frees its place: the API's one loop goes on with the next caller meanwhile.
fn wait_elsewhere(s: TcpStream, w: Wait, waiting: &Arc<std::sync::atomic::AtomicUsize>) -> Option<(TcpStream, Response)> {
    use std::sync::atomic::Ordering;
    let now = *w.watch.0.lock().unwrap_or_else(|p| p.into_inner());
    if w.after != Some(now) || w.timeout.is_zero() {
        return Some((s, seq_json(now)));
    }
    if waiting.fetch_add(1, Ordering::SeqCst) >= WAITING_MAX {
        waiting.fetch_sub(1, Ordering::SeqCst);
        return Some((s, text(503, "too many callers are waiting for an alert; ask /v1/alerts instead")));
    }
    // the connection goes to the thread; should the thread not start, it comes back through this
    let (place, held) = (waiting.clone(), Arc::new(Mutex::new(Some(s))));
    let theirs = held.clone();
    let started = std::thread::Builder::new().name("api-wait".into()).spawn(move || {
        let (count, bell) = &*w.watch;
        let seen = {
            let at = count.lock().unwrap_or_else(|p| p.into_inner());
            let (at, _) = bell.wait_timeout_while(at, w.timeout, |n| Some(*n) == w.after).unwrap_or_else(|p| p.into_inner());
            *at
        };
        if let Some(mut s) = theirs.lock().unwrap_or_else(|p| p.into_inner()).take() {
            write_response(&mut s, &seq_json(seen));
        }
        place.fetch_sub(1, Ordering::SeqCst);
    });
    if started.is_ok() {
        return None;
    }
    waiting.fetch_sub(1, Ordering::SeqCst);
    let s = held.lock().unwrap_or_else(|p| p.into_inner()).take()?;
    Some((s, text(503, "cannot wait now; ask /v1/alerts instead")))
}
