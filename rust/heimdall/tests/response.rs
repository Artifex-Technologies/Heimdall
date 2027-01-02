//! The Limbo responder against the Go fixtures (testdata/parity/response.json): the same alerts and Limbo events through
//! the Rust responder and its real client, against the same scripted fake Limbo on a Unix socket; the requests Limbo saw and
//! the alerts passed on or raised must be Go's (sorted within a step, the queue's waits written as W).

use heimdall::advisor::{Advisor, IfInstalled, Sarina};
use heimdall::alert::{Alert, Sink};
use heimdall::response::{Client, Responder, Settings};
use serde_json::Value;
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn fixture(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/parity").join(name);
    serde_json::from_slice(&std::fs::read(p).expect("go test ./internal/parity -update")).unwrap()
}

/// Go's NormaliseResponse.
fn normalise(s: &str) -> String {
    let time = regex::Regex::new(r#"^\{"time":"[^"]*","#).unwrap();
    let sock = regex::Regex::new(r"unix [^:]*limbo\.sock").unwrap();
    let port = regex::Regex::new(r"127\.0\.0\.1:[0-9]+").unwrap();
    let at = regex::Regex::new(r"backlog from [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z").unwrap();
    let wait = regex::Regex::new(r#""queue_wait":"[^"]*"|queue wait [0-9.]+[a-zµ]*s|waited [0-9.]+[a-zµ]*s|waited=[0-9.hms]+"#).unwrap();
    let s = time.replace(s, "{").into_owned();
    let s = sock.replace_all(&s, "unix SOCK").into_owned();
    let s = port.replace_all(&s, "127.0.0.1:PORT").into_owned();
    let s = at.replace_all(&s, "backlog from T").into_owned();
    wait.replace_all(&s, |c: &regex::Captures| {
        let m = &c[0];
        if m.starts_with("\"queue_wait\"") {
            "\"queue_wait\":\"W\"".to_string()
        } else if m.starts_with("queue wait") {
            "queue wait W".to_string()
        } else if m.starts_with("waited=") {
            "waited=W".to_string()
        } else {
            "waited W".to_string()
        }
    })
    .into_owned()
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);
impl Sink for Lines {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        self.0.lock().unwrap().push(normalise(&a.to_json()));
        Ok(())
    }
}
impl Lines {
    fn take(&self) -> Vec<String> {
        let mut v = std::mem::take(&mut *self.0.lock().unwrap());
        v.sort();
        v
    }
}

fn reply(s: &mut impl Write, code: u16, ctype: &str, body: &str) {
    let text = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let _ =
        write!(s, "HTTP/1.1 {code} {text}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

/// The fake control socket, scripted as Go's fakeLimbo.
fn fake(sock: &str, l: Value, seen: Arc<Mutex<Vec<String>>>) {
    let ln = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for conn in ln.incoming() {
            let Ok(mut s) = conn else { return };
            let (l, seen) = (l.clone(), seen.clone());
            std::thread::spawn(move || {
                let r = heimdall::api::read_request(&mut s).unwrap();
                let body = String::from_utf8_lossy(&r.body).into_owned();
                seen.lock().unwrap().push(normalise(&format!("{} {} {}", r.method, r.path, body)));
                let get = |k: &str| l.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                let num = |k: &str| l.get(k).and_then(Value::as_u64).unwrap_or(0);
                let json = "application/json";
                if r.method == "GET" && r.path.starts_with("/v1/guests/") {
                    match get("exists").as_str() {
                        "yes" => reply(&mut s, 200, json, &format!("{{\"name\":\"{}\",\"exists\":true}}", &r.path[11..])),
                        "no" => reply(&mut s, 404, json, r#"{"exists":false}"#),
                        "odd" => reply(&mut s, 200, json, "{}"),
                        _ => reply(&mut s, 404, "text/plain; charset=utf-8", "404 page not found\n"),
                    }
                } else if r.method == "GET" && r.path == "/v1/quarantine" {
                    match get("list").as_str() {
                        "" => reply(&mut s, 500, json, r#"{"error":"list failed"}"#),
                        list => reply(&mut s, 200, json, list),
                    }
                } else if r.method == "POST" && r.path == "/v1/quarantine" {
                    let guest =
                        serde_json::from_str::<Value>(&body).ok().and_then(|v| v["guest"].as_str().map(String::from)).unwrap_or_default();
                    std::thread::sleep(Duration::from_millis(num("delay_ms")));
                    let mut rep = get("reply");
                    if rep.is_empty() {
                        rep = r#"{"record":{"id":"q-GUEST","guest":"GUEST","level":"restrict"},"created":true,"applied":true}"#.into();
                    }
                    let code = match num("status") {
                        0 => 200,
                        c => c as u16,
                    };
                    reply(&mut s, code, json, &rep.replace("GUEST", &guest));
                } else if r.method == "POST" && r.path.ends_with("/advisory") {
                    let code = match num("advise_code") {
                        0 => 200,
                        c => c as u16,
                    };
                    reply(&mut s, code, json, "{}");
                } else {
                    reply(&mut s, 404, "text/plain; charset=utf-8", "404 page not found\n");
                }
            });
        }
    });
}

/// The fake sarina-service, scripted as Go's fakeSarina; returns its URL.
fn fake_sarina(f: Value, seen: Arc<Mutex<Vec<String>>>) -> String {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", ln.local_addr().unwrap());
    if f.get("down").and_then(Value::as_bool).unwrap_or(false) {
        return url; // dropped: nothing listens
    }
    let drops = Arc::new(Mutex::new(0u64));
    std::thread::spawn(move || {
        for conn in ln.incoming() {
            let Ok(mut s) = conn else { return };
            let (f, seen, drops) = (f.clone(), seen.clone(), drops.clone());
            std::thread::spawn(move || {
                let Ok(r) = heimdall::api::read_request(&mut s) else { return };
                let body = String::from_utf8_lossy(&r.body).into_owned();
                let auth = r.headers.get("authorization").cloned().unwrap_or_default();
                seen.lock().unwrap().push(normalise(&format!("{} {} auth={auth} {body}", r.method, r.path)));
                let get = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                let num = |k: &str| f.get(k).and_then(Value::as_u64).unwrap_or(0);
                if r.method == "POST" && r.path == "/v1/sessions" {
                    let mut d = drops.lock().unwrap();
                    if *d < num("drop") {
                        *d += 1;
                        return; // the connection closes without a reply
                    }
                }
                let json = "application/json";
                let pick = |code: u64, body: String, def: &str| {
                    ((if code == 0 { 200 } else { code as u16 }), if body.is_empty() { def.to_string() } else { body })
                };
                if r.method == "POST" && r.path == "/v1/sessions" {
                    let (c, b) = pick(num("create_status"), get("create"), r#"{"session_id":"s-1","tools":0}"#);
                    reply(&mut s, c, json, &b);
                } else if r.method == "POST" && r.path.ends_with("/chat") {
                    std::thread::sleep(Duration::from_millis(num("chat_delay_ms")));
                    let (c, b) = pick(
                        num("chat_status"),
                        get("chat"),
                        r#"{"final_output":"SUSPICIOUS: a guest started without its firewall policy <&>.","stop_reason":"completed"}"#,
                    );
                    reply(&mut s, c, json, &b);
                } else if r.method == "DELETE" {
                    reply(&mut s, 200, json, r#"{"evicted":true}"#);
                } else {
                    reply(&mut s, 404, json, "");
                }
            });
        }
    });
    url
}

#[test]
fn the_responder_asks_limbo_and_reports_as_go() {
    let fx = fixture("response.json");
    let base = std::env::temp_dir().join(format!("heimdall-resp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (mut cases, mut steps, mut requests, mut sarina_asked) = (0, 0, 0, 0);
    for (i, c) in fx["cases"].as_array().unwrap().iter().enumerate() {
        let name = c["name"].as_str().unwrap();
        let dir = base.join(format!("c{i}"));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("limbo.sock").to_string_lossy().into_owned();
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        if !c["limbo"].get("down").and_then(Value::as_bool).unwrap_or(false) {
            fake(&sock, c["limbo"].clone(), seen.clone());
        }
        let cfg = &c["config"];
        let ms = |k: &str, d: Duration| cfg.get(k).and_then(Value::as_u64).filter(|n| *n > 0).map_or(d, Duration::from_millis);
        let def = Settings::default();
        let settings = Settings {
            timeout: ms("timeout_ms", def.timeout),
            max_pending: cfg.get("max_pending").and_then(Value::as_u64).filter(|n| *n > 0).map_or(def.max_pending, |n| n as usize),
            delay: ms("delay_ms", def.delay),
            backlog_threshold: cfg
                .get("backlog_threshold")
                .and_then(Value::as_u64)
                .filter(|n| *n > 0)
                .map_or(def.backlog_threshold, |n| n as usize),
            backlog_interval: ms("backlog_interval_ms", def.backlog_interval),
            tick: ms("tick_ms", def.tick),
            conversations: None,
        };
        let sarina_seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let advisor: Option<Box<dyn Advisor>> = c.get("sarina").filter(|v| !v.is_null()).map(|f| {
            let url = fake_sarina(f.clone(), sarina_seen.clone());
            let mut s = Sarina::new(&url, f.get("token").and_then(Value::as_str).unwrap_or(""), "/var/lib/heimdall").unwrap();
            s.retry_delay = Duration::from_millis(20); // Go: parity.SarinaRetryMS
            if let Some(t) = f.get("timeout_ms").and_then(Value::as_u64).filter(|t| *t > 0) {
                s.timeout = Duration::from_millis(t);
            }
            let installed = !f.get("not_installed").and_then(Value::as_bool).unwrap_or(false);
            Box::new(IfInstalled { inner: Box::new(s), installed: Box::new(move || installed) }) as Box<dyn Advisor>
        });
        let with_sarina = advisor.is_some();
        let out = Lines::default();
        let o2 = out.clone();
        let (mut r, h) = Responder::new(
            Box::new(out.clone()),
            Box::new(Client { socket: sock }),
            advisor,
            settings,
            Box::new(move |a| o2.clone().write(&a).unwrap()),
            Box::new(|_| {}),
        )
        .unwrap();
        for (k, st) in c["steps"].as_array().unwrap().iter().enumerate() {
            for input in st["inputs"].as_array().unwrap() {
                std::thread::sleep(Duration::from_millis(input.get("pause_ms").and_then(Value::as_u64).unwrap_or(0)));
                if let Some(a) = input.get("alert").and_then(Value::as_str) {
                    r.write(&Alert::from_json(a.as_bytes()).unwrap()).unwrap();
                }
                if let Some(e) = input.get("observe").and_then(Value::as_str) {
                    let v = heimdall::gojson::parse(e.as_bytes()).unwrap();
                    h.observe(&heimdall::replay::event_from_value(&v).unwrap());
                }
            }
            if st.get("shutdown").and_then(Value::as_bool).unwrap_or(false) {
                h.shutdown(Duration::from_millis(st.get("grace_ms").and_then(Value::as_u64).unwrap_or(0)));
            } else {
                h.wait();
            }
            let mut got_req = std::mem::take(&mut *seen.lock().unwrap());
            got_req.sort();
            let want = |k: &str| -> Vec<String> {
                st.get(k).and_then(Value::as_array).into_iter().flatten().map(|x| x.as_str().unwrap().to_string()).collect()
            };
            let differ = |got: &[String], want: &[String]| {
                let only = |a: &[String], b: &[String]| a.iter().filter(|x| !b.contains(x)).cloned().collect::<Vec<_>>();
                format!("Rust only: {:?}\nGo only: {:?}", only(got, want), only(want, got))
            };
            let w = want("requests");
            assert!(got_req == w, "{name}, step {k}: the requests Limbo saw\n{}", differ(&got_req, &w));
            let (got, w) = (out.take(), want("out"));
            assert!(got == w, "{name}, step {k}: the alerts\n{}", differ(&got, &w));
            if with_sarina {
                let mut got = std::mem::take(&mut *sarina_seen.lock().unwrap());
                got.sort();
                let w = want("sarina");
                assert!(got == w, "{name}, step {k}: what Sarina was asked\n{}", differ(&got, &w));
                sarina_asked += got.len();
            }
            requests += got_req.len();
            steps += 1;
        }
        cases += 1;
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        cases >= 70 && steps >= 70 && requests >= 600 && sarina_asked >= 85,
        "{cases} cases, {steps} steps, {requests} requests, {sarina_asked} asked of Sarina"
    );
    eprintln!("{cases} cases, {steps} steps, {requests} Limbo requests, {sarina_asked} Sarina requests");
}

/// Limbo's and Sarina's answers nested as deep as Go reads (10,000 levels) or deeper, read on the threads that ask (std's 2
/// MiB of stack: limbo-call, sarina-advice) as Go reads them: up to 10,000 levels as the same answer nested one level deep,
/// deeper Go's "exceeded max depth" (or, where Go ignores a document that does not read, nothing) (HEI-90).
#[test]
fn deep_answers_are_read_on_the_asking_threads() {
    use heimdall::response::Limbo;
    use std::time::Instant;
    let dir = std::env::temp_dir().join(format!("heimdall-resp-deep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let array = |n: usize| "[".repeat(n) + &"]".repeat(n);
    let mut k = 0;
    // a control socket answering every request with `code` and `body`
    let mut limbo = |code: u16, body: String| {
        k += 1;
        let socket = dir.join(format!("l{k}.sock")).to_string_lossy().into_owned();
        let ln = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            for mut s in ln.incoming().map_while(Result::ok) {
                let _ = heimdall::api::read_request(&mut s);
                reply(&mut s, code, "application/json", &body);
            }
        });
        Client { socket }
    };
    let ask = |c: Client| {
        let by = Instant::now() + Duration::from_secs(20);
        let evidence = std::collections::BTreeMap::new();
        let t = std::thread::Builder::new().name("limbo-call".into());
        t.spawn(move || {
            (c.guest_exists("g", by), c.quarantine("g", "r", "s", &evidence, by), format!("{:?}", c.quarantine_status("g", by)))
        })
        .unwrap()
        .join()
        .unwrap()
    };
    for n in [9_999, 10_000, 10_001, 100_000] {
        let deep = |shape: &str, inner: usize| shape.replace("X", &array(inner));
        let shapes = [
            (200, "{\"exists\":true,\"x\":X}", n - 1),
            (200, "{\"record\":{\"id\":\"q-1\",\"x\":X},\"applied\":true}", n - 2),
            (500, "{\"error\":X}", n - 1),
            (200, "[{\"guest\":\"g\",\"status\":\"active\",\"level\":\"restrict\",\"x\":X}]", n - 2),
        ];
        for (code, shape, inner) in shapes {
            let got = ask(limbo(code, deep(shape, inner)));
            let shallow = ask(limbo(code, deep(shape, 1)));
            if n <= 10_000 {
                assert_eq!(got, shallow, "{shape} {n}");
                continue;
            }
            let refused = |e: &heimdall::response::LimboError| e.msg == "exceeded max depth";
            match code {
                500 => assert_eq!(got.1.unwrap_err().msg, "limbo: 500 Internal Server Error"),
                _ if shape.starts_with("{\"exists") => assert_eq!(got.0, Ok((false, false)), "no answer"),
                _ if shape.starts_with("{\"record") => assert!(got.1.as_ref().is_err_and(refused), "{:?}", got.1),
                _ => assert!(got.2.contains("exceeded max depth"), "{}", got.2),
            }
        }
    }
    // Sarina's error detail, as Go's errDetail writes it: fmt.Sprint of the value, cut to 200 bytes; nothing for a document
    // that does not read
    for n in [9_999, 10_000, 10_001, 100_000] {
        let f = serde_json::json!({ "create_status": 503, "create": format!("{{\"detail\":{}}}", array(n - 1)) });
        let url = fake_sarina(f, Arc::default());
        let mut s = Sarina::new(&url, "", "/var/lib/heimdall").unwrap();
        s.retry_delay = Duration::from_millis(20);
        let a = Alert::from_json(br#"{"time":"2026-12-01T00:00:00Z","detector_id":"x","severity":"critical","summary":"s"}"#).unwrap();
        let t = std::thread::Builder::new().name("sarina-advice".into());
        let e = t.spawn(move || s.advise(&a, Instant::now() + Duration::from_secs(20))).unwrap().join().unwrap().unwrap_err();
        let want = if n <= 10_000 { format!("503 Service Unavailable: {}", "[".repeat(200)) } else { "503 Service Unavailable".into() };
        assert!(e.msg.ends_with(&want), "{n}: {}", e.msg);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// HEI-42: while a conversation with Sarina is open (a fresh `conv-ID.session` in a fake /run/user), the advisory on a new
/// hold waits until the marker goes, and a critical alert's is asked at once; at most 4 wait and the next is `sarina_busy`;
/// shutdown ends the waits with nothing asked; a marker that stays holds an advisory only the longest wait; the backlog
/// note is not asked while a conversation is open.
#[test]
fn advisories_wait_while_a_conversation_with_sarina_is_open() {
    use heimdall::advisor::{Conversations, CONVERSATION_DIR};
    use std::time::Instant;
    type Seen = Arc<Mutex<Vec<String>>>; // the requests a fake saw
    let dir = std::env::temp_dir().join(format!("heimdall-resp-conv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let talk = dir.join("run/1000").join(CONVERSATION_DIR);
    std::fs::create_dir_all(&talk).unwrap();
    let marker = talk.join("conv-1.session");
    let run = dir.join("run").to_string_lossy().into_owned();
    let alert = |detector: &str, severity: &str, kind: &str, guest: &str| {
        let j = format!(
            r#"{{"time":"2026-12-02T12:00:00Z","detector_id":"{detector}","severity":"{severity}","summary":"s","source":"limbo","event_kind":"{kind}","fields":{{"guest":"{guest}","reason":"scan"}}}}"#
        );
        Alert::from_json(j.as_bytes()).unwrap()
    };
    let scan = |guest: &str| alert("limbo-network", "warning", "net.anomaly", guest); // a hold whose advisory may wait
    let start = |guest: &str| alert("limbo-guest", "critical", "guest.start", guest); // one whose advisory never waits
                                                                                      // until `done` says so, 20 s at most (the threads answer in milliseconds)
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let t = Instant::now();
        while !done() {
            assert!(t.elapsed() < Duration::from_secs(20), "{what}: not within 20 s");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let mut n = 0;
    let mut responder = |limbo: Value, conv: Conversations, cfg: Settings| {
        n += 1;
        let sock = dir.join(format!("limbo{n}.sock")).to_string_lossy().into_owned();
        let (limbo_seen, sarina_seen, out): (Seen, Seen, Lines) = Default::default();
        fake(&sock, limbo, limbo_seen.clone());
        let url = fake_sarina(serde_json::json!({}), sarina_seen.clone());
        let mut s = Sarina::new(&url, "", "/var/lib/heimdall").unwrap();
        s.retry_delay = Duration::from_millis(20);
        let o2 = out.clone();
        let (r, h) = Responder::new(
            Box::new(out.clone()),
            Box::new(Client { socket: sock }),
            Some(Box::new(s)),
            Settings { conversations: Some(Arc::new(conv)), ..cfg },
            Box::new(move |a| o2.clone().write(&a).unwrap()),
            Box::new(|_| {}),
        )
        .unwrap();
        (r, h, limbo_seen, sarina_seen, out)
    };
    let asked = |seen: &Seen| seen.lock().unwrap().iter().filter(|l| l.starts_with("POST /v1/sessions ")).count();
    let advised = |seen: &Seen, id: &str, source: &str| {
        seen.lock().unwrap().iter().any(|l| l.starts_with(&format!("POST /v1/quarantine/{id}/advisory {{\"source\":\"{source}\"")))
    };
    let limbo = serde_json::json!({"exists": "yes", "list": "[]"});
    std::fs::write(&marker, "s-1").unwrap();

    // a warning's advisory waits; a critical one's is asked meanwhile; the warning's once the marker goes
    let conv = Conversations::new(&run, CONVERSATION_DIR, Duration::from_secs(60)).unwrap();
    let (mut r, h, limbo_seen, sarina_seen, _) = responder(limbo.clone(), conv, Settings::default());
    r.write(&scan("lab")).unwrap();
    until("the hold and Heimdall's explanation", &|| advised(&limbo_seen, "q-lab", "heimdall"));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(asked(&sarina_seen), 0, "asked while a conversation is open");
    r.write(&start("web")).unwrap();
    until("the critical hold's advisory", &|| advised(&limbo_seen, "q-web", "sarina"));
    assert_eq!(asked(&sarina_seen), 1);
    assert!(!advised(&limbo_seen, "q-lab", "sarina"));
    std::fs::remove_file(&marker).unwrap();
    h.wait();
    assert_eq!(asked(&sarina_seen), 2);
    assert!(advised(&limbo_seen, "q-lab", "sarina"), "not asked after the conversation");

    // at most 4 wait, the fifth is skipped as busy; shutdown ends the waits at once and nothing is asked
    std::fs::write(&marker, "s-1").unwrap();
    let conv = Conversations::new(&run, CONVERSATION_DIR, Duration::from_secs(60)).unwrap();
    let (mut r, h, limbo_seen, sarina_seen, out) = responder(limbo.clone(), conv, Settings::default());
    for g in ["w1", "w2", "w3", "w4", "w5"] {
        r.write(&scan(g)).unwrap();
    }
    until("the five holds", &|| (1..=5).all(|i| advised(&limbo_seen, &format!("q-w{i}"), "heimdall")));
    until("the busy alert", &|| out.0.lock().unwrap().iter().any(|a| a.contains("4 advisories already wait")));
    let t = Instant::now();
    assert!(h.shutdown(Duration::from_secs(10)), "waits not ended at shutdown");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert_eq!(asked(&sarina_seen), 0);
    let busy: Vec<String> = out.take().into_iter().filter(|a| a.contains("sarina_busy")).collect();
    assert_eq!(busy.len(), 1, "{busy:?}");

    // a marker that stays: asked after the longest wait (its .last kept fresh: the conversation goes on)
    let conv = Conversations::new(&run, CONVERSATION_DIR, Duration::from_millis(500)).unwrap();
    let (mut r, h, limbo_seen, sarina_seen, _) = responder(limbo.clone(), conv, Settings::default());
    let last = talk.join("conv-1.session.last");
    std::fs::write(&last, "q\na").unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let s2 = stop.clone();
    let keep = std::thread::spawn(move || {
        while !s2.load(std::sync::atomic::Ordering::Relaxed) {
            std::fs::write(&last, "q\na").unwrap();
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let t = Instant::now();
    r.write(&scan("long")).unwrap();
    h.wait();
    assert!(t.elapsed() >= Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(asked(&sarina_seen), 1);
    assert!(advised(&limbo_seen, "q-long", "sarina"));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    keep.join().unwrap();

    // the backlog note is not asked while a conversation is open (Limbo slow: eight holds in flight, two waiting; every
    // hold a repeat, so only the note would ask Sarina)
    let slow = serde_json::json!({"exists": "yes", "list": "[]", "delay_ms": 500,
        "reply": r#"{"record":{"id":"q-GUEST","guest":"GUEST","level":"restrict"},"created":false,"applied":true}"#});
    let conv = Conversations::new(&run, CONVERSATION_DIR, Duration::from_secs(60)).unwrap();
    let cfg =
        Settings { backlog_threshold: 1, backlog_interval: Duration::from_secs(60), tick: Duration::from_millis(50), ..Default::default() };
    let (mut r, h, _, sarina_seen, out) = responder(slow, conv, cfg);
    for i in 0..10 {
        r.write(&start(&format!("b{i}"))).unwrap();
    }
    h.wait();
    assert!(out.take().iter().any(|a| a.contains("limbo_quarantine_backlog")), "no backlog");
    assert_eq!(asked(&sarina_seen), 0, "the backlog note was asked during a conversation");
    let _ = std::fs::remove_dir_all(&dir);
}

/// HEI-136: a Limbo that takes nobody in, with as many waiting as it lets wait: the kernel holds a connect back then, for as long
/// as it takes. The call is over when its time is.
#[test]
fn a_limbo_that_takes_nobody_in_holds_a_call_no_longer_than_its_time() {
    use heimdall::response::{ErrKind, Limbo};
    use std::os::fd::AsRawFd;
    use std::time::Instant;
    let socket = std::env::temp_dir().join(format!("hd-full-{}.sock", std::process::id())).to_str().unwrap().to_string();
    let _ = std::fs::remove_file(&socket);
    let l = UnixListener::bind(&socket).unwrap();
    // SAFETY: the listener's own descriptor; asked again, it lets fewer wait
    assert_eq!(unsafe { libc::listen(l.as_raw_fd(), 0) }, 0);
    let _waits = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    let (tell, told) = std::sync::mpsc::channel();
    let client = Client { socket: socket.clone() };
    std::thread::spawn(move || {
        let _ = tell.send(client.quarantine("g", "r", "s", &Default::default(), Instant::now() + Duration::from_millis(300)));
    });
    let got = told.recv_timeout(Duration::from_secs(20)).expect("the call came back").unwrap_err();
    assert_eq!(got.kind, ErrKind::Timeout, "{got}");
    assert!(got.msg.ends_with(": context deadline exceeded"), "{got}");
    let _ = std::fs::remove_file(&socket);
}
