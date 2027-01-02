//! Step 3 against the Go fixtures: the correlator (testdata/parity/correlate.json): every line it passes on, byte for byte
//! (incident alerts with their raise time set to zero), and GET /v1/incidents' body.

use heimdall::alert::{Alert, Sink};
use heimdall::correlate::{Correlator, DETECTOR_ID};
use heimdall::gotime::Time;
use serde_json::Value;
use std::sync::{Arc, Mutex};

fn fixture(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/parity").join(name);
    serde_json::from_slice(&std::fs::read(p).expect("go test ./internal/parity -update")).unwrap()
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl Sink for Lines {
    fn write(&mut self, a: &Alert) -> std::io::Result<()> {
        let mut a = a.clone();
        if a.detector_id == DETECTOR_ID {
            a.time = Time::default();
        }
        self.0.lock().unwrap().push(a.to_json());
        Ok(())
    }
}

thread_local! {
    static CLOCK: std::cell::Cell<Time> = std::cell::Cell::new(Time::default());
}

fn clock() -> Time {
    CLOCK.with(|c| c.get())
}

#[test]
fn the_correlator_passes_on_and_groups_as_go() {
    let fx = fixture("correlate.json");
    let (mut steps, mut incidents) = (0, 0);
    for sc in fx["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let mut now = Time::parse_rfc3339(sc["clock"].as_str().unwrap()).unwrap();
        let lines = Lines::default();
        let mut c = Correlator::new(Box::new(lines.clone()));
        c.window = sc.get("window_seconds").and_then(Value::as_i64).unwrap_or(0) * 1_000_000_000;
        c.now = clock;
        for (i, st) in sc["steps"].as_array().unwrap().iter().enumerate() {
            now = now.add(st.get("advance_seconds").and_then(Value::as_i64).unwrap_or(0) * 1_000_000_000);
            CLOCK.with(|k| k.set(now));
            let a = Alert::from_json(st["alert"].as_str().unwrap().as_bytes()).unwrap();
            lines.0.lock().unwrap().clear();
            c.write(&a).unwrap();
            let got = lines.0.lock().unwrap().clone();
            let want: Vec<String> =
                st["out"].as_array().map(|v| v.iter().map(|l| l.as_str().unwrap().to_string()).collect()).unwrap_or_default();
            incidents += want.iter().filter(|l| l.contains("\"detector_id\":\"incident\"")).count();
            assert_eq!(got, want, "{name}, step {i}");
            steps += 1;
        }
        let mut body = String::from("[");
        for (i, inc) in c.state.lock().unwrap().incidents().enumerate() {
            if i > 0 {
                body.push(',');
            }
            inc.to_json(&mut body);
        }
        body.push(']');
        assert_eq!(body, sc["incidents"].as_str().unwrap(), "{name}: incidents");
    }
    assert!(steps > 2000 && incidents > 300, "{steps} steps, {incidents} incident alerts");
}

/// End to end on a real loopback socket (Go: TestRealLoopbackPeerIsIdentified): the test's own account is identified from
/// the kernel's table and let in; a policy that sees only other tables refuses; a non-loopback address is refused at bind.
/// HEI-80: the baseline detector marks each scored minute, and GET /v1/telemetry gives each field's hour (60
/// characters: 1 out of range, 0 within, - none scored); an outlier sets its minute.
#[test]
fn the_telemetry_hour_marks_an_outliers_minute() {
    use heimdall::alert::Ring;
    use heimdall::api::{serve, Access, Api};
    use heimdall::event::Detector;
    use std::io::{Read, Write};
    let minutes: heimdall::anomaly::Shared = Arc::default();
    let mut d = heimdall::detect::stateful::BaselineDriftDetector::new(10, 3.0).with_minutes(Some(minutes.clone()));
    let now = heimdall::gotime::Time::now().unix();
    let at = |secs_ago: i64, mem: &str| {
        let mut e = heimdall::event::Event { kind: "host_telemetry".into(), ..Default::default() };
        e.time = heimdall::gotime::Time::from_unix(now - secs_ago, 0);
        e.fields.insert("mem_percent".into(), mem.into());
        e
    };
    // learning (10 values, two minutes ago and before) marks nothing; then values within range, then an outlier now
    for i in 0..10 {
        d.inspect(&at(600 + i, if i % 2 == 0 { "40" } else { "42" }));
    }
    d.inspect(&at(120, "41"));
    d.inspect(&at(0, "95"));
    let api = Api {
        ring: Arc::new(Mutex::new(Ring::new(10))),
        incidents: Arc::default(),
        reviewer: None,
        grants: None,
        access: Some(Access::new(vec![], vec![])),
        alerts: Box::new(|_| {}),
        files: Default::default(),
        minutes: Some(minutes),
    };
    let addr = serve("127.0.0.1:0", api).unwrap();
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /v1/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
    let body = out.split("\r\n\r\n").nth(1).unwrap();
    let v: Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["minutes"], 60);
    let hour = v["fields"]["mem_percent"].as_str().unwrap();
    assert_eq!(hour.len(), 60);
    assert!(hour.ends_with('1'), "the outlier's minute: {hour}");
    assert_eq!(hour.chars().nth(57), Some('0'), "the value within range two minutes ago: {hour}");
    assert!(hour[..50].chars().all(|c| c == '-'), "nothing scored while learning: {hour}");
}

#[test]
fn a_real_loopback_caller_is_identified_by_the_kernel() {
    use heimdall::alert::Ring;
    use heimdall::api::{serve, Access, Api};
    use std::io::{Read, Write};
    let get = |addr: std::net::SocketAddr, path: &str| {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let mk = |access: Access| Api {
        ring: Arc::new(Mutex::new(Ring::new(10))),
        incidents: Arc::default(),
        reviewer: None,
        grants: None,
        access: Some(access),
        alerts: Box::new(|_| {}),
        files: Default::default(),
        minutes: None,
    };
    let addr = serve("127.0.0.1:0", mk(Access::new(vec![], vec![]))).unwrap();
    let r = get(addr, "/v1/alerts");
    assert!(r.starts_with("HTTP/1.1 200 OK\r\n") && r.ends_with("\r\n\r\n[]\n"), "{r}");
    // tables that do not hold the connection: the caller is unknown, refused (but /healthz is open)
    let mut blind = Access::new(vec![], vec![]);
    blind.sockets = heimdall::api::Sockets::Tables(vec!["/nonexistent".into()]);
    let addr = serve("127.0.0.1:0", mk(blind)).unwrap();
    assert!(get(addr, "/v1/alerts").starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(get(addr, "/healthz").ends_with("\r\n\r\nok\n"));
    assert!(serve("0.0.0.0:0", mk(Access::new(vec![], vec![]))).unwrap_err().to_string().contains("must be a loopback address"));
}

fn normalise_file(s: &str) -> String {
    let re = regex::Regex::new(r#""(id|time)": "[^"]*""#).unwrap();
    re.replace_all(s, |c: &regex::Captures| if &c[1] == "id" { "\"id\": \"ID\"" } else { "\"time\": \"TIME\"" }.to_string()).into_owned()
}

fn normalise(s: &str, dir: &str) -> String {
    let s = s.replace(dir, "DIR");
    let re = regex::Regex::new(r#""id":"[0-9a-f]{8}"|approve [0-9a-f]{8}|rule test [0-9a-f]{8}|"time":"[^"]*""#).unwrap();
    re.replace_all(&s, |c: &regex::Captures| {
        let m = &c[0];
        if m.starts_with("\"id\"") {
            "\"id\":\"ID\"".to_string()
        } else if m.starts_with("approve") {
            "approve ID".to_string()
        } else if m.starts_with("rule test") {
            "rule test ID".to_string()
        } else {
            "\"time\":\"TIME\"".to_string()
        }
    })
    .into_owned()
}

/// The API (testdata/parity/api.json): the Go server's guards, the caller check (a made-up account database here, a stub
/// there), alerts, review, incidents and requests; each request as raw HTTP through the Rust reader.
#[test]
fn the_api_answers_as_go() {
    use heimdall::alert::Ring;
    use heimdall::api::{read_request, Access, Api};
    let fx = fixture("api.json");
    let dir = std::env::temp_dir().join(format!("heimdall-api-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_string_lossy().into_owned();
    // 1000 is in wheel, 954 is sarina, 64001 is neither (not 1001: the GitHub runner runs as 1001, and an API always allows its own account)
    std::fs::write(
        format!("{d}/passwd"),
        "root:x:0:0::/root:/bin/sh\nowner:x:1000:1000::/home/o:/bin/sh\nsarina:x:954:954::/:/bin/false\nother:x:64001:64001::/:/bin/sh\n",
    )
    .unwrap();
    std::fs::write(format!("{d}/group"), "wheel:x:998:owner\nowner:x:1000:\nsarina:x:954:\nother:x:64001:\n").unwrap();
    let mut n = 0;
    for (i, c) in fx["cases"].as_array().unwrap().iter().enumerate() {
        let name = c["name"].as_str().unwrap();
        let cd = format!("{d}/c{i}");
        std::fs::create_dir_all(&cd).unwrap();
        let ring = Arc::new(Mutex::new(Ring::new(500)));
        for l in c.get("ring").and_then(Value::as_array).cloned().unwrap_or_default() {
            ring.lock().unwrap().write(&Alert::from_json(l.as_str().unwrap().as_bytes()).unwrap()).unwrap();
        }
        let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        if !s("requests").is_empty() {
            std::fs::write(format!("{cd}/req.json"), s("requests")).unwrap();
        }
        if !s("decisions").is_empty() {
            std::fs::write(format!("{cd}/grants.json"), s("decisions")).unwrap();
        }
        // the computer the request sees (as Go's case wrote it)
        for (f, spec) in c.get("files").and_then(Value::as_object).cloned().unwrap_or_default() {
            let p = format!("{cd}/{f}");
            std::fs::create_dir_all(std::path::Path::new(&p).parent().unwrap()).unwrap();
            std::fs::write(&p, spec.get("content").and_then(Value::as_str).unwrap_or("")).unwrap();
            let mode = spec.get("mode").and_then(Value::as_u64).unwrap_or(0o644) as u32;
            std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
        }
        for (l, target) in c.get("links").and_then(Value::as_object).cloned().unwrap_or_default() {
            std::os::unix::fs::symlink(target.as_str().unwrap(), format!("{cd}/{l}")).unwrap();
        }
        let files = heimdall::api::Files {
            audit: Some(heimdall::audit::report::Computer {
                tracker: format!("{cd}/tracker.json"),
                pacman_db: format!("{cd}/db"),
                kernel_vulns: format!("{cd}/kernel.json"),
                modules: format!("{cd}/modules"),
                running: Some(s("running")),
                hardening_root: format!("{cd}/root"),
            }),
            lan_dir: c.get("lan").and_then(Value::as_bool).unwrap_or(false).then(|| format!("{cd}/lan")),
            immunity_dir: Some(format!("{cd}/immunity")),
            // not in Go, so in no case
            immunity_requests: None,
            rule_drafts: Some(format!("{cd}/rule-drafts.json")),
            // YARA-X's checker: the case's stand-in (a file yara-check) or none, never the one installed on this computer
            yara_check: format!("{cd}/yara-check"),
            ..Default::default()
        };
        let mut access = Access::new(vec!["sarina".into()], vec!["wheel".into()]);
        access.passwd = format!("{d}/passwd");
        access.group = format!("{d}/group");
        let raised: Arc<Mutex<Vec<String>>> = Arc::default();
        let r2 = raised.clone();
        let api = Api {
            ring,
            incidents: Arc::default(),
            reviewer: c["reviewer"].as_bool().unwrap().then(|| Mutex::new(Default::default())),
            grants: Some(heimdall::grants::Store { requests: format!("{cd}/req.json"), decisions: format!("{cd}/grants.json") }),
            access: Some(access),
            alerts: Box::new(move |a: Alert| r2.lock().unwrap().push(a.detector_id)),
            files,
            minutes: None,
        };
        let mut raw = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", s("method"), s("path"), s("host"));
        for (k, v) in c.get("headers").and_then(Value::as_object).cloned().unwrap_or_default() {
            raw += &format!("{k}: {}\r\n", v.as_str().unwrap());
        }
        raw += &format!("Content-Length: {}\r\n\r\n{}", s("body").len(), s("body"));
        let req = read_request(&mut raw.as_bytes()).unwrap();
        let peer = match c["peer"].as_u64() {
            Some(u) => Ok(u as u32),
            None => Err("not in the table".to_string()),
        };
        let resp = api.handle(&req, peer);
        assert_eq!(resp.status as i64, c["status"].as_i64().unwrap(), "{name}: {}", resp.body);
        let want = c["response"].as_str().unwrap();
        let got = normalise(&resp.body, &cd);
        if c["exact"].as_bool().unwrap() {
            assert_eq!(got, want, "{name}");
        } else {
            let head = |x: &str| x.split(':').next().unwrap_or("").to_string();
            assert_eq!(head(&got), head(want), "{name}: {got} / Go: {want}");
        }
        let want_alerts: Vec<String> = c["alerts"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        assert_eq!(*raised.lock().unwrap(), want_alerts, "{name}: alerts");
        if s("method") == "POST" && s("path") == "/v1/rules/drafts" {
            let after = std::fs::read_to_string(format!("{cd}/rule-drafts.json")).map(|a| normalise_file(&a)).unwrap_or_default();
            assert_eq!(after, s("after"), "{name}: the drafts file");
        }
        n += 1;
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(n >= 125, "{n} cases");
}

/// A caller can wait for the next alert instead of asking again and again (HEI-87): `GET /v1/alerts/wait?after=N&timeout=S`
/// answers `{"seq":M}` at once when M is not N, and otherwise when an alert is raised or the time is up. The other
/// endpoints are answered meanwhile, and only a few may wait at once.
#[test]
fn a_caller_waits_for_the_next_alert() {
    use heimdall::alert::{Alert, Ring, Sink};
    use heimdall::api::{serve, Access, Api};
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};
    let get = |addr: std::net::SocketAddr, path: &str| {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let seq = |answer: &str| -> u64 {
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        let v: Value = serde_json::from_str(answer.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        v["seq"].as_u64().unwrap_or_else(|| panic!("{answer}"))
    };
    let ring = Arc::new(Mutex::new(Ring::new(10)));
    let api = Api {
        ring: ring.clone(),
        incidents: Arc::default(),
        reviewer: None,
        grants: None,
        access: Some(Access::new(vec![], vec![])),
        alerts: Box::new(|_| {}),
        files: Default::default(),
        minutes: None,
    };
    let addr = serve("127.0.0.1:0", api).unwrap();
    let raise = |n: u32| {
        let line = format!(r#"{{"time":"2026-01-01T00:00:0{n}Z","detector_id":"test","severity":"info","summary":"alert {n}"}}"#);
        ring.lock().unwrap().write(&Alert::from_json(line.as_bytes()).unwrap()).unwrap();
    };

    // nothing raised yet; without `after` the number comes at once
    let t = Instant::now();
    assert_eq!(seq(&get(addr, "/v1/alerts/wait")), 0);
    assert_eq!(seq(&get(addr, "/v1/alerts/wait?after=7&timeout=30")), 0, "another number than mine: at once");
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());

    // waiting on the number I have: answered when an alert is raised, long before the time is up
    let waiter = std::thread::spawn(move || {
        let t = Instant::now();
        (get(addr, "/v1/alerts/wait?after=0&timeout=30"), t.elapsed())
    });
    std::thread::sleep(Duration::from_millis(300));
    // (the list is answered while someone waits)
    assert!(get(addr, "/v1/alerts").ends_with("\r\n\r\n[]\n"));
    raise(1);
    let (answer, took) = waiter.join().unwrap();
    assert_eq!(seq(&answer), 1);
    assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(5), "{took:?}");
    assert!(get(addr, "/v1/alerts").contains("alert 1"));

    // nothing new: the same number once the time is up
    let t = Instant::now();
    assert_eq!(seq(&get(addr, "/v1/alerts/wait?after=1&timeout=1")), 1);
    assert!(t.elapsed() >= Duration::from_millis(900) && t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());

    // a few may wait at once, no more: the ninth is told so and nothing piles up
    let held: Vec<_> = (0..8).map(|_| std::thread::spawn(move || get(addr, "/v1/alerts/wait?after=1&timeout=20"))).collect();
    std::thread::sleep(Duration::from_millis(400));
    let ninth = get(addr, "/v1/alerts/wait?after=1&timeout=20");
    assert!(ninth.starts_with("HTTP/1.1 503 "), "{ninth}");
    raise(2);
    for h in held {
        assert_eq!(seq(&h.join().unwrap()), 2, "everyone waiting hears of it");
    }
    // and their places are free again
    assert_eq!(seq(&get(addr, "/v1/alerts/wait?after=1")), 2);

    // a browser's page may not wait either, and odd numbers are refused
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    write!(s, "GET /v1/alerts/wait HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://example.invalid\r\n\r\n", addr.port()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 403 "), "{out}");
    assert!(get(addr, "/v1/alerts/wait?after=x").starts_with("HTTP/1.1 400 "));
    assert!(get(addr, "/v1/alerts/wait?after=2&timeout=-1").starts_with("HTTP/1.1 400 "));
}

/// A body nested as deep as Go allows (10,000 levels) or deeper is answered as Go's server answers it, on the API's own
/// thread (`serve`'s, with std's default stack of 2 MiB), and the API goes on answering (HEI-90). Go's answers are those of
/// internal/api through net/http (Go 1.27, measured): its decoder reads at most the endpoint's limit and stops at the first
/// value's end or error, so a body past the limit that is too deep within it is "exceeded max depth", not "too large". Where
/// Go names its own types in a type error (governance.Request, Request.text) only the words before the name are compared,
/// as in the API fixture.
#[test]
fn deep_bodies_are_answered_as_go_answers_them() {
    use heimdall::api::{serve, Access, Api, Files};
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("heimdall-api-deep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_string_lossy().into_owned();
    let api = Api {
        ring: Arc::new(Mutex::new(heimdall::alert::Ring::new(10))),
        incidents: Arc::default(),
        reviewer: Some(Mutex::new(Default::default())),
        grants: Some(heimdall::grants::Store { requests: format!("{d}/req.json"), decisions: format!("{d}/grants.json") }),
        // root and this test's own account only
        access: Some(Access::new(vec![], vec![])),
        alerts: Box::new(|_| {}),
        files: Files {
            immunity_dir: Some(format!("{d}/immunity")),
            rule_drafts: Some(format!("{d}/rule-drafts.json")),
            ..Default::default()
        },
        minutes: None,
    };
    let addr = serve("127.0.0.1:0", api).unwrap();
    let post = |path: &str, body: String| -> (u16, String) {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        let head = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n", addr.port(), body.len());
        // the API reads no more than the endpoint's limit: the rest may meet a closed connection
        let mut w = s.try_clone().unwrap();
        let sender = std::thread::spawn(move || {
            let _ = w.write_all(head.as_bytes()).and_then(|_| w.write_all(body.as_bytes()));
        });
        let mut got = Vec::new();
        let mut b = [0u8; 4096];
        while let Ok(n @ 1..) = s.read(&mut b) {
            got.extend_from_slice(&b[..n]);
        }
        sender.join().unwrap();
        let got = String::from_utf8(got).unwrap();
        let (head, body) = got.split_once("\r\n\r\n").unwrap_or_else(|| panic!("{path}: no answer: {got:?}"));
        (head[9..12].parse().unwrap(), body.to_string())
    };
    let array = |n: usize| "[".repeat(n) + &"]".repeat(n);
    let object = |n: usize| "{\"a\":".repeat(n) + "1" + &"}".repeat(n);
    let open = |n: usize| "[".repeat(n);
    const DEPTH: &str = "invalid request body: exceeded max depth\n";
    const LARGE: &str = "invalid request body: http: request body too large\n";
    const EOF: &str = "invalid request body: unexpected EOF\n";
    const TOP: &str = "invalid request body: json: cannot unmarshal array into Go value of type ";
    const FIELD: &str = "invalid request body: json: cannot unmarshal array into Go struct field ";
    for (path, key) in [("/v1/review", "text"), ("/v1/requests", "reason"), ("/v1/rules/drafts", "rule")] {
        for n in [9_999, 10_000, 10_001, 100_000] {
            let deep = n > 10_000;
            let field = format!("{{\"{key}\":{}}}", array(n - 1));
            for (shape, body) in [("array", array(n)), ("object", object(n)), ("field", field), ("open", open(n))] {
                // Go's answer: the limits are 64, 8 and 32 KiB; a nesting of 10,001 is refused at its 10,001st byte
                let want = match (path, shape) {
                    ("/v1/requests", _) => LARGE,
                    ("/v1/rules/drafts", "object") => LARGE,
                    _ if deep => DEPTH,
                    (_, "array") => TOP,
                    (_, "field") => FIELD,
                    (_, "open") => EOF,
                    _ => "text is required\n",
                };
                let (status, got) = post(path, body);
                assert_eq!(status, 400, "{path} {shape} {n}: {got}");
                if want == TOP || want == FIELD {
                    assert!(got.starts_with(want) && got.ends_with('\n'), "{path} {shape} {n}: {got:?}");
                } else {
                    assert_eq!(got, want, "{path} {shape} {n}");
                }
            }
        }
    }
    // the smallest limit holds an unclosed list 8,192 deep: Go reads all of it and finds it cut short
    assert_eq!(post("/v1/requests", open(8 << 10)), (400, EOF.to_string()));
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    write!(s, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n") && out.ends_with("\r\n\r\nok\n"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// HEI-113: `POST /v1/quarantine/requests` asks for the release of a held file. The account is the kernel's word, on a real
/// connection too; only the form and how much waits are looked at, and what is Heimdall's own cannot be asked for.
#[test]
fn an_account_asks_for_a_release_through_the_api() {
    use heimdall::alert::Ring;
    use heimdall::api::{read_request, serve, Access, Api, Files, Response};
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("heimdall-api-release-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_string_lossy().into_owned();
    std::fs::write(dir.join("passwd"), "sarina:x:4242:4242::/:/bin/sh\nother:x:4243:4243::/:/bin/sh\nguest:x:4244:4244::/:/bin/sh\n")
        .unwrap();
    let api = |requests: Option<String>| {
        let mut access = Access::new(vec!["sarina".into(), "other".into()], vec![]);
        access.passwd = format!("{d}/passwd");
        Api {
            ring: Arc::new(Mutex::new(Ring::new(10))),
            incidents: Arc::default(),
            reviewer: None,
            grants: None,
            access: Some(access),
            alerts: Box::new(|_| {}),
            files: Files { immunity_requests: requests, ..Default::default() },
            minutes: None,
        }
    };
    let a = api(Some(format!("{d}/requests")));
    let ask = |a: &Api, method: &str, uid: u32, body: &str| -> Response {
        let raw = format!("{method} /v1/quarantine/requests HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        a.handle(&read_request(&mut raw.as_bytes()).unwrap(), Ok(uid))
    };
    let sha = |n: u32| format!("{n:064x}");
    let waits = || std::fs::read_dir(dir.join("requests")).map(|rd| rd.count()).unwrap_or(0);

    // refused, plainly, and nothing is written
    let release = |n: u32| format!(r#"{{"release_if_proven":"{}","why":"it was there"}}"#, sha(n));
    let own = "only release_if_proven can be asked for here: analyze, take_limbo and sarina are Heimdall's own\n";
    for (method, uid, body, status, says) in [
        ("GET", 4242, String::new(), 405, "method not allowed, use POST\n"),
        ("POST", 4244, release(1), 403, "forbidden: this account isn't allowed to use Heimdall's API (api_users, api_groups)\n"),
        ("POST", 4242, "{}".into(), 400, "release_if_proven: the held file's 64-character SHA-256 (GET /v1/quarantine)\n"),
        (
            "POST",
            4242,
            r#"{"release_if_proven":"abababab"}"#.into(),
            400,
            "release_if_proven: the held file's 64-character SHA-256 (GET /v1/quarantine)\n",
        ),
        ("POST", 4242, format!(r#"{{"release_if_proven":"{}","why":"a\nb"}}"#, sha(1)), 400, "why: one line of at most 1000 bytes\n"),
        ("POST", 4242, format!(r#"{{"take_limbo":"{}"}}"#, sha(1)), 400, own),
        ("POST", 4242, format!(r#"{{"release_if_proven":"{}","analyze":"{}"}}"#, sha(1), sha(1)), 400, own),
        ("POST", 4242, format!(r#"{{"release_if_proven":"{}","Sarina":"x"}}"#, sha(1)), 400, own),
        ("POST", 4242, format!(r#"{{"why":"{}"}}"#, "x".repeat(9000)), 400, "invalid request body: http: request body too large\n"),
    ] {
        let r = ask(&a, method, uid, &body);
        assert_eq!((r.status, r.body.as_str()), (status, says), "{method} {uid} {body}");
    }
    assert_eq!(waits(), 0);
    // no folder for them: the route is not served
    assert_eq!(ask(&api(None), "POST", 4242, &release(1)).status, 404);

    // each account's own, whatever the body says about it, and up to its limit; the same again is the same request
    let named = format!(r#"{{"release_if_proven":"{}","why":"it was there","uid":0}}"#, sha(1));
    for uid in [4242, 4243] {
        let r = ask(&a, "POST", uid, &named);
        assert_eq!((r.status, r.content_type, r.body.as_str()), (200, "application/json", "{\"status\":\"pending\"}\n"));
        let left: Value =
            serde_json::from_slice(&std::fs::read(dir.join(format!("requests/release-{uid}-{}.json", sha(1)))).unwrap()).unwrap();
        assert_eq!(left, serde_json::json!({"release_if_proven": sha(1), "why": "it was there", "uid": uid}));
    }
    for uid in [4242, 4243] {
        (2..=10).for_each(|n| assert_eq!(ask(&a, "POST", uid, &release(n)).status, 200));
        let r = ask(&a, "POST", uid, &release(11));
        assert_eq!((r.status, r.body.as_str()), (429, "this account already has 10 requests waiting. Try again when they're finished\n"));
        assert_eq!(ask(&a, "POST", uid, &release(10)).status, 200);
    }
    let r = ask(&a, "POST", 0, &release(1));
    assert_eq!((r.status, r.body.as_str()), (503, "20 requests are already waiting. Try again when they're finished\n"));
    assert_eq!(waits(), 20);
    // what cannot be written is said, not swallowed
    std::fs::write(dir.join("file"), "").unwrap();
    assert_eq!(ask(&api(Some(format!("{d}/file"))), "POST", 4242, &release(1)).status, 500);

    // over a real connection the kernel says who asks
    std::fs::remove_dir_all(dir.join("requests")).unwrap();
    let addr = serve("127.0.0.1:0", a).unwrap();
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    write!(s, "POST /v1/quarantine/requests HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{named}", named.len()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
    let me = rustix::process::getuid().as_raw();
    assert!(dir.join(format!("requests/release-{me}-{}.json", sha(1))).exists() && waits() == 1);
    let _ = std::fs::remove_dir_all(&dir);
}
