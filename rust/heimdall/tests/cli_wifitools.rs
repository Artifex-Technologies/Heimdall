//! The Wi-Fi helpers in made-up systems (fake roots, `tests/common`), every outside tool a fake that records how it was
//! called (nmcli, ip, nft, systemctl, ping, notify-send ...) and answers as the scenario says.
//!
//! - `heimdall-wifi-check`: the Python program (packaging/arch/heimdall-wifi-check, the reference) and its Rust port side by
//!   side. Each scenario builds the same system twice, runs the Python program in one and the port in the other under the
//!   helper's own name, and compares standard output and error, the exit code, every file under the folders the helper
//!   writes, and every call to an outside tool with its arguments. Where the Python stops with a traceback, the port must
//!   stop at the same point with the same exception (its class; the files written until then compared as always).
//! - `heimdall-wifi-guard` and `heimdall-wifi-notify`: their Python programs went with HEI-72 (2026-12-01), once the port had
//!   done what they did in every scenario here. The scenarios now run the port alone and check each step against what both
//!   programs did then (`Recorded`, testdata/wifitools/): the outputs, the exit code, the tools called with their arguments
//!   and every file the step wrote, changed or removed. A deliberate change rewrites the record (`HEIMDALL_GOLDEN=update`)
//!   and its diff is reviewed, as the Go fixtures' is.
//!
//! Nothing here touches this computer's network or NetworkManager: every tool that could is a fake, and the check runs in
//! network namespaces of its own.

mod common;
use common::wifi::*;
use common::*;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

thread_local! {
    /// Runs of both programs compared by this test, for the numbers in docs/RUST_CLI.md
    /// (`cargo test --test cli_wifitools -- --nocapture`).
    static RUNS: Cell<usize> = const { Cell::new(0) };
}

fn counted() {
    RUNS.with(|r| r.set(r.get() + 1));
}

fn report(test: &str, before: usize) {
    eprintln!("{test}: {} runs of both programs compared", RUNS.with(Cell::get) - before);
}

/// The Python program the check port is compared with.
fn check_script() -> PathBuf {
    repo().join("packaging/arch/heimdall-wifi-check")
}

/// The exception class at the end of a Python traceback, or of the port's "PROG: Class: message" line.
fn exception(stderr: &str, python: bool) -> Option<String> {
    if python {
        if !stderr.contains("Traceback (most recent call last):") {
            return None;
        }
        // the last line that names a class (notes added to the exception may follow it)
        let is_class = |c: &str| !c.is_empty() && c.chars().all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '.');
        let last = stderr.lines().rev().find(|l| is_class(l.split(':').next().unwrap_or_default()))?;
        let class = last.split(':').next()?;
        Some(class.rsplit('.').next().unwrap_or(class).to_string())
    } else {
        let last = stderr.lines().rev().find(|l| !l.trim().is_empty())?;
        let mut p = last.splitn(3, ": ");
        let (prog, class) = (p.next()?, p.next()?);
        let ident = !class.is_empty() && class.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        (prog.starts_with("heimdall-wifi-") && ident).then(|| class.to_string())
    }
}

/// One run of both: the Python helper in one root, the port in the other, at the same time.
pub struct Pair {
    pub py: (Out, Root),
    pub rs: (Out, Root),
}

fn run_pair(test: &str, prog: &str, build: &dyn Fn(&Root), args: &[&str], o: &Opts) -> Pair {
    counted();
    let rp = new_root(&format!("{test}-py"));
    build(&rp);
    let rr = new_root(&format!("{test}-rs"));
    build(&rr);
    let inside = format!("/usr/bin/{prog}");
    let (op, or) = std::thread::scope(|sc| {
        let a = sc.spawn(|| rp.run_as(&inside, &check_script(), args, o));
        let b = sc.spawn(|| rr.run_as(&inside, &rust_bin(), args, o));
        (a.join().unwrap(), b.join().unwrap())
    });
    Pair { py: (op, rp), rs: (or, rr) }
}

/// What a run left: the outputs (times made placeholders), the tools called, and every file under `dirs`.
fn assert_pair(what: &str, p: &Pair, dirs: &[&str]) {
    let ((po, pr), (ro, rr)) = ((&p.py.0, &p.py.1), (&p.rs.0, &p.rs.1));
    match exception(&po.stderr, true) {
        Some(class) => {
            assert_eq!(Some(class), exception(&ro.stderr, false), "{what}: the same exception\nPython: {}\nRust: {}", po.stderr, ro.stderr);
            assert_eq!(normalize(&po.stdout), normalize(&ro.stdout), "{what}: standard output");
        }
        None => {
            assert_eq!(
                normalize(&po.stdout),
                normalize(&ro.stdout),
                "{what}: standard output\nPython stderr: {}\nRust stderr: {}",
                po.stderr,
                ro.stderr
            );
            assert_eq!(normalize(&po.stderr), normalize(&ro.stderr), "{what}: standard error");
        }
    }
    assert_eq!(po.code, ro.code, "{what}: exit codes\nPython: {po:?}\nRust: {ro:?}");
    assert_eq!(pr.read_str("/.fake-argv"), rr.read_str("/.fake-argv"), "{what}: the tools called (arguments)");
    assert_eq!(pr.calls(), rr.calls(), "{what}: the tools called");
    let tree = |r: &Root| -> Vec<(String, String)> { r.tree(dirs).into_iter().map(|(k, v)| (k, normalize(&v))).collect() };
    let (tp, tr) = (tree(pr), tree(rr));
    if tp != tr {
        for (a, b) in tp.iter().zip(tr.iter()) {
            assert_eq!(a, b, "{what}: files (first difference)");
        }
        assert_eq!(tp, tr, "{what}: files");
    }
}

// ---- the recorded runs (the guard and the notifier)

/// `HEIMDALL_GOLDEN=update`: rewrite testdata/wifitools/ from this run instead of checking it (after a deliberate change to
/// the guard, the notifier or a scenario; review the diff).
fn updating() -> bool {
    std::env::var("HEIMDALL_GOLDEN").is_ok_and(|v| v == "update")
}

/// The JSON as written to the record: every character beyond ASCII escaped, so that no invisible one sits in the file.
fn ascii_json(v: &serde_json::Value) -> String {
    let mut out = String::new();
    for c in serde_json::to_string_pretty(v).unwrap().chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            // only inside strings: JSON's own escapes, surrogate pairs beyond the first plane
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out + "\n"
}

/// The files under `dirs` and what the fakes recorded, before or after a step.
struct Snapshot {
    argv: String,
    calls: String,
    files: BTreeMap<String, String>,
}

fn snapshot(r: &Root, dirs: &[&str]) -> Snapshot {
    Snapshot {
        argv: r.read_str("/.fake-argv"),
        calls: r.calls(),
        files: r.tree(dirs).into_iter().map(|(k, v)| (k, normalize(&v))).collect(),
    }
}

/// What one step did: its outputs and exit code, what the fakes recorded during it, and the files it wrote ("MODE content",
/// a link "-> target"), changed or removed (null). Times are placeholders; what is empty is left out.
fn step_record(what: &str, out: &Out, before: &Snapshot, after: &Snapshot) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    let mut m = Map::new();
    m.insert("step".into(), json!(what));
    m.insert("code".into(), json!(out.code));
    // the fakes only ever add to their logs; a scenario that empties one between steps starts it again
    let added = |b: &str, a: &str| normalize(a.strip_prefix(b).unwrap_or(a));
    for (k, v) in [
        ("stdout", normalize(&out.stdout)),
        ("stderr", normalize(&out.stderr)),
        ("argv", added(&before.argv, &after.argv)),
        ("calls", added(&before.calls, &after.calls)),
    ] {
        if !v.is_empty() {
            m.insert(k.into(), json!(v));
        }
    }
    let mut files = Map::new();
    for (k, v) in &after.files {
        if before.files.get(k) != Some(v) {
            files.insert(k.clone(), json!(v));
        }
    }
    for k in before.files.keys().filter(|k| !after.files.contains_key(*k)) {
        files.insert(k.clone(), Value::Null);
    }
    if !files.is_empty() {
        m.insert("files".into(), Value::Object(files));
    }
    Value::Object(m)
}

/// The steps of one test and their record, testdata/wifitools/NAME.json: each step must do what the record says.
struct Recorded {
    name: &'static str,
    want: Vec<serde_json::Value>,
    got: RefCell<Vec<serde_json::Value>>,
}

impl Recorded {
    fn path(name: &str) -> PathBuf {
        repo().join("testdata/wifitools").join(format!("{name}.json"))
    }

    fn new(name: &'static str) -> Recorded {
        let want = if updating() {
            Vec::new()
        } else {
            let p = Recorded::path(name);
            let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e} (HEIMDALL_GOLDEN=update writes it)", p.display()));
            serde_json::from_str(&text).unwrap()
        };
        Recorded { name, want, got: RefCell::new(Vec::new()) }
    }

    /// Runs the port as `prog` in `r` and checks the step against the record (or records it).
    fn run(&self, what: &str, r: &Root, prog: &str, args: &[&str], o: &Opts, dirs: &[&str]) -> Out {
        let before = snapshot(r, dirs);
        let out = r.run_as(&format!("/usr/bin/{prog}"), &rust_bin(), args, o);
        let got = step_record(what, &out, &before, &snapshot(r, dirs));
        let i = self.got.borrow().len();
        self.got.borrow_mut().push(got.clone());
        if updating() {
            return out;
        }
        let rewrite = format!("a deliberate change? HEIMDALL_GOLDEN=update rewrites {}", Recorded::path(self.name).display());
        let Some(want) = self.want.get(i) else { panic!("{what}: step {} is not in the record ({rewrite})", i + 1) };
        assert_eq!(want["step"], got["step"], "step {} is another one than recorded ({rewrite})", i + 1);
        if *want != got {
            let keys: std::collections::BTreeSet<&String> =
                want.as_object().unwrap().keys().chain(got.as_object().unwrap().keys()).collect();
            for k in keys {
                if want.get(k) != got.get(k) {
                    panic!(
                        "{what}: {k} differs from the record\nrecorded: {}\nnow:      {}\n({rewrite})",
                        want.get(k).map_or("(none)".into(), |v| v.to_string()),
                        got.get(k).map_or("(none)".into(), |v| v.to_string())
                    );
                }
            }
        }
        out
    }

    /// Every recorded step ran (or, updating, the record is written).
    fn finish(self) {
        let got = self.got.into_inner();
        let p = Recorded::path(self.name);
        if updating() {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, ascii_json(&serde_json::Value::Array(got.clone()))).unwrap();
            eprintln!("{}: {} steps recorded in {}", self.name, got.len(), p.display());
            return;
        }
        assert_eq!(got.len(), self.want.len(), "{}: recorded steps that did not run (HEIMDALL_GOLDEN=update)", self.name);
        eprintln!("{}: {} steps as recorded", self.name, got.len());
    }
}

/// A scenario of several steps on one made-up system, each step checked against the record.
struct Steps<'a> {
    rec: &'a Recorded,
    r: Root,
    prog: &'static str,
    test: String,
    dirs: Vec<&'static str>,
    steps: usize,
}

impl<'a> Steps<'a> {
    fn new(rec: &'a Recorded, test: &str, prog: &'static str, dirs: &[&'static str], build: &dyn Fn(&Root)) -> Steps<'a> {
        let r = new_root(test);
        build(&r);
        Steps { rec, r, prog, test: test.to_string(), dirs: dirs.to_vec(), steps: 0 }
    }
    /// Changes the system between steps.
    fn change(&self, f: impl Fn(&Root)) -> &Steps<'a> {
        f(&self.r);
        self
    }
    fn step(&mut self, args: &[&str], o: &Opts) -> Out {
        self.steps += 1;
        let what = format!("{} step {} ({})", self.test, self.steps, args.join(" "));
        self.rec.run(&what, &self.r, self.prog, args, o, &self.dirs)
    }
}

/// A scenario of one step, checked against the record; returns the run and the system for the scenario's own checks.
fn case(rec: &Recorded, test: &str, prog: &str, build: &dyn Fn(&Root), args: &[&str], o: &Opts, dirs: &[&str]) -> (Out, Root) {
    let r = new_root(test);
    build(&r);
    let out = rec.run(test, &r, prog, args, o, dirs);
    (out, r)
}

// ---- heimdall-wifi-notify

const NOTIFY: &str = "heimdall-wifi-notify";

fn notify_opts() -> Opts {
    Opts { setup: "chown -R 1000:1000 \"$R/home/owner\"".into(), ..Opts::user() }
}

/// A notify-send that answers nothing and succeeds.
fn notify_root(r: &Root, public: Option<&str>, guard: Option<&str>, seen: Option<&str>) {
    recorder(r, "notify-send", "exit 0\n");
    if let Some(p) = public {
        r.write("/run/heimdall-wifi/last.json", p);
    }
    if let Some(g) = guard {
        r.write("/run/heimdall-wifi-guard/last.json", g);
    }
    if let Some(s) = seen {
        r.write("/home/owner/.local/state/heimdall/wifi-notified.json", s);
    }
}

fn notify_case(rec: &Recorded, name: &str, public: Option<&str>, guard: Option<&str>, seen: Option<&str>, o: &Opts) -> (Out, Root) {
    let (p, g, s) = (public.map(str::to_string), guard.map(str::to_string), seen.map(str::to_string));
    case(
        rec,
        &format!("notify-{name}"),
        NOTIFY,
        &move |r| notify_root(r, p.as_deref(), g.as_deref(), s.as_deref()),
        &[],
        o,
        &["/home/owner", "/run"],
    )
}

#[test]
fn notify_runs() {
    let rec = Recorded::new("notify");
    let o = notify_opts();
    let unsafe_ = r#"{"time": "2026-11-11T10:00:00Z", "ssid": "Cafe <free>", "verdict": "unsafe", "reasons": ["well-known sites resolve to addresses outside their own networks: x", "secure connections are being intercepted", "third", "fourth"]}"#;
    let p = notify_case(&rec, "unsafe", Some(unsafe_), None, None, &o);
    assert!(p.1.read_str("/.fake-argv").contains("[Wi-Fi isn't safe: Cafe <free>]"), "{}", p.1.read_str("/.fake-argv"));
    // already shown: nothing; then the same network checked again later
    notify_case(&rec, "unsafe-seen", Some(unsafe_), None, Some(r#"{"last": "2026-11-11T10:00:00Z"}"#), &o);
    notify_case(
        &rec,
        "caution",
        Some(r#"{"time": "t2", "ssid": "Hotel", "verdict": "caution", "reasons": ["open network"]}"#),
        None,
        None,
        &o,
    );
    let safe = r#"{"time": "t3", "ssid": "Home", "verdict": "safe", "reasons": []}"#;
    notify_case(&rec, "safe-first", Some(safe), None, None, &o);
    notify_case(&rec, "safe-again", Some(safe), None, Some(r#"{"8f1dbf2e0fbbd7b5": "safe", "last": "t0"}"#), &o);
    let key = heimdall::cli::wifitools::sha16("Home");
    notify_case(&rec, "safe-known", Some(safe), None, Some(&format!(r#"{{"{key}": "safe", "last": "t0", "guard": null}}"#)), &o);
    notify_case(&rec, "safe-known-falsy", Some(safe), None, Some(&format!(r#"{{"{key}": 0, "last": "t0"}}"#)), &o);
    // the guard's events
    for ev in ["dropped", "vpn-up", "no-vpn", "router-changed", "wired", "other"] {
        let g = format!(
            r#"{{"time": "2026-11-11T10:05:00Z", "event": "{ev}", "ssid": "Cafe", "message": "The VPN dropped, so the Wi-Fi was disconnected."}}"#
        );
        notify_case(&rec, &format!("guard-{ev}"), None, Some(&g), None, &o);
    }
    notify_case(&rec, "guard-seen", None, Some(r#"{"time": 5, "event": "dropped"}"#), Some(r#"{"guard": 5.0}"#), &o);
    notify_case(&rec, "guard-no-time", None, Some(r#"{"event": "dropped", "ssid": "x"}"#), None, &o);
    notify_case(
        &rec,
        "guard-and-verdict",
        Some(unsafe_),
        Some(r#"{"time": "g1", "event": "vpn-up", "ssid": "Cafe", "message": "m"}"#),
        None,
        &o,
    );
    // names and texts chosen by whoever runs the access point
    let odd = [
        ("ctrl", "\"a\\u0000b\\u001bc\\u200bd\\u2028e\\u00adf\\t\""),
        ("long", &format!("\"{}\"", "\u{e9}x".repeat(50))),
        ("emoji", "\"\\ud83d\\ude00 \\u0301 \\ufeff \\ue000\""),
        ("number", "12.50"),
        ("bignum", "123456789012345678901234567890"),
        ("float", "1e300"),
        ("nan", "NaN"),
        ("list", r#"["a", 1, null, true, {"b": [1.5, -0.0]}]"#),
        ("dict", r#"{"it's": "q\"", "k": "\u0007\u00ff\u0100"}"#),
        ("null", "null"),
        ("false", "false"),
        ("empty", r#""""#),
        ("option", r#""--help""#),
    ];
    for (n, ssid) in odd {
        let pubj = format!(r#"{{"time": "t-{n}", "ssid": {ssid}, "verdict": "caution", "reasons": [{ssid}, "two"]}}"#);
        let g = format!(r#"{{"time": "g-{n}", "event": "dropped", "ssid": {ssid}, "message": {ssid}}}"#);
        notify_case(&rec, &format!("odd-{n}"), Some(&pubj), Some(&g), None, &o);
    }
    notify_case(
        &rec,
        "long-message",
        None,
        Some(&format!(r#"{{"time": "g", "event": "vpn-up", "message": "{}"}}"#, "\u{1f600}".repeat(400))),
        None,
        &o,
    );
    notify_case(&rec, "reasons-string", Some(r#"{"time": "t", "ssid": "s", "verdict": "unsafe", "reasons": "abcdef"}"#), None, None, &o);
    notify_case(
        &rec,
        "reasons-dict",
        Some(r#"{"time": "t", "ssid": "s", "verdict": "unsafe", "reasons": {"r1": 1, "r2": 2}}"#),
        None,
        None,
        &o,
    );
    notify_case(&rec, "reasons-number", Some(r#"{"time": "t", "ssid": "s", "verdict": "unsafe", "reasons": 7}"#), None, None, &o);
    notify_case(&rec, "reasons-null", Some(r#"{"time": "t", "ssid": "s", "verdict": "safe", "reasons": null}"#), None, None, &o);
    notify_case(&rec, "verdict-odd", Some(r#"{"time": [1], "ssid": "s", "verdict": ["unsafe"]}"#), None, Some(r#"{"last": [1.0]}"#), &o);
    notify_case(&rec, "time-true", Some(r#"{"time": true, "ssid": "s", "verdict": "unsafe"}"#), None, Some(r#"{"last": 1}"#), &o);
    notify_case(&rec, "time-nan", Some(r#"{"time": NaN, "ssid": "s", "verdict": "unsafe"}"#), None, Some(r#"{"last": NaN}"#), &o);
    notify_case(&rec, "time-nan-list", Some(r#"{"time": [NaN], "ssid": "s", "verdict": "unsafe"}"#), None, Some(r#"{"last": [NaN]}"#), &o);
    // damaged files
    for (n, bad) in [
        ("not-json", "{\"time\": "),
        ("list", "[1, 2]"),
        ("string", "\"x\""),
        ("bom", "\u{feff}{}"),
        ("latin1", "{\"ssid\": \"caf\u{e9}\"}"),
        ("dup", r#"{"time": "a", "ssid": "x", "verdict": "safe", "time": "b"}"#),
        ("trailing", r#"{"time": "a"} x"#),
        ("deep", &format!("{{\"time\": \"t\", \"ssid\": {}1{}}}", "[".repeat(300), "]".repeat(300))),
    ] {
        notify_case(&rec, &format!("bad-public-{n}"), Some(bad), Some(bad), Some(bad), &o);
    }
    let latin1 = |r: &Root| {
        notify_root(r, Some(r#"{"time": "t", "ssid": "x", "verdict": "unsafe"}"#), None, None);
        r.write("/home/owner/.local/state/heimdall/wifi-notified.json", b"{\"last\": \"caf\xe9\"}");
    };
    case(&rec, "notify-seen-not-utf8", NOTIFY, &latin1, &[], &o, &["/home/owner", "/run"]);
    let folder = |r: &Root| {
        notify_root(r, None, None, None);
        r.mkdir("/run/heimdall-wifi/last.json", 0o755);
    };
    case(&rec, "notify-public-folder", NOTIFY, &folder, &[], &o, &["/home/owner", "/run"]);
    // where the state goes
    let xdg = Opts { env: vec![("XDG_STATE_HOME".into(), "/home/owner/xdg/".into())], ..notify_opts() };
    notify_case(&rec, "xdg", Some(unsafe_), None, None, &xdg);
    let empty_xdg = Opts { env: vec![("XDG_STATE_HOME".into(), String::new())], ..notify_opts() };
    notify_case(&rec, "xdg-empty", Some(unsafe_), None, None, &empty_xdg);
    let home_slash = Opts { env: vec![("HOME".into(), "/home/owner//".into())], ..notify_opts() };
    notify_case(&rec, "home-slashes", Some(unsafe_), None, None, &home_slash);
    let not_writable = Opts { env: vec![("XDG_STATE_HOME".into(), "/run/heimdall-wifi/last.json".into())], ..notify_opts() };
    notify_case(&rec, "state-unwritable", Some(unsafe_), Some(r#"{"time": "g", "event": "vpn-up"}"#), None, &not_writable);
    // no notify-send at all: it stops as Python did (FileNotFoundError), before anything is remembered
    let no_tool = Opts { env: vec![("PATH".into(), "/opt/none".into())], ..notify_opts() };
    let without = |r: &Root| notify_root(r, Some(unsafe_), None, None);
    case(&rec, "notify-no-notify-send", NOTIFY, &without, &[], &no_tool, &["/home/owner", "/run"]);
    // a notify-send that prints and fails: its output passes through, and nothing is noted as shown (HEI-110)
    let loud = |r: &Root| {
        notify_root(r, Some(unsafe_), Some(r#"{"time": "g", "event": "dropped"}"#), None);
        recorder(r, "notify-send", "echo shown; echo oops >&2; exit 3\n");
    };
    case(&rec, "notify-send-fails", NOTIFY, &loud, &["--any", "argument"], &o, &["/home/owner", "/run"]);
    rec.finish();
}

/// A protected network: told once, quietly, with what is still visible.
#[test]
fn notify_protected() {
    let rec = Recorded::new("notify-protected");
    let o = notify_opts();
    let exp = "Protected on Example-Phone: other devices can see this computer is there.\\u0007";
    for (name, public, seen) in [
        (
            "protected",
            format!(r#"{{"time": "t1", "ssid": "Example-Phone", "verdict": "protected", "reasons": [], "exposure": "{exp}"}}"#),
            None,
        ),
        ("protected-no-exposure", r#"{"time": "t1", "ssid": "Example-Phone", "verdict": "protected", "reasons": []}"#.to_string(), None),
        (
            "protected-odd-exposure",
            r#"{"time": "t1", "ssid": "Example-Phone", "verdict": "protected", "exposure": [1, 2]}"#.to_string(),
            None,
        ),
        ("protected-seen", r#"{"time": "t2", "ssid": "Example-Phone", "verdict": "protected"}"#.to_string(), Some(r#"{"last": "t1"}"#)),
    ] {
        let mut seen = seen.map(str::to_string);
        if name == "protected-seen" {
            seen = Some(format!(r#"{{"last": "t1", "{}": "protected"}}"#, heimdall::cli::wifitools::sha16("Example-Phone")));
        }
        let p = notify_case(&rec, name, Some(&public), None, seen.as_deref(), &o);
        let argv = p.1.read_str("/.fake-argv");
        if name == "protected-seen" {
            assert!(!argv.contains("notify-send"), "{argv}");
        } else {
            assert!(argv.contains("[-u] [low]") && argv.contains("[Wi-Fi protected: Example-Phone]"), "{argv}");
        }
    }
    rec.finish();
}

#[test]
fn notify_send_that_hangs_is_killed_after_thirty_seconds() {
    let hang = |r: &Root| {
        notify_root(r, Some(r#"{"time": "t", "ssid": "s", "verdict": "unsafe"}"#), None, None);
        recorder(r, "notify-send", "exec sleep 90\n");
    };
    let o = Opts { pid: true, timeout: std::time::Duration::from_secs(70), ..notify_opts() };
    let rec = Recorded::new("notify-hang");
    let (out, _) = case(&rec, "notify-hang", NOTIFY, &hang, &[], &o, &["/home/owner", "/run"]);
    assert_eq!(exception(&out.stderr, false).as_deref(), Some("TimeoutExpired"));
    rec.finish();
}

const SEEN: &str = "/home/owner/.local/state/heimdall/wifi-notified.json";

/// HEI-110: a login no notification can be shown in (a text-only one, or before the panel is up): what was not shown is not
/// noted as shown, one notice that fails keeps none of the others back, and the next run shows each of them once.
#[test]
fn what_could_not_be_shown_is_not_noted_as_shown() {
    let r = new_root("notify-not-shown");
    let o = notify_opts();
    notify_root(
        &r,
        Some(r#"{"time": "t1", "ssid": "Cafe", "verdict": "unsafe", "reasons": ["x"]}"#),
        Some(r#"{"time": "g1", "event": "dropped", "ssid": "Cafe", "message": "m"}"#),
        None,
    );
    r.write("/run/heimdall-wifi-guard/hidden.json", r#"{"uuid": "u-1", "ssid": "Example Lab", "message": "h"}"#);
    recorder(&r, "notify-send", "echo 'Failed to show notification: no such name' >&2; exit 1\n");
    let run = || {
        std::fs::write(r.host("/.fake-argv"), "").unwrap();
        let out = r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), &[], &o);
        (out.code, r.read_str("/.fake-argv").matches("notify-send [").count(), out)
    };
    let (code, asked, out) = run();
    assert_eq!((code, asked), (1, 3), "{out:?}");
    let seen = r.read(SEEN).map(|b| String::from_utf8(b).unwrap()).unwrap_or_default();
    assert!(!seen.contains("t1") && !seen.contains("g1") && !seen.contains("hidden "), "noted without being shown: {seen}");
    // one of them can be shown: it is noted, and only it
    recorder(&r, "notify-send", "case \"$*\" in *Disconnected*) exit 0 ;; esac\nexit 1\n");
    assert_eq!(run().0, 1);
    let seen = r.read_str(SEEN);
    assert!(seen.contains("g1") && !seen.contains("t1") && !seen.contains("hidden "), "{seen}");
    // a login that can show them (the notifier runs when its session starts): the rest, once
    recorder(&r, "notify-send", "exit 0\n");
    let (code, asked, out) = run();
    assert_eq!((code, asked), (0, 2), "{out:?}");
    let (code, asked, _) = run();
    assert_eq!((code, asked), (0, 0), "shown twice");
}

/// A panel that comes up a moment after the session starts: the unit's `--retry` shows the notice then, once, and gives up in
/// the end. What was shown but cannot be noted is not shown again and again.
#[test]
fn a_notice_that_cannot_be_shown_yet_is_tried_again_for_a_while() {
    let run = |test: &str, notify_send: &str, secs: &str, build: fn(&Root)| {
        let r = new_root(test);
        notify_root(&r, Some(r#"{"time": "t1", "ssid": "Cafe", "verdict": "caution", "reasons": ["x"]}"#), None, None);
        build(&r);
        recorder(&r, "notify-send", notify_send);
        let out = r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), &["--retry", secs], &notify_opts());
        (out.code, r.read_str("/.fake-argv").matches("notify-send [").count(), r.read(SEEN).is_some())
    };
    let late = "[ -e /srv/up ] || { : > /srv/up; exit 1; }\n";
    assert_eq!(run("notify-late", late, "60", |r| _ = r.mkdir("/srv", 0o777)), (0, 2, true), "shown at the second try");
    assert_eq!(run("notify-never", "exit 1\n", "6", |_| ()), (1, 2, false), "five seconds later once more, then no more");
    assert_eq!(run("notify-no-state", "exit 0\n", "60", |r| _ = r.write("/home/owner/.local/state", "")), (1, 1, false));
}

/// A notice can wait for the panel to start, and the path unit does not see what changes meanwhile: a verdict that comes
/// while one is shown is shown by the same run.
#[test]
fn a_verdict_that_comes_while_one_is_shown_is_shown_too() {
    let r = new_root("notify-meanwhile");
    notify_root(&r, Some(r#"{"time": "t1", "ssid": "Cafe", "verdict": "caution", "reasons": ["x"]}"#), None, None);
    r.write_mode("/run/heimdall-wifi/last.json", r#"{"time": "t1", "ssid": "Cafe", "verdict": "caution", "reasons": ["x"]}"#, 0o666);
    recorder(
        &r,
        "notify-send",
        "case \"$*\" in *Cafe*) echo '{\"time\": \"t2\", \"ssid\": \"Hotel\", \"verdict\": \"unsafe\", \"reasons\": [\"y\"]}' > /run/heimdall-wifi/last.json ;; esac\n",
    );
    let out = r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), &[], &notify_opts());
    assert_eq!(out.code, 0, "{out:?}");
    let argv = r.read_str("/.fake-argv");
    assert_eq!(argv.matches("notify-send [").count(), 2, "{argv}");
    assert!(argv.contains("[Be careful on Cafe]") && argv.contains("[Wi-Fi isn't safe: Hotel]"), "{argv}");
    assert!(r.read_str(SEEN).contains("\"last\": \"t2\""));
}

/// The notifier runs when a session starts, which can be hours after the verdict: what is said about being on a network
/// ("Disconnect, or turn on a VPN") is not said once the computer has left it, nor when it joins another one.
#[test]
fn a_verdict_on_a_network_the_computer_has_left_is_not_shown() {
    let o = notify_opts();
    let r = new_root("notify-left");
    let verdict = r#"{"time": "t1", "ssid": "Cafe", "verdict": "unsafe", "reasons": ["x"]}"#;
    let note = |ev: &str| format!(r#"{{"time": "g-{ev}", "event": "{ev}", "ssid": "Cafe", "message": "m"}}"#);
    let left = r#"{"wifi": null, "iface": null, "trusted": null, "level": null, "pending": null}"#;
    let state = "/run/heimdall-wifi-guard/state.json";
    recorder(&r, "nmcli", "[ \"$LANG\" = C ] || exit 9\ncat /srv/devices\n");
    r.write("/srv/devices", "wifi:disconnected\nethernet:connected\nwifi-p2p:disconnected\n");
    let run = || {
        std::fs::write(r.host("/.fake-argv"), "").unwrap();
        let out = r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), &[], &o);
        assert_eq!(out.code, 0, "{out:?}");
        r.read_str("/.fake-argv").lines().filter(|l| !l.starts_with("nmcli ")).map(|l| format!("{l}\n")).collect::<String>()
    };
    for ev in ["no-vpn", "vpn-up", "router-changed"] {
        notify_root(&r, Some(verdict), Some(&note(ev)), None);
        r.write(state, left);
        assert_eq!(run(), "", "{ev}");
        assert!(!r.read_str(SEEN).contains("\"last\"") && !r.read_str(SEEN).contains("\"guard\""), "noted as shown: {}", r.read_str(SEEN));
        // on its way to another network, and there, before that one's own verdict: still nothing about the one left
        r.write(state, r#"{"wifi": null, "pending": "0e3f5a1c-2222-4333-8444-955566667777"}"#);
        assert_eq!(run(), "", "{ev}");
        r.write(state, r#"{"wifi": "0e3f5a1c-2222-4333-8444-955566667777", "level": "untrusted", "pending": null}"#);
        assert_eq!(run(), "", "{ev}");
    }
    // the next verdict, on the network it is on now, is shown
    notify_root(&r, Some(&verdict.replace("t1", "t2")), None, None);
    assert!(run().contains("[Wi-Fi isn't safe: Cafe]"));
    // the guard keeps no network (it stopped on an error), but NetworkManager says it is connected, or connecting, or nothing:
    // the warning is shown
    for (t, devices) in [("t3", "wifi:connected\n"), ("t4", "wifi:connecting (getting IP configuration)\n"), ("t5", "")] {
        notify_root(&r, Some(&verdict.replace("t1", t)), None, None);
        r.write(state, left);
        r.write("/srv/devices", devices);
        assert!(run().contains("[Wi-Fi isn't safe: Cafe]"), "{devices}");
    }
    r.write("/srv/devices", "wifi:unavailable\n");
    // what happened stays true after the network is gone
    for ev in ["dropped", "same-phone", "wired"] {
        notify_root(&r, None, Some(&note(ev)), None);
        r.write(state, left);
        assert_eq!(run().matches("notify-send [").count(), 1, "{ev}");
    }
}

const HELD: &str = "/run/heimdall-net-gate/held.json";

/// HEI-134: the disk took nothing while networking was to be held off before the sign-in. Who signs in is told, once for each
/// time, whether it was held off all the same.
#[test]
fn how_networking_was_held_off_before_the_sign_in_is_shown_once() {
    let r = new_root("notify-gate");
    notify_root(&r, None, None, None);
    let run = || {
        std::fs::write(r.host("/.fake-argv"), "").unwrap();
        let out = r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), &[], &notify_opts());
        assert_eq!(out.code, 0, "{out:?}");
        r.read_str("/.fake-argv")
    };
    // (two starts of a computer without a clock lie within the same second)
    for (time, held, shown) in [
        ("1766567890.25", "memory", "[-u] [normal] [-i] [dialog-warning] [--] [Couldn't write to the disk before sign-in]"),
        ("1766567890.5", "nowhere", "[-u] [critical] [-i] [dialog-warning] [--] [Networks could connect before sign-in]"),
    ] {
        r.write(HELD, format!(r#"{{"time": {time}, "in": "{held}", "why": "w", "message": "{}"}}"#, "m".repeat(400)));
        assert_eq!(run(), format!("notify-send [-a] [Heimdall] {shown} [{}]\n", "m".repeat(300)));
        assert_eq!(run(), "", "shown twice");
    }
    std::fs::remove_file(r.host(HELD)).unwrap();
    assert_eq!(run(), "");
}

/// The home folder is on that disk as a rule. What was shown is then remembered in the runtime folder: each notice still comes
/// once, the ones after the first come too, and the list on the disk stays whole until the disk takes the new one.
#[test]
fn on_a_full_home_disk_each_notice_is_shown_once() {
    let r = new_root("notify-full");
    let old = r#"{"hidden x": true}"#;
    notify_root(&r, None, Some(r#"{"time": "g1", "event": "dropped", "ssid": "Cafe", "message": "m"}"#), Some(old));
    r.write_mode("/run/heimdall-wifi/last.json", r#"{"time": "t1", "ssid": "Cafe", "verdict": "unsafe", "reasons": ["x"]}"#, 0o666);
    r.write(HELD, r#"{"time": 1.5, "in": "memory", "why": "w", "message": "m"}"#);
    r.tool("heimdall-wifi-notify", "");
    let setup = format!(
        "H=\"$R/home/owner\"\nmkdir \"$R/tmp/home\"\nmount -t tmpfs -o size=16k none \"$R/tmp/home\"\ncp -a \"$H/.\" \"$R/tmp/home/\"\n\
         mount --move \"$R/tmp/home\" \"$H\"\ncat /dev/zero > \"$H/full\" 2>/dev/null || true\nmkdir -p \"$R/run/user/1000\"\n\
         chown -R 1000:1000 \"$H\" \"$R/run/user/1000\"\nmount --bind '{}' \"$R/usr/bin/heimdall-wifi-notify\"\n",
        rust_bin().display()
    );
    let steps = "run() { heimdall-wifi-notify; echo \"exit $?\"; }\nlist=~/.local/state/heimdall/wifi-notified.json\n\
                 run; run; cat $list; echo; rm ~/full\n\
                 echo '{\"time\": \"t2\", \"ssid\": \"Hotel\", \"verdict\": \"caution\"}' > /run/heimdall-wifi/last.json\n\
                 run; run; cat $list; echo; ls -A $XDG_RUNTIME_DIR ~/.local/state/heimdall";
    let o = Opts { setup, ..Opts::user().env("XDG_RUNTIME_DIR", "/run/user/1000") };
    let out = r.run_as("/usr/bin/session", Path::new("/usr/bin/bash"), &["-c", steps], &o);
    let key = |ssid| heimdall::cli::wifitools::sha16(ssid);
    let list = format!(
        r#"{{"hidden x": true, "gate": 1.5, "guard": "g1", "{}": "unsafe", "last": "t2", "{}": "caution"}}"#,
        key("Cafe"),
        key("Hotel")
    );
    let want = format!(
        "exit 0\nexit 0\n{old}\nexit 0\nexit 0\n{list}\n/home/owner/.local/state/heimdall:\nwifi-notified.json\n\n/run/user/1000:\n"
    );
    assert_eq!((out.code, out.stdout.as_str()), (0, want.as_str()), "{out:?}");
    let shown: Vec<String> =
        r.read_str("/.fake-argv").lines().filter_map(|l| l.split(" [--] [").nth(1)).map(|l| l.split(']').next().unwrap().into()).collect();
    let once = ["Couldn't write to the disk before sign-in", "Disconnected from Cafe", "Wi-Fi isn't safe: Cafe", "Be careful on Hotel"];
    assert_eq!(shown, once);
}

/// HEI-16 (newer than the port): "Trust this network" on the notices of a network that needs care or is not safe. The
/// notifier hands the notification to a unit of its own (systemd-run --user), which shows it with the button, waits for the
/// answer and runs `pkexec /usr/bin/heimdall-wifi-guard trust --uuid UUID`; the network's name stays after "--" everywhere.
#[test]
fn notify_trust_button() {
    let o = notify_opts();
    let uuid = "0e3f5a1c-2222-4333-8444-955566667777";
    let caution = r#"{"time": "t-button", "ssid": "--help", "verdict": "caution", "reasons": ["open network"]}"#;
    let stamp = heimdall::cli::wifitools::sha16("\"t-button\"");
    let state = |level: &str, wifi: &str| format!(r#"{{"wifi": "{wifi}", "iface": "wlan0", "level": "{level}", "trusted": false}}"#);
    // the notifier's side: the guard's connection, untrusted, with a password
    let mk = |tag: &str, public: &str, st: Option<String>, key: &str, run: &str| {
        let r = new_root(&format!("notify-button-{tag}"));
        notify_root(&r, Some(public), None, None);
        if let Some(s) = st {
            r.write("/run/heimdall-wifi-guard/state.json", s);
        }
        recorder(&r, "nmcli", &format!("printf '%s\\n' '{key}'\n"));
        recorder(&r, "systemd-run", run);
        r
    };
    let notifier = |r: &Root| r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), &[], &o);
    let r = mk("start", caution, Some(state("untrusted", uuid)), "wpa-psk", "exit 0\n");
    let out = notifier(&r);
    assert_eq!(out.code, 0, "{out:?}");
    let argv = r.read_str("/.fake-argv");
    assert_eq!(
        argv,
        format!(
            "nmcli [-g] [802-11-wireless-security.key-mgmt] [connection] [show] [uuid] [{uuid}]\n\
             systemd-run [--user] [--quiet] [--collect] [--service-type=notify] [--property=TimeoutStartSec=30] \
             [--property=PartOf=graphical-session.target] [--unit=heimdall-wifi-trust-{stamp}] [--] [/usr/bin/heimdall-wifi-notify] \
             [trust-ask] [{uuid}] [{stamp}]\n"
        ),
        "the button's side started, nothing shown here"
    );
    assert!(r.read_str("/home/owner/.local/state/heimdall/wifi-notified.json").contains("\"last\": \"t-button\""), "remembered as shown");
    // no user manager to start it, or its side could not show it: the notification without the button
    let r = mk("no-manager", caution, Some(state("untrusted", uuid)), "wpa-psk", "echo 'Failed to connect to bus' >&2; exit 1\n");
    assert_eq!(notifier(&r).code, 0);
    let argv = r.read_str("/.fake-argv");
    assert!(argv.ends_with("notify-send [-a] [Heimdall] [-u] [normal] [-i] [network-wireless] [--] [Be careful on --help] [Open network.\nIt's a good idea to use a VPN here.]\n"), "{argv}");
    // that one cannot be shown either: not noted as shown (HEI-110)
    recorder(&r, "notify-send", "exit 1\n");
    r.write("/run/heimdall-wifi/last.json", caution.replace("t-button", "t-again"));
    assert_eq!(notifier(&r).code, 1);
    let seen = r.read_str(SEEN);
    assert!(seen.contains("t-button") && !seen.contains("t-again"), "{seen}");
    // no button: a safe or protected verdict, a network the guard trusts (or home), no UUID or not one as NetworkManager writes
    // it, a network without a password (the guard would refuse it), NetworkManager not answering, no state at all
    let safe = r#"{"time": "t-safe", "ssid": "Cafe", "verdict": "safe", "reasons": []}"#;
    let protected = r#"{"time": "t-prot", "ssid": "Cafe", "verdict": "protected", "reasons": []}"#;
    let unsafe_ = r#"{"time": "t-unsafe", "ssid": "Cafe", "verdict": "unsafe", "reasons": ["x"]}"#;
    for (tag, public, st, key) in [
        ("safe", safe, Some(state("untrusted", uuid)), "wpa-psk"),
        ("protected", protected, Some(state("untrusted", uuid)), "wpa-psk"),
        ("trusted", unsafe_, Some(state("trusted", uuid)), "wpa-psk"),
        ("home", caution, Some(state("home", uuid)), "sae"),
        ("not-a-uuid", caution, Some(state("untrusted", "cafe-uuid")), "wpa-psk"),
        ("uppercase", caution, Some(state("untrusted", &uuid.to_uppercase())), "wpa-psk"),
        ("injected", caution, Some(state("untrusted", "0e3f5a1c-2222-4333-8444-95556666777$(x)")), "wpa-psk"),
        ("no-wifi", unsafe_, Some(r#"{"wifi": null, "level": "untrusted"}"#.to_string()), "wpa-psk"),
        ("open", caution, Some(state("untrusted", uuid)), ""),
        ("owe", unsafe_, Some(state("untrusted", uuid)), "owe"),
        ("enterprise", unsafe_, Some(state("untrusted", uuid)), "wpa-eap"),
        ("no-state", caution, None, "wpa-psk"),
        ("state-broken", caution, Some("{".to_string()), "wpa-psk"),
    ] {
        let r = mk(tag, public, st, key, "exit 0\n");
        let out = notifier(&r);
        assert_eq!(out.code, 0, "{tag}: {out:?}");
        let argv = r.read_str("/.fake-argv");
        assert!(!argv.contains("systemd-run") && !argv.contains("[-A]"), "{tag}: {argv}");
        if !matches!(tag, "safe" | "protected") {
            assert!(argv.contains("notify-send [-a] [Heimdall] [-u]"), "{tag}: shown as before: {argv}");
        }
    }
    let r = mk("nmcli-fails", caution, Some(state("untrusted", uuid)), "wpa-psk", "exit 0\n");
    recorder(&r, "nmcli", "echo 'Error: unknown connection' >&2; exit 10\n");
    notifier(&r);
    assert!(!r.read_str("/.fake-argv").contains("systemd-run"), "{}", r.read_str("/.fake-argv"));

    // the button's side: the notification with the button (waiting for the answer), then the guard through pkexec, then
    // what the guard said
    let ask = |tag: &str, answer: &str, pkexec: &str, public: &str, args: &[&str]| {
        let r = new_root(&format!("notify-ask-{tag}"));
        notify_root(&r, Some(public), None, None);
        recorder(&r, "notify-send", &format!("case \"$*\" in *trust=Trust*) printf '7\\n{answer}' ;; esac\nexit 0\n"));
        recorder(&r, "pkexec", pkexec);
        let out = r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), args, &o);
        (out, r.read_str("/.fake-argv"))
    };
    let args = ["trust-ask", uuid, stamp.as_str()];
    let trusted = "echo \"--help is trusted now (WPA2-Personal). You won't be told anymore that it's untrusted.\"; echo 'Protections unchanged.'\nexit 0\n";
    let (out, argv) = ask("trust", "trust\\n", trusted, caution, &args);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(
        argv,
        format!(
            "notify-send [-a] [Heimdall] [-p] [-A] [trust=Trust this network] [-u] [normal] [-i] [network-wireless] [--] [Be careful on --help] \
             [Open network.\nIt's a good idea to use a VPN here.]\n\
             pkexec [/usr/bin/heimdall-wifi-guard] [trust] [--uuid] [{uuid}]\n\
             notify-send [-a] [Heimdall] [-u] [low] [-i] [network-wireless] [--] [Wi-Fi trusted: --help] \
             [--help is trusted now (WPA2-Personal). You won't be told anymore that it's untrusted.]\n"
        )
    );
    // an unsafe network too, the critical notice with the button
    let unsafe_b = r#"{"time": "t-button", "ssid": "Cafe", "verdict": "unsafe", "reasons": ["intercepted"]}"#;
    let (_, argv) = ask("unsafe", "trust\\n", trusted, unsafe_b, &args);
    assert!(
        argv.starts_with("notify-send [-a] [Heimdall] [-p] [-A] [trust=Trust this network] [-u] [critical] [-i] [network-wireless-disconnected] [--] [Wi-Fi isn't safe: Cafe]"),
        "{argv}"
    );
    // refused by the guard (no longer the network connected now): what it said
    let refused = "echo \"That isn't the network you're connected to now, so nothing was changed.\" >&2\nexit 1\n";
    let (_, argv) = ask("refused", "trust\\n", refused, caution, &args);
    assert!(
        argv.ends_with("notify-send [-a] [Heimdall] [-u] [normal] [-i] [network-wireless] [--] [Wi-Fi not trusted: --help] [That isn't the network you're connected to now, so nothing was changed.]\n"),
        "{argv}"
    );
    // the password dialog closed (126), or the notification closed without the button: nothing more
    let (_, argv) = ask("dismissed", "trust\\n", "exit 126\n", caution, &args);
    assert!(argv.matches("notify-send [").count() == 1 && argv.contains("\npkexec ["), "{argv}");
    let (_, argv) = ask("closed", "", trusted, caution, &args);
    assert_eq!(argv.matches("notify-send [").count(), 1, "{argv}");
    assert!(!argv.contains("pkexec"));
    // a newer verdict by now (its own notification shows it), or another kind of verdict: nothing
    let (_, argv) = ask("newer", "trust\\n", trusted, &caution.replace("t-button", "t-later"), &args);
    assert_eq!(argv, "");
    let (_, argv) = ask("safe-now", "trust\\n", trusted, &safe.replace("t-safe", "t-button"), &args);
    assert_eq!(argv, "");
    // only as the notifier starts it: a UUID as NetworkManager writes it and a stamp
    let (st, upper) = (stamp.as_str(), stamp.to_uppercase());
    for bad in [
        &["trust-ask"][..],
        &["trust-ask", "cafe-uuid", st],
        &["trust-ask", uuid, "x"],
        &["trust-ask", uuid, upper.as_str()],
        &["trust-ask", uuid, st, "extra"],
        &["trust-ask", "--uuid", uuid],
    ] {
        let (out, argv) = ask("bad-args", "trust\\n", trusted, caution, bad);
        assert_eq!((out.code, argv.as_str()), (2, ""), "{bad:?}");
    }

    // both sides together: the notifier starts the button's side (a systemd-run that runs it), which asks and trusts
    let r =
        mk("together", caution, Some(state("untrusted", uuid)), "wpa-psk", "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n");
    recorder(&r, "notify-send", "case \"$*\" in *trust=Trust*) echo 7; echo trust ;; esac\nexit 0\n");
    recorder(&r, "pkexec", trusted);
    assert_eq!(notifier(&r).code, 0);
    let argv = r.read_str("/.fake-argv");
    assert!(argv.contains(&format!("pkexec [/usr/bin/heimdall-wifi-guard] [trust] [--uuid] [{uuid}]")), "{argv}");
    assert!(argv.contains("[Wi-Fi trusted: --help]"), "{argv}");
}

/// The button's side tells its unit's manager (systemd-run --service-type=notify) when its notification is on the screen, and
/// only then: the notifier notes the verdict as shown on that word (HEI-110).
#[test]
fn the_trust_buttons_side_says_when_it_is_shown() {
    let uuid = "0e3f5a1c-2222-4333-8444-955566667777";
    let caution = r#"{"time": "t-button", "ssid": "Cafe", "verdict": "caution", "reasons": ["open network"]}"#;
    let stamp = heimdall::cli::wifitools::sha16("\"t-button\"");
    // what the manager heard, and whether the notification was still unanswered then
    let heard = |tag: &str, public: &str, notify_send: &str| {
        let r = new_root(&format!("notify-ready-{tag}"));
        notify_root(&r, Some(public), None, None);
        recorder(&r, "notify-send", notify_send);
        // the root's own path is too long for a socket's address
        let run = std::fs::File::open(r.host("/run")).unwrap();
        let short = format!("/proc/self/fd/{}/manager", std::os::fd::AsRawFd::as_raw_fd(&run));
        let socket = std::os::unix::net::UnixDatagram::bind(&short).unwrap();
        std::fs::set_permissions(r.host("/run/manager"), std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
        socket.set_read_timeout(Some(std::time::Duration::from_secs(60))).unwrap();
        let answered = r.host("/tmp/answered");
        let manager = std::thread::spawn(move || {
            let mut b = [0u8; 64];
            let n = socket.recv(&mut b).unwrap();
            (String::from_utf8_lossy(&b[..n]).into_owned(), !answered.exists())
        });
        let o = Opts { env: vec![("NOTIFY_SOCKET".into(), "/run/manager".into())], ..notify_opts() };
        let out = r.run_as("/usr/bin/heimdall-wifi-notify", &rust_bin(), &["trust-ask", uuid, &stamp], &o);
        assert_eq!(out.code, 0, "{out:?}");
        // the program has ended: what it had to say is said, and this ends the manager's wait when that was nothing
        let _ = std::os::unix::net::UnixDatagram::unbound().unwrap().send_to(b"(nothing)", &short);
        manager.join().unwrap()
    };
    assert_eq!(heard("shown", caution, "echo 7\nsleep 1\ntouch /tmp/answered\n"), ("READY=1".into(), true));
    // notify-send 0.8 prints the number 0 for one it could not show
    assert_eq!(heard("failed", caution, "echo 'Failed to show notification' >&2\necho 0\nexit 1\n").0, "(nothing)");
    // a newer verdict has its own notification: the older one needs none
    assert_eq!(heard("newer", &caution.replace("t-button", "t-later"), "exit 1\n").0, "READY=1");
}

// ---- heimdall-wifi-guard

fn root_opts() -> Opts {
    guard_opts()
}

fn guard_steps<'a>(rec: &'a Recorded, test: &str, build: &dyn Fn(&Root)) -> Steps<'a> {
    Steps::new(rec, &format!("guard-{test}"), GUARD, GUARD_DIRS, &|r: &Root| {
        guard_root(r);
        build(r);
    })
}

fn argv_log(t: &Steps) -> String {
    t.r.read_str("/.fake-argv")
}

/// The eight cases of the guard's first Python tests (each now also a test of its own in tests/cli_wifi_guard.rs), as whole
/// runs.
#[test]
fn guard_cases() {
    let rec = Recorded::new("guard-cases");
    let o = root_opts();
    // an untrusted network: locked before the connection carries traffic, then the VPN
    let mut t = guard_steps(&rec, "untrusted-locks-then-vpn", &|r| {
        vpn_conf(r);
        on_wifi(r, "cafe-uuid", ROUTER);
        r.write("/srv/avahi-on", "");
    });
    t.step(&["pre-up", "wlan0", "cafe-uuid"], &o);
    assert!(argv_log(&t).contains("nft [-f] [-]") && t.r.read("/srv/table").is_some(), "locked: {}", argv_log(&t));
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    let log = argv_log(&t);
    assert!(log.contains("nmcli [connection] [up] [vpn-uuid]") && !log.contains("[device] [disconnect]"), "{log}");
    // Avahi keeps running: the quiet table keeps what it announces in (HEI-17)
    assert!(!log.contains("avahi") && t.r.read("/srv/avahi-on").is_some() && t.r.read("/srv/quiet").is_some(), "{log}");
    assert!(log.contains("[ipv4.dhcp-send-hostname] [no]"), "{log}");
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("\"event\": \"vpn-up\""));
    // the VPN failing drops the Wi-Fi
    let mut t = guard_steps(&rec, "vpn-fails", &|r| {
        vpn_conf(r);
        on_wifi(r, "cafe-uuid", ROUTER);
        r.write("/srv/vpn-fails", "");
    });
    t.step(&["pre-up", "wlan0", "cafe-uuid"], &o);
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    assert!(argv_log(&t).contains("nmcli [device] [disconnect] [wlan0]"));
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("\"event\": \"dropped\""));
    // the VPN dropping later drops the Wi-Fi
    let mut t = guard_steps(&rec, "vpn-drops-later", &|r| {
        vpn_conf(r);
        on_wifi(r, "cafe-uuid", ROUTER);
    });
    t.step(&["pre-up", "wlan0", "cafe-uuid"], &o);
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    t.step(&["down", "wg-heimdall", "vpn-uuid"], &o);
    assert!(argv_log(&t).contains("nmcli [device] [disconnect] [wlan0]"));
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("\"event\": \"dropped\""));
    // a trusted network is left alone, unless its router is another one
    let mut t = guard_steps(&rec, "trusted-unless-router-differs", &|r| {
        vpn_conf(r);
        trusted_home(r);
        on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", ROUTER);
    });
    t.step(&["pre-up", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
    t.step(&["up", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
    assert!(!argv_log(&t).contains("nft [-f]") && !argv_log(&t).contains("[connection] [up]"), "{}", argv_log(&t));
    // another router: not home any more; recognized by its password, so trusted, with every protection (the VPN too)
    t.change(|r| on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", STRANGER));
    t.step(&["up", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
    assert!(argv_log(&t).contains("nft [-f] [-]") && argv_log(&t).contains("nmcli [connection] [up] [vpn-uuid]"));
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("device list is paused"));
    // ... and with no password to recognize it by: untrusted
    t.change(|r| {
        r.write("/srv/key", "\n");
    });
    t.step(&["up", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("its router is different, so it's treated as untrusted"));
    // the real hardware address is replaced by one of the network's own, unless one was chosen
    for cloned in ["", "permanent", "preserve", "--", "  permanent  ", "random", "stable", "00:00:5E:00:53:5E"] {
        let mut t = guard_steps(&rec, &format!("cloned-{}", cloned.trim()), &|r| {
            on_wifi(r, "cafe-uuid", ROUTER);
            r.write("/srv/cloned", format!("{cloned}\n"));
        });
        t.step(&["up", "wlan0", "cafe-uuid"], &o);
        let stable = argv_log(&t).contains("[802-11-wireless.cloned-mac-address] [stable]");
        assert_eq!(stable, matches!(cloned.trim(), "" | "permanent" | "preserve" | "--"), "{cloned:?}");
    }
    // no VPN: quiet (the quiet table, no lockdown), and told on every connection (the owner's choice)
    let mut t = guard_steps(&rec, "no-vpn", &|r| on_wifi(r, "cafe-uuid", ROUTER));
    t.step(&["pre-up", "wlan0", "cafe-uuid"], &o);
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    assert!(t.r.read("/srv/table").is_none() && t.r.read("/srv/quiet").is_some(), "{}", argv_log(&t));
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("no-vpn"));
    t.change(|r| {
        r.write("/run/heimdall-wifi-guard/last.json", "{}");
    });
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("no-vpn"), "again on the next connection");
    // a trusted phone hotspot: no notices, every protection kept, its router's address new on each restart
    let phone = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
    let mut t = guard_steps(&rec, "trusted-hotspot", &|r| {
        on_wifi(r, phone, "02:00:00:00:00:01");
        r.write("/srv/ssid", "Example-Phone\n");
        r.write("/srv/key", "sae\n");
        r.write("/srv/avahi-on", "");
        r.write(
            "/etc/heimdall/wifi-trusted.json",
            format!(r#"{{"{phone}": {{"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "sae", "routers": []}}}}"#),
        );
    });
    for mac in ["02:00:00:00:00:01", "06:00:00:00:00:02"] {
        t.change(|r| on_wifi(r, phone, mac));
        t.step(&["pre-up", "wlan0", phone], &o);
        t.step(&["up", "wlan0", phone], &o);
        assert!(t.r.read("/run/heimdall-wifi-guard/last.json").is_none(), "no notice on a trusted network");
        assert!(t.r.read("/srv/quiet").is_some() && argv_log(&t).contains("[connection.mdns] [no]"), "{}", argv_log(&t));
        assert!(t.r.read_str("/run/heimdall-wifi-guard/state.json").contains("\"level\": \"trusted\""));
    }
    t.step(&["down", "wlan0", phone], &o);
    assert!(t.r.read("/srv/quiet").is_some(), "the quiet table stays for the next network");
    // with a VPN set up: it is used, and its dropping still drops the Wi-Fi
    t.change(vpn_conf);
    t.step(&["pre-up", "wlan0", phone], &o);
    t.step(&["up", "wlan0", phone], &o);
    assert!(argv_log(&t).contains("nmcli [connection] [up] [vpn-uuid]") && t.r.read("/run/heimdall-wifi-guard/last.json").is_none());
    t.step(&["down", "wg-heimdall", "vpn-uuid"], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("\"event\": \"dropped\""));
    // the trusted name with a weaker lock: untrusted, and told why
    t.change(|r| {
        r.write("/srv/key", "wpa-psk\n");
    });
    t.step(&["up", "wlan0", phone], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("not its security (it's WPA2-Personal now)"));
    // home takes the quiet table away
    t.change(|r| {
        r.write(
            "/etc/heimdall/wifi-trusted.json",
            format!(r#"{{"{phone}": {{"ssid": "Example-Phone", "routers": ["{}"]}}}}"#, ROUTER.to_uppercase()),
        );
        on_wifi(r, phone, ROUTER);
    });
    t.step(&["up", "wlan0", phone], &o);
    assert!(t.r.read("/srv/quiet").is_none() && t.r.read("/srv/table").is_none());
    // the rules allow only DHCP and the VPN; a WireGuard file is read
    let mut t = guard_steps(&rec, "ruleset", &|r| {
        r.write(
            "/srv/wg.conf",
            "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nEndpoint = 203.0.113.5:51820\n[Peer]\nendpoint=[2001:db8::5]:51820\n",
        );
    });
    let rs = t.step(&["ruleset-check", "/srv/wg.conf"], &o);
    assert!(rs.stdout.contains("policy drop;") && rs.stdout.contains("ip daddr 203.0.113.5 udp dport 51820 accept"), "{}", rs.stdout);
    assert!(rs.stdout.contains("ip6 daddr 2001:db8::5 udp dport 51820 accept") && rs.stdout.contains("oifname \"wg-heimdall\" accept"));
    assert!(!rs.stdout.contains("tcp"));
    rec.finish();
}

/// Untrusted wired networks get the private profile (R19): what up, trust, untrust and status do on one, as whole runs.
#[test]
fn guard_wired() {
    let rec = Recorded::new("guard-wired");
    let o = root_opts();
    let last = "/run/heimdall-wifi-guard/last.json";
    // untrusted: the private profile and IPv6 privacy, a note once a day while the real address is in use; nothing of Wi-Fi's
    let mut t = guard_steps(&rec, "wired-untrusted", &|r| {
        vpn_conf(r);
        on_wired(r, ROUTER);
        r.write("/srv/avahi-on", "");
    });
    t.step(&["pre-up", "eth0", WIRED], &o);
    t.step(&["up", "eth0", WIRED], &o);
    let log = argv_log(&t);
    assert!(log.contains("[ipv4.dhcp-client-id] [mac] [ipv6.dhcp-duid] [ll]"), "{log}");
    assert!(log.contains("[802-3-ethernet.cloned-mac-address] [stable] [802-3-ethernet.generate-mac-address-mask] []"), "{log}");
    assert!(log.contains("[ipv6.ip6-privacy] [2] [ipv6.addr-gen-mode] [stable-privacy]"), "{log}");
    assert!(!log.contains("nft") && !log.contains("[connection] [up]") && !log.contains("avahi") && !log.contains("802-11"), "{log}");
    assert!(t.r.read("/run/heimdall-wifi-guard/state.json").is_none(), "Wi-Fi's state is not touched");
    assert!(t.r.read_str(last).contains("\"event\": \"wired\""), "{}", t.r.read_str(last));
    t.change(|r| {
        r.write(last, "{}");
    });
    t.step(&["up", "eth0", WIRED], &o);
    assert_eq!(t.r.read_str(last), "{}", "once a day");
    // its own address in use already: nothing to tell; a chosen address is kept
    t.change(|r| {
        let _ = std::fs::remove_file(r.host("/run/heimdall-wifi-guard/notes.json"));
        r.write("/srv/link", r#"[{"ifname":"eth0","address":"02:00:00:00:00:07","permaddr":"00:00:5e:00:53:07"}]"#);
        r.write("/srv/cloned", "random\n");
    });
    t.step(&["up", "eth0", WIRED], &o);
    assert_eq!(t.r.read_str(last), "{}");
    // other kinds of connection are not touched
    for kind in ["wireguard\n", "bridge\n", ""] {
        let mut t = guard_steps(&rec, &format!("wired-kind-{}", kind.trim()), &|r| {
            on_wired(r, ROUTER);
            r.write("/srv/ctype", kind);
        });
        t.step(&["up", "wg-heimdall", "vpn-uuid"], &o);
        assert!(!argv_log(&t).contains("[modify]"), "{kind:?}");
    }
    // trust: alone it is refused (nothing to stop); --home binds it to the router; --real-address gives the real address
    let mut t = guard_steps(&rec, "wired-trust", &|r| on_wired(r, ROUTER));
    let rs = t.step(&["trust"], &o);
    assert!(rs.stderr.contains("trust --home") && t.r.read("/etc/heimdall/wifi-trusted.json").is_none(), "{}", rs.stderr);
    t.step(&["trust", "--home", "--uuid", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
    assert!(t.r.read("/etc/heimdall/wifi-trusted.json").is_none());
    t.step(&["trust", "--home", "--uuid", WIRED], &o);
    let file = t.r.read_str("/etc/heimdall/wifi-trusted.json");
    assert!(file.contains("\"wired\": true") && file.contains("\"name\": \"Wired connection 1\"") && !file.contains("ssid"), "{file}");
    assert!(!argv_log(&t).contains("permanent"));
    t.step(&["trust", "--home", "--real-address"], &o);
    assert!(argv_log(&t).contains("[802-3-ethernet.cloned-mac-address] [permanent] [ipv4.dhcp-send-hostname] [yes]"));
    // at home: left alone; elsewhere (another router): private again, and told the real address was used there
    t.change(|r| {
        let _ = std::fs::remove_file(r.host("/.fake-argv"));
    });
    t.step(&["up", "eth0", WIRED], &o);
    assert!(!t.r.read_str("/.fake-argv").contains("[modify]"), "{}", t.r.read_str("/.fake-argv"));
    t.change(|r| on_wired(r, STRANGER));
    t.step(&["up", "eth0", WIRED], &o);
    assert!(t.r.read_str("/.fake-argv").contains("[802-3-ethernet.cloned-mac-address] [stable]"));
    assert!(t.r.read_str(last).contains("router is a different one"));
    // the router not answering: left as it is
    t.change(|r| {
        let _ = std::fs::remove_file(r.host("/.fake-argv"));
        r.write("/srv/neigh", "[]");
    });
    t.step(&["up", "eth0", WIRED], &o);
    assert!(!t.r.read_str("/.fake-argv").contains("[modify]"));
    // status names it; untrust by its name puts the profile back to private
    let rs = t.step(&["status"], &o);
    assert!(rs.stdout.contains("  Wired connection 1: home (wired), router 00:00:5E:00:53:01"), "{}", rs.stdout);
    assert!(rs.stdout.contains("wired now: Wired connection 1, home; a hardware address of its own here: no"), "{}", rs.stdout);
    let rs = t.step(&["untrust", "Wired connection 1"], &o);
    assert!(rs.stdout.contains("Wired connection 1 (wired): from the next connection on"), "{}", rs.stdout);
    assert!(t.r.read_str("/.fake-argv").contains(&format!("nmcli [connection] [modify] [{WIRED}] [ipv4.dhcp-send-hostname] [no]")));
    // with Wi-Fi up too, Wi-Fi comes first; the wired one by its UUID
    let mut t = guard_steps(&rec, "wired-and-wifi", &|r| {
        on_wired(r, ROUTER);
        r.write("/srv/devices", "wlan0:wifi:connected:Cafe\neth0:ethernet:connected:Wired connection 1\n");
        r.write("/srv/con-uuid-wlan0", "cafe-uuid\n");
    });
    let rs = t.step(&["trust", "--home", "--uuid", WIRED], &o);
    assert!(rs.stdout.contains("Home network (wired)"), "{} {}", rs.stdout, rs.stderr);
    t.step(&["trust"], &o);
    let file = t.r.read_str("/etc/heimdall/wifi-trusted.json");
    assert!(file.contains("\"cafe-uuid\": {\n  \"ssid\": \"Cafe\""), "{file}");
    t.step(&["status"], &o);
    // odd entries: not wired ones, so not home
    for (n, e) in [r#"{"name": "x", "wired": 1, "level": "home", "routers": ["00:00:5E:00:53:01"]}"#, r#"{"ssid": "Home"}"#, "[1]", "null"]
        .iter()
        .enumerate()
    {
        let mut t = guard_steps(&rec, &format!("wired-odd-{n}"), &|r| {
            on_wired(r, ROUTER);
            r.write("/etc/heimdall/wifi-trusted.json", format!(r#"{{"{WIRED}": {e}, "x": 5}}"#));
        });
        t.step(&["up", "eth0", WIRED], &o);
        assert!(argv_log(&t).contains("[802-3-ethernet.cloned-mac-address] [stable]"), "{e}");
        t.step(&["status"], &o);
        t.step(&["untrust", WIRED], &o);
    }
    rec.finish();
}

#[test]
fn guard_commands() {
    let rec = Recorded::new("guard-commands");
    let o = root_opts();
    let user = Opts::user();
    // usage, and what needs root
    let mut t = guard_steps(&rec, "usage", &|_| {});
    for args in [&[][..], &["help"], &["pre-up", "wlan0"], &["untrust"], &["vpn-import"], &["up"], &["frobnicate", "x"]] {
        let out = t.step(args, &o);
        assert_eq!(out.code, 2);
    }
    for args in [
        &["trust"][..],
        &["untrust", "Home"],
        &["vpn-import", "/x"],
        &["vpn-remove"],
        &["sign-in"],
        &["ruleset-check"],
        &["pre-up", "wlan0", "u"],
        &["down", "a", "b", "c"],
    ] {
        let out = t.step(args, &user);
        assert_eq!(out.code, 1, "{args:?}");
    }
    // status: nothing, then as root and as a user with networks, a VPN and the lockdown on
    t.step(&["status"], &user);
    t.step(&["status"], &o);
    t.change(|r| {
        vpn_conf(r);
        r.write(
            "/etc/heimdall/wifi-trusted.json",
            r#"{"0e3f5a1c-2222-4333-8444-955566667777": {"ssid": "Home", "routers": ["00:00:5E:00:53:01", "00:00:5E:00:53:02"]}, "u2": {"ssid": null, "routers": "AB"}, "u3": {"ssid": ["x"]}}"#,
        );
        on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", ROUTER);
        r.write("/srv/table", "");
    });
    t.step(&["status"], &o);
    t.step(&["status"], &user);
    t.change(|r| on_wifi(r, "cafe-uuid", ROUTER));
    t.step(&["status"], &o);
    // trust: the network on now, then again (no second copy), then a second router
    let mut t = guard_steps(&rec, "trust", &|r| {
        on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", ROUTER);
        r.write("/srv/ssid", "Home Sweet: Home\n");
        r.write("/srv/avahi-on", "");
    });
    t.step(&["trust"], &o);
    t.step(&["trust"], &o);
    t.change(|r| on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", "00:00:5e:00:53:02"));
    t.step(&["trust"], &o);
    t.step(&["status"], &o);
    t.step(&["untrust", "nothing-by-that-name"], &o);
    t.step(&["untrust", "Home Sweet: Home"], &o);
    t.step(&["status"], &o);
    // trust when not on Wi-Fi, and when the router does not answer (five tries, a ping each)
    let mut t = guard_steps(&rec, "trust-refused", &|_| {});
    t.step(&["trust"], &o);
    t.change(|r| {
        on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", ROUTER);
        r.write("/srv/neigh", "[]");
    });
    let out = t.step(&["trust", "--home"], &o);
    assert!(out.stderr.contains("couldn't read the router's hardware address"), "{}", out.stderr);
    t.change(|r| {
        r.write("/srv/neigh-later", format!(r#"[{{"dst":"192.0.2.1","lladdr":"{ROUTER}"}}]"#));
    });
    t.step(&["trust", "--home"], &o);
    t.change(|r| {
        r.write("/srv/modify-fails", "");
    });
    t.step(&["untrust", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
    t.step(&["trust", "--home", "--real-address"], &o);
    // trust levels: home, home with the real address, by profile, refused locks; status with protections; untrust
    let phone = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
    let mut t = guard_steps(&rec, "trust-levels", &|r| {
        on_wifi(r, phone, ROUTER);
        r.write("/srv/ssid", "Example-Phone\n");
        r.write("/srv/key", "sae\n");
        r.write("/srv/avahi-on", "");
        r.write("/srv/quiet", "");
        r.write("/srv/cloned", "permanent\n");
    });
    for args in [&["trust", "--real-address"][..], &["trust", "--uuid", "other"], &["trust", "--uuid"], &["trust", "--uuid", phone]] {
        t.step(args, &o);
    }
    t.change(|r| {
        r.write(
            "/run/heimdall-wifi-guard/state.json",
            format!(r#"{{"wifi": "{phone}", "level": "trusted", "protections": {{"firewall": true, "not_announcing": true, "own_address": false, "no_name": true, "vpn": false}}}}"#),
        );
    });
    t.step(&["status"], &o);
    t.step(&["status"], &user);
    t.step(&["trust", "--home"], &o);
    t.step(&["trust", "--home", "--real-address"], &o);
    t.step(&["status"], &o);
    t.step(&["untrust", "Example-Phone"], &o);
    for key in ["\n", "owe\n", "none\n", "wpa-eap\n", "wpa-eap-suite-b-192\n", "something-new\n"] {
        t.change(|r| {
            r.write("/srv/key", key);
        });
        let out = t.step(&["trust"], &o);
        assert_eq!(out.code, 1, "{key:?}");
    }
    t.change(|r| {
        r.write(
            "/etc/heimdall/wifi-trusted.json",
            r#"{"a": {"ssid": "x", "level": "trusted", "key_mgmt": ["sae"], "routers": "AB"}, "b": {"level": 5}, "c": [], "d": {}}"#,
        );
        r.write(
            "/srv/quiet-listing",
            "comment \"heimdall quiet 4\" counter packets 99999999999999999999 bytes 1 counter packets \u{663}2 counter packets 7\n",
        );
    });
    t.step(&["status"], &o);
    t.step(&["quiet-check"], &o);
    t.step(&["quiet-check"], &user);
    // vpn-import: endpoints by address and by name, CRLF line ends, the file private while NetworkManager reads it
    let wg = "[Interface]\r\nPrivateKey = cHJpdmF0ZQ==\r\nAddress = 10.2.0.2/32\r\n\r\n[Peer]\r\nPublicKey = cHVibGlj\r\nEndpoint = vpn.example:51820\r\n  ENDPOINT\t=  [2001:DB8:0:0:0:0:0:5]:443  # second\r\nEndpoint = 203.0.113.5:0051820\r\n";
    let mut t = guard_steps(&rec, "vpn-import", &|r| {
        r.write("/srv/wg.conf", wg);
        r.write("/srv/import-answer", "Connection 'wg-heimdall' (0e3f5a1c-1111-4222-8333-944455556666) successfully added.\n");
    });
    t.step(&["vpn-import", "/srv/wg.conf"], &o);
    assert!(t.r.read_str("/srv/import-seen").starts_with("mode 600\n"), "{}", t.r.read_str("/srv/import-seen"));
    assert!(t.r.read("/run/wg-heimdall.conf").is_none());
    t.step(&["status"], &o);
    t.change(|r| {
        r.write_mode("/run/wg-heimdall.conf", "left over\n", 0o644);
    });
    t.step(&["vpn-import", "/srv/wg.conf"], &o); // again: the old connection deleted first; a file left there made private
    t.step(&["ruleset-check", "/srv/wg.conf"], &o);
    t.step(&["vpn-remove"], &o);
    t.step(&["vpn-remove"], &o);
    t.step(&["status"], &o);
    // vpn-import failing: no Endpoint, NetworkManager refusing the file, not naming the connection, a missing file
    let mut t = guard_steps(&rec, "vpn-import-fails", &|r| {
        r.write("/srv/none.conf", "[Interface]\nPrivateKey = x\n");
        r.write("/srv/wg.conf", "[Peer]\nEndpoint = 203.0.113.5:51820\n");
        r.write("/srv/import-answer", "Connection 'wg-heimdall' successfully added.\n");
    });
    t.step(&["vpn-import", "/srv/none.conf"], &o);
    t.step(&["vpn-import", "/srv/wg.conf"], &o);
    t.change(|r| {
        r.write("/srv/import-fails", "");
    });
    let out = t.step(&["vpn-import", "/srv/wg.conf"], &o);
    assert!(out.stderr.starts_with("heimdall-wifi-guard: nmcli connection import: Error"), "{}", out.stderr);
    t.step(&["vpn-import", "/srv/missing.conf"], &o);
    t.step(&["vpn-import", "/srv"], &o);
    t.change(|r| {
        std::fs::remove_file(r.host("/srv/import-fails")).unwrap();
        r.write("/srv/import-answer", "(0e3f5a1c-1111-4222-8333-944455556666)\n");
        r.write("/srv/modify-fails", "");
    });
    t.step(&["vpn-import", "/srv/wg.conf"], &o);
    // ruleset-check: the default endpoint, nft refusing the rules
    let mut t = guard_steps(&rec, "ruleset-check", &|_| {});
    t.step(&["ruleset-check"], &o);
    t.change(|r| {
        r.write("/srv/nft-fails", "");
    });
    let out = t.step(&["ruleset-check"], &o);
    assert_eq!(out.code, 1);
    t.step(&["ruleset-check", "/srv/missing.conf"], &o);
    // sign-in: nothing to do; the page signed into at once; the VPN failing after it
    let mut t = guard_steps(&rec, "sign-in", &|r| {
        on_wifi(r, "cafe-uuid", ROUTER);
        r.mkdir("/run/heimdall-wifi-guard", 0o755);
    });
    t.step(&["sign-in"], &o);
    t.change(vpn_conf);
    t.step(&["sign-in"], &o);
    t.change(|r| {
        r.write("/srv/vpn-fails", "");
    });
    t.step(&["sign-in"], &o);
    t.change(|r| {
        r.write("/srv/devices", "eth0:ethernet:connected:Wired\n");
    });
    t.step(&["sign-in"], &o);
    // sign-in with no folder for its flag yet: Python stops there
    let mut t = guard_steps(&rec, "sign-in-no-run", &|r| {
        vpn_conf(r);
        on_wifi(r, "cafe-uuid", ROUTER);
    });
    t.step(&["sign-in"], &o);
    // down: of a trusted network, of something else, of the VPN while signing in
    let mut t = guard_steps(&rec, "down", &|r| {
        vpn_conf(r);
        on_wifi(r, "cafe-uuid", ROUTER);
        r.write("/srv/avahi-on", "");
    });
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    t.step(&["down", "eth0", "other-uuid"], &o);
    t.change(|r| {
        r.write("/run/heimdall-wifi-guard/signing-in", "");
    });
    t.step(&["down", "wg-heimdall", "vpn-uuid"], &o);
    t.change(|r| std::fs::remove_file(r.host("/run/heimdall-wifi-guard/signing-in")).unwrap());
    t.step(&["down", "eth0", "cafe-uuid"], &o);
    t.step(&["down", "wlan0", "cafe-uuid"], &o);
    // the lockdown refused by nft
    let mut t = guard_steps(&rec, "lock-fails", &|r| {
        vpn_conf(r);
        on_wifi(r, "cafe-uuid", ROUTER);
        r.write("/srv/nft-fails", "");
    });
    let out = t.step(&["pre-up", "wlan0", "cafe-uuid"], &o);
    assert!(out.stderr.starts_with("heimdall-wifi-guard: the lockdown couldn't be set: Error"), "{}", out.stderr);
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    // not Wi-Fi at all
    let mut t = guard_steps(&rec, "ethernet", &vpn_conf);
    t.step(&["pre-up", "eth0", "wired-uuid"], &o);
    t.step(&["up", "eth0", "wired-uuid"], &o);
    t.step(&["down", "eth0", "wired-uuid"], &o);
    rec.finish();
}

/// The fixes of the reviews of the trust levels, as whole runs: a late down beside the next connection, home
/// made trusted (closed up at once), unknown options, the saved password's fingerprint, ufw's allow rules, whether inbound
/// devices are reported, and the note of a hotspot trusted before the levels.
#[test]
fn guard_trust_level_fixes() {
    let rec = Recorded::new("guard-trust-levels");
    let o = root_opts();
    // a late down: NetworkManager does not wait for it, so it can run after the next connection's pre-up or up
    let mut t = guard_steps(&rec, "late-down", &|r| {
        vpn_conf(r);
        on_wifi(r, "cafe-uuid", ROUTER);
    });
    t.step(&["pre-up", "wlan0", "cafe-uuid"], &o);
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    t.change(|r| {
        r.write("/srv/devices", "wlan0:wifi:connecting (prepare):Other\n").write("/srv/con-uuid", "other-uuid\n");
    });
    t.step(&["pre-up", "wlan0", "other-uuid"], &o);
    t.step(&["down", "wlan0", "cafe-uuid"], &o);
    assert!(t.r.read("/srv/table").is_some(), "the next connection's lockdown stays: {}", argv_log(&t));
    t.step(&["up", "wlan0", "other-uuid"], &o);
    t.step(&["down", "wlan0", "cafe-uuid"], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/state.json").contains("\"wifi\": \"other-uuid\""));
    t.change(|r| {
        r.write("/srv/devices", "wlan0:wifi:connected:Other\n").write("/srv/con-uuid", "other-uuid\n");
    });
    t.step(&["down", "wlan0", "other-uuid"], &o); // a reconnect: the interface is connected again by now
    assert!(t.r.read_str("/run/heimdall-wifi-guard/state.json").contains("\"wifi\": \"other-uuid\""));
    t.change(|r| {
        r.write("/srv/devices", "eth0:ethernet:unavailable:--\n");
        r.write(
            "/run/heimdall-wifi-guard/state.json",
            r#"{"wifi": "other-uuid", "pending": "other-uuid", "pending_at": "2020-01-01T00:00:00Z", "locked": true}"#,
        );
    });
    t.step(&["down", "wlan0", "other-uuid"], &o); // a mark of long ago holds nothing up
    assert!(t.r.read("/srv/table").is_none());
    // home (an entry from before the levels) made trusted: closed up now, and told to reconnect
    let phone = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
    let mut t = guard_steps(&rec, "home-to-trusted", &|r| {
        vpn_conf(r);
        on_wifi(r, phone, ROUTER);
        r.write("/srv/ssid", "Example-Phone\n");
        r.write("/srv/avahi-on", "");
        r.write("/srv/cloned", "permanent\n");
        r.write(
            "/etc/heimdall/wifi-trusted.json",
            format!(r#"{{"{phone}": {{"ssid": "Example-Phone", "routers": ["{}"]}}}}"#, ROUTER.to_uppercase()),
        );
        r.write("/run/heimdall-wifi-guard/state.json", format!(r#"{{"wifi": "{phone}", "level": "home", "trusted": true}}"#));
    });
    let out = t.step(&["trust"], &o);
    assert!(
        out.stdout.contains("Reconnect to it") && t.r.read("/srv/quiet").is_some() && t.r.read("/srv/avahi-on").is_some(),
        "{}",
        out.stdout
    );
    // unknown options: nothing changed
    for args in [&["trust", "--hom"][..], &["trust", "--home", "x"], &["trust", "--real-address", "--weird='q'"], &["trust", "-"]] {
        let out = t.step(args, &o);
        assert_eq!(out.code, 1, "{args:?}");
    }
    // the saved password's fingerprint: trusted while it holds, untrusted (and told) when the profile has another password
    let mut t = guard_steps(&rec, "password", &|r| {
        on_wifi(r, phone, "02:00:00:00:00:01");
        r.write("/srv/ssid", "Example-Phone\n");
        r.write("/srv/psk", "a long made-up password\n");
    });
    t.step(&["trust"], &o);
    assert!(!t.r.read_str("/etc/heimdall/wifi-trusted-keys.json").contains("made-up"), "only a fingerprint is kept");
    t.step(&["pre-up", "wlan0", phone], &o);
    t.step(&["up", "wlan0", phone], &o);
    t.change(|r| {
        r.write("/srv/psk", "another password\n");
    });
    t.step(&["pre-up", "wlan0", phone], &o);
    t.step(&["up", "wlan0", phone], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("its saved password has changed"));
    t.change(|r| {
        std::fs::remove_file(r.host("/srv/psk")).unwrap();
    });
    t.step(&["up", "wlan0", phone], &o); // a password the system no longer holds: not the trusted one either
    t.step(&["untrust", "Example-Phone"], &o);
    t.step(&["untrust", "Example-Phone"], &o);
    // ufw's own allow rules against what listens here; whether inbound devices are reported
    let mut t = guard_steps(&rec, "ufw-rules", &|r| {
        on_wifi(r, "cafe-uuid", ROUTER);
        r.write("/srv/ufw-on", "");
        r.write("/etc/default/ufw", "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n");
        r.write("/etc/ufw/ufw.conf", "ENABLED=yes\n");
        r.write(
            "/srv/ss",
            "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 [::]:8000 [::]:*\nudp UNCONN 0 0 0.0.0.0:68 0.0.0.0:*\n",
        );
    });
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/state.json").contains("\"firewall\": true"));
    t.change(|r| {
        r.write(
            "/etc/ufw/user.rules",
            "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n### tuple ### route:allow tcp 8000 0.0.0.0/0 any 0.0.0.0/0 in\n",
        );
        r.write(
            "/etc/ufw/user6.rules",
            "### tuple ### limit tcp 7990:8010 ::/0 any ::/0 in_wlan0\n### tuple ### allow any any ::/0 any ::/0 in_eth0\n\u{ff}\n",
        );
    });
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    let out = t.step(&["status"], &o);
    assert!(out.stdout.contains("the firewall lets in (a ufw rule allows them, and they listen here): tcp/22, tcp/8000"), "{}", out.stdout);
    assert!(out.stdout.contains("devices reaching your computer: not reported: heimdalld isn't running"), "{}", out.stdout);
    t.change(|r| {
        r.write("/srv/heimdalld-on", "");
    });
    t.step(&["status"], &o);
    t.change(|r| {
        r.write("/srv/heimdalld-groups", "limbo-heimdall systemd-journal\n");
    });
    let out = t.step(&["status"], &o);
    assert!(out.stdout.contains("devices reaching your computer: reported"), "{}", out.stdout);
    for conf in [r#"{"firewall": false}"#, r#"{"firewall": 1}"#, "[]", "{"] {
        t.change(|r| {
            r.write("/etc/heimdall/config.json", conf);
        });
        t.step(&["status"], &o);
    }
    // a hotspot trusted before the levels (home, bound to its router): its restarts are noted once a day
    let mut t = guard_steps(&rec, "legacy-hotspot", &|r| {
        on_wifi(r, phone, "06:00:00:00:00:02");
        r.write("/srv/ssid", "Example-Phone\n");
        r.write(
            "/etc/heimdall/wifi-trusted.json",
            format!(r#"{{"{phone}": {{"ssid": "Example-Phone", "routers": ["02:00:00:00:00:01"]}}}}"#),
        );
    });
    t.step(&["up", "wlan0", phone], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("If it's a phone hotspot"));
    t.change(|r| {
        std::fs::remove_file(r.host("/run/heimdall-wifi-guard/last.json")).unwrap();
        on_wifi(r, phone, "0a:00:00:00:00:03");
    });
    t.step(&["up", "wlan0", phone], &o);
    assert!(t.r.read("/run/heimdall-wifi-guard/last.json").is_none(), "said once today already");
    // a trusted profile renamed to another network
    t.change(|r| {
        r.write(
            "/etc/heimdall/wifi-trusted.json",
            format!(r#"{{"{phone}": {{"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "wpa-psk", "routers": []}}}}"#),
        );
        r.write("/srv/ssid", "Example-Other\n");
    });
    t.step(&["up", "wlan0", phone], &o);
    assert!(t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("now has another network's name (Example-Other)"));
    // ufw's rules as ufw writes them: a comment (docs/MESH.md's own rule), logging, an application rule, no direction
    let mut t = guard_steps(&rec, "ufw-written", &|r| {
        on_wifi(r, "cafe-uuid", ROUTER);
        r.write("/srv/ufw-on", "");
        r.write("/etc/default/ufw", "DEFAULT_INPUT_POLICY=\"DROP\"\n");
        r.write("/etc/ufw/ufw.conf", "ENABLED=yes\n");
        r.write("/srv/ss", "tcp LISTEN 0 128 0.0.0.0:8931 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:9 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*\n");
        r.write(
            "/etc/ufw/user.rules",
            "### tuple ### allow tcp 8931 0.0.0.0/0 any 192.168.0.7 in comment=4865696d64616c6c206d657368\n### tuple ### allow_log tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in\n### tuple ### allow udp 9 0.0.0.0/0 any 0.0.0.0/0\n### tuple ### route:allow_log tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n",
        );
    });
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    let out = t.step(&["status"], &o);
    assert!(out.stdout.contains("they listen here): tcp/22, tcp/2222, tcp/8931, udp/9"), "{}", out.stdout);
    assert!(
        argv_log(&t).contains("nft [add] [element] [inet] [heimdall_wifi_quiet] [router4] [{ 192.0.2.1 }]"),
        "the router, once per connection"
    );
    assert!(argv_log(&t).contains("nft [flush] [set] [inet] [heimdall_wifi_quiet] [seen4]"), "the last network's senders forgotten");
    // discoverable: the owner's choice per network, at once on the network connected now, kept by trust and untrust
    let mut t = guard_steps(&rec, "discoverable", &|r| {
        on_wifi(r, "cafe-uuid", ROUTER);
        r.write("/srv/avahi-on", "");
    });
    t.step(&["pre-up", "wlan0", "cafe-uuid"], &o);
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    t.step(&["discoverable"], &Opts::user());
    t.step(&["discoverable", "on"], &Opts::user()); // root only
    t.step(&["discoverable", "on"], &o);
    assert!(t.r.read_str("/srv/quiet-rules").contains("heimdall quiet 4 discoverable") && t.r.read("/srv/avahi-on").is_some());
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    let out = t.step(&["status"], &o);
    assert!(out.stdout.contains("Cafe: untrusted, discoverable") && out.stdout.contains("discoverable here: yes"), "{}", out.stdout);
    assert!(!t.r.read_str("/run/heimdall-wifi-guard/last.json").contains("not announcing"));
    t.step(&["trust"], &o);
    t.step(&["discoverable"], &o);
    t.step(&["untrust", "Cafe"], &o);
    assert!(t.r.read_str("/etc/heimdall/wifi-trusted.json").contains("\"discoverable\": true"));
    let out = t.step(&["discoverable", "off", "--uuid", "cafe-uuid"], &o); // only a UUID as NetworkManager writes it
    assert!(out.stderr.contains("isn't a connection UUID"), "{}", out.stderr);
    t.step(&["discoverable", "off"], &o);
    assert!(!t.r.read_str("/srv/quiet-rules").contains("discoverable") && t.r.read("/srv/avahi-on").is_some());
    for args in [
        &["discoverable", "maybe"][..],
        &["discoverable", "on", "off"],
        &["discoverable", "on", "--uuid"],
        &["discoverable", "--uuid", "x", "x"],
    ] {
        let out = t.step(args, &o);
        assert_eq!(out.code, 1, "{args:?}");
    }
    t.change(|r| {
        r.write("/srv/ssid", "\n"); // not a saved Wi-Fi profile
    });
    let out = t.step(&["discoverable", "on", "--uuid", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
    assert!(out.stderr.contains("isn't a saved Wi-Fi network"), "{}", out.stderr);
    assert!(argv_log(&t).contains("[connection] [show] [uuid] [0e3f5a1c-2222-4333-8444-955566667777]"));
    for odd in ["0E3F5A1C-2222-4333-8444-955566667777", "0e3f5a1c-2222-4333-8444-95556666777", "", "0e3f5a1c-2222-4333-8444-9555666677770"]
    {
        let out = t.step(&["discoverable", "--uuid", odd], &o);
        assert_eq!(out.code, 1, "{odd:?}");
    }
    // kind: the owner's choice per trusted network, kept by trust, removed by home-router
    let mut t = guard_steps(&rec, "kind", &|r| on_wifi(r, "cafe-uuid", ROUTER));
    t.step(&["pre-up", "wlan0", "cafe-uuid"], &o);
    t.step(&["up", "wlan0", "cafe-uuid"], &o);
    let out = t.step(&["kind"], &o);
    assert!(out.code == 1 && out.stderr.contains("isn't a trusted network"), "{}", out.stderr);
    t.step(&["trust"], &o);
    t.step(&["kind"], &Opts::user());
    t.step(&["kind", "phone-hotspot"], &Opts::user()); // root only
    let out = t.step(&["kind", "phone-hotspot"], &o);
    assert!(out.stdout.contains("Cafe: kind phone-hotspot"), "{}", out.stdout);
    t.step(&["trust"], &o);
    assert!(t.r.read_str("/etc/heimdall/wifi-trusted.json").contains("\"kind\": \"phone-hotspot\""));
    t.step(&["kind"], &Opts::user());
    t.step(&["kind", "home-router"], &o);
    assert!(!t.r.read_str("/etc/heimdall/wifi-trusted.json").contains("\"kind\""));
    for args in [&["kind", "boat"][..], &["kind", "mesh", "other"], &["kind", "--uuid"], &["kind", "--uuid", "x"]] {
        let out = t.step(args, &o);
        assert_eq!(out.code, 1, "{args:?}");
    }
    // untrust on the network connected now: closed up at once
    let mut t = guard_steps(&rec, "untrust-now", &|r| {
        on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", ROUTER);
        trusted_home(r);
        r.write("/srv/ssid", "Home\n");
        r.write("/srv/avahi-on", "");
    });
    t.step(&["up", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
    assert!(t.r.read("/srv/quiet").is_none());
    let out = t.step(&["untrust", "Home"], &o);
    assert!(
        out.stdout.contains("Home is untrusted now") && t.r.read("/srv/quiet").is_some() && t.r.read("/srv/avahi-on").is_some(),
        "{}",
        out.stdout
    );
    rec.finish();
}

#[test]
fn guard_odd_input() {
    let rec = Recorded::new("guard-odd-input");
    let o = root_opts();
    // the router's address: no route, a broken answer, a gateway that is not a string, a hardware address that is a number
    let routes = [
        ("none", "", ""),
        ("empty", "[]", ""),
        ("broken", "[{", ""),
        ("blank", "\n", ""),
        ("no-gateway", r#"[{"dst":"default","dev":"wlan0"}]"#, ""),
        ("gateway-number", r#"[{"gateway":5}]"#, "[]"),
        ("gateway-list", r#"[{"gateway":[1]}]"#, "[]"),
        ("routes-dict", r#"{"gateway":"192.0.2.1"}"#, ""),
        ("routes-string", r#""x""#, ""),
        ("routes-number", "7", ""),
        ("routes-null", "null", ""),
        ("lladdr-number", r#"[{"gateway":"192.0.2.1"}]"#, r#"[{"lladdr":17}]"#),
        ("lladdr-empty", r#"[{"gateway":"192.0.2.1"}]"#, r#"[{"lladdr":""},{"lladdr":"0a:0b:0c:0d:0e:0f"}]"#),
        ("neigh-broken", r#"[{"gateway":"192.0.2.1"}]"#, "{"),
        ("neigh-dict", r#"[{"gateway":"192.0.2.1"}]"#, r#"{"lladdr":"x"}"#),
        ("not-utf8", "[{\"gateway\":\"192.0.2.1\"}]", "\u{0}"),
    ];
    for (n, route, neigh) in routes {
        let mut t = guard_steps(&rec, &format!("route-{n}"), &|r| {
            vpn_conf(r);
            trusted_home(r);
            on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", ROUTER);
            r.write("/srv/routes", route);
            r.write("/srv/neigh", neigh);
            if n == "not-utf8" {
                r.write("/srv/neigh", b"[{\"lladdr\":\"\xff\"}]");
            }
        });
        t.step(&["up", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
        t.step(&["trust"], &o);
    }
    // damaged or odd files: the trusted list, the configuration, the state
    let files: &[(&str, &str, &str)] = &[
        ("trusted-list", "/etc/heimdall/wifi-trusted.json", "[1, 2]"),
        ("trusted-broken", "/etc/heimdall/wifi-trusted.json", "{\"0e3f5a1c-2222-4333-8444-955566667777\": "),
        ("trusted-null", "/etc/heimdall/wifi-trusted.json", "null"),
        ("trusted-entry-string", "/etc/heimdall/wifi-trusted.json", r#"{"0e3f5a1c-2222-4333-8444-955566667777": "yes"}"#),
        ("trusted-entry-list", "/etc/heimdall/wifi-trusted.json", r#"{"0e3f5a1c-2222-4333-8444-955566667777": [1]}"#),
        (
            "trusted-routers-string",
            "/etc/heimdall/wifi-trusted.json",
            r#"{"0e3f5a1c-2222-4333-8444-955566667777": {"ssid": "H", "routers": "00:00:5E:00:53:01 and more"}}"#,
        ),
        (
            "trusted-routers-dict",
            "/etc/heimdall/wifi-trusted.json",
            r#"{"0e3f5a1c-2222-4333-8444-955566667777": {"routers": {"00:00:5E:00:53:01": 1}}}"#,
        ),
        ("trusted-routers-number", "/etc/heimdall/wifi-trusted.json", r#"{"0e3f5a1c-2222-4333-8444-955566667777": {"routers": 3}}"#),
        ("trusted-no-routers", "/etc/heimdall/wifi-trusted.json", r#"{"0e3f5a1c-2222-4333-8444-955566667777": {"ssid": "H"}}"#),
        (
            "trusted-false",
            "/etc/heimdall/wifi-trusted.json",
            r#"{"0e3f5a1c-2222-4333-8444-955566667777": false, "x": NaN, "y": 1e999, "z": -0.0, "w": 12345678901234567890123}"#,
        ),
        (
            "trusted-dup",
            "/etc/heimdall/wifi-trusted.json",
            r#"{"0e3f5a1c-2222-4333-8444-955566667777": {"routers": []}, "a": 1, "0e3f5a1c-2222-4333-8444-955566667777": {"ssid": "again", "routers": ["00:00:5E:00:53:01"]}}"#,
        ),
        ("conf-list", "/etc/heimdall/wifi-guard.json", "[]"),
        ("conf-broken", "/etc/heimdall/wifi-guard.json", "{"),
        ("conf-bom", "/etc/heimdall/wifi-guard.json", "\u{feff}{\"vpn\": {\"uuid\": \"v\"}}"),
        ("vpn-string", "/etc/heimdall/wifi-guard.json", r#"{"vpn": "yes"}"#),
        ("vpn-no-uuid", "/etc/heimdall/wifi-guard.json", r#"{"vpn": {"endpoints": []}}"#),
        ("vpn-uuid-number", "/etc/heimdall/wifi-guard.json", r#"{"vpn": {"uuid": 5, "endpoints": []}}"#),
        ("vpn-endpoints-dict", "/etc/heimdall/wifi-guard.json", r#"{"vpn": {"uuid": "v", "endpoints": {"a": 1}}}"#),
        (
            "vpn-endpoint-bad-ip",
            "/etc/heimdall/wifi-guard.json",
            r#"{"vpn": {"uuid": "v", "endpoints": [{"ip": "203.0.113.05", "port": 1}]}}"#,
        ),
        (
            "vpn-endpoint-odd",
            "/etc/heimdall/wifi-guard.json",
            r#"{"vpn": {"uuid": "v", "iface": "wg0; drop", "endpoints": [{"ip": 3405803781, "port": "  51_820 "}, {"ip": true, "port": 2.9}, {"ip": "2001:DB8::0:5%wg", "port": false}, {"ip": "::ffff:203.0.113.5", "port": -1}, {"ip": "::203.0.113.5", "port": 1}]}}"#,
        ),
        ("vpn-endpoint-no-port", "/etc/heimdall/wifi-guard.json", r#"{"vpn": {"uuid": "v", "endpoints": [{"ip": "203.0.113.5"}]}}"#),
        (
            "vpn-endpoint-port-text",
            "/etc/heimdall/wifi-guard.json",
            r#"{"vpn": {"uuid": "v", "endpoints": [{"ip": "203.0.113.5", "port": "x"}]}}"#,
        ),
        ("vpn-iface-number", "/etc/heimdall/wifi-guard.json", r#"{"vpn": {"uuid": "v", "iface": 7}}"#),
        ("state-broken", "/run/heimdall-wifi-guard/state.json", "{\"wifi\""),
        ("state-list", "/run/heimdall-wifi-guard/state.json", "[[\"wifi\", \"x\"]]"),
        (
            "state-odd",
            "/run/heimdall-wifi-guard/state.json",
            r#"{"wifi": 5, "iface": "wlan0", "trusted": 0, "avahi_was_on": "yes", "extra": {"k": [1, 2.5]}}"#,
        ),
    ];
    for (n, path, data) in files {
        let mut t = guard_steps(&rec, n, &|r| {
            vpn_conf(r);
            trusted_home(r);
            on_wifi(r, "0e3f5a1c-2222-4333-8444-955566667777", ROUTER);
            r.write(path, data);
        });
        for step in [
            &["pre-up", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"][..],
            &["up", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"],
            &["status"],
            &["down", "wg-heimdall", "v"],
        ] {
            t.step(step, &o);
        }
        t.step(&["down", "wlan0", "0e3f5a1c-2222-4333-8444-955566667777"], &o);
        t.step(&["trust"], &o);
        t.step(&["untrust", "H"], &o);
        t.step(&["vpn-remove"], &o);
    }
    // names from NetworkManager: escapes, odd characters, line ends inside, not UTF-8
    for (n, ssid) in [
        ("colon", b"Caf\\:e \\\\ x\n".to_vec()),
        ("cr", b"evil\rname\r\n".to_vec()),
        ("spaces", " \u{2003}name\u{1c}\t\n".as_bytes().to_vec()),
        ("emoji", "\u{1f600}\u{200b}\n".as_bytes().to_vec()),
        ("latin1", b"caf\xe9\n".to_vec()),
    ] {
        let mut t = guard_steps(&rec, &format!("ssid-{n}"), &|r| {
            on_wifi(r, "cafe-uuid", ROUTER);
            r.write("/srv/ssid", &ssid);
        });
        t.step(&["up", "wlan0", "cafe-uuid"], &o);
        t.step(&["trust"], &o);
        t.step(&["status"], &o);
    }
    // device lists: an escaped name, a list without Wi-Fi, a line of three fields
    for (n, devices) in [
        ("escaped", "wl\\:an0:wifi:connected:x\n"),
        ("short", "wlan0:wifi:connected\n"),
        ("disconnected", "wlan0:wifi:disconnected:--\n"),
        ("blank", "\n\n"),
        ("second", "eth0:ethernet:connected:Wired\nwlan1:wifi:connected:Two\n"),
    ] {
        let mut t = guard_steps(&rec, &format!("devices-{n}"), &|r| {
            vpn_conf(r);
            on_wifi(r, "cafe-uuid", ROUTER);
            r.write("/srv/devices", devices);
        });
        t.step(&["status"], &o);
        t.step(&["trust"], &o);
    }
    // WireGuard files of every shape the owner could hand it
    for (n, wg) in [
        ("hostname-only", "Endpoint = vpn.example:51820\n"),
        ("no-port", "Endpoint = 203.0.113.5\n"),
        ("bad-port", "Endpoint = 203.0.113.5:port\n"),
        ("bad-port-name", "Endpoint = vpn.example:port\n"),
        ("huge-port", "Endpoint = vpn.example:99999999999999999999\n"),
        ("unknown-name", "Endpoint = nowhere.invalid:51820\n"),
        ("empty-label", "Endpoint = vpn..example:51820\n"),
        ("dotless-i", "Endpo\u{131}nt = 203.0.113.5:1\nENDPO\u{130}NT=203.0.113.6:2\nEndpoints = 203.0.113.7:3\nEndpoint =\n#Endpoint = 203.0.113.8:4\n"),
        ("unicode-port", "Endpoint = 203.0.113.5:\u{665}\u{661}\n"),
        ("leading-zero-ip", "Endpoint = 0300.0.2.1:51820\n"),
        ("v6-forms", "Endpoint = [::]:1\nEndpoint = [1::]:2\nEndpoint = [::ffff:0:0]:3\nEndpoint = [fe80::1%wlan0]:4\nEndpoint = [1:2:3:4:5:6:7:8]:5\nEndpoint = [1:2:3:4:5:6:7::]:6\nEndpoint = [::1:2:3:4:5:6:7]:7\n"),
        ("v6-bad", "Endpoint = [1:::2]:1\n"),
        ("not-utf8", "Endpoint = 203.0.113.5:1 \u{fffd}\n"),
    ] {
        let mut t = guard_steps(&rec, &format!("wg-{n}"), &|r| {
            r.write("/srv/wg.conf", wg);
            if n == "not-utf8" {
                r.write("/srv/wg.conf", b"Endpoint = 203.0.113.5:1 \xff\n");
            }
            r.write("/srv/import-answer", "Connection 'wg-heimdall' (0e3f5a1c-1111-4222-8333-944455556666) successfully added.\n");
        });
        t.step(&["ruleset-check", "/srv/wg.conf"], &o);
        t.step(&["vpn-import", "/srv/wg.conf"], &o);
    }
    rec.finish();
}

// ---- heimdall-wifi-check

const CHECK: &str = "heimdall-wifi-check";
const CHECK_DIRS: &[&str] = &["/var/lib/heimdall", "/run", "/srv", "/etc/heimdall"];

/// The test authorities and certificates (openssl, made once per test run): a trusted authority and, from it, the four
/// well-known names' certificate, one for another name, one expired, a sign-in portal's; a self-signed certificate for the
/// names; an authority nobody trusts and its certificate for the names.
fn check_certs() -> PathBuf {
    static D: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("wifi-check-certs-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let script = r#"set -e
ec='-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes'
names='DNS:www.google.com,DNS:github.com,DNS:www.wikipedia.org,DNS:www.cloudflare.com'
ca() { openssl req -x509 $ec -keyout $1.key -out $1.crt -subj "/CN=$2" -days 3 -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null; }
leaf() { # name, authority, subject names, extra x509 options
  openssl req $ec -keyout $1.key -out $1.csr -subj "/CN=$1" 2>/dev/null
  printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$3" > $1.ext
  openssl x509 -req -in $1.csr -CA $2.crt -CAkey $2.key -CAcreateserial -out $1.crt -extfile $1.ext $4 2>/dev/null
}
ca ca 'Heimdall Test CA'
ca evilca 'Totally Trusted Root'
leaf good ca "$names" '-days 3'
leaf wrong ca 'DNS:other.test' '-days 3'
leaf expired ca "$names" '-not_before 20200101000000Z -not_after 20200102000000Z'
leaf portal ca 'DNS:secure.portal.example' '-days 3'
leaf evil evilca "$names" '-days 3'
cat evil.crt evilca.crt > evil-chain.crt
openssl req -x509 $ec -keyout self.key -out self.crt -subj '/CN=www.google.com' -days 3 -addext "subjectAltName=$names" -addext 'basicConstraints=critical,CA:FALSE' 2>/dev/null
"#;
        let ok = std::process::Command::new("sh").args(["-c", script]).current_dir(&d).status().unwrap().success();
        assert!(ok, "openssl made the test certificates");
        d
    })
    .clone()
}

/// A made-up Wi-Fi network and this computer on it.
#[derive(Clone)]
struct Air {
    scan: String,
    connectivity: String,
    routes: String,
    neigh: String,
    addr: String,
    ss: String,
    ufw: String,
    origins: String,
    hosts: String,
    /// TLS servers: (address, which certificate: good, wrong, expired, self, evil, evil-chain, junk)
    tls: Vec<(&'static str, &'static str)>,
    /// the web server's answers: (host and path, the raw response)
    http: Vec<(String, String)>,
    lying_dns: bool,
    devices: bool,
    files: Vec<(&'static str, Vec<u8>)>,
    env: Vec<(String, String)>,
    /// no made-up Wi-Fi at all (no interface, no servers): nothing to listen on, every connection unreachable at once
    bare: bool,
}

const OK_200: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n\r\nsuccess\n";
const OK_204: &str = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
const SUCCESS: &str = "detectportal.firefox.com/success.txt";
const GEN204: &str = "connectivitycheck.gstatic.com/generate_204";

fn air() -> Air {
    let mut hosts = String::from("127.0.0.1 localhost\n::1 localhost\n");
    for (i, n) in ["www.google.com", "github.com", "www.wikipedia.org", "www.cloudflare.com"].iter().enumerate() {
        // the IPv4 answer (what the DNS check reads) from MCAST-TEST-NET, the one documentation block Python does not call
        // private; the IPv6 one is where the TLS server listens
        hosts.push_str(&format!("233.252.0.{} {n}\n2001:db8::4{} {n}\n", i + 1, i + 1));
    }
    hosts.push_str("192.0.2.80 detectportal.firefox.com connectivitycheck.gstatic.com portal.example\n192.0.2.81 secure.portal.example\n192.0.2.99 blackhole.example\n");
    Air {
        scan: "yes:Cafe:00\\:00\\:5E\\:00\\:53\\:21:WPA2\nno:Nachbar:00\\:00\\:5E\\:00\\:53\\:22:WPA2 WPA3\nno::00\\:00\\:5E\\:00\\:53\\:23:\n".into(),
        connectivity: "full".into(),
        routes: r#"[{"dst":"default","gateway":"192.0.2.1","dev":"wlan0","protocol":"dhcp","prefsrc":"192.0.2.10","metric":600,"flags":[]}]"#.into(),
        neigh: r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:01","state":["REACHABLE"]},{"dst":"fe80::1","lladdr":"00:00:5e:00:53:01","router":null,"state":["STALE"]}]"#.into(),
        addr: r#"[{"ifindex":1,"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1"}]},{"ifindex":2,"ifname":"wlan0","addr_info":[{"family":"inet","local":"192.0.2.10"},{"family":"inet6","local":"2001:db8::10"}]}]"#.into(),
        ss: "udp   UNCONN 0      0            0.0.0.0:68         0.0.0.0:*\ntcp   LISTEN 0      4096       127.0.0.1:631        0.0.0.0:*\ntcp   LISTEN 0      4096           [::1]:631           [::]:*\n".into(),
        ufw: "active".into(),
        origins: "233.252.0.1  US, AS15169 Google LLC\n233.252.0.2  US, AS36459 GitHub, Inc.\n233.252.0.3  US, AS14907 Wikimedia Foundation Inc.\n233.252.0.4  US, AS13335 Cloudflare, Inc.\n".into(),
        hosts,
        tls: vec![("2001:db8::41", "good"), ("2001:db8::42", "good"), ("2001:db8::43", "good"), ("2001:db8::44", "good")],
        http: vec![(SUCCESS.into(), OK_200.into()), (GEN204.into(), OK_204.into())],
        lying_dns: false,
        devices: false,
        files: Vec::new(),
        env: Vec::new(),
        bare: false,
    }
}

fn http_json(a: &Air) -> String {
    let mut d = serde_json::Map::new();
    for (k, v) in &a.http {
        d.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    serde_json::Value::Object(d).to_string()
}

fn check_root(r: &Root, a: &Air) {
    r.mkdir("/srv", 0o755);
    // U+FFFD in a scenario's text stands for a byte that is not UTF-8
    let raw = |s: &str| s.replace('\u{fffd}', "\u{1}").into_bytes().into_iter().map(|b| if b == 1 { 0xff } else { b }).collect::<Vec<u8>>();
    r.write("/srv/scan", raw(&a.scan));
    r.write("/srv/connectivity", format!("{}\n", a.connectivity));
    r.write("/srv/routes", &a.routes);
    r.write("/srv/neigh", &a.neigh);
    r.write("/srv/addr", raw(&a.addr));
    r.write("/srv/ss", &a.ss);
    r.write("/srv/ufw", format!("{}\n", a.ufw));
    r.write("/srv/origins", &a.origins);
    r.write("/srv/http.json", http_json(a));
    r.write("/etc/hosts", &a.hosts);
    r.write("/etc/host.conf", "multi on\n"); // every address of a name, not only the first line's
    if a.lying_dns {
        r.write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n");
        r.write("/etc/resolv.conf", "nameserver 127.0.0.1\noptions attempts:1 timeout:2\n");
    }
    let ca = std::fs::read(check_certs().join("ca.crt")).unwrap();
    r.write("/etc/ssl/cert.pem", &ca);
    r.write("/etc/ssl/certs/ca-certificates.crt", &ca);
    for (p, data) in &a.files {
        r.write(p, data);
    }
    recorder(r, "nmcli", "case \"$*\" in\n  '-t -f ACTIVE,SSID,BSSID,SECURITY dev wifi list --rescan no') cat /srv/scan ;;\n  '-t -f CONNECTIVITY general') cat /srv/connectivity ;;\n  '-g 802-11-wireless.ssid connection show '*) cat /srv/pssid 2>/dev/null || exit 1 ;;\n  '-g 802-11-wireless-security.key-mgmt connection show '*) cat /srv/pkey 2>/dev/null || exit 1 ;;\n  *) exit 1 ;;\nesac\n");
    recorder(r, "ip", "case \"$*\" in\n  '-j route show default') cat /srv/routes ;;\n  '-j neigh show dev '*) cat /srv/neigh ;;\n  '-j addr') cat /srv/addr ;;\n  *) exit 1 ;;\nesac\n");
    recorder(r, "ss", "cat /srv/ss\n");
    recorder(r, "systemctl", "[ \"$*\" = 'is-active ufw' ] || exit 1\ncat /srv/ufw\ngrep -qx active /srv/ufw\n");
    recorder(
        r,
        "heimdalld",
        "for a; do case \"$a\" in origin) ;; *) grep -m1 -F \"$a  \" /srv/origins || echo \"$a  unknown\" ;; esac; done\n",
    );
}

fn check_opts(a: &Air) -> Opts {
    if a.bare {
        return Opts { root: true, net: true, pid: true, env: a.env.clone(), ..Opts::default() };
    }
    let c = check_certs();
    let c = c.display();
    let h = repo().join("rust/parity/harness/wifi-check-net.py");
    let h = h.display();
    let mut s = String::from(
        "ip link add wlan0 type dummy\nip link set wlan0 multicast on\n\
         for a in 10 77 80 81; do ip addr add 192.0.2.$a/24 dev wlan0; done\n\
         for a in 10 41 42 43 44; do ip -6 addr add 2001:db8::$a/64 dev wlan0 nodad; done\n\
         ip link set wlan0 up\nip route add default via 192.0.2.1 dev wlan0\nip -6 route add default via 2001:db8::1 dev wlan0\n",
    );
    s.push_str(&format!("python3 -I '{h}' http \"$R/srv/http.json\" \"$R/srv/http-log\" 192.0.2.80 80 </dev/null >/dev/null 2>&1 &\n"));
    s.push_str(&format!(
        "python3 -I '{h}' http \"$R/srv/http.json\" \"$R/srv/http-log\" 192.0.2.81 443 '{c}/portal.crt' '{c}/portal.key' </dev/null >/dev/null 2>&1 &\n"
    ));
    for (addr, _) in a.tls.iter().filter(|(addr, _)| !addr.contains(':')) {
        s.push_str(&format!("ip addr add {addr}/32 dev wlan0\n")); // an IPv4 answer of the DNS check's, with a server of its own
    }
    let at = |addr: &str| if addr.contains(':') { format!("[{addr}]") } else { addr.to_string() };
    for (addr, kind) in &a.tls {
        if *kind == "junk" {
            s.push_str(&format!("python3 -I '{h}' junk '{addr}' 443 </dev/null >/dev/null 2>&1 &\n"));
            continue;
        }
        let (cert, chain) = match *kind {
            "evil-chain" => ("evil", format!(" -cert_chain '{c}/evilca.crt'")),
            k => (k, String::new()),
        };
        s.push_str(&format!(
            "openssl s_server -quiet -www -accept '{}:443' -cert '{c}/{cert}.crt' -key '{c}/{cert}.key'{chain} </dev/null >/dev/null 2>&1 &\n",
            at(addr)
        ));
    }
    if a.lying_dns {
        s.push_str(&format!("python3 -I '{h}' dns 127.0.0.1 </dev/null >/dev/null 2>&1 &\n"));
    }
    if a.devices {
        s.push_str(&format!("python3 -I '{h}' mcast 192.0.2.77 60 </dev/null >/dev/null 2>&1 &\n"));
    }
    // wait until the servers listen
    let mut ports: Vec<String> = vec!["192.0.2.80:80".into(), "192.0.2.81:443".into()];
    ports.extend(a.tls.iter().map(|(addr, _)| format!("{}:443", at(addr))));
    s.push_str(&format!(
        "for p in {}; do for i in $(seq 100); do python3 -I -c 'import socket,sys; h,_,p=sys.argv[1].rpartition(\":\"); socket.create_connection((h.strip(\"[]\"), int(p)), 0.2).close()' \"$p\" 2>/dev/null && break; sleep 0.05; done; done\n",
        ports.join(" ")
    ));
    Opts { root: true, net: true, pid: true, setup: s, env: a.env.clone(), timeout: std::time::Duration::from_secs(150), ..Opts::default() }
}

fn check_args(extra: &[&str]) -> Vec<String> {
    extra.iter().map(|s| s.to_string()).collect()
}

/// Runs scenarios at once (each takes the check's 8 seconds of listening, some 20 seconds of waiting for connectivity),
/// both programs in each, and compares them.
fn check_scenarios(list: Vec<(String, Air, Vec<String>)>) -> Vec<(String, Pair)> {
    let mut out = Vec::new();
    // at most 12 scenarios (24 programs) at a time
    for group in list.chunks(12) {
        std::thread::scope(|sc| {
            let hs: Vec<_> = group
                .iter()
                .map(|(name, a, args)| {
                    sc.spawn(move || {
                        let args: Vec<&str> = args.iter().map(String::as_str).collect();
                        let p = run_pair(&format!("check-{name}"), CHECK, &|r| check_root(r, a), &args, &check_opts(a));
                        (name.clone(), p)
                    })
                })
                .collect();
            out.extend(hs.into_iter().map(|h| h.join().unwrap()));
        });
    }
    for (name, p) in &out {
        counted();
        assert_pair(&format!("check-{name}"), p, CHECK_DIRS);
    }
    out
}

fn find<'a>(out: &'a [(String, Pair)], name: &str) -> &'a Pair {
    &out.iter().find(|(n, _)| n == name).unwrap().1
}

#[test]
fn check_as_python() {
    let before = RUNS.with(Cell::get);
    let base = air();
    let mut list: Vec<(String, Air, Vec<String>)> = Vec::new();
    let mut add = |n: &str, a: Air, args: &[&str]| list.push((n.to_string(), a, check_args(args)));
    // a good network, trusted at home (its router remembered), as JSON and as text
    let mut home = base.clone();
    home.files.push((
        "/etc/heimdall/wifi-trusted.json",
        br#"{"0e3f5a1c-2222-4333-8444-955566667777": {"ssid": "Cafe", "routers": ["00:00:5E:00:53:01"]}}"#.to_vec(),
    ));
    add("safe-json", home.clone(), &["--uuid", "0e3f5a1c-2222-4333-8444-955566667777", "--json"]);
    add("safe-text", base.clone(), &[]);
    // the same profile with another router: not trusted (the fix of 2026-11-11), and another device heard
    let mut twin = home.clone();
    twin.neigh = r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:09"}]"#.into();
    twin.devices = true;
    add("trusted-profile-other-router", twin, &["--json", "--uuid", "0e3f5a1c-2222-4333-8444-955566667777"]);
    // an evil network: open, a twin with security, ARP spoofing, a router changed since last time, DNS that lies, every
    // kind of bad certificate, pages changed, devices heard, the firewall off
    let mut evil = base.clone();
    evil.scan = "yes:Free WiFi:00\\:00\\:5E\\:00\\:53\\:31:--\nno:Free WiFi:00\\:00\\:5E\\:00\\:53\\:32:WPA2\n".into();
    evil.neigh = r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:66"},{"dst":"192.0.2.50","lladdr":"00:00:5E:00:53:66"},{"dst":"192.0.2.51","lladdr":"00:00:5e:00:53:66"},{"dst":"2001:db8::50","lladdr":"00:00:5e:00:53:66"},{"dst":"192.0.2.52","lladdr":"00:00:5e:00:53:66"},{"dst":"192.0.2.53","lladdr":"00:00:5e:00:53:66"}]"#.into();
    evil.files.push((
        "/var/lib/heimdall/wifi/routers.json",
        format!(
            r#"{{"{}": ["00:00:5E:00:53:01"], "other": [1, 2.50, NaN]}}"#,
            heimdall::cli::wifitools::sha16("Free WiFi|00:00:5E:00:53:31")
        )
        .into_bytes(),
    ));
    evil.lying_dns = true;
    evil.hosts = evil.hosts.replace("233.252.0.2 github.com", "192.0.2.50 github.com");
    evil.origins = evil.origins.replace("AS13335 Cloudflare, Inc.", "AS64496 Example Hosting");
    evil.tls = vec![("2001:db8::41", "self"), ("2001:db8::42", "evil-chain"), ("2001:db8::43", "wrong"), ("2001:db8::44", "evil")];
    evil.http = vec![
        (SUCCESS.into(), "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<html>x</html>".into()),
        (GEN204.into(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into()),
    ];
    evil.devices = true;
    evil.ufw = "inactive".into();
    evil.ss = "udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 [::]:22 [::]:*\ntcp LISTEN 0 128 192.0.2.10:8080 0.0.0.0:*\nudp UNCONN 0 0 *:51820 *:*\ntcp LISTEN 0 5 [fe80::1%wlan0]:9 [::]:*\ntcp LISTEN 0 5 [::ffff:127.0.0.1]:7 [::]:*\nshort line\n".into();
    add("evil-json", evil.clone(), &["--json"]);
    add("evil-text", evil, &[]);
    // the remaining certificate failures, and hosts not reached: not TLS at all, refused, never answering
    let mut certs = base.clone();
    certs.tls = vec![("2001:db8::41", "evil"), ("2001:db8::42", "expired"), ("2001:db8::43", "good"), ("2001:db8::44", "junk")];
    add("certs-bad", certs.clone(), &[]);
    certs.tls = vec![("2001:db8::41", "junk"), ("2001:db8::43", "good")];
    certs.hosts = certs.hosts.replace("2001:db8::44 www.cloudflare.com", "192.0.2.99 www.cloudflare.com");
    add("certs-blocked", certs.clone(), &[]);
    certs.tls = vec![("2001:db8::41", "junk")];
    add("certs-none", certs, &[]);
    // a captive portal: its page instead of the test pages, nothing reachable over HTTPS
    let mut portal = base.clone();
    portal.connectivity = "portal".into();
    portal.tls = Vec::new();
    portal.http = vec![
        (SUCCESS.into(), "HTTP/1.1 302 Found\r\nLocation: http://portal.example/login?from=x y\u{e9}\r\nContent-Length: 0\r\n\r\n".into()),
        ("portal.example/login?from=x%20y%E9".into(), "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n<form>sign in</".into()),
        (GEN204.into(), "HTTP/1.1 302 Moved\r\nLocation: https://secure.portal.example/\r\n\r\n".into()),
        ("secure.portal.example/".into(), "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok\r\n".into()),
    ];
    add("portal", portal.clone(), &["--json"]);
    // the same pages with the network saying it is fully online: changed pages are bad then
    portal.connectivity = "full".into();
    add("portal-full", portal, &[]);
    // web pages: redirects that end well, chunked and close-delimited bodies, loops, too many, a lost Location
    let mut redirects = base.clone();
    redirects.http = vec![
        (SUCCESS.into(), "HTTP/1.1 301 Moved\r\nLocation: /a/../b/./c\r\nContent-Length: 2\r\n\r\nxx".into()),
        ("detectportal.firefox.com/b/c".into(), "HTTP/1.1 307 Temporary\r\nLocation: d?q=1#frag\r\n\r\n".into()),
        (
            "detectportal.firefox.com/b/d?q=1".into(),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nsuc\r\n5;ext=1\r\ncess\n\r\n0\r\nX-Trailer: y\r\n\r\n".into(),
        ),
        (GEN204.into(), "HTTP/1.0 204 No Content\r\nX-Note: a body follows that must be ignored\r\n\r\nignored".into()),
    ];
    add("redirects-good", redirects.clone(), &[]);
    redirects.http = vec![
        (SUCCESS.into(), "HTTP/1.1 302 Found\r\nLocation: http://detectportal.firefox.com/success.txt\r\n\r\n".into()),
        (GEN204.into(), "HTTP/1.1 302 Found\r\nBad Header: x\r\nLocation: /elsewhere\r\n\r\n".into()),
    ];
    add("redirects-loop", redirects.clone(), &[]);
    redirects.http = (0..12)
        .map(|i| {
            (
                format!("detectportal.firefox.com/{}", if i == 0 { "success.txt".to_string() } else { format!("r{i}") }),
                format!("HTTP/1.1 302 Found\r\nLocation: /r{}\r\n\r\n", i + 1),
            )
        })
        .chain([(GEN204.to_string(), "HTTP/1.1 303 See Other\r\nLocation: ftp://files.example/x\r\n\r\n".to_string())])
        .collect();
    add("redirects-too-many", redirects.clone(), &[]);
    redirects.http = vec![
        (SUCCESS.into(), "HTTP/1.0 200 OK\r\n\r\nsuccess\n".into()),
        (GEN204.into(), "HTTP/1.1 302 Found\r\nLocation: https://www.google.com/x\r\nLocation: http://second.example/\r\n\r\n".into()),
        ("www.google.com/x".into(), OK_204.into()),
    ];
    add("redirects-https", redirects.clone(), &[]);
    redirects.http = vec![
        (SUCCESS.into(), "HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\nsuccess\n".into()),
        (GEN204.into(), "HTTP/1.1 404 Not Found\r\n\r\n".into()),
    ];
    add("short-and-404", redirects, &[]);
    // not the internet yet, the guard's lockdown on, NetworkManager without connectivity checking
    let mut limited = base.clone();
    limited.connectivity = "limited".into();
    add("limited", limited, &["--json"]);
    let mut unknown = base.clone();
    unknown.connectivity = String::new();
    unknown.ufw = "inactive".into();
    add("unknown", unknown, &[]);
    let mut locked = base.clone();
    locked.files.push(("/run/heimdall-wifi-guard/state.json", br#"{"locked": true, "wifi": "cafe-uuid"}"#.to_vec()));
    add("locked", locked, &["--uuid", "cafe-uuid"]);
    // no IP database yet; names that do not resolve
    let mut nodb = base.clone();
    nodb.origins = String::new();
    add("no-ip-database", nodb, &[]);
    let mut noname = base.clone();
    noname.hosts = "127.0.0.1 localhost\n".into();
    noname.tls = Vec::new();
    noname.http = Vec::new();
    add("nothing-resolves", noname, &["--json"]);
    // radios: WEP; a name ending in a backslash (the fix of 2026-11-11); not on Wi-Fi
    let mut wep = base.clone();
    wep.scan = "yes:Old\\\\:00\\:00\\:5E\\:00\\:53\\:41:WEP\nno:Old\\\\:00\\:00\\:5E\\:00\\:53\\:42:WPA2\n".into();
    add("wep-backslash", wep, &[]);
    let mut off = base.clone();
    off.scan = "no:Cafe:00\\:00\\:5E\\:00\\:53\\:21:WPA2\n".into();
    add("not-on-wifi", off, &["--json"]);
    // a trusted phone hotspot (by its password: a new router address is expected), another device heard, the protections the
    // guard verified: protected; then the same name open, as a stranger's copy would be
    let phone = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
    let mut hotspot = base.clone();
    hotspot.scan = "yes:Example-Phone:02\\:00\\:00\\:00\\:00\\:AA:WPA3\n".into();
    hotspot.neigh = r#"[{"dst":"192.0.2.1","lladdr":"06:00:00:00:00:02"},{"dst":"fe80::1","lladdr":"06:00:00:00:00:02"}]"#.into();
    hotspot.devices = true;
    hotspot.files.push((
        "/etc/heimdall/wifi-trusted.json",
        format!(r#"{{"{phone}": {{"ssid": "Example-Phone", "level": "trusted", "key_mgmt": "sae", "routers": []}}}}"#).into_bytes(),
    ));
    hotspot.files.push(("/srv/pssid", b"Example-Phone\n".to_vec()));
    hotspot.files.push(("/srv/pkey", b"sae\n".to_vec()));
    hotspot.files.push((
        "/var/lib/heimdall/wifi/routers.json",
        format!(r#"{{"{}": ["02:00:00:00:00:01"]}}"#, heimdall::cli::wifitools::sha16("Example-Phone|02:00:00:00:00:AA")).into_bytes(),
    ));
    hotspot.files.push((
        "/run/heimdall-wifi-guard/state.json",
        format!(r#"{{"wifi": "{phone}", "locked": false, "protections": {{"firewall": true, "not_announcing": true, "own_address": true, "no_name": true, "vpn": false}}}}"#)
            .into_bytes(),
    ));
    add("hotspot-trusted", hotspot.clone(), &["--uuid", phone, "--json"]);
    let mut uncovered = hotspot.clone();
    uncovered.files.retain(|(p, _)| *p != "/run/heimdall-wifi-guard/state.json");
    add("hotspot-not-covered", uncovered, &["--uuid", phone]);
    let mut copy = hotspot.clone();
    copy.scan = "yes:Example-Phone:02\\:00\\:00\\:00\\:00\\:BB:--\n".into();
    copy.files.retain(|(p, _)| *p != "/srv/pkey");
    add("hotspot-copy-open", copy, &["--uuid", "0e3f5a1c-2222-4333-8444-955566667777"]);
    // the guard: a port its firewall lets in; its mark of a pre-up long ago (no waiting); the profile's password changed (untrusted)
    let mut open_port = hotspot.clone();
    open_port.files.retain(|(p, _)| *p != "/run/heimdall-wifi-guard/state.json");
    open_port.files.push((
        "/run/heimdall-wifi-guard/state.json",
        format!(r#"{{"wifi": "{phone}", "pending": "{phone}", "pending_at": "2020-01-01T00:00:00Z", "protections": {{"firewall": false, "allowed_in": ["tcp/22", 5], "not_announcing": true, "own_address": true}}}}"#)
            .into_bytes(),
    ));
    add("hotspot-open-port", open_port, &["--uuid", phone]);
    let mut repinned = hotspot.clone();
    repinned.files.retain(|(p, _)| *p != "/run/heimdall-wifi-guard/state.json");
    repinned.files.push((
        "/run/heimdall-wifi-guard/state.json",
        format!(r#"{{"wifi": "{phone}", "level": "untrusted", "protections": {{"firewall": true, "not_announcing": true, "own_address": true}}}}"#).into_bytes(),
    ));
    add("hotspot-password-changed", repinned, &["--uuid", phone, "--json"]);
    // a trusted network whose router changed to a factory address: still a warning
    let mut factory = hotspot.clone();
    factory.neigh = r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:07"}]"#.into();
    add("hotspot-factory-router", factory, &["--uuid", phone]);
    // an Enhanced Open copy of a WPA2 network nearby; a check that runs out of time
    let mut owe = base.clone();
    owe.scan = "yes:Cafe:00\\:00\\:5E\\:00\\:53\\:21:WPA2\nno:Cafe:00\\:00\\:5E\\:00\\:53\\:29:OWE\n".into();
    add("owe-twin", owe, &[]);
    let mut slow = base.clone();
    slow.connectivity = String::new(); // NetworkManager says nothing: the check waits 20 seconds for it
    slow.env.push(("HEIMDALL_WIFI_CHECK_LIMIT".into(), "3".into()));
    add("out-of-time", slow.clone(), &[]);
    add("out-of-time-json", slow, &["--json"]);
    // GitHub answered from another company's network (made-up: the shared address space, which Python does not call
    // private): no shortcut by its network, one secure connection to that address decides
    let mut cloud = base.clone();
    cloud.hosts = cloud.hosts.replace("233.252.0.2 github.com", "100.64.0.20 github.com");
    cloud.origins.push_str("100.64.0.20  US, AS8075 Example Cloud\n");
    cloud.tls.push(("100.64.0.20", "good"));
    add("dns-cloud-genuine", cloud.clone(), &[]);
    cloud.tls.retain(|(a, _)| *a != "100.64.0.20");
    cloud.tls.push(("100.64.0.20", "evil"));
    add("dns-cloud-evil", cloud.clone(), &[]);
    cloud.tls.retain(|(a, _)| *a != "100.64.0.20");
    add("dns-cloud-silent", cloud, &[]);
    // a local answer that shows the genuine certificate (a proxy the owner set up, say), and one to this computer itself
    let mut local = base.clone();
    local.hosts = local.hosts.replace("233.252.0.2 github.com", "192.0.2.78 github.com\n127.0.0.2 github.com");
    local.tls.push(("192.0.2.78", "good"));
    add("dns-local", local.clone(), &[]);
    local.hosts = local.hosts.replace("127.0.0.2 github.com", "");
    add("dns-local-genuine", local, &[]);
    let out = check_scenarios(list);
    // what the scenarios are about, beyond Python and Rust agreeing
    let stdout = |n: &str| find(&out, n).py.0.stdout.clone();
    let h = stdout("hotspot-trusted");
    for want in [
        "\"verdict\": \"protected\"",
        "\"level\": \"trusted\"",
        "recognized by its password",
        "not counting the router or hotspot",
        "DNS isn't encrypted",
    ] {
        assert!(h.contains(want), "hotspot: {want} missing in\n{h}");
    }
    assert!(stdout("hotspot-not-covered").contains("Example-Phone: caution"), "{}", stdout("hotspot-not-covered"));
    assert!(stdout("hotspot-copy-open").contains("but not its security (it's open now)"), "{}", stdout("hotspot-copy-open"));
    assert!(
        stdout("safe-json").contains("\"verdict\": \"safe\"") && stdout("safe-json").contains("\"trusted\": true"),
        "{}",
        stdout("safe-json")
    );
    assert!(stdout("trusted-profile-other-router").contains("\"trusted\": false"), "{}", stdout("trusted-profile-other-router"));
    let e = stdout("evil-json");
    for want in [
        "\"verdict\": \"unsafe\"",
        "ARP spoofing",
        "makes up answers",
        "github.com -> 192.0.2.50 (a local address), which doesn't show the site's certificate",
        "www.google.com (self-signed certificate)",
        "github.com (self-signed certificate in certificate chain)",
        "www.wikipedia.org (Hostname mismatch, certificate is not valid for 'www.wikipedia.org'.)",
        "changed on the way",
        "other device(s) heard",
        "the firewall is off: these services",
    ] {
        assert!(e.contains(want), "evil: {want} missing in\n{e}");
    }
    let c = stdout("owe-twin");
    assert!(c.contains("bad   another network with the same name (Cafe) but different security is nearby"), "{c}");
    let c = stdout("out-of-time");
    assert!(c.contains("Cafe: caution") && c.contains("warn  the check couldn't finish within 3 seconds"), "{c}");
    assert!(find(&out, "out-of-time").rs.1.read_str("/var/lib/heimdall/wifi/results.jsonl").contains("couldn't finish"));
    let c = stdout("hotspot-open-port");
    assert!(c.contains("Missing here: the firewall blocking connections (a rule lets in tcp/22, 5)"), "{c}");
    let c = stdout("hotspot-password-changed");
    // untrusted by the guard: no exception for the router's new address either
    assert!(c.contains("\"level\": \"untrusted\"") && c.contains("different from last time on this network"), "{c}");
    let c = stdout("hotspot-factory-router");
    assert!(c.contains("warn  the router's hardware address is different from last time"), "{c}");
    let c = stdout("dns-cloud-genuine");
    assert!(c.contains("ok    well-known sites lead to their own networks, or to another company's that shows their real certificate (github.com -> 100.64.0.20 (US, AS8075 Example Cloud))"), "{c}");
    let c = stdout("dns-cloud-evil");
    assert!(c.contains("bad   well-known sites lead to addresses that aren't theirs: github.com -> 100.64.0.20 (US, AS8075 Example Cloud), whose certificate your computer doesn't trust"), "{c}");
    let c = stdout("dns-cloud-silent");
    assert!(c.contains("warn  couldn't confirm where well-known sites lead, outside their own networks: github.com -> 100.64.0.20 (US, AS8075 Example Cloud), which didn't answer"), "{c}");
    let c = stdout("dns-local");
    assert!(
        c.contains(
            "bad   well-known sites lead to addresses that aren't theirs: github.com -> 127.0.0.2 (a local address), your computer itself"
        ),
        "{c}"
    );
    let c = stdout("dns-local-genuine");
    assert!(
        c.contains("github.com -> 192.0.2.78 (a local address))")
            && c.contains("ok    well-known sites lead to their own networks, or to another company"),
        "{c}"
    );
    let c = stdout("certs-bad");
    assert!(c.contains("www.google.com (unable to get local issuer certificate), github.com (certificate has expired)"), "{c}");
    let c = stdout("certs-blocked");
    assert!(c.contains("real certificates") && c.contains("ok    couldn't reach www.google.com, github.com, www.cloudflare.com"), "{c}");
    assert!(stdout("certs-none").contains("warn  couldn't reach www.google.com, github.com, www.wikipedia.org, www.cloudflare.com"));
    assert!(stdout("portal").contains("replaced by a sign-in page"), "{}", stdout("portal"));
    assert!(stdout("redirects-good").contains("plain web pages arrive unchanged"), "{}", stdout("redirects-good"));
    assert!(stdout("wep-backslash").contains("Old\\: unsafe"), "{}", stdout("wep-backslash"));
    assert_eq!(stdout("not-on-wifi"), "not on Wi-Fi\n");
    report("check_as_python", before);
}

#[test]
fn check_odd_input_as_python() {
    let before = RUNS.with(Cell::get);
    let mut bare = air();
    bare.bare = true;
    bare.tls = Vec::new();
    let mac = "00:00:5E:00:53:01";
    let key = heimdall::cli::wifitools::sha16("Cafe|00:00:5E:00:53:21");
    let uuid = "0e3f5a1c-2222-4333-8444-955566667777";
    let mut list: Vec<(String, Air, Vec<String>)> = Vec::new();
    let mut add = |n: &str, f: &dyn Fn(&mut Air), args: &[&str]| {
        let mut a = bare.clone();
        f(&mut a);
        list.push((n.to_string(), a, check_args(args)));
    };
    // NetworkManager's scan list
    add("scan-not-utf8", &|a| a.scan = "yes:caf\u{fffd}:x:WPA2\n".into(), &[]);
    add(
        "scan-odd",
        &|a| {
            a.scan = "yes:A\\\\:B\nno:x:y\nyes:Twin\r:00\\:00:WPA2\nyes:Caf\u{e9}\u{2003}:00\\:00\\:5e\\:00\\:53\\:51:\u{2003}wpa2\u{1c}\nyes:Second:x:WEP\nno:Caf\u{e9}\u{2003}:x:\u{2003}WEP\n".into()
        },
        &["--json"],
    );
    add("connectivity-odd", &|a| a.connectivity = " portal\r".into(), &[]);
    // ip's answers
    add("routes-broken", &|a| a.routes = "[{".into(), &["--json"]);
    add("routes-dict", &|a| a.routes = r#"{"gateway":"192.0.2.1"}"#.into(), &[]);
    add("routes-gateway-number", &|a| a.routes = r#"[{"gateway": 7, "dev": "wlan0"}, {"gateway": "192.0.2.1"}]"#.into(), &["--json"]);
    add("routes-dev-null", &|a| a.routes = r#"[{"gateway":"192.0.2.1","dev":null}]"#.into(), &[]);
    add("routes-no-dev", &|a| a.routes = r#"[{"gateway":"192.0.2.1"}]"#.into(), &["--json"]);
    add(
        "neigh-lladdr-null",
        &|a| a.neigh = r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:01"},{"dst":"192.0.2.9","lladdr":null}]"#.into(),
        &[],
    );
    add("neigh-no-dst", &|a| a.neigh = r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:01"},{"lladdr":"00:00:5E:00:53:01"}]"#.into(), &[]);
    add(
        "neigh-dst-list",
        &|a| a.neigh = r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:01"},{"dst":["x"],"lladdr":"00:00:5e:00:53:01"}]"#.into(),
        &[],
    );
    add(
        "neigh-dst-number",
        &|a| a.neigh = r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:01"},{"dst":5,"lladdr":"00:00:5e:00:53:01"}]"#.into(),
        &[],
    );
    add("neigh-number", &|a| a.neigh = "7".into(), &[]);
    add(
        "neigh-later-entries",
        &|a| {
            a.neigh =
                r#"[{"dst":"192.0.2.1"},{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:02"},{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:03"}]"#
                    .into()
        },
        &["--json"],
    );
    add("neigh-lladdr-number", &|a| a.neigh = r#"[{"dst":"192.0.2.1","lladdr":17}]"#.into(), &[]);
    // the routers seen before
    for (n, seen) in [
        ("list", "[]".to_string()),
        ("broken", "{".to_string()),
        ("seen-string", format!(r#"{{"{key}": "{mac} and others"}}"#)),
        ("seen-empty-string", format!(r#"{{"{key}": ""}}"#)),
        ("seen-dict", format!(r#"{{"{key}": {{"00:00:5E:00:53:09": 1}}}}"#)),
        ("seen-number", format!(r#"{{"{key}": 3}}"#)),
        ("seen-many", format!(r#"{{"{key}": ["a", "b", "c", "d", "e"], "x": {{"y": [true, null, -0, 1E400]}}}}"#)),
        ("seen-same", format!(r#"{{"{key}": ["{mac}"]}}"#)),
    ] {
        let data = seen.clone().into_bytes();
        add(&format!("routers-{n}"), &move |a| a.files.push(("/var/lib/heimdall/wifi/routers.json", data.clone())), &["--json"]);
    }
    // the trusted networks and the guard's state
    for (n, trusted) in [
        ("string-entry", format!(r#"{{"{uuid}": "yes"}}"#)),
        ("routers-substring", format!(r#"{{"{uuid}": {{"routers": "{mac} x"}}}}"#)),
        ("false-entry", format!(r#"{{"{uuid}": false}}"#)),
        ("list", "[1]".to_string()),
        ("other-router", format!(r#"{{"{uuid}": {{"routers": ["00:00:5E:00:53:09"]}}}}"#)),
    ] {
        let data = trusted.clone().into_bytes();
        add(
            &format!("trusted-{n}"),
            &move |a| a.files.push(("/etc/heimdall/wifi-trusted.json", data.clone())),
            &["--uuid", uuid, "--json"],
        );
    }
    add("guard-locked-text", &|a| a.files.push(("/run/heimdall-wifi-guard/state.json", br#"{"locked": "no"}"#.to_vec())), &[]);
    add("guard-locked-zero", &|a| a.files.push(("/run/heimdall-wifi-guard/state.json", br#"{"locked": 0}"#.to_vec())), &[]);
    // the services listening, the firewall
    add(
        "ss-odd",
        &|a| {
            a.ss = "tcp LISTEN 0 1 *:22 *:*\nudp UNCONN 0 0 *:68 *:*\nudp UNCONN 0 0 [::]:546 [::]:*\ntcp LISTEN 0 1 0.0.0.0:631\ntcp LISTEN 0 1 eth0:25 x\ntcp LISTEN 0 1 :80 x\ntcp LISTEN 0 1 [::ffff:192.0.2.10]:443 x\n".into();
            a.ufw = "failed".into();
        },
        &[],
    );
    // the IP database's answers: AS numbers as Python's re finds them
    add(
        "origins-odd",
        &|a| {
            a.origins = "233.252.0.1  XAS15169 not a word boundary\n233.252.0.2  (AS36459)\n233.252.0.3  AS14907x and AS14907\n233.252.0.4  AS\u{661}\u{663}\u{663}\u{665}\nnoise\n".into()
        },
        &["--json"],
    );
    // arguments and places
    add("uuid-without-value", &|_| {}, &["--json", "--uuid"]);
    add(
        "uuid-odd",
        &|a| a.files.push(("/etc/heimdall/wifi-trusted.json", br#"{"0e3f-a": {}}"#.to_vec())),
        &["--uuid", "0E3F-xyz-A", "--uuid", "ignored"],
    );
    add("public-no-folder", &|a| a.env.push(("HEIMDALL_WIFI_PUBLIC".into(), "last.json".into())), &[]);
    add(
        "public-folder-is-a-file",
        &|a| {
            a.env.push(("HEIMDALL_WIFI_PUBLIC".into(), "/srv/scan/last.json".into()));
        },
        &[],
    );
    add("state-elsewhere", &|a| a.env.push(("HEIMDALL_WIFI_DIR".into(), "/srv/state/wifi".into())), &["--json"]);
    add("state-is-a-file", &|a| a.env.push(("HEIMDALL_WIFI_DIR".into(), "/srv/scan".into())), &[]);
    // this computer's own addresses (asked only when listening works): odd answers, one that stops Python
    let mut listening = air();
    listening.tls = Vec::new();
    listening.devices = true;
    let mut a = listening.clone();
    a.addr = "\u{fffd}not utf-8".into();
    list.push(("addr-odd-text".into(), a, check_args(&[])));
    let mut a = listening.clone();
    a.addr = r#"[{"addr_info":[{"local":"192.0.2.77"},{"family":"inet"},{"local":5}]},{"ifname":"lo"}]"#.into();
    list.push(("addr-mine".into(), a, check_args(&["--json"])));
    let mut a = listening.clone();
    a.addr = r#"[{"addr_info":"ab"}]"#.into();
    list.push(("addr-info-string".into(), a, check_args(&[])));
    let mut a = listening.clone();
    a.addr = r#"[{"addr_info":[{"local":["192.0.2.77"]}]}]"#.into();
    list.push(("addr-unhashable".into(), a, check_args(&[])));
    let out = check_scenarios(list);
    let py = |n: &str| find(&out, n).py.0.clone();
    assert!(py("scan-not-utf8").stderr.contains("UnicodeDecodeError"), "{:?}", py("scan-not-utf8"));
    assert!(py("trusted-other-router").stdout.contains("\"trusted\": false"));
    assert!(py("addr-mine").stdout.contains("no other devices heard"), "{:?}", py("addr-mine"));
    assert!(py("addr-info-string").stderr.contains("AttributeError"), "{:?}", py("addr-info-string"));
    report("check_odd_input_as_python", before);
}

const TETHER: &str = "7a1b2c3d-4444-4555-8666-777788889999";
const HOTSPOT: &str = "1b2c3d4e-5555-4666-8777-888899990000";
const CAFE: &str = "2c3d4e5f-6666-4777-8888-999900001111";

/// An iPhone on the cable (usb0, ipheth, its USB serial `udid`): see `phone_with`.
fn phone_on_cable(r: &Root, udid: &str, name: Option<&str>, mac: &str) {
    phone_with(r, "ipheth", udid, name, mac);
}

/// A phone on the cable (usb0 with `driver`, its USB serial `udid`): the interface, its driver, the USB device's serial, its
/// route and router (`mac`) at 172.20.10.1; idevicename answers `name` for that serial (none: not paired).
fn phone_with(r: &Root, driver: &str, udid: &str, name: Option<&str>, mac: &str) {
    r.mkdir("/sys/devices/usb1/1-3/1-3:1.2", 0o755);
    r.mkdir(&format!("/sys/bus/usb/drivers/{driver}"), 0o755);
    r.symlink(&format!("/sys/bus/usb/drivers/{driver}"), "/sys/devices/usb1/1-3/1-3:1.2/driver");
    r.write("/sys/devices/usb1/1-3/serial", format!("{udid}\n"));
    r.mkdir("/sys/class/net/usb0", 0o755);
    r.symlink("/sys/devices/usb1/1-3/1-3:1.2", "/sys/class/net/usb0/device");
    r.write("/srv/routes-usb0", r#"[{"dst":"default","gateway":"172.20.10.1","dev":"usb0","protocol":"dhcp","metric":100,"flags":[]}]"#);
    r.write("/srv/neigh-usb0", format!(r#"[{{"dst":"172.20.10.1","dev":"usb0","lladdr":"{mac}","state":["REACHABLE"]}}]"#));
    let answer = match name {
        Some(n) => format!("[ \"$2\" = {udid} ] && echo '{n}' && exit 0\nexit 1\n"),
        None => "echo 'ERROR: Could not connect to lockdownd' >&2\nexit 1\n".to_string(),
    };
    recorder(r, "idevicename", &answer);
}

/// The devices NetworkManager lists: the cable's link and the Wi-Fi with what each is connected to (None: not connected).
fn devices(r: &Root, cable: bool, wifi: Option<&str>) {
    let w = match wifi {
        Some(n) => format!("wlan0:wifi:connected:{n}"),
        None => "wlan0:wifi:disconnected:--".into(),
    };
    let c = if cable { "usb0:ethernet:connected:Tether" } else { "usb0:ethernet:unavailable:--" };
    r.write("/srv/devices", format!("{w}\n{c}\nlo:loopback:connected (externally):lo\n"));
}

/// HEI-73 (only in the Rust guard): a phone on the cable makes the guard leave that phone's hotspot alone, by its name over
/// the USB pairing or by the same router on both links; the cafe's Wi-Fi is never touched; with the cable out, the hotspot
/// gets its autoconnect back as it was.
#[test]
fn guard_leaves_the_hotspot_of_the_phone_on_the_cable_alone() {
    let o = root_opts();
    let guard = |r: &Root, args: &[&str]| {
        let out = r.run_as("/usr/bin/heimdall-wifi-guard", &rust_bin(), args, &o);
        assert_eq!(out.code, 0, "{args:?}: {out:?}");
    };
    let held = |r: &Root| r.read_str("/run/heimdall-wifi-guard/held-hotspots.json");
    let mk = |tag: &str| {
        let r = new_root(tag);
        guard_root(&r);
        r.write("/srv/ctype", "802-3-ethernet\n");
        r.write(&format!("/srv/ssid-{HOTSPOT}"), "Rover\n");
        r.write(&format!("/srv/ssid-{CAFE}"), "Cafe\n");
        r.write("/srv/profiles", format!("{HOTSPOT}:802-11-wireless\n{CAFE}:802-11-wireless\n{TETHER}:802-3-ethernet\n"));
        r
    };

    // at the cafe, then the iPhone on the cable: its hotspot (saved under its name) is held, the cafe's Wi-Fi is not touched
    let r = mk("guard-phone-name");
    phone_on_cable(&r, "00008110-0A1B2C3D4E5F", Some("Rover"), "02:00:00:00:00:51");
    on_wifi(&r, CAFE, STRANGER);
    devices(&r, true, Some("Cafe"));
    r.write("/srv/con-uuid-wlan0", format!("{CAFE}\n"));
    guard(&r, &["up", "usb0", TETHER]);
    let log = r.read_str("/.fake-argv");
    assert!(log.contains(&format!("nmcli [connection] [modify] [--temporary] [{HOTSPOT}] [connection.autoconnect] [no]")), "{log}");
    assert!(!log.contains(&format!("[{CAFE}] [connection.autoconnect]")) && !log.contains(&format!("[down] [{CAFE}]")), "the cafe: {log}");
    assert!(held(&r).contains(HOTSPOT) && held(&r).contains("\"autoconnect\": \"yes\""), "{}", held(&r));
    let note = r.read_str("/run/heimdall-wifi-guard/last.json");
    assert!(note.contains("\"event\": \"same-phone\"") && note.contains("Rover is connected by cable"), "{note}");
    // the hotspot comes up anyway (by hand): taken down at once, and nothing of the Wi-Fi's own work is done for it
    r.write("/.fake-argv", "");
    devices(&r, true, Some("Rover"));
    r.write("/srv/con-uuid-wlan0", format!("{HOTSPOT}\n"));
    guard(&r, &["up", "wlan0", HOTSPOT]);
    let log = r.read_str("/.fake-argv");
    assert!(log.contains(&format!("nmcli [connection] [down] [{HOTSPOT}]")), "{log}");
    assert!(!log.contains("nft") && r.read("/run/heimdall-wifi-guard/state.json").is_none(), "{log}");
    // the cable out: the hotspot's autoconnect back as it was, the held list empty
    r.write("/.fake-argv", "");
    devices(&r, false, Some("Cafe"));
    r.write("/srv/con-uuid-wlan0", format!("{CAFE}\n"));
    guard(&r, &["down", "usb0", TETHER]);
    let log = r.read_str("/.fake-argv");
    assert!(log.contains(&format!("nmcli [connection] [modify] [--temporary] [{HOTSPOT}] [connection.autoconnect] [yes]")), "{log}");
    assert_eq!(held(&r).trim(), "{}");

    // a phone that does not tell its name, whose hotspot and cable are one network (the same router on both links): the
    // Wi-Fi connected to it is held and taken down; a hotspot that had autoconnect off gets it back off
    let r = mk("guard-phone-router");
    phone_on_cable(&r, "00008110-0A1B2C3D4E5F", None, ROUTER);
    on_wifi(&r, HOTSPOT, ROUTER);
    r.write("/srv/ssid-1b2c3d4e-5555-4666-8777-888899990000", "Phone Hotspot\n");
    r.write(&format!("/srv/autoconnect-{HOTSPOT}"), "no\n");
    devices(&r, true, Some("Phone Hotspot"));
    r.write("/srv/con-uuid-wlan0", format!("{HOTSPOT}\n"));
    guard(&r, &["up", "usb0", TETHER]);
    let log = r.read_str("/.fake-argv");
    assert!(
        log.contains(&format!("[--temporary] [{HOTSPOT}] [connection.autoconnect] [no]")) && log.contains(&format!("[down] [{HOTSPOT}]")),
        "{log}"
    );
    assert!(r.read_str("/run/heimdall-wifi-guard/last.json").contains("Your phone is connected by cable"));
    devices(&r, false, None);
    r.write("/.fake-argv", "");
    guard(&r, &["down", "usb0", TETHER]);
    assert!(r.read_str("/.fake-argv").contains(&format!("[--temporary] [{HOTSPOT}] [connection.autoconnect] [no]")), "restored as it was");

    // the cafe's Wi-Fi with a phone on the cable (another router, another name): left alone
    let r = mk("guard-phone-cafe");
    phone_on_cable(&r, "00008110-0A1B2C3D4E5F", Some("Rover"), "02:00:00:00:00:51");
    on_wifi(&r, CAFE, STRANGER);
    devices(&r, true, Some("Cafe"));
    r.write("/srv/con-uuid-wlan0", format!("{CAFE}\n"));
    guard(&r, &["up", "wlan0", CAFE]);
    let log = r.read_str("/.fake-argv");
    assert!(!log.contains("--temporary") && !log.contains("[down]"), "{log}");
    assert!(r.read("/run/heimdall-wifi-guard/state.json").is_some(), "the cafe's Wi-Fi gets the guard's usual work");
}

/// HEI-76: a phone neither check tells (an Android phone: RNDIS, its own name for its hotspot, its own network there) is
/// paired by hand while on the cable, and from then on its hotspot is left alone as an iPhone's is; --undo forgets it.
#[test]
fn guard_pairs_a_phone_with_its_hotspot_by_hand() {
    let o = root_opts();
    let run = |r: &Root, args: &[&str]| r.run_as("/usr/bin/heimdall-wifi-guard", &rust_bin(), args, &o);
    let r = new_root("guard-pair-phone");
    guard_root(&r);
    r.write("/srv/ctype", "802-3-ethernet\n");
    r.write(&format!("/srv/ssid-{HOTSPOT}"), "Pixel Hotspot\n");
    r.write(&format!("/srv/ssid-{CAFE}"), "Cafe\n");
    r.write("/srv/profiles", format!("{HOTSPOT}:802-11-wireless\n{CAFE}:802-11-wireless\n{TETHER}:802-3-ethernet\n"));
    phone_with(&r, "rndis_host", "0A1B2C3D4E5F6789", None, "02:00:00:00:00:52");
    devices(&r, true, None);
    // on the cable, not paired: nothing is held (it tells no name, and its hotspot is another network)
    assert_eq!(run(&r, &["up", "usb0", TETHER]).code, 0);
    assert!(!r.read_str("/.fake-argv").contains("--temporary"));
    // help, and a name that is not one
    let help = run(&r, &["pair-phone", "--help"]);
    assert!(help.code == 0 && help.stdout.contains("pair-phone --undo"), "{help:?}");
    assert_ne!(run(&r, &["pair-phone", ""]).code, 0);
    assert!(r.read("/etc/heimdall/wifi-phones.json").is_none(), "nothing kept for a refused name");
    // paired: kept by the USB serial, and its hotspot held at once
    let out = run(&r, &["pair-phone", "Pixel Hotspot"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert!(r.read_str("/etc/heimdall/wifi-phones.json").contains("\"0A1B2C3D4E5F6789\": \"Pixel Hotspot\""));
    let log = r.read_str("/.fake-argv");
    assert!(log.contains(&format!("[--temporary] [{HOTSPOT}] [connection.autoconnect] [no]")), "{log}");
    assert!(!log.contains(&format!("[{CAFE}] [connection.autoconnect]")));
    let note = r.read_str("/run/heimdall-wifi-guard/last.json");
    assert!(note.contains("Your phone is connected by cable"), "{note}");
    // forgotten: the next cable up holds nothing new
    let out = run(&r, &["pair-phone", "--undo"]);
    assert!(out.code == 0 && out.stdout.contains("no longer paired"), "{out:?}");
    assert!(!r.read_str("/etc/heimdall/wifi-phones.json").contains("0A1B2C3D4E5F6789"));
    // no phone on the cable: refused, said why
    devices(&r, false, None);
    let out = run(&r, &["pair-phone", "Pixel Hotspot"]);
    assert!(out.code != 0 && out.stderr.contains("no phone is connected by cable"), "{out:?}");
}
