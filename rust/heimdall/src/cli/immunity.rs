//! `heimdalld immunity ...` and `heimdalld scan-files` (Go: cmd/heimdalld/immunity.go, rules.go, main.go's cmdScanFiles;
//! internal/immunity, internal/scan): the same arguments, output, files, calls to ClamAV and the desktop, and exit codes.

// run by root's units on what others may have left: no open that can wait (clippy.toml)
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

mod elf;
mod gomatch;
pub mod sarina;
pub mod scan;
pub mod store;

use crate::cli::apart;
use crate::cli::goflag::FlagSet;
use crate::gostruct::{self, Val};
use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::time::{Duration, Instant};
use store::{s, Released, Store, Temp};

/// Go's `notifyOwner`: a critical desktop notification to every signed-in user (not in tests: HEIMDALL_IMMUNITY_DIR).
fn notify_owner(text: &str) {
    if std::env::var("HEIMDALL_IMMUNITY_DIR").map(|v| v.is_empty()).unwrap_or(true) {
        notify(text);
    }
}

/// Go's `contain.Real.Notify`: through each signed-in user's session bus, as that user. For twenty seconds at most, and each user
/// for himself: a bus is the account's own, and what listens there need not answer (HEI-113, HEI-119).
pub fn notify(summary: &str) {
    let _ = apart::within(std::time::Duration::from_secs(20), || {
        notify_all(&crate::gotext::escaped(summary));
        Ok(String::new())
    });
}

fn notify_all(summary: &str) {
    let mut told = Vec::new();
    let Ok(out) =
        std::process::Command::new("loginctl").args(["list-sessions", "--no-legend"]).stderr(std::process::Stdio::null()).output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let passwd = crate::state::read_text("/etc/passwd").unwrap_or_default();
    let mut seen = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).split('\n') {
        let f: Vec<&str> = crate::gotext::fields(line).collect();
        if f.len() < 3 || !seen.insert(f[1].to_string()) {
            continue;
        }
        let uid = f[1];
        let bus = format!("/run/user/{uid}/bus");
        if std::fs::metadata(&bus).is_err() {
            continue;
        }
        let gid = passwd
            .lines()
            .find_map(|l| {
                let p: Vec<&str> = l.split(':').collect();
                (p.len() >= 4 && p[2] == uid).then(|| p[3].to_string())
            })
            .unwrap_or_else(|| uid.to_string());
        let one = std::process::Command::new("timeout")
            .args([
                "--signal=KILL",
                "10",
                "setpriv",
                &format!("--reuid={uid}"),
                &format!("--regid={gid}"),
                "--init-groups",
                "--",
                "notify-send",
                "-u",
                "critical",
                "-a",
                "Heimdall",
                "--",
                "Heimdall",
                summary,
            ])
            .env_clear()
            .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus}"))
            .env("PATH", "/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        told.extend(one);
    }
    for mut one in told {
        let _ = one.wait();
    }
}

/// Go's `sarinaHere`.
fn sarina_here() -> bool {
    sarina_installed(&heimdall_config())
}

/// Go's `heimdallConfig`: /etc/heimdall/config.json (the defaults when it cannot be read).
pub(super) fn heimdall_config() -> crate::config::Config {
    crate::config::Config::load_go("/etc/heimdall/config.json").unwrap_or_default()
}

fn sarina_installed(cfg: &crate::config::Config) -> bool {
    cfg.sarina_installed.is_empty() || std::fs::metadata(&cfg.sarina_installed).is_ok()
}

/// Go's `reloadClamd`.
fn reload_clamd() {
    let _ = std::process::Command::new("systemctl")
        .args(["try-reload-or-restart", "clamav-daemon.service"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

const USAGE: &str = "heimdalld immunity: malware Heimdall has learned that ClamAV (the reference) doesn't detect (see docs/IMMUNITY.md)
  heimdalld immunity hold --reason WHY FILE     quarantine it: ClamAV checks it at once, and you're told and decide (sudo)
  heimdalld immunity take-limbo SHA256          keep a copy of a file Limbo held at a guest's exchange (sudo; never run)
  heimdalld immunity release SHA256             it's good: put it back exactly as it was (sudo; Settings asks for the password)
  heimdalld immunity release-if-proven SHA256   put it back only if Heimdall can prove it was there before (sudo)
  heimdalld immunity add --reason WHY FILE      it's malware: quarantine it, and learn it if ClamAV doesn't detect it (sudo)
  heimdalld immunity suspect --reason WHY FILE  only keep it, for later (sudo); containments do this with their evidence
  heimdalld immunity confirm SHA256             a file in quarantine or a suspect is malware: learn it (sudo)
  heimdalld immunity analyze SHA256             analyze a kept sample in Limbo's sealed machine now (sudo; quarantine queues it)
  heimdalld immunity analyze --sarina SHA256    ask Sarina for a static analysis (sudo; sarina_analysis \"ask\" or \"auto\")
  heimdalld immunity inventory                  check the programs outside the packages again (sudo; runs daily by itself)
  heimdalld immunity list [--json]              held, immune (learned), reference (ClamAV's), released, and suspect (sudo)
  heimdalld immunity forget SHA256              a mistake: delete the sample and its fingerprint (sudo)
  heimdalld immunity check FILE                 has Heimdall learned this file? (any user; exit 1 if it has)
";

/// A line on standard output. What it names may hold anything (a path).
fn say(line: &str) {
    println!("{}", crate::gotext::escaped(line));
}

/// The same on standard error.
fn warn(line: &str) {
    eprintln!("heimdalld immunity: {}", crate::gotext::escaped(line));
}

fn fail(e: &str) -> Option<i32> {
    warn(e);
    Some(1)
}

fn print_confirmed(e: &Val) -> Option<i32> {
    match s(e, "status").as_str() {
        store::REFERENCE => println!("ClamAV already detects it ({}), so there's nothing new to learn. The sample is kept", s(e, "clamav")),
        store::IMMUNE => {
            reload_clamd();
            println!("learned: from now on, every scan reports a copy of it as {}", store::sig_name(e));
        }
        _ => {}
    }
    Some(0)
}

fn notify_held(e: &Val) {
    let mut what = format!("Heimdall moved {} to quarantine", s(e, "original"));
    if s(e, "status") == store::REFERENCE {
        what += &format!(": ClamAV detects it as {} (malware).", s(e, "clamav"));
    } else {
        let clamav = if store::unscanned(e) { "ClamAV hasn't checked it yet" } else { "ClamAV doesn't detect it" };
        what += &format!(" ({}). {clamav}. You decide what happens to it (Settings > Security).", s(e, "reason"));
        if sarina_here() {
            what += " Sarina can help you check it.";
            if heimdall_config().sarina_analysis_mode() == "ask" {
                let sha = s(e, "sha256");
                what += &format!(" For Sarina's static analysis: sudo heimdalld immunity analyze --sarina {}", &sha[..sha.len().min(12)]);
            }
        }
    }
    notify_owner(&what);
}

/// How long the file of `immunity hold`, `add`, `suspect` or `release` is waited for, and after how long the first three say so.
const TAKE: Duration = Duration::from_secs(5 * 60);
const TAKE_SAID: Duration = Duration::from_secs(10);
/// So long before the end of its time a release stops putting files back: it has to write down which are back.
const RELEASE_ENDS: Duration = Duration::from_secs(5);

fn entry(answer: &str) -> Val {
    gostruct::unmarshal(&crate::immunity::ENTRY, answer.as_bytes()).0
}

/// A hold whose answer is its entry, done apart and waited for `limit` at most: behind the path of a file can be a file system whose
/// program never answers (HEI-119).
pub fn held_within(st: &Store, limit: Duration, hold: impl FnOnce() -> Result<Val, String>) -> Result<Val, String> {
    let work = || Ok(gostruct::to_json(&crate::immunity::ENTRY, &hold()?).unwrap_or_default());
    let answer = store::Holding::start(st, work)?.answer(Instant::now() + limit);
    answer.unwrap_or_else(|| Err(apart::no_answer(limit))).map(|e| entry(&e))
}

/// A release, done apart too. `release` is told until when it may put files back.
pub fn released_within(limit: Duration, release: impl FnOnce(Instant) -> Result<Released, String>) -> Result<Released, String> {
    let until = Instant::now() + limit.saturating_sub(RELEASE_ENDS);
    apart::within(limit, || release(until).map(|r| r.to_line())).map(|line| Released::from_line(&line))
}

/// `work` with a file somebody named, done apart, and a folder for what ClamAV looks at: the entry, and why ClamAV gave no answer.
fn take(st: &Store, work: impl FnOnce(&Result<Temp, String>) -> Result<(Val, String), String>) -> Result<(Val, String), String> {
    let (tmp, begun) = (Temp::new(), Instant::now());
    // (an entry is one line)
    let answer =
        || work(&tmp).map(|(e, trouble)| format!("{}\n{trouble}", gostruct::to_json(&crate::immunity::ENTRY, &e).unwrap_or_default()));
    let mut asked = store::Holding::start(st, answer)?;
    let answer = asked.answer(begun + TAKE_SAID).or_else(|| {
        eprintln!("heimdalld immunity: still waiting for the disk the file is on, or for ClamAV, for up to five minutes");
        asked.answer(begun + TAKE)
    });
    let answer = answer.unwrap_or_else(|| {
        Err("stopped after five minutes without an answer. Run heimdalld immunity list to see if the file is in quarantine. If it isn't, it's still where it was".into())
    });
    let answer = answer?;
    let (e, trouble) = answer.split_once('\n').unwrap_or((&answer, ""));
    let e = entry(e);
    if !s(&e, "left_in_place").is_empty() {
        warn(&format!("{}: {}", s(&e, "original"), s(&e, "left_in_place")));
    }
    Ok((e, trouble.into()))
}

/// Prints what a release by hand did, a line for each place the file was taken from; the exit code.
fn tell_released(done: Result<Released, String>, released: &str) -> Option<i32> {
    let done = match done {
        Ok(done) => done,
        Err(e) => return fail(&e),
    };
    done.back.iter().for_each(|path| say(&format!("{released}: {path}")));
    done.left.iter().for_each(|why| warn(why));
    Some(i32::from(!done.left.is_empty()))
}

/// `heimdalld immunity ...`
pub fn main(args: &[String]) -> Option<i32> {
    let Some(sub) = args.first() else {
        eprint!("{USAGE}");
        return Some(2);
    };
    let st = Store::default_store();
    let test = std::env::var("HEIMDALL_IMMUNITY_DIR").is_ok_and(|v| !v.is_empty());
    let need_root = || {
        if !rustix::process::geteuid().is_root() && !test {
            eprintln!("heimdalld immunity: this needs an administrator (use sudo), because only root can read the samples");
            return false;
        }
        true
    };
    let one = |usage: &str| -> Option<String> {
        if args.len() != 2 {
            eprintln!("usage: heimdalld immunity {usage}");
            return None;
        }
        Some(args[1].clone())
    };
    match sub.as_str() {
        "rule" => rule(&args[1..], &st),
        "add" | "suspect" => {
            let mut fs = FlagSet::new(&format!("immunity {sub}"));
            fs.string("reason", "", "why it is malware (kept with it)");
            fs.bool("force", false, "also a file that belongs to an installed package");
            if fs.parse(&args[1..]).is_err() || fs.narg() != 1 || crate::gotext::trim_space(&fs.get_str("reason")).is_empty() {
                eprintln!("usage: heimdalld immunity {sub} --reason WHY FILE");
                return Some(2);
            }
            if !need_root() {
                return Some(2);
            }
            let path = fs.args()[0].clone();
            let reason = fs.get_str("reason");
            let keep = |tmp: &Result<Temp, String>| {
                if !fs.get_bool("force") {
                    if let Some(pkg) = store::owned_by_package(&path) {
                        return Err(format!(
                            "{path} belongs to the package {pkg}. Its fingerprint would flag every copy of that package (use --force if it really is malware)"
                        ));
                    }
                }
                if sub == "suspect" {
                    st.keep_as(&path, &path, &reason, "owner").map(|e| (e, String::new()))
                } else {
                    st.hold(&path, &reason, "owner", tmp)
                }
            };
            let e = match take(&st, keep) {
                Ok((e, _)) => e,
                Err(e) => return fail(&e),
            };
            if s(&e, "status") != store::HELD || sub == "suspect" {
                say(&format!("{} {} ({}, {})", s(&e, "status"), s(&e, "sha256"), s(&e, "kind"), s(&e, "original")));
                return Some(0);
            }
            match st.confirm(&s(&e, "sha256")) {
                Ok(e) => print_confirmed(&e),
                Err(e) => fail(&e),
            }
        }
        "hold" => {
            let mut fs = FlagSet::new("immunity hold");
            fs.string("reason", "", "why it is suspicious");
            if fs.parse(&args[1..]).is_err() || fs.narg() != 1 || crate::gotext::trim_space(&fs.get_str("reason")).is_empty() {
                eprintln!("usage: heimdalld immunity hold --reason WHY FILE");
                return Some(2);
            }
            if !need_root() {
                return Some(2);
            }
            let p = fs.args()[0].clone();
            let (e, trouble) = match take(&st, |tmp| st.hold(&p, &fs.get_str("reason"), "owner", tmp)) {
                Ok(held) => held,
                Err(e) => return fail(&e),
            };
            say(&format!("{} {} {}", s(&e, "status"), s(&e, "sha256"), s(&e, "original")));
            if !trouble.is_empty() {
                warn(&format!("it's in quarantine, but ClamAV gave no answer about it (its analysis asks again): {trouble}"));
            }
            notify_held(&e);
            if s(&e, "status") == store::HELD {
                queue("analyze", &s(&e, "sha256"));
                queue_sarina(&e);
            }
            Some(0)
        }
        "take-limbo" => {
            let sha = one("take-limbo SHA256")?;
            if !need_root() {
                return Some(2);
            }
            let mut dir = store::LIMBO_HELD_DIR.to_string();
            if test {
                if let Ok(d) = std::env::var("HEIMDALL_LIMBO_HELD_DIR") {
                    if !d.is_empty() {
                        dir = d;
                    }
                }
            }
            match st.take_from_limbo(&dir, &sha) {
                Ok(e) => {
                    queue_sarina(&e);
                    let c = s(&e, "clamav");
                    let extra = if c.is_empty() { String::new() } else { format!(" (ClamAV: {c})") };
                    say(&format!("{} {} {}{extra}", s(&e, "status"), s(&e, "sha256"), s(&e, "original")));
                    Some(0)
                }
                Err(e) => fail(&e),
            }
        }
        "release" => {
            let Some(sha) = one("release SHA256") else { return Some(2) };
            if !need_root() {
                return Some(2);
            }
            tell_released(released_within(TAKE, |until| st.release(&sha, "owner", until)), "released")
        }
        "release-if-proven" => {
            let Some(sha) = one("release-if-proven SHA256") else { return Some(2) };
            if !need_root() {
                return Some(2);
            }
            let tmp = Temp::new();
            let done = released_within(TAKE, |until| st.release_if_proven(&sha, &store::Proof::load(), Some(&tmp), until));
            let released = format!("released ({})", done.as_ref().map_or("", |d| &d.by));
            tell_released(done, &released)
        }
        "analyze" => {
            if args.len() == 3 && args[1] == "--sarina" {
                if !need_root() {
                    return Some(2);
                }
                return Some(ask_sarina(&st, &args[2], "owner"));
            }
            let Some(sha) = one("analyze [--sarina] SHA256") else { return Some(2) };
            if !need_root() {
                return Some(2);
            }
            // (before it goes to Limbo: this takes longer)
            if let Some(e) = st.load().ok().flatten().and_then(|es| Store::find(&es, &sha).map(|n| es[n].clone())) {
                if store::unscanned(&e) {
                    let asked = st.judge(&[s(&e, "sha256")], &Temp::new());
                    tell_clamav(&st, &[s(&e, "sha256")], asked);
                }
            }
            match st.analyze(&sha, &store::Limbo::default_limbo()) {
                Ok(a) => {
                    let (status, run_id, error, output) = store::analysis_fields(&a);
                    println!("analysis: {status} (Limbo run {run_id})");
                    if !error.is_empty() {
                        println!("{error}");
                    }
                    print!("{output}");
                    Some(0)
                }
                Err(e) => fail(&e),
            }
        }
        "inventory" => {
            if !need_root() {
                return Some(2);
            }
            match st.take_inventory(store::INVENTORY_ROOTS) {
                Ok(n) => {
                    println!("inventory: {n} programs");
                    Some(0)
                }
                Err(e) => fail(&e),
            }
        }
        "run-requests" => {
            if !need_root() {
                return Some(2);
            }
            run_requests(&st)
        }
        "confirm" => {
            let Some(sha) = one("confirm SHA256 (or its first 8+ characters)") else { return Some(2) };
            if !need_root() {
                return Some(2);
            }
            match st.confirm(&sha) {
                Ok(e) => print_confirmed(&e),
                Err(e) => fail(&e),
            }
        }
        "forget" => {
            let Some(sha) = one("forget SHA256") else { return Some(2) };
            if !need_root() {
                return Some(2);
            }
            if let Err(e) = st.forget(&sha) {
                return fail(&e);
            }
            reload_clamd();
            println!("forgotten: the sample and its fingerprint were deleted");
            Some(0)
        }
        "list" => {
            if !need_root() {
                return Some(2);
            }
            st.settle();
            let es = match st.load() {
                Ok(es) => es,
                Err(e) => return fail(&e),
            };
            if args.get(1).map(String::as_str) == Some("--json") {
                println!("{}", crate::gostruct::to_json(&crate::immunity::ENTRIES, &Val::Slice(es)).unwrap_or_default());
                return Some(0);
            }
            let es = es.unwrap_or_default();
            if es.is_empty() {
                println!("nothing learned yet");
            }
            let mut out = String::new();
            for e in &es {
                let (c, left) = (s(e, "clamav"), s(e, "left_in_place"));
                let mut extra = if c.is_empty() { String::new() } else { format!(" (ClamAV: {c})") };
                if !left.is_empty() {
                    extra += &format!(" ({left})");
                }
                // (any account can make copies without end: a few are named)
                let more = store::places(e).split_off(1);
                if !more.is_empty() {
                    let named = more.iter().take(3).map(String::as_str).collect::<Vec<_>>().join(", ");
                    let rest = more.len().saturating_sub(3);
                    extra += &format!(" (also from {named}{})", if rest > 0 { format!(" and {rest} more") } else { String::new() });
                }
                let sha = s(e, "sha256");
                let line = format!(
                    "{} {}  {} {:>8} B  {}  {}: {}{extra}",
                    pad(&s(e, "status"), 9),
                    &sha[..sha.len().min(16)],
                    pad(&s(e, "kind"), 8),
                    store::i(e, "size"),
                    store::t(e, "added").local().format("2006-01-02"),
                    s(e, "original"),
                    s(e, "reason")
                );
                out += &(crate::gotext::escaped(&line) + "\n");
            }
            print!("{out}");
            Some(0)
        }
        "check" => {
            let Some(path) = one("check FILE") else { return Some(2) };
            #[expect(clippy::disallowed_methods, reason = "named on the command line, by hand: a pipe is meant")]
            let opened = std::fs::File::open(&path);
            let mut f = match opened {
                Ok(f) => f,
                Err(e) => return fail(&crate::goerr::path("open", &path, &e)),
            };
            use sha2::Digest;
            let mut h = sha2::Sha256::new();
            let mut n = 0u64;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match std::io::Read::read(&mut f, &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => {
                        h.update(&buf[..k]);
                        n += k as u64;
                    }
                }
            }
            let hex: String = h.finalize().iter().map(|x| format!("{x:02x}")).collect();
            let want = format!("{hex}:{n}:");
            let b = crate::state::read(&st.signatures).unwrap_or_default();
            for l in crate::gotext::lossy(&b).split('\n') {
                if let Some(rest) = l.strip_prefix(&want) {
                    println!("known: {rest}");
                    return Some(1);
                }
            }
            println!("not in Heimdall's immunity");
            Some(0)
        }
        "export" => {
            if !need_root() {
                return Some(2);
            }
            if let Err(e) = st.export() {
                return fail(&e);
            }
            reload_clamd();
            Some(0)
        }
        _ => {
            eprint!("{USAGE}");
            Some(2)
        }
    }
}

/// Go's `%-Ns`.
fn pad(s: &str, n: usize) -> String {
    let c = s.chars().count();
    if c >= n {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(n - c))
    }
}

static REQUEST: crate::gostruct::Ty = crate::gostruct::Ty::Struct(
    "main.request",
    &[
        crate::gostruct::Field("release_if_proven", &crate::gostruct::Ty::Str, false),
        crate::gostruct::Field("why", &crate::gostruct::Ty::Str, false),
        crate::gostruct::Field("analyze", &crate::gostruct::Ty::Str, false),
        crate::gostruct::Field("take_limbo", &crate::gostruct::Ty::Str, false),
        crate::gostruct::Field("sarina", &crate::gostruct::Ty::Str, false),
        // the account that asked, as the kernel told heimdalld (none: Heimdall itself)
        crate::gostruct::Field("uid", &crate::gostruct::Ty::Ptr(&crate::gostruct::Ty::Uint32), false),
    ],
);

/// The held sample a request names, or why there is none (the store cannot be read, no such sample).
fn sample(st: &Store, sha: &str) -> Result<Val, String> {
    let es = st.load().map_err(|e| format!("couldn't read the store: {e}"))?;
    es.unwrap_or_default().into_iter().rev().find(|e| s(e, "sha256") == sha).ok_or_else(|| format!("no sample {sha}"))
}

/// The first half of Go's `analyzeHeld`: only a held sample (or one a containment kept, but could not move) without a finished
/// analysis is taken apart; else why not.
fn to_analyze(st: &Store, sha: &str) -> Result<Val, String> {
    let e = sample(st, sha)?;
    let status = s(&e, "status");
    if status != store::HELD && !(status == store::SUSPECT && s(&e, "source") == "containment") {
        return Err(format!("{sha} is {status}, not held"));
    }
    match store::get(&crate::immunity::ENTRY, &e, "analysis") {
        Val::Ptr(Some(a)) if store::analysis_fields(a).0 == "done" => Err(format!("{sha} already has its analysis")),
        _ => Ok(e),
    }
}

/// What one run takes on (HEI-97), and one analysis by Sarina. Accounts can ask for releases (POST /v1/quarantine/requests), so
/// a flood must not keep root busy: what is over a limit is refused with a line, never kept for the next run (the path unit
/// would start it at once, for ever). While a run is at something longer it looks for releases again and again, as the next run
/// would: `MOST_RELEASES` at a time. The time limit of heimdall-requests.service covers all of them.
const MOST_REQUESTS: usize = crate::immunity::MAX_WAITING;
const MOST_RELEASES: usize = crate::immunity::MAX_ASKED;
const MOST_TAKEN: usize = 4;
const MOST_ANALYSED: usize = 2;
/// The most of a request root reads: a `why` of the longest kind, every letter escaped, fits.
const MAX_REQUEST: u64 = 16 << 10;
/// How long a run waits when something in the folder cannot be removed (HEI-113): with the rest it fits into the unit's time
/// limit.
const STUCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// How long one release of a run may take (the file goes back as its account, to a file system that may be the account's own), and
/// ClamAV with the files a containment had no time to ask it about.
pub const RELEASE_WAIT: Duration = Duration::from_secs(60);
const SCAN_WAIT: Duration = Duration::from_secs(20 * 60);
/// How often a run looks for releases while something longer goes on.
const LOOK: Duration = Duration::from_secs(2);

/// What a request asks for, with the SHA-256 it names.
enum Ask {
    /// And why, and the account that asked.
    Release(String, String, Option<u64>),
    TakeLimbo(String),
    Analyze(String),
    Sarina(String),
}

/// The folder the requests are in. Its other writer, heimdalld, has less than root's rights: whatever is there instead of a
/// request, root follows no link, waits for no FIFO and goes into no folder.
struct Queue {
    dir: std::fs::File,
    /// What could not be removed, and why not.
    stuck: std::collections::BTreeMap<OsString, Errno>,
}

impl Queue {
    fn open() -> std::io::Result<Queue> {
        Ok(Queue { dir: crate::safefs::open_folder(crate::immunity::REQUEST_DIR)?, stuck: Default::default() })
    }

    /// The folder that was opened, whatever has its name now.
    fn path(&self) -> String {
        format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&self.dir))
    }

    /// What waits, by name; what a writer has not finished (a hidden name) does not.
    fn names(&self) -> Vec<OsString> {
        let mut names: Vec<OsString> = std::fs::read_dir(self.path()).into_iter().flatten().flatten().map(|e| e.file_name()).collect();
        names.retain(|n| !n.as_encoded_bytes().starts_with(b"."));
        names.sort();
        names
    }

    /// Reads one request: a plain file that asks for exactly one thing.
    fn read(&self, name: &OsStr) -> Result<Ask, String> {
        let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        #[expect(clippy::disallowed_methods, reason = "with O_NONBLOCK, in the folder that was opened")]
        let f: std::fs::File = rustix::fs::openat(&self.dir, name, how, Mode::empty())
            .map_err(|e| format!("it cannot be opened: {}", crate::goerr::text(&e.into())))?
            .into();
        if !f.metadata().is_ok_and(|m| m.is_file()) {
            return Err("it is not a plain file".into());
        }
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(f, MAX_REQUEST), &mut b)
            .map_err(|e| format!("it cannot be read: {}", crate::goerr::text(&e)))?;
        let (r, err) = crate::gostruct::unmarshal(&REQUEST, &b);
        if err.is_some() {
            return Err("it is no request Heimdall can read".into());
        }
        let f = |k: &str| crate::gostruct::str_field(&REQUEST, &r, k).to_string();
        let asked: Vec<(&str, String)> = ["take_limbo", "sarina", "analyze", "release_if_proven"]
            .into_iter()
            .map(|k| (k, f(k)))
            .filter(|(_, v)| !v.is_empty())
            .collect();
        let [(what, sha)] = asked.as_slice() else {
            return Err(if asked.is_empty() { "it asks for nothing".into() } else { "it asks for more than one thing".into() });
        };
        if !crate::immunity::sha_ok(sha) {
            return Err(format!("{} is not a SHA-256", crate::gotext::quote(crate::advisor::valid_prefix(sha, 80))));
        }
        let sha = sha.clone();
        let uid = match crate::gostruct::field(&REQUEST, &r, "uid") {
            Some(Val::Ptr(Some(u))) => {
                if let Val::Uint(u) = **u {
                    Some(u)
                } else {
                    None
                }
            }
            _ => None,
        };
        Ok(match *what {
            "take_limbo" => Ask::TakeLimbo(sha),
            "sarina" => Ask::Sarina(sha),
            "analyze" => Ask::Analyze(sha),
            _ => Ask::Release(sha, f("why"), uid),
        })
    }

    /// Takes a name out of the folder, or the path unit would start this again and again; else why not. Only the run that took a
    /// request out may carry it out, so none is run twice.
    fn take_out(&mut self, name: &OsStr) -> Result<(), String> {
        let gone = match rustix::fs::unlinkat(&self.dir, name, AtFlags::empty()) {
            Err(Errno::ISDIR) => rustix::fs::unlinkat(&self.dir, name, AtFlags::REMOVEDIR),
            other => other,
        };
        gone.map_err(|e| {
            if e == Errno::NOENT {
                return "it is gone: another run took it".into();
            }
            self.stuck.insert(name.to_owned(), e);
            format!("it could not be removed ({}), so it would be run again and again", crate::goerr::text(&e.into()))
        })
    }

    /// Waits while the folder holds nothing but what is stuck. The path unit starts the next run as soon as this one ends and
    /// the folder is not empty: without the wait it would run for nothing again and again.
    fn wait_for_a_change(&self) {
        use crate::sources::inotify::{Inotify, Mask};
        let Ok(ino) = Inotify::new() else { return };
        if ino.add(&self.path(), Mask::MOVED_TO | Mask::DELETE | Mask::MOVED_FROM).is_err() {
            return;
        }
        // looked at only now that the folder is watched: a request that came during the run is not missed
        if self.names().iter().any(|n| !self.stuck.contains_key(n)) {
            return;
        }
        let ts = rustix::event::Timespec { tv_sec: STUCK_WAIT.as_secs() as i64, tv_nsec: 0 };
        let _ = rustix::event::poll(&mut [rustix::event::PollFd::new(&ino.fd(), rustix::event::PollFlags::IN)], Some(&ts));
    }
}

fn refuse(name: &OsStr, why: &str) {
    eprintln!("heimdalld immunity: request {} refused: {why}", crate::gotext::quote(&name.to_string_lossy()));
}

/// What came of asking ClamAV about some files, a line each: only an answer is one.
fn tell_clamav(st: &Store, shas: &[String], asked: Result<(), String>) {
    if let Err(e) = asked {
        warn(&format!("ClamAV gave no answer about every file: {e}"));
    }
    for e in shas.iter().filter_map(|sha| sample(st, sha).ok()) {
        let answer = if store::unscanned(&e) {
            "no answer; the next run asks again".into()
        } else if s(&e, "status") == store::REFERENCE {
            format!("it knows it as {}", s(&e, "clamav"))
        } else {
            "it does not know it".into()
        };
        say(&format!("asked ClamAV about {}: {answer}", s(&e, "original")));
    }
}

/// Whether ClamAV has to be asked about a file before it can go back, which takes a while: a run asks about all of them at once.
fn is_unscanned(es: &[Val], sha: &str) -> bool {
    Store::find(es, sha).is_some_and(|n| store::unscanned(&es[n]))
}

fn is_release(name: &OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b"release-")
}

/// One run of the requests.
struct Run<'a> {
    st: &'a Store,
    queue: Queue,
    /// How many releases it has looked at this time.
    released: usize,
    /// ClamAV was asked about all files at once. What it gave no answer about then is asked about by itself from now on.
    scanned: bool,
}

impl Run<'_> {
    /// Takes a request out of the folder; whether it may be carried out.
    fn takes(&mut self, name: &OsStr) -> bool {
        self.queue.take_out(name).map_err(|why| refuse(name, &why)).is_ok()
    }

    /// What can take long, done apart: nobody who asks for a file back waits for it (HEI-113).
    fn beside(&mut self, work: impl FnOnce() -> Result<String, String>) -> Result<String, String> {
        let mut asked = apart::Asked::start(work)?;
        loop {
            if let Some(answer) = asked.answer(Instant::now() + LOOK) {
                return answer;
            }
            self.releases_that_came();
        }
    }

    fn releases_that_came(&mut self) {
        self.released = 0;
        // (read once for all of them, and only when there is one)
        let mut es: Option<Vec<Val>> = None;
        for name in self.queue.names() {
            if self.released == MOST_RELEASES {
                return;
            }
            if !is_release(&name) || self.queue.stuck.contains_key(&name) {
                continue;
            }
            // (anything else is the next run's)
            if let Ok(Ask::Release(sha, why, uid)) = self.queue.read(&name) {
                let waits =
                    !self.scanned && is_unscanned(es.get_or_insert_with(|| self.st.load().ok().flatten().unwrap_or_default()), &sha);
                if !waits && self.takes(&name) {
                    self.release(&name, &sha, &why, uid);
                }
            }
        }
    }

    fn release(&mut self, name: &OsStr, sha: &str, why: &str, uid: Option<u64>) {
        let by = uid.map(|u| format!("; asked by uid {u}")).unwrap_or_default();
        if self.released == MOST_RELEASES {
            return refuse(name, &format!("{MOST_RELEASES} releases at a time at most{by}"));
        }
        self.released += 1;
        if crate::contain::read_marker(crate::contain::MARKER_PATH).is_some() {
            return eprintln!("heimdalld immunity: no release while Sarina is contained: {sha}{by}");
        }
        // (before that nothing comes here that ClamAV gave no answer about)
        let tmp = self.scanned.then(Temp::new);
        let done = match released_within(RELEASE_WAIT, |until| self.st.release_if_proven(sha, &store::Proof::load(), tmp.as_ref(), until)) {
            Ok(done) => done,
            Err(e) => return warn(&format!("not released: {sha} {e}{by}")),
        };
        done.left.iter().for_each(|why| warn(&format!("not released: {sha} {why}{by}")));
        done.back.iter().for_each(|path| say(&format!("released ({}): {path}{by}", done.by)));
        let Some(path) = done.back.first() else { return };
        let why = crate::gotext::fields(why).collect::<Vec<_>>().join(" ");
        let why = if why.len() > 200 { crate::gotext::lossy(&why.as_bytes()[..200]) } else { why };
        notify_owner(&format!("Heimdall released {path} from quarantine: {}. Reason for the request: {why}", done.by));
    }

    fn take_from_limbo(&mut self, sha: &str) {
        let st = self.st;
        let taken = || Ok(gostruct::to_json(&crate::immunity::ENTRY, &st.take_from_limbo(store::LIMBO_HELD_DIR, sha)?).unwrap_or_default());
        match self.beside(taken) {
            Err(e) => warn(&format!("not taken from Limbo: {sha} {e}")),
            Ok(e) => {
                let e = entry(&e);
                println!("taken from Limbo: {} {}", s(&e, "status"), s(&e, "sha256"));
                if store::unscanned(&e) {
                    eprintln!("heimdalld immunity: ClamAV gave no answer about {sha} yet");
                }
                queue_sarina(&e);
            }
        }
    }

    /// Asks ClamAV about the files it has given no answer about, when one of `shas` is such a file: about all there are, as most of
    /// the time goes into its signatures. One it could not look at in an earlier run is asked about again this way.
    fn scan(&mut self, shas: &[String]) {
        let es = self.st.load().ok().flatten().unwrap_or_default();
        if !shas.iter().any(|sha| is_unscanned(&es, sha)) {
            return;
        }
        let open = |e: &Val| store::unscanned(e) && [store::HELD, store::SUSPECT].contains(&s(e, "status").as_str());
        let shas: Vec<String> = es.iter().filter(|e| open(e)).map(|e| s(e, "sha256")).collect();
        let (st, until) = (self.st, Instant::now() + SCAN_WAIT);
        let tmp = Temp::new();
        let answer = apart::Asked::start(|| st.judge(&shas, &tmp).map(|()| String::new())).and_then(|mut asked| loop {
            if let Some(answer) = asked.answer(until.min(Instant::now() + LOOK)) {
                return answer;
            }
            if Instant::now() >= until {
                return Err(format!("no answer within {} minutes", SCAN_WAIT.as_secs() / 60));
            }
            self.releases_that_came();
        });
        tell_clamav(st, &shas, answer.map(drop));
    }

    /// Go's `analyzeHeld`, for a sample `to_analyze` let through.
    fn analyze(&mut self, e: &Val) {
        let (st, sha, original) = (self.st, s(e, "sha256"), s(e, "original"));
        let analysis = || st.analyze(&sha, &store::Limbo::default_limbo()).map(|a| store::analysis_fields(&a).0);
        let status = match self.beside(analysis) {
            Ok(status) => status,
            Err(err) => return eprintln!("heimdalld immunity: analysis of {sha} not recorded: {err}"),
        };
        say(&format!("analyzed {original} in Limbo: {status}"));
        if status == "done" {
            let mut note = format!("Limbo analyzed {original} in a sealed machine. The analysis is with the file in Settings > Security.");
            if sarina_here() {
                note += " Sarina's next review uses it.";
            }
            notify_owner(&note);
        }
    }

    /// Waits while a conversation with Sarina is open (HEI-96, the Rust heimdalld only), as her advisories do
    /// (`advisor::Conversations`: the same marker, the same wait, 10 minutes at most), so a queued analysis does not load the
    /// model someone is talking to. One asked for by hand (`analyze --sarina`) runs at once. No held file's analysis is urgent
    /// (it only adds evidence for the owner), so none skips the wait.
    fn wait_for_conversation(&mut self) {
        use crate::advisor::{Conversations, Waited, CONVERSATION_DIR, CONVERSATION_LONGEST, CONVERSATION_ROOT};
        let Ok(conv) = Conversations::new(CONVERSATION_ROOT, CONVERSATION_DIR, CONVERSATION_LONGEST) else { return };
        if !conv.is_open() {
            return;
        }
        println!("Sarina's analysis waits: a conversation with Sarina is open (10 minutes at most)");
        let since = Instant::now();
        // (nothing calls `stop`: a signal ends the whole run)
        let waited = self.beside(|| Ok(if conv.wait() == Waited::Longest { "open" } else { "over" }.into()));
        let after = since.elapsed().as_secs();
        if waited.as_deref() == Ok("open") {
            println!("the conversation is still open after {after}s; asking Sarina now");
        } else {
            println!("asking Sarina now, after {after}s (the conversation ended)");
        }
    }
}

/// Go's `runRequests` (heimdall-requests.service, root). In the Rust heimdalld only (HEI-97) every request is carried out or
/// refused with a line that says why, within the limits above; Go drops the others without a word, and goes by their names.
/// Here the releases come first, also those that arrive during the run (HEI-113): somebody waits for their file.
fn run_requests(st: &Store) -> Option<i32> {
    let queue = match Queue::open() {
        Ok(q) => q,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(0),
        Err(e) => return fail(&format!("{} cannot be opened: {}", crate::immunity::REQUEST_DIR, crate::goerr::text(&e))),
    };
    let mut names = queue.names();
    names.sort_by_key(|n| !is_release(n)); // of more than one run takes, not the releases are refused
    let over = names.split_off(names.len().min(MOST_REQUESTS));
    let mut run = Run { st, queue, released: 0, scanned: false };
    // each stays in the folder until its turn: a run that is stopped (a shutdown, systemctl stop) ends at once and could print
    // nothing about what still waits
    let (mut releases, mut from_limbo, mut analyses, mut for_sarina) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for name in names {
        match run.queue.read(&name) {
            Err(why) => {
                if run.takes(&name) {
                    refuse(&name, &why);
                }
            }
            Ok(Ask::Release(sha, why, uid)) => releases.push((name, sha, why, uid)),
            Ok(Ask::TakeLimbo(sha)) => from_limbo.push((name, sha)),
            Ok(Ask::Analyze(sha)) => analyses.push((name, sha)),
            Ok(Ask::Sarina(sha)) => for_sarina.push((name, sha)),
        }
    }
    let es = st.load().ok().flatten().unwrap_or_default();
    let (after_the_scan, at_once): (Vec<_>, Vec<_>) = releases.into_iter().partition(|(_, sha, ..)| is_unscanned(&es, sha));
    let release = |run: &mut Run, releases: Vec<(OsString, String, String, Option<u64>)>| {
        for (name, sha, why, uid) in releases {
            if run.takes(&name) {
                run.release(&name, &sha, &why, uid);
            }
        }
    };
    release(&mut run, at_once);
    let mut taken = 0;
    for (name, sha) in from_limbo {
        if !run.takes(&name) {
            continue;
        }
        if taken == MOST_TAKEN {
            refuse(&name, &format!("one run takes {MOST_TAKEN} files from Limbo at most"));
            continue;
        }
        taken += 1;
        run.take_from_limbo(&sha);
    }
    run.scan(&analyses.iter().map(|(_, sha)| sha).chain(after_the_scan.iter().map(|(_, sha, ..)| sha)).cloned().collect::<Vec<_>>());
    (run.scanned, run.released) = (true, 0);
    release(&mut run, after_the_scan);
    let mut analyzed: Vec<String> = Vec::new();
    for (name, sha) in analyses {
        if !run.takes(&name) {
            continue;
        }
        match to_analyze(st, &sha) {
            Err(why) => refuse(&name, &why),
            Ok(_) if analyzed.contains(&sha) => refuse(&name, &format!("this run has sent {sha} to Limbo already")),
            Ok(_) if analyzed.len() == MOST_ANALYSED => refuse(
                &name,
                &format!(
                    "one run takes {MOST_ANALYSED} files apart in Limbo at most; sudo heimdalld immunity analyze {sha} does it by hand"
                ),
            ),
            Ok(e) => {
                run.analyze(&e);
                analyzed.push(sha);
            }
        }
    }
    // Sarina's after the others, as she may take half an hour. The one she is asked about goes from the folder just before that,
    // so she is not asked twice.
    let (mut waited, mut tried) = (false, false);
    for (name, sha) in for_sarina {
        // looked at now: the one before may have been for the same file
        let fits = || match may_ask_about(st, &sha) {
            Ok(()) if tried => {
                Err(format!("one run tries one analysis by Sarina; sudo heimdalld immunity analyze --sarina {sha} asks by hand"))
            }
            other => other,
        };
        let mut answer = fits();
        if answer.is_ok() && !waited {
            waited = true;
            run.wait_for_conversation();
            // the owner may have asked by hand meanwhile, or contained her
            answer = fits();
        }
        if let Err(why) = run.queue.take_out(&name).and(answer) {
            refuse(&name, &why);
            continue;
        }
        tried = true;
        println!("request {}: Sarina is asked about {sha}", crate::gotext::quote(&name.to_string_lossy()));
        match run.beside(|| sarinas_answer(st, &sha, "auto")) {
            Ok(said) => drop(tell(&said)),
            Err(e) => eprintln!("heimdalld immunity: {e}"),
        }
    }
    // one line for all of them: a line each would hand the flood on to the journal
    let over = over.iter().filter(|name| run.queue.take_out(name).is_ok() || run.queue.stuck.contains_key(*name)).count();
    if over > 0 {
        eprintln!("heimdalld immunity: {over} more requests refused: one run takes {MOST_REQUESTS} at most");
    }
    let queue = run.queue;
    if let Some((name, &e)) = queue.stuck.iter().next() {
        eprintln!(
            "heimdalld immunity: {} in {} could not be removed, do it by hand: {} ({}) first; this run waits until the folder changes, {} minutes at most",
            queue.stuck.len(),
            crate::immunity::REQUEST_DIR,
            crate::gotext::quote(&name.to_string_lossy()),
            crate::goerr::text(&e.into()),
            STUCK_WAIT.as_secs() / 60
        );
        queue.wait_for_a_change();
    }
    Some(0)
}

/// Go's `newUnknown`: held (or kept from Limbo), unknown to ClamAV, not yet looked at by Sarina; else why not.
fn new_unknown(e: &Val) -> Result<(), String> {
    let (sha, status, clamav) = (s(e, "sha256"), s(e, "status"), s(e, "clamav"));
    if !clamav.is_empty() {
        return Err(format!("ClamAV knows {sha} ({clamav})"));
    }
    if status != store::HELD && status != store::SUSPECT {
        return Err(format!("{sha} is {status}, not held"));
    }
    match store::get(&crate::immunity::ENTRY, e, "sarina_analysis") {
        Val::Ptr(None) => Ok(()),
        Val::Ptr(Some(a)) if sarina::fields(a).0 != "done" => {
            Err(format!("Sarina's analysis of {sha} already failed once. To try again: sudo heimdalld immunity analyze --sarina {sha}"))
        }
        _ => Err(format!("Sarina has already analyzed {sha}")),
    }
}

/// Go's `queueSarina`: a request for Sarina's analysis of a new held file, with sarina_analysis "auto" only.
fn queue_sarina(e: &Val) {
    if new_unknown(e).is_ok() && heimdall_config().sarina_analysis_mode() == "auto" {
        queue("sarina", &s(e, "sha256"));
    }
}

/// Leaves a request for heimdall-requests.service, `analyze` or `sarina` (Go: QueueAnalysis, QueueSarina).
pub fn queue(what: &str, sha: &str) {
    if let Err(e) = crate::immunity::queue(crate::immunity::REQUEST_DIR, what, what, sha) {
        eprintln!("heimdalld immunity: no request ({what}) could be left for {sha}: {e}");
    }
}

/// Go's `sarinaHeld`: whether a queued request may ask Sarina about a file now (the switch, the file, then what `ask_sarina`
/// looks at first, and that no other analysis runs); else why not, with the file.
fn may_ask_about(st: &Store, sha: &str) -> Result<(), String> {
    let cfg = heimdall_config();
    if cfg.sarina_analysis_mode() != "auto" {
        return Err(format!("Sarina is not asked by herself (sarina_analysis is not \"auto\"): {sha}"));
    }
    new_unknown(&sample(st, sha)?)?;
    can_ask(&cfg).map_err(|why| format!("{why}: {sha}"))?;
    sarina::free(st).map_err(|why| format!("{why}: {sha}"))
}

/// Whether Sarina can be asked at all: the switch, her presence and containment; else why not.
fn can_ask(cfg: &crate::config::Config) -> Result<(), &'static str> {
    if cfg.sarina_analysis_mode() == "off" {
        return Err("Heimdall isn't allowed to ask Sarina: sarina_analysis is off in /etc/heimdall/config.json (with \"ask\", you can ask her yourself)");
    }
    if cfg.sarina_url.is_empty() || !sarina_installed(cfg) {
        return Err("Sarina isn't set up for Heimdall (sarina_url in /etc/heimdall/config.json)");
    }
    if crate::contain::read_marker(crate::contain::MARKER_PATH).is_some() {
        return Err("Sarina is contained, so she can't be asked until you release her");
    }
    Ok(())
}

/// Go's `askSarina`: whether she can be asked first; then lend, ask (reverse_engineer only), keep and show what she said.
fn ask_sarina(st: &Store, sha: &str, trigger: &str) -> i32 {
    match sarinas_answer(st, sha, trigger) {
        Ok(said) => tell(&said),
        Err(e) => {
            eprintln!("heimdalld immunity: {e}");
            1
        }
    }
}

/// What became of it, a line; then what is to be printed, labelled as hers.
fn sarinas_answer(st: &Store, sha: &str, trigger: &str) -> Result<String, String> {
    let cfg = heimdall_config();
    can_ask(&cfg)?;
    let token =
        if cfg.sarina_token.is_empty() { std::env::var("HEIMDALL_SARINA_TOKEN").unwrap_or_default() } else { cfg.sarina_token.clone() };
    let mut client = crate::advisor::Sarina::new(&cfg.sarina_url, &token, &cfg.sarina_cwd)?;
    client.timeout = sarina::DEFAULT_WAIT;
    let rules = rules::drafts_file();
    let job = sarina::Job {
        share: sarina::DEFAULT_SHARE.to_string(),
        analyst: &client,
        trigger: trigger.to_string(),
        rules: Some(&rules),
        wait: std::time::Duration::ZERO,
        library: sarina::DEFAULT_LIBRARY.to_string(),
    };
    let (status, error, output, draft) = sarina::fields(&sarina::analyse_with_sarina(st, sha, &job)?);
    let mut said = format!("{status}\nSarina's analysis: {status}\n");
    if !error.is_empty() {
        said += &format!("{error}\n");
    }
    if !output.is_empty() {
        said += "--- what Sarina says (her reading of an untrusted file: evidence, not a verdict) ---\n";
        said += &format!("{}\n---\n", output.trim_end_matches('\n'));
    }
    if !draft.is_empty() {
        said +=
            &format!("her YARA rule is draft {draft}: sudo heimdalld immunity rule test {draft} (nothing uses it until you approve it)\n");
    }
    Ok(said)
}

/// Prints `sarinas_answer`, tells the owner, and gives the exit code.
fn tell(said: &str) -> i32 {
    let (status, text) = said.split_once('\n').unwrap_or((said, ""));
    print!("{text}");
    if status != "done" {
        return 1;
    }
    notify_owner("Sarina finished analyzing a file in quarantine. Her analysis is with the file in Settings > Security. She read an untrusted file, so take it as evidence, not a verdict.");
    0
}

/// `heimdalld immunity rule ...` (Go: cmd/heimdalld/rules.go).
fn rule(args: &[String], st: &Store) -> Option<i32> {
    rules::main(args, st)
}

mod rules;

/// `heimdalld scan-files [--state FILE] [--exclude PATTERN]... [--max-mb N] PATH...`
pub fn scan_files(args: &[String]) -> Option<i32> {
    let mut fs = FlagSet::new("scan-files");
    fs.string("state", "", "remember scanned files here, so unchanged ones are skipped next time");
    fs.int("max-mb", 200, "skip files larger than this many MB (0 = no limit)");
    fs.list("exclude", "a folder, file, or glob that's never scanned (repeatable)");
    if fs.parse(args).is_err() {
        return Some(2);
    }
    if fs.narg() == 0 {
        eprintln!("heimdalld scan-files: give at least one file or folder");
        return Some(2);
    }
    let c = scan::ClamAv::new();
    if !c.available() {
        eprintln!("heimdalld scan-files: ClamAV isn't installed (pacman -S clamav), so nothing was scanned");
        return Some(2);
    }
    let start = std::time::Instant::now();
    let mut state = scan::State::load(&fs.get_str("state"));
    state.use_signatures(&format!("{}{}", scan::file_stamp(store::DEFAULT_SIGNATURES), scan::rules_stamp("/var/lib/clamav")));
    let ex = scan::Excluder { patterns: fs.get_list("exclude") };
    let (files, partly_before) = scan::collect(fs.args(), &ex, fs.get_int("max-mb").wrapping_shl(20), &state);
    let (mut found, mut failed, mut partly) = (0, 0, 0);
    let mut out = std::io::stdout().lock();
    use std::io::Write;
    for r in partly_before.into_iter().chain(scan::run(&c, &files, &mut state)) {
        if r.at_limit() {
            // too large (or too deep) for ClamAV is no malware: never an INFECTED line (HEI-117)
            partly += 1;
            let _ = out.flush();
            let mut line = b"could not scan ".to_vec();
            line.extend_from_slice(&r.path);
            line.extend_from_slice(format!(" in full: ClamAV stopped at a limit ({})\n", r.signature).as_bytes());
            let _ = std::io::stderr().write_all(&line);
        } else if r.infected {
            found += 1;
            let mut line = b"INFECTED ".to_vec();
            line.extend_from_slice(&r.path);
            line.extend_from_slice(format!(": {}\n", r.signature).as_bytes());
            let _ = out.write_all(&line);
        } else if !r.error.is_empty() {
            if r.error == scan::EXCLUDED {
                partly += 1;
            } else {
                failed += 1;
            }
            let _ = out.flush();
            let mut line = b"could not scan ".to_vec();
            line.extend_from_slice(&r.path);
            line.extend_from_slice(format!(": {}\n", r.error).as_bytes());
            let _ = std::io::stderr().write_all(&line);
        }
    }
    let _ = state.save();
    // Go: time.Since(start).Round(time.Millisecond).String()
    let ms = (start.elapsed().as_nanos() as i64 + 500_000) / 1_000_000 * 1_000_000;
    let _ =
        write!(out, "scanned {} files in {}: {found} infected, {failed} could not be scanned", files.len(), crate::gotext::duration(ms));
    let _ = if partly > 0 { writeln!(out, ", {partly} not scanned in full") } else { writeln!(out) };
    // a limit or an exclusion is no failure: 2 is read as "the scan did not run" (Settings, Labyrinth's scan log)
    Some(if found > 0 {
        1
    } else if failed > 0 {
        2
    } else {
        0
    })
}
