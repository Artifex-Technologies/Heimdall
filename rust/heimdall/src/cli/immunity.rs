//! `heimdalld immunity ...` and `heimdalld scan-files` (Go: cmd/heimdalld/immunity.go, rules.go, main.go's cmdScanFiles;
//! internal/immunity, internal/scan): the same arguments, output, files, calls to ClamAV and the desktop, and exit codes.

mod elf;
mod gomatch;
pub mod sarina;
pub mod scan;
pub mod store;

use crate::cli::goflag::FlagSet;
use crate::gostruct::Val;
use store::{s, Store};

/// Go's `notifyOwner`: a critical desktop notification to every signed-in user (not in tests: HEIMDALL_IMMUNITY_DIR).
fn notify_owner(text: &str) {
    if std::env::var("HEIMDALL_IMMUNITY_DIR").map(|v| v.is_empty()).unwrap_or(true) {
        notify(text);
    }
}

/// Go's `contain.Real.Notify`: through each signed-in user's session bus, as that user.
pub fn notify(summary: &str) {
    let Ok(out) =
        std::process::Command::new("loginctl").args(["list-sessions", "--no-legend"]).stderr(std::process::Stdio::null()).output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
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
        let _ = std::process::Command::new("setpriv")
            .args([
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
            .status();
    }
}

/// Go's `sarinaHere`.
fn sarina_here() -> bool {
    sarina_installed(&heimdall_config())
}

/// Go's `heimdallConfig`: /etc/heimdall/config.json (the defaults when it cannot be read).
fn heimdall_config() -> crate::config::Config {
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

const USAGE: &str = "heimdalld immunity: malware Heimdall has learned that ClamAV (the reference) does not know (see docs/IMMUNITY.md)
  heimdalld immunity hold --reason WHY FILE     quarantine it: ClamAV is asked at once; you are told and decide (root)
  heimdalld immunity take-limbo SHA256          keep a copy of a file Limbo held at a guest's exchange (root; never run)
  heimdalld immunity release SHA256             it is good: put it back exactly as it was (root; Settings asks for the password)
  heimdalld immunity release-if-proven SHA256   put it back only if Heimdall can prove it was there before (root)
  heimdalld immunity add --reason WHY FILE      it is malware: hold it and learn it when ClamAV does not know it (root)
  heimdalld immunity suspect --reason WHY FILE  only keep it, for later (root); containments do this with their evidence
  heimdalld immunity confirm SHA256             a held file or suspect is malware: learn it (root)
  heimdalld immunity analyze SHA256             take a kept sample apart in Limbo's sealed machine now (root; holds queue it)
  heimdalld immunity analyze --sarina SHA256    ask Sarina for a static analysis (root; sarina_analysis \"ask\" or \"auto\")
  heimdalld immunity inventory                  look at the programs outside the packages again (root; daily by itself)
  heimdalld immunity list [--json]              held, immune (learned), reference (ClamAV's), released, suspect (root)
  heimdalld immunity forget SHA256              a mistake: remove the sample and its fingerprint (root)
  heimdalld immunity check FILE                 is this file one Heimdall has learned? (any user; exit 1 when it is)
";

fn fail(e: &str) -> Option<i32> {
    eprintln!("heimdalld immunity: {e}");
    Some(1)
}

fn print_confirmed(e: &Val) -> Option<i32> {
    match s(e, "status").as_str() {
        store::REFERENCE => println!("ClamAV already knows it ({}): nothing new to learn; the sample is kept", s(e, "clamav")),
        store::IMMUNE => {
            reload_clamd();
            println!("learned: every scan now reports a copy of it as {}", store::sig_name(e));
        }
        _ => {}
    }
    Some(0)
}

fn notify_held(e: &Val) {
    let mut what = format!("Heimdall moved {} to quarantine", s(e, "original"));
    if s(e, "status") == store::REFERENCE {
        what += &format!(": ClamAV knows it as {} (malware).", s(e, "clamav"));
    } else {
        what += &format!(" ({}). ClamAV does not know it; you decide (Settings > Security).", s(e, "reason"));
        if sarina_here() {
            what += " Sarina can look at it with you.";
            if heimdall_config().sarina_analysis_mode() == "ask" {
                let sha = s(e, "sha256");
                what += &format!(" For her static analysis: sudo heimdalld immunity analyze --sarina {}", &sha[..sha.len().min(12)]);
            }
        }
    }
    notify_owner(&what);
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
            eprintln!("heimdalld immunity: this needs root (sudo): the samples are kept where only root can read them");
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
            if !fs.get_bool("force") {
                if let Some(pkg) = store::owned_by_package(&path) {
                    return fail(&format!(
                        "{path} belongs to the package {pkg}: a fingerprint of it would flag every copy of that package (--force if it really is malware)"
                    ));
                }
            }
            let r = if sub == "suspect" { st.keep_as(&path, &path, &reason, "owner") } else { st.hold(&path, &path, &reason, "owner") };
            let e = match r {
                Ok(e) => e,
                Err(e) => return fail(&e),
            };
            if s(&e, "status") != store::HELD || sub == "suspect" {
                println!("{} {} ({}, {})", s(&e, "status"), s(&e, "sha256"), s(&e, "kind"), s(&e, "original"));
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
            let e = match st.hold(&p, &p, &fs.get_str("reason"), "owner") {
                Ok(e) => e,
                Err(e) => return fail(&e),
            };
            println!("{} {} {}", s(&e, "status"), s(&e, "sha256"), s(&e, "original"));
            notify_held(&e);
            if s(&e, "status") == store::HELD {
                let _ = store::queue_analysis(crate::immunity::REQUEST_DIR, &s(&e, "sha256"));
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
                    println!("{} {} {}{extra}", s(&e, "status"), s(&e, "sha256"), s(&e, "original"));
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
            match st.release(&sha, "owner") {
                Ok(e) => {
                    println!("released: {}", s(&e, "original"));
                    Some(0)
                }
                Err(e) => fail(&e),
            }
        }
        "release-if-proven" => {
            let Some(sha) = one("release-if-proven SHA256") else { return Some(2) };
            if !need_root() {
                return Some(2);
            }
            match st.release_if_proven(&sha, &store::Proof::load()) {
                Ok(e) => {
                    println!("released ({}): {}", s(&e, "released_by"), s(&e, "original"));
                    Some(0)
                }
                Err(e) => fail(&e),
            }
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
            println!("forgotten: the sample and its fingerprint are gone");
            Some(0)
        }
        "list" => {
            if !need_root() {
                return Some(2);
            }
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
                let c = s(e, "clamav");
                let extra = if c.is_empty() { String::new() } else { format!(" (ClamAV: {c})") };
                let sha = s(e, "sha256");
                out += &format!(
                    "{} {}  {} {:>8} B  {}  {}: {}{extra}\n",
                    pad(&s(e, "status"), 9),
                    &sha[..sha.len().min(16)],
                    pad(&s(e, "kind"), 8),
                    store::i(e, "size"),
                    store::t(e, "added").local().format("2006-01-02"),
                    s(e, "original"),
                    s(e, "reason")
                );
            }
            print!("{out}");
            Some(0)
        }
        "check" => {
            let Some(path) = one("check FILE") else { return Some(2) };
            let mut f = match std::fs::File::open(&path) {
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
            let b = std::fs::read(&st.signatures).unwrap_or_default();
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
    ],
);

/// The held sample a request names, or why there is none (the store cannot be read, no such sample).
fn sample(st: &Store, sha: &str) -> Result<Val, String> {
    let es = st.load().map_err(|e| format!("the store cannot be read: {e}"))?;
    es.unwrap_or_default().into_iter().rev().find(|e| s(e, "sha256") == sha).ok_or_else(|| format!("no sample {sha}"))
}

/// The first half of Go's `analyzeHeld`: only a held sample without a finished analysis is taken apart; else why not.
fn to_analyze(st: &Store, sha: &str) -> Result<Val, String> {
    let e = sample(st, sha)?;
    let status = s(&e, "status");
    if status != store::HELD {
        return Err(format!("{sha} is {status}, not held"));
    }
    match store::get(&crate::immunity::ENTRY, &e, "analysis") {
        Val::Ptr(Some(a)) if store::analysis_fields(a).0 == "done" => Err(format!("{sha} has its analysis already")),
        _ => Ok(e),
    }
}

/// Go's `analyzeHeld`, for a sample `to_analyze` let through.
fn analyze_held(st: &Store, e: &Val) {
    let (sha, original) = (s(e, "sha256"), s(e, "original"));
    let a = match st.analyze(&sha, &store::Limbo::default_limbo()) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("heimdalld immunity: analysis of {sha} not recorded: {err}");
            return;
        }
    };
    let status = store::analysis_fields(&a).0;
    println!("analysed {original} in Limbo: {status}");
    if status == "done" {
        let mut note =
            format!("Limbo took {original} apart in a sealed machine; the analysis is with the held file (Settings > Security).");
        if sarina_here() {
            note += " Sarina's next review uses it.";
        }
        notify_owner(&note);
    }
}

/// What one run takes on (HEI-97), and one analysis by Sarina. Anyone may leave a request, so a flood must not keep root busy:
/// what is over a limit is refused with a line, never kept for the next run (the path unit would start it at once, for ever).
/// The time limit of heimdall-requests.service covers all of them.
const MOST_REQUESTS: usize = 100;
const MOST_RELEASES: usize = 20;
const MOST_TAKEN: usize = 4;
const MOST_ANALYSED: usize = 2;

/// What a request asks for, with the SHA-256 it names (or its first 8+ characters).
enum Ask {
    /// And why.
    Release(String, String),
    TakeLimbo(String),
    Analyze(String),
    Sarina(String),
}

/// Reads one request: a plain file (never through a link, 4 KiB at most) that asks for exactly one thing.
fn read_request(p: &std::ffi::OsStr) -> Result<Ask, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|e| format!("it cannot be opened: {}", crate::goerr::text(&e)))?;
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err("it is not a plain file".into());
    }
    let mut b = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(&f, 4096), &mut b)
        .map_err(|e| format!("it cannot be read: {}", crate::goerr::text(&e)))?;
    let (r, err) = crate::gostruct::unmarshal(&REQUEST, &b);
    if err.is_some() {
        return Err("it is no request Heimdall can read".into());
    }
    let f = |k: &str| crate::gostruct::str_field(&REQUEST, &r, k).to_string();
    let asked: Vec<(&str, String)> =
        ["take_limbo", "sarina", "analyze", "release_if_proven"].into_iter().map(|k| (k, f(k))).filter(|(_, v)| !v.is_empty()).collect();
    let [(what, sha)] = asked.as_slice() else {
        return Err(if asked.is_empty() { "it asks for nothing".into() } else { "it asks for more than one thing".into() });
    };
    // whoever wrote it chose the text, and it is printed below: only a fingerprint goes further
    if !(8..=64).contains(&sha.len()) || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{} is not a SHA-256", crate::gotext::quote(crate::advisor::valid_prefix(sha, 80))));
    }
    let sha = sha.clone();
    Ok(match *what {
        "take_limbo" => Ask::TakeLimbo(sha),
        "sarina" => Ask::Sarina(sha),
        "analyze" => Ask::Analyze(sha),
        _ => Ask::Release(sha, f("why")),
    })
}

/// The order the requests (the account that left each, its file's name) are run in: the first of every account (by name),
/// then the second of every account, and so on, so one account that leaves hundreds does not push another's out of the run.
/// In a round root and the system's accounts come first (the lower ids).
fn in_turn(mut all: Vec<(u32, std::ffi::OsString)>) -> Vec<std::ffi::OsString> {
    all.sort();
    let (mut round, mut last) = (0usize, None);
    let mut turns: Vec<(usize, u32, std::ffi::OsString)> = Vec::with_capacity(all.len());
    for (uid, name) in all {
        round = if last == Some(uid) { round + 1 } else { 0 };
        last = Some(uid);
        turns.push((round, uid, name));
    }
    turns.sort();
    turns.into_iter().map(|(_, _, name)| name).collect()
}

/// Takes a request out of the folder, whatever it is, or the path unit would start this again and again. Only the run that
/// took it out may carry it out, so none is run twice; else why not.
fn take_out(p: &std::path::Path) -> Result<(), String> {
    if std::fs::remove_file(p).is_ok() || std::fs::remove_dir(p).is_ok() || std::fs::remove_dir_all(p).is_ok() {
        return Ok(());
    }
    Err(match std::fs::symlink_metadata(p) {
        Ok(_) => "it could not be removed, so it would be run again and again".into(),
        Err(_) => "it is gone: another run took it, or whoever left it took it back".into(),
    })
}

/// Go's `runRequests` (heimdall-requests.service, root). In the Rust heimdalld only (HEI-97) every request is carried out or
/// refused with a line that says why, within the limits above; Go drops the others without a word.
fn run_requests(st: &Store) -> Option<i32> {
    let dir = std::path::Path::new(crate::immunity::REQUEST_DIR);
    let refuse = |name: &std::ffi::OsStr, why: &str| {
        eprintln!("heimdalld immunity: request {} refused: {why}", crate::gotext::quote(&name.to_string_lossy()));
    };
    let Ok(rd) = std::fs::read_dir(dir) else { return Some(0) };
    let left_by = |e: &std::fs::DirEntry| e.metadata().map_or(u32::MAX, |m| std::os::unix::fs::MetadataExt::uid(&m));
    let mut names = in_turn(rd.flatten().map(|e| (left_by(&e), e.file_name())).collect());
    let over = names.split_off(names.len().min(MOST_REQUESTS));
    if !over.is_empty() {
        // one line for all of them: a line each would hand the flood on to the journal
        let still_there = |p: std::path::PathBuf| take_out(&p).is_err() && std::fs::symlink_metadata(p).is_ok();
        let left = over.iter().filter(|n| still_there(dir.join(n))).count();
        eprintln!("heimdalld immunity: {} more requests refused: one run takes {MOST_REQUESTS} at most", over.len());
        if left > 0 {
            eprintln!("heimdalld immunity: {left} of them could not be removed");
        }
    }
    let contained = crate::contain::read_marker(crate::contain::MARKER_PATH).is_some();
    let proof = store::Proof::load();
    let (mut done, mut taken) = (0, 0);
    let mut analyzed: Vec<String> = Vec::new();
    let mut for_sarina: Vec<(std::ffi::OsString, String)> = Vec::new();
    for name in names {
        let p = dir.join(&name);
        let ask = read_request(p.as_os_str());
        // one for Sarina stays in the folder until her turn, below
        if !matches!(ask, Ok(Ask::Sarina(_))) {
            if let Err(why) = take_out(&p) {
                refuse(&name, &why);
                continue;
            }
        }
        match ask {
            Err(why) => refuse(&name, &why),
            Ok(Ask::TakeLimbo(_)) if taken == MOST_TAKEN => {
                refuse(&name, &format!("one run takes {MOST_TAKEN} files from Limbo at most"));
            }
            Ok(Ask::TakeLimbo(sha)) => {
                taken += 1;
                match st.take_from_limbo(store::LIMBO_HELD_DIR, &sha) {
                    Err(e) => eprintln!("heimdalld immunity: not taken from Limbo: {sha} {e}"),
                    Ok(e) => {
                        println!("taken from Limbo: {} {}", s(&e, "status"), s(&e, "sha256"));
                        queue_sarina(&e);
                    }
                }
            }
            Ok(Ask::Sarina(sha)) => for_sarina.push((name, sha)),
            Ok(Ask::Analyze(sha)) => match to_analyze(st, &sha) {
                Err(why) => refuse(&name, &why),
                Ok(_) if analyzed.contains(&sha) => refuse(&name, &format!("this run has sent {sha} to Limbo already")),
                Ok(_) if analyzed.len() == MOST_ANALYSED => refuse(
                    &name,
                    &format!(
                        "one run takes {MOST_ANALYSED} files apart in Limbo at most; sudo heimdalld immunity analyze {sha} does it by hand"
                    ),
                ),
                Ok(e) => {
                    analyze_held(st, &e);
                    analyzed.push(sha);
                }
            },
            Ok(Ask::Release(..)) if done == MOST_RELEASES => {
                refuse(&name, &format!("one run looks at {MOST_RELEASES} releases at most"));
            }
            Ok(Ask::Release(sha, why)) => {
                done += 1;
                if contained {
                    eprintln!("heimdalld immunity: no release while Sarina is contained: {sha}");
                    continue;
                }
                let e = match st.release_if_proven(&sha, &proof) {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("heimdalld immunity: not released: {sha} {e}");
                        continue;
                    }
                };
                let why = crate::gotext::fields(&why).collect::<Vec<_>>().join(" ");
                let why = if why.len() > 200 { crate::gotext::lossy(&why.as_bytes()[..200]) } else { why };
                println!("released ({}): {}", s(&e, "released_by"), s(&e, "original"));
                notify_owner(&format!(
                    "Heimdall released {} from quarantine: {}. Asked because: {why}",
                    s(&e, "original"),
                    s(&e, "released_by")
                ));
            }
        }
    }
    // Sarina's after the others, as she may take half an hour. A run that is stopped (a shutdown, systemctl stop) ends at once
    // and could print nothing about what still waits, so each stays in the folder for the next run until it is answered; the
    // one she is asked about goes just before that, so she is not asked twice.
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
            wait_for_conversation();
            // the owner may have asked by hand meanwhile, or contained her
            answer = fits();
        }
        if let Err(why) = take_out(&dir.join(&name)).and(answer) {
            refuse(&name, &why);
            continue;
        }
        tried = true;
        println!("request {}: Sarina is asked about {sha}", crate::gotext::quote(&name.to_string_lossy()));
        ask_sarina(st, &sha, "auto");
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
        Val::Ptr(Some(a)) if sarina::fields(a).0 != "done" => Err(format!(
            "Sarina's analysis of {sha} was tried already and failed; sudo heimdalld immunity analyze --sarina {sha} tries again"
        )),
        _ => Err(format!("Sarina has looked at {sha} already")),
    }
}

/// Go's `queueSarina`: a request for Sarina's analysis of a new held file, with sarina_analysis "auto" only.
fn queue_sarina(e: &Val) {
    if new_unknown(e).is_ok() && heimdall_config().sarina_analysis_mode() == "auto" {
        let _ = sarina::queue_sarina(crate::immunity::REQUEST_DIR, &s(e, "sha256"));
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

/// Waits while a conversation with Sarina is open (HEI-96, the Rust heimdalld only), as her advisories do
/// (`advisor::Conversations`: the same marker, the same wait, 10 minutes at most), so a queued analysis does not load the
/// model someone is talking to. One asked for by hand (`analyze --sarina`) runs at once. No held file's analysis is urgent (it
/// only adds evidence for the owner), so none skips the wait.
fn wait_for_conversation() {
    use crate::advisor::{Conversations, Waited, CONVERSATION_DIR, CONVERSATION_LONGEST, CONVERSATION_ROOT};
    let Ok(conv) = Conversations::new(CONVERSATION_ROOT, CONVERSATION_DIR, CONVERSATION_LONGEST) else { return };
    if !conv.is_open() {
        return;
    }
    println!("Sarina's analysis waits: a conversation with Sarina is open (10 minutes at most)");
    let since = std::time::Instant::now();
    let waited = conv.wait();
    let after = since.elapsed().as_secs();
    match waited {
        Waited::Longest => println!("the conversation is still open after {after}s; asking Sarina now"),
        // (nothing here calls `stop`: a signal ends the whole run)
        Waited::Over | Waited::Stopped => println!("asking Sarina now, after {after}s (the conversation ended)"),
    }
}

/// Whether Sarina can be asked at all: the switch, her presence and containment; else why not.
fn can_ask(cfg: &crate::config::Config) -> Result<(), &'static str> {
    if cfg.sarina_analysis_mode() == "off" {
        return Err("Heimdall may not ask Sarina: sarina_analysis is off in /etc/heimdall/config.json (\"ask\" lets you ask her)");
    }
    if cfg.sarina_url.is_empty() || !sarina_installed(cfg) {
        return Err("Sarina is not set up for Heimdall (sarina_url in /etc/heimdall/config.json)");
    }
    if crate::contain::read_marker(crate::contain::MARKER_PATH).is_some() {
        return Err("Sarina is contained: she is not asked until the containment is lifted");
    }
    Ok(())
}

/// Go's `askSarina`: whether she can be asked first; then lend, ask (reverse_engineer only), keep and show what she said,
/// labelled as hers.
fn ask_sarina(st: &Store, sha: &str, trigger: &str) -> i32 {
    let fail = |e: &str| {
        eprintln!("heimdalld immunity: {e}");
        1
    };
    let cfg = heimdall_config();
    if let Err(e) = can_ask(&cfg) {
        return fail(e);
    }
    let token =
        if cfg.sarina_token.is_empty() { std::env::var("HEIMDALL_SARINA_TOKEN").unwrap_or_default() } else { cfg.sarina_token.clone() };
    let mut client = match crate::advisor::Sarina::new(&cfg.sarina_url, &token, &cfg.sarina_cwd) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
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
    let a = match sarina::analyse_with_sarina(st, sha, &job) {
        Ok(a) => a,
        Err(e) => return fail(&e),
    };
    let (status, error, output, draft) = sarina::fields(&a);
    println!("Sarina's analysis: {status}");
    if !error.is_empty() {
        println!("{error}");
    }
    if !output.is_empty() {
        println!("--- what Sarina says (her reading of an untrusted file: evidence, not a verdict) ---");
        println!("{}", output.trim_end_matches('\n'));
        println!("---");
    }
    if !draft.is_empty() {
        println!("her YARA rule is draft {draft}: sudo heimdalld immunity rule test {draft} (nothing uses it until you approve it)");
    }
    if status != "done" {
        return 1;
    }
    notify_owner("Sarina's analysis of a held file is with it (Settings > Security). It is her reading of an untrusted file: evidence, not a verdict.");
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
    fs.string("state", "", "remember scanned files here (skips unchanged ones next time)");
    fs.int("max-mb", 200, "skip files larger than this many MB (0 = no limit)");
    fs.list("exclude", "a folder, file or glob that is never scanned (repeatable)");
    if fs.parse(args).is_err() {
        return Some(2);
    }
    if fs.narg() == 0 {
        eprintln!("heimdalld scan-files: give at least one file or folder");
        return Some(2);
    }
    let c = scan::ClamAv::new();
    if !c.available() {
        eprintln!("heimdalld scan-files: ClamAV is not installed (pacman -S clamav); nothing was scanned");
        return Some(2);
    }
    let start = std::time::Instant::now();
    let mut state = scan::State::load(&fs.get_str("state"));
    state.use_signatures(&format!("{}{}", scan::file_stamp(store::DEFAULT_SIGNATURES), scan::rules_stamp("/var/lib/clamav")));
    let ex = scan::Excluder { patterns: fs.get_list("exclude") };
    let files = scan::collect(fs.args(), &ex, fs.get_int("max-mb").wrapping_shl(20), &state);
    let (mut found, mut failed, mut partly) = (0, 0, 0);
    let mut out = std::io::stdout().lock();
    use std::io::Write;
    for r in scan::run(&c, &files, &mut state) {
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

#[cfg(test)]
mod tests {
    use super::in_turn;

    /// HEI-97: an account that leaves hundreds of requests, whatever it names them, does not push another's out of a run.
    #[test]
    fn every_account_gets_its_turn() {
        let mut all: Vec<(u32, std::ffi::OsString)> = (0..300).map(|n| (1000, format!("a{n:03}.json").into())).collect();
        all.extend([(960, "z1.json".into()), (960, "z2.json".into()), (0, "zz.json".into()), (1001, "y.json".into())]);
        let got = in_turn(all);
        assert_eq!(got.len(), 304);
        assert_eq!(got[..8], ["zz.json", "z1.json", "a000.json", "y.json", "z2.json", "a001.json", "a002.json", "a003.json"]);
        // one account's: by name, as before
        assert_eq!(in_turn(vec![(0, "b".into()), (0, "a".into())]), ["a", "b"]);
    }
}
