//! ClamAV for `heimdall-fileguard scan`: clamdscan when the clamd daemon answers (fast: its signatures stay loaded), else
//! clamscan with explicit limits, else "unavailable". Files are handed over as descriptors opened here: clamscan inherits them
//! and gets them as `/proc/self/fd/N`, clamdscan gets each as its standard input (`ask_clamd` says why). What ClamAV scans is
//! the file this program checked (not whatever the name points at a moment later), and every line of its answer names a
//! descriptor, whatever the file is called (a name with ": " or a line break in it cannot confuse the reading).
//!
//! The limits are said explicitly so a decompression bomb is reported, not silently half-scanned: clamscan gets them on its
//! command line (it does not read clamd.conf); clamd has them from /etc/clamav/clamd.conf (Labyrinth OS ships one with
//! the same values). "Heuristics.Limits.Exceeded.*" means ClamAV stopped at a limit: that is "not-fully-scanned" (a warning),
//! never malware, so a big legitimate archive is never quarantined for its size.

use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What ClamAV said about one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clam {
    Clean,
    /// Its signature name.
    Infected(String),
    /// ClamAV stopped at a limit or could not read all of it; why, in plain words.
    NotFully(String),
    /// No ClamAV, or it could not run (why, when known).
    Unavailable(Option<String>),
}

impl Clam {
    /// The JSON value: "clean", "infected:SIGNATURE", "not-fully-scanned", "unavailable".
    pub fn id(&self) -> String {
        match self {
            Clam::Clean => "clean".into(),
            Clam::Infected(s) => format!("infected:{s}"),
            Clam::NotFully(_) => "not-fully-scanned".into(),
            Clam::Unavailable(_) => "unavailable".into(),
        }
    }

    /// How much an answer says against the file. ClamAV can write several lines about one ("Heuristics.Limits... FOUND", then
    /// "Virus(es) detected ERROR"): the worst counts, so nothing written beside a find softens it (HEI-117).
    fn weight(&self) -> u8 {
        match self {
            Clam::Unavailable(_) => 0,
            Clam::Clean => 1,
            Clam::NotFully(_) => 2,
            Clam::Infected(sig) if !confident(sig) => 3,
            Clam::Infected(_) => 4,
        }
    }
}

/// The limits in force, for knowing when a file is bigger than ClamAV looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_file: u64,
    pub max_scan: u64,
    /// AlertExceedsMax: ClamAV itself says when it stops at a limit.
    pub alerts: bool,
}

/// The limits clamscan gets here and Labyrinth's clamd.conf sets: a file up to 256 MiB, 512 MiB scanned per file (an
/// archive and everything in it), 12 levels of archives in archives, 10,000 files in one, 2 minutes per file, and an alert
/// whenever one is reached.
pub const OURS: Limits = Limits { max_file: 256 << 20, max_scan: 512 << 20, alerts: true };
const CLAMSCAN_ARGS: &[&str] = &[
    "--no-summary",
    "--max-filesize=256M",
    "--max-scansize=512M",
    "--max-recursion=12",
    "--max-files=10000",
    "--max-scantime=120000",
    "--alert-exceeds-max=yes",
    "--heuristic-alerts=yes",
];

/// clamd's defaults when its config does not say (ClamAV 1.x).
const CLAMD_DEFAULT: Limits = Limits { max_file: 100 << 20, max_scan: 400 << 20, alerts: false };

/// The scanner found on this computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanner {
    pub prog: Option<PathBuf>,
    pub daemon: bool,
    pub limits: Limits,
}

impl Scanner {
    pub fn none() -> Scanner {
        Scanner { prog: None, daemon: false, limits: OURS }
    }
    pub fn name(&self) -> &'static str {
        match (&self.prog, self.daemon) {
            (None, _) => "none",
            (Some(_), true) => "clamdscan",
            (Some(_), false) => "clamscan",
        }
    }
}

fn on_path(prog: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| std::env::split_paths(&paths).map(|d| d.join(prog)).find(|p| p.is_file()))
}

fn size(v: &str) -> Option<u64> {
    let v = v.trim();
    let (num, mult) = match v.chars().last()? {
        'k' | 'K' => (&v[..v.len() - 1], 1u64 << 10),
        'm' | 'M' => (&v[..v.len() - 1], 1 << 20),
        'g' | 'G' => (&v[..v.len() - 1], 1 << 30),
        _ => (v, 1),
    };
    num.trim().parse::<u64>().ok().map(|n| n.saturating_mul(mult))
}

/// clamd.conf: its sockets and limits.
pub fn parse_conf(text: &str) -> (Vec<PathBuf>, Limits) {
    let mut socks = vec![];
    let mut l = CLAMD_DEFAULT;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(char::is_whitespace) else { continue };
        let v = v.trim();
        match k {
            "LocalSocket" => socks.push(PathBuf::from(v)),
            "MaxFileSize" => l.max_file = size(v).filter(|&n| n > 0).unwrap_or(u64::MAX),
            "MaxScanSize" => l.max_scan = size(v).filter(|&n| n > 0).unwrap_or(u64::MAX),
            "AlertExceedsMax" => l.alerts = matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1"),
            _ => {}
        }
    }
    (socks, l)
}

/// The scanner to use: clamdscan when clamd answers on its socket, else clamscan (when `allow_clamscan`: it loads every
/// signature on each start, a second or more of processor time and about a gigabyte of memory, too heavy for the background
/// guard), else none. `HEIMDALL_CLAMAV=off|clamscan|clamdscan` forces a choice (for tests, and for whoever wants it off).
pub fn find(allow_clamscan: bool) -> Scanner {
    let force = std::env::var("HEIMDALL_CLAMAV").unwrap_or_default();
    if force == "off" {
        return Scanner::none();
    }
    let conf = std::fs::File::open("/etc/clamav/clamd.conf")
        .and_then(|f| {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::Read::take(f, 1 << 20), &mut s).map(|_| s)
        })
        .unwrap_or_default();
    let (mut socks, dl) = parse_conf(&conf);
    socks.extend(["/run/clamav/clamd.ctl", "/run/clamav/clamd.sock"].map(PathBuf::from));
    let up = force == "clamdscan" || (force.is_empty() && socks.iter().any(|s| std::os::unix::net::UnixStream::connect(s).is_ok()));
    if up {
        if let Some(p) = on_path("clamdscan") {
            return Scanner { prog: Some(p), daemon: true, limits: dl };
        }
    }
    if allow_clamscan || force == "clamscan" {
        if let Some(p) = on_path("clamscan") {
            return Scanner { prog: Some(p), daemon: false, limits: OURS };
        }
    }
    Scanner::none()
}

/// A definite malware signature, not a guess: possibly unwanted programs, heuristics, phishing hints, encrypted files and
/// limits are warnings. The same rule as Labyrinth OS's labyrinth-scan-downloads (packages/tools/src/scan.rs `confident`).
pub fn confident(sig: &str) -> bool {
    let s = sig.to_lowercase();
    !(s.starts_with("pua.")
        || s.starts_with("heuristics.")
        || s.starts_with("win.test.")
        || s.contains("heuristic")
        || s.contains(".phish")
        || s.starts_with("phishing.")
        || s.starts_with("html.phish")
        || s.contains("encrypted")
        || s.contains("exceeds")
        || s.contains("limit"))
}

/// One line of ClamAV's answer about one descriptor.
pub fn verdict(rest: &str) -> Clam {
    let rest = rest.trim();
    if rest == "OK" || rest == "Empty file" {
        return Clam::Clean;
    }
    if let Some(sig) = rest.strip_suffix(" FOUND") {
        let sig = sig.trim();
        if let Some(limit) = sig.strip_prefix("Heuristics.Limits.Exceeded") {
            return Clam::NotFully(match limit {
                ".MaxFileSize" | ".MaxScanSize" => "it, or what is inside it, is too large to be scanned in full".into(),
                ".MaxFiles" => "it holds too many files to be scanned in full".into(),
                ".MaxRecursion" => "it holds archives inside archives, too deep to be scanned in full".into(),
                ".MaxScanTime" => "it takes too long to be scanned in full".into(),
                _ => format!("ClamAV stopped at one of its limits ({sig})"),
            });
        }
        return Clam::Infected(sig.to_string());
    }
    if rest == "Virus(es) detected ERROR" {
        // only the words for its exit code, also written for a file that is just too large: no virus is named by them
        return Clam::NotFully("ClamAV reported something without saying what".into());
    }
    if let Some(e) = rest.strip_suffix(" ERROR") {
        return Clam::NotFully(format!("ClamAV could not scan it ({})", e.trim()));
    }
    Clam::NotFully(format!("ClamAV gave no clear answer ({rest})"))
}

/// Scans files, 200 per clamscan run; one answer per file, in order.
pub fn scan(sc: &Scanner, files: &[&Path]) -> Vec<Clam> {
    let Some(prog) = &sc.prog else { return files.iter().map(|_| Clam::Unavailable(None)).collect() };
    let mut out = Vec::with_capacity(files.len());
    for chunk in files.chunks(200) {
        out.extend(run(prog, sc.daemon, chunk));
    }
    out
}

fn run(prog: &Path, daemon: bool, files: &[&Path]) -> Vec<Clam> {
    let mut res: Vec<Clam> = files.iter().map(|_| Clam::Unavailable(Some("ClamAV did not answer for it".into()))).collect();
    let mut open: Vec<(usize, std::fs::File)> = vec![];
    for (i, f) in files.iter().enumerate() {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(f) {
            // a pipe reads as an empty file, which is no answer about it
            Ok(h) if h.metadata().is_ok_and(|m| m.is_file()) => open.push((i, h)),
            Ok(_) => res[i] = Clam::Unavailable(Some("it is not a regular file".into())),
            Err(e) => res[i] = Clam::Unavailable(Some(format!("it could not be opened: {e}"))),
        }
    }
    if open.is_empty() {
        return res;
    }
    // a hostile file can keep ClamAV busy: two minutes per file is its own limit, and the whole run stops at 30 minutes
    let limit = Duration::from_secs((120 + 60 * open.len() as u64).min(1800));
    if daemon {
        ask_clamd(prog, open, limit, &mut res);
        return res;
    }
    let fds: Vec<i32> = open.iter().map(|(_, f)| f.as_raw_fd()).collect();
    let mut cmd = Command::new(prog);
    cmd.args(CLAMSCAN_ARGS).arg("--");
    for fd in &fds {
        cmd.arg(format!("/proc/self/fd/{fd}"));
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let keep = fds.clone();
    // SAFETY: fcntl only, in the child before exec: the descriptors are passed on
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || {
            for &fd in &keep {
                libc::fcntl(fd, libc::F_SETFD, 0);
            }
            Ok(())
        });
    }
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            for (i, _) in &open {
                res[*i] = no_start(&e);
            }
            return res;
        }
    };
    let out = crate::intake::wait_output(child, limit, 32 << 20);
    let text = String::from_utf8_lossy(&out.stdout);
    let mut by_fd = std::collections::HashMap::new();
    for (k, (i, _)) in open.iter().enumerate() {
        by_fd.insert(format!("/proc/self/fd/{}", fds[k]), *i);
    }
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(": ") else { continue };
        if let Some(&i) = by_fd.get(name) {
            let v = verdict(rest);
            if v.weight() > res[i].weight() {
                res[i] = v;
            }
        }
    }
    if out.timed_out || open.iter().all(|(i, _)| matches!(res[*i], Clam::Unavailable(_))) {
        for (i, _) in &open {
            if matches!(res[*i], Clam::Unavailable(_)) {
                res[*i] = no_answer(&out);
            }
        }
    }
    drop(open);
    res
}

/// How many files clamd scans for one caller at once (it takes ten, clamd.conf's MaxThreads).
const AT_ONCE: usize = 4;

/// Each open file to clamd as the standard input (`-`) of a clamdscan of its own, which passes that very descriptor on
/// (--fdpass). As an argument, /proc/self/fd/N is a link: clamdscan skips links and still answers "OK", and where clamd.conf
/// says to follow them it opens the file by its name again (clamdscan 1.5.5; HEI-121).
fn ask_clamd(prog: &Path, open: Vec<(usize, std::fs::File)>, limit: Duration, res: &mut [Clam]) {
    let end = Instant::now() + limit;
    let mut open = open.into_iter().peekable();
    while open.peek().is_some() {
        let asked: Vec<_> = open
            .by_ref()
            .take(AT_ONCE)
            .map(|(i, f)| {
                let mut cmd = Command::new(prog);
                cmd.args(["--fdpass", "--no-summary", "-"]).stdin(f).stdout(Stdio::piped()).stderr(Stdio::piped());
                (i, cmd.spawn())
            })
            .collect();
        for (i, child) in asked {
            res[i] = match child {
                Ok(c) => {
                    let left = end.saturating_duration_since(Instant::now()).min(Duration::from_secs(180));
                    clamd_answer(&crate::intake::wait_output(c, left, 1 << 20))
                }
                Err(e) => no_start(&e),
            };
        }
    }
}

/// What clamd said about the file passed to it: it calls it "fd[N]", or "stream" where it listens on the network only.
fn clamd_answer(out: &crate::intake::Output) -> Clam {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(name, _)| name.starts_with("fd[") || *name == "stream")
        .map(|(_, rest)| verdict(rest))
        .max_by_key(Clam::weight)
        .unwrap_or_else(|| no_answer(out))
}

fn no_start(e: &std::io::Error) -> Clam {
    Clam::Unavailable(Some(format!("ClamAV could not start: {e}")))
}

/// ClamAV ended without a word about a file: it took too long, or it could not run (no signatures yet, clamd gone...), and
/// its first complaint says why.
fn no_answer(out: &crate::intake::Output) -> Clam {
    if out.timed_out {
        return Clam::NotFully("ClamAV took too long".into());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let why = err.lines().map(str::trim).find(|l| !l.is_empty());
    Clam::Unavailable(why.map(|l| format!("ClamAV could not run: {}", crate::lookalike::visible(l))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_read() {
        assert_eq!(verdict("OK"), Clam::Clean);
        assert_eq!(verdict("Empty file"), Clam::Clean);
        assert_eq!(verdict("Eicar-Test-Signature FOUND"), Clam::Infected("Eicar-Test-Signature".into()));
        assert!(matches!(verdict("Heuristics.Limits.Exceeded.MaxScanSize FOUND"), Clam::NotFully(_)));
        assert!(matches!(verdict("Can't open file or directory ERROR"), Clam::NotFully(_)));
        assert_eq!(Clam::Infected("X.Y".into()).id(), "infected:X.Y");
        assert_eq!(Clam::NotFully(String::new()).id(), "not-fully-scanned");
        assert!(confident("Win.Trojan.Agent-1") && confident("Eicar-Test-Signature"));
        assert!(
            !confident("PUA.Win.Packer.Upx")
                && !confident("Heuristics.Encrypted.Zip")
                && !confident("Heuristics.Limits.Exceeded.MaxFileSize")
        );
    }

    /// clamscan has two lines for one file: past a limit "Heuristics.Limits... FOUND" and then "Virus(es) detected ERROR",
    /// which names a virus where none was found; a real find can come before or after either (HEI-117).
    #[test]
    fn two_answers_about_one_file_count_as_the_worse_one() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("heimdall-clamav-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // answers each file with the file's own lines
        let prog = d.join("clamscan");
        let script = "#!/bin/sh\nseen=\nfor a in \"$@\"; do\n  [ -n \"$seen\" ] || { [ \"$a\" = -- ] && seen=1; continue; }\n  while IFS= read -r l; do echo \"$a: $l\"; done < \"$a\"\ndone\n";
        std::fs::write(&prog, script).unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (limit, virus) = ("Heuristics.Limits.Exceeded.MaxFileSize FOUND", "Virus(es) detected ERROR");
        let ask = |lines: &[&str]| {
            let f = d.join("file");
            std::fs::write(&f, lines.join("\n") + "\n").unwrap();
            let sc = Scanner { prog: Some(prog.clone()), daemon: false, limits: OURS };
            scan(&sc, &[&f]).remove(0)
        };
        let Clam::NotFully(why) = ask(&[limit, virus]) else { panic!("over a limit is not fully scanned") };
        assert_eq!(why, "it, or what is inside it, is too large to be scanned in full");
        // ClamAV's line about the exit code alone: still a warning, and no virus is named
        let Clam::NotFully(why) = ask(&[virus]) else { panic!("an error is not fully scanned") };
        assert!(!why.contains("Virus"), "{why}");
        // a real infection is never softened, whatever comes with it and in whatever order
        let sure = Clam::Infected("Win.Trojan.Agent-1".into());
        for lines in [
            &["Win.Trojan.Agent-1 FOUND", virus][..],
            &["Win.Trojan.Agent-1 FOUND", limit, virus],
            &[limit, "Win.Trojan.Agent-1 FOUND", virus],
            &[limit, virus, "Win.Trojan.Agent-1 FOUND"],
            &["Win.Trojan.Agent-1 FOUND", "PUA.Win.Tool.Example FOUND"],
            &["PUA.Win.Tool.Example FOUND", "Win.Trojan.Agent-1 FOUND"],
            &["Win.Trojan.Agent-1 FOUND", "OK"],
        ] {
            assert_eq!(ask(lines), sure, "{lines:?}");
        }
        assert_eq!(ask(&["PUA.Win.Tool.Example FOUND", limit, virus]), Clam::Infected("PUA.Win.Tool.Example".into()));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// clamdscan as the real one answers (1.5.5): a link among its arguments is skipped and called "OK" all the same; `-` is
    /// its standard input, which clamd scans and names "fd[N]". Before it reads, it moves the file `next` over `name`. A file
    /// `says` holds what it does instead.
    fn fake_clamdscan(d: &Path) -> Scanner {
        use std::os::unix::fs::PermissionsExt;
        let prog = d.join("clamdscan");
        let script = r#"#!/bin/sh
cd "${0%/*}" || exit 2
[ ! -e says ] || { . ./says; exit; }
[ ! -e next ] || mv next name
for a in "$@"; do
  case "$a" in
    -) if [ -d /proc/self/fd/0 ]; then echo "ERROR: Failed to read from STDIN." >&2
       elif grep -q KNOWN-BAD; then echo "fd[10]: Win.Trojan.Agent-1 FOUND"
       else echo "fd[10]: OK"; fi ;;
    -*) ;;
    *) if [ -L "$a" ]; then echo "$a: OK"
       elif grep -q KNOWN-BAD "$a"; then echo "$a: Win.Trojan.Agent-1 FOUND"
       else echo "$a: OK"; fi ;;
  esac
done
"#;
        std::fs::write(&prog, script).unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        Scanner { prog: Some(prog), daemon: true, limits: OURS }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("heimdall-clamav-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// clamdscan skips links, and /proc/self/fd/N is one: a file with a known signature counted as clean while clamd ran
    /// (HEI-121). What is scanned is still the open file, whatever its name points at a moment later.
    #[test]
    fn clamd_scans_the_open_file_itself() {
        let d = dir("open");
        let sc = fake_clamdscan(&d);
        let bad = Clam::Infected("Win.Trojan.Agent-1".into());
        let files: Vec<PathBuf> = (0..9).map(|i| d.join(format!("odd: {i}\nname"))).collect();
        for (i, f) in files.iter().enumerate() {
            std::fs::write(f, if i % 3 == 1 { "KNOWN-BAD" } else { "fine" }).unwrap();
        }
        let paths: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
        let want: Vec<Clam> = (0..9).map(|i| if i % 3 == 1 { bad.clone() } else { Clam::Clean }).collect();
        assert_eq!(scan(&sc, &paths), want, "each file its own answer, in order");
        std::fs::write(d.join("name"), "KNOWN-BAD").unwrap();
        std::fs::write(d.join("next"), "fine").unwrap();
        assert_eq!(scan(&sc, &[&d.join("name")]), [bad], "the file that was opened, not the one its name got since");
        assert_eq!(std::fs::read_to_string(d.join("name")).unwrap(), "fine");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// No answer about the file, no "clean": nothing said, an answer about something else, a complaint with exit code 0 (as
    /// clamdscan has for a folder), and a pipe, which would be scanned as an empty file.
    #[test]
    fn an_answer_that_scanned_nothing_is_never_clean() {
        use std::os::unix::ffi::OsStrExt;
        let d = dir("nothing");
        let sc = fake_clamdscan(&d);
        let pipe = d.join("pipe");
        let c = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        for f in [&d, &pipe] {
            assert!(matches!(scan(&sc, &[f]).remove(0), Clam::Unavailable(Some(_))), "{f:?}");
        }
        let f = d.join("file");
        std::fs::write(&f, "fine").unwrap();
        for (says, why) in [
            ("exit 0", None),
            ("echo '/proc/self/fd/7: OK'", None),
            ("echo 'ERROR: Could not connect to clamd' >&2; exit 2", Some("ClamAV could not run: ERROR: Could not connect to clamd")),
        ] {
            std::fs::write(d.join("says"), says).unwrap();
            assert_eq!(scan(&sc, &[&f]), [Clam::Unavailable(why.map(String::from))], "{says}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn clamd_conf_is_read() {
        let (s, l) = parse_conf("# c\nLocalSocket /run/clamav/clamd.ctl\nMaxFileSize 256M\nMaxScanSize 1G\nAlertExceedsMax yes\n");
        assert_eq!(s, [PathBuf::from("/run/clamav/clamd.ctl")]);
        assert_eq!(l, Limits { max_file: 256 << 20, max_scan: 1 << 30, alerts: true });
        let (_, d) = parse_conf("");
        assert_eq!(d, CLAMD_DEFAULT);
        assert_eq!(parse_conf("MaxFileSize 0\n").1.max_file, u64::MAX, "0 means no limit");
    }
}
