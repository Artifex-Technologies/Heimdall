//! `heimdalld pkgscan queue|run` (HEI-34) in fake roots: a made-up pacman that knows two packages (one holding the EICAR
//! test file, put together here at run time so the repository never holds it, and one clean), a stand-in clamscan that
//! answers as ClamAV does for EICAR and records what it was given, and Yggdrasil's game time as a stand-in. Nothing of this
//! computer's pacman, ClamAV or /var/lib is touched.

mod common;

use common::{rust_bin, Opts, Out, Root};

/// The EICAR test file, in two parts so no file of the repository holds it whole.
fn eicar() -> Vec<u8> {
    [&b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"[..], b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat()
}

/// pacman's -Q and -Ql, from /etc/fake-pacman/versions ("NAME VERSION") and files ("NAME PATH"); a name it does not know
/// is said on standard error, as pacman does.
const PACMAN: &str = r#"flag=$1; shift
for n in "$@"; do
  case "$flag" in
    -Q) grep "^$n " /etc/fake-pacman/versions || echo "error: package '$n' was not found" >&2 ;;
    -Ql) grep "^$n " /etc/fake-pacman/files ;;
    *) exit 2 ;;
  esac
done
"#;

/// clamscan as ClamAV answers for EICAR ("Eicar-Test-Signature"); it keeps its arguments, the list it was given, and its
/// own niceness and I/O class, so the test sees the idle priority.
const CLAMSCAN: &str = r#"list=
for a in "$@"; do
  case "$a" in --file-list=*) list=${a#--file-list=} ;; esac
done
printf '%s\n' "$*" > /clamscan-args
cp "$list" /clamscan-list
cut -d' ' -f19 /proc/$$/stat > /clamscan-nice
ionice -p $$ > /clamscan-ionice 2>/dev/null || true
while IFS= read -r f; do
  if grep -q 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' "$f"; then echo "$f: Eicar-Test-Signature FOUND"; else echo "$f: OK"; fi
done < "$list"
exit 0
"#;

fn system(tag: &str) -> Root {
    let r = Root::new(tag);
    r.write_mode("/opt/evil/bin/evil", eicar(), 0o755);
    r.write_mode("/opt/evil/bin/helper", "#!/bin/sh\necho helping\n", 0o755);
    r.write_mode("/opt/clean/bin/clean", "#!/bin/sh\necho clean\n", 0o755);
    r.write("/opt/clean/lib/libclean.so", "not really a library");
    r.symlink("libclean.so", "/opt/clean/lib/libclean.so.1");
    r.write("/etc/fake-pacman/versions", "evil 1.0-1\nclean 2.0-1\n");
    r.write(
        "/etc/fake-pacman/files",
        "evil /opt/evil/\nevil /opt/evil/bin/\nevil /opt/evil/bin/evil\nevil /opt/evil/bin/helper\n\
         evil /usr/share/doc/evil/README\nevil /usr/share/man/man1/evil.1.gz\n\
         clean /opt/clean/\nclean /opt/clean/bin/clean\nclean /opt/clean/lib/libclean.so\nclean /opt/clean/lib/libclean.so.1\n",
    );
    r.tool("pacman", PACMAN);
    r.tool("clamscan", CLAMSCAN);
    r.tool("yggdrasil-gametime", "exit 1\n");
    // freshclam's signatures (the stand-in clamscan reads none); without them nothing is scanned (HEI-107)
    r.write("/var/lib/clamav/daily.cld", "");
    r
}

fn queue(r: &Root, names: &str) -> Out {
    r.run(&rust_bin(), &["pkgscan", "queue"], &Opts::default().stdin(names.as_bytes()))
}

fn scan(r: &Root, o: Opts) -> Out {
    r.run(&rust_bin(), &["pkgscan", "run"], &o)
}

fn findings(r: &Root) -> Vec<String> {
    r.read_str("/var/lib/heimdall-pkgscan/findings.jsonl").lines().map(String::from).collect()
}

fn queued(r: &Root) -> Vec<String> {
    let d = r.host("/var/lib/heimdall-pkgscan/queue");
    let mut v: Vec<String> =
        std::fs::read_dir(d).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn clamscan_runs(r: &Root) -> usize {
    r.calls().lines().filter(|l| l.starts_with("clamscan ")).count()
}

#[test]
fn without_clamavs_signatures_the_packages_wait_and_the_run_ends_well() {
    // a new install's first start (HEI-107): ClamAV is installed, freshclam has not run, and /var/lib/clamav holds only
    // Heimdall's own hashes. The run took the queue, scanned nothing, failed nothing; the list waits for the signatures
    let r = system("pkgscan-no-signatures");
    std::fs::remove_file(r.host("/var/lib/clamav/daily.cld")).unwrap();
    r.write("/var/lib/clamav/heimdall-immunity.hsb", "");
    assert_eq!(queue(&r, "evil\nclean\n").code, 0);
    let out = scan(&r, Opts::default());
    assert_eq!(out.code, 0, "{out:?}");
    assert!(out.stderr.contains("2 package(s) wait for ClamAV's signatures: /var/lib/clamav has none yet"), "{}", out.stderr);
    assert_eq!(clamscan_runs(&r), 0, "nothing is scanned without the signatures");
    assert!(queued(&r).is_empty(), "the queue is taken, so its watch does not start the run again");
    assert_eq!(r.read_str("/var/lib/heimdall-pkgscan/pending.json"), r#"{"packages":["clean","evil"]}"#.to_string() + "\n");
    assert!(r.read("/var/lib/heimdall-pkgscan/scanned.json").is_none(), "nothing is remembered as scanned");

    // freshclam's first signatures: the next run (heimdall-pkgscan-db.path starts it) scans what waited
    r.write("/var/lib/clamav/daily.cld", "");
    let out = scan(&r, Opts::default());
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(clamscan_runs(&r), 1);
    assert_eq!(findings(&r).len(), 1, "{out:?}");
    assert!(out.stderr.contains("scanned 2 package(s), 4 file(s): 1 finding(s)"), "{}", out.stderr);
}

#[test]
fn eicar_in_a_package_is_a_finding_and_a_clean_package_none() {
    let r = system("pkgscan-eicar");
    // the hook: names queued, nothing scanned in the transaction
    let q = queue(&r, "evil\nclean\n");
    assert_eq!(q.code, 0, "{q:?}");
    let files = queued(&r);
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(r.read_str(&format!("/var/lib/heimdall-pkgscan/queue/{}", files[0])), "evil\nclean\n");
    assert_eq!(clamscan_runs(&r), 0, "the hook never runs ClamAV");

    let out = scan(&r, Opts::default());
    assert_eq!(out.code, 0, "{out:?}");
    assert!(queued(&r).is_empty(), "the queue is taken");
    let f = findings(&r);
    assert_eq!(f.len(), 1, "{f:?}\n{out:?}");
    let v: serde_json::Value = serde_json::from_str(&f[0]).unwrap();
    assert_eq!(v["package"], "evil");
    assert_eq!(v["version"], "1.0-1");
    assert_eq!(v["path"], "/opt/evil/bin/evil");
    assert_eq!(v["signature"], "Eicar-Test-Signature");
    assert!(out.stderr.contains("FOUND /opt/evil/bin/evil (package evil 1.0-1): Eicar-Test-Signature"), "{}", out.stderr);
    assert!(out.stderr.contains("scanned 2 package(s), 4 file(s): 1 finding(s)"), "{}", out.stderr);
    assert!(out.stderr.contains("1 documentation, 1 manual pages"), "{}", out.stderr);

    // ClamAV got the regular files only (the packages by name): no folder, no link, no documentation; its limits; at idle
    // priority
    assert_eq!(clamscan_runs(&r), 1, "one ClamAV run for every package");
    assert_eq!(
        r.read_str("/clamscan-list"),
        "/opt/clean/bin/clean\n/opt/clean/lib/libclean.so\n/opt/evil/bin/evil\n/opt/evil/bin/helper\n"
    );
    let args = r.read_str("/clamscan-args");
    for a in ["--no-summary", "--max-filesize=256M", "--alert-exceeds-max=yes", "--file-list=/var/lib/heimdall-pkgscan/files.list"] {
        assert!(args.contains(a), "{args}");
    }
    assert_eq!(r.read_str("/clamscan-nice").trim(), "19");
    if std::path::Path::new("/usr/bin/ionice").exists() {
        assert!(r.read_str("/clamscan-ionice").starts_with("idle"), "{}", r.read_str("/clamscan-ionice"));
    }
    assert!(r.read("/var/lib/heimdall-pkgscan/files.list").is_none(), "the list is removed after the scan");

    // remembered with their versions; nothing left pending; the findings readable by the daemon's account
    let memo: serde_json::Value = serde_json::from_str(&r.read_str("/var/lib/heimdall-pkgscan/scanned.json")).unwrap();
    assert_eq!(memo["packages"]["evil"]["version"], "1.0-1");
    assert_eq!(memo["packages"]["evil"]["found"], 1);
    assert_eq!(memo["packages"]["evil"]["skipped"], 2);
    assert_eq!(memo["packages"]["clean"]["found"], 0);
    assert_eq!(memo["packages"]["clean"]["files"], 2);
    let pending: serde_json::Value = serde_json::from_str(&r.read_str("/var/lib/heimdall-pkgscan/pending.json")).unwrap();
    assert_eq!(pending["packages"], serde_json::json!([]));
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &str| std::fs::metadata(r.host(p)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("/var/lib/heimdall-pkgscan/findings.jsonl"), 0o644);
    assert_eq!(mode("/var/lib/heimdall-pkgscan"), 0o755);
    assert_eq!(mode("/var/lib/heimdall-pkgscan/queue"), 0o700);

    // the daemon's side: the line becomes a package_malware event and a critical package-malware alert naming both
    let ev = heimdall::sources::files::pkgscan_line(f[0].as_bytes()).expect("an event");
    let mut d = heimdall::detect::PackageMalwareDetector;
    let got = heimdall::event::Detector::inspect(&mut d, &ev);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].severity, heimdall::event::Severity::Critical);
    assert!(got[0].summary.starts_with("/opt/evil/bin/evil, installed by package evil 1.0-1, is known to ClamAV as Eicar-Test-Signature"));
    let x = heimdall::explain::for_alert("package-malware", &ev.kind, "critical", &ev.fields);
    assert!(x.what.contains("“/opt/evil/bin/evil” from package “evil” 1.0-1 (Eicar-Test-Signature)"), "{}", x.what);
}

#[test]
fn a_package_scanned_at_its_version_is_not_scanned_again() {
    let r = system("pkgscan-memo");
    assert_eq!(queue(&r, "evil\nclean\n").code, 0);
    assert_eq!(scan(&r, Opts::default()).code, 0);
    assert_eq!((clamscan_runs(&r), findings(&r).len()), (1, 1));

    // reinstalled at the same versions: nothing scanned, nothing raised again
    assert_eq!(queue(&r, "clean\nevil\n").code, 0);
    let out = scan(&r, Opts::default());
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!((clamscan_runs(&r), findings(&r).len()), (1, 1), "{out:?}");
    assert!(out.stderr.contains("2 already scanned at their version"), "{}", out.stderr);

    // clean upgraded: only clean is scanned again, and a package no longer installed is let go
    r.write("/etc/fake-pacman/versions", "evil 1.0-1\nclean 2.0-2\n");
    assert_eq!(queue(&r, "clean\nevil\ngone\n").code, 0);
    let out = scan(&r, Opts::default());
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(clamscan_runs(&r), 2);
    assert_eq!(r.read_str("/clamscan-list"), "/opt/clean/bin/clean\n/opt/clean/lib/libclean.so\n");
    assert!(out.stderr.contains("1 package(s) no longer installed and 1 already scanned"), "{}", out.stderr);
    let memo: serde_json::Value = serde_json::from_str(&r.read_str("/var/lib/heimdall-pkgscan/scanned.json")).unwrap();
    assert_eq!(memo["packages"]["clean"]["version"], "2.0-2");
    assert_eq!(findings(&r).len(), 1);
    let list = r.run(&rust_bin(), &["pkgscan", "list"], &Opts::user());
    assert_eq!(list.code, 0);
    assert!(
        list.stdout.contains("clean 2.0-2: 2 file(s) scanned")
            && list.stdout.contains("evil 1.0-1: 2 file(s) scanned, 2 left out, 1 finding(s)"),
        "{list:?}"
    );
}

#[test]
fn the_scan_waits_while_a_game_runs() {
    let r = system("pkgscan-game");
    // a game on the first two asks, over on the third
    r.tool(
        "yggdrasil-gametime",
        "n=$(cat /gametime-asks 2>/dev/null || echo 0); n=$((n+1)); echo $n > /gametime-asks\n\
         if [ $n -le 2 ]; then echo 'A game is running: Test Game.'; exit 0; fi\nexit 1\n",
    );
    assert_eq!(queue(&r, "evil\n").code, 0);
    let out = scan(&r, Opts::default().env("HEIMDALL_PKGSCAN_RETRY", "1"));
    assert_eq!(out.code, 0, "{out:?}");
    assert!(out.stderr.contains("1 package(s) wait until the game is over (Test Game); asking again every 1s"), "{}", out.stderr);
    assert_eq!(out.stderr.matches("wait until the game is over").count(), 1, "said once");
    let calls = r.calls();
    let asks: Vec<usize> = calls.lines().enumerate().filter(|(_, l)| l.starts_with("yggdrasil-gametime status")).map(|(i, _)| i).collect();
    let scanned = calls.lines().position(|l| l.starts_with("clamscan ")).expect("scanned after the game");
    assert_eq!(asks.len(), 3, "{calls}");
    assert!(asks.iter().all(|&i| i < scanned), "ClamAV only after the game: {calls}");
    assert_eq!(findings(&r).len(), 1);
}

#[test]
fn without_clamav_nothing_is_scanned_and_it_is_said_once() {
    let r = system("pkgscan-noclam");
    // no clamscan or clamdscan on this PATH (pacman is found at /usr/bin/pacman, but nothing gets that far)
    let no_clam = || Opts::default().env("PATH", "/nonexistent");
    assert_eq!(queue(&r, "evil\n").code, 0);
    let out = scan(&r, no_clam());
    assert_eq!(out.code, 0, "{out:?}");
    assert!(out.stderr.contains("ClamAV is not installed"), "{}", out.stderr);
    assert!(queued(&r).is_empty() && findings(&r).is_empty());
    assert!(!r.calls().contains("pacman"), "{}", r.calls());
    assert_eq!(queue(&r, "evil\n").code, 0);
    let out = scan(&r, no_clam());
    assert_eq!((out.code, out.stderr.as_str()), (0, ""), "said once only");
    // ClamAV installed again: said, and the next packages are scanned
    assert_eq!(queue(&r, "evil\n").code, 0);
    let out = scan(&r, Opts::default());
    assert_eq!(out.code, 0, "{out:?}");
    assert!(out.stderr.contains("ClamAV is there again"), "{}", out.stderr);
    assert_eq!(findings(&r).len(), 1);
}

#[test]
fn only_root_queues_or_scans_and_a_link_is_not_followed() {
    let r = system("pkgscan-root");
    let q = r.run(&rust_bin(), &["pkgscan", "queue"], &Opts::user().stdin(b"evil\n"));
    assert_eq!(q.code, 1, "{q:?}");
    assert_eq!(r.run(&rust_bin(), &["pkgscan", "run"], &Opts::user()).code, 1);
    assert_eq!(r.run(&rust_bin(), &["pkgscan", "nonsense"], &Opts::default()).code, 2);
    // a link where root's folder should be: nothing is queued through it
    r.mkdir("/var/tmp/elsewhere", 0o777);
    r.symlink("/var/tmp/elsewhere", "/var/lib/heimdall-pkgscan");
    let q = queue(&r, "evil\n");
    assert_eq!(q.code, 1, "{q:?}");
    assert!(q.stderr.contains("is not a folder"), "{q:?}");
    assert_eq!(std::fs::read_dir(r.host("/var/tmp/elsewhere")).unwrap().count(), 0);
}

const RULES: &str = "/etc/heimdall/pkgscan-skip.d";

fn memo(r: &Root) -> serde_json::Value {
    serde_json::from_str(&r.read_str("/var/lib/heimdall-pkgscan/scanned.json")).unwrap()
}

fn pending(r: &Root) -> serde_json::Value {
    serde_json::from_str::<serde_json::Value>(&r.read_str("/var/lib/heimdall-pkgscan/pending.json")).unwrap()["packages"].clone()
}

#[test]
fn a_package_a_rule_lists_is_skipped_counted_and_named() {
    // (case, the rule file's text): evil left out by its name, by a pattern of each kind, among comments and other rules
    let cases = [
        ("by name", "# an OS's security tools: ClamAV knows their files on purpose\nevil\n"),
        ("by a pattern", "ev*   # every package of the tool\n"),
        ("by one character", "e?il\nnot-installed-*\n"),
    ];
    for (case, text) in cases {
        let r = system("pkgscan-rule");
        r.mkdir(RULES, 0o755);
        r.write_mode(&format!("{RULES}/os.conf"), text, 0o644);
        // a pacman copy and an editor's copy beside it are not rules
        r.write_mode(&format!("{RULES}/os.conf.pacnew"), "clean\n", 0o644);
        r.write_mode(&format!("{RULES}/os.conf~"), "clean\n", 0o644);
        assert_eq!(queue(&r, "evil\nclean\n").code, 0, "{case}");
        let out = scan(&r, Opts::default());
        assert_eq!(out.code, 0, "{case}: {out:?}");
        assert!(out.stderr.contains("scanned 1 package(s), 2 file(s): 0 finding(s); skipped 1 by rule: evil\n"), "{case}: {}", out.stderr);
        assert!(!out.stderr.contains("ignored"), "{case}: nothing to warn about: {}", out.stderr);
        // the package not listed is scanned; the listed one is neither given to ClamAV nor raised nor remembered
        assert_eq!(r.read_str("/clamscan-list"), "/opt/clean/bin/clean\n/opt/clean/lib/libclean.so\n", "{case}");
        assert!(findings(&r).is_empty(), "{case}");
        let m = memo(&r);
        assert_eq!((m["packages"]["clean"]["version"].as_str(), m["packages"]["evil"].is_null()), (Some("2.0-1"), true), "{case}");
        assert_eq!(pending(&r), serde_json::json!([]), "{case}: not left pending either");
        assert!(!r.calls().lines().any(|l| l.starts_with("pacman -Ql") && l.contains("evil")), "{case}: its files not even listed");
    }

    // every package left out: no ClamAV run at all, and still the summary
    let r = system("pkgscan-rule-all");
    r.mkdir(RULES, 0o755);
    r.write_mode(&format!("{RULES}/a.conf"), "clean\n", 0o644);
    r.write_mode(&format!("{RULES}/b.conf"), "evil\n", 0o644);
    assert_eq!(queue(&r, "evil\nclean\n").code, 0);
    let out = scan(&r, Opts::default());
    assert_eq!(out.code, 0, "{out:?}");
    assert!(out.stderr.contains("scanned 0 package(s), 0 file(s): 0 finding(s); skipped 2 by rule: clean, evil\n"), "{}", out.stderr);
    assert_eq!(clamscan_runs(&r), 0);
}

#[test]
fn a_rule_anyone_could_write_is_ignored_and_said() {
    // (case, the rule file's mode, the folder's mode, what is said)
    let cases = [
        (
            "a file anyone can write",
            0o666,
            0o755,
            "/etc/heimdall/pkgscan-skip.d/os.conf is ignored: it must be root's and writable by root alone (owner 0, mode 0666)",
        ),
        (
            "a file its group can write",
            0o664,
            0o755,
            "/etc/heimdall/pkgscan-skip.d/os.conf is ignored: it must be root's and writable by root alone (owner 0, mode 0664)",
        ),
        (
            "a folder anyone can write",
            0o644,
            0o777,
            "/etc/heimdall/pkgscan-skip.d is ignored: it must be root's and writable by root alone (owner 0, mode 0777)",
        ),
    ];
    for (case, file, dir, said) in cases {
        let r = system("pkgscan-rule-open");
        r.mkdir(RULES, 0o755);
        r.write_mode(&format!("{RULES}/os.conf"), "evil\n", file);
        std::fs::set_permissions(r.host(RULES), std::os::unix::fs::PermissionsExt::from_mode(dir)).unwrap();
        assert_eq!(queue(&r, "evil\n").code, 0, "{case}");
        let out = scan(&r, Opts::default());
        assert_eq!(out.code, 0, "{case}: {out:?}");
        assert!(out.stderr.contains(&format!("heimdalld pkgscan: {said}\n")), "{case}: {}", out.stderr);
        assert!(
            out.stderr.contains("scanned 1 package(s), 2 file(s): 1 finding(s); not given to ClamAV: ") && !out.stderr.contains("by rule"),
            "{case}: scanned as if there were no rule: {}",
            out.stderr
        );
        assert_eq!(findings(&r).len(), 1, "{case}: raised");
    }

    // a rule file of another account's, one that is a link to a root's file, and a line that is no rule: each said, the
    // package scanned (another account exists here only where this computer gives the tests subordinate ids)
    let r = system("pkgscan-rule-other");
    r.mkdir(RULES, 0o755);
    r.write_mode(&format!("{RULES}/a-user.conf"), "evil\n", 0o644);
    r.write_mode("/etc/heimdall/elsewhere", "evil\n", 0o644);
    r.symlink("../elsewhere", &format!("{RULES}/b-link.conf"));
    r.write_mode(&format!("{RULES}/c-lines.conf"), "*\nclean\n", 0o644);
    assert_eq!(queue(&r, "evil\nclean\n").code, 0);
    let chown = format!("chown 1000:1000 \"$R{RULES}/a-user.conf\" 2>/dev/null || touch \"$R/tmp/no-other-account\"");
    let out = scan(&r, Opts { setup: chown, ..Opts::default() });
    assert_eq!(out.code, 0, "{out:?}");
    if r.read("/tmp/no-other-account").is_none() {
        assert!(
            out.stderr.contains(&format!(
                "{RULES}/a-user.conf is ignored: it must be root's and writable by root alone (owner 1000, mode 0644)\n"
            )),
            "{}",
            out.stderr
        );
    }
    assert!(out.stderr.contains(&format!("{RULES}/b-link.conf is ignored: open {RULES}/b-link.conf: ")), "{}", out.stderr);
    assert!(
        out.stderr.contains(&format!(
            "{RULES}/c-lines.conf:1: \"*\" is not a package name or pattern (letters, digits, @._+-, * and ?); ignored\n"
        )),
        "{}",
        out.stderr
    );
    if r.read("/tmp/no-other-account").is_none() {
        assert!(
            out.stderr.contains("scanned 1 package(s), 2 file(s): 1 finding(s); skipped 1 by rule: clean; not given"),
            "{}",
            out.stderr
        );
        assert_eq!(findings(&r).len(), 1);
    }
}
