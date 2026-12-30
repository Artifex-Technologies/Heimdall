//! The two commands as Minos, Settings and a person run them: arguments, output, exit codes. Each runs in a made-up home.

use heimdall_privacy::samples;
use std::path::{Path, PathBuf};
use std::process::Command;

fn home(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("heimdall-privacy-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join(".config")).unwrap();
    d
}

fn cmd(bin: &str, home: &Path) -> Command {
    let mut c = Command::new(bin);
    // a made-up account too, so the watcher never looks at this computer's /run/media/$USER
    c.env("HOME", home).env("XDG_CONFIG_HOME", home.join(".config")).env("XDG_RUNTIME_DIR", home).env("USER", "heimdall-test-nobody");
    c
}

#[test]
fn strip_command() {
    let h = home("strip");
    let input = h.join("photo.jpg");
    std::fs::write(&input, samples::jpeg()).unwrap();
    let bin = env!("CARGO_BIN_EXE_heimdall-strip");
    let o = cmd(bin, &h).arg("--can").arg(&input).output().unwrap();
    assert!(o.status.success());
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "jpeg");
    std::fs::write(h.join("data.bin"), b"hel\0lo").unwrap();
    assert_eq!(cmd(bin, &h).arg("--can").arg(h.join("data.bin")).status().unwrap().code(), Some(1));
    let notes = h.join("notes.txt");
    std::fs::write(&notes, "he\u{200B}llo").unwrap();
    assert_eq!(String::from_utf8_lossy(&cmd(bin, &h).arg("--can").arg(&notes).output().unwrap().stdout).trim(), "text");
    let o = cmd(bin, &h).arg("--json").arg(&notes).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((&v["kind"], &v["removed"][0]), (&"text".into(), &"Invisible characters in the text (1 zero-width space)".into()));
    assert_eq!(std::fs::read(h.join("notes (clean).txt")).unwrap(), b"hello");
    // --check writes nothing
    let o = cmd(bin, &h).args(["--check", "--json"]).arg(&input).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["wrote"].is_null() && v["removed"].as_array().unwrap().iter().any(|x| x == "GPS position (EXIF)"));
    // the Minos form: --json IN OUT
    let out = h.join("photo (clean).jpg");
    let o = cmd(bin, &h).arg("--json").arg(&input).arg(&out).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["wrote"], out.display().to_string());
    assert!(out.exists());
    // never over a file: exit 1 and the message last
    let o = cmd(bin, &h).arg("--json").arg(&input).arg(&out).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).lines().last().unwrap().starts_with("heimdall-strip: "));
    // the text form names the copy last; nothing hidden: no copy
    let o = cmd(bin, &h).arg(&input).output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.lines().last().unwrap().starts_with("wrote ") && text.contains("photo (clean 2).jpg"), "{text}");
    let o = cmd(bin, &h).arg(&out).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "nothing hidden found; no copy made");
    assert_eq!(cmd(bin, &h).status().unwrap().code(), Some(2));
    assert_eq!(cmd(bin, &h).args(["a", "b", "c"]).status().unwrap().code(), Some(2));
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn fileguard_command() {
    let h = home("guard");
    let bin = env!("CARGO_BIN_EXE_heimdall-fileguard");
    let bad = h.join("invoice.pdf");
    std::fs::write(&bad, samples::pdf(true)).unwrap();
    let good = h.join("letter.pdf");
    std::fs::write(&good, samples::pdf(false)).unwrap();
    assert_eq!(cmd(bin, &h).arg("check").arg(&good).status().unwrap().code(), Some(0));
    let o = cmd(bin, &h).arg("check").arg(&good).arg(&bad).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stdout).contains("tracker.example.net"));
    let o = cmd(bin, &h).args(["check", "--json"]).arg(&bad).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["kind"], "pdf");
    assert_eq!(v["found"], true);
    assert_eq!(cmd(bin, &h).arg("check").arg(h.join("missing")).status().unwrap().code(), Some(2));
    // status: the Downloads folder of the made-up home, switched on until privacy.json says otherwise
    std::fs::create_dir_all(h.join("Downloads")).unwrap();
    let o = cmd(bin, &h).args(["status", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["enabled"], true);
    assert_eq!(v["running"], false);
    assert_eq!(v["folders"][0], std::fs::canonicalize(h.join("Downloads")).unwrap().display().to_string());
    std::fs::create_dir_all(h.join(".config/heimdall")).unwrap();
    std::fs::write(h.join(".config/heimdall/privacy.json"), br#"{"downloads_guard": false}"#).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&cmd(bin, &h).args(["status", "--json"]).output().unwrap().stdout).unwrap();
    assert_eq!(v["enabled"], false);
    assert_eq!(cmd(bin, &h).arg("nonsense").status().unwrap().code(), Some(2));
    let _ = std::fs::remove_dir_all(&h);
}

/// The service end to end in a made-up home, with a stand-in notify-send first on PATH (it writes down what it was asked to
/// show and answers Dismiss): a finished download gets a notice, a partial one does not, and the switch in privacy.json is
/// followed while it runs.
#[test]
fn fileguard_watch_notices_a_finished_download() {
    use std::os::unix::fs::PermissionsExt;
    let h = home("watch");
    let stubs = h.join("stubs");
    std::fs::create_dir_all(&stubs).unwrap();
    let log = h.join("notices.log");
    let stub = stubs.join("notify-send");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >> '{}'\necho '--' >> '{}'\necho dismiss\n",
            log.display(),
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let dl = h.join("Downloads");
    std::fs::create_dir_all(&dl).unwrap();
    let mut child = cmd(env!("CARGO_BIN_EXE_heimdall-fileguard"), &h)
        .arg("watch")
        .env("PATH", format!("{}:/usr/bin:/bin", stubs.display()))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let wait_for = |what: &str, secs: u64| {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        while std::time::Instant::now() < end {
            if std::fs::read_to_string(&log).unwrap_or_default().contains(what) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        false
    };
    std::thread::sleep(std::time::Duration::from_millis(500));
    // a browser's download: written as .part, then renamed
    std::fs::write(dl.join("invoice.pdf.part"), samples::pdf(true)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert!(!wait_for("invoice", 1), "a partial file is not checked");
    std::fs::rename(dl.join("invoice.pdf.part"), dl.join("invoice.pdf")).unwrap();
    assert!(wait_for("invoice.pdf: It opens a web address", 10), "{}", std::fs::read_to_string(&log).unwrap_or_default());
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("This file tries to contact a server when opened.")
            && text.contains("details=Show details")
            && text.contains("show=Show in Minos")
    );
    // switched off in Settings: the next file gets no notice
    std::fs::create_dir_all(h.join(".config/heimdall")).unwrap();
    std::fs::write(h.join(".config/heimdall/privacy.json"), br#"{"downloads_guard": false}"#).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    std::fs::write(dl.join("second.pdf"), samples::pdf(true)).unwrap();
    assert!(!wait_for("second.pdf", 4), "the switch is off");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&h);
}

// ---- safe file intake: scan and extract ----

/// A small ZIP writer for the commands' tests (the library's own hostile builders are in src/extract/tests.rs).
fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = heimdall_privacy::zip::Writer::new(Vec::new());
    for (n, b) in files {
        w.file(n.as_bytes(), b, false).unwrap();
    }
    w.finish().unwrap()
}

fn eicar() -> Vec<u8> {
    [&b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"[..], b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat()
}

/// A clamscan stand-in first on PATH: EICAR (put together at run time) is Eicar-Test-Signature, "STOP-AT-LIMIT" a file
/// ClamAV did not read to its end, anything else OK.
fn clam_stub(h: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let stubs = h.join("stubs");
    std::fs::create_dir_all(&stubs).unwrap();
    let p = stubs.join("clamscan");
    std::fs::write(
        &p,
        "#!/bin/sh\nseen=\nfor a in \"$@\"; do\n  [ -n \"$seen\" ] || { [ \"$a\" = -- ] && seen=1; continue; }\n  if grep -q EICAR-STANDARD \"$a\"; then echo \"$a: Eicar-Test-Signature FOUND\"; elif grep -q STOP-AT-LIMIT \"$a\"; then echo \"$a: Heuristics.Limits.Exceeded.MaxFileSize FOUND\"; else echo \"$a: OK\"; fi\ndone\n",
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    format!("{}:/usr/bin:/bin", stubs.display())
}

fn json_of(o: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&o.stdout)))
}

#[test]
fn scan_command_contract() {
    let h = home("scan");
    let path = clam_stub(&h);
    let bin = env!("CARGO_BIN_EXE_heimdall-fileguard");
    let font = h.join("Inter.ttf");
    std::fs::write(&font, b"\x00\x01\x00\x00font").unwrap();
    let virus = h.join("eicar.txt");
    std::fs::write(&virus, eicar()).unwrap();
    let run = |args: &[&Path]| {
        cmd(bin, &h).env("PATH", &path).env("HEIMDALL_CLAMAV", "clamscan").arg("scan").arg("--json").args(args).output().unwrap()
    };
    let o = run(&[&font]);
    assert_eq!(o.status.code(), Some(0));
    let v = json_of(&o);
    // the keys a Yggdrasil helper builds against: exactly these
    let f = &v["files"][0];
    let mut keys: Vec<&String> = f.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["clamav", "path", "reasons", "verdict"]);
    assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), ["files"]);
    assert_eq!((f["verdict"].as_str(), f["clamav"].as_str()), (Some("ok"), Some("clean")));
    assert_eq!(f["path"], font.display().to_string());
    let o = run(&[&font, &virus]);
    assert_eq!(o.status.code(), Some(1));
    let v = json_of(&o);
    assert_eq!(v["files"][1]["verdict"], "refused");
    assert_eq!(v["files"][1]["clamav"], "infected:Eicar-Test-Signature");
    let o = run(&[&font, &h.join("missing")]);
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(json_of(&o)["files"][1]["verdict"], "refused");
    // ClamAV switched off: "unavailable", the rest unchanged
    let o = cmd(bin, &h).env("HEIMDALL_CLAMAV", "off").args(["scan", "--json"]).arg(&font).output().unwrap();
    assert_eq!(json_of(&o)["files"][0]["clamav"], "unavailable");
    // the text form, and the usage error
    let o = cmd(bin, &h).env("PATH", &path).env("HEIMDALL_CLAMAV", "clamscan").arg("scan").arg(&virus).output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.contains(": refused") && text.contains("ClamAV: found Eicar-Test-Signature"), "{text}");
    assert_eq!(cmd(bin, &h).arg("scan").status().unwrap().code(), Some(2));
    // an archive's dry run goes through the sandboxed worker
    let bomb = h.join("bomb.zip");
    std::fs::write(&bomb, zip_of(&[("zeros.bin", &vec![0u8; 16 << 20])])).unwrap();
    let o = run(&[&bomb]);
    assert_eq!(o.status.code(), Some(1), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(json_of(&o)["files"][0]["reasons"][0].as_str().unwrap().contains("decompression bomb"));
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn a_name_that_is_not_utf8_is_scanned_like_any_other() {
    use std::os::unix::ffi::OsStrExt;
    let h = home("not-utf8");
    let path = clam_stub(&h);
    let odd = h.join(std::ffi::OsStr::from_bytes(b"nonutf\xff\xfe"));
    std::fs::write(&odd, "fine").unwrap();
    let run = |command: &str| {
        let bin = env!("CARGO_BIN_EXE_heimdall-fileguard");
        cmd(bin, &h).env("PATH", &path).env("HEIMDALL_CLAMAV", "clamscan").arg(command).arg(&odd).output().unwrap()
    };
    let o = run("scan");
    assert_eq!(o.status.code(), Some(0), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let o = run("check");
    assert_eq!((o.status.code(), o.stdout.is_empty()), (Some(2), true), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn extract_command_contract() {
    use std::os::unix::fs::PermissionsExt;
    let h = home("extract");
    let path = clam_stub(&h);
    let bin = env!("CARGO_BIN_EXE_heimdall-fileguard");
    let run = |args: &[&std::ffi::OsStr]| {
        cmd(bin, &h).env("PATH", &path).env("HEIMDALL_CLAMAV", "clamscan").arg("extract").args(args).output().unwrap()
    };
    // the fonts page: only fonts are kept, each checked
    let fonts = h.join("fonts.zip");
    std::fs::write(
        &fonts,
        zip_of(&[("Inter/Inter.ttf", b"\x00\x01\x00\x00font"), ("Inter/OFL.txt", b"licence"), ("Inter/Inter.woff2", b"wOF2data")]),
    )
    .unwrap();
    let out = h.join("out");
    let o = run(&["--json".as_ref(), "--only".as_ref(), "ttf,otf,ttc,woff2".as_ref(), fonts.as_os_str(), out.as_os_str()]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let v = json_of(&o);
    let mut keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["files", "refused", "skipped"]);
    assert!(v["refused"].is_null());
    let f = &v["files"][0];
    let mut fk: Vec<&String> = f.as_object().unwrap().keys().collect();
    fk.sort();
    assert_eq!(fk, ["clamav", "name", "path", "reasons", "size", "verdict"]);
    assert_eq!(f["name"], "Inter/Inter.ttf");
    assert_eq!(f["path"], std::fs::canonicalize(&out).unwrap().join("Inter/Inter.ttf").display().to_string());
    assert_eq!((f["size"].as_u64(), f["verdict"].as_str(), f["clamav"].as_str()), (Some(8), Some("ok"), Some("clean")));
    assert_eq!(v["files"].as_array().unwrap().len(), 2);
    assert_eq!(v["skipped"][0]["name"], "Inter/OFL.txt");
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(out.join("Inter/Inter.woff2").is_file() && !out.join("Inter/OFL.txt").exists());
    // OUTDIR must be new
    let o = run(&["--json".as_ref(), fonts.as_os_str(), out.as_os_str()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(json_of(&o)["refused"].as_str().unwrap().contains("already exists"));
    // a bomb, a zip slip, a program dressed as a font, malware inside: refused, nothing left behind
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("bomb.zip", zip_of(&[("zeros.bin", &vec![0u8; 16 << 20])]), "decompression bomb"),
        ("slip.zip", zip_of(&[("../../evil.txt", b"x")]), "zip slip"),
        ("font.zip", zip_of(&[("Nice.ttf", b"\x7FELF\x02\x01\x01")]), "Nice.ttf: it is named like a .ttf file but it is a Linux program"),
        ("virus.zip", zip_of(&[("readme.txt", &eicar())]), "readme.txt: ClamAV knows it as malware (Eicar-Test-Signature)"),
    ];
    for (name, bytes, want) in cases {
        let a = h.join(name);
        std::fs::write(&a, bytes).unwrap();
        let o2 = h.join(format!("out-{name}"));
        let o = run(&["--json".as_ref(), a.as_os_str(), o2.as_os_str()]);
        assert_eq!(o.status.code(), Some(1), "{name}: {}", String::from_utf8_lossy(&o.stdout));
        let v = json_of(&o);
        assert!(v["refused"].as_str().unwrap().contains(want), "{name}: {v}");
        assert!(!o2.exists(), "{name}: everything written was removed");
        assert!(!h.join("evil.txt").exists());
    }
    // the refusal says what kind it is, and for a limit which one with its numbers
    let refuse = |name: &str, bytes: Vec<u8>, extra: &[&str]| {
        let a = h.join(name);
        std::fs::write(&a, bytes).unwrap();
        let o2 = h.join(format!("big-{name}"));
        let mut args: Vec<&std::ffi::OsStr> = vec!["--json".as_ref()];
        args.extend(extra.iter().copied().map(std::ffi::OsStr::new));
        args.push(a.as_os_str());
        args.push(o2.as_os_str());
        let o = run(&args);
        assert!(!o2.exists() || o.status.success(), "{name}: nothing left after a refusal");
        (o2, o)
    };
    let zeros = zip_of(&[("zeros.bin", &vec![0u8; 16 << 20])]);
    let (_, o) = refuse("ratio.zip", zeros.clone(), &[]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        (v["kind"].as_str(), v["limit"].as_str(), v["max"].as_u64(), v["allowable"].as_bool()),
        (Some("bomb"), Some("ratio"), Some(100), Some(true))
    );
    assert!(v["value"].as_u64().unwrap() > 100 && v["refused"].as_str().unwrap().contains("decompression bomb"), "{v}");
    // --allow-large lifts the ratio limit for that run: the 16 MiB unpack, and each file is still scanned
    let (o2, o) = refuse("ratio-ok.zip", zeros, &["--allow-large"]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let v = json_of(&o);
    assert!(v["refused"].is_null() && v.get("kind").is_none());
    assert_eq!((v["files"][0]["size"].as_u64(), v["files"][0]["verdict"].as_str()), (Some(16 << 20), Some("ok")));
    assert_eq!(std::fs::metadata(o2.join("zeros.bin")).unwrap().len(), 16 << 20);
    // an escaping name, a file named two ways and a malware file stay refused with it, each with its kind
    let (_, o) = refuse("slip-large.zip", zip_of(&[("../../evil.txt", b"x")]), &["--allow-large"]);
    let v = json_of(&o);
    assert_eq!((o.status.code(), v["kind"].as_str()), (Some(1), Some("escape")));
    assert!(v.get("limit").is_none() && v.get("allowable").is_none() && v["refused"].as_str().unwrap().contains("zip slip"), "{v}");
    assert!(!h.join("evil.txt").exists());
    let mut two = zip_of(&[("a.txt", b"x")]);
    let at = two.windows(5).position(|w| w == b"a.txt").unwrap();
    two[at..at + 5].copy_from_slice(b"b.txt");
    let (_, o) = refuse("trick-large.zip", two, &["--allow-large"]);
    let v = json_of(&o);
    assert_eq!((o.status.code(), v["kind"].as_str()), (Some(1), Some("trick")), "{v}");
    let (_, o) = refuse("virus-large.zip", zip_of(&[("readme.txt", &eicar())]), &["--allow-large"]);
    let v = json_of(&o);
    assert_eq!((o.status.code(), v["kind"].as_str()), (Some(1), Some("scan")), "{v}");
    assert!(v["refused"].as_str().unwrap().contains("Eicar-Test-Signature") && v.get("limit").is_none());
    // ClamAV stopped at a limit in one file: a warning on it, and the document says the scan was partial (HEI-100)
    let limits = zip_of(&[("film.mkv", b"STOP-AT-LIMIT"), ("a.txt", b"x")]);
    let (_, o) = refuse("film.zip", limits, &["--allow-large"]);
    let v = json_of(&o);
    assert_eq!((o.status.code(), v["refused"].is_null(), v["scan"].as_str()), (Some(0), true, Some("partial")), "{v}");
    assert_eq!((v["files"][0]["verdict"].as_str(), v["files"][0]["clamav"].as_str()), (Some("warn"), Some("not-fully-scanned")));
    assert_eq!(v["files"][1]["clamav"], "clean");
    // a usage error says "other"
    let o = run(&["--json".as_ref(), "--allow-large".as_ref(), h.join("missing.zip").as_os_str(), h.join("none").as_os_str()]);
    assert_eq!((o.status.code(), json_of(&o)["kind"].as_str()), (Some(2), Some("other")));
    // a tar.gz, in text form
    let mut tar = vec![0u8; 512];
    tar[..5].copy_from_slice(b"a.txt");
    tar[100..107].copy_from_slice(b"0000644");
    tar[124..135].copy_from_slice(b"00000000002");
    tar[156] = b'0';
    tar[257..263].copy_from_slice(b"ustar\0");
    tar[148..156].copy_from_slice(b"        ");
    let sum: u32 = tar.iter().map(|&b| b as u32).sum();
    tar[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    tar.extend_from_slice(b"hi");
    tar.resize(512 * 4, 0);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, &tar).unwrap();
    let tgz = h.join("a.tar.gz");
    std::fs::write(&tgz, gz.finish().unwrap()).unwrap();
    let o = run(&[tgz.as_os_str(), h.join("out-tgz").as_os_str()]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(std::fs::read(h.join("out-tgz/a.txt")).unwrap(), b"hi");
    assert!(String::from_utf8_lossy(&o.stdout).contains("extracted 1 file"));
    assert_eq!(cmd(bin, &h).args(["extract", "only-one-arg"]).status().unwrap().code(), Some(2));
    let _ = std::fs::remove_dir_all(&h);
}

/// A plain tar's entry: its header and content.
fn tar_entry(name: &str, content: &[u8]) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    let (prefix, last) = if name.len() > 100 { name.rsplit_once('/').unwrap() } else { ("", name) };
    h[..last.len()].copy_from_slice(last.as_bytes());
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    h.extend_from_slice(content);
    h.resize(h.len().div_ceil(512) * 512, 0);
    h
}

/// A ZIP of stored entries with a ZIP64 end record, as a ZIP of more than 65,534 files needs one (`zip::Writer` writes none).
fn zip64_of(files: impl Iterator<Item = (String, Vec<u8>)>) -> Vec<u8> {
    let (mut out, mut cd, mut n) = (vec![], vec![], 0u64);
    for (name, content) in files {
        let mut crc = flate2::Crc::new();
        crc.update(&content);
        let at = out.len() as u32;
        // what the two headers share: flags, method, time, date, checksum, both sizes, the name's length, no extra field
        let mut both = vec![0u8; 6];
        both.extend_from_slice(&[0x21, 0]);
        both.extend_from_slice(&crc.sum().to_le_bytes());
        both.extend_from_slice(&(content.len() as u32).to_le_bytes());
        both.extend_from_slice(&(content.len() as u32).to_le_bytes());
        both.extend_from_slice(&(name.len() as u16).to_le_bytes());
        both.extend_from_slice(&[0, 0]);
        out.extend_from_slice(b"PK\x03\x04\x14\0");
        out.extend_from_slice(&both);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&content);
        cd.extend_from_slice(b"PK\x01\x02\x14\x03\x14\0");
        cd.extend_from_slice(&both);
        cd.extend_from_slice(&[0; 6]);
        cd.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        cd.extend_from_slice(&at.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
        n += 1;
    }
    let (cd_at, cd_len) = (out.len() as u64, cd.len() as u64);
    out.extend_from_slice(&cd);
    let end = out.len() as u64;
    out.extend_from_slice(b"PK\x06\x06");
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for v in [n, n, cd_len, cd_at] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(b"PK\x06\x07\0\0\0\0");
    out.extend_from_slice(&end.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\0\0");
    out
}

/// The files of a tar in gzip.
fn tar_gz_of(files: impl Iterator<Item = (String, Vec<u8>)>) -> Vec<u8> {
    let mut t: Vec<u8> = files.flat_map(|(name, content)| tar_entry(&name, &content)).collect();
    t.extend_from_slice(&[0u8; 1024]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &t).unwrap();
    gz.finish().unwrap()
}

/// File `i` of 100,000. A long name in one folder, not a deep one: as much for the worker to keep and to answer (more than an
/// ordinary run's 32 MiB), a fraction of the work for the disk.
fn one_of_many(i: usize) -> (String, Vec<u8>) {
    let name = format!("{:03}-{}/file-{i:06}.js", i % 500, "a-folder-with-a-long-name-too-".repeat(5));
    (name, if i % 1000 == 0 { format!("file {i}").into_bytes() } else { vec![] })
}

/// A folder for them, on the disk: 100,000 files do not belong in a /tmp that is memory.
fn many(name: &str) -> PathBuf {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("hei100-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    base
}

/// HEI-100: an archive of 100,000 files, the most `--allow-large` takes, unpacks in the real worker under its real limits
/// (1 GiB of address space), with names as long as a big source tree's. This one is a ZIP, through the whole command; the
/// tar.gz is a test of its own, so the two run at the same time.
#[test]
fn a_hundred_thousand_files_in_a_zip_unpack_under_the_workers_limits() {
    let base = many("zip");
    let a = base.join("many.zip");
    std::fs::write(&a, zip64_of((0..100_000).map(one_of_many))).unwrap();
    let out = base.join("out");
    let run = |extra: &[&str]| {
        let mut c = cmd(env!("CARGO_BIN_EXE_heimdall-fileguard"), &base);
        c.env("HEIMDALL_CLAMAV", "off").args(["extract", "--json"]).args(extra).arg(&a).arg(&out).output().unwrap()
    };
    // without the flag: a limit, which another run may pass
    let v = json_of(&run(&[]));
    assert_eq!(
        (v["kind"].as_str(), v["limit"].as_str(), v["max"].as_u64(), v["allowable"].as_bool()),
        (Some("bomb"), Some("entries"), Some(10_000), Some(true)),
        "{v}"
    );
    // one file out of it needs no flag: nothing is made of the others (HEI-118)
    let last = one_of_many(99_000).0;
    let o = run(&["--file", &last]);
    assert_eq!((o.status.code(), json_of(&o)["files"][0]["name"].as_str()), (Some(0), Some(last.as_str())));
    assert_eq!(std::fs::read(out.join(&last)).unwrap(), b"file 99000");
    std::fs::remove_dir_all(&out).unwrap();
    let o = run(&["--allow-large"]);
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(0), "{} {}", v["refused"], String::from_utf8_lossy(&o.stderr));
    assert_eq!(v["files"].as_array().unwrap().len(), 100_000);
    assert_eq!(std::fs::read(out.join(one_of_many(99_000).0)).unwrap(), b"file 99000");
    assert!(out.join(one_of_many(99_999).0).is_file());
    let _ = std::fs::remove_dir_all(&base);
}

/// The same as a tar.gz, only the worker, and nothing written (writing and checking 100,000 files is the ZIP's test, and most
/// of its time): what is at its limits here is the tar's reader, the list of files and the answer.
#[test]
fn a_hundred_thousand_files_in_a_tar_gz_unpack_under_the_workers_limits() {
    let base = many("tar");
    let a = base.join("many.tar.gz");
    std::fs::write(&a, tar_gz_of((0..100_000).map(one_of_many))).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_heimdall-fileguard"));
    let o = heimdall_privacy::intake::run_worker(bin, &a, None, &[], None, true);
    assert_eq!((o.refused, o.files.len()), (None, 100_000));
    let last = one_of_many(99_000).0;
    assert_eq!((o.files[99_000].path.as_str(), o.files[99_000].size), (last.as_str(), 10));
    let o = heimdall_privacy::intake::run_worker(bin, &a, None, &[], Some(&last), false);
    assert_eq!((o.refused, o.files.len()), (None, 1), "one file out of it needs no flag");
    let _ = std::fs::remove_dir_all(&base);
}

/// HEI-115: a few KiB that would make 12,400 folders in an ordinary run are refused with a limit a window can show, and Allow
/// helps. A source tree with a folder for each of its files, none of them listed, is not refused.
#[test]
fn an_archive_of_folders_is_refused_and_can_be_allowed() {
    let h = home("folders");
    let run = |archive: &Path, extra: &[&str]| {
        let mut c = cmd(env!("CARGO_BIN_EXE_heimdall-fileguard"), &h);
        c.env("HEIMDALL_CLAMAV", "off").args(["extract", "--json"]).args(extra).arg(archive).arg(h.join("out")).output().unwrap()
    };
    let deep = || (0..200).map(|i| (format!("{i:03}{}/f", "/d".repeat(61)), vec![]));
    let zip: Vec<(String, Vec<u8>)> = deep().collect();
    let zip = zip_of(&zip.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect::<Vec<_>>());
    for (name, bytes) in [("deep.zip", zip), ("deep.tar.gz", tar_gz_of(deep()))] {
        let a = h.join(name);
        std::fs::write(&a, bytes).unwrap();
        let o = run(&a, &[]);
        let v = json_of(&o);
        assert_eq!((o.status.code(), v["kind"].as_str(), v["limit"].as_str()), (Some(1), Some("bomb"), Some("entries")), "{name}: {v}");
        // the 162nd file's folders are the ones too many
        assert_eq!(
            (v["value"].as_u64(), v["max"].as_u64(), v["allowable"].as_bool()),
            (Some(10_044), Some(10_000), Some(true)),
            "{name}: {v}"
        );
        assert_eq!(v["refused"], "it holds more than 10000 folders");
        assert!(!h.join("out").exists(), "{name}: nothing is left");
        let o = run(&a, &["--allow-large"]);
        assert_eq!(o.status.code(), Some(0), "{name}: {}", json_of(&o)["refused"]);
        assert!(h.join("out/199").join("d/".repeat(61)).join("f").is_file());
        std::fs::remove_dir_all(h.join("out")).unwrap();
    }
    let tree = h.join("tree.tar.gz");
    std::fs::write(&tree, tar_gz_of((0..9_900).map(|i| (format!("src/{:02}/{i:04}/mod.rs", i % 99), vec![])))).unwrap();
    let o = run(&tree, &[]);
    assert_eq!((o.status.code(), json_of(&o)["files"].as_array().unwrap().len()), (Some(0), 9_900), "{}", json_of(&o)["refused"]);
    let _ = std::fs::remove_dir_all(&h);
}

/// Everything under a folder, files and folders, by their paths in it.
fn tree(dir: &Path) -> Vec<String> {
    let mut out = vec![];
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            out.push(e.path().strip_prefix(dir).unwrap().display().to_string());
            if e.file_type().unwrap().is_dir() {
                todo.push(e.path());
            }
        }
    }
    out.sort();
    out
}

/// HEI-118: `--file NAME` takes one file out of an archive, by its path in it, out of every format: that file and the folders
/// on its path, scanned as ever, in the same document. What is wrong with the name asked for is an ordinary error.
#[test]
fn one_file_out_of_an_archive() {
    let h = home("one-file");
    let path = clam_stub(&h);
    let run = |args: &[&str], archive: &Path| {
        let mut c = cmd(env!("CARGO_BIN_EXE_heimdall-fileguard"), &h);
        c.env("PATH", &path).env("HEIMDALL_CLAMAV", "clamscan").args(["extract", "--json"]).args(args);
        c.arg("--").arg(archive).arg(h.join("out")).output().unwrap()
    };
    let files: [(&str, &[u8]); 4] =
        [("docs/readme.txt", b"read me"), ("docs/deep/er.txt", b"deep"), ("top.txt", b"top"), ("bad.txt", &eicar())];
    let tar = || {
        let mut t: Vec<u8> = files.iter().flat_map(|(n, b)| tar_entry(n, b)).collect();
        t.extend_from_slice(&[0u8; 1024]);
        t
    };
    let mut archives =
        vec![("a.zip", zip_of(&files)), ("a.tar", tar()), ("a.tar.gz", tar_gz_of(files.iter().map(|(n, b)| (n.to_string(), b.to_vec()))))];
    for (prog, name) in [("xz", "a.tar.xz"), ("zstd", "a.tar.zst"), ("bzip2", "a.tar.bz2")] {
        let plain = h.join("a.plain");
        std::fs::write(&plain, tar()).unwrap();
        match Command::new(prog).arg("-c").arg(&plain).output() {
            Ok(o) if o.status.success() => archives.push((name, o.stdout)),
            _ => eprintln!("one_file_out_of_an_archive: no {prog} here, {name} is not tried"),
        }
    }
    for (name, bytes) in archives {
        let a = h.join(name);
        std::fs::write(&a, bytes).unwrap();
        let o = run(&["--file", "docs/readme.txt"], &a);
        assert_eq!(o.status.code(), Some(0), "{name}: {} {}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        let v = json_of(&o);
        // the document of any extraction, with one file in it and nothing said about the others
        let mut keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["files", "refused", "skipped"], "{name}");
        assert_eq!((v["files"].as_array().unwrap().len(), v["skipped"].as_array().unwrap().len()), (1, 0), "{name}: {v}");
        let f = &v["files"][0];
        let there = std::fs::canonicalize(h.join("out")).unwrap().join("docs/readme.txt");
        assert_eq!((f["name"].as_str(), f["path"].as_str()), (Some("docs/readme.txt"), there.to_str()), "{name}");
        assert_eq!((f["size"].as_u64(), f["verdict"].as_str(), f["clamav"].as_str()), (Some(7), Some("ok"), Some("clean")), "{name}");
        assert_eq!(std::fs::read(&there).unwrap(), b"read me", "{name}");
        assert_eq!(tree(&h.join("out")), ["docs", "docs/readme.txt"], "{name}: nothing else is written");
        std::fs::remove_dir_all(h.join("out")).unwrap();
        // the file itself is still checked
        let o = run(&["--file=bad.txt"], &a);
        let v = json_of(&o);
        assert_eq!((o.status.code(), v["kind"].as_str()), (Some(1), Some("scan")), "{name}: {v}");
        assert!(!h.join("out").exists(), "{name}: nothing is left after a refusal");
        for (asked, says) in [
            ("docs/none.txt", "docs/none.txt is not in the archive"),
            ("readme.txt", "readme.txt is not in the archive"),
            ("docs", "docs is a folder, not a file"),
            ("docs/deep/", "docs/deep is a folder, not a file"),
        ] {
            let o = run(&["--file", asked], &a);
            let v = json_of(&o);
            assert_eq!((o.status.code(), v["kind"].as_str(), v["refused"].as_str()), (Some(2), Some("other"), Some(says)), "{name}: {v}");
            assert!(!h.join("out").exists(), "{name}: nothing is left of {asked}");
        }
    }
    // there twice: of a tar the first was already written when the second came, and it goes again
    let twice = || [("a.txt", b"1"), ("b.txt", b"2"), ("a.txt", b"3")].into_iter();
    let zip = zip_of(&twice().map(|(n, b)| (n, &b[..])).collect::<Vec<_>>());
    for (name, bytes) in [("twice.zip", zip), ("twice.tar.gz", tar_gz_of(twice().map(|(n, b)| (n.to_string(), b.to_vec()))))] {
        let a = h.join(name);
        std::fs::write(&a, bytes).unwrap();
        let o = run(&["--file", "a.txt"], &a);
        let v = json_of(&o);
        assert_eq!((o.status.code(), v["kind"].as_str()), (Some(2), Some("other")), "{name}: {v}");
        assert!(v["refused"].as_str().unwrap().starts_with("a.txt is in the archive twice"), "{name}: {v}");
        assert!(!h.join("out").exists(), "{name}: nothing is left");
    }
    // a bomb beside the file is never unpacked; asked for itself it is refused, and can be allowed, as in any run
    let bomb = h.join("bomb.zip");
    std::fs::write(&bomb, zip_of(&[("zeros.bin", &vec![0u8; 16 << 20]), ("ok.txt", b"ok")])).unwrap();
    assert_eq!(run(&["--file", "ok.txt"], &bomb).status.code(), Some(0));
    assert_eq!(tree(&h.join("out")), ["ok.txt"]);
    std::fs::remove_dir_all(h.join("out")).unwrap();
    let o = run(&["--file", "zeros.bin"], &bomb);
    let v = json_of(&o);
    assert_eq!(
        (o.status.code(), v["kind"].as_str(), v["limit"].as_str(), v["allowable"].as_bool()),
        (Some(1), Some("bomb"), Some("ratio"), Some(true)),
        "{v}"
    );
    assert!(!h.join("out").exists());
    assert_eq!(run(&["--allow-large", "--file", "zeros.bin"], &bomb).status.code(), Some(0));
    assert_eq!(std::fs::metadata(h.join("out/zeros.bin")).unwrap().len(), 16 << 20);
    std::fs::remove_dir_all(h.join("out")).unwrap();
    // a name no archive can hold, no name, and the two ways to choose at once: said before anything is opened or made
    let a = h.join("a.zip");
    for (args, says) in [
        (vec!["--file", "/etc/passwd"], "/etc/passwd is not the path of a file in an archive"),
        (vec!["--file", "../top.txt"], "../top.txt is not the path of a file in an archive"),
        (vec!["--file", ""], "--file needs the path of a file in the archive"),
        (vec!["--file", "top.txt", "--only", "txt"], "--file asks for one file and --only for the files of a kind: only one of the two"),
    ] {
        let o = run(&args, &a);
        let v = json_of(&o);
        assert_eq!((o.status.code(), v["kind"].as_str(), v["refused"].as_str()), (Some(2), Some("other"), Some(says)), "{v}");
        assert!(!h.join("out").exists());
    }
    // in text form too
    let o = cmd(env!("CARGO_BIN_EXE_heimdall-fileguard"), &h)
        .env("HEIMDALL_CLAMAV", "off")
        .args(["extract", "--file", "top.txt"])
        .arg(&a)
        .arg(h.join("out"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("extracted 1 file\n"), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(tree(&h.join("out")), ["top.txt"]);
    let _ = std::fs::remove_dir_all(&h);
}

/// Whether a test may have a mount namespace of its own (`with_mounts`); says so when it is skipped.
fn mounts_allowed(test: &str) -> bool {
    let ok = Command::new("unshare").args(["--map-root-user", "--mount", "true"]).status().is_ok_and(|s| s.success());
    if !ok {
        eprintln!("{test}: skipped, no user namespaces here");
    }
    ok
}

/// Runs a shell script in a mount namespace of its own: what it mounts is seen by nothing else and gone afterwards.
fn with_mounts(h: &Path, script: &str) -> std::process::Output {
    cmd("unshare", h)
        .env("HEIMDALL_CLAMAV", "off")
        .args(["--map-root-user", "--mount", "--propagation", "private", "sh", "-c", script])
        .output()
        .unwrap()
}

/// HEI-102: xz that is not there or does not start says nothing about the archive: kind "write", nothing left; `scan` warns
/// that it did not look inside.
#[test]
fn a_decompressor_that_cannot_start_is_kind_write() {
    if !mounts_allowed("a_decompressor_that_cannot_start_is_kind_write") {
        return;
    }
    if !Path::new("/usr/bin/xz").exists() {
        eprintln!("a_decompressor_that_cannot_start_is_kind_write: skipped, there is no xz here to put something over");
        return;
    }
    let h = home("no-xz");
    let bin = env!("CARGO_BIN_EXE_heimdall-fileguard");
    let (a, out, dud) = (h.join("a.tar.xz"), h.join("out"), h.join("not a program"));
    // never read: its first bytes say what would have to open it
    std::fs::write(&a, b"\xFD7zXZ\0 and more").unwrap();
    std::fs::write(&dud, b"").unwrap();
    for (over_xz, why) in [
        (Path::new("/dev/null"), "xz is not installed, so this archive cannot be opened"),
        (dud.as_path(), "xz could not start: Permission denied (os error 13)"),
    ] {
        let run = |args: String| with_mounts(&h, &format!("mount --bind '{}' /usr/bin/xz || exit 99\n'{bin}' {args}\n", over_xz.display()));
        let o = run(format!("extract --json '{}' '{}'", a.display(), out.display()));
        let v = json_of(&o);
        assert_eq!((o.status.code(), v["kind"].as_str(), v["refused"].as_str()), (Some(1), Some("write"), Some(why)), "{v}");
        assert!(["limit", "value", "max", "allowable"].iter().all(|k| v.get(k).is_none()) && !out.exists(), "{v}");
        let v = json_of(&run(format!("scan --json '{}'", a.display())));
        let text = v.to_string();
        assert!(text.contains("\"warn\"") && text.contains(&format!("Extract would refuse it: {why}")), "{text}");
    }
    let _ = std::fs::remove_dir_all(&h);
}

/// HEI-100 and HEI-102 on a real small disk (a tmpfs of 64 MiB in a mount namespace of the test's own): with `--allow-large`
/// what does not fit is refused before it is written, and what no header told (folders too) stops while the disk has its
/// reserve; a disk that is really full in an ordinary run is kind "write" too. Nothing is left of any of them.
#[test]
fn a_disk_with_too_little_room() {
    if !mounts_allowed("a_disk_with_too_little_room") {
        return;
    }
    let h = home("room");
    let disk = h.join("disk");
    std::fs::create_dir_all(&disk).unwrap();
    let bin = env!("CARGO_BIN_EXE_heimdall-fileguard");
    // what is on the disk afterwards goes to standard error, where the test looks for it
    let run = |archive: &Path, flags: &str| {
        let script = format!(
            "mount -t tmpfs -o size=64m tmpfs '{0}' || exit 99\n'{bin}' extract --json {flags} '{1}' '{0}/out'\nc=$?\necho left: $(ls -A '{0}') >&2\nexit $c\n",
            disk.display(),
            archive.display()
        );
        let o = with_mounts(&h, &script);
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(o.status.code(), Some(1), "{err}");
        assert!(err.lines().any(|l| l.trim() == "left:"), "everything written was removed: {err}");
        let v = json_of(&o);
        assert_eq!(v["kind"], "write", "{v}");
        assert!(["limit", "value", "max", "allowable"].iter().all(|k| v.get(k).is_none()), "{v}");
        v["refused"].as_str().unwrap().to_string()
    };
    let sevens = vec![7u8; 80 << 20];
    let big = h.join("big.zip");
    std::fs::write(&big, zip_of(&[("sevens.bin", &sevens)])).unwrap();
    assert_eq!(
        run(&big, "--allow-large"),
        "the files could not be written: it unpacks to 80 MiB and there is room for 60 MiB on that disk"
    );
    let single = h.join("sevens.bin.gz");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut gz, &sevens).unwrap();
    std::fs::write(&single, gz.finish().unwrap()).unwrap();
    let nearly_full = "the files could not be written: the disk is nearly full (3 MiB are always left free)";
    assert_eq!(run(&single, "--allow-large"), nearly_full);
    // 18,900 folders and empty files, a few KiB to download: 74 MiB on a disk that gives each a block
    let deep = h.join("folders.tar.gz");
    std::fs::write(&deep, tar_gz_of((0..300).map(|i| (format!("{i:03}{}", "/d".repeat(62)), vec![])))).unwrap();
    assert_eq!(run(&deep, "--allow-large"), nearly_full);
    // an ordinary run: 80 MiB that do not pack well are no bomb, the disk is just full
    let noise: Vec<u8> = (0..(80u32 << 20)).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let plain = h.join("noise.zip");
    let mut w = heimdall_privacy::zip::Writer::new(Vec::new());
    w.file(b"noise.bin", &noise, true).unwrap();
    std::fs::write(&plain, w.finish().unwrap()).unwrap();
    assert!(run(&plain, "").starts_with("the files could not be written: No space left on device"));
    let _ = std::fs::remove_dir_all(&h);
}

/// Files that come from elsewhere into the person's own folders (a copy from a drive) are checked too; the folders switch
/// is followed.
#[test]
fn fileguard_watch_checks_the_persons_folders() {
    use std::os::unix::fs::PermissionsExt;
    let h = home("watch-folders");
    let stubs = h.join("stubs");
    std::fs::create_dir_all(&stubs).unwrap();
    let log = h.join("notices.log");
    let stub = stubs.join("notify-send");
    std::fs::write(&stub, format!("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >> '{}'\necho dismiss\n", log.display()))
        .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let docs = h.join("Documents");
    let dl = h.join("Downloads");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::create_dir_all(&dl).unwrap();
    let bin = env!("CARGO_BIN_EXE_heimdall-fileguard");
    let v: serde_json::Value = serde_json::from_slice(&cmd(bin, &h).args(["status", "--json"]).output().unwrap().stdout).unwrap();
    assert!(v["folders"].as_array().unwrap().iter().any(|f| f.as_str().unwrap().ends_with("/Documents")));
    // stopped however the test ends (a failed assertion included)
    struct Stop(std::process::Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _child = Stop(
        cmd(bin, &h)
            .arg("watch")
            .env("PATH", format!("{}:/usr/bin:/bin", stubs.display()))
            .env("HEIMDALL_GAMETIME", h.join("no-such-tool"))
            .env("HEIMDALL_CLAMAV", "off")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let wait_for = |what: &str, secs: u64| {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        while std::time::Instant::now() < end {
            if std::fs::read_to_string(&log).unwrap_or_default().contains(what) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        false
    };
    std::thread::sleep(std::time::Duration::from_millis(500));
    // a "font" that is a program, copied into Documents: refused at once by the light checks
    std::fs::write(docs.join("Nice.ttf"), b"\x7FELF\x02\x01\x01rest").unwrap();
    assert!(wait_for("This file is not safe to use.", 10), "{}", std::fs::read_to_string(&log).unwrap_or_default());
    assert!(wait_for("Nice.ttf: it is named like a .ttf file but it is a Linux program", 1));
    // a ZIP bomb in Downloads: the heavy check (no game running) refuses it
    std::fs::write(dl.join("bomb.zip"), zip_of(&[("zeros.bin", &vec![0u8; 16 << 20])])).unwrap();
    assert!(
        wait_for("bomb.zip: a file inside unpacks to more than 100 times", 15),
        "{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
    // the folders switch off: Documents is no longer watched (Downloads still is)
    std::fs::create_dir_all(h.join(".config/heimdall")).unwrap();
    std::fs::write(h.join(".config/heimdall/privacy.json"), br#"{"folders_guard": false}"#).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    std::fs::write(docs.join("Second.ttf"), b"\x7FELF\x02\x01\x01rest").unwrap();
    assert!(!wait_for("Second.ttf", 4), "Documents is not watched now");
    let v: serde_json::Value = serde_json::from_slice(&cmd(bin, &h).args(["status", "--json"]).output().unwrap().stdout).unwrap();
    assert!(!v["folders"].as_array().unwrap().iter().any(|f| f.as_str().unwrap().ends_with("/Documents")));
    let _ = std::fs::remove_dir_all(&h);
}
