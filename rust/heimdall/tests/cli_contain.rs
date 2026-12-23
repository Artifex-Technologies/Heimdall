//! `heimdalld contain now|emergency|run-request|release` against the Go binary, in fake roots that also have a process and
//! a network namespace of their own: the containment sees and stops only a made-up "sarina" process started in the fake root,
//! talks to no model server, and every systemctl, fuser and nvidia-smi it runs is a fake. Compared: output, exit codes, the
//! lock, the evidence folder (its name and the times in it aside), immunity's store and the tools called.

mod common;
use common::*;
use std::collections::BTreeMap;

fn opts(extra: &str) -> Opts {
    Opts {
        pid: true,
        net: true,
        setup: format!("chown -R 1000:1000 \"$R/home/owner\"\n{extra}"),
        timeout: std::time::Duration::from_secs(150),
        ..Opts::default()
    }
}

/// A made-up Sarina: a shell script named sarina (its command name is the script's), running in the fake root's own
/// process namespace and waited for (a fixed 0.2 s was too short on a busy CI runner). Not a copy of sleep: on Ubuntu
/// 26.04 sleep is uutils' one program for every command, which picks the command by its own name, so a copy named
/// sarina exited at once and stayed behind unreaped.
const SARINA: &str = "printf '#!/bin/sh\\nsleep 300\\n' > \"$R/tmp/sarina\"\nchmod 755 \"$R/tmp/sarina\"\n\
     touch -d '2026-01-02 03:04:05' \"$R/tmp/sarina\"\n(cd \"$R\" && chroot \"$R\" /tmp/sarina </dev/null >/dev/null 2>&1 &)\n\
     for i in $(seq 100); do grep -qsx sarina \"$R\"/proc/[0-9]*/comm && break; sleep 0.1; done\n";

/// The evidence folder: its files and the parts of them that do not change from run to run.
fn evidence(r: &Root) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in r.tree(&["/var/lib/heimdall-evidence"]) {
        // the folder is named by the time
        let parts: Vec<&str> = k.split('/').collect();
        let k = if parts.len() > 4 { format!("/var/lib/heimdall-evidence/T/{}", parts[5..].join("/")) } else { k.clone() };
        let v = if k.ends_with("processes.json")
            || k.contains("/sarina-") && (k.ends_with("/maps") || k.ends_with("/environ") || k.ends_with("open-files"))
        {
            // what ran: compared by command name only (pids, times and maps are the run's own)
            let mut names: Vec<String> = v.lines().filter(|l| l.contains("\"comm\"")).map(|l| l.trim().to_string()).collect();
            names.sort();
            names.join("|")
        } else {
            normalize(&v)
        };
        out.insert(digits(&k), v);
    }
    out
}

/// Numbers (pids, the random part of a temporary folder's name) as one 9.
fn digits(s: &str) -> String {
    let mut out = String::new();
    let mut last_digit = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !last_digit {
                out.push('9');
            }
            last_digit = true;
        } else {
            out.push(c);
            last_digit = false;
        }
    }
    out
}

fn compare(test: &str, build: impl Fn(&Root), args: &[&str], o: &Opts) -> Option<(Out, Out)> {
    let go = go_or_skip(test)?;
    let (rg, rr) = (Root::new(&format!("{test}-go")), Root::new(&format!("{test}-rs")));
    build(&rg);
    build(&rr);
    // both at once: a containment waits a minute before it checks
    let (g, r) = std::thread::scope(|s| {
        let a = s.spawn(|| rg.run(&go, args, o));
        let b = s.spawn(|| rr.run(&rust_bin(), args, o));
        (a.join().unwrap(), b.join().unwrap())
    });
    // the same lines and the same tools, in another order: Sarina is stopped before the evidence is complete (HEI-119)
    let sorted = |s: String| {
        let mut lines: Vec<&str> = s.lines().collect();
        lines.sort_unstable();
        lines.join("\n")
    };
    let n = |o: &Out| Out { code: o.code, stdout: normalize(&o.stdout), stderr: sorted(digits(&normalize(&o.stderr))) };
    assert_same(&format!("{test} {args:?}"), &n(&g), &n(&r));
    let state = |r: &Root| {
        r.tree(&["/etc/heimdall", "/var/lib/heimdall", "/home/owner"])
            .into_iter()
            .map(|(k, v)| (k, normalize(&v)))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(state(&rg), state(&rr), "{test} {args:?}: files differ");
    let imm = |r: &Root| {
        r.tree(&["/var/lib/heimdall-immunity"])
            .into_iter()
            .filter(|(k, _)| !k.ends_with(".gz"))
            .map(|(k, v)| (k, normalize(&v)))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(imm(&rg), imm(&rr), "{test} {args:?}: immunity differs");
    assert_eq!(evidence(&rg), evidence(&rr), "{test} {args:?}: evidence differs");
    let calls = |r: &Root| sorted(digits(&r.calls()));
    assert_eq!(calls(&rg), calls(&rr), "{test} {args:?}: tools called differ");
    Some((g, r))
}

fn trust(r: &Root) {
    r.write("/etc/heimdall/contain.json", r#"{"auto_contain": true, "auto_emergency": false}"#);
}

#[test]
fn contain_usage_root_and_release_as_go() {
    let none = |_: &Root| {};
    for args in [
        &["contain", "now", "--frob"][..],
        &["contain", "emergency"],
        &["contain", "emergency", "--reason", "x"],
        &["contain", "release"],
        &["contain", "run-request"],
    ] {
        compare("contain-basic", none, args, &opts(""));
        compare("contain-user", none, args, &Opts { root: false, ..opts("") });
    }
    // a lock, a held file of the containment proven by the inventory, one not proven
    let locked = |r: &Root| {
        r.write(
            "/etc/heimdall/contained",
            "{\n  \"since\": \"2026-11-01T00:00:00Z\",\n  \"reason\": \"x\",\n  \"level\": \"contained\"\n}\n",
        );
        r.write("/home/owner/a.sh", format!("#!/bin/sh\n{}\n", "a".repeat(80)));
    };
    compare("contain-release", locked, &["contain", "release"], &opts(""));
    // run-request: none, unreadable, empty reason, automatic containment off
    for (req, cfg) in [("{", true), (r#"{"reason":"   "}"#, true), (r#"{"reason":5}"#, true), (r#"{"reason":"a planted skill"}"#, false)] {
        let b = |r: &Root| {
            r.write("/var/lib/heimdall/contain-request.json", req);
            if cfg {
                trust(r);
            }
        };
        compare("contain-req", b, &["contain", "run-request"], &opts(""));
    }
}

#[test]
fn containment_and_emergency_as_go() {
    let b = |r: &Root| {
        trust(r);
        r.write(
            "/var/lib/heimdall/contain-request.json",
            format!(r#"{{"time":"2026-11-10T20:00:00Z","reason":"{}","auto":false}}"#, "ż".repeat(200)),
        );
        r.write("/home/owner/.sarina/sessions/s1.json", r#"{"session_id":"s1","messages":[]}"#);
        r.write("/etc/heimdall/config.json", r#"{"agent_session_dir":"/var/lib/sarina/sessions"}"#);
        r.write("/var/lib/sarina/sessions/s2.json", r#"{"session_id":"s2","messages":[]}"#);
    };
    let (g, _) = compare("contain-run", b, &["contain", "run-request"], &opts(SARINA)).unwrap_or_default();
    if go_bin().is_some() {
        assert!(g.stderr.contains("stopped Sarina: sarina (") && g.stderr.contains("containment held"), "{g:?}");
    }
    compare("contain-emergency", |_| {}, &["contain", "emergency", "--yes", "--reason", "test"], &opts(SARINA));
}

/// Another account's file system whose program never answers (HEI-119), mounted at the folder in MUTE_AT: one file, "page", can be
/// opened; its content, and everything else, is asked for in vain. `mute` starts this one of the test program itself. It ends with
/// the fake root, and with it everybody's wait: so whoever waits there is another process.
#[test]
#[ignore = "a helper of the tests below, which they start"]
fn a_mute_file_system() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let Ok(at) = std::env::var("MUTE_AT") else { return };
    let mut fuse = std::fs::File::options().read(true).write(true).open("/dev/fuse").unwrap();
    let options = std::ffi::CString::new(format!("fd={},rootmode=40000,user_id=0,group_id=0", fuse.as_raw_fd())).unwrap();
    let to = std::ffi::CString::new(at.clone()).unwrap();
    // SAFETY: every string ends with a NUL and outlives the call
    let r = unsafe { libc::mount(c"mute".as_ptr(), to.as_ptr(), c"fuse".as_ptr(), 0, options.as_ptr().cast()) };
    assert_eq!(r, 0, "mount: {}", std::io::Error::last_os_error());
    // the answers of <linux/fuse.h>, a number for each 32 bits
    let page = [&[2, 0, 0, 0, 600, 0, 600, 0, 0, 0, 2, 0, 4096, 0, 8, 0][..], &[0; 9], &[libc::S_IFREG | 0o644, 1, 0, 0, 0, 4096, 0]];
    let mut b = vec![0u8; 64 << 10];
    loop {
        let n = fuse.read(&mut b).unwrap();
        let answer = match b[4] {
            1 if &b[40..n] == b"page\0" => page.concat(),
            14 => vec![0; 4],
            15 => {
                std::fs::write(format!("{at}.ready"), "").unwrap();
                continue;
            }
            22 => vec![], // (no extended attributes)
            26 => [&[7, 31, 0, 0, 0, 4096][..], &[0; 10]].concat(),
            _ => continue,
        };
        let mut out = Vec::from((16 + 4 * answer.len() as u32).to_ne_bytes());
        out.extend(if answer.is_empty() { -libc::ENOSYS } else { 0 }.to_ne_bytes());
        out.extend(&b[8..16]);
        out.extend(answer.iter().flat_map(|x| x.to_ne_bytes()));
        fuse.write_all(&out).unwrap();
    }
}

/// A process whose memory nobody can look at: one thread reads that page through /proc/self/mem, which holds the lock of the whole
/// address space, and another waits to change it, so whoever comes after waits too.
#[test]
#[ignore = "a helper of the tests below, which they start"]
fn a_process_nobody_can_look_at() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    let Ok(at) = std::env::var("MUTE_AT") else { return };
    let soon = || std::thread::sleep(std::time::Duration::from_millis(20));
    let page = loop {
        // (a file of the folder itself until it is mounted: none)
        match std::fs::File::open(format!("{at}/page")) {
            Ok(f) => break f,
            Err(_) => soon(),
        }
    };
    // SAFETY: new memory, which only the kernel reads
    let map = |f: i32, flags| unsafe { libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_PRIVATE | flags, f, 0) as u64 };
    let there = map(page.as_raw_fd(), 0);
    let memory = std::fs::File::open("/proc/self/mem").unwrap();
    std::thread::spawn(move || memory.read_at(&mut [0], there));
    while std::fs::metadata(format!("{at}.ready")).is_err() {
        soon();
    }
    map(-1, libc::MAP_ANONYMOUS);
    unreachable!("it waits there");
}

/// Both, at /home/mallory; the file system's program is $MUTE.
fn mute() -> String {
    let me = std::env::current_exe().unwrap().display().to_string();
    let start = format!("\"$R/home/mallory\" '{me}' --ignored --exact");
    format!(
        "mkdir \"$R/home/mallory\"\nMUTE_AT={start} a_mute_file_system </dev/null >/dev/null 2>&1 &\nMUTE=$!\n\
         MUTE_AT={start} a_process_nobody_can_look_at </dev/null >/dev/null 2>&1 &\n\
         for i in $(seq 100); do [ -e \"$R/home/mallory.ready\" ] && break; sleep 0.1; done\n[ -e \"$R/home/mallory.ready\" ]\n"
    )
}

/// HEI-119 (the Rust heimdalld only: Go waits for ever): a file system that never answers, a process nobody can look at, a tool that
/// hangs, and a Sarina who waits there herself. She is stopped within seconds all the same, that counts as held, and the evidence
/// has the rest and says what is missing. The emergency step gets to the restart.
#[test]
fn nothing_another_account_holds_up_keeps_sarina_running() {
    // sarina-voice runs a program of her own (a shell), outside the packages
    let voice = "cp /bin/bash \"$R/tmp/sarina-voice\"\n\
         (chroot \"$R\" /tmp/sarina-voice -c 'read x < /home/mallory/never' </dev/null >/dev/null 2>&1 &)\n\
         for i in $(seq 100); do grep -qsE '^[0-9]+ \\(sarina-voice\\) D' \"$R\"/proc/[0-9]*/stat && break; sleep 0.1; done\n";
    let watch = "date +%s > \"$R/tmp/begun\"\n(while grep -qsE '^[0-9]+ \\(sarina\\) [^ZX]' \"$R\"/proc/[0-9]*/stat; do sleep 0.1; done; \
         date +%s > \"$R/tmp/gone\") </dev/null >/dev/null 2>&1 &\n";
    let o = Opts { setup: format!("{}{SARINA}{voice}{watch}", mute()), ..opts("") };
    let run = |args: &[&str]| {
        let r = Root::new("contain-mute");
        trust(&r);
        r.write("/var/lib/heimdall/contain-request.json", r#"{"reason":"a planted skill"}"#);
        r.write("/home/owner/.sarina/sessions/s1.json", "{}");
        r.tool("nvidia-smi", "[ \"$1\" = --gpu-reset ] || sleep 300\n");
        let out = r.run(&rust_bin(), args, &o);
        assert!(out.stderr.contains("; 3 things did not answer in time (notes.json names them)"), "{out:?}");
        let when = |p: &str| r.read_str(p).trim().parse::<u64>().unwrap();
        let ran_for = when("/tmp/gone") - when("/tmp/begun");
        assert!(ran_for < 30, "Sarina ran for {ran_for} seconds more");
        (r, out)
    };
    let ((r, out), (e, emergency)) = std::thread::scope(|s| {
        let a = s.spawn(|| run(&["contain", "run-request"]));
        let b = s.spawn(|| run(&["contain", "emergency", "--yes"]));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(out.code, 0, "{out:?}");
    assert!(out.stderr.contains("stopped Sarina: sarina (") && out.stderr.contains(", sarina-voice ("), "{out:?}");
    assert!(out.stderr.contains("containment held"), "{out:?}");
    assert!(emergency.stderr.contains("graphics card reset") && e.calls().contains("systemctl reboot"), "{emergency:?}");

    let saved = evidence(&r);
    let file = |name: &str| saved.get(&format!("/var/lib/heimdall-evidence/T/{name}")).cloned().unwrap_or_default();
    let notes = file("notes.json");
    for told in [
        "processes.json: the command line of ",
        "graphics.txt: no answer",
        "sessions in /home/mallory/.sarina/sessions: no answer",
        "held: /tmp/sarina-voice (",
    ] {
        assert!(notes.contains(told), "{told}: {notes}");
    }
    assert_eq!(file("processes.json").matches("cli_contain-").count(), 2, "{saved:?}");
    assert_eq!(file("sarina-processes.json").matches("comm").count(), 2, "{saved:?}");
    assert!(file("files-index.json").contains("/home/owner/.sarina/sessions/s1.json"), "{saved:?}");
    assert!(saved.contains_key("/var/lib/heimdall-evidence/T/journal.txt"), "{saved:?}");
}

/// HEI-119: a file on such a file system is waited for with a word (here until its program ends, else for five minutes).
#[test]
fn a_hold_says_that_nothing_answers() {
    let r = Root::new("hold-mute");
    let end = "(sleep 13; kill -KILL $MUTE) </dev/null >/dev/null 2>&1 &\n";
    let o = Opts { setup: format!("{}{end}", mute()), ..opts("") };
    let out = r.run(&rust_bin(), &["immunity", "hold", "--reason", "x", "/home/mallory/never"], &o);
    assert_eq!(out.code, 1, "{out:?}");
    assert!(out.stderr.contains("heimdalld immunity: no answer yet from the file system the file is on"), "{out:?}");
    assert!(out.stderr.contains("lstat /home/mallory/never: "), "{out:?}");
}
