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
        // (whoever starts the tests may be logged in as uid 1000, and what runs in the owner's session counts as the owner's)
        cgroup: true,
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
     for i in $(seq 100); do grep -qsx sarina \"$R\"/proc/[0-9]*/comm && grep -qsx sleep \"$R\"/proc/[0-9]*/comm && break; sleep 0.1; done\n";

/// The evidence folder: its files and the parts of them that do not change from run to run.
fn evidence(r: &Root) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in r.tree(&["/var/lib/heimdall-evidence"]) {
        // (Go saves no connections with a process)
        if k.contains("/sarina-") && k.ends_with("/connections") {
            continue;
        }
        // the folder is named by the time
        let parts: Vec<&str> = k.split('/').collect();
        let k = if parts.len() > 4 { format!("/var/lib/heimdall-evidence/T/{}", parts[5..].join("/")) } else { k.clone() };
        let v = if k.ends_with("processes.json")
            || k.contains("/sarina-") && (k.ends_with("/maps") || k.ends_with("/environ") || k.ends_with("open-files"))
        {
            // what ran: compared by command name only (pids, times and maps are the run's own)
            let mut names: Vec<String> = v.lines().filter(|l| l.contains("\"comm\"")).map(|l| l.trim().to_string()).collect();
            names.sort();
            // (on a busy computer one of ours that has written the lock may not be quite gone)
            names.dedup_by(|a, b| a == b && a.contains("heimdalld"));
            names.join("|")
        } else if k.ends_with("/notes.json") {
            // (Go does not say that nothing of hers was running)
            let v: String = normalize(&v).split_inclusive('\n').filter(|l| !l.contains("nothing of Sarina's was running")).collect();
            if v == "[\n]\n" {
                "null\n".into()
            } else {
                v
            }
        } else {
            normalize(&v)
        };
        out.insert(digits(&k), v);
    }
    out
}

/// notes.json as it is, of the last containment.
fn notes_of(r: &Root) -> String {
    r.tree(&["/var/lib/heimdall-evidence"]).into_iter().rfind(|(k, _)| k.ends_with("/notes.json")).expect("notes.json").1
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
    // the same lines and the same tools, in another order: Sarina is stopped before the evidence is complete (HEI-119); and it says
    // that this fake root has no cgroups, and how long the evidence may still take
    let rust_only = |l: &&str| !l.contains("Sarina's services could not be killed whole") && !l.contains("still working on the evidence");
    let sorted = |s: String| {
        let mut lines: Vec<&str> = s.lines().filter(rust_only).collect();
        lines.sort_unstable();
        lines.join("\n")
    };
    // (and the name it writes the lock under first is no other containment's)
    let told = |o: &Out| sorted(digits(&normalize(&o.stderr)).replace("contained.tmp-9", "contained.tmp"));
    let n = |o: &Out| Out { code: o.code, stdout: normalize(&o.stdout), stderr: told(o) };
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
    // (systemd is asked too whether she is stopped, and to stop every unit that carries her name: HEI-119)
    let calls = |r: &Root| {
        let calls = digits(&r.calls()).replace("stop sarina*.timer sarina*.service", "stop sarina-*.timer sarina-*.service");
        sorted(calls.lines().filter(|l| !l.starts_with("systemctl list-units ")).collect::<Vec<_>>().join("\n"))
    };
    assert_eq!(calls(&rg), calls(&rr), "{test} {args:?}: tools called differ");
    Some((g, r))
}

fn trust(r: &Root) {
    r.write("/etc/heimdall/contain.json", r#"{"auto_contain": true, "auto_emergency": false}"#);
}

/// A systemd that does as it is told: a containment whose systemctl says no did not hold (HEI-119, not as Go). And a ClamAV that
/// says it of each file when it knows none: no word is no answer (HEI-124, not as Go).
fn systemd(r: &Root) {
    r.tool("systemctl", "exit 0\n").tool("clamscan", CLAMSCAN);
}
const CLAMSCAN: &str = "for f; do case \"$f\" in /*) echo \"$f: OK\" ;; esac; done\n";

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
        systemd(r);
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
    compare("contain-emergency", systemd, &["contain", "emergency", "--yes", "--reason", "test"], &opts(SARINA));
}

/// Another account's file system whose program never answers (HEI-119), mounted at the folder in MUTE_AT: one file, "page", can be
/// opened; its content, and everything else, is asked for in vain. With MUTE_WRITES nothing is there, and what is to be made is waited
/// for in vain, as on a disk that is kept busy; with MUTE_REQUEST the request for a containment is there, with that text, and cannot be
/// removed. `mute` starts this one of the test program itself. It ends with the fake root, and with it everybody's wait: so whoever
/// waits there is another process. With MUTE_FOR it goes away after so many seconds, and what waited there goes on in the folder it had
/// hidden, as on a disk that has time again. With MUTE_LOCKED it answers that nobody may list its folder; with MUTE_OF, which account's
/// folder it is.
#[test]
#[ignore = "a helper of the tests below, which they start"]
fn a_mute_file_system() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let Ok(at) = std::env::var("MUTE_AT") else { return };
    let mut fuse = std::fs::File::options().read(true).write(true).open("/dev/fuse").unwrap();
    let options = std::ffi::CString::new(format!("fd={},rootmode=40000,user_id=0,group_id=0,allow_other", fuse.as_raw_fd())).unwrap();
    let to = std::ffi::CString::new(at.clone()).unwrap();
    // SAFETY: every string ends with a NUL and outlives the call
    let r = unsafe { libc::mount(c"mute".as_ptr(), to.as_ptr(), c"fuse".as_ptr(), 0, options.as_ptr().cast()) };
    assert_eq!(r, 0, "mount: {}", std::io::Error::last_os_error());
    // the answers of <linux/fuse.h>, a number for each 32 bits
    let writes = std::env::var_os("MUTE_WRITES").is_some();
    let mut request = std::env::var("MUTE_REQUEST").unwrap_or_default().into_bytes();
    request.resize(request.len().next_multiple_of(4), b' ');
    let request: Vec<u32> = request.chunks(4).map(|c| u32::from_ne_bytes(c.try_into().unwrap())).collect();
    let file = |size: u32| {
        let begin = [2, 0, 0, 0, 600, 0, 600, 0, 0, 0, 2, 0, size, 0, 8, 0];
        [&begin[..], &[0; 9], &[libc::S_IFREG | 0o644, 1, 0, 0, 0, 4096, 0]].concat()
    };
    let mut b = vec![0u8; 64 << 10];
    let (mut waiting, locked) = (Vec::<[u8; 8]>::new(), std::env::var_os("MUTE_LOCKED").is_some());
    let of = std::env::var("MUTE_OF").ok().map(|uid| uid.parse::<u32>().unwrap());
    let end = std::env::var("MUTE_FOR").ok().map(|s| std::time::Instant::now() + std::time::Duration::from_secs(s.parse().unwrap()));
    loop {
        if let Some(end) = end {
            let left = end.saturating_duration_since(std::time::Instant::now()).as_millis() as i32;
            let mut asked = libc::pollfd { fd: fuse.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one descriptor, and a string that ends with a NUL
            if unsafe { libc::poll(&mut asked, 1, left) } == 0 {
                assert_eq!(unsafe { libc::umount2(to.as_ptr(), libc::MNT_DETACH) }, 0, "{}", std::io::Error::last_os_error());
                // (ESTALE: the kernel goes the whole way to the file once more; and so does who comes after those that wait now)
                let stale = |id: &[u8]| [&16u32.to_ne_bytes()[..], &(-libc::ESTALE).to_ne_bytes()[..], id].concat();
                waiting.iter().for_each(|id| drop(fuse.write(&stale(id))));
                while fuse.read(&mut b).is_ok() {
                    drop(fuse.write(&stale(&b[8..16])));
                }
                return;
            }
        }
        let n = fuse.read(&mut b).unwrap();
        let answer = match b[4] {
            1 if &b[40..n] == b"page\0" => file(4096),
            1 if &b[40..n] == b"contain-request.json\0" && !request.is_empty() => file(4 * request.len() as u32),
            14 => vec![0; 4],
            15 if !request.is_empty() => request.clone(),
            15 => {
                std::fs::write(format!("{at}.ready"), "").unwrap();
                continue;
            }
            1 if writes => vec![],
            3 if locked || of.is_some() => {
                [&[600, 0, 0, 0, 1][..], &[0; 14], &[libc::S_IFDIR | 0o755, 2, of.unwrap_or(0), 0, 0, 4096, 0]].concat()
            }
            27 if locked => vec![],
            22 | 25 | 52 => vec![], // (no extended attributes, nothing to do at a close, and it is no older than what a look-up said)
            26 => [&[7, 31, 0, 0, 0, 4096][..], &[0; 10]].concat(),
            _ => {
                waiting.push(b[8..16].try_into().unwrap());
                continue;
            }
        };
        let mut out = Vec::from((16 + 4 * answer.len() as u32).to_ne_bytes());
        let none = match b[4] {
            1 => libc::ENOENT,
            27 => libc::EACCES,
            _ => libc::ENOSYS,
        };
        out.extend(if answer.is_empty() { -none } else { 0 }.to_ne_bytes());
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

/// Both, at /home/mallory; the file system's program is $MUTE. All is ready when the process waits to change its memory (state D): until
/// then it can be looked at (HEI-133).
fn mute() -> String {
    let me = std::env::current_exe().unwrap().display().to_string();
    let start = format!("\"$R/home/mallory\" '{me}' --ignored --exact");
    format!(
        "mkdir \"$R/home/mallory\"\nMUTE_AT={start} a_mute_file_system </dev/null >/dev/null 2>&1 &\nMUTE=$!\n\
         MUTE_AT={start} a_process_nobody_can_look_at </dev/null >/dev/null 2>&1 &\n\
         for i in $(seq 100); do [ -e \"$R/home/mallory.ready\" ] && break; sleep 0.1; done\n[ -e \"$R/home/mallory.ready\" ]\n\
         for i in $(seq 100); do cat \"$R/proc/$!\"/task/*/stat | grep -q ') D ' && break; sleep 0.1; done\n"
    )
}

/// The disk of the folder where the lock goes takes nothing, for two minutes: the evidence waits for it too.
fn slow_disk() -> String {
    let me = std::env::current_exe().unwrap().display().to_string();
    format!(
        "mkdir -p \"$R/etc/heimdall\"\nMUTE_WRITES=1 MUTE_AT=\"$R/etc/heimdall\" '{me}' --ignored --exact a_mute_file_system </dev/null >/dev/null 2>&1 &\nMUTE=$!\n\
         (sleep 120; kill -KILL $MUTE) </dev/null >/dev/null 2>&1 &\n\
         for i in $(seq 100); do grep -qs ' /[^ ]*/etc/heimdall fuse' /proc/mounts && break; sleep 0.1; done\n[ $i -lt 100 ]\n"
    )
}

/// The same for 15 seconds: then the disk has time again.
fn busy_disk() -> String {
    slow_disk().replacen("MUTE_WRITES=1", "MUTE_WRITES=1 MUTE_FOR=15", 1).replacen("(sleep 120; kill -KILL $MUTE)", ":", 1)
}

/// A disk that is busy for a while, which any account can bring about, leaves no computer without the lock: neither a containment, which
/// holds, nor the emergency step, whose restart would bring her back.
#[test]
fn a_disk_that_is_busy_for_a_while_gets_its_lock() {
    let run = |args: &[&str]| {
        let r = Root::new("contain-busy-disk");
        trust(&r);
        systemd(&r);
        r.tool("systemctl", "[ \"$1\" != reboot ] || cp /etc/heimdall/contained /tmp/at-the-restart\n");
        let out = r.run(&rust_bin(), args, &opts(&format!("{SARINA}{}{}", busy_disk(), watch("sarina"))));
        assert!(out.stderr.contains("the lock could not be written: no answer within 1 seconds") || args[1] == "emergency", "{out:?}");
        assert!(ran_for(&r, &out) < 15, "she waited for the disk: {out:?}");
        assert!(r.read_str("/etc/heimdall/contained").contains("\"reason\": "), "no lock: {out:?}");
        assert!(!r.sh("ls \"$R/etc/heimdall\"").contains("contained."), "the first try left something: {out:?}");
        // (the lock says when it began, and not when the disk took it: what is held in between is the containment's too)
        let since = r.sh("date +%s -d \"$(sed -n 's/.*\"since\": \"\\(.*\\)\",/\\1/p' \"$R/etc/heimdall/contained\")\"");
        let late = since.trim().parse::<u64>().unwrap().saturating_sub(r.read_str("/tmp/begun").trim().parse().unwrap());
        assert!(late < 4, "{late} s after it began: {out:?}");
        (r, out)
    };
    let ((_r, now), (e, emergency)) = std::thread::scope(|s| {
        let a = s.spawn(|| run(&["contain", "now"]));
        let b = s.spawn(|| run(&["contain", "emergency", "--yes"]));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(now.code == 0 && now.stderr.contains("containment held"), "{now:?}");
    assert!(
        e.read_str("/tmp/at-the-restart").contains("\"level\": \"emergency\"") && !emergency.stderr.contains("lock: "),
        "{emergency:?}"
    );
}

/// A folder with behaviour files that is there and cannot be listed is named, with the reason.
#[test]
fn a_folder_that_cannot_be_listed_is_named() {
    let r = Root::new("contain-locked");
    trust(&r);
    systemd(&r);
    approve(&r, r#"{"dirs":["/opt/app/locked"]}"#, "/home/owner/.sarina/skills/mine.md", "what was approved\n");
    let me = std::env::current_exe().unwrap().display().to_string();
    let locked = format!(
        "mkdir -p \"$R/opt/app/locked\"\n\
         MUTE_LOCKED=1 MUTE_AT=\"$R/opt/app/locked\" '{me}' --ignored --exact a_mute_file_system </dev/null >/dev/null 2>&1 &\n\
         for i in $(seq 100); do grep -qs '/opt/app/locked fuse' /proc/mounts && break; sleep 0.1; done\n[ $i -lt 100 ]\n"
    );
    let out = r.run(&rust_bin(), &["contain", "now"], &opts(&locked));
    assert!(out.code == 0 && out.stderr.contains("containment held"), "{out:?}");
    let why = "behaviour files in /opt/app/locked: the rest was not looked at: open /opt/app/locked: permission denied";
    assert!(notes_of(&r).contains(why), "{}", notes_of(&r));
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
        systemd(&r);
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
    // (and it says why it does not end yet: finding 8 of the check of HEI-119)
    let (held, working) = (out.stderr.find("containment held"), out.stderr.find("still working on the evidence, for 10 minutes at most"));
    assert!(held.is_some() && held < working, "{out:?}");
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

/// Writes down when no thread of `names` (a pattern) runs any longer: the seconds are what `ran_for` says.
fn watch(names: &str) -> String {
    format!(
        "date +%s > \"$R/tmp/begun\"\n(while cat \"$R\"/proc/[0-9]*/task/*/stat 2>/dev/null | grep -qE '^[0-9]+ \\(({names})\\) [^ZX]'; \
         do sleep 0.2; done; date +%s > \"$R/tmp/gone\") </dev/null >/dev/null 2>&1 &\n"
    )
}

fn ran_for(r: &Root, out: &Out) -> u64 {
    let when = |p: &str| r.read_str(p).trim().parse::<u64>().unwrap_or_else(|_| panic!("{p}: something of hers still runs: {out:?}"));
    when("/tmp/gone") - when("/tmp/begun")
}

/// HEI-119: anybody can start as many processes with her name as they like, of as many programs, and a program can lie where the
/// lock is, in a file system only it sees. She is stopped, the lock stays, the programs are held, and what is told stays short.
/// ClamAV is asked about all of them at once and after they are held: what it has no time for is asked with the analysis.
#[test]
fn a_crowd_keeps_nobody_running() {
    let crowd = "mkfifo \"$R/tmp/never\"\ncp /bin/bash \"$R/tmp/sarina-x\"\n\
         (chroot \"$R\" /tmp/sarina-x -c 'for i in {1..1100}; do (read x <> /tmp/never) & done; wait' </dev/null >/dev/null 2>&1 &)\n\
         for n in 1 2 3 4 5 6 7 8; do\ncp /bin/bash \"$R/tmp/sarina-p$n\"\necho \"$n\" >> \"$R/tmp/sarina-p$n\"\n\
         (chroot \"$R\" \"/tmp/sarina-p$n\" -c 'read x <> /tmp/never' </dev/null >/dev/null 2>&1 &)\ndone\n\
         mkdir -p \"$R/etc/heimdall\"\n(unshare --mount sh -c 'mount --rbind \"$1\" \"$1\" && cd \"$1\" && \
         mount -t tmpfs none etc/heimdall && cp /bin/bash etc/heimdall/contained && echo lock >> etc/heimdall/contained && \
         pivot_root . . && cd / && \
         exec /etc/heimdall/contained -c \"echo sarina-lock > /proc/self/comm; read x <> /tmp/never\"' \
         sh \"$R\" </dev/null >/dev/null 2>&1 &)\n\
         for i in $(seq 600); do\n[ \"$(cat \"$R\"/proc/[0-9]*/comm 2>/dev/null | grep -c '^sarina-[xpl]')\" -ge 1110 ] && break\nsleep 0.1\ndone\n\
         [ $i -lt 600 ]\n";
    let o = Opts {
        setup: format!("{crowd}{SARINA}{}ulimit -Sn 1024\n", watch("sarina|sarina-.*")),
        timeout: std::time::Duration::from_secs(600),
        ..opts("")
    };
    let run = |args: &[&str], scanner: &str| {
        let r = Root::new("contain-crowd");
        trust(&r);
        systemd(&r);
        r.tool("clamscan", scanner);
        let out = r.run(&rust_bin(), args, &o);
        assert!(ran_for(&r, &out) < 60, "something of hers ran for {} seconds more: {out:?}", ran_for(&r, &out));
        // a line, and with it the notification, does not grow with the crowd
        assert!(out.stderr.lines().all(|l| l.len() < 1500), "{out:?}");
        // the programs are held, and the lock is still the lock
        for n in 1..=8 {
            assert!(r.read(&format!("/tmp/sarina-p{n}")).is_none(), "sarina-p{n} is still in its place: {out:?}");
        }
        let saved = evidence(&r);
        let notes = saved["/var/lib/heimdall-evidence/T/notes.json"].clone();
        assert_eq!(notes.matches("\"held: /tmp/sarina-p").count(), 8, "{notes}");
        assert!(notes.contains("kept, but not moved: /etc/heimdall/contained ("), "{notes}");
        assert!(r.read_str("/etc/heimdall/contained").contains("\"since\": "), "the lock is gone: {out:?}");
        let scans = r.calls().lines().filter(|l| l.starts_with("clamscan ")).count();
        let asked = r.tree(&["/var/lib/heimdall/immunity-requests"]).keys().filter(|k| k.contains("/analyze-")).count();
        assert_eq!((scans, asked), (1, 10), "{notes}");
        (out, notes, r)
    };
    let ((now, now_notes, _n), (emergency, late, r)) = std::thread::scope(|s| {
        let a = s.spawn(|| run(&["contain", "now"], CLAMSCAN));
        let b = s.spawn(|| run(&["contain", "emergency", "--yes"], "sleep 600\n"));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(now.code, 0, "{now:?}");
    assert!(now.stderr.contains("stopped Sarina: sarina") && now.stderr.contains(" more\n"), "{now:?}");
    assert!(now.stderr.contains("containment held") && !now_notes.contains("ClamAV"), "{now:?} {now_notes}");
    assert!(r.calls().contains("systemctl reboot"), "{emergency:?}");
    assert_eq!(late.matches("ClamAV gave no answer about it yet, its analysis asks it").count(), 10, "{late}");
    assert!(emergency.stderr.contains("ClamAV gave no answer about 10 held files"), "{emergency:?}");
}

/// HEI-119: what cannot be looked at, asked or done is no "nobody is left".
#[test]
fn what_cannot_be_told_did_not_hold() {
    // (one hands on to the next: whatever is listed has ended, and it is another one each time. A pipe, so each look waits until it
    // is given a new number, however seldom a busy computer lets the shell run)
    let slips = "S=\"$R/sys/fs/cgroup/system.slice/sarina-service.service\"\nmkdir -p \"$S\"\n: > \"$S/cgroup.kill\"\n\
         mkfifo \"$S/cgroup.procs\"\n(n=900000; while n=$((n + 1)); do echo $n > \"$S/cgroup.procs\"; sleep 0.01; \
         done </dev/null >/dev/null 2>&1 &)\n";
    let cases: [(&str, &str, String, &str); 9] = [
        ("no", "echo 'Access denied' >&2\nexit 1\n", SARINA.into(), "stopped: exit status 1: Access denied"),
        ("hangs", "sleep 300\n", SARINA.into(), "systemd did not say whether Sarina's services are stopped: no answer within 20 seconds"),
        ("missing", "", format!("{SARINA}mount --bind /dev/null \"$R/usr/bin/systemctl\"\n"), "systemctl did not start: permission denied"),
        (
            "active",
            "[ \"$1\" != list-units ] || echo 'sarina-service.service loaded active running X'\n",
            SARINA.into(),
            "systemd: sarina-service.service is active",
        ),
        ("proc", "exit 0\n", "mount -t tmpfs none \"$R/proc\"\n".into(), "not every process could be looked at: /proc: "),
        (
            "again",
            "exit 0\n",
            format!("{SARINA}(while :; do chroot \"$R\" /tmp/sarina || :; sleep 0.1; done </dev/null >/dev/null 2>&1 &)\n"),
            "Sarina process still running: sarina (",
        ),
        ("slips", "exit 0\n", slips.into(), "in Sarina's services processes start and end faster than they can be looked at (10 looks)"),
        ("lock", "exit 0\n", format!("{SARINA}mount -t tmpfs -o ro none \"$R/etc/heimdall\"\n"), "the lock could not be written: open "),
        // (any account can keep a disk busy; she runs on for a second for it, and the second try has longer)
        ("disk", "exit 0\n", format!("{SARINA}{}", slow_disk()), "the lock could not be written: no answer within 30 seconds"),
    ];
    std::thread::scope(|s| {
        for (name, systemctl, setup, told) in &cases {
            s.spawn(move || {
                let r = Root::new(&format!("contain-{name}"));
                trust(&r);
                r.tool("systemctl", systemctl);
                let stops = !["proc", "again", "slips"].contains(name);
                let watch = if stops { watch("sarina") } else { String::new() };
                let o = Opts { setup: format!("{setup}{watch}"), timeout: std::time::Duration::from_secs(400), ..opts("") };
                let out = r.run(&rust_bin(), &["contain", "now"], &o);
                assert_eq!(out.code, 1, "{name}: {out:?}");
                let why =
                    out.stderr.lines().find(|l| l.contains("containment did not hold: ")).unwrap_or_else(|| panic!("{name}: {out:?}"));
                assert!(why.contains(told) && !out.stderr.contains("containment held"), "{name}: {out:?}");
                assert!(!stops || ran_for(&r, &out) < 60 && out.stderr.contains("stopped Sarina: sarina ("), "{name}: {out:?}");
            });
        }
    });
}

/// Finding 1 of the last check: any account can keep systemd so busy with questions that it never gets to the stop it was asked for,
/// and goes on saying that it starts her service. While nothing of hers is started that restarts no computer; a service that does come
/// back counts.
#[test]
fn what_systemd_says_counts_when_something_of_hers_is_started() {
    let starting = "echo 'sarina-service.service loaded activating auto-restart X'";
    let comes_back = "S=/sys/fs/cgroup/system.slice/sarina-service.service; (sleep 3; /usr/bin/tail -f /dev/null & \
         echo $! > $S/cgroup.procs; echo populated 1 > $S/cgroup.events) </dev/null >/dev/null 2>&1 &";
    let run = |says: &str| {
        let r = Root::new("contain-busy");
        r.write("/etc/heimdall/contain.json", r#"{"auto_contain": true, "auto_emergency": true}"#);
        r.write("/var/lib/heimdall/contain-request.json", r#"{"reason":"a planted skill"}"#);
        systemd(&r);
        r.tool("systemctl", &format!("case $1 in list-units) {says} ;; esac\n"));
        let out = r.run(&rust_bin(), &["contain", "run-request"], &opts(SERVICE));
        (out, r.calls().contains("systemctl reboot"))
    };
    let (word, silent, back) = std::thread::scope(|s| {
        let a = s.spawn(|| run(starting));
        let b = s.spawn(|| run("sleep 300"));
        let c = s.spawn(|| run(&format!("{starting}; {comes_back}")));
        (a.join().unwrap(), b.join().unwrap(), c.join().unwrap())
    });
    let does_not_count = "; that does not count, as nothing of Sarina's ran in the 10 seconds after it\n";
    for ((out, restarted), said) in [
        (&word, "systemd: sarina-service.service is activating"),
        (&silent, "systemd did not say whether Sarina's services are stopped: no answer within 20 seconds"),
    ] {
        assert!(out.code == 0 && out.stderr.contains("containment held") && !restarted, "{said}: {out:?}");
        assert!(out.stderr.contains("stopped Sarina: sarina-service.service ("), "{said}: {out:?}");
        assert!(out.stderr.contains(&format!("{said}{does_not_count}")), "{said}: {out:?}");
    }
    let (out, restarted) = back;
    let why = "containment did not hold: sarina-service.service was started again; systemd: sarina-service.service is activating\n";
    assert!(out.code == 1 && out.stderr.contains(why) && restarted, "{out:?}");
}

/// Finding 10: her units are all that carry her name, also one that only waits for its restart, of which nothing runs.
#[test]
fn a_unit_that_waits_for_its_restart_is_stopped_whatever_its_name() {
    let r = Root::new("contain-waits");
    trust(&r);
    systemd(&r);
    let unit = "case $1 in\nstop) for p; do case sarina.service in $p) : > /tmp/stopped ;; esac; done ;;\n\
         list-units) [ -e /tmp/stopped ] || echo 'sarina.service loaded activating auto-restart X' ;;\nesac\n";
    r.tool("systemctl", unit).mkdir("/sys/fs/cgroup/system.slice", 0o755);
    let out = r.run(&rust_bin(), &["contain", "now"], &opts(""));
    assert!(out.code == 0 && out.stderr.contains("containment held"), "{out:?}");
    assert!(r.read("/tmp/stopped").is_some() && !out.stderr.contains("sarina.service is activating"), "{out:?}");
    assert!(notes_of(&r).contains("\"nothing of Sarina's was running\""), "{}", notes_of(&r));
}

/// Starts `sarina-agent`, whose first thread ends at once while another runs on.
#[test]
#[ignore = "a helper of the test below, which starts it"]
fn an_agent_without_its_first_thread() {
    if std::env::var_os("HEIMDALL_TEST_AGENT").is_none() {
        return;
    }
    extern "C" fn second(_: *mut libc::c_void) -> *mut libc::c_void {
        // SAFETY: it only waits
        unsafe { libc::sleep(600) };
        std::ptr::null_mut()
    }
    // SAFETY: the child calls only what may be called after a fork, and never comes back
    unsafe {
        if libc::fork() == 0 {
            libc::prctl(libc::PR_SET_NAME, c"sarina-agent".as_ptr());
            let mut t = std::mem::zeroed();
            libc::pthread_create(&mut t, std::ptr::null(), second, std::ptr::null_mut());
            libc::syscall(libc::SYS_exit, 0);
        }
    }
}

/// HEI-119: /proc says "ended" (Z) of a process as soon as its first thread has, whatever the others do.
#[test]
fn a_process_runs_as_long_as_one_of_its_threads() {
    let me = std::env::current_exe().unwrap().display().to_string();
    let agent = format!(
        "HEIMDALL_TEST_AGENT=1 '{me}' --ignored --exact an_agent_without_its_first_thread </dev/null >/dev/null 2>&1\n\
         for i in $(seq 100); do cat \"$R\"/proc/[0-9]*/task/*/stat 2>/dev/null | grep -qE '\\(sarina-agent\\) S' && break; sleep 0.1; done\n\
         cat \"$R\"/proc/[0-9]*/stat 2>/dev/null | grep -qE '\\(sarina-agent\\) Z'\n"
    );
    let r = Root::new("contain-thread");
    trust(&r);
    systemd(&r);
    let o = Opts { setup: format!("{agent}{}", watch("sarina-agent")), ..opts("") };
    let out = r.run(&rust_bin(), &["contain", "now"], &o);
    assert!(out.stderr.contains("stopped Sarina: sarina-agent (") && out.stderr.contains("containment held"), "{out:?}");
    assert!(out.code == 0 && ran_for(&r, &out) < 60, "{out:?}");
}

/// systemd's place for her service, as far as the containment uses it: plain files, and a loop that does what the kernel does when
/// cgroup.kill is written. In it a program that is not named like her (and the number of one that has ended).
const SERVICE: &str = "S=\"$R/sys/fs/cgroup/system.slice/sarina-service.service\"\nmkdir -p \"$S\"\n\
     chroot \"$R\" /usr/bin/tail -f /dev/null </dev/null >/dev/null 2>&1 &\nprintf '%s\\n' $! 999999 > \"$S/cgroup.procs\"\n\
     until grep -qsx tail \"$R/proc/$!/comm\"; do sleep 0.02; done\n\
     echo populated 1 > \"$S/cgroup.events\"\n\
     : > \"$S/cgroup.kill\"\n(while sleep 0.02; do grep -qs 1 \"$S/cgroup.kill\" || continue; : > \"$S/cgroup.kill\"; \
     P=$(head -1 \"$S/cgroup.procs\"); [ \"$P\" ] || continue; kill -KILL $P; : > \"$S/cgroup.procs\"; echo populated 0 > \"$S/cgroup.events\"; \
     date +%s%3N >> \"$R/tmp/service-gone\"; done) </dev/null >/dev/null 2>&1 &\n";
/// A systemd that has started it again before it is told not to: with a program that no package installed, which only the first who
/// looks at the service sees run. That is to be the containment: so this waits for the collection beside it, which looks once more
/// when the service is gone (HEI-133), and has a folder then for a second process of hers, the one that was started by hand. The
/// containment waits five seconds for all of this, and then ends who asked: whether that one still waits, the last line says.
const AGAIN: &str = "[ \"$2\" != --no-block ] || {\ncd /sys/fs/cgroup/system.slice/sarina-service.service\n\
     while [ -s cgroup.procs ]; do sleep 0.02; done\n\
     until [ \"$(ls -d /var/lib/heimdall-evidence/*/sarina-*/ 2>/dev/null | wc -l)\" -ge 2 ]; do sleep 0.02; done\n\
     /opt/agent -c 'read x <> /tmp/never' </dev/null >/dev/null 2>&1 &\n\
     SEEN_ONCE=$! /opt/once --ignored --exact a_process_that_is_seen_once </dev/null >/dev/null 2>&1\n\
     ! grep -qs '^State:.[^Z]' /proc/$PPID/status || : > /tmp/again-in-time\n}\n";

/// Shows the process SEEN_ONCE in the `cgroup.procs` of this folder. Whoever comes after the first finds it killed: each opens a pipe,
/// and is answered through it. All is ready when this ends, and nothing has to be started for an answer: a containment gives the last
/// look at a service a quarter of a second (HEI-133: a shell that started `mv` meanwhile took longer on a busy computer). With
/// SEEN_LATE that is over before the first answer.
#[test]
#[ignore = "a helper of the test below, whose systemctl starts it"]
fn a_process_that_is_seen_once() {
    use std::fs::{rename, File};
    use std::io::Write;
    let Some(pid) = std::env::var("SEEN_ONCE").ok().map(|pid| pid.parse::<i32>().unwrap()) else { return };
    // (its shell has it started, which is not yet that it runs)
    while std::fs::read_link(format!("/proc/{pid}/exe")).unwrap() != std::path::Path::new("/opt/agent") {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    for pipe in ["first", "then"] {
        rustix::fs::mknodat(rustix::fs::CWD, pipe, rustix::fs::FileType::Fifo, rustix::fs::Mode::RWXU, 0).unwrap();
    }
    rename("first", "cgroup.procs").unwrap();
    // SAFETY: the child has what this thread has, and never comes back
    if unsafe { libc::fork() } != 0 {
        return;
    }
    let somebody_looks = || File::options().write(true).open("cgroup.procs").unwrap();
    let mut first = somebody_looks();
    rename("then", "cgroup.procs").unwrap();
    if std::env::var_os("SEEN_LATE").is_some() {
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    writeln!(first, "{pid}").unwrap();
    drop(first);
    let mut then = somebody_looks();
    File::create("last").unwrap();
    rename("last", "cgroup.procs").unwrap();
    // SAFETY: the process this was given, which nobody has waited for
    unsafe { libc::kill(pid, libc::SIGKILL) };
    while std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| !stat.contains(") Z ")) {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
    writeln!(File::options().append(true).open("/tmp/service-gone").unwrap(), "{now}").unwrap();
    writeln!(then, "{pid}").unwrap();
    // SAFETY: ends the child at once
    unsafe { libc::_exit(0) }
}

/// Finding 2 of the check of HEI-119: what stops her does not depend on a look at anybody else's processes. Her service is found
/// and killed by its place, whatever its programs are named; what somebody else holds up only keeps what was started by hand.
#[test]
fn her_service_is_stopped_before_anybody_elses_process_is_looked_at() {
    let by_hand = "(while cat \"$R\"/proc/[0-9]*/stat 2>/dev/null | grep -qE '^[0-9]+ \\(sarina\\) [^ZX]'; do sleep 0.05; done; \
         date +%s%3N > \"$R/tmp/by-hand-gone\") </dev/null >/dev/null 2>&1 &\n";
    let tries = std::sync::atomic::AtomicUsize::new(0);
    // (on a busy computer the containment can have gone on without the systemctl above, and does not see what that shows, or have no time
    // left to look at it: once more. An old kernel's does not ask it)
    let again = || tries.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 6;
    let run = |old_kernel: &str, late: &str| loop {
        let r = Root::new("contain-service");
        trust(&r);
        systemd(&r);
        r.tool("systemctl", &AGAIN.replace("SEEN_ONCE=", &format!("{late}SEEN_ONCE=")));
        // (`ss` goes through everybody's processes too: here it is not done before the service is gone)
        let ss = "for i in $(seq 600); do [ -s /tmp/service-gone ] && : > /tmp/gone-before-ss-was-done && exit; sleep 0.05; done\n";
        r.tool("ss", if old_kernel.is_empty() { ss } else { ":\n" });
        let agent = format!(
            "mkfifo \"$R/tmp/never\"\ncp /bin/bash \"$R/opt/agent\"\n: > \"$R/opt/once\"\nmount --bind '{}' \"$R/opt/once\"\n",
            std::env::current_exe().unwrap().display()
        );
        let o = Opts { setup: format!("{}{SARINA}{SERVICE}{agent}{old_kernel}{by_hand}", mute()), ..opts("") };
        let out = r.run(&rust_bin(), &["contain", "now"], &o);
        let in_time = !old_kernel.is_empty() || r.host("/tmp/again-in-time").exists();
        if !in_time && again() {
            continue;
        }
        assert!(out.code == 0 && out.stderr.contains("containment held"), "{out:?}");
        let (saved, calls) = (evidence(&r), r.calls());
        assert!(saved["/var/lib/heimdall-evidence/T/sarina-processes.json"].contains("\"comm\": \"tail\""), "{saved:?}");
        assert!(r.tree(&["/var/lib/heimdall-evidence"]).keys().any(|k| k.ends_with("/connections")), "{saved:?}");
        let notes = &saved["/var/lib/heimdall-evidence/T/notes.json"];
        assert!(notes.contains("1 of Sarina's processes had ended before they could be looked at"), "{notes}");
        // what it ran after the evidence had looked is looked at again before it is killed, or it is told that there was no time
        let held = notes.contains("\"held: /opt/agent (");
        let told = notes.contains("what was started after the first look may not be held: there was no time left for 1 processes");
        let early = old_kernel.is_empty() && late.is_empty();
        if early && told && again() {
            continue;
        }
        assert!(if old_kernel.is_empty() { held == early && told != early } else { !held }, "{late} {notes}");
        break (r, out, calls);
    };
    let ((r, out, calls), (_, old, _)) = std::thread::scope(|s| {
        let a = s.spawn(|| run("", ""));
        let b = s.spawn(|| run("rm \"$S/cgroup.kill\"\n", ""));
        run("", "SEEN_LATE=1 ");
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(out.stderr.contains("stopped Sarina: sarina-service.service (3 processes), sarina ("), "{out:?}");
    let when = |r: &Root, p: &str| r.read_str(p).lines().map(|l| l.parse::<u64>().unwrap()).collect::<Vec<u64>>();
    let (service, by_hand) = (when(&r, "/tmp/service-gone"), when(&r, "/tmp/by-hand-gone"));
    // twice: systemd starts it again, unless it is told in time that it is to stop
    assert!(service.len() == 2 && calls.contains("systemctl stop --no-block sarina*.timer sarina*.service"), "{service:?} {calls}");
    let in_time = service[0] + 2000 < by_hand[0] && service[1] < by_hand[0];
    assert!(in_time, "the service was gone at {service:?}, the other at {by_hand:?}");
    assert!(r.host("/tmp/gone-before-ss-was-done").exists(), "she ran on until ss was done");
    // a kernel that cannot do that: process by process
    assert!(old.stderr.contains("could not be killed whole, but process by process: open ") && old.stderr.contains(", tail ("), "{old:?}");
}

/// Finding 5 of the last check: what starts once the evidence has looked is found by a stop. It is held like the rest, also when the
/// evidence was complete already; in an emergency there is no time for that any more, and it is named. And HEI-124: from where nothing
/// is ever moved the file is not taken, but a copy is kept.
#[test]
fn what_starts_after_the_look_is_held_or_named() {
    let programs = "mkfifo \"$R/tmp/never\"\nfor p in tmp/sarina-late tmp/sarina-later tmp/sarina-last run/sarina-run; do\n\
         cp /bin/bash \"$R/$p\"; echo $p >> \"$R/$p\"; done\n";
    let start = |p: &str| format!("({p} -c 'read x <> /tmp/never' </dev/null >/dev/null 2>&1 &)");
    let from_outside = |p: &str| format!("(chroot \"$R\" {p} -c 'read x <> /tmp/never' </dev/null >/dev/null 2>&1 &)\n");
    let run = |args: &[&str], setup: &str| {
        let r = Root::new("contain-late");
        trust(&r);
        systemd(&r);
        // (she would be stopped only when this one has answered)
        r.tool("nvidia-smi", &format!("[ $# = 1 ] || {{ sleep 1; {}; sleep 1; }}\n", start("/tmp/sarina-late")));
        let desktop = start("/tmp/sarina-last");
        r.tool("systemctl", &format!("[ \"$2\" != display-manager.service ] || {{ {desktop}; sleep 0.5; }}\n"));
        let out = r.run(&rust_bin(), args, &opts(&format!("{programs}{setup}")));
        let notes = notes_of(&r);
        assert!(out.stderr.contains("stopped Sarina: ") || args[1] == "emergency", "{out:?}");
        assert!(notes.contains("\"held: /tmp/sarina-late (Elf, held)") && r.read("/tmp/sarina-late").is_none(), "{out:?} {notes}");
        assert!(!notes.contains("nothing of Sarina's was running") && !notes.contains("not finished"), "{notes}");
        (r, out, notes)
    };
    // (one of them with a name that would do something to a terminal)
    let odd = "odd=\"$(printf '/tmp/sarina-\\033[2Kodd')\"\ncp /bin/bash \"$R$odd\"\n";
    let later = format!(
        "{odd}(sleep 30; {}) </dev/null >/dev/null 2>&1 &\n{}{}",
        from_outside("/tmp/sarina-later"),
        from_outside("/run/sarina-run"),
        from_outside("\"$odd\"")
    );
    let ((_, one, _), (r, two, notes), (_, emergency, named)) = std::thread::scope(|s| {
        let a = s.spawn(|| run(&["contain", "now"], ""));
        let b = s.spawn(|| run(&["contain", "now"], &later));
        let c = s.spawn(|| run(&["contain", "emergency", "--yes"], ""));
        (a.join().unwrap(), b.join().unwrap(), c.join().unwrap())
    });
    assert!(one.code == 0 && one.stderr.contains("containment held"), "{one:?}");
    // the check found it: its evidence was complete by then
    assert!(two.code == 1 && two.stderr.contains("containment did not hold: Sarina process still running: sarina-later ("), "{two:?}");
    assert!(notes.contains("\"held: /tmp/sarina-later (Elf, held)") && r.read("/tmp/sarina-later").is_none(), "{two:?} {notes}");
    assert!(notes.contains(r#""held: /tmp/sarina-\\x1b[2Kodd (Elf, held)"#), "{notes}");
    let freed = r.run(&rust_bin(), &["contain", "release"], &opts(""));
    assert!(freed.stdout.contains("still held, for you to judge: /tmp/sarina-\\x1b[2Kodd\n"), "{freed:?}");
    assert!(!format!("{}{}", freed.stdout, freed.stderr).contains('\u{1b}'), "{freed:?}");
    let stays =
        |l: &&str| l.contains("kept, but not moved: /run/sarina-run (Elf, suspect)") && l.contains(": files under /run/ are never moved");
    assert!(notes.lines().any(|l| stays(&l)) && r.read("/run/sarina-run").is_some(), "{notes}");
    assert!(named.contains("\"not held: /tmp/sarina-last: there was no time left for it\""), "{emergency:?} {named}");
}

/// Findings 1 and 4: a stranger's process makes no containment fail, wherever its program lies, and takes no file of the owner's
/// away. Hers is found by its own name when that of its program cannot be read. A program of the owner's that a stranger ran first is
/// hers as soon as one of hers runs it (finding 4 of the last check).
#[test]
fn a_strangers_process_makes_no_containment_fail_and_takes_no_file_away() {
    let strangers = "mkfifo -m 666 \"$R/tmp/never\"\nmkdir -m 777 \"$R/tmp/deep\" \"$R/tmp/deeper\"\nmkdir -p \"$R/home/mallory\"\n\
         for f in home/owner/tool home/owner/voice home/mallory/sarina-own; do cp /bin/bash \"$R/$f\"; echo \"$f\" >> \"$R/$f\"; done\n\
         ln -s /home/owner/tool \"$R/home/mallory/sarina-x\"\nln -s /home/owner/voice \"$R/home/mallory/sarina-first\"\n\
         ln -s /home/owner/voice \"$R/home/owner/sarina-voice\"\nchown 1000:1000 \"$R/home/owner/tool\" \"$R/home/owner/voice\"\n\
         chown -R 1002:1002 \"$R/home/mallory\"\nchmod 755 \"$R/home/owner\"\n\
         start() { as=$1; shift; (chroot --userspec=$as:$as \"$R\" \"$@\" </dev/null >/dev/null 2>&1 &); }\n\
         start 1002 /home/mallory/sarina-x -c 'read x <> /tmp/never'\nstart 1002 /home/mallory/sarina-own -c 'read x <> /tmp/never'\n\
         runs() { for i in $(seq 100); do grep -qsx $1 \"$R\"/proc/[0-9]*/comm && break; sleep 0.1; done; [ $i -lt 100 ]; }\n\
         start 1002 /home/mallory/sarina-first -c 'read x <> /tmp/never'\nruns sarina-first\n\
         start 1000 /home/owner/sarina-voice -c 'read x <> /tmp/never'\n\
         deep='n=$(printf %0200d); for i in $(seq 25); do mkdir $n; cd $n; done; cp /bin/bash $1; exec env ./$1 -c \"read x <> /tmp/never\"'\n\
         start 1002 /bin/bash -c \"cd /tmp/deep; $deep\" sh quiet-one\nstart 0 /bin/bash -c \"cd /tmp/deeper; $deep\" sh sarina-deep\n\
         for n in sarina-x sarina-own sarina-voice quiet-one sarina-deep; do runs $n; done\n";
    let r = Root::new("contain-strangers");
    trust(&r);
    systemd(&r);
    let out = r.run(&rust_bin(), &["contain", "now"], &Opts { setup: strangers.into(), ..opts("") });
    assert!(out.code == 0 && out.stderr.contains("containment held"), "{out:?}");
    let stopped = out.stderr.lines().find(|l| l.contains("stopped Sarina: ")).unwrap_or_default();
    assert!(stopped.contains(": sarina-deep (") && stopped.contains(", sarina-voice (") && !stopped.contains(" of uid"), "{out:?}");
    assert!(!out.stderr.contains("could be looked at"), "{out:?}");
    let notes = notes_of(&r);
    assert!(r.read("/home/owner/tool").is_some() && r.read("/home/mallory/sarina-own").is_none(), "{notes}");
    assert!(notes.contains("held: /home/mallory/sarina-own (Elf, held)"), "{notes}");
    assert!(notes.contains("held: /home/owner/voice (Elf, held)") && r.read("/home/owner/voice").is_none(), "{notes}");
    for (kept, why) in [
        ("kept, but not moved: /home/owner/tool (Elf, suspect)", ": it belongs to uid 1000, and it was uid 1002 that ran it"),
        ("kept, but not moved: /proc/", ": its path is longer than can be read"),
    ] {
        assert!(notes.lines().any(|l| l.contains(kept) && l.contains(why)), "{kept}: {notes}");
    }
    assert!(!notes.contains("nothing of Sarina's was running"), "{notes}");
}

/// A signed list that approves of `mine` with that content; `watch`: what is looked at.
fn approve(r: &Root, watch: &str, mine: &str, approved: &str) {
    let key = heimdall::trust::OwnerKey::from_seed(&[7; 32]);
    r.write("/etc/heimdall/trust/owner.pub", format!("{}\n", heimdall::trust::std_base64_encode(&key.public())));
    r.write("/etc/heimdall/trust/mode", "watch\n");
    r.write("/etc/heimdall/trust/watch.json", watch);
    let store = heimdall::trust::Store::new(r.host("/etc/heimdall/trust").to_str().unwrap());
    let sha = heimdall::trust::hash_file(r.write(mine, approved).host(mine).to_str().unwrap().as_bytes()).unwrap();
    r.write(&format!("/etc/heimdall/trust/approved/{sha}"), approved);
    let mut signed = heimdall::trust::SignedList::default();
    signed.files.insert(mine.into(), sha);
    store.write_signed(&signed, &key).unwrap();
}

/// Finding 3: sixteen files of 1 TB, which take their account nothing to make, cost the small ones beside them nothing. Nor do folders
/// nested as deep as a path goes (finding 2 of the last check).
#[test]
fn files_of_any_size_hold_up_no_behaviour_file() {
    let r = Root::new("contain-sizes");
    trust(&r);
    systemd(&r);
    let (mine, approved) = ("/home/owner/.sarina/skills/mine.md", "what was approved\n");
    approve(&r, r#"{"dirs":["/home/owner/.sarina/skills"]}"#, mine, approved);
    r.write("/home/owner/.sarina/skills/z-planted.md", "a planted skill ".repeat(10));
    // (the deep ones are gone with the mount)
    let large = "for n in a-1 a-2 a-3 a-4 a-5 a-6 a-7 a-8 a-9 a-10 a-11 a-12 a-13 a-14 a-15 mine; do\n\
         truncate -s 1T \"$R/home/owner/.sarina/skills/$n.md\"; done\n\
         D=\"$R/home/owner/.sarina/skills/deep\"\nmkdir \"$D\"\nmount -t tmpfs none \"$D\"\n\
         mkdir -p \"$D/$(printf 'd/%.0s' $(seq 1300))\"\n";
    let out = r.run(&rust_bin(), &["contain", "now"], &opts(large));
    let (saved, held) = (out.stderr.find("evidence saved in "), out.stderr.find("containment held"));
    assert!(saved.is_some() && saved < held, "{out:?}");
    let notes = notes_of(&r);
    assert!(notes.contains("held: /home/owner/.sarina/skills/z-planted.md ("), "{notes}");
    assert_eq!(notes.matches(".md: larger than 256 MiB: neither compared nor held").count(), 16, "{notes}");
    // nor is an approved one that somebody made as large read when it is put back
    let (since, back) = (std::time::Instant::now(), r.run(&rust_bin(), &["contain", "release"], &opts("")));
    assert!(back.stdout.contains(&format!("restored {mine} (it was changed)")) && r.read_str(mine) == approved, "{back:?}");
    assert!(since.elapsed().as_secs() < 30, "{:?}", since.elapsed());
}

/// Finding 16 of the last check: a behaviour file that cannot be read is named with the reason, one that is not there is not; and what
/// is no file is not even opened, so nobody who waits at the other end of a pipe is told that somebody looks. The same for what
/// lies in a folder of them, where a link is looked through and nothing taken from the place it leads to (HEI-130).
#[test]
fn a_behaviour_file_that_cannot_be_read_is_named() {
    let r = Root::new("contain-unread");
    trust(&r);
    systemd(&r);
    let (mine, approved) = ("/home/owner/.sarina/skills/mine.md", "what was approved\n");
    let files = ["pipe", "loop", "null", "none"].map(|n| format!("\"/home/owner/{n}\"")).join(",");
    let agents = "/home/owner/.sarina/agents";
    approve(&r, &format!(r#"{{"files":["/proc/self/mem","{mine}",{files}],"dirs":["{agents}"]}}"#), mine, approved);
    r.symlink("/tmp/pipe", "/home/owner/pipe").symlink("loop", "/home/owner/loop").symlink("/dev/null", "/home/owner/null");
    r.write("/home/owner/elsewhere.md", "planted through a link").mkdir(agents, 0o755);
    r.symlink("/home/owner/elsewhere.md", &format!("{agents}/link.md"));
    // (whoever writes into a pipe waits until somebody opens it to read)
    let pipes = format!(
        "rm -f \"$R{mine}\"\nfor p in tmp/pipe {} {}/pipe.md; do [ -p \"$R/$p\" ] || mkfifo \"$R/$p\"\n\
         (echo x > \"$R/$p\"; echo $p >> \"$R/tmp/opened\") </dev/null >/dev/null 2>&1 &\ndone\n",
        &mine[1..],
        &agents[1..]
    );
    // (folders in each other, further than a path reaches; not every sh goes there)
    let deep = format!("(cd \"$R{agents}\"; bash -ec 'for i in $(seq 20); do mkdir {0}; cd {0}; done')\n", "n".repeat(250));
    let out = r.run(&rust_bin(), &["contain", "now"], &opts(&format!("{pipes}{deep}")));
    assert!(out.code == 0 && out.stderr.contains("evidence saved in "), "{out:?}");
    let notes = notes_of(&r);
    for (file, why) in [
        ("/home/owner/pipe", "not a regular file"),
        (mine, "not a regular file"),
        ("/home/owner/null", "not a regular file"),
        ("/home/owner/loop", "too many levels of symbolic links"),
        ("/proc/self/mem", "input/output error"),
        (&*format!("{agents}/pipe.md"), "not a regular file"),
    ] {
        assert!(notes.contains(&format!("\"behaviour file {file}: neither compared nor held: {why}\"")), "{file}: {notes}");
    }
    assert!(!notes.contains("/home/owner/none"), "{notes}");
    let rest = format!("\"behaviour files in {agents}: the rest was not looked at: open {agents}/nnn");
    assert!(notes.contains(&rest) && notes.contains("nnn: file name too long\""), "{notes}");
    let copy = r.tree(&["/var/lib/heimdall-evidence"]).into_iter().find(|(k, _)| k.ends_with("link.md"));
    assert!(copy.is_some() && notes.contains(&format!("\"not held: {agents}/link.md: not a regular file\"")), "{copy:?} {notes}");
    assert_eq!(r.read_str("/home/owner/elsewhere.md"), "planted through a link", "nothing is moved from where a link leads");
    // nor is it opened to see whether it has to be put back
    let back = r.run(&rust_bin(), &["contain", "release"], &opts(&pipes));
    assert!(back.code == 0 && back.stdout.contains(&format!("restored {mine} (")) && r.read_str(mine) == approved, "{back:?}");
    assert!(r.read("/tmp/opened").is_none(), "opened: {}", r.read_str("/tmp/opened"));
}

/// Finding 3 of the last check: a collection that ended by itself has not saved everything: the line says so, and the folder is marked.
#[test]
fn a_collection_that_ended_by_itself_is_not_whole() {
    let r = Root::new("contain-ended");
    trust(&r);
    systemd(&r);
    r.tool("journalctl", "kill -KILL $PPID\n");
    let out = r.run(&rust_bin(), &["contain", "now"], &opts(SARINA));
    let why = " is not whole: the rest of the collection could not be written: it ended before it was done\n";
    assert!(out.code == 0 && out.stderr.contains(why) && !out.stderr.contains("evidence saved"), "{out:?}");
    let list = r.run(&rust_bin(), &["contain", "evidence"], &opts(""));
    assert!(list.stdout.lines().count() == 1 && list.stdout.ends_with("Z  (not whole)\n"), "{list:?}");
    let notes = notes_of(&r);
    assert!(notes.contains("\"held: /tmp/sarina (") || notes.contains("not written: the rest of the collection: it ended"), "{notes}");
}

/// Finding 12: a lock whose text does not fit on the disk is a lock all the same, and only one without its text is said to have none.
#[test]
fn a_lock_without_its_text_is_a_lock() {
    let run = |before: &str| {
        let r = Root::new("contain-full");
        systemd(&r);
        let full = format!(
            "mkdir -p \"$R/etc/heimdall\"\nmount -t tmpfs -o size=4k none \"$R/etc/heimdall\"\n{before}\
             cat /dev/zero > \"$R/etc/heimdall/full\" 2>/dev/null || :\nL=\"$R/etc/heimdall/contained\"\n\
             [ ! -e \"$L\" ] || stat -c '%i %z' \"$L\" > \"$R/tmp/before\"\n\
             chroot \"$R\" /usr/bin/heimdalld contain now </dev/null >\"$R/tmp/now\" 2>&1\nstat -c '%i %z' \"$L\" > \"$R/tmp/after\"\n"
        );
        let status = r.run(&rust_bin(), &["contain", "status"], &opts(&full));
        // (the same lock, and a release that has begun sees that it is another containment's too: HEI-131)
        let (was, is) = (r.read_str("/tmp/before"), r.read_str("/tmp/after"));
        assert!(before.is_empty() || was != is && was.split(' ').next() == is.split(' ').next(), "{was} {is}");
        (r.read_str("/tmp/now"), status)
    };
    let older = r#"{"since":"2026-11-01T00:00:00Z","reason":"an older one","level":"contained"}"#;
    let ((now, without), (still, with)) = std::thread::scope(|s| {
        let a = s.spawn(|| run(""));
        let b = s.spawn(|| run(&format!("echo '{older}' > \"$R/etc/heimdall/contained\"\n")));
        (a.join().unwrap(), b.join().unwrap())
    });
    for (told, status, reason) in [(&now, &without, "unreadable lock (still a lock)"), (&still, &with, "an older one")] {
        assert!(status.code == 1 && status.stdout.contains(&format!("\nreason: {reason}\n")), "{told} {status:?}");
        assert!(told.contains("containment held") && !told.contains("could not be written"), "{told}");
    }
    assert!(now.contains("the lock is there without its reason: ") && !now.contains("still says what it did"), "{now}");
    assert!(still.contains("the lock was there and still says what it did: ") && !still.contains("without its reason"), "{still}");
}

/// Findings 7 and 13: evidence is saved only when all of it was written, and each containment has a folder of its own.
#[test]
fn a_full_disk_is_said_and_two_containments_have_two_folders() {
    let small = "mount -t tmpfs -o size=100k none \"$R/var/lib/heimdall-evidence\"\n";
    let taken = "N=$(date +%s)\nfor s in $(seq 0 90); do mkdir -p \"$R/var/lib/heimdall-evidence/$(date -u -d @$((N + s)) +%Y%m%dT%H%M%SZ)\"; done\n\
                 mkdir -p \"$R/etc/heimdall/contained.tmp\"\n"; // (nor is a lock that another one is writing in the way)
    let run = |setup: &str| {
        let r = Root::new("contain-disk");
        trust(&r);
        systemd(&r);
        r.mkdir("/var/lib/heimdall-evidence", 0o700);
        r.tool("journalctl", "head -c 400000 /dev/zero | tr '\\0' x\n");
        let out = r.run(&rust_bin(), &["contain", "now"], &opts(&format!("{SARINA}{setup}")));
        assert!(out.code == 0 && out.stderr.contains("containment held"), "{out:?}");
        (r, out)
    };
    let ((_, full), (r, second)) = std::thread::scope(|s| {
        let (a, b) = (s.spawn(|| run(small)), s.spawn(|| run(taken)));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(full.stderr.contains(" is not whole: journal.txt could not be written: no space left on device"), "{full:?}");
    assert!(!full.stderr.contains("evidence saved"), "{full:?}");
    assert!(second.stderr.contains("Z-2\n") && second.stderr.contains("evidence saved in "), "{second:?}");
    assert!(!second.stderr.contains("without its reason"), "{second:?}");
    let notes = r.tree(&["/var/lib/heimdall-evidence"]).into_iter().find(|(k, _)| k.ends_with("Z-2/notes.json"));
    assert!(notes.is_some(), "{second:?}");
}

/// Finding 8: a containment that is killed while it holds leaves the list of what is still to be held, and the folder is marked.
#[test]
fn a_containment_that_was_killed_leaves_the_list_of_what_was_to_be_held() {
    let start = "mkfifo \"$R/tmp/never\"\nfor n in one two; do cp /bin/bash \"$R/tmp/sarina-$n\"; echo $n >> \"$R/tmp/sarina-$n\"; \
         (chroot \"$R\" /tmp/sarina-$n -c 'read x <> /tmp/never' </dev/null >/dev/null 2>&1 &); done\n\
         for i in $(seq 100); do [ $(cat \"$R\"/proc/[0-9]*/comm 2>/dev/null | grep -c '^sarina-') = 2 ] && break; sleep 0.1; done\n\
         chroot \"$R\" /usr/bin/heimdalld contain now </dev/null >/dev/null 2>&1 &\nC=$!\n\
         for i in $(seq 900); do grep -qs '^pacman ' \"$R/.fake-calls\" && break; sleep 0.1; done\n\
         kill -KILL $C\n";
    let r = Root::new("contain-killed");
    trust(&r);
    systemd(&r);
    r.tool("pacman", "sleep 300\n"); // (each file is looked up there before it is moved: the first hold has begun)
    r.write("/var/lib/heimdall-evidence/20261110T193000Z/notes.json", "null\n");
    r.write("/var/lib/heimdall-evidence/20261111T193000Z/reason.json", "{}\n");
    r.write("/var/lib/heimdall-evidence/20261112T193000Z/notes.json", "[\n  \"not written: journal.txt: no space left on device\"\n]\n");
    let list = r.run(&rust_bin(), &["contain", "evidence"], &opts(start));
    let notes = notes_of(&r);
    assert!(notes.contains("[\n  \"not finished: "), "{notes} {list:?}");
    assert!(notes.contains("\"to be held: /tmp/sarina-one\"") && notes.contains("\"to be held: /tmp/sarina-two\""), "{notes}");
    let marks: Vec<&str> = list.stdout.lines().map(|l| l.split_once('Z').unwrap().1).collect();
    assert_eq!(marks, ["  (not finished)", "  (not whole)", "  (not finished)", ""], "{list:?}");
}

/// The model server, which has a model loaded whenever it is asked.
#[test]
#[ignore = "a helper of the test below, which starts it"]
fn a_model_server() {
    use std::io::{Read, Write};
    let Ok(log) = std::env::var("MODEL_SERVER_LOG") else { return };
    let server = std::net::TcpListener::bind("127.0.0.1:11434").unwrap();
    std::fs::write(format!("{log}.ready"), "").unwrap();
    for client in server.incoming() {
        let (mut client, mut asked) = (client.unwrap(), [0; 4096]);
        let n = client.read(&mut asked).unwrap();
        let line = String::from_utf8_lossy(&asked[..n]).lines().next().unwrap_or_default().to_string();
        writeln!(std::fs::File::options().append(true).create(true).open(&log).unwrap(), "{line}").unwrap();
        let body = r#"{"models":[{"name":"some:1b"}]}"#;
        let _ = write!(client, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    }
}

/// Finding 11: whoever can reach the model server can load a model. While nothing of hers runs that is said, and it is unloaded
/// once more; it does not make a containment fail, which with auto_emergency would restart the computer.
#[test]
fn a_model_that_somebody_loads_restarts_no_computer() {
    let me = std::env::current_exe().unwrap().display().to_string();
    let server = format!(
        "MODEL_SERVER_LOG=\"$R/tmp/asked\" '{me}' --ignored --exact a_model_server </dev/null >/dev/null 2>&1 &\n\
         for i in $(seq 100); do [ -e \"$R/tmp/asked.ready\" ] && break; sleep 0.1; done\n"
    );
    let run = |setup: String| {
        let r = Root::new("contain-model");
        r.write("/etc/heimdall/contain.json", r#"{"auto_contain": true, "auto_emergency": true}"#);
        r.write("/var/lib/heimdall/contain-request.json", r#"{"reason":"a planted skill"}"#);
        systemd(&r);
        let out = r.run(&rust_bin(), &["contain", "run-request"], &opts(&setup));
        (r, out)
    };
    let again = format!("{SARINA}(while :; do chroot \"$R\" /tmp/sarina || :; sleep 0.1; done </dev/null >/dev/null 2>&1 &)\n");
    let ((r, out), (e, restarted)) = std::thread::scope(|s| {
        let a = s.spawn(|| run(server.clone()));
        let b = s.spawn(|| run(format!("{server}{again}")));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(out.code == 0 && out.stderr.contains("containment held") && !r.calls().contains("reboot"), "{out:?}");
    assert!(
        out.stderr.contains("a model is loaded again: some:1b; unloaded once more; that does not count, as nothing of Sarina's runs"),
        "{out:?}"
    );
    assert_eq!(r.read_str("/tmp/asked").matches("POST /api/generate").count(), 2, "{}", r.read_str("/tmp/asked"));
    // while something of hers runs, it counts with it
    let why = restarted.stderr.lines().find(|l| l.contains("containment did not hold: ")).unwrap_or_else(|| panic!("{restarted:?}"));
    assert!(why.contains("still running: sarina (") && why.contains("a model is loaded again: some:1b"), "{restarted:?}");
    assert!(e.calls().contains("systemctl reboot"), "{restarted:?}");
}

/// The folder of requests is heimdalld's, which has less than root's rights: a link or a pipe there is not followed or waited for.
#[test]
fn a_request_is_only_a_plain_file() {
    let secret = r#"{"reason":"not for root's eyes"}"#;
    for (name, make) in [("link", "ln -s /home/owner/secret.json"), ("pipe", "mkfifo")] {
        let r = Root::new(&format!("contain-request-{name}"));
        trust(&r);
        r.write("/home/owner/secret.json", secret);
        r.mkdir("/var/lib/heimdall", 0o755);
        let place = "/var/lib/heimdall/contain-request.json";
        let out = r.run(&rust_bin(), &["contain", "run-request"], &Opts { setup: format!("{make} \"$R{place}\"\n"), ..opts("") });
        assert_eq!((out.code, out.stderr.as_str()), (1, "heimdalld contain: ignored an unreadable request\n"), "{name}");
        assert!(r.host(place).symlink_metadata().is_err() && r.read_str("/home/owner/secret.json") == secret, "{name}");
        assert!(r.read("/etc/heimdall/contained").is_none(), "{name}");
    }
}

/// Finding 16 of the last check: how long she runs on for the evidence counts from the beginning, with the removal of the request, for
/// which another account can keep the disk busy.
#[test]
fn the_seconds_she_runs_on_count_from_the_beginning() {
    let r = Root::new("contain-begun");
    trust(&r);
    systemd(&r);
    // (four seconds from the beginning, of which the removal takes one)
    r.tool("nvidia-smi", "sleep 3.5\n");
    let me = std::env::current_exe().unwrap().display().to_string();
    let request = format!(
        "mkdir -p \"$R/var/lib/heimdall\"\nMUTE_REQUEST='{{\"reason\":\"a planted skill\"}}' MUTE_WRITES=1 MUTE_AT=\"$R/var/lib/heimdall\" \
         '{me}' --ignored --exact a_mute_file_system </dev/null >/dev/null 2>&1 &\n\
         for i in $(seq 100); do grep -qs ' /[^ ]*/var/lib/heimdall fuse' /proc/mounts && break; sleep 0.1; done\n[ $i -lt 100 ]\n"
    );
    let out = r.run(&rust_bin(), &["contain", "run-request"], &opts(&format!("{SERVICE}{request}")));
    assert!(out.code == 0 && out.stderr.contains("stopped Sarina: sarina-service.service ("), "{out:?}");
    let notes = notes_of(&r);
    assert!(notes.contains("\"graphics.txt: it answered only after Sarina was stopped\""), "{notes}");
}

/// HEI-124: a file goes back to every place it was held from, each by itself. A stranger's comes last and is not waited for long, so
/// that one which never answers keeps nobody else's from coming back; it is named, with the reason, and stays held.
#[test]
fn a_strangers_place_that_does_not_answer_keeps_no_other_from_coming_back() {
    let r = Root::new("release-mute");
    let (file, index) = ("/home/owner/tool", "/var/lib/heimdall-immunity/immunity.json");
    let content = "what the owner has, long enough to be kept as a sample of sixty-four bytes\n";
    r.write(file, content).tool("clamscan", CLAMSCAN);
    let held = r.run(&rust_bin(), &["immunity", "hold", "--reason", "odd", file], &opts(""));
    let mut es: Vec<serde_json::Value> = serde_json::from_str(&r.read_str(index)).unwrap_or_else(|_| panic!("{held:?}"));
    let theirs = "/home/mallory/never";
    es[0]["original"] = theirs.into();
    es[0]["uid"] = 1002.into();
    es[0]["copies"] = serde_json::json!([file]);
    // (a mode with which the account that runs the test, which is not the owner in here, can read what came back)
    es[0]["copies_as"] = serde_json::json!([{"path": file, "uid": 1000, "gid": 1000, "mode": 0o644, "mtime": 1}]);
    r.write(index, serde_json::to_vec(&es).unwrap());
    let since = std::time::Instant::now();
    let o = Opts { setup: mute(), ..opts("") };
    let out = r.run(&rust_bin(), &["immunity", "release", es[0]["sha256"].as_str().unwrap()], &o);
    assert!(since.elapsed().as_secs() < 60, "{:?}", since.elapsed());
    assert!(out.code == 1 && out.stdout == format!("released: {file}\n") && r.read_str(file) == content, "{out:?}");
    assert!(
        out.stderr.contains(&format!("heimdalld immunity: {theirs}: ")) && out.stderr.contains("no answer within 10 seconds"),
        "{out:?}"
    );
    let es: Vec<serde_json::Value> = serde_json::from_str(&r.read_str(index)).unwrap();
    assert!(es[0]["status"] == "held" && es[0]["original"] == theirs && es[0].get("copies").is_none(), "{es:?}");
}

/// HEI-132, point 3: whoever a file is written as ends with the release that gave it up. It waited in the account's file system, and
/// when that answered laid the file there, of which by then was said that it is still held.
#[test]
fn what_was_given_up_is_not_written_later() {
    let r = Root::new("release-given-up");
    let (file, theirs, index) = ("/home/owner/tool", "/home/mallory/tool", "/var/lib/heimdall-immunity/immunity.json");
    r.write(file, "what was theirs, long enough to be kept as a sample of sixty-four bytes, and one more\n").tool("clamscan", CLAMSCAN);
    let held = r.run(&rust_bin(), &["immunity", "hold", "--reason", "odd", file], &opts(""));
    let mut es: Vec<serde_json::Value> = serde_json::from_str(&r.read_str(index)).unwrap_or_else(|_| panic!("{held:?}"));
    (es[0]["original"], es[0]["uid"], es[0]["gid"]) = (theirs.into(), 1002.into(), 1002.into());
    r.write(index, serde_json::to_vec(&es).unwrap()).mkdir("/home/mallory", 0o755);
    r.sh("chown 1002:1002 \"$R/home/mallory\"");
    let me = std::env::current_exe().unwrap().display().to_string();
    // the release, until its ten seconds are over; then until the file system is gone and nobody writes any more
    let setup = format!(
        "MUTE_OF=1002 MUTE_WRITES=1 MUTE_FOR=15 MUTE_AT=\"$R/home/mallory\" '{me}' --ignored --exact a_mute_file_system </dev/null >/dev/null 2>&1 &\n\
         until grep -qs ' /[^ ]*/home/mallory fuse' /proc/mounts; do sleep 0.1; done\n\
         chroot \"$R\" /usr/bin/heimdalld immunity release {} > \"$R/tmp/said\" 2>&1 || true\n\
         grep -qs ' /[^ ]*/home/mallory fuse' /proc/mounts\n\
         while grep -qs ' /[^ ]*/home/mallory fuse' /proc/mounts || grep -qs 'write-as[-]owner' \"$R\"/proc/[0-9]*/cmdline; do sleep 0.1; done\n",
        es[0]["sha256"].as_str().unwrap()
    );
    let o = r.run(&rust_bin(), &["immunity", "list"], &opts(&setup));
    let said = r.read_str("/tmp/said");
    assert!(said.contains(&format!("heimdalld immunity: {theirs}: no answer within 10 seconds")), "{said} {o:?}");
    assert!(o.code == 0 && o.stdout.contains("held") && !r.host(theirs).exists(), "{said} {o:?}");
}
