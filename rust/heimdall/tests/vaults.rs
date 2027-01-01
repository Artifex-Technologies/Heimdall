//! A vault's folder that is missing (HEI-148): it is told, and looked at as at a start once it is there, whichever of the folders above
//! it comes first, and also when it comes with a disk. Made-up folders only; the disks are in namespaces of their own.

mod alone;

use alone::{alone_in, held};
use heimdall::sources::{beside::Beside, vault, Msg, Source};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

fn folder(name: &str) -> String {
    let d = std::env::temp_dir().join(format!("heimdall-vaults-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.to_string_lossy().into_owned()
}

fn watch(root: &str) -> vault::VaultSource {
    vault::VaultSource::new(vault::Watcher::new(vec![root.into()], ""))
}

/// What was told, in short: the code of an alert, the name of a note, the end of a line for the log.
fn told(out: Vec<Msg>) -> Vec<String> {
    let one = |m: Msg| match m {
        Msg::Issue(i) => i.code,
        Msg::Event(e) => e.f("note").into(),
        Msg::Log(l) => l.rsplit(' ').next().unwrap().into(),
        m => panic!("{m:?}"),
    };
    out.into_iter().map(one).collect()
}

/// How many folders it watches.
fn watches(s: &vault::VaultSource) -> usize {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", s.fd().unwrap().as_raw_fd())).unwrap();
    info.lines().filter(|l| l.starts_with("inotify wd:")).count()
}

/// Whether the kernel has a word for it (within a moment), and what it does then.
fn hears(s: &mut vault::VaultSource, now: Instant) -> Vec<String> {
    let mut out = Vec::new();
    let mut fds = [PollFd::from_borrowed_fd(s.fd().unwrap(), PollFlags::IN)];
    if poll(&mut fds, Some(&Timespec { tv_sec: 0, tv_nsec: 50_000_000 })).unwrap() == 1 {
        s.ready(now, &mut out);
    }
    told(out)
}

fn looks(s: &mut vault::VaultSource, now: Instant) -> Vec<String> {
    let mut out = Vec::new();
    s.run(now, &mut out);
    told(out)
}

#[test]
fn a_missing_vault_is_told_and_watched_once_it_is_there() {
    let d = folder("missing");
    let root = format!("{d}/disk/notes/v");
    let mut s = watch(&root);
    let now = Instant::now();
    let mut out = Vec::new();
    s.run(now, &mut out);
    let [Msg::Issue(i)] = &out[..] else { panic!("{out:?}") };
    assert_eq!((i.code.as_str(), &i.path), (vault::CODE_GONE, &root));
    assert!(i.detail.contains("(if it lies on a disk that is not plugged in or mounted, that is why)"), "{}", i.detail);
    assert!(s.due().is_none() && hears(&mut s, now).is_empty(), "nothing is done while nothing happens");
    // one folder after the other, each seen by the watch on the one above it
    for p in ["disk", "disk/notes", "disk/notes/v"] {
        std::fs::create_dir(format!("{d}/{p}")).unwrap();
        assert!(hears(&mut s, now).is_empty() && s.due().is_some(), "{p}");
        if p == "disk/notes/v" {
            std::fs::write(format!("{root}/a.md"), "one").unwrap();
            assert_eq!(looks(&mut s, now), ["a.md", "checked"]);
        } else {
            assert!(looks(&mut s, now).is_empty(), "told once");
        }
        assert!(s.due().is_none());
    }
    std::fs::write(format!("{root}/b.md"), "two").unwrap();
    assert_eq!(hears(&mut s, now), ["b.md"]);

    // it goes while heimdalld runs: with one of the folders above it, or alone
    let hour = Duration::from_secs(3600);
    let moves: [(&str, &str); 2] = [("disk", "elsewhere"), ("disk/notes/v", "v")];
    let mut at = now;
    for (from, to) in moves.map(|(a, b)| (format!("{d}/{a}"), format!("{d}/{b}"))) {
        at += hour;
        std::fs::rename(&from, &to).unwrap();
        assert!(hears(&mut s, at).is_empty() && s.due().is_some(), "{from}");
        assert_eq!(looks(&mut s, at), [vault::CODE_GONE], "{from}");
        assert!(s.due().is_none());
        // what was changed meanwhile is found, and nothing else
        let kept = if to.ends_with("/v") { to.clone() } else { format!("{to}/notes/v") };
        std::fs::write(format!("{kept}/a.md"), format!("changed for {to}")).unwrap();
        // the folders above it that are left, and no watch stays on the one that was moved away
        let left = Path::new(&from).ancestors().skip(1).count();
        assert_eq!(watches(&s), left, "{from}");
        std::fs::rename(&to, &from).unwrap();
        hears(&mut s, at);
        assert_eq!(looks(&mut s, at), ["a.md", "checked"], "{from}");
    }
    // again within the hour: told when that is over, if it still is missing
    std::fs::rename(&root, format!("{d}/v")).unwrap();
    hears(&mut s, at);
    assert!(looks(&mut s, at + hour / 2).is_empty());
    assert_eq!(s.due(), Some(at + hour));
    assert_eq!(looks(&mut s, at + hour), [vault::CODE_GONE]);
    std::fs::remove_dir_all(&d).unwrap();
}

/// One folder can be above several vaults, and be one itself: no watch takes anything from another.
#[test]
fn vaults_beside_and_in_each_other_are_all_watched() {
    let d = folder("several");
    let roots = ["v", "v/in/it", "late", "v/other"].map(|v| format!("{d}/{v}"));
    for there in ["v/in/it", "v/other"] {
        std::fs::create_dir_all(format!("{d}/{there}")).unwrap();
    }
    let mut s = vault::VaultSource::new(vault::Watcher::new(roots.to_vec(), ""));
    let now = Instant::now();
    assert_eq!(looks(&mut s, now), [vault::CODE_GONE]);
    std::fs::write(format!("{d}/v/a.md"), "one").unwrap();
    assert_eq!(hears(&mut s, now), ["a.md"]);
    std::fs::create_dir(format!("{d}/late")).unwrap();
    assert!(hears(&mut s, now).is_empty() && s.due().is_some());
    assert_eq!(looks(&mut s, now), ["checked"]);
    std::fs::rename(format!("{d}/v/in"), format!("{d}/in")).unwrap();
    assert!(hears(&mut s, now).is_empty() && s.due().is_some());
    assert_eq!(looks(&mut s, now), [vault::CODE_GONE]);
    std::fs::remove_dir_all(&d).unwrap();
}

/// A folder on the way is a link: that it is taken away or leads elsewhere changes nothing in the folder it led to.
#[test]
fn a_link_on_the_way_that_leads_elsewhere_is_noticed() {
    let d = folder("link");
    for (disk, text) in [("one", "on one"), ("two", "on two")] {
        std::fs::create_dir_all(format!("{d}/{disk}/v")).unwrap();
        std::fs::write(format!("{d}/{disk}/v/a.md"), text).unwrap();
    }
    let (link, now) = (format!("{d}/link"), Instant::now());
    std::os::unix::fs::symlink(format!("{d}/one"), &link).unwrap();
    let mut s = watch(&format!("{link}/v"));
    assert_eq!(looks(&mut s, now), ["a.md"]);
    std::fs::remove_file(&link).unwrap();
    assert!(hears(&mut s, now).is_empty() && s.due().is_some());
    assert_eq!(looks(&mut s, now), [vault::CODE_GONE]);
    std::os::unix::fs::symlink(format!("{d}/two"), &link).unwrap();
    hears(&mut s, now);
    assert_eq!(looks(&mut s, now), ["a.md", "checked"]);
    std::os::unix::fs::symlink(format!("{d}/one"), format!("{d}/new")).unwrap();
    std::fs::rename(format!("{d}/new"), &link).unwrap();
    assert!(hears(&mut s, now).is_empty() && s.due().is_some());
    assert_eq!(looks(&mut s, now), ["a.md"]);
    std::fs::remove_dir_all(&d).unwrap();
}

/// A note of another vault cannot be read for now, look after look: a vault that was missing counts as there again all the same, and is
/// told when it goes the next time.
#[test]
fn a_vault_that_is_back_is_noticed_while_another_is_not_read_in_full() {
    let d = folder("kept");
    let roots = ["v", "busy"].map(|v| format!("{d}/{v}"));
    std::fs::create_dir(&roots[1]).unwrap();
    std::fs::write(format!("{}/a.md", roots[1]), "a note").unwrap();
    let Some(_note) = held(&format!("{}/a.md", roots[1])) else {
        eprintln!("skipped: no leases on this disk");
        return;
    };
    let mut s = vault::VaultSource::new(vault::Watcher::new(roots.to_vec(), ""));
    let now = Instant::now();
    assert_eq!(looks(&mut s, now), [vault::CODE_GONE, vault::CODE_INCOMPLETE]);
    std::fs::create_dir(&roots[0]).unwrap();
    assert_eq!(looks(&mut s, now), ["checked"]);
    std::fs::remove_dir(&roots[0]).unwrap();
    assert_eq!(looks(&mut s, now + Duration::from_secs(3600)), [vault::CODE_GONE]);
    std::fs::remove_dir_all(&d).unwrap();
}

/// What lies in its place, and is no folder that can be read.
#[test]
fn a_link_or_a_file_in_the_vaults_place_is_told() {
    let d = folder("no-folder");
    let root = format!("{d}/v");
    std::fs::create_dir(format!("{d}/real")).unwrap();
    std::os::unix::fs::symlink(format!("{d}/real"), &root).unwrap();
    let now = Instant::now();
    assert_eq!(looks(&mut watch(&root), now), [vault::CODE_GONE]);
    std::fs::remove_file(&root).unwrap();
    std::fs::write(&root, "a file").unwrap();
    let mut s = watch(&root);
    assert_eq!(looks(&mut s, now), [vault::CODE_GONE]);
    assert!(s.due().is_none());
    std::fs::remove_file(&root).unwrap();
    std::fs::rename(format!("{d}/real"), &root).unwrap();
    hears(&mut s, now);
    assert_eq!(looks(&mut s, now), ["checked"]);
    // a folder above it is a link that leads nowhere yet: no folder says when it does, so it is looked for
    std::os::unix::fs::symlink(format!("{d}/later"), format!("{d}/link")).unwrap();
    let mut s = watch(&format!("{d}/link/v"));
    assert_eq!(looks(&mut s, now), [vault::CODE_GONE]);
    assert_eq!(s.due(), Some(now + Duration::from_secs(600)));
    // nor does one that heimdalld's user may walk through but not read (root may)
    let closed = format!("{d}/closed");
    std::fs::create_dir(&closed).unwrap();
    let mode = |m| std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
    mode(0o311);
    if std::fs::read_dir(&closed).is_err() {
        let mut s = watch(&format!("{closed}/v"));
        assert_eq!(looks(&mut s, now), [vault::CODE_GONE]);
        assert_eq!(s.due(), Some(now + Duration::from_secs(600)));
    }
    mode(0o755);
    std::fs::remove_dir_all(&d).unwrap();
}

/// Something changes while the watches are set and the notes read, each time a little later: nothing changes unseen. First a folder
/// above the vault, the others after the look; then a note in a vault with others.
#[test]
fn nothing_comes_unseen_while_the_watches_are_set() {
    let d = folder("race");
    let now = Instant::now();
    for n in 0..1200u32 {
        let (top, above) = (format!("{d}/{n}"), n % 2 == 0);
        let root = format!("{top}/a/b/v");
        let (first, rest) = if above { (format!("{top}/a"), root.clone()) } else { (format!("{root}/a.md"), String::new()) };
        std::fs::create_dir_all(if above { &top } else { &root }).unwrap();
        for note in 0..if above { 0 } else { 20 } {
            std::fs::write(format!("{root}/{note}.md"), "another").unwrap();
        }
        let mut s = watch(&root);
        let begins = std::sync::Barrier::new(2);
        let mut found = std::thread::scope(|sc| {
            sc.spawn(|| {
                begins.wait();
                let began = Instant::now();
                while began.elapsed() < Duration::from_nanos(u64::from(n) * 250) {
                    std::hint::spin_loop();
                }
                if above { std::fs::create_dir(&first) } else { std::fs::write(&first, "one") }.unwrap();
            });
            begins.wait();
            looks(&mut s, now)
        });
        if above {
            std::fs::create_dir_all(&rest).unwrap();
            std::fs::write(format!("{root}/a.md"), "one").unwrap();
        }
        while !found.contains(&"a.md".to_string()) {
            found.extend(hears(&mut s, now));
            if s.due().is_some() {
                found.extend(looks(&mut s, now));
            } else {
                assert!(found.contains(&"a.md".to_string()), "{n}: nothing more is waited for: {found:?}");
            }
        }
        std::fs::remove_dir_all(&top).unwrap();
    }
    std::fs::remove_dir_all(&d).unwrap();
}

fn mount(at: &str, on: bool) {
    let at = std::ffi::CString::new(at).unwrap();
    // SAFETY: every string ends with a NUL and outlives its call; the mounts are those of this process's own namespace
    let r = unsafe {
        if on {
            libc::mount(c"none".as_ptr(), at.as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null())
        } else {
            libc::umount2(at.as_ptr(), 0)
        }
    };
    assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
}

/// What comes to the daemon's loop from now on, until `last` does.
fn comes(b: &mut Beside, last: &str) -> Vec<String> {
    let (until, mut all) = (Instant::now() + Duration::from_secs(20), Vec::new());
    while !all.iter().any(|m| m == last) {
        assert!(Instant::now() < until, "{last} does not come: {all:?}");
        let mut fds = [PollFd::from_borrowed_fd(b.fd().unwrap(), PollFlags::IN)];
        poll(&mut fds, Some(&Timespec { tv_sec: 1, tv_nsec: 0 })).unwrap();
        let mut out = Vec::new();
        b.ready(Instant::now(), &mut out);
        all.extend(told(out));
    }
    all
}

/// A disk is mounted over a folder that was there all the time: nothing changes in any folder.
#[test]
fn a_vault_on_a_disk_is_watched_once_that_is_mounted() {
    const TEST: &str = "a_vault_on_a_disk_is_watched_once_that_is_mounted";
    const OWN: [&str; 6] = ["unshare", "--user", "--map-root-user", "--mount", "--propagation", "private"];
    let usable = || std::process::Command::new(OWN[0]).args(&OWN[1..]).arg("true").output();
    if std::env::var_os("HEIMDALL_TEST_ALONE").is_none() && !usable().is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: needs unprivileged user namespaces (unshare --user --mount)");
        return;
    }
    if !alone_in(&OWN, TEST) {
        return;
    }
    mount(&std::env::temp_dir().to_string_lossy(), true); // (what others do there wakes nobody)
    let d = folder("disk");
    let disk = format!("{d}/disk");
    std::fs::create_dir(&disk).unwrap();
    // the vault in a folder of the disk; the disk itself is the vault
    for root in [format!("{disk}/v"), disk.clone()] {
        let mut b = Beside::start(watch(&root), "the vaults", &root).unwrap();
        if root == disk {
            std::thread::sleep(Duration::from_millis(300)); // (an empty folder: there is nothing to tell)
        } else {
            assert_eq!(comes(&mut b, vault::CODE_GONE).len(), 1);
        }
        mount(&disk, true);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(format!("{root}/a.md"), "on the disk").unwrap();
        comes(&mut b, "a.md");
        std::fs::write(format!("{root}/b.md"), "a new one").unwrap();
        assert_eq!(comes(&mut b, "b.md").last().unwrap(), "b.md");
        mount(&disk, false);
        b.stop(&mut Vec::new());
    }
    // another disk in its place, before anybody looked: here it has the same number, and so has the folder on it
    let mut s = watch(&format!("{disk}/v"));
    for n in 0..2 {
        mount(&disk, true);
        std::fs::create_dir(format!("{disk}/v")).unwrap();
        std::fs::write(format!("{disk}/v/a.md"), format!("on disk {n}")).unwrap();
        if n == 1 {
            assert!(hears(&mut s, Instant::now()).is_empty() && s.due().is_some());
        }
        assert_eq!(looks(&mut s, Instant::now()), ["a.md"]);
        mount(&disk, false);
    }
    // a note of another vault is written at the same moment: the kernel's word of the mount comes only once
    let other = format!("{d}/other");
    std::fs::create_dir(&other).unwrap();
    let mut s = vault::VaultSource::new(vault::Watcher::new(vec![format!("{disk}/v"), other.clone()], ""));
    assert_eq!(looks(&mut s, Instant::now()), [vault::CODE_GONE]);
    std::fs::write(format!("{other}/n.md"), "one").unwrap();
    hears(&mut s, Instant::now());
    std::fs::write(format!("{other}/n.md"), "two").unwrap();
    mount(&disk, true);
    assert_eq!(hears(&mut s, Instant::now()), ["n.md"]);
    assert!(s.due().is_some());
    mount(&disk, false);

    // it goes while heimdalld runs; and a thread that has nothing to do sleeps
    mount(&disk, true);
    std::fs::create_dir(format!("{disk}/v")).unwrap();
    let mut b = Beside::start(watch(&format!("{disk}/v")), "the vaults", "").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    mount(&disk, false);
    assert_eq!(comes(&mut b, vault::CODE_GONE), [vault::CODE_GONE]);
    let used = || {
        let all = std::fs::read_dir("/proc/self/task").unwrap().flatten();
        let it = all.map(|t| std::fs::read_to_string(t.path().join("status")).unwrap()).find(|s| s.starts_with("Name:\tvault\n")).unwrap();
        let switches = it.lines().find_map(|l| l.strip_prefix("voluntary_ctxt_switches:\t")).unwrap();
        switches.parse::<u64>().unwrap()
    };
    std::thread::sleep(Duration::from_millis(200));
    let before = used();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(used(), before, "it goes round");
    b.stop(&mut Vec::new());
    std::fs::remove_dir_all(&d).unwrap();
}
