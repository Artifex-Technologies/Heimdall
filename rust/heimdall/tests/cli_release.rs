//! What goes back when a containment ends (HEI-131): the held files first, each as it was, then the signed files that nobody holds.
//! In fake roots; the Rust heimdalld only, as Go's lays the signed copies first and all of them as plain data.

mod common;
use common::*;
use heimdall::trust;

const CLAMSCAN: &str = "for f; do case \"$f\" in /*) echo \"$f: OK\" ;; esac; done\n";
const INDEX: &str = "/var/lib/heimdall-immunity/immunity.json";
const LOCK: &str = "/etc/heimdall/contained";
const TURN: &str = "/run/heimdall-contain.lock";

fn opts(setup: &str) -> Opts {
    Opts { pid: true, net: true, setup: setup.into(), ..Opts::default() }
}

fn heimdalld(r: &Root, args: &[&str]) -> Out {
    r.run(&rust_bin(), args, &opts(""))
}

/// A program or a text of some length, with content of its own.
fn text(first: &str) -> String {
    format!("{first}\n{}\n", "padding so the sample is over 64 bytes; ".repeat(3))
}

fn sha_of(b: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// Owner, group, mode and time of a file, as root inside sees them.
fn was(r: &Root, p: &str) -> String {
    r.sh(&format!("stat -c '%u:%g %a %.Y' \"$R{p}\" 2>&1 || true"))
}

/// A system with a key, and `files` signed as they lie there.
fn signed(tag: &str, build: impl Fn(&Root), files: &[&str]) -> Root {
    let r = Root::new(tag);
    r.tool("clamscan", CLAMSCAN).mkdir("/var/lib/heimdall", 0o750);
    build(&r);
    for args in [&["trust", "init"][..], &[&["trust", "sign"][..], files].concat()] {
        let o = heimdalld(&r, args);
        assert_eq!(o.code, 0, "{o:?}");
    }
    r
}

/// Files a containment holds: taken away as it does it, and its lock.
fn contained(r: &Root, files: &[&str]) {
    for f in files {
        let o = heimdalld(r, &["immunity", "hold", "--reason", "found during a containment: a test", f]);
        assert!(o.code == 0 && !there(r, f), "{o:?}");
    }
    change(r, |e| e["source"] = "containment".into());
    r.write(LOCK, r#"{"since":"2026-01-01T00:00:00Z","reason":"a test","level":"contained"}"#);
}

fn there(r: &Root, p: &str) -> bool {
    std::fs::symlink_metadata(r.host(p)).is_ok()
}

fn entries(r: &Root) -> Vec<serde_json::Value> {
    serde_json::from_str(&r.read_str(INDEX)).unwrap_or_default()
}

/// Each entry of the store changed by hand.
fn change(r: &Root, f: impl FnMut(&mut serde_json::Value)) {
    let mut es = entries(r);
    es.iter_mut().for_each(f);
    r.write(INDEX, serde_json::to_vec(&es).unwrap());
}

fn status(r: &Root, sha: &str) -> String {
    entries(r).iter().find(|e| e["sha256"] == sha).map_or("none".into(), |e| e["status"].as_str().unwrap().into())
}

/// The fault: the signed copy was laid at the place of a held program first, as plain data. It did not run any more, and what was
/// held could not go back ("file exists").
#[test]
fn a_held_signed_program_comes_back_as_it_was() {
    let (program, content) = ("/opt/agent/run", text("#!/bin/sh"));
    let build = |r: &Root| {
        r.write_mode(program, &content, 0o750);
        r.sh(&format!("chgrp 960 \"$R{program}\"; touch -d '2026-01-02 03:04:05.5' \"$R{program}\""));
    };
    let r = signed("release-program", build, &[program]);
    let before = was(&r, program);
    assert!(before.starts_with("0:960 750 "), "{before}");
    contained(&r, &[program]);
    let o = heimdalld(&r, &["contain", "release"]);
    assert_eq!((o.code, was(&r, program), status(&r, &sha_of(&content))), (0, before, "released".into()), "{o:?}");
    assert!(o.stdout.contains(&format!("put back {program} (proof: ")) && !o.stdout.contains("still held"), "{o:?}");
    assert!(o.stderr.is_empty() && !there(&r, LOCK), "{o:?}");
}

/// HEI-137: a list that is there but cannot be gone by was said not to be there at all.
#[test]
fn a_signed_list_that_does_not_verify_is_named() {
    let r = signed("release-list", |r| drop(r.write("/etc/sarina/a.md", text("a")).path.clone()), &["/etc/sarina/a.md"]);
    let release = |r: &Root| {
        r.write(LOCK, "{\"reason\": \"a test\"}\n");
        let o = heimdalld(r, &["contain", "release"]);
        assert!(o.code == 0 && !there(r, LOCK), "{o:?}");
        o.stdout
    };
    r.write("/etc/heimdall/trust/manifest.json", "{\"files\": {}}\n");
    let said = release(&r);
    let why = "the signed list can't be used (the signed list of approved files doesn't match its signature (someone without the key changed it))";
    assert!(said.contains(&format!("{why}, so there's nothing to restore\n")), "{said}");
    r.sh("rm \"$R/etc/heimdall/trust/manifest.json\"");
    assert!(release(&r).contains("no signed list (heimdalld trust init), so there's nothing to restore\n"));
}

/// Programs in a folder of root's and in the owner's home, and a file that decides how an agent behaves; by each way back. The owner's
/// file in a folder of root's, where he can write nothing, could not go back at all, and one in a folder that gives its group to what
/// is made in it (and that he cannot list himself) came back with that group.
#[test]
fn every_way_back_gives_a_file_all_it_had() {
    let files = [
        ("/opt/agent/run", "0:960", 0o750),
        ("/opt/agent/his", "1000:1000", 0o755),
        ("/home/owner/.local/bin/tool", "1000:1000", 0o700),
        ("/home/owner/shared/tool", "1000:1000", 0o640),
        ("/home/owner/.sarina/skills/mine.md", "1000:1000", 0o600),
    ];
    let paths = files.map(|(p, ..)| p);
    let build = |r: &Root| {
        for (n, (p, owner, mode)) in files.iter().enumerate() {
            r.write_mode(p, text(&format!("#!/bin/sh\n# {p}")), *mode);
            r.sh(&format!("chown {owner} \"$R{p}\"; touch -d '2026-01-0{} 03:04:05.5' \"$R{p}\"", n + 1));
        }
        // (what the containment leaves there: an account's file goes back to no empty folder of root's)
        r.write("/opt/agent/left", "")
            .sh("chown -R 1000:1000 \"$R/home/owner\"; chgrp 961 \"$R/home/owner/shared\"; chmod 2300 \"$R/home/owner/shared\"");
        r.write("/etc/heimdall/trust/watch.json", r#"{"dirs":["/home/owner/.sarina/skills"]}"#);
    };
    for way in ["contain release", "immunity release", "a request"] {
        let r = signed("release-ways", build, &paths);
        let (before, shas) = (paths.map(|p| was(&r, p)), paths.map(|p| sha_of(&r.sh(&format!("cat \"$R{p}\"")))));
        contained(&r, &paths);
        let o = match way {
            "contain release" => heimdalld(&r, &["contain", "release"]),
            "immunity release" => {
                shas.iter().for_each(|sha| drop(heimdalld(&r, &["immunity", "release", sha])));
                Out::default()
            }
            // (for which she must not be contained any more)
            _ => {
                std::fs::remove_file(r.host(LOCK)).unwrap();
                for (n, sha) in shas.iter().enumerate() {
                    let request = format!("/var/lib/heimdall/immunity-requests/release-1000-{n}.json");
                    r.write(&request, format!(r#"{{"release_if_proven":"{sha}"}}"#));
                }
                heimdalld(&r, &["immunity", "run-requests"])
            }
        };
        assert_eq!(paths.map(|p| was(&r, p)), before, "{way}: {o:?}");
        assert_eq!(shas.map(|sha| status(&r, &sha)), files.map(|_| "released"), "{way}: {o:?}");
    }
}

/// The home or the disk that an account's file belongs to is not there: root makes no other one, which would hide below it as soon as it
/// is. The file stays held, a line says why, and it goes back when they are there again. (Of a signed one the copy is laid, as before.)
#[test]
fn a_file_waits_for_the_home_or_the_disk_it_belongs_to() {
    let gone = "rm -r \"$R/$D\"";
    let empty = "find \"$R/$D\" -mindepth 1 -delete";
    for (dir, file, sign, how, is) in [
        ("/home/mallory", "bin/run", false, gone, "not there"),
        ("/mnt/disk", "bin/run", false, gone, "not there"),
        ("/mnt/disk", "bin/run", false, empty, "not there"),
        ("/mnt/disk", "run", false, empty, "empty"),
        ("/mnt/disk", "bin/run", true, gone, "not there"),
    ] {
        let program = format!("{dir}/{file}");
        let folder = program.rsplit_once('/').unwrap().0;
        let build = |r: &Root| {
            r.write_mode(&program, text("#!/bin/sh"), 0o750)
                .sh(&format!("chown -R 1002:1002 \"$R{dir}/\"*; chown 1002:1002 \"$R{program}\""));
        };
        let r = signed("release-absent", build, &[if sign { &program } else { "/etc/hosts" }]);
        let (before, sha) = (was(&r, &program), sha_of(&text("#!/bin/sh")));
        contained(&r, &[&program]);
        change(&r, |e| (e["seen_since"], e["held_at"]) = ("2026-01-01T00:00:00Z".into(), "2026-02-01T00:00:00Z".into()));
        r.sh(&format!("D={dir}; chown 0:0 \"$R/$D\"; {how}"));
        let o = heimdalld(&r, &["contain", "release"]);
        let why = format!("{program}: {folder} is {is}: is the disk or the home it belongs to mounted?\n");
        assert!(o.code == 0 && o.stdout.contains(&format!("still held, for you to judge: {why}")), "{o:?}");
        assert_eq!((there(&r, &program), status(&r, &sha), there(&r, dir)), (sign, "held".into(), sign || how == empty), "{o:?}");
        if sign {
            assert!(o.stdout.contains(&format!("restored {program} (it was deleted)\n")), "{o:?}");
            continue;
        }
        let o = heimdalld(&r, &["immunity", "release", &sha]);
        assert_eq!((o.code, o.stderr, there(&r, &program)), (1, format!("heimdalld immunity: {why}"), false));
        r.write(&format!("{folder}/another"), "").sh(&format!("[ {dir} = /mnt/disk ] || chown -R 1002:1002 \"$R{dir}\""));
        let o = heimdalld(&r, &["immunity", "release", &sha]);
        assert_eq!((o.code, was(&r, &program), status(&r, &sha)), (0, before, "released".into()), "{o:?}");
    } // both files of a folder: what root gets back there does not make it look like the disk, whichever was held first
    let (his, roots) = ("/mnt/disk/his", "/mnt/disk/roots");
    for files in [[his, roots], [roots, his]] {
        let build = |r: &Root| {
            files.iter().for_each(|p| drop(r.write_mode(p, text(p), 0o755).path.clone()));
            r.sh(&format!("chown 1002:1002 \"$R{his}\""));
        };
        let r = signed("release-both", build, &["/etc/hosts"]);
        contained(&r, &files);
        let mut n = 0;
        change(&r, |e| {
            n += 1;
            (e["seen_since"], e["held_at"], e["added"]) =
                ("2026-01-01T00:00:00Z".into(), "2026-02-01T00:00:00Z".into(), format!("2026-02-01T00:00:0{n}Z").into());
        });
        let o = heimdalld(&r, &["contain", "release"]);
        assert!(o.code == 0 && o.stdout.contains(&format!("{his}: /mnt/disk is empty: is the disk")), "{o:?}");
        assert_eq!((there(&r, his), there(&r, roots)), (false, true), "{o:?}");
    }
}

/// What nobody holds comes back from its signed copy, as what it was signed; from a list that does not say that, as what is right for
/// its kind. Nobody holds a file that was deleted, or one that somebody changed where nothing could be held.
#[test]
fn a_signed_copy_comes_back_as_what_it_was_signed() {
    let files = [
        ("/opt/agent/run", "0:960", 0o750, "0:0 755"),
        ("/opt/agent/his", "1000:1000", 0o700, "0:0 755"),
        ("/etc/sarina/rules.md", "0:961", 0o640, "0:0 644"),
        ("/home/owner/.local/bin/tool", "1000:961", 0o711, "1000:1000 755"),
        ("/home/owner/.sarina/policy.json", "1000:1000", 0o600, "1000:1000 644"),
        // (his folder: nobody but he writes there, whoever the file belonged to)
        ("/home/owner/.sarina/mcp.json", "0:0", 0o604, "1000:1000 644"),
        ("/opt/agent/built", "0:0", 0o711, "0:0 755"),
        // (a folder he must not list, which gives its group)
        ("/home/owner/shared/tool", "1000:1000", 0o640, "1000:961 755"),
    ];
    let paths = files.map(|(p, ..)| p);
    let build = |r: &Root| {
        r.write("/home/owner/.sarina/x", "").write("/home/owner/.local/bin/x", "").write("/home/owner/shared/x", "");
        r.sh("chown -R 1000:1000 \"$R/home/owner\"; chgrp 961 \"$R/home/owner/shared\"; chmod 2300 \"$R/home/owner/shared\"");
        for (p, owner, mode, _) in files {
            let first = match p {
                p if p.contains("built") => "\x7fELF",
                p if p.contains('.') && !p.contains("/bin/") => "rules",
                _ => "#!/bin/sh",
            };
            r.sh(&format!("printf '%s' '{}' > \"$R{p}\"; chown {owner} \"$R{p}\"; chmod {mode:o} \"$R{p}\"", text(first)));
        }
    };
    let without_time = |r: &Root| paths.map(|p| was(r, p).rsplit_once(' ').unwrap().0.to_string());
    for older in [false, true] {
        let r = signed(
            "release-copies",
            |r| {
                r.mkdir("/etc/sarina", 0o755).mkdir("/opt/agent", 0o755);
                build(r)
            },
            &paths,
        );
        let mut want = files.map(|(_, owner, mode, _)| format!("{owner} {mode:o}"));
        want[5] = "1000:1000 604".into();
        if older {
            want = files.map(|(.., kind)| kind.into());
            let store = trust::Store::new(r.host("/etc/heimdall/trust").to_str().unwrap());
            let mut list = trust::SignedList::from_manifest(&store.load().unwrap());
            assert_eq!(std::mem::take(&mut list.files_as).len(), files.len());
            store.write_signed(&list, &store.owner_key().unwrap()).unwrap();
            assert!(!r.read_str("/etc/heimdall/trust/manifest.json").contains("files_as"));
        }
        r.write(LOCK, "");
        for way in [["contain", "release"], ["trust", "restore"]] {
            r.sh(&paths.map(|p| format!("rm \"$R{p}\"")).join("\n"));
            r.sh(&format!("echo changed > \"$R{0}\"; chmod 644 \"$R{0}\"", paths[0]));
            let o = heimdalld(&r, &way);
            assert_eq!((o.code, without_time(&r)), (0, want.clone()), "older: {older}, {o:?}");
            for (n, p) in paths.iter().enumerate() {
                assert!(o.stdout.contains(&format!("restored {p} (it was {})\n", if n == 0 { "changed" } else { "deleted" })), "{o:?}");
            }
        }
    }
}

/// What somebody laid at the place of a held file meanwhile stays, and is told; Sarina stays locked out as long as something lies there
/// that nobody approved. Moved away, the release is run again and ends well.
#[test]
fn what_somebody_laid_there_meanwhile_is_not_written_over() {
    let (program, skill) = ("/opt/agent/run", "/home/owner/.sarina/skills/mine.md");
    let build = |r: &Root| {
        r.write_mode(program, text("#!/bin/sh"), 0o755).write(skill, text("a skill")).write_mode(
            "/opt/agent/other",
            text("#!/bin/sh -e"),
            0o755,
        );
        r.write("/etc/heimdall/trust/watch.json", r#"{"dirs":["/home/owner/.sarina/skills"]}"#);
        r.sh("chown -R 1000:1000 \"$R/home/owner\"");
    };
    let r = signed("release-meanwhile", build, &[program, skill, "/opt/agent/other"]);
    let (approved, before) = (r.read_str(skill), was(&r, program));
    // (from inside: the skills are the owner's)
    let write_skill = |text: &str| r.sh(&format!("printf %s '{text}' > \"$R{skill}\""));
    // the skill that is held is not the approved one
    write_skill(&text("a planted skill"));
    contained(&r, &[program, skill, "/opt/agent/other"]);
    r.write(program, "his own");
    write_skill("his own too");
    let o = heimdalld(&r, &["contain", "release"]);
    assert_eq!((o.code, r.read_str(program), r.read_str(skill)), (1, "his own".into(), "his own too".into()), "{o:?}");
    let told = [
        format!("still held, for you to judge: {program}: open {program}: file exists (if something is there now, move it away first)\n"),
        format!("still held, for you to judge: {skill}\n"),
        format!("not restored: {program}: it's in quarantine (found during a containment: a test). To put it back as it was: sudo heimdalld immunity release "),
        format!("not restored: {skill}: the file that was there is in quarantine, and something else is there now. Move that away, or replace it with sudo heimdalld trust restore {skill}\n"),
        "put back /opt/agent/other (proof: ".into(),
    ];
    told.iter().for_each(|line| assert!(o.stdout.contains(line), "{line}: {o:?}"));
    assert!(
        o.stderr.contains("isn't as you approved it, so the lock stays. Run the release again when it is\n") && there(&r, LOCK),
        "{o:?}"
    );
    assert!(!o.stdout.contains("released: Sarina"), "{o:?}");

    // (one of them is enough, though it is none that decides how she behaves)
    assert_eq!(heimdalld(&r, &["trust", "restore", skill]).code, 0);
    let o = heimdalld(&r, &["contain", "release"]);
    assert!(
        o.code == 1 && o.stderr.contains(&format!("{program} isn't as you approved it, so the lock stays")) && there(&r, LOCK),
        "{o:?}"
    );
    r.sh(&format!("rm \"$R{program}\""));
    let o = heimdalld(&r, &["contain", "release"]);
    assert_eq!((o.code, was(&r, program), r.read_str(skill)), (0, before, approved), "{o:?}");
    assert!(!there(&r, LOCK) && o.stdout.contains(&format!("still held, for you to judge: {skill}\n")), "{o:?}");
}

/// The place of a file that was changed, and is held for it, gets the approved one; what was held is still for the owner to judge, also
/// when it had been there for long: he signed another.
#[test]
fn the_approved_file_takes_the_place_of_a_changed_one() {
    let program = "/opt/agent/run";
    let r = signed(
        "release-changed",
        |r| {
            r.write_mode(program, text("#!/bin/sh"), 0o755);
        },
        &[program],
    );
    let (approved, changed) = (r.read_str(program), text("#!/bin/sh # changed"));
    r.write(program, &changed);
    contained(&r, &[program]);
    change(&r, |e| (e["seen_since"], e["held_at"]) = ("2026-01-01T00:00:00Z".into(), "2026-02-01T00:00:00Z".into()));
    let o = heimdalld(&r, &["contain", "release"]);
    assert!(o.code == 0 && r.read_str(program) == approved && was(&r, program).starts_with("0:0 755 "), "{o:?}");
    assert_eq!(
        o.stdout.lines().filter(|l| l.contains(program)).collect::<Vec<_>>(),
        [format!("still held, for you to judge: {program}"), format!("restored {program} (it was deleted)"),]
    );
    assert_eq!(status(&r, &sha_of(&changed)), "held");
    // (nobody else's file is there: the changed one that is held keeps the approved one from nothing)
    r.tool("systemctl", "exit 0\n");
    for way in [&["trust", "restore"][..], &["contain", "emergency", "--yes"]] {
        std::fs::remove_file(r.host(program)).unwrap();
        let o = heimdalld(&r, way);
        assert!(there(&r, program) && r.read_str(program) == approved, "{o:?}");
    }
}

/// What is said of a held file that could not go back.
fn by_hand(sha: &str, path: &str) -> String {
    let sha = &sha[..12];
    format!(
        "To put it back as it was: sudo heimdalld immunity release {sha}. If that doesn't work: sudo heimdalld immunity forget \
         {sha}, then sudo heimdalld trust restore {path} to put the signed copy there"
    )
}

/// `trust restore` lays no copy where the held file goes back to, and says how that is done. A signed file with the same content that
/// is held from somewhere else only is not that one.
#[test]
fn trust_restore_leaves_what_is_held() {
    let (program, other, same) = ("/opt/agent/run", "/opt/agent/other", "/opt/agent/same");
    let build = |r: &Root| {
        for (p, content, mode) in [(program, "#!/bin/sh", 0o755), (other, "other", 0o600), (same, "#!/bin/sh", 0o755)] {
            r.write_mode(p, text(content), mode);
        }
    };
    let r = signed("restore-held", build, &[program, other, same]);
    let (before, sha) = (was(&r, program), sha_of(&r.read_str(program)));
    contained(&r, &[program]);
    [other, same].iter().for_each(|p| std::fs::remove_file(r.host(p)).unwrap());
    let o = heimdalld(&r, &["trust", "restore"]);
    let restored = [other, same].map(|p| format!("restored {p} (it was deleted)\n")).concat();
    assert_eq!((o.code, o.stdout), (1, restored));
    let why = format!("it's in quarantine (found during a containment: a test). {}", by_hand(&sha, program));
    assert_eq!(o.stderr, format!("heimdalld trust: not restored: {program}: {why}\n"));
    assert!(!there(&r, program));
    assert_eq!(heimdalld(&r, &["immunity", "release", &sha[..12]]).code, 0);
    assert_eq!(was(&r, program), before);
}

/// After a release nothing the containment took is held without a word: also what ClamAV or the owner has judged since, and what is held
/// from somewhere else too. The signed copy of what is a threat by now is none to be put back.
#[test]
fn whatever_stays_held_is_told() {
    let files = ["known", "threat", "his", "proven"].map(|name| format!("/opt/agent/{name}"));
    let paths: Vec<&str> = files.iter().map(String::as_str).collect();
    let build = |r: &Root| {
        paths.iter().for_each(|p| {
            r.write_mode(p, text(p), 0o755);
        })
    };
    let r = signed("release-told", build, &paths[..2]);
    r.write("/etc/heimdall/trust/watch.json", format!(r#"{{"files":["{threat}"]}}"#, threat = paths[1]));
    contained(&r, &paths);
    let (of, [known, threat, his, _]) = (|p: &str| sha_of(&text(p)), &files);
    change(&r, |e| match e["sha256"].as_str().unwrap() {
        sha if sha == of(known) => (e["status"], e["clamav"]) = ("reference".into(), "Test.Evil".into()),
        sha if sha == of(threat) => e["status"] = "immune".into(),
        // the owner held that file before, from his home; the containment added the other place
        sha if sha == of(his) => {
            (e["source"], e["original"], e["reason"]) = ("owner".into(), "/home/owner/his".into(), "odd".into());
            e["copies"] = serde_json::json!([his]);
            e["copies_as"] = serde_json::json!([{"path": his, "uid": 0, "gid": 0, "mode": 0o755, "mtime": 1, "source": "containment"}]);
        }
        _ => (e["seen_since"], e["held_at"]) = ("2026-01-01T00:00:00Z".into(), "2026-02-01T00:00:00Z".into()),
    });
    // (she would run without a file that decides how she behaves: until he takes it off the list, the lock stays)
    let o = heimdalld(&r, &["contain", "release"]);
    assert!(o.code == 1 && o.stderr.contains(&format!("{threat} isn't as you approved it, so the lock stays")) && there(&r, LOCK), "{o:?}");
    r.write("/etc/heimdall/trust/watch.json", "{}");
    std::fs::remove_file(r.host(&files[3])).unwrap();
    change(&r, |e| {
        if e["status"] == "released" {
            e["status"] = "held".into();
        }
    });
    let o = heimdalld(&r, &["contain", "release"]);
    let mut lines: Vec<&str> = o.stdout.lines().collect();
    lines.sort_unstable();
    let held = |p: &str, why: &str| format!("still held, for you to judge: {p}: {why}");
    let mut want = [
        held(known, "ClamAV knows it as Test.Evil: it stays"),
        held(threat, "it was confirmed as a threat: it stays"),
        held(his, "the same file is held from /home/owner/his too (odd)"),
        format!("not restored: {known}: ClamAV knows it as Test.Evil: it stays"),
        format!("not restored: {threat}: it was confirmed as a threat: it stays"),
        "released: Sarina can start again".into(),
    ];
    want.sort_unstable();
    lines.retain(|l| !l.starts_with("put back /opt/agent/proven (proof: ") && !l.starts_with("asking ClamAV about a file"));
    assert_eq!((o.code, lines), (0, want.iter().map(String::as_str).collect()), "{o:?}");
    assert!(paths.iter().map(|p| there(&r, p)).eq([false, false, false, true]) && !there(&r, LOCK), "{o:?}");

    // the places a containment adds to what is held already are its own; and a store that cannot be read says so
    r.write_mode(his, text(his), 0o755);
    let store = heimdall::cli::immunity::store::Store { dir: r.host("/data").display().to_string(), signatures: String::new() };
    let first = r.write("/data/files/first", text(his)).host("/data/files/first");
    store.quarantine(None, first.to_str().unwrap(), "odd", "owner", None).unwrap();
    let second = r.write("/data/files/second", text(his)).host("/data/files/second");
    let kept = store.quarantine(None, second.to_str().unwrap(), "found", "containment", None).unwrap();
    use heimdall::cli::immunity::store::taken_by;
    assert_eq!(taken_by(&kept.entry, "containment"), [second.to_str().unwrap()]);
    assert_eq!(taken_by(&kept.entry, "owner"), [first.to_str().unwrap()]);
    // it came back to where he held it from, and the containment took it from there too (HEI-131)
    std::fs::write(&first, text(his)).unwrap();
    let kept = store.quarantine(None, first.to_str().unwrap(), "found", "containment", None).unwrap();
    assert_eq!(taken_by(&kept.entry, "containment"), [first.to_str().unwrap(), second.to_str().unwrap()]);
    assert_eq!(taken_by(&kept.entry, "owner"), [first.to_str().unwrap()]);
    r.write(INDEX, "{").write(LOCK, "");
    for args in [["contain", "release"], ["trust", "restore"]] {
        let o = heimdalld(&r, &args);
        assert!(
            o.code == 1 && o.stderr.contains("couldn't read what's in quarantine, so nothing was put back") && there(&r, LOCK),
            "{o:?}"
        );
    }
}

/// A containment from its beginning to its end: the signed program she runs is held, the emergency step lays no copy at its place, and
/// the release puts it back as it was.
#[test]
fn a_program_she_ran_comes_back_after_an_emergency() {
    let program = "/opt/sarina-tool";
    let build = |r: &Root| {
        r.tool("systemctl", "exit 0\n").write_mode(program, std::fs::read("/bin/bash").unwrap(), 0o751);
        r.sh(&format!("chgrp 960 \"$R{program}\"; touch -d '2026-01-02 03:04:05.5' \"$R{program}\"; mkfifo \"$R/tmp/never\""));
    };
    let r = signed("release-emergency", build, &[program]);
    let before = was(&r, program);
    let start = "(cd \"$R\" && chroot \"$R\" /opt/sarina-tool -c 'read x <> /tmp/never' </dev/null >/dev/null 2>&1 &)\n\
                 until grep -qsx sarina-tool \"$R\"/proc/[0-9]*/comm; do sleep 0.05; done\n";
    let o = r.run(&rust_bin(), &["contain", "emergency", "--yes"], &opts(start));
    let held: Vec<_> = entries(&r).iter().map(|e| (e["original"].clone(), e["status"].clone(), e["source"].clone())).collect();
    assert_eq!((held, there(&r, program)), (vec![(program.into(), "held".into(), "containment".into())], false), "{o:?}");
    assert!(o.stderr.contains(&format!("approved files put back: none; not {program}: it's in quarantine (")), "{o:?}");
    let o = heimdalld(&r, &["contain", "release"]);
    assert_eq!((o.code, was(&r, program)), (0, before), "{o:?}");
}

/// HEI-132, point 8: a lock without its text (it is empty after a full disk) is as old as its file, not from the year 1.
#[test]
fn a_lock_without_its_text_is_as_old_as_its_file() {
    let r = Root::new("status-empty");
    let unreadable = "unreadable lock (still a lock)";
    for (text, reason) in [
        ("", unreadable),
        ("locked by hand", unreadable),
        (r#"{"since": 5, "reason": "kept?"}"#, unreadable),
        (r#"{"reason": "an older one"}"#, "an older one"),
    ] {
        r.write(LOCK, text);
        r.sh(&format!("touch -d '2026-03-02T12:34:56Z' \"$R{LOCK}\""));
        let o = heimdalld(&r, &["contain", "status"]);
        assert_eq!(o.code, 1, "{o:?}");
        assert!(o.stdout.starts_with(&format!("Sarina: contained since 2026-03-02 07:34\nreason: {reason}\n")), "{o:?}");
    }
}

/// What the containment held and cannot go back is no reason to leave its place empty: a damaged sample, a file of root's in a folder that
/// its account can write to. The signed copy is laid there, and he may start her. And what `trust restore` says that he can do is so.
#[test]
fn where_the_held_file_cannot_go_back_its_signed_copy_is_laid() {
    let (program, policy) = ("/opt/agent/run", "/home/owner/.sarina/policy.json");
    let build = |r: &Root| {
        r.write_mode(program, text("#!/bin/sh"), 0o750).write_mode(policy, text("rules"), 0o644);
        r.sh("chown 1000:1000 \"$R/home/owner\" \"$R/home/owner/.sarina\"");
        r.write("/etc/heimdall/trust/watch.json", format!(r#"{{"files":["{policy}"]}}"#));
    };
    let r = signed("release-cannot", build, &[program, policy]);
    let shas = [program, policy].map(|p| sha_of(&r.read_str(p)));
    let as_it_is =
        |r: &Root| [program, policy].map(|p| was(r, p).rsplit_once(' ').map_or("none".into(), |(as_what, _)| as_what.to_string()));
    contained(&r, &[program, policy]);
    let sample = format!("/var/lib/heimdall-immunity/samples/{}.gz", shas[0]);
    r.sh(&format!("chmod 600 \"$R{sample}\"; echo x > \"$R{sample}\""));
    let o = heimdalld(&r, &["contain", "release"]);
    assert_eq!((o.code, as_it_is(&r)), (0, ["0:0 750".into(), "1000:1000 644".into()]), "{o:?}");
    for (p, why) in [(program, "unexpected EOF"), (policy, "is not a root-only folder: not writing there as root")] {
        assert!(o.stdout.lines().any(|l| l.starts_with(&format!("still held, for you to judge: {p}: ")) && l.contains(why)), "{o:?}");
        assert!(o.stdout.contains(&format!("restored {p} (it was deleted)\n")), "{o:?}");
    }
    assert!(!there(&r, LOCK) && shas.iter().all(|sha| status(&r, sha) == "held"), "{o:?}");

    [program, policy].iter().for_each(|p| r.sh(&format!("rm \"$R{p}\"")).clear());
    for (p, sha) in [program, policy].iter().zip(&shas) {
        let o = heimdalld(&r, &["trust", "restore", p]);
        assert!(o.code == 1 && o.stderr.contains(&by_hand(sha, p)), "{o:?}");
        assert_eq!(heimdalld(&r, &["immunity", "release", &sha[..12]]).code, 1);
        assert_eq!(heimdalld(&r, &["immunity", "forget", &sha[..12]]).code, 0);
        assert_eq!(heimdalld(&r, &["trust", "restore", p]).code, 0);
    }
    assert_eq!(as_it_is(&r), ["0:0 750", "1000:1000 644"]);
}

/// The first place can be any account's copy of the program: the signature for the second one is proof enough, and both get it back, by
/// an entry that an older heimdalld wrote too. While it stays held, a line tells of both.
#[test]
fn a_signed_place_that_is_not_the_first_one_is_not_left_empty() {
    let (theirs, program) = ("/home/mallory/run", "/opt/agent/run");
    let build = |r: &Root| {
        r.write_mode(program, text("#!/bin/sh"), 0o755).write_mode(theirs, text("#!/bin/sh"), 0o755);
        r.sh("chown -R 1002:1002 \"$R/home/mallory\"");
    };
    // (what an older heimdalld did not write: how each was there, or only who took it)
    for older in ["", "copies_as", "source"] {
        let r = signed("release-second", build, &[program]);
        contained(&r, &[theirs, program]);
        change(&r, |e| {
            assert!(e["copies"] == serde_json::json!([program]) && e["copies_as"][0]["path"] == program, "{e}");
            match older {
                "copies_as" => drop(e.as_object_mut().unwrap().remove(older)),
                "source" => drop(e["copies_as"][0].as_object_mut().unwrap().remove(older)),
                _ => e["copies_as"][0]["source"] = "containment".into(),
            }
        });
        // (judged or not, each place it was taken from is told)
        let made = entries(&r);
        change(&r, |e| e["status"] = "immune".into());
        let o = heimdalld(&r, &["contain", "release"]);
        let told =
            |o: &Out, why: &str| [theirs, program].iter().all(|p| o.stdout.contains(&format!("still held, for you to judge: {p}{why}\n")));
        assert!(o.code == 0 && told(&o, ": it was confirmed as a threat: it stays") && !there(&r, program), "older: {older}, {o:?}");
        // (it was held from elsewhere long before, and the containment took it from here: then its time says nothing)
        if older.is_empty() {
            r.write(LOCK, r#"{"since":"2026-01-01T00:00:00Z","reason":"a test","level":"contained"}"#);
            change(&r, |e| (e["source"], e["held_at"]) = ("scan".into(), "2025-12-01T00:00:00Z".into()));
            let o = heimdalld(&r, &["contain", "release"]);
            let still: Vec<&str> = o.stdout.lines().filter(|l| l.starts_with("still held")).collect();
            assert_eq!(still, [format!("still held, for you to judge: {program}: it was confirmed as a threat: it stays")], "{o:?}");
        }
        r.write(INDEX, serde_json::to_vec(&made).unwrap()).write(LOCK, "");
        let o = heimdalld(&r, &["contain", "release"]);
        // (one that does not say whose file it was takes it for theirs, which does not go into root's empty folder: the signed copy does)
        let of = |p: &str| match (older, p == program) {
            ("copies_as", true) => format!("restored {p} (it was deleted)\n"),
            _ => format!("put back {p} (proof: you signed exactly this content (trust list))\n"),
        };
        let back = [theirs, program].iter().all(|p| o.stdout.contains(&of(p)) && there(&r, p));
        assert!(o.code == 0 && back && was(&r, program).starts_with("0:0 755 "), "older: {older}, {o:?}");
    }
}

/// The owner held a file, it came back there, and the containment took it too: the release tells it, and leaves it to him. When it goes
/// back to the first of several places only, who took it from the next one is what the entry says then.
#[test]
fn who_took_a_file_is_kept_for_each_place() {
    let (first, second) = ("/opt/agent/first", "/opt/agent/second");
    let build = |r: &Root| {
        [first, second].iter().for_each(|p| {
            r.write_mode(p, text("#!/bin/sh"), 0o755);
        })
    };
    let r = signed("release-who", build, &[first]);
    contained(&r, &[first, second]);
    let record = |p: &str| serde_json::json!({"path": p, "uid": 0, "gid": 0, "mode": 0o755, "mtime": 1, "source": "containment"});
    change(&r, |e| {
        (e["source"], e["reason"]) = ("owner".into(), "odd".into());
        e["copies_as"] = serde_json::json!([record(first), record(second)]);
    });
    let o = heimdalld(&r, &["contain", "release"]);
    let told =
        [format!("{first}: it was held before that already (odd)"), format!("{second}: the same file is held from {first} too (odd)")];
    assert!(o.code == 0 && told.iter().all(|t| o.stdout.contains(&format!("still held, for you to judge: {t}\n"))), "{o:?}");
    assert!(o.stdout.contains(&format!("restored {first} (it was deleted)\n")) && !there(&r, second), "{o:?}");

    // (the copy that was laid is as the held file was)
    r.write(second, "something else");
    let o = heimdalld(&r, &["immunity", "release", &sha_of(&text("#!/bin/sh"))]);
    let e = &entries(&r)[0];
    assert!(o.code == 1 && e["original"] == second && e["source"] == "containment" && e["status"] == "held", "{o:?} {e}");
    assert!(e.get("copies").is_none() && e.get("copies_as").is_none(), "{e}");
}

/// What came back to the places it is held from, and is taken from there again: the entry says who did so, after the first ones, and
/// nothing of it when the file could not be removed. As what it goes back to the first place is as it was there first.
#[test]
fn a_file_that_is_taken_again_keeps_who_took_it_first() {
    let places = ["/opt/agent/first", "/opt/agent/second"];
    let r = signed("release-again", |_| {}, &["/etc/hosts"]);
    let lay = |mode| {
        places.iter().for_each(|p| {
            r.write_mode(p, text("#!/bin/sh"), mode);
        })
    };
    lay(0o755);
    contained(&r, &places);
    change(&r, |e| e["copies_as"][0]["source"] = "containment".into());
    let known = || {
        let e = &entries(&r)[0];
        let of = |e: &serde_json::Value, path: &str| (e[path].clone(), e["source"].clone(), e["mode"].clone());
        let copies = e["copies_as"].as_array().unwrap().iter().map(|c| of(c, "path"));
        Some(of(e, "original")).into_iter().chain(copies).collect::<Vec<_>>()
    };
    let who = |n: usize, by: &str, mode: u32| (places[n].into(), by.into(), mode.into());
    let before = [who(0, "containment", 0o755), who(1, "containment", 0o755)];
    assert_eq!(known(), before);
    lay(0o700);
    for (fails, want) in [
        (true, before.to_vec()),
        (false, [&before[..1], &[who(0, "owner", 0o755), who(1, "containment", 0o700), who(1, "owner", 0o700)]].concat()),
    ] {
        for p in places {
            let busy = if fails { format!("mount --bind \"$R{p}\" \"$R{p}\"\n") } else { String::new() };
            let o = r.run(&rust_bin(), &["immunity", "hold", "--reason", "odd", p], &opts(&busy));
            assert_eq!(there(&r, p), fails, "{o:?}");
        }
        assert_eq!(known(), want, "could not be removed: {fails}");
    }
}

/// She is contained since the first containment, and the release tells what was held and judged from then on: after an emergency that
/// came later too, and in the very second an empty lock is from. What was judged before that is no news.
#[test]
fn what_was_judged_since_the_first_containment_is_told() {
    let files = ["/opt/agent/before", "/opt/agent/since"];
    let build = |r: &Root| {
        r.tool("systemctl", "exit 0\n");
        files.iter().for_each(|p| {
            r.write_mode(p, text(p), 0o755);
        });
    };
    for (empty, again) in [(false, true), (true, true), (true, false)] {
        let r = signed("release-since", build, &["/etc/hosts"]);
        contained(&r, &files);
        change(&r, |e| {
            let at = if e["original"] == files[0] { "2026-03-01T09:59:59Z" } else { "2026-03-01T10:00:00Z" };
            (e["status"], e["clamav"], e["held_at"]) = ("reference".into(), "Test.Evil".into(), at.into());
        });
        if empty {
            r.write(LOCK, "").sh(&format!("touch -d '2026-03-01T10:00:00.4Z' \"$R{LOCK}\""));
        } else {
            r.write(LOCK, r#"{"since":"2026-03-01T10:00:00Z","reason":"the first","level":"contained"}"#);
        }
        if again {
            let o = heimdalld(&r, &["contain", "emergency", "--yes", "--reason", "the second"]);
            let lock: serde_json::Value = serde_json::from_str(&r.read_str(LOCK)).unwrap_or_else(|e| panic!("{e}: {o:?}"));
            assert_eq!(lock, serde_json::json!({"since": "2026-03-01T10:00:00Z", "reason": "the second", "level": "emergency"}), "{o:?}");
        }
        let o = heimdalld(&r, &["contain", "release"]);
        let told: Vec<&str> = o.stdout.lines().filter(|l| l.starts_with("still held")).collect();
        assert_eq!(told, [format!("still held, for you to judge: {}: ClamAV knows it as Test.Evil: it stays", files[1])], "{o:?}");
    }
}

/// A release lifts the lock it began with, and no other. Another containment begins while it waits for ClamAV, and lays one of its own
/// (or, on a full disk, has the one that is there for its own): then nothing more is put back. When another release has lifted the lock,
/// that is that.
#[test]
fn a_release_lifts_no_lock_of_another_containment() {
    let program = "/opt/agent/run";
    let build = |r: &Root| {
        r.write_mode(program, text("#!/bin/sh"), 0o755);
    };
    let one_more = "echo '{\"reason\":\"another\"}' > /etc/heimdall/x; mv /etc/heimdall/x /etc/heimdall/contained";
    let (touched, lifted) = ("chmod 644 /etc/heimdall/contained", "rm -f /etc/heimdall/contained");
    // (or there was none when it began)
    for (first, meanwhile, ends_well) in
        [(true, one_more, false), (true, touched, false), (true, lifted, true), (false, one_more, false), (false, lifted, true)]
    {
        let r = signed("release-another", build, &[program]);
        contained(&r, &[program]);
        if !first {
            std::fs::remove_file(r.host(LOCK)).unwrap();
        }
        change(&r, |e| e["unscanned"] = true.into());
        r.tool("clamscan", &format!("{meanwhile}\n{CLAMSCAN}"));
        let o = heimdalld(&r, &["contain", "release"]);
        let said = "another containment has started, so the lock stays. Run the release again when it's finished\n";
        assert_eq!((o.code == 0, !there(&r, LOCK), there(&r, program)), (ends_well, ends_well, ends_well), "{meanwhile}: {o:?}");
        assert_eq!((o.stderr.contains(said), o.stdout.contains("released: ")), (!ends_well, ends_well), "{meanwhile}: {o:?}");
        r.tool("clamscan", CLAMSCAN);
        let o = heimdalld(&r, &["contain", "release"]);
        assert!(o.code == 0 && !there(&r, LOCK) && there(&r, program), "{meanwhile}: {o:?}");
    }
}

/// It looks for another one before each file it lays too, and leaves the rest. Of the lock it says what is so: another release can have
/// lifted it.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_release_that_ends_early_says_what_became_of_the_lock() {
    let files = ["/opt/agent/a", "/opt/agent/b"];
    let build = |r: &Root| {
        files.iter().for_each(|p| {
            r.write_mode(p, text(p), 0o755);
        })
    };
    let made = signed("release-early", build, &files);
    made.write(LOCK, "").sh("rm \"$R\"/opt/agent/*");
    let another = "echo '{}' > /etc/heimdall/x; mv /etc/heimdall/x /etc/heimdall/contained";
    let in_the_way = "mkdir /opt/agent/b";
    let failed = "couldn't restore everything, but another release has already lifted the lock: ";
    for (meanwhile, said) in [
        (another.to_string(), "another containment has started, so the lock stays. Run the release again when it's finished\n"),
        (in_the_way.into(), "couldn't restore everything, the lock stays: "),
        (format!("{in_the_way}; rm /etc/heimdall/contained"), failed),
    ] {
        let (r, o) = after(&made, "contain release", &format!("link {}", files[0]), &meanwhile);
        assert!(o.stdout.contains(&format!("restored {} (it was deleted)\n", files[0])), "{meanwhile}: {o:?}");
        assert!(o.stderr.contains(&format!("heimdalld contain: {said}")) && !o.stdout.contains("released: "), "{meanwhile}: {o:?}");
        assert_eq!((r.read(files[1]), there(&r, LOCK)), (None, said != failed), "{meanwhile}: {o:?}");
    }
    let r = signed("release-no-lock", build, &files);
    r.sh("rm \"$R/opt/agent/a\"; mkdir \"$R/opt/agent/a\"");
    let o = heimdalld(&r, &["contain", "release"]);
    assert!(o.code == 1 && o.stderr.contains("heimdalld contain: couldn't restore everything, and there is no lock: "), "{o:?}");
}

/// Between the last look at the lock and its removal nobody lays another: a release waits until it is its turn. Whoever lays the lock
/// does not wait for one that never lets go. The turn's file is root's alone, or any account could keep everybody waiting; and when there
/// can be none, all goes on without it.
#[test]
fn a_lock_is_laid_and_lifted_by_one_at_a_time() {
    let r = signed(
        "release-turns",
        |r| {
            r.tool("systemctl", "exit 0\n");
        },
        &["/etc/hosts"],
    );
    let lock = "\"$R/etc/heimdall/contained\"";
    let turn = format!("for i in 1 2 3; do sleep 1; cat {lock} >> \"$R/tmp/meanwhile\"; done;");
    let begun = "</dev/null >/dev/null 2>&1 &\nuntil [ -e \"$R/tmp/his\" ]; do sleep 0.02; done\n";
    let held = |what: &str| format!("(flock 9; : > \"$R/tmp/his\"; {what} : > \"$R/tmp/over\") 9> \"$R{TURN}\" {begun}");
    // (the signed file is back: that release has begun, and knows only the lock before this one)
    let back = "until [ -e \"$R/etc/hosts\" ]; do sleep 0.02; done";
    let another = format!("{turn} {back}; echo third > \"$R/tmp/x\"; mv \"$R/tmp/x\" {lock};");
    // (who has the turn cannot be ended here, as the program that took it is over)
    let never = format!("for i in $(seq 600); do grep -qs second {lock} && break; sleep 0.1; done; [ $i -lt 600 ];");
    // (nobody was contained in a time still to come: the second one writes its own)
    let first = "{\"since\": \"2099-01-01T00:00:00Z\", \"reason\": \"first\"}\n";
    let (second, release) = (&["contain", "emergency", "--yes", "--reason", "second"][..], &["contain", "release"][..]);
    for (args, setup, stays) in [
        (release, held(&turn), ""),
        (release, held(&another), "third"),
        (second, held(&never), "\"second\""),
        // (a release is not that urgent: it gives up, or has nothing left to do)
        (release, held("sleep 13;"), "first"),
        (release, held(&format!("{back}; rm {lock}; sleep 13;")), ""),
        (second, format!("mkdir \"$R{TURN}\"\n"), "\"second\""),
        (release, format!("mkdir \"$R{TURN}\"\n"), ""),
    ] {
        r.write(LOCK, first);
        let _ = r.sh(&format!("rm -rf \"$R{TURN}\" \"$R\"/etc/hosts \"$R\"/tmp/his \"$R\"/tmp/over \"$R\"/tmp/meanwhile"));
        let o = r.run(&rust_bin(), args, &opts(&setup));
        if setup.contains(&turn) {
            assert_eq!(r.read_str("/tmp/meanwhile"), first.repeat(3), "{o:?}");
        }
        assert_eq!(there(&r, "/tmp/over"), setup.contains("flock") && !setup.contains("sleep 13"), "{setup}: {o:?}");
        assert_eq!(o.stderr.contains(&format!("the lock stays: {TURN}: ")), stays == "first", "{setup}: {o:?}");
        let lock = r.read_str(LOCK);
        assert!(
            there(&r, LOCK) != stays.is_empty() && lock.contains(stays) && (stays == "first" || !lock.contains("2099")),
            "{setup}: {o:?} {lock}"
        );
        assert!(args == second || o.code == i32::from(!stays.is_empty()), "{setup}: {o:?}");
    }
    for args in [release, second] {
        let _ = r.sh(&format!("rm -rf \"$R{TURN}\""));
        r.write(LOCK, first);
        heimdalld(&r, args);
        assert!(was(&r, TURN).starts_with("0:0 600 "), "{args:?}: {}", was(&r, TURN));
    }
}

/// An account can freeze what runs in its session, a release too, and that with the turn in its hand, before it has lifted the lock or
/// after. A containment ends it and lays its lock, at the first or at the next try, and leaves nothing else there.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_release_that_is_stopped_keeps_no_containment_from_its_lock() {
    let (now, emergency) = ("contain now --reason second", "contain emergency --yes --reason second");
    let (looks, lifted) = (format!("flock {TURN}"), format!("unlink {LOCK}"));
    let run = |args: &str, stopped_after: &str| {
        let r = signed("release-stopped", |_| {}, &["/etc/hosts"]);
        r.write(LOCK, "{\"reason\": \"first\"}\n");
        let state = "grep -s '^State:' \"/proc/$(sed -n 's/^stopped //p' /tmp/release)/status\" >> /tmp/state\n";
        r.tool("systemctl", &format!("{state}for i in $(cat /tmp/others); do [ -e /proc/$i ] || echo $i >> /tmp/ended; done\nexit 0\n"));
        let me = std::env::current_exe().unwrap().display().to_string();
        let setup = format!(
            "mount -t tmpfs none \"$R/run\"\n\
             for i in 1 2 3 4 5 6 7 8; do flock \"$R/run/$i\" sleep 300 </dev/null >/dev/null 2>&1 & echo $! >> \"$R/tmp/others\"; done\n\
             until [ $(grep -c FLOCK \"$R/proc/locks\") -ge 8 ]; do sleep 0.02; done\n: > \"$R/opt/cut\"\nmount --bind '{me}' \"$R/opt/cut\"\n\
             CUT=0 CUT_ARGS='contain release' CUT_AFTER='{stopped_after}' CUT_DO=stop chroot \"$R\" /opt/cut --ignored --exact --nocapture \
             a_command_that_is_cut </dev/null >\"$R/tmp/release\" 2>&1\ngrep -q '^stopped ' \"$R/tmp/release\"\n\
             [ -e \"$R{LOCK}\" ] && : > \"$R/tmp/lock-was-there\" || :\n"
        );
        let o = Opts { timeout: std::time::Duration::from_secs(300), ..opts(&setup) };
        let o = r.run(&rust_bin(), &args.split(' ').collect::<Vec<_>>(), &o);
        assert_eq!(there(&r, "/tmp/lock-was-there"), stopped_after == looks, "{o:?} {}", r.read_str("/tmp/release"));
        assert!(r.read_str(LOCK).contains("\"reason\": \"second\""), "{args}, {stopped_after}: {o:?}");
        assert!(args != now || o.code == 0 && o.stderr.contains("containment held"), "{o:?}");
        let state = r.read_str("/tmp/state");
        assert!(!state.contains("stopped") && r.calls().contains("systemctl "), "it was ended: {state} {o:?}");
        assert!(r.read_str("/tmp/others").lines().count() == 8 && !there(&r, "/tmp/ended"), "and nobody else: {o:?}");
        assert!(!r.sh("ls \"$R/etc/heimdall\"").contains("contained."), "{o:?}");
    };
    std::thread::scope(|s| {
        for (args, stopped_after) in [(now, &lifted), (emergency, &looks), (emergency, &lifted)] {
            s.spawn(move || run(args, stopped_after));
        }
    });
    // the first try itself is stopped, with the turn: its time is over, and the next one takes over what it had written
    let made = signed("release-tries", |r| drop(r.tool("systemctl", "exit 0\n").path.clone()), &["/etc/hosts"]);
    let (r, o) = after(&made, emergency, &looks, "stop");
    assert!(o.stdout.contains("\nstopped ") && r.read_str(LOCK).contains("\"reason\": \"second\""), "{o:?}");
    assert!(!r.sh("ls \"$R/etc/heimdall\"").contains("contained."), "{o:?}");
}

/// A power cut takes what is not on the disk yet. So each file is there, under its name, before the store lets go of its own copy, and
/// all of them before the lock is lifted; also what somebody put back who was stopped before he saw to that.
#[test]
#[cfg(target_arch = "x86_64")]
fn what_goes_back_is_on_the_disk_before_anything_lets_go_of_it() {
    let (held, his, again) = ("/opt/agent/run", "/home/owner/.local/bin/tool", "/opt/again/run");
    let (gone, changed, right) = ("/etc/sarina/gone.md", "/home/owner/.sarina/changed.md", "/etc/sarina/right.md");
    let all = [held, his, again, gone, changed, right];
    let build = |r: &Root| {
        all.iter().for_each(|p| {
            r.write_mode(p, text(&format!("#!/bin/sh\n# {p}")), 0o755);
        });
        r.sh("chown -R 1000:1000 \"$R/home/owner\"");
    };
    let made = signed("release-power", build, &all);
    let content = made.read(again).unwrap();
    contained(&made, &[held, his, again]);
    made.write_mode(again, content, 0o755).sh(&format!(
        "rm -r \"$R/opt/agent\" \"$R{gone}\"; echo changed > \"$R{changed}\"; chown 1000:1000 \"$R{changed}\"; touch -d 2026-01-01 \"$R{right}\""
    ));
    let (r, o) = cut(&made, "contain release", 0, false);
    assert!(!there(&r, LOCK) && all.iter().all(|p| was(&r, p).contains(" 7")), "{o:?}");
    // (a file without a name yet is shown as the number it has in its folder)
    let does: Vec<String> = o.stdout.lines().filter_map(|l| l.split_once("does: ")).map(|(_, l)| l.to_string()).collect();
    let nameless =
        |dir: &str| does.iter().find(|l| l.starts_with(&format!("fsync {dir}/#"))).unwrap_or_else(|| panic!("{dir}: {does:#?}")).clone();
    let index = "rename /var/lib/heimdall-immunity/immunity.json".to_string();
    let lift = format!("unlink {LOCK}");
    let new = |p: &str, end: &str| {
        let dir = p.rsplit_once('/').unwrap().0;
        vec![nameless(dir), format!("link {p}"), nameless(dir), format!("fsync {dir}"), end.to_string()]
    };
    let mut first = new(held, "fsync /opt");
    first.push(index.clone());
    let over = [format!("fsync {changed}.heimdall-tmp"), format!("rename {changed}"), "fsync /home/owner/.sarina".into(), lift.clone()];
    let there_already = |p: &str, dir: &str, end: &String| vec![format!("fsync {p}"), format!("fsync {dir}"), end.clone()];
    let steps = [
        first,
        new(his, &index),
        there_already(again, "/opt/again", &index),
        new(gone, &lift),
        there_already(right, "/etc/sarina", &lift),
        over.to_vec(),
        // (and between the last look at the lock and its removal nobody lays another)
        vec![format!("flock {TURN}"), lift.clone()],
    ];
    for want in steps {
        let mut does = does.iter();
        assert!(want.iter().all(|w| does.any(|l| l == w)), "{want:#?} in {:#?}", o.stdout);
    }
    assert_eq!(does.last(), Some(&lift));
}

/// Runs heimdalld with the arguments in CUT_ARGS in the fake root, and looks at each system call with which it, or what it starts,
/// changes something. Before the CUT-th one heimdalld is killed, with CUT_ALL what it has started too. (That is no power cut, which also
/// takes what is not on the disk yet: for that it says what is put there, and when.) Says how many there were. After what it says was
/// done, if that is CUT_AFTER, the line in CUT_DO is run, or for "stop" who did it is stopped, as by its account.
#[test]
#[ignore = "a helper of the tests below, which start it"]
#[cfg(target_arch = "x86_64")]
fn a_command_that_is_cut() {
    use std::os::unix::process::CommandExt;
    let Some(cut) = std::env::var("CUT").ok().map(|n| n.parse::<usize>().unwrap()) else { return };
    // SAFETY: each call is on a process that was started here, with numbers or with memory that is long enough for the answer
    let ptrace = |what: libc::c_uint, pid: i32, a: usize, b: usize| unsafe { libc::ptrace(what, pid, a, b) };
    let changes = |call: i64, args: &[u64]| match call {
        libc::SYS_openat => args[2] as i32 & (libc::O_CREAT | libc::O_TRUNC | libc::O_TMPFILE & !libc::O_DIRECTORY) != 0,
        libc::SYS_write | libc::SYS_writev => args[0] != 1 && args[0] != 2,
        _ => [
            libc::SYS_openat2,
            libc::SYS_execve,
            libc::SYS_exit_group,
            libc::SYS_rename,
            libc::SYS_renameat,
            libc::SYS_renameat2,
            libc::SYS_link,
            libc::SYS_linkat,
            libc::SYS_unlink,
            libc::SYS_unlinkat,
            libc::SYS_mkdir,
            libc::SYS_mkdirat,
            libc::SYS_chmod,
            libc::SYS_fchmod,
            libc::SYS_chown,
            libc::SYS_fchown,
            libc::SYS_utimensat,
        ]
        .contains(&call),
    };
    let mut command = std::process::Command::new("/usr/bin/heimdalld");
    command.args(std::env::var("CUT_ARGS").unwrap().split(' '));
    // SAFETY: one system call between fork and exec
    unsafe {
        command.pre_exec(|| {
            assert_eq!(libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0), 0);
            Ok(())
        })
    };
    let main = command.spawn().unwrap().id() as i32;
    // what a descriptor or an address of the process stands for
    let fd = |pid: i32, n: u64| std::fs::read_link(format!("/proc/{pid}/fd/{}", n as i32)).map_or("?".into(), |p| p.display().to_string());
    let name = |pid: i32, at: u64| {
        let mut b = [0u8; 200];
        let n = std::os::unix::fs::FileExt::read_at(&std::fs::File::open(format!("/proc/{pid}/mem")).unwrap(), &mut b, at).unwrap_or(0);
        String::from_utf8_lossy(b[..n].split(|b| *b == 0).next().unwrap()).into_owned()
    };
    let (mut n, mut begun, mut now) = (0, false, None);
    let after = std::env::var("CUT_AFTER").ok();
    loop {
        let mut status = 0;
        // SAFETY: the status is written to an int
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::__WALL) };
        if pid < 0 {
            break;
        }
        if !libc::WIFSTOPPED(status) {
            continue;
        }
        if !begun {
            let all = libc::PTRACE_O_TRACEFORK | libc::PTRACE_O_TRACEVFORK | libc::PTRACE_O_TRACECLONE | libc::PTRACE_O_TRACEEXEC;
            let how = all | libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL;
            begun = ptrace(libc::PTRACE_SETOPTIONS, pid, 0, how as usize) == 0;
        }
        let mut pass_on = 0;
        match libc::WSTOPSIG(status) {
            at if at == libc::SIGTRAP | 0x80 => {
                // (struct ptrace_syscall_info: 1 is the way in, then come the number and the arguments)
                let mut info = [0u64; 11];
                ptrace(libc::PTRACE_GET_SYSCALL_INFO, pid, std::mem::size_of_val(&info), info.as_mut_ptr() as usize);
                let (enters, call, args) = (info[0] as u8 == 1, info[3] as i64, &info[4..10]);
                let does = match call {
                    _ if !enters => None,
                    libc::SYS_fsync => Some(format!("fsync {}", fd(pid, args[0]))),
                    libc::SYS_flock => Some(format!("flock {}", fd(pid, args[0]))),
                    libc::SYS_rename => Some(format!("rename {}", name(pid, args[1]))),
                    libc::SYS_unlink => Some(format!("unlink {}", name(pid, args[0]))),
                    libc::SYS_linkat => Some(format!("link {}/{}", fd(pid, args[2]), name(pid, args[3]))),
                    _ => None,
                };
                does.iter().for_each(|does| println!("does: {does}"));
                if does.is_some() && does == after && now.is_none() {
                    now = Some(pid);
                } else if !enters && now == Some(pid) {
                    now = Some(0); // (once)
                    let what = std::env::var("CUT_DO").unwrap();
                    if what == "stop" {
                        println!("\nstopped {pid}");
                        ptrace(libc::PTRACE_DETACH, pid, 0, libc::SIGSTOP as usize);
                        if pid == main {
                            return;
                        }
                        continue;
                    }
                    assert!(std::process::Command::new("sh").args(["-c", &what]).status().unwrap().success(), "{what}");
                }
                if enters && changes(call, args) {
                    n += 1;
                    if n == cut && std::env::var_os("CUT_ALL").is_some() {
                        std::process::exit(0); // (and all of them with it)
                    } else if n == cut {
                        // SAFETY: a process that was started here, and has not been waited for
                        unsafe { libc::kill(main, libc::SIGKILL) };
                    }
                }
            }
            libc::SIGTRAP | libc::SIGSTOP => {}
            signal => pass_on = signal as usize,
        }
        ptrace(libc::PTRACE_SYSCALL, pid, 0, pass_on);
    }
    println!("changes: {n}.");
}

/// `args` in a copy of `made`, killed before the `at`-th change (0: not at all).
fn cut(made: &Root, args: &str, at: usize, all: bool) -> (Root, Out) {
    let how = if all { &[("CUT_ALL", "1")][..] } else { &[] };
    watched(made, args, at, how)
}

/// The same not killed, but `what` is done after what it `does`.
fn after(made: &Root, args: &str, does: &str, what: &str) -> (Root, Out) {
    watched(made, args, 0, &[("CUT_AFTER", does), ("CUT_DO", what)])
}

fn watched(made: &Root, args: &str, at: usize, how: &[(&str, &str)]) -> (Root, Out) {
    let r = Root::new("release-cut-at");
    r.tool("clamscan", &format!(": > /asked\n{CLAMSCAN}"));
    r.sh(&format!("cp -a '{}/.' \"$R\"", made.path.display()));
    let me = std::env::current_exe().unwrap();
    let mount = format!("mount --bind '{}' \"$R/usr/bin/heimdalld\"\n", rust_bin().display());
    let mut o = opts(&mount).env("CUT", &at.to_string()).env("CUT_ARGS", args);
    for (name, value) in how {
        o = o.env(name, value);
    }
    let o = r.run_as("/usr/bin/cut", &me, &["--ignored", "--exact", "--nocapture", "a_command_that_is_cut"], &o);
    (r, o)
}

/// `args` killed before each of its changes, both ways; `look` at what is there then, and at what it was that did it.
fn cut_everywhere(made: &Root, args: &str, whole: impl FnOnce(&Root, &Out), look: impl Fn(&Root, &str) + Sync) {
    let (r, o) = cut(made, args, 0, false);
    let steps =
        o.stdout.split("changes: ").nth(1).and_then(|n| n.split('.').next()?.parse::<usize>().ok()).unwrap_or_else(|| panic!("{o:?}"));
    assert!(steps > 30, "{steps} changes: {o:?}");
    whole(&r, &o);
    let next = std::sync::atomic::AtomicUsize::new(2);
    let one = || loop {
        let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (at, all) = (n / 2, n % 2 == 1);
        if at > steps {
            return;
        }
        let (r, o) = cut(made, args, at, all);
        look(&r, &format!("killed before change {at} of {steps} (all at once: {all}): {o:?}"));
    };
    std::thread::scope(|s| (0..8).for_each(|_| drop(s.spawn(one))));
}

/// A release that is killed at any of its steps leaves no half a file and no lock lifted too soon; run again it ends as one that was
/// not stopped.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_release_that_was_cut_off_ends_the_same_when_run_again() {
    let held = ["/opt/agent/held", "/home/owner/.local/bin/held"];
    let gone = ["/opt/agent/gone", "/home/owner/.sarina/gone.md"];
    let changed = "/home/owner/.sarina/changed.md";
    let build = |r: &Root| {
        for (n, p) in held.iter().chain(&gone).chain([&changed]).enumerate() {
            r.write_mode(p, text(&format!("#!/bin/sh\n# {p}")), 0o700 | n as u32);
        }
        r.sh("chown -R 1000:1000 \"$R/home/owner\"; chgrp 960 \"$R\"/opt/agent/*; \
              touch -d '2026-01-02' \"$R/opt/agent/held\" \"$R/home/owner/.local/bin/held\"");
    };
    let made = signed("release-cut", build, &[&held[..], &gone, &[changed]].concat());
    contained(&made, &held);
    made.sh(&format!("rm \"$R{}\" \"$R{}\"; echo changed > \"$R{changed}\"", gone[0], gone[1]));
    // every file with its owner, mode and content, and the time of what was held
    let files = |r: &Root| {
        let all = r.sh("cd \"$R\"; find opt home -type f -exec stat -c '%n %u:%g %a' {} + -exec sha256sum {} + | sort");
        held.iter().fold(all, |all, p| all + &was(r, p))
    };
    let mut end = String::new();
    let whole = |r: &Root, o: &Out| {
        end = files(r);
        assert!(!there(r, LOCK) && end.lines().count() == 12 && end.matches(" 1767").count() == 2, "{end} {o:?}");
    };
    let mut seen = std::sync::Mutex::new(Vec::new());
    cut_everywhere(&made, "contain release", whole, |r, what| {
        let half = files(r);
        seen.lock().unwrap().push((half, there(r, LOCK), what.to_string()));
        let again = heimdalld(r, &["contain", "release"]);
        assert_eq!((again.code, there(r, LOCK)), (0, false), "{what}, then {again:?}");
        assert!(entries(r).iter().all(|e| e["status"] == "released"), "{what}, then {again:?}");
        seen.lock().unwrap().push((files(r), false, format!("{what}, then {again:?}")));
    });
    for (files, locked, what) in seen.get_mut().unwrap() {
        for line in files.lines().filter(|l| !l.contains("changed.md") && !l.starts_with("stat: ")) {
            assert!(end.contains(line), "{what}: {line}");
        }
        assert!(*locked || *files == end, "{what}: {files}");
    }
}

/// Taken from Limbo and stopped right after: the entry does not look as if ClamAV had been asked.
#[test]
#[cfg(target_arch = "x86_64")]
fn what_was_taken_from_limbo_says_that_it_was_not_looked_at() {
    let content = text("from a guest");
    let sha = sha_of(&content);
    let r = Root::new("release-limbo");
    r.write(&format!("/var/lib/limbo/state/exchange-held/{sha}"), &content).mkdir("/var/lib/clamav", 0o755);
    r.write("/var/lib/heimdall/immunity-requests/a.json", format!(r#"{{"take_limbo":"{sha}"}}"#));
    let looked_at = |r: &Root| entries(r).iter().map(|e| e["report"].is_object() && e.get("unscanned").is_none()).collect::<Vec<_>>();
    let whole = |r: &Root, o: &Out| assert!(looked_at(r) == [true] && there(r, "/asked"), "{o:?}");
    cut_everywhere(&r, "immunity run-requests", whole, |r, what| {
        let told = entries(r).iter().all(|e| e["report"].is_object() && (there(r, "/asked") || e["unscanned"] == true));
        assert!(told, "{what}: {}", r.read_str(INDEX));
    });
}
