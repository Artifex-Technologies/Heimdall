//! That clippy's word about opens that wait (clippy.toml, HEI-130) cannot be turned off unseen (HEI-136): an exception is an
//! `expect` with its reason at the very line, and nothing in the sources allows the lint, or a group it is in.

use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// What is between the brackets of each `word(` in `text`, without spaces and lines.
fn each(text: &str, word: &str) -> Vec<String> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let inner = |after: &str| {
        let mut open = 1;
        let end = after.find(|c| {
            open += i32::from(c == '(') - i32::from(c == ')');
            open == 0
        });
        after[..end.unwrap_or(after.len())].to_string()
    };
    text.split(&format!("{word}(")).skip(1).map(inner).collect()
}

/// Whether what an attribute turns off holds clippy's word about opens: by its name, or with a group.
fn turns_it_off(what: &str) -> bool {
    let all = ["clippy::disallowed_methods", "clippy::disallowed_method", "clippy::style", "clippy::all", "warnings"];
    what.split(',').any(|lint| all.contains(&lint))
}

#[test]
fn no_allow_lets_an_open_that_waits_pass() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    assert!(files.len() > 100, "{}", files.len());
    let (mut allowed, mut exceptions) = (Vec::new(), 0);
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        let name = f.strip_prefix(&src).unwrap().display().to_string();
        for what in each(&text, "allow").iter().filter(|w| turns_it_off(w)) {
            allowed.push(format!("{name}: {what}"));
        }
        for what in each(&text, "expect").iter().filter(|w| turns_it_off(w)) {
            assert!(what.starts_with("clippy::disallowed_methods,reason=\""), "{name}: an exception says why: {what}");
            exceptions += 1;
        }
    }
    // (the commands, which end: lib.rs says so, and those that look as root at what others left switch it on again)
    assert_eq!(allowed, ["lib.rs: clippy::disallowed_methods"]);
    assert!(exceptions > 20, "{exceptions}");
    for f in [
        "lib.rs",
        "main.rs",
        "cli/scan.rs",
        "cli/contain.rs",
        "cli/examine.rs",
        "cli/pkgscan.rs",
        "cli/trust.rs",
        "cli/immunity.rs",
        "cli/respond.rs",
    ] {
        let on = std::fs::read_to_string(src.join(f)).unwrap().contains("#![cfg_attr(not(test), deny(clippy::disallowed_methods))]");
        assert!(on, "{f} switches it on");
    }
}

#[test]
fn an_allow_is_seen_wherever_it_stands() {
    for (text, off) in [
        ("fn f() {\n    #[allow(clippy::disallowed_methods)]\n    let a = 1;\n}", true),
        ("#![allow(\n    dead_code,\n    clippy::disallowed_methods,\n)]", true),
        ("#![cfg_attr(not(test), allow(clippy::all))]", true),
        ("#[allow(warnings, reason = \"x\")]", true),
        ("#[allow(clippy::should_implement_trait)] // clippy::all", false),
    ] {
        assert_eq!(each(text, "allow").iter().any(|w| turns_it_off(w)), off, "{text}");
    }
}

/// The list names every way to open or map a file that the crates in use offer.
#[test]
fn the_list_has_every_open_there_is() {
    let list = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("clippy.toml")).unwrap();
    let libc = "open open64 openat openat64 creat creat64 fopen fopen64 freopen freopen64 open_by_handle_at mmap mmap64";
    let maps = "Mmap::map MmapMut::map_mut MmapRaw::map_raw MmapOptions::map MmapOptions::map_exec MmapOptions::map_mut \
                MmapOptions::map_copy MmapOptions::map_copy_read_only MmapOptions::map_raw MmapOptions::map_raw_read_only";
    let rustix = "open openat openat2";
    for (of, names) in [("libc", libc), ("memmap2", maps), ("rustix::fs", rustix)] {
        for n in names.split_whitespace() {
            assert!(list.contains(&format!("{{ path = \"{of}::{n}\", reason = ")), "{of}::{n}");
        }
    }
}
