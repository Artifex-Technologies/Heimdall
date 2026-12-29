//! heimdall-scrub as Minos and Settings run it: the output lines, the exit codes, and never writing over a file.
//! Needs ffmpeg and ffprobe for the scrubbing itself; without them those parts are skipped (the refusals still run).

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_heimdall-scrub"))
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("heimdall-scrub-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A 16-bit mono WAV of `seconds` of quiet noise with a 120 Hz hum, written by hand (no ffmpeg needed).
fn wav(path: &Path, seconds: u32) {
    let sr = 16000u32;
    let n = sr * seconds;
    let mut data = Vec::with_capacity(n as usize * 2);
    let mut x = 12345u32;
    for i in 0..n {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let noise = ((x >> 16) as f32 / 32768.0 - 1.0) * 0.02;
        let hum = 0.05 * (2.0 * std::f32::consts::PI * 120.0 * i as f32 / sr as f32).sin();
        data.extend_from_slice(&(((noise + hum) * 32767.0) as i16).to_le_bytes());
    }
    let mut f = Vec::new();
    f.extend_from_slice(b"RIFF");
    f.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
    f.extend_from_slice(b"WAVEfmt ");
    f.extend_from_slice(&16u32.to_le_bytes());
    f.extend_from_slice(&1u16.to_le_bytes());
    f.extend_from_slice(&1u16.to_le_bytes());
    f.extend_from_slice(&sr.to_le_bytes());
    f.extend_from_slice(&(sr * 2).to_le_bytes());
    f.extend_from_slice(&2u16.to_le_bytes());
    f.extend_from_slice(&16u16.to_le_bytes());
    f.extend_from_slice(b"data");
    f.extend_from_slice(&(data.len() as u32).to_le_bytes());
    f.extend_from_slice(&data);
    std::fs::write(path, f).unwrap();
}

fn have_ffmpeg() -> bool {
    ["ffmpeg", "ffprobe"].iter().all(|p| Command::new(p).arg("-version").output().is_ok_and(|o| o.status.success()))
}

#[test]
fn usage_and_refusals() {
    let d = dir("refuse");
    let a = d.join("a.wav");
    wav(&a, 2);
    let st = Command::new(bin()).arg(&a).output().unwrap();
    assert_eq!(st.status.code(), Some(2));
    let st = Command::new(bin()).arg(&a).arg(&a).output().unwrap();
    assert_eq!(st.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&st.stderr).starts_with("heimdall-scrub: "));
    let b = d.join("b.wav");
    std::fs::write(&b, b"keep me").unwrap();
    let st = Command::new(bin()).arg(&a).arg(&b).output().unwrap();
    assert_eq!(st.status.code(), Some(1));
    assert_eq!(std::fs::read(&b).unwrap(), b"keep me");
    let _ = std::fs::remove_dir_all(&d);
}

/// `cmd`, on a file system that answers these system calls with these errors.
fn refused(cmd: &mut Command, calls: &[(libc::c_long, i32)]) {
    use std::os::unix::process::CommandExt;
    // the number of the call; for each one: jump over the answer unless it is that; let the others through
    let op = |code: u32, jf: u8, k: u32| libc::sock_filter { code: code as u16, jt: 0, jf, k };
    let mut filter = vec![op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0)];
    for (call, errno) in calls {
        filter.push(op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, *call as u32));
        filter.push(op(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ERRNO | *errno as u32));
    }
    filter.push(op(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW));
    // SAFETY: two system calls between fork and exec, on a list that was made before
    unsafe {
        cmd.pre_exec(move || {
            let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr().cast_mut() };
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &program) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// HEI-129: a stick (vfat, exFAT) has no hard links, and a cloud drive may not know the rename that replaces nothing either. The copy is
/// put in place on both, and what appeared at its name meanwhile stays.
#[test]
fn a_copy_is_made_where_there_are_no_hard_links() {
    if !have_ffmpeg() {
        eprintln!("ffmpeg/ffprobe not found: skipped");
        return;
    }
    let no_links = (libc::SYS_linkat, libc::EPERM);
    for (name, calls) in [("stick", vec![no_links]), ("cloud", vec![no_links, (libc::SYS_renameat2, libc::EINVAL)])] {
        let d = dir(name);
        let (a, out) = (d.join("a.wav"), d.join("b.wav"));
        wav(&a, 2);
        for taken in [false, true] {
            let _ = std::fs::remove_file(&out);
            let mut cmd = Command::new(bin());
            cmd.arg(&a).arg(&out);
            refused(&mut cmd, &calls);
            if taken {
                let tools = d.join("tools");
                std::fs::create_dir_all(&tools).unwrap();
                let ffmpeg = tools.join("ffmpeg");
                // the last run of ffmpeg makes the copy; the name is taken while it works
                let script = format!("#!/bin/sh\n: > '{}'\nPATH=/usr/bin:/bin exec ffmpeg \"$@\"\n", out.display());
                std::fs::write(&ffmpeg, script).unwrap();
                std::fs::set_permissions(&ffmpeg, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
                cmd.env("PATH", format!("{}:/usr/bin:/bin", tools.display()));
            }
            let r = cmd.output().unwrap();
            let said = String::from_utf8_lossy(&r.stderr);
            assert_eq!(r.status.success(), !taken, "{name}: {said}");
            assert_eq!(std::fs::metadata(&out).unwrap().len() > 10_000, !taken, "{name}: {said}");
            assert!(!taken || said.contains("File exists"), "{name}: {said}");
        }
        let mut left: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
        left.sort();
        assert_eq!(left, ["a.wav", "b.wav", "tools"], "{name}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn scrubs_a_copy_and_says_where() {
    if !have_ffmpeg() {
        eprintln!("ffmpeg/ffprobe not found: skipped");
        return;
    }
    let d = dir("scrub");
    let a = d.join("-a b.wav");
    wav(&a, 4);
    let out = d.join("-a b (scrubbed).wav");
    let r = Command::new(bin()).arg("--progress").arg("--seed").arg("1").arg("--").arg(&a).arg(&out).output().unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let text = String::from_utf8_lossy(&r.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.iter().any(|l| l.starts_with("progress ")));
    assert_eq!(lines.last().copied(), Some(format!("wrote {}", out.display()).as_str()));
    assert!(std::fs::metadata(&out).unwrap().len() > 100_000);
    // no temporary folder left behind
    let left: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".heimdall-scrub-"))
        .collect();
    assert!(left.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn disguise_is_an_added_option() {
    let d = dir("disguise-refuse");
    let a = d.join("a.wav");
    wav(&a, 1);
    for args in [&["--disguise", "nope"][..], &["--disguise"][..], &["--check", "--disguise", "lower"][..]] {
        let st = Command::new(bin()).args(args).arg(&a).arg(d.join("o.wav")).output().unwrap();
        assert_eq!(st.status.code(), Some(2), "{args:?}");
    }
    let _ = std::fs::remove_dir_all(&d);
    if !have_ffmpeg() {
        eprintln!("ffmpeg/ffprobe not found: skipped");
        return;
    }
    let d = dir("disguise");
    let a = d.join("a.wav");
    wav(&a, 3);
    let plain = d.join("plain.wav");
    let out = d.join("disguised.wav");
    let r = Command::new(bin()).args(["--seed", "1"]).arg(&a).arg(&plain).output().unwrap();
    assert!(r.status.success());
    let r = Command::new(bin()).args(["--progress", "--disguise", "higher"]).arg(&a).arg(&out).output().unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let text = String::from_utf8_lossy(&r.stdout);
    assert!(text.lines().any(|l| l.trim().starts_with("voice disguised: higher")));
    // Minos's contract is unchanged: progress lines, and the last line is exactly "wrote PATH"
    assert!(text.lines().any(|l| l.starts_with("progress ")));
    assert_eq!(text.lines().last(), Some(format!("wrote {}", out.display()).as_str()));
    // the same length as the plain scrub
    assert_eq!(std::fs::metadata(&out).unwrap().len(), std::fs::metadata(&plain).unwrap().len());
    let _ = std::fs::remove_dir_all(&d);
}
