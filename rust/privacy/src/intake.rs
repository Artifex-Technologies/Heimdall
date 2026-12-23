//! Safe file intake: the extraction in its sandboxed process (`extract-worker`, see sandbox.rs), the command `extract` around
//! it (a new folder, the files written, each one checked by `scan`, everything removed on a refusal), and the waits with a
//! time limit both use. docs/PRIVACY_PACK.md, "Safe file intake".

use crate::extract::{self, Compression, Format, Options, Outcome, Refusal, Tape, Why};
use crate::{clamav, lookalike, sandbox, scan};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// What a child printed, and whether it was stopped for taking too long.
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: Option<std::process::ExitStatus>,
    pub timed_out: bool,
}

/// Waits for a child (its output read as it comes, `most` bytes of each at most), killing it after `limit`.
pub fn wait_output(mut child: Child, limit: Duration, most: u64) -> Output {
    fn drain<R: Read + Send + 'static>(r: Option<R>, most: u64) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut v = vec![];
            if let Some(r) = r {
                let mut r = r.take(most);
                let _ = r.read_to_end(&mut v);
                // what is over the cap is read and dropped, so the child never blocks on a full pipe
                let _ = std::io::copy(&mut r.into_inner(), &mut std::io::sink());
            }
            v
        })
    }
    let out = drain(child.stdout.take(), most);
    let err = drain(child.stderr.take(), most);
    let end = Instant::now() + limit;
    let mut timed_out = false;
    // most children take a few milliseconds (one clamdscan per file)
    let mut nap = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < end => {
                std::thread::sleep(nap);
                nap = (nap * 2).min(Duration::from_millis(20));
            }
            Ok(None) => {
                timed_out = true;
                let _ = child.kill();
                break child.wait().ok();
            }
            Err(_) => break None,
        }
    };
    Output { stdout: out.join().unwrap_or_default(), stderr: err.join().unwrap_or_default(), status, timed_out }
}

// ---- the engine on an open file ----

/// The decompressors run as programs (inside the sandbox, which lets it run what is under /usr), each with a memory limit.
fn decompressor(c: Compression, file: std::fs::File) -> Result<(Box<dyn Tape>, Option<Child>), Refusal> {
    let (prog, args): (&str, &[&str]) = match c {
        Compression::None => return Ok((Box::new(std::io::BufReader::with_capacity(64 << 10, file)), None)),
        Compression::Gzip => {
            return Ok((Box::new(flate2::read::MultiGzDecoder::new(std::io::BufReader::with_capacity(64 << 10, file))), None))
        }
        Compression::Xz => ("/usr/bin/xz", &["-dcq", "--memlimit=256MiB"]),
        Compression::Zstd => ("/usr/bin/zstd", &["-dcq", "--memory=256MB"]),
        Compression::Bzip2 => ("/usr/bin/bzip2", &["-dcq"]),
    };
    let name = prog.rsplit('/').next().unwrap_or(prog);
    // no verdict on the archive: nobody looked into it
    let could_not = |reason: String| Refusal { why: Why::Write, reason, over: None };
    if !Path::new(prog).is_file() {
        return Err(could_not(format!("{name} is not installed, so this archive cannot be opened")));
    }
    // no /dev/null inside the sandbox: standard error is the caller's
    let mut child = Command::new(prog)
        .args(args)
        .env_clear()
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| could_not(format!("{name} could not start: {e}")))?;
    let out = child.stdout.take().ok_or_else(|| could_not(format!("{name} could not start")))?;
    Ok((Box::new(std::io::BufReader::with_capacity(64 << 10, out)), Some(child)))
}

/// Runs the extraction (or the dry run with extract::Discard) on an archive already open.
pub fn engine(file: std::fs::File, name: &str, fmt: Format, o: &Options, sink: &mut dyn extract::Sink) -> Outcome {
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    match fmt {
        Format::Zip => extract::zip(&file, o, sink),
        Format::Tar(c) => {
            let (mut r, child) = match decompressor(c, file) {
                Ok(x) => x,
                Err(e) => return Outcome { refused: Some(e), ..Outcome::default() },
            };
            let mut out = extract::stream(&mut *r, size, &extract::single_name(name), c != Compression::None, o, sink);
            drop(r);
            if let Some(mut ch) = child {
                // stopped early (the tar's end, or a refusal): it dies of a closed pipe, which is fine; an exit code of its
                // own means it found the data damaged (or over its memory limit)
                if let Ok(st) = ch.wait() {
                    if out.refused.is_none() && st.code().is_some_and(|c| c != 0) {
                        out.refused = Some(Refusal {
                            why: Why::Damaged,
                            reason: "it is damaged, or would need more than 256 MiB of memory to unpack".into(),
                            over: None,
                        });
                    }
                }
            }
            out
        }
    }
}

/// Opens an archive for reading: a regular file only (never blocking on a FIFO).
pub fn open_archive(p: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(p)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// The kind of an open archive from its first bytes.
pub fn kind_of(f: &std::fs::File) -> Result<Option<Format>, &'static str> {
    let len = f.metadata().map(|m| m.len()).unwrap_or(0).min(512) as usize;
    let mut head = vec![0u8; len];
    if crate::zip::Source::read_at(f, 0, &mut head).is_err() {
        return Ok(None);
    }
    extract::detect(&head)
}

// ---- the worker (the sandboxed process) ----

fn outcome_json(o: &Outcome) -> Value {
    json!({
        "files": o.files.iter().map(|f| json!({"name": f.name, "path": f.path, "size": f.size})).collect::<Vec<_>>(),
        "skipped": o.skipped.iter().map(|s| json!({"name": s.name, "reason": s.reason})).collect::<Vec<_>>(),
        "refused": o.refused.as_ref().map(|r| {
            json!({
                "why": r.why.id(), "reason": r.reason,
                "over": r.over.map(|v| json!({"limit": v.limit, "value": v.value, "max": v.max})),
            })
        }),
        "unpacked": o.unpacked,
    })
}

fn outcome_from(v: &Value) -> Option<Outcome> {
    let s = |x: &Value, k: &str| x.get(k).and_then(Value::as_str).map(str::to_string);
    let files = v.get("files")?.as_array()?;
    let skipped = v.get("skipped")?.as_array()?;
    Some(Outcome {
        files: files
            .iter()
            .map(|f| Some(extract::Written { name: s(f, "name")?, path: s(f, "path")?, size: f.get("size")?.as_u64()? }))
            .collect::<Option<Vec<_>>>()?,
        skipped: skipped
            .iter()
            .map(|k| Some(extract::Skipped { name: s(k, "name")?, reason: s(k, "reason")? }))
            .collect::<Option<Vec<_>>>()?,
        refused: match v.get("refused") {
            Some(Value::Null) | None => None,
            Some(r) => Some(Refusal {
                why: Why::from_id(r.get("why")?.as_str()?),
                reason: s(r, "reason")?,
                over: match r.get("over") {
                    Some(Value::Null) | None => None,
                    Some(v) => Some(extract::Over {
                        limit: {
                            let named = v.get("limit")?.as_str()?;
                            ["size", "file-size", "ratio", "entries"].into_iter().find(|l| *l == named)?
                        },
                        value: v.get("value")?.as_u64()?,
                        max: v.get("max")?.as_u64()?,
                    }),
                },
            }),
        },
        unpacked: v.get("unpacked").and_then(Value::as_u64).unwrap_or(0),
    })
}

/// `extract-worker [--dry-run] [--allow-large] [--only EXT,EXT | --file NAME] -- ARCHIVE [OUTDIR]`: the process `extract` and
/// `scan` start. It opens the archive and the folder, shuts itself in (sandbox::confine), extracts, and prints one JSON line.
pub fn worker_main(args: &[String]) -> i32 {
    let mut dry = false;
    let mut large = false;
    let mut only = vec![];
    let mut asked: Option<&String> = None;
    let mut rest: Vec<&String> = vec![];
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry = true,
            "--allow-large" => large = true,
            "--only" if i + 1 < args.len() => {
                only = split_only(&args[i + 1]);
                i += 1;
            }
            "--file" if i + 1 < args.len() => {
                asked = Some(&args[i + 1]);
                i += 1;
            }
            "--" => {
                rest.extend(&args[i + 1..]);
                break;
            }
            _ => rest.push(&args[i]),
        }
        i += 1;
    }
    let (archive, outdir) = match (rest.first(), rest.get(1), dry) {
        (Some(a), None, true) => (PathBuf::from(a), None),
        (Some(a), Some(o), false) => (PathBuf::from(a), Some(PathBuf::from(o))),
        _ => return 2,
    };
    let print = |o: &Outcome| println!("{}", outcome_json(o));
    let refuse = |why: Why, reason: String| Outcome { refused: Some(Refusal { why, reason, over: None }), ..Outcome::default() };
    let limits = if large { extract::Limits::large() } else { extract::Limits::default() };
    let o = match asked.map(|name| asked_file(name)) {
        None => Options { only, limits, ..Options::default() },
        Some(Ok(parts)) => Options { only, file: Some(parts), limits: limits.one_file() },
        Some(Err(_)) => return 2,
    };
    let file = match open_archive(&archive) {
        Ok(f) => f,
        Err(e) => {
            print(&refuse(Why::Damaged, format!("it could not be read: {e}")));
            return 0;
        }
    };
    let fmt = match kind_of(&file) {
        Ok(Some(f)) => f,
        Ok(None) => {
            print(&refuse(Why::Unsupported, "it is not an archive Heimdall can open".into()));
            return 0;
        }
        Err(k) => {
            print(&refuse(Why::Unsupported, format!("Heimdall does not open {k} archives")));
            return 0;
        }
    };
    let mut disk = match &outdir {
        Some(o) => match if large { extract::Disk::open_sparing(o) } else { extract::Disk::open(o) } {
            Ok(d) => Some(d),
            Err(e) => {
                print(&refuse(Why::Write, format!("the folder could not be opened: {e}")));
                return 0;
            }
        },
        None => None,
    };
    // a file over the per-file limit makes write() fail with EFBIG instead of killing the process
    // SAFETY: setting a signal's disposition to ignore
    unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    let rep = sandbox::confine(outdir.as_deref());
    if rep.landlock == 0 {
        eprintln!("heimdall-fileguard: Landlock is not available on this kernel; unpacking under the limits only");
    }
    let name = archive.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let out = match disk.as_mut() {
        Some(d) => engine(file, &name, fmt, &o, d),
        None => engine(file, &name, fmt, &o, &mut extract::Discard),
    };
    print(&out);
    0
}

/// "ttf, .OTF ,woff2" -> ["ttf", "otf", "woff2"].
pub fn split_only(s: &str) -> Vec<String> {
    s.split(',').map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase()).filter(|e| !e.is_empty()).collect()
}

/// The parts of the path `--file` names, as the archive's own names are cleaned; an error when no file can have it.
fn asked_file(name: &str) -> Result<Vec<String>, String> {
    let parts = extract::clean_name(name.as_bytes())
        .map_err(|_| format!("{} is not the path of a file in an archive", lookalike::visible(name)))?;
    if parts.is_empty() {
        return Err("--file needs the path of a file in the archive".into());
    }
    Ok(parts)
}

/// Time one unpacking may take: 5 minutes of the clock, 2 of processor time; with `allow_large` (several gigabytes from a slow
/// disk) 3 hours and 1 hour.
fn time_allowed(allow_large: bool) -> (Duration, u64) {
    if allow_large {
        (Duration::from_secs(3 * 3600), 3600)
    } else {
        (Duration::from_secs(300), 120)
    }
}

/// Runs the worker and reads its answer; a worker that crashed, ran out of memory or time is a refusal. `allow_large` runs it
/// with `Limits::large()` (never in a dry run: `scan` keeps the ordinary limits).
pub fn run_worker(exe: &Path, archive: &Path, outdir: Option<&Path>, only: &[String], file: Option<&str>, allow_large: bool) -> Outcome {
    let mut cmd = Command::new(exe);
    cmd.arg("extract-worker");
    if outdir.is_none() {
        cmd.arg("--dry-run");
    }
    if allow_large {
        cmd.arg("--allow-large");
    }
    if !only.is_empty() {
        cmd.arg("--only").arg(only.join(","));
    }
    if let Some(f) = file {
        cmd.arg("--file").arg(f);
    }
    cmd.arg("--").arg(archive);
    if let Some(o) = outdir {
        cmd.arg(o);
    }
    cmd.env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::inherit());
    let (wall, cpu) = time_allowed(allow_large);
    let per_file = if allow_large { extract::Limits::large() } else { extract::Limits::default() }.per_file;
    // SAFETY: setrlimit only, in the child before exec
    unsafe { std::os::unix::process::CommandExt::pre_exec(&mut cmd, sandbox::limits(per_file, cpu)) };
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Outcome {
                refused: Some(Refusal { why: Why::Write, reason: format!("the sandboxed check could not start: {e}"), over: None }),
                ..Outcome::default()
            }
        }
    };
    // the worker's list of files: 100,000 with long names are more than the 10,000 of an ordinary run
    let out = wait_output(child, wall, if allow_large { 256 << 20 } else { 32 << 20 });
    let parsed = serde_json::from_slice::<Value>(&out.stdout).ok().and_then(|v| outcome_from(&v));
    match parsed {
        Some(o) if out.status.is_some_and(|s| s.success()) => o,
        _ => {
            let how = if out.timed_out {
                "it took too long".to_string()
            } else {
                match out.status.map(|s| (s.code(), std::os::unix::process::ExitStatusExt::signal(&s))) {
                    Some((_, Some(sig))) if sig == libc::SIGKILL || sig == libc::SIGXCPU => "it needed too much time or memory".into(),
                    Some((_, Some(_))) | None => "it ran out of memory or crashed".into(),
                    Some((c, None)) => format!("exit {}", c.unwrap_or(-1)),
                }
            };
            Outcome {
                refused: Some(Refusal { why: Why::Bomb, reason: format!("the archive could not be unpacked safely ({how})"), over: None }),
                ..Outcome::default()
            }
        }
    }
}

// ---- the command ----

/// The answer of `extract`: printed as JSON or as text.
pub struct Extracted {
    pub files: Vec<(extract::Written, PathBuf, scan::Checked)>,
    pub skipped: Vec<extract::Skipped>,
    pub refused: Option<String>,
    /// What kind of refusal (`refused` is then set), for a window to decide what it may offer.
    pub why: Option<Cause>,
    /// A usage or reading error (exit 2).
    pub error: bool,
}

/// What `extract` refused for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The archive itself was refused: the reason of the worker, and for a size, ratio or entry limit the numbers.
    Archive(Why, Option<extract::Over>),
    /// A file unpacked from it was refused by the scan (a program dressed as a font, malware).
    Scan,
}

impl Cause {
    /// "bomb" (every size, ratio, entry and folder limit, and what only a bomb does), "escape", "trick", "scan", "write" (no
    /// verdict on the archive: the disk is full or too small for it, or the sandbox or a decompressor could not start), or "other".
    pub fn kind(self) -> &'static str {
        match self {
            Cause::Archive(Why::Bomb | Why::TooBig, _) => "bomb",
            Cause::Archive(Why::Escape, _) => "escape",
            Cause::Archive(Why::Trick, _) => "trick",
            Cause::Scan => "scan",
            Cause::Archive(Why::Write, _) => "write",
            Cause::Archive(..) => "other",
        }
    }
}

impl Extracted {
    fn fail(msg: String) -> Extracted {
        Extracted { files: vec![], skipped: vec![], refused: Some(msg), why: None, error: true }
    }

    pub fn json(&self, allow_large: bool) -> Value {
        let mut v = json!({
            "files": self.files.iter().map(|(w, p, c)| json!({
                "name": w.name, "path": p.display().to_string(), "size": w.size,
                "verdict": c.verdict.id(), "reasons": c.reasons, "clamav": c.clamav.id(),
            })).collect::<Vec<_>>(),
            "skipped": self.skipped.iter().map(|s| json!({"name": s.name, "reason": s.reason})).collect::<Vec<_>>(),
            "refused": self.refused,
        });
        if self.partly_scanned() {
            v["scan"] = json!("partial");
        }
        if self.refused.is_some() {
            let cause = self.why;
            v["kind"] = json!(cause.map_or("other", Cause::kind));
            if let Some(Cause::Archive(_, Some(o))) = cause {
                v["limit"] = json!(o.limit);
                v["value"] = json!(o.value);
                v["max"] = json!(o.max);
                // another run with --allow-large might pass this limit: not when that was this run's, and not when what was
                // already reached is over the caps no flag lifts (that run would only refuse again at once)
                v["allowable"] = json!(!allow_large && o.within_caps());
            }
        }
        v
    }

    /// ClamAV ran and did not look at all of it: it stopped at one of its limits in a file (a big video), or gave no answer
    /// for one. Without ClamAV nothing was scanned: that is each file's "unavailable".
    pub fn partly_scanned(&self) -> bool {
        let (mut seen, mut unseen) = (false, false);
        for (_, _, c) in &self.files {
            match c.clamav {
                clamav::Clam::NotFully(_) => return true,
                clamav::Clam::Unavailable(_) => unseen = true,
                _ => seen = true,
            }
        }
        seen && unseen
    }

    pub fn code(&self) -> i32 {
        if self.error {
            2
        } else if self.refused.is_some() {
            1
        } else {
            0
        }
    }
}

/// `extract`: OUTDIR must not exist; it is made (0700), the archive unpacked into it by the sandboxed worker, and each
/// file checked by `scan` (ClamAV included). On a refusal everything written is removed, OUTDIR too. `allow_large` lifts the
/// ratio and ordinary size limits for this run (extract::Limits::large): the absolute caps, the names and the scan stay, and
/// the disk keeps a reserve (extract::Disk::open_sparing). `file` takes out only the one at that path in the archive
/// (HEI-118): nothing else is written or scanned, and when it cannot be given that is an error, not a refusal.
pub fn extract_command(
    exe: &Path,
    archive: &Path,
    outdir: &Path,
    only: &[String],
    file: Option<&str>,
    allow_large: bool,
    scanner: &clamav::Scanner,
) -> Extracted {
    if file.is_some() && !only.is_empty() {
        return Extracted::fail("--file asks for one file and --only for the files of a kind: only one of the two".into());
    }
    if let Some(Err(e)) = file.map(asked_file) {
        return Extracted::fail(e);
    }
    if let Err(e) = open_archive(archive) {
        return Extracted::fail(format!("{}: {e}", lookalike::visible(&archive.display().to_string())));
    }
    if std::fs::symlink_metadata(outdir).is_ok() {
        return Extracted::fail(format!("{} already exists; give a new folder", lookalike::visible(&outdir.display().to_string())));
    }
    if let Err(e) = std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(outdir) {
        let made = Extracted::fail(format!("{} could not be made: {e}", lookalike::visible(&outdir.display().to_string())));
        return Extracted { why: Some(Cause::Archive(Why::Write, None)), ..made };
    }
    let _ = std::fs::set_permissions(outdir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let root = std::fs::canonicalize(outdir).unwrap_or_else(|_| outdir.to_path_buf());
    let remove = || {
        let _ = std::fs::remove_dir_all(&root);
    };
    let out = run_worker(exe, archive, Some(&root), only, file, allow_large);
    if let Some(r) = out.refused {
        remove();
        return Extracted {
            files: vec![],
            skipped: out.skipped,
            refused: Some(r.reason),
            why: Some(Cause::Archive(r.why, r.over)),
            error: r.why == Why::Asked,
        };
    }
    let paths: Vec<PathBuf> = out.files.iter().map(|w| root.join(&w.path)).collect();
    let checked = scan::scan(&paths, &scan::Settings { worker: Some(exe.to_path_buf()), archives: true }, scanner);
    let error = checked.iter().any(|c| c.error);
    let refused = checked
        .iter()
        .zip(&out.files)
        .find(|(c, _)| c.verdict == scan::Verdict::Refused)
        .map(|(c, w)| format!("{}: {}", w.name, c.reasons.first().cloned().unwrap_or_default()));
    if refused.is_some() || error {
        remove();
    }
    let files = out.files.into_iter().zip(paths).zip(checked).map(|((w, p), c)| (w, p, c)).collect();
    let why = refused.is_some().then_some(Cause::Scan);
    Extracted { files, skipped: out.skipped, refused, why, error }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(why: Why, over: Option<extract::Over>) -> Extracted {
        Extracted { files: vec![], skipped: vec![], refused: Some("words".into()), why: Some(Cause::Archive(why, over)), error: false }
    }

    #[test]
    fn the_refusal_json_says_what_kind_and_which_limit() {
        let ratio = extract::Over { limit: "ratio", value: 101, max: 100 };
        let v = refused(Why::Bomb, Some(ratio)).json(false);
        assert_eq!(v["refused"], "words");
        assert_eq!(
            (v["kind"].as_str(), v["limit"].as_str(), v["value"].as_u64(), v["max"].as_u64()),
            (Some("bomb"), Some("ratio"), Some(101), Some(100))
        );
        assert_eq!(v["allowable"], true);
        // a size or entry limit is a bomb too; a run that was already allowed is not offered again
        let size = extract::Over { limit: "size", value: 7 << 30, max: 512 << 20 };
        let v = refused(Why::TooBig, Some(size)).json(true);
        assert_eq!((v["kind"].as_str(), v["limit"].as_str(), v["allowable"].as_bool()), (Some("bomb"), Some("size"), Some(false)));
        // one file over its limit is "file-size", allowable like the total
        let file = extract::Over { limit: "file-size", value: 300 << 20, max: 256 << 20 };
        let v = refused(Why::TooBig, Some(file)).json(false);
        assert_eq!((v["limit"].as_str(), v["allowable"].as_bool()), (Some("file-size"), Some(true)));
        // what was already reached is over the caps --allow-large keeps: that run would refuse at once, so no Allow
        for (limit, value, allowable) in [
            ("entries", extract::ABSOLUTE_ENTRIES as u64, true),
            ("entries", extract::ABSOLUTE_ENTRIES as u64 + 1, false),
            ("size", extract::ABSOLUTE_TOTAL, true),
            ("size", extract::ABSOLUTE_TOTAL + 1, false),
            ("file-size", extract::ABSOLUTE_TOTAL + 1, false),
            ("ratio", u64::MAX, true),
        ] {
            let v = refused(Why::TooBig, Some(extract::Over { limit, value, max: 1 })).json(false);
            assert_eq!(v["allowable"].as_bool(), Some(allowable), "{limit} {value}");
        }
        // a bomb that is no limit (overlapping entries) has no numbers and cannot be allowed
        let v = refused(Why::Bomb, None).json(false);
        assert_eq!(v["kind"], "bomb");
        assert!(["limit", "value", "max", "allowable"].iter().all(|k| v.get(k).is_none()));
        for (why, kind) in
            [(Why::Escape, "escape"), (Why::Trick, "trick"), (Why::Names, "other"), (Why::Damaged, "other"), (Why::Write, "write")]
        {
            let v = refused(why, None).json(false);
            assert_eq!(v["kind"], kind);
            assert!(v.get("limit").is_none() && v.get("allowable").is_none());
        }
        let scan = Extracted { why: Some(Cause::Scan), ..refused(Why::Damaged, None) };
        assert_eq!(scan.json(false)["kind"], "scan");
        // a usage error is "other"; an archive that was fine has none of the extra keys
        assert_eq!(Extracted::fail("x".into()).json(false)["kind"], "other");
        let ok = Extracted { refused: None, why: None, ..refused(Why::Bomb, None) };
        let doc = ok.json(false);
        let mut keys: Vec<&String> = doc.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["files", "refused", "skipped"]);
    }

    /// HEI-102: a sandbox that could not start and a folder that could not be made are no verdict on the archive.
    #[test]
    fn a_failure_to_do_the_work_is_kind_write() {
        let base = std::env::temp_dir().join(format!("heimdall-intake-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let a = base.join("a.zip");
        std::fs::write(&a, extract::tests::build(&[extract::tests::Raw::stored("a.txt", b"x")])).unwrap();
        let run = |exe: &str, out: &str| extract_command(Path::new(exe), &a, &base.join(out), &[], None, false, &clamav::Scanner::none());
        let r = run("/nonexistent/heimdall-fileguard", "out");
        let v = r.json(false);
        assert_eq!((r.code(), v["kind"].as_str()), (1, Some("write")), "{v}");
        assert!(v["refused"].as_str().unwrap().starts_with("the sandboxed check could not start: "), "{v}");
        assert!(!base.join("out").exists());
        let r = run("/usr/bin/true", "no such folder/out");
        assert_eq!((r.code(), r.json(false)["kind"].as_str()), (2, Some("write")));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// HEI-100: "scan": "partial" when ClamAV ran and did not look at everything, and only then.
    #[test]
    fn a_partly_scanned_archive_says_so() {
        use clamav::Clam;
        let with = |clams: &[Clam]| {
            let files = clams.iter().map(|c| {
                let mut k = scan::own(Path::new("/nonexistent"), &scan::Settings::default());
                k.clamav = c.clone();
                (extract::Written { name: "a".into(), path: "a".into(), size: 1 }, PathBuf::from("/x/a"), k)
            });
            let r = Extracted { files: files.collect(), skipped: vec![], refused: None, why: None, error: false };
            r.json(true).get("scan").and_then(Value::as_str).map(str::to_string)
        };
        let partial = Some("partial".to_string());
        assert_eq!(with(&[Clam::Clean, Clam::NotFully("it is bigger than ClamAV's limits".into())]), partial);
        assert_eq!(with(&[Clam::Clean, Clam::Unavailable(Some("ClamAV did not answer for it".into()))]), partial);
        assert_eq!(with(&[Clam::Clean, Clam::Infected("X".into())]), None);
        assert_eq!(with(&[Clam::Unavailable(None), Clam::Unavailable(None)]), None, "no ClamAV: each file says unavailable");
        assert_eq!(with(&[]), None);
    }

    #[test]
    fn the_numbers_survive_the_worker() {
        for over in [
            None,
            Some(extract::Over { limit: "size", value: 5, max: 4 }),
            Some(extract::Over { limit: "file-size", value: 5, max: 4 }),
            Some(extract::Over { limit: "entries", value: 101, max: 100 }),
        ] {
            let o = Outcome { refused: Some(Refusal { why: Why::TooBig, reason: "r".into(), over }), ..Outcome::default() };
            let back = outcome_from(&outcome_json(&o)).unwrap();
            assert_eq!(back.refused, o.refused);
        }
    }
}
