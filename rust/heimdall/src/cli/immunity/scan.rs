//! ClamAV as Heimdall runs it, and `heimdalld scan-files` (Go: internal/scan): clamdscan when a ClamAV daemon's socket is
//! there, else clamscan, found on the PATH as Go's `exec.LookPath` finds them; the files collected as Go's `filepath.WalkDir`
//! walks (links never followed, unreadable folders skipped), the exclusions matched as Go's `filepath.Match`, the remembered
//! files kept in Go's JSON, the scan in batches of 200. Paths are bytes throughout, as Go's strings are.

use super::gomatch::go_match;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;

/// What `scan_batch` says of a file ClamAV did not mention.
const NOT_REPORTED: &str = "not reported by ClamAV";
const SOCKETS: &[&str] = &["/run/clamav/clamd.ctl", "/run/clamav/clamd.sock", "/var/run/clamav/clamd.ctl"];

/// Go's `exec.LookPath` for a plain name: the first executable regular file of that name in the PATH.
pub fn look_path(name: &str) -> Option<String> {
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':') {
        let dir = if dir.is_empty() { "." } else { dir };
        let p = format!("{dir}/{name}");
        if let Ok(m) = std::fs::metadata(&p) {
            if m.is_file() && m.permissions().mode() & 0o111 != 0 {
                return Some(p);
            }
        }
    }
    None
}

/// clamdscan answers "OK" for these two and scans nothing (HEI-121).
pub const EXCLUDED: &str = "clamd's settings exclude it (ExcludePath)";
pub const IS_LINK: &str = "it is a link now, and ClamAV does not follow links";

/// What a file is now: only regular files are given to ClamAV, but one can be swapped for a link before its turn.
pub fn is_link(path: &[u8]) -> bool {
    std::fs::symlink_metadata(OsStr::from_bytes(path)).is_ok_and(|m| m.file_type().is_symlink())
}

/// The scanner: clamdscan or clamscan, or none.
pub struct ClamAv {
    bin: String,
}

/// How the names of ClamAV's limits begin.
const AT_LIMIT: &str = "Heuristics.Limits.Exceeded";

/// One file's result.
#[derive(Clone, Debug, Default)]
pub struct ScanResult {
    pub path: Vec<u8>,
    pub infected: bool,
    pub signature: String,
    pub error: String,
}

impl ScanResult {
    /// ClamAV stopped at one of its limits (`Heuristics.Limits.Exceeded.*`): the file was not fully scanned, and no malware was
    /// found in it.
    pub fn at_limit(&self) -> bool {
        self.signature.starts_with(AT_LIMIT)
    }

    /// Whether this answer stays when ClamAV writes another line about the same file ("Virus(es) detected ERROR" after what it
    /// found, or after the limit it stopped at): a find always, a limit unless the other line is a find. "OK" comes after
    /// "Excluded" too; a find there means that a file with a line break in its name has written the "Excluded".
    fn stays(&self, found: bool) -> bool {
        self.infected && !(found && self.at_limit()) || !found && self.error == EXCLUDED
    }
}

impl Default for ClamAv {
    fn default() -> ClamAv {
        ClamAv::new()
    }
}

impl ClamAv {
    /// Go's `scan.NewClamAV`.
    pub fn new() -> ClamAv {
        if let Some(p) = look_path("clamdscan") {
            if SOCKETS.iter().any(|s| std::fs::metadata(s).is_ok()) {
                return ClamAv { bin: p };
            }
        }
        ClamAv { bin: look_path("clamscan").unwrap_or_default() }
    }

    pub fn available(&self) -> bool {
        !self.bin.is_empty()
    }

    /// The program chosen ("" when none).
    pub fn bin(&self) -> &str {
        &self.bin
    }

    /// Whether it is clamdscan, which hands the files to the clamd daemon (its signatures already loaded).
    pub fn is_daemon(&self) -> bool {
        self.bin.ends_with("clamdscan")
    }

    fn args(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = vec!["--no-summary".into()];
        if self.is_daemon() {
            // --verbose: it says which files clamd.conf excludes, before it calls them "OK"
            a.extend(["--fdpass".into(), "--verbose".into()]);
        }
        a.push("--".into());
        a
    }

    /// What the reference says about each of some files: its signature, "" for one it does not know, an error where it gave no
    /// answer. Only a line about the very file is one (HEI-124): a scanner that was killed or has no signatures says nothing of it,
    /// and may end as if all were well.
    pub fn answers(&self, paths: &[Vec<u8>]) -> Vec<Result<String, String>> {
        let (res, trouble) = self.batch(paths);
        let answer = |r: &ScanResult| match r.error.as_str() {
            "" => super::store::reference_answer(r),
            e => {
                let why = if e == NOT_REPORTED { trouble.as_str() } else { e };
                Err(format!("scan: clamav failed on {}: {why}", crate::gotext::lossy(&r.path)))
            }
        };
        res.iter().map(answer).collect()
    }

    /// Go's `ScanBatch`: many files in one run; a file ClamAV did not mention is "not reported by ClamAV".
    pub fn scan_batch(&self, paths: &[Vec<u8>]) -> Vec<ScanResult> {
        self.batch(paths).0
    }

    /// `scan_batch`, and what ClamAV said that is about none of the files, or how it ended.
    fn batch(&self, paths: &[Vec<u8>]) -> (Vec<ScanResult>, String) {
        let mut res: Vec<ScanResult> =
            paths.iter().map(|p| ScanResult { path: p.clone(), error: NOT_REPORTED.into(), ..Default::default() }).collect();
        if !self.available() || paths.is_empty() {
            for r in &mut res {
                r.error = "ClamAV is not installed".into();
            }
            return (res, String::new());
        }
        let mut index: BTreeMap<&[u8], usize> = BTreeMap::new();
        for (i, p) in paths.iter().enumerate() {
            index.insert(p, i);
        }
        let mut args = self.args();
        args.extend(paths.iter().map(|p| OsStr::from_bytes(p).to_os_string()));
        let (out, code) = combined(&self.bin, &args);
        let mut others: Vec<String> = Vec::new();
        for line in scanner_lines(&out, 1 << 20) {
            let line = trim_space_bytes(line);
            if ![&b" OK"[..], b" FOUND"].iter().any(|end| line.ends_with(end)) && others.len() < 5 {
                others.push(crate::gotext::lossy(line).chars().take(200).collect());
            }
            let Some(i) = rfind(line, b": ") else { continue };
            let Some(&idx) = index.get(&line[..i]) else { continue };
            let verdict = &line[i + 2..];
            if res[idx].stays(verdict.ends_with(b" FOUND")) {
                continue;
            }
            if verdict == b"OK" {
                let error = if self.is_daemon() && is_link(&paths[idx]) { IS_LINK.into() } else { String::new() };
                res[idx] = ScanResult { path: paths[idx].clone(), error, ..Default::default() };
            } else if verdict == b"Excluded" {
                res[idx].error = EXCLUDED.into();
            } else if let Some(sig) = verdict.strip_suffix(b" FOUND") {
                res[idx] =
                    ScanResult { path: paths[idx].clone(), infected: true, signature: crate::gotext::lossy(sig), ..Default::default() };
            } else if verdict.ends_with(b" ERROR") {
                res[idx] = ScanResult { path: paths[idx].clone(), error: crate::gotext::lossy(line), ..Default::default() };
            }
        }
        match code {
            None => others.push("it did not start, or was killed".into()),
            Some(c) if others.is_empty() => others.push(format!("it said nothing about it (exit status {c})")),
            _ => {}
        }
        (res, others.join("\n"))
    }
}

/// A pipe: the end to read from, and the one to write to.
pub fn pipe() -> std::io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0i32; 2];
    // SAFETY: pipe2 fills the two descriptors; each is owned by exactly one File below
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { (std::fs::File::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1])) })
}

/// Go's `CombinedOutput`: both streams into one buffer, and the exit code (None: it did not run or was killed).
fn combined(bin: &str, args: &[OsString]) -> (Vec<u8>, Option<i32>) {
    let Ok((mut rf, wo)) = pipe() else { return (Vec::new(), None) };
    let Ok(we) = wo.try_clone() else { return (Vec::new(), None) };
    let mut scanner = std::process::Command::new(bin);
    scanner.args(args).stdin(std::process::Stdio::null()).stdout(wo).stderr(we);
    // a scan nobody waits for any longer ends with whoever started it
    // SAFETY: one system call between fork and exec
    unsafe {
        scanner.pre_exec(|| Ok(rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?));
    }
    let Ok(mut child) = scanner.spawn() else { return (Vec::new(), None) };
    drop(scanner); // (it has the pipe's other end)
    let mut out = Vec::new();
    let _ = std::io::Read::read_to_end(&mut rf, &mut out);
    let code = child.wait().ok().and_then(|s| s.code());
    (out, code)
}

/// Go's bufio.Scanner lines (CR before LF dropped), stopping at a line longer than `max`.
pub fn scanner_lines(b: &[u8], max: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < b.len() {
        let end = b[start..].iter().position(|&c| c == b'\n').map_or(b.len(), |i| start + i);
        if end - start > max || (end == b.len() && end - start >= max) {
            break;
        }
        let mut line = &b[start..end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        out.push(line);
        start = end + 1;
    }
    out
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// Go's `strings.TrimSpace` for the ASCII spaces (ClamAV's lines carry no others at their ends).
fn trim_space_bytes(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|&c| !is_space(c)).unwrap_or(b.len());
    let e = b.iter().rposition(|&c| !is_space(c)).map_or(s, |i| i + 1);
    &b[s..e.max(s)]
}

fn rfind(h: &[u8], n: &[u8]) -> Option<usize> {
    (0..=h.len().checked_sub(n.len())?).rev().find(|&i| &h[i..i + n.len()] == n)
}

/// Go's `scan.Excluder`.
pub struct Excluder {
    pub patterns: Vec<String>,
}

impl Excluder {
    pub fn matches(&self, path: &[u8]) -> bool {
        for p in &self.patterns {
            if p.is_empty() {
                continue;
            }
            if p.contains(['*', '?', '[']) {
                if go_match(p.as_bytes(), path) == Some(true) {
                    return true;
                }
                if go_match(p.as_bytes(), &base_bytes(path)) == Some(true) {
                    return true;
                }
                continue;
            }
            let clean = crate::gopath::clean(p);
            let mut pre = clean.as_bytes().to_vec();
            pre.push(b'/');
            if path == clean.as_bytes() || path.starts_with(&pre) {
                return true;
            }
        }
        false
    }
}

/// Go's `filepath.Base` on bytes.
fn base_bytes(p: &[u8]) -> Vec<u8> {
    if p.is_empty() {
        return b".".to_vec();
    }
    let mut t = p;
    while t.len() > 1 && t.ends_with(b"/") {
        t = &t[..t.len() - 1];
    }
    if t == b"/" {
        return b"/".to_vec();
    }
    match t.iter().rposition(|&c| c == b'/') {
        Some(i) => t[i + 1..].to_vec(),
        None => t.to_vec(),
    }
}

/// The remembered files (Go's `scan.State`).
pub struct State {
    path: String,
    files: BTreeMap<Vec<u8>, Stamp>,
    signatures: String,
}

/// A remembered file: its size, its time, and the limit ClamAV stopped at in it ("" when it was scanned in full).
#[derive(Default)]
struct Stamp {
    size: i64,
    mtime: i64,
    limit: String,
}

impl State {
    /// Go's `LoadState`: a missing or unreadable file, or one that is not JSON, is a fresh start; what reads is kept.
    pub fn load(path: &str) -> State {
        let mut st = State { path: path.to_string(), files: BTreeMap::new(), signatures: String::new() };
        if path.is_empty() {
            return st;
        }
        let Ok(b) = crate::state::read(path) else { return st };
        let Ok(v) = crate::gojson::parse(&b) else { return st };
        if let Ok(Some(m)) = crate::gojson::struct_members(&v, &["files", "signatures"], "scan.State") {
            for (i, val) in m {
                match (i, val) {
                    (0, crate::gojson::Value::Object(files)) => {
                        for (k, f) in files {
                            let mut stamp = Stamp::default();
                            if let Ok(Some(fm)) = crate::gojson::struct_members(f, &["size", "mtime", "limit"], "scan.stamp") {
                                for (j, x) in fm {
                                    match (j, x) {
                                        (0, crate::gojson::Value::Number(n)) => stamp.size = crate::gotext::atoi(n).unwrap_or(stamp.size),
                                        (1, crate::gojson::Value::Number(n)) => stamp.mtime = crate::gotext::atoi(n).unwrap_or(stamp.mtime),
                                        (2, crate::gojson::Value::String(s)) if s.starts_with(AT_LIMIT) => stamp.limit = s.clone(),
                                        _ => {}
                                    }
                                }
                            }
                            st.files.insert(k.as_bytes().to_vec(), stamp);
                        }
                    }
                    (0, crate::gojson::Value::Null) => {}
                    (1, crate::gojson::Value::String(s)) => st.signatures = s.clone(),
                    _ => {}
                }
            }
        }
        st
    }

    /// Go's `UseSignatures`: other signatures mean every file is scanned again.
    pub fn use_signatures(&mut self, sig: &str) {
        if self.signatures != sig {
            self.files.clear();
            self.signatures = sig.to_string();
        }
    }

    /// What is remembered of a file that is as it was.
    fn unchanged(&self, path: &[u8], m: &std::fs::Metadata) -> Option<&Stamp> {
        self.files.get(path).filter(|f| f.size == m.size() as i64 && f.mtime == crate::safefs::mtime_nanos(m))
    }

    fn record(&mut self, r: &ScanResult, m: &std::fs::Metadata) {
        let limit = if r.at_limit() { r.signature.clone() } else { String::new() };
        self.files.insert(r.path.clone(), Stamp { size: m.size() as i64, mtime: crate::safefs::mtime_nanos(m), limit });
    }

    /// Go's `Save`: compact JSON, the keys in order, 0600 through a temporary file.
    pub fn save(&self) -> Result<(), String> {
        if self.path.is_empty() {
            return Ok(());
        }
        let mut out = String::from("{\"files\":{");
        // Go sorts the keys as the strings Go holds (the raw bytes)
        for (i, (k, f)) in self.files.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            crate::gojson::write_str(&mut out, &crate::gotext::lossy(k));
            out.push_str(&format!(":{{\"size\":{},\"mtime\":{}", f.size, f.mtime));
            if !f.limit.is_empty() {
                out.push_str(",\"limit\":");
                crate::gojson::write_str(&mut out, &f.limit);
            }
            out.push('}');
        }
        out.push('}');
        if !self.signatures.is_empty() {
            out.push_str(",\"signatures\":");
            crate::gojson::write_str(&mut out, &self.signatures);
        }
        out.push('}');
        let tmp = format!("{}.tmp", self.path);
        crate::gopath::write_file(&tmp, out.as_bytes(), 0o600)?;
        crate::gopath::rename(&tmp, &self.path)
    }
}

/// Go's `FileStamp`: "size:mtime" of a file, "" when it is not there.
pub fn file_stamp(path: &str) -> String {
    match std::fs::metadata(path) {
        Ok(m) => format!("{}:{}", m.size(), crate::safefs::mtime_nanos(&m)),
        Err(_) => String::new(),
    }
}

/// Go's `immunity.RulesStamp`: changes whenever an approved rule is added, changed or removed.
pub fn rules_stamp(dir: &str) -> String {
    use sha2::Digest;
    let mut m: Vec<Vec<u8>> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let n = e.file_name().into_vec();
            if n.starts_with(b"heimdall-rule-") && n.ends_with(b".yar") && n.len() >= 18 {
                let mut p = crate::gopath::clean(dir).into_bytes();
                p.push(b'/');
                p.extend_from_slice(&n);
                m.push(p);
            }
        }
    }
    if m.is_empty() {
        return String::new();
    }
    m.sort();
    let mut h = sha2::Sha256::new();
    for p in &m {
        if let Ok(md) = std::fs::metadata(OsStr::from_bytes(p)) {
            h.update(p);
            h.update(format!(" {} {}\n", md.size(), crate::safefs::mtime_nanos(&md)).as_bytes());
        }
    }
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    hex[..16].to_string()
}

/// Go's `scan.Collect`: the regular files under the roots, sorted, the excluded, too big and unchanged ones left out.
///
/// Besides them, the unchanged files ClamAV stopped at a limit in: they are not scanned again, and still were not scanned in full.
pub fn collect(roots: &[String], ex: &Excluder, max_bytes: i64, st: &State) -> (Vec<Vec<u8>>, Vec<ScanResult>) {
    type Found = (Vec<Vec<u8>>, Vec<ScanResult>);
    fn walk(p: &[u8], ft: Option<std::fs::FileType>, ex: &Excluder, max: i64, st: &State, out: &mut Found) {
        let os = OsStr::from_bytes(p);
        let ft = match ft {
            Some(t) => t,
            None => match std::fs::symlink_metadata(os) {
                Ok(m) => m.file_type(),
                Err(_) => return,
            },
        };
        if ex.matches(p) {
            return;
        }
        if ft.is_dir() {
            let Ok(rd) = std::fs::read_dir(os) else { return };
            let mut ents: Vec<(Vec<u8>, Option<std::fs::FileType>)> =
                rd.flatten().map(|e| (e.file_name().into_vec(), e.file_type().ok())).collect();
            ents.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, t) in ents {
                walk(&join_bytes(p, &name), t, ex, max, st, out);
            }
            return;
        }
        if !ft.is_file() {
            return;
        }
        let Ok(m) = std::fs::symlink_metadata(os) else { return };
        if max > 0 && m.size() as i64 > max {
            return;
        }
        match st.unchanged(p, &m) {
            None => out.0.push(p.to_vec()),
            Some(f) if f.limit.is_empty() => {}
            Some(f) => out.1.push(ScanResult { path: p.to_vec(), infected: true, signature: f.limit.clone(), error: String::new() }),
        }
    }
    let mut files = Found::default();
    for r in roots {
        walk(r.as_bytes(), None, ex, max_bytes, st, &mut files);
    }
    files.0.sort();
    files
}

/// Go's `filepath.Join(dir, name)` on bytes: joined and cleaned.
fn join_bytes(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut d = dir.to_vec();
    if !d.is_empty() {
        d.push(b'/');
    }
    d.extend_from_slice(name);
    clean_bytes(&d)
}

/// Go's `filepath.Clean` on bytes.
pub fn clean_bytes(p: &[u8]) -> Vec<u8> {
    if p.is_empty() {
        return b".".to_vec();
    }
    let rooted = p[0] == b'/';
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in p.split(|&c| c == b'/') {
        match seg {
            b"" | b"." => {}
            b".." => {
                if parts.last().is_some_and(|l| *l != b"..") {
                    parts.pop();
                } else if !rooted {
                    parts.push(b"..");
                }
            }
            s => parts.push(s),
        }
    }
    let joined = parts.join(&b'/');
    match (rooted, joined.is_empty()) {
        (true, _) => [b"/".as_slice(), &joined].concat(),
        (false, true) => b".".to_vec(),
        (false, false) => joined,
    }
}

/// Go's `scan.Run` with ClamAV (a batch scanner): 200 files a run, each clean or infected file remembered.
pub fn run(c: &ClamAv, files: &[Vec<u8>], st: &mut State) -> Vec<ScanResult> {
    let mut out = Vec::new();
    for chunk in files.chunks(200) {
        // from before the scan: a file that is written meanwhile is scanned again the next time
        let before: Vec<_> = chunk.iter().map(|f| std::fs::metadata(OsStr::from_bytes(f)).ok()).collect();
        for (r, m) in c.scan_batch(chunk).into_iter().zip(before) {
            if let Some(m) = m.filter(|_| r.error.is_empty()) {
                st.record(&r, &m);
            }
            out.push(r);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scanner that says `script`, asked about two files.
    fn answers(name: &str, script: &str) -> Vec<Result<String, String>> {
        let _open = crate::cli::apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        let bin = std::env::temp_dir().join(format!("heimdall-{name}-{}", std::process::id()));
        std::fs::write(&bin, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let said = ClamAv { bin: bin.display().to_string() }.answers(&[b"/x/one".to_vec(), b"/x/two".to_vec()]);
        std::fs::remove_file(&bin).unwrap();
        said
    }

    #[test]
    fn a_limit_answer_is_not_fully_scanned_and_no_signature() {
        let said = answers(
            "limit",
            "echo '/x/one: Heuristics.Limits.Exceeded.MaxFileSize FOUND'; echo '/x/two: Win.Test.EICAR_HDB-1 FOUND'; exit 1",
        );
        assert!(said[0].as_ref().is_err_and(|e| e.contains("not fully scanned") && e.contains("MaxFileSize")), "{said:?}");
        assert_eq!(said[1], Ok("Win.Test.EICAR_HDB-1".into()));
    }

    /// HEI-124: only a line about the very file is an answer, however ClamAV ended.
    #[test]
    fn no_word_about_a_file_is_no_answer() {
        let failed = |why: &str| Err(format!("scan: clamav failed on /x/two: {why}"));
        for (name, script, two) in [
            ("silent", "echo '/x/one: OK'", failed("it said nothing about it (exit status 0)")),
            ("found-none", "echo '/x/one: OK'; exit 1", failed("it said nothing about it (exit status 1)")),
            ("no-signatures", "echo '/x/one: OK'; echo 'LibClamAV Error: no database' >&2; exit 2", failed("LibClamAV Error: no database")),
            ("killed", "echo '/x/one: OK'; kill -KILL $$", failed("it did not start, or was killed")),
            ("unreadable", "echo '/x/one: OK'; echo '/x/two: Access denied ERROR'; exit 2", failed("/x/two: Access denied ERROR")),
            ("both", "echo '/x/one: OK'; echo '/x/two: OK'", Ok(String::new())),
        ] {
            assert_eq!(answers(name, script), [Ok(String::new()), two], "{name}");
        }
    }

    /// Both at once: the find counts, in either order (HEI-117). "evil: Excluded", a line break and more is a name a file can have.
    #[test]
    fn a_find_counts_whatever_else_is_said_of_the_file() {
        let (limit, find) = ("/x/one: Heuristics.Limits.Exceeded.MaxScanSize FOUND", "/x/one: Win.Test.EICAR_HDB-1 FOUND");
        let more = "/x/one: Virus(es) detected ERROR";
        for lines in [[limit, find, more], [find, limit, more], ["/x/one: Excluded", find, more]] {
            let said = answers("find", &format!("{}; exit 1", lines.map(|l| format!("echo '{l}'")).join("; ")));
            assert_eq!(said[0].as_deref(), Ok("Win.Test.EICAR_HDB-1"), "{lines:?}");
        }
    }

    /// clamdscan says "OK" for a path clamd.conf excludes and for a link (a file can become one after it was collected), and
    /// scans neither (HEI-121). The stand-in answers as clamdscan 1.5.5 does, the exclusion with --verbose only.
    #[test]
    fn an_answer_that_scanned_nothing_is_never_clean() {
        let d = std::env::temp_dir().join(format!("heimdall-scan-nothing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let _open = crate::cli::apart::FORKS.write().unwrap_or_else(|p| p.into_inner());
        std::fs::create_dir_all(&d).unwrap();
        let bin = d.join("clamdscan");
        let script = "#!/bin/sh\nv=\nfor a in \"$@\"; do\n  case \"$a\" in --verbose) v=1 ;; --*) ;;\n    *excluded*) [ -z \"$v\" ] || echo \"$a: Excluded\"; echo \"$a: OK\" ;;\n    *) echo \"$a: OK\" ;;\n  esac\ndone\n";
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        for f in ["clean", "excluded"] {
            std::fs::write(d.join(f), "fine").unwrap();
        }
        std::os::unix::fs::symlink("clean", d.join("link")).unwrap();
        let c = ClamAv { bin: bin.to_str().unwrap().to_string() };
        let paths = ["clean", "excluded", "link"].map(|f| d.join(f).into_os_string().into_vec());
        let batch: Vec<String> = c.scan_batch(&paths).into_iter().map(|r| r.error).collect();
        assert_eq!(batch, ["", EXCLUDED, IS_LINK]);
        let answers = c.answers(&paths);
        assert!(answers[0].is_ok() && answers[1].is_err() && answers[2].is_err(), "{answers:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
