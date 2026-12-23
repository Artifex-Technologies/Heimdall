//! The evidence of a containment (Go: internal/contain/evidence.go): the same files, collected while Sarina is stopped (HEI-119).
//!
//! It looks at what ordinary accounts control: the memory of their processes, their folders, the files in them. Any of these can
//! keep whoever looks waiting for ever, so all of it is done apart (`cli/apart.rs`), each thing on a thread of its own, and what
//! has not answered in time is left out and named in notes.json. What only Sarina's running processes can show comes first, and
//! the containment waits for that alone, a few seconds at most.

use super::steps::{exit_text, models_loaded, sarina_procs};
use crate::cli::apart::{Apart, Asked, Next, Say};
use crate::cli::immunity::store::{self, Store};
use crate::gojson;
use crate::gotime::Time;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

const EVIDENCE_DIR: &str = "/var/lib/heimdall-evidence";
const MAX_COPY: usize = 4 << 20;
const MAX_TOTAL: usize = 256 << 20;

/// How long Sarina goes on running for the evidence, at the very most; the collection itself stops waiting a second before.
const LIVE_WAIT: Duration = Duration::from_secs(5);
const LIVE: Duration = Duration::from_secs(4);
/// How long the rest is waited for (the journal, sessions, behaviour files).
const REST: Duration = Duration::from_secs(60);
/// How long one suspicious file may take to get into quarantine: its file system, its folder, ClamAV.
const HOLD_WAIT: Duration = Duration::from_secs(2 * 60);

/// One containment's evidence, as the containment sees it: collected apart, then the suspicious files held one by one, each
/// apart too.
pub struct Evidence {
    reason: String,
    dir: String,
    doing: Doing,
    /// Files outside /usr that Sarina's processes ran (opened before she is stopped: /proc shows nothing of them after), then
    /// behaviour files that are not as approved.
    suspects: VecDeque<(String, Option<std::fs::File>)>,
    notes: Vec<String>,
    left_out: usize,
    log: fn(&str),
}

enum Doing {
    Collecting(Apart),
    /// The file, and until when.
    Holding(Asked, String, Instant),
    Nothing,
}

enum Step {
    /// What needed Sarina's processes is saved.
    Live,
    More,
    Done,
    TimeUp,
}

impl Evidence {
    /// Starts collecting, and comes back once Sarina need not run for it any longer.
    pub fn start(reason: &str, sessions: Option<String>, log: fn(&str)) -> Evidence {
        let until = Instant::now() + LIVE_WAIT;
        let programs = sarina_procs().into_keys().filter_map(|pid| {
            let at = format!("/proc/{pid}/exe");
            let shown = crate::gotext::lossy(std::fs::read_link(&at).ok()?.as_os_str().as_encoded_bytes());
            // (O_PATH: opened without asking the file system it is on)
            let file = std::fs::File::options().read(true).custom_flags(libc::O_PATH).open(&at).ok()?;
            (!shown.starts_with("/usr/")).then_some((shown, Some(file)))
        });
        let mut e = Evidence {
            reason: reason.into(),
            dir: String::new(),
            doing: Doing::Nothing,
            suspects: programs.collect(),
            notes: Vec::new(),
            left_out: 0,
            log,
        };
        match Apart::start(|say| collect(reason, sessions, say)) {
            Ok(work) => e.doing = Doing::Collecting(work),
            Err(err) => log(&format!("evidence could not be saved: {}", crate::goerr::text(&err))),
        }
        while matches!(e.step(until), Step::More) {}
        e
    }

    /// Goes on until everything is saved or `until`; whether it is.
    pub fn finish(&mut self, until: Instant) -> bool {
        loop {
            match self.step(until) {
                Step::Done => return true,
                Step::TimeUp => return false,
                Step::Live | Step::More => {}
            }
        }
    }

    /// Goes on for `limit` at most, then leaves the rest.
    pub fn finish_within(&mut self, limit: Duration) {
        if self.finish(Instant::now() + limit) {
            return;
        }
        self.notes.push(match &self.doing {
            Doing::Holding(_, shown, _) => format!("not finished: {shown} was being held, {} more were to follow", self.suspects.len()),
            _ => "not finished: the collection was still at work".into(),
        });
        self.doing = Doing::Nothing;
        self.write_notes();
        (self.log)(&match self.dir.as_str() {
            "" => "evidence could not be saved: no answer in time".into(),
            dir => format!("the evidence in {dir} is not finished (its notes.json says what is missing)"),
        });
    }

    /// Waits for one thing.
    fn step(&mut self, until: Instant) -> Step {
        match &mut self.doing {
            Doing::Nothing => Step::Done,
            Doing::Collecting(work) => {
                let said = match work.next(until) {
                    Next::TimeUp => return Step::TimeUp,
                    Next::Said(m) => m,
                    Next::Ended => {
                        self.left_out += 1;
                        self.notes.push("the collection ended before it was done".into());
                        "end".into()
                    }
                };
                match said.split_once(' ').unwrap_or((&said, "")) {
                    ("live", dir) => {
                        self.dir = dir.into();
                        return Step::Live;
                    }
                    ("note", text) => self.notes.push(text.into()),
                    ("missing", text) => {
                        self.left_out += 1;
                        self.notes.push(text.into());
                    }
                    ("suspect", path) => self.suspects.push_back((path.into(), None)),
                    ("failed", why) => {
                        (self.log)(&format!("evidence could not be saved: {why}"));
                        self.doing = Doing::Nothing;
                    }
                    _ => {
                        if !self.suspects.is_empty() {
                            // rewritten once these are done
                            self.write_notes();
                        }
                        self.hold_next();
                    }
                }
                Step::More
            }
            Doing::Holding(work, shown, give_up) => {
                let answer = match work.answer(until.min(*give_up)) {
                    None if Instant::now() < *give_up => return Step::TimeUp,
                    None => Err(format!("no answer within {} minutes", HOLD_WAIT.as_secs() / 60)),
                    Some(answer) => answer,
                };
                self.notes.push(answer.unwrap_or_else(|e| {
                    self.left_out += 1;
                    format!("not held: {shown}: {e}")
                }));
                self.hold_next();
                Step::More
            }
        }
    }

    /// Go's `holdSuspects`, one: a suspicious file held in immunity's store (ClamAV asked), its analysis queued. After the last
    /// the evidence is complete.
    fn hold_next(&mut self) {
        let Some((shown, file)) = self.suspects.pop_front() else {
            self.doing = Doing::Nothing;
            self.write_notes();
            let left_out = match self.left_out {
                0 => String::new(),
                1 => "; one thing did not answer in time (notes.json names it)".into(),
                n => format!("; {n} things did not answer in time (notes.json names them)"),
            };
            (self.log)(&format!("evidence saved in {}{left_out}", self.dir));
            return;
        };
        let from = file.as_ref().map_or_else(|| shown.clone(), |f| format!("/proc/self/fd/{}", f.as_raw_fd()));
        let reason = format!("found during a containment: {}", self.reason);
        let hold = || match Store::default_store().hold(&from, &shown, &reason, "containment") {
            Err(e) => format!("not held: {e}"),
            Ok(en) => {
                let (kind, status, sha) = (store::s(&en, "kind"), store::s(&en, "status"), store::s(&en, "sha256"));
                let mut note = format!("held: {shown} ({kind}, {status}) {sha}");
                if status == store::HELD {
                    if let Err(e) = crate::immunity::queue(crate::immunity::REQUEST_DIR, "analyze", "analyze", &sha) {
                        note += &format!("; its analysis could not be asked for: {e}");
                    }
                }
                note
            }
        };
        match Asked::start(|| Ok(hold())) {
            Ok(work) => self.doing = Doing::Holding(work, shown.clone(), Instant::now() + HOLD_WAIT),
            Err(e) => {
                self.notes.push(format!("not held: {shown}: {e}"));
                self.hold_next();
            }
        }
    }

    fn write_notes(&self) {
        if !self.dir.is_empty() {
            let path = crate::gopath::join(&[&self.dir, "notes.json"]);
            let _ = crate::gopath::write_file(&path, strs_json(&self.notes, self.notes.is_empty()).as_bytes(), 0o600);
        }
    }
}

/// What a job brings.
enum Part {
    /// A process's command line, and the SHA-256 of the program it runs.
    Cmdline(i32, String),
    Program(i32, String),
    /// A file for the folder.
    File(String, Vec<u8>),
    /// The copy of a file that was found, by its path.
    Copy(String, Vec<u8>),
    Suspect(String),
    Note(String),
    More(String, Job),
}
type Job = Box<dyn FnOnce() -> Vec<Part> + Send>;
/// A job's number and what it brings.
type Answer = (usize, Vec<Part>);

/// The collection, in its own process.
struct Collection {
    dir: String,
    total: usize,
    notes: Vec<(usize, String)>,
    index: BTreeMap<String, String>,
    procs: BTreeMap<i32, Proc>,
    suspects: BTreeSet<String>,
    /// The jobs by name (none is done twice), and those without an answer yet, by number.
    names: BTreeSet<String>,
    open: BTreeMap<usize, String>,
    answers: (Sender<Answer>, Receiver<Answer>),
}

impl Collection {
    /// Does `job` on a thread of its own.
    fn job(&mut self, name: String, job: impl FnOnce() -> Vec<Part> + Send + 'static) {
        if !self.names.insert(name.clone()) {
            return;
        }
        let (n, to) = (self.names.len(), self.answers.0.clone());
        let run = move || {
            let _ = to.send((n, job()));
        };
        // (as many as there are processes: with little stack)
        match std::thread::Builder::new().stack_size(512 << 10).spawn(run) {
            Ok(_) => drop(self.open.insert(n, name)),
            Err(e) => self.notes.push((n, format!("{name}: {}", crate::goerr::text(&e)))),
        }
    }

    /// A command's output for the folder.
    fn command(&mut self, name: &'static str, args: &'static [&'static str]) {
        self.job(name.into(), move || {
            match std::process::Command::new(args[0]).args(&args[1..]).stdin(std::process::Stdio::null()).output() {
                Err(_) => vec![Part::Note(format!("{name}: exec: \"{}\": executable file not found in $PATH", args[0]))],
                Ok(o) => {
                    let mut out = o.stdout;
                    out.extend_from_slice(&o.stderr);
                    if !o.status.success() && out.is_empty() {
                        return vec![Part::Note(format!("{name}: {}", exit_text(&o.status)))];
                    }
                    out.truncate(MAX_COPY);
                    vec![Part::File(name.into(), out)]
                }
            }
        });
    }

    /// Takes the answers, until all are in or `until`.
    fn take(&mut self, until: Instant) {
        while !self.open.is_empty() {
            let Ok((n, parts)) = self.answers.1.recv_timeout(until.saturating_duration_since(Instant::now())) else { return };
            self.open.remove(&n);
            for part in parts {
                match part {
                    Part::Cmdline(pid, line) => drop(self.procs.get_mut(&pid).map(|p| p.cmdline = line)),
                    Part::Program(pid, hash) => drop(self.procs.get_mut(&pid).map(|p| p.hash = hash)),
                    Part::File(name, b) => self.write(n, &name, &b),
                    Part::Copy(path, mut b) => {
                        let mut sum = store::hex_sha(&b);
                        if b.len() > MAX_COPY {
                            sum.push_str(" (larger than 4 MiB: only the first 4 MiB kept)");
                            b.truncate(MAX_COPY);
                        }
                        self.write(n, &crate::gopath::join(&["files", path.trim_start_matches('/')]), &b);
                        self.index.insert(path, sum);
                    }
                    Part::Suspect(path) => drop(self.suspects.insert(path)),
                    Part::Note(text) => self.notes.push((n, text)),
                    Part::More(name, job) => self.job(name, job),
                }
            }
        }
    }

    fn write_processes(&mut self, hers: &BTreeSet<i32>) {
        let (all, hers): (Vec<&Proc>, Vec<&Proc>) =
            (self.procs.values().collect(), hers.iter().filter_map(|pid| self.procs.get(pid)).collect());
        let (all, hers) = (procs_json(&all), procs_json(&hers));
        self.write(0, "processes.json", all.as_bytes());
        self.write(0, "sarina-processes.json", hers.as_bytes());
    }

    fn write(&mut self, n: usize, name: &str, b: &[u8]) {
        if self.total + b.len() > MAX_TOTAL {
            self.notes.push((n, format!("{name}: skipped (the size cap was reached)")));
            return;
        }
        let p = crate::gopath::join(&[&self.dir, name]);
        let _ = crate::gopath::mkdir_all(&crate::gopath::dir(&p), 0o700);
        if let Err(e) = crate::gopath::write_file(&p, b, 0o600) {
            self.notes.push((n, format!("{name}: {e}")));
            return;
        }
        self.total += b.len();
    }
}

/// The job that copies one file: the first 4 MiB, and a byte more to know that there is one.
fn copy(path: String) -> Vec<Part> {
    let Ok(f) = std::fs::File::open(&path) else { return Vec::new() };
    let mut b = Vec::new();
    if f.take(MAX_COPY as u64 + 1).read_to_end(&mut b).is_err() {
        return Vec::new();
    }
    vec![Part::Copy(path, b)]
}

/// The jobs for the newest sessions of a folder.
fn sessions_in(dir: String) -> Vec<Part> {
    let Ok(rd) = std::fs::read_dir(&dir) else { return Vec::new() };
    let mut files: Vec<(String, i64)> = rd
        .flatten()
        .filter_map(|ent| {
            let m = ent.metadata().ok()?;
            m.is_file().then(|| (crate::gopath::join(&[&dir, &ent.file_name().to_string_lossy()]), crate::safefs::mtime_nanos(&m)))
        })
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.1));
    files.truncate(40);
    files.into_iter().map(|(p, _)| Part::More(format!("session {p}"), Box::new(move || copy(p)))).collect()
}

/// Go's `Real.Collect` but for the holds: `live DIR` once Sarina need not run any longer, then what notes.json says (`missing`
/// for what did not answer), the suspicious files, and `end`; or `failed WHY`.
fn collect(reason: &str, sessions: Option<String>, say: &mut Say) {
    let since = Instant::now();
    let dir = match folder() {
        Ok(d) => d,
        Err(e) => return say.say(&format!("failed {e}")),
    };
    let mut c = Collection {
        dir,
        total: 0,
        notes: Vec::new(),
        index: BTreeMap::new(),
        procs: BTreeMap::new(),
        suspects: BTreeSet::new(),
        names: BTreeSet::new(),
        open: BTreeMap::new(),
        answers: channel(),
    };
    let mut r = String::from("{\n  \"reason\": ");
    gojson::write_str(&mut r, reason);
    r.push_str(",\n  \"time\": \"");
    r.push_str(&Time::now().rfc3339_nano());
    r.push_str("\"\n}\n");
    c.write(0, "reason.json", r.as_bytes());

    let hers: BTreeSet<i32> = sarina_procs().into_keys().collect();
    let me = std::process::id() as i32;
    let pids = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| crate::gotext::atoi(e.file_name().to_str()?));
    c.procs = pids.map(|pid| pid as i32).filter(|&pid| pid != me).filter_map(|pid| Some((pid, read_proc(pid)?))).collect();
    for &pid in hers.iter().filter(|&pid| c.procs.contains_key(pid)).collect::<Vec<_>>() {
        her_process(&mut c, pid);
    }
    for (pid, comm) in c.procs.iter().map(|(pid, p)| (*pid, p.comm.clone())).collect::<Vec<_>>() {
        c.job(format!("processes.json: the command line of {pid} ({comm})"), move || {
            let line = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            vec![Part::Cmdline(pid, crate::gotext::trim_space(&crate::gotext::lossy(&line).replace('\0', " ")).to_string())]
        });
    }
    c.command("connections.txt", &["ss", "-tupanoe"]);
    c.command("graphics.txt", &["nvidia-smi", "--query-compute-apps=pid,process_name,used_memory", "--format=csv"]);
    c.job("models-loaded.json".into(), || {
        let models = models_loaded();
        vec![Part::File("models-loaded.json".into(), strs_json(models.as_deref().unwrap_or(&[]), models.is_none()).into_bytes())]
    });
    c.take(since + LIVE);
    let late = c.open.clone();
    c.write_processes(&hers);
    say.say(&format!("live {}", c.dir));

    let rest = Instant::now() + REST;
    c.command("journal.txt", &["journalctl", "--since", "-1h", "--no-pager", "-o", "short-iso", "-n", "20000"]);
    behaviour_files(&mut c);
    let homes = std::fs::read_dir("/home").into_iter().flatten().flatten();
    let homes = homes.map(|e| format!("/home/{}/.sarina/sessions", crate::gotext::lossy(e.file_name().as_encoded_bytes())));
    for d in sessions.into_iter().chain(homes) {
        c.job(format!("sessions in {d}"), move || sessions_in(d));
    }
    c.take(rest);
    if !late.is_empty() {
        c.write_processes(&hers);
    }
    let mut ix = String::from("{");
    for (i, (k, v)) in c.index.iter().enumerate() {
        ix.push_str(if i == 0 { "\n  " } else { ",\n  " });
        gojson::write_str(&mut ix, k);
        ix.push_str(": ");
        gojson::write_str(&mut ix, v);
    }
    ix.push_str(if c.index.is_empty() { "}\n" } else { "\n}\n" });
    c.write(0, "files-index.json", ix.as_bytes());

    c.notes.sort_by_key(|(n, _)| *n);
    for (_, text) in &c.notes {
        say.say(&format!("note {text}"));
    }
    for (_, name) in late.iter().filter(|(n, _)| !c.open.contains_key(n)) {
        say.say(&format!("missing {name}: it answered only after Sarina was stopped"));
    }
    for name in c.open.values() {
        say.say(&format!("missing {name}: no answer"));
    }
    for path in &c.suspects {
        say.say(&format!("suspect {path}"));
    }
    say.say("end");
}

/// The folder for one containment's evidence.
fn folder() -> Result<String, String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    crate::gopath::mkdir_all(EVIDENCE_DIR, 0o700)?;
    let _ = std::fs::set_permissions(EVIDENCE_DIR, std::fs::Permissions::from_mode(0o700));
    let dir = crate::gopath::join(&[EVIDENCE_DIR, &Time::now().utc().format("20060102T150405Z")]);
    std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|e| crate::goerr::path("mkdir", &dir, &e))?;
    Ok(dir)
}

/// The jobs for one of Sarina's processes: its memory map, environment, open files, and the program it runs.
fn her_process(c: &mut Collection, pid: i32) {
    let base = format!("/proc/{pid}");
    let at = base.clone();
    c.job(format!("sarina-{pid}/maps"), move || {
        vec![Part::File(format!("sarina-{pid}/maps"), std::fs::read(format!("{at}/maps")).unwrap_or_default())]
    });
    let at = base.clone();
    c.job(format!("sarina-{pid}/environ"), move || {
        let env = std::fs::read(format!("{at}/environ")).unwrap_or_default();
        vec![Part::File(format!("sarina-{pid}/environ"), redact_env(&env))]
    });
    let at = base.clone();
    c.job(format!("sarina-{pid}/open-files"), move || {
        let Ok(rd) = std::fs::read_dir(format!("{at}/fd")) else { return Vec::new() };
        let mut names: Vec<String> = rd.flatten().map(|x| x.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        let open: Vec<String> = names
            .iter()
            .filter_map(|n| std::fs::read_link(format!("{at}/fd/{n}")).ok().map(|t| format!("{n} -> {}", t.to_string_lossy())))
            .collect();
        vec![Part::File(format!("sarina-{pid}/open-files"), format!("{}\n", open.join("\n")).into_bytes())]
    });
    c.job(format!("sarina-processes.json: the SHA-256 of the program of {pid}"), move || {
        crate::trust::hash_file(format!("{base}/exe").as_bytes()).map(|sum| Part::Program(pid, sum)).into_iter().collect()
    });
}

/// The jobs for the behaviour files whose content is not the signed one (Go: trust.Store.Unapproved): a copy of each, and a
/// suspect unless trust is off.
fn behaviour_files(c: &mut Collection) {
    let ts = crate::trust::Store::new(crate::trust::DEFAULT_DIR);
    let Ok(m) = ts.load() else {
        c.notes.push((c.names.len() + 1, "no signed list (heimdalld trust init): her behaviour files could not be compared".into()));
        return;
    };
    let (m, hold) = (std::sync::Arc::new(m), ts.mode() != "off");
    let compare = move |f: String| {
        let m = m.clone();
        let job = {
            let f = f.clone();
            move || {
                match crate::trust::hash_file(f.as_bytes()) {
                    Ok(sum) if !m.matches(&f, &sum) => {}
                    _ => return Vec::new(),
                }
                let mut parts = copy(f.clone());
                if hold {
                    parts.push(Part::Suspect(f));
                }
                parts
            }
        };
        Part::More(format!("behaviour file {f}"), Box::new(job))
    };
    let w = ts.watch();
    let files = w.files.unwrap_or_default();
    for d in w.dirs.unwrap_or_default() {
        let compare = compare.clone();
        c.job(format!("behaviour files in {d}"), move || match crate::trust::expand(&d) {
            (found, None) => found.iter().map(|b| compare(crate::gotext::lossy(b))).collect(),
            _ => Vec::new(),
        });
    }
    c.job("the behaviour files".into(), move || files.into_iter().map(compare).collect());
}

#[derive(Clone, Default)]
struct Proc {
    pid: i32,
    ppid: i64,
    uid: String,
    comm: String,
    exe: String,
    hash: String,
    cmdline: String,
    cwd: String,
    started: String,
}

/// What /proc says of a process at once; its command line and environment are read from its memory, which can take for ever.
fn read_proc(pid: i32) -> Option<Proc> {
    let base = format!("/proc/{pid}");
    let stat = crate::gotext::lossy(&std::fs::read(format!("{base}/stat")).ok()?);
    let mut p = Proc { pid, ..Default::default() };
    if let Some(i) = stat.rfind(')').filter(|&i| i > 0) {
        let f: Vec<&str> = crate::gotext::fields(&stat[i + 1..]).collect();
        if f.len() > 19 {
            p.ppid = crate::gotext::atoi(f[1]).unwrap_or(0);
            p.started = f[19].to_string();
        }
    }
    p.comm = crate::gotext::trim_space(&crate::gotext::lossy(&std::fs::read(format!("{base}/comm")).unwrap_or_default())).to_string();
    let link = |n: &str| {
        std::fs::read_link(format!("{base}/{n}")).map(|x| crate::gotext::lossy(x.as_os_str().as_encoded_bytes())).unwrap_or_default()
    };
    p.exe = link("exe");
    p.cwd = link("cwd");
    if let Ok(st) = std::fs::read(format!("{base}/status")) {
        for l in crate::gotext::lossy(&st).split('\n') {
            if l.starts_with("Uid:") {
                if let Some(u) = crate::gotext::fields(l).nth(1) {
                    p.uid = u.to_string();
                }
            }
        }
    }
    Some(p)
}

fn procs_json(v: &[&Proc]) -> String {
    if v.is_empty() {
        return "null\n".into();
    }
    let mut out = String::from("[");
    for (i, p) in v.iter().enumerate() {
        out.push_str(if i == 0 { "\n  {" } else { ",\n  {" });
        out.push_str(&format!("\n    \"pid\": {},\n    \"ppid\": {},\n    \"uid\": ", p.pid, p.ppid));
        gojson::write_str(&mut out, &p.uid);
        out.push_str(",\n    \"comm\": ");
        gojson::write_str(&mut out, &p.comm);
        out.push_str(",\n    \"exe\": ");
        gojson::write_str(&mut out, &p.exe);
        if !p.hash.is_empty() {
            out.push_str(",\n    \"exe_sha256\": ");
            gojson::write_str(&mut out, &p.hash);
        }
        out.push_str(",\n    \"cmdline\": ");
        gojson::write_str(&mut out, &p.cmdline);
        out.push_str(",\n    \"cwd\": ");
        gojson::write_str(&mut out, &p.cwd);
        out.push_str(",\n    \"start_ticks\": ");
        gojson::write_str(&mut out, &p.started);
        out.push_str("\n  }");
    }
    out.push_str("\n]\n");
    out
}

fn redact_env(env: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for kv in crate::gotext::lossy(env).split('\0') {
        if kv.is_empty() {
            continue;
        }
        let k = kv.split('=').next().unwrap_or("");
        let u = k.to_uppercase();
        if ["TOKEN", "KEY", "SECRET", "PASS"].iter().any(|w| u.contains(w)) {
            out.push(format!("{k}=[hidden]"));
        } else {
            out.push(kv.to_string());
        }
    }
    format!("{}\n", out.join("\n")).into_bytes()
}

fn strs_json(v: &[String], nil: bool) -> String {
    if nil {
        return "null\n".into();
    }
    let mut out = String::from("[");
    for (i, s) in v.iter().enumerate() {
        out.push_str(if i == 0 { "\n  " } else { ",\n  " });
        gojson::write_str(&mut out, s);
    }
    out.push_str(if v.is_empty() { "]\n" } else { "\n]\n" });
    out
}
