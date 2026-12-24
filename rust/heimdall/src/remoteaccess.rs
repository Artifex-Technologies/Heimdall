//! Remote-access, tunnel and command-and-control tools (Go: internal/remoteaccess): the Go daemon's catalog, compiled in from
//! the same file, and recognition by program name or by the Go module paths in a program's own build info (so a renamed Go
//! binary is still known).

use crate::aside::Aside;
use crate::gojson::{self, FromGo};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};

pub const CATALOG: &str = include_str!("../../../internal/remoteaccess/remote-access.json");

#[derive(Clone, Debug, Default)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub packages: Vec<String>,
    pub exes: Vec<String>,
    pub go_modules: Vec<String>,
    pub units: Vec<String>,
    pub ifaces: Vec<String>,
    pub ports: Vec<i64>,
    /// Kernel modules that make the kernel serve the network (HEI-12), shell patterns.
    pub modules: Vec<String>,
}
crate::go_struct!(Provider {
    id: "id",
    name: "name",
    kind: "kind",
    packages: "packages",
    exes: "exes",
    go_modules: "go_modules",
    units: "units",
    ifaces: "ifaces",
    ports: "ports",
    modules: "modules",
});

#[derive(Default)]
struct CatalogFile {
    providers: Vec<Provider>,
}
crate::go_struct!(CatalogFile { providers: "providers" });

#[derive(Clone, Debug, Default)]
pub struct Catalog {
    pub providers: Vec<Provider>,
}

/// Go's filepath.Match for the catalog's interface patterns (`*` and `?`; brackets are not used there and match literally).
fn glob(pat: &[u8], s: &[u8]) -> bool {
    match (pat.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&pat[1..], s) || (!s.is_empty() && s[0] != b'/' && glob(pat, &s[1..])),
        (Some(b'?'), Some(c)) if *c != b'/' => glob(&pat[1..], &s[1..]),
        (Some(p), Some(c)) if p == c => glob(&pat[1..], &s[1..]),
        _ => false,
    }
}

impl Catalog {
    pub fn builtin() -> Catalog {
        let mut f = CatalogFile::default();
        f.read_into(&gojson::parse(CATALOG.as_bytes()).expect("the built-in catalog is JSON"), "").expect("the built-in catalog reads");
        Catalog { providers: f.providers }
    }

    fn find(&self, m: impl Fn(&Provider) -> bool) -> Option<&Provider> {
        self.providers.iter().find(|p| m(p))
    }

    pub fn match_package(&self, name: &str) -> Option<&Provider> {
        self.find(|p| p.packages.iter().any(|x| x == name))
    }

    pub fn match_iface(&self, name: &str) -> Option<&Provider> {
        self.find(|p| p.ifaces.iter().any(|pat| glob(pat.as_bytes(), name.as_bytes())))
    }

    /// Go's MatchModule: a loaded kernel module's name against the providers' patterns.
    pub fn match_module(&self, name: &str) -> Option<&Provider> {
        self.find(|p| p.modules.iter().any(|pat| glob(pat.as_bytes(), name.as_bytes())))
    }

    pub fn match_exe(&self, exe: &str, comm: &str) -> Option<&Provider> {
        let path = exe.strip_suffix(" (deleted)").unwrap_or(exe);
        let base = base(path);
        self.find(|p| p.exes.iter().any(|x| x == base) || (!comm.is_empty() && p.exes.iter().any(|x| x == comm)))
    }

    pub fn match_go_modules(&self, mods: &[String]) -> Option<&Provider> {
        self.find(|p| p.go_modules.iter().any(|want| mods.iter().any(|m| m == want || m.starts_with(&format!("{want}/")))))
    }
}

/// Go's filepath.Base.
pub fn base(p: &str) -> &str {
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        return if p.is_empty() { "." } else { "/" };
    }
    t.rsplit('/').next().unwrap_or(t)
}

/// The Go module paths in an ELF program's build info (Go 1.18+ format): (main: [main module, main package path], deps).
/// None when it is not a Go program (or not one this reader understands), as Go's debug/buildinfo reports an error.
pub fn go_modules(path: &str) -> Option<(Vec<String>, Vec<String>)> {
    // (the largest table read of one: whoever runs a program can write any number into it)
    const MAX_TABLE: u64 = 1 << 20;
    let (mut f, _) = crate::safefs::open_file(path).ok()?;
    let mut h = [0u8; 64];
    f.read_exact(&mut h).ok()?;
    if &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
        return None; // 64-bit little-endian ELF only (what runs here)
    }
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as u64;
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as u64;
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let (phoff, shoff) = (u64_at(&h, 32), u64_at(&h, 40));
    let (phentsize, phnum, shentsize, shnum, shstrndx) = (u16_at(&h, 54), u16_at(&h, 56), u16_at(&h, 58), u16_at(&h, 60), u16_at(&h, 62));
    let read = |f: &mut std::fs::File, off: u64, n: usize| -> Option<Vec<u8>> {
        let mut b = vec![0u8; n];
        f.seek(SeekFrom::Start(off)).ok()?;
        let got = f.by_ref().take(n as u64).read(&mut b).ok()?;
        b.truncate(got);
        Some(b)
    };
    // the .go.buildinfo section, else the first writable loaded segment (as Go's reader looks)
    let mut start: Option<u64> = None;
    if shnum > 0 && shentsize >= 64 && shnum * shentsize <= MAX_TABLE {
        let sh = read(&mut f, shoff, (shnum * shentsize) as usize)?;
        if sh.len() == (shnum * shentsize) as usize && shstrndx < shnum {
            let s = &sh[(shstrndx * shentsize) as usize..];
            let names = read(&mut f, u64_at(s, 24), u64_at(s, 32).min(MAX_TABLE) as usize)?;
            for i in 0..shnum {
                let s = &sh[(i * shentsize) as usize..];
                let n = u32_at(s, 0) as usize;
                if names.get(n..).is_some_and(|r| r.starts_with(b".go.buildinfo\0")) {
                    start = Some(u64_at(s, 24));
                }
            }
        }
    }
    if start.is_none() && phnum > 0 && phentsize >= 56 && phnum * phentsize <= MAX_TABLE {
        let ph = read(&mut f, phoff, (phnum * phentsize) as usize)?;
        for i in 0..phnum as usize {
            let p = &ph[i * phentsize as usize..];
            if p.len() >= 56 && u32_at(p, 0) == 1 && u32_at(p, 4) & 2 != 0 {
                start = Some(u64_at(p, 8));
                break;
            }
        }
    }
    let data = read(&mut f, start?, 64 << 10)?;
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    let at = (0..data.len().saturating_sub(32)).step_by(16).find(|&i| data[i..].starts_with(MAGIC))?;
    let hdr = &data[at..];
    if hdr[15] & 2 == 0 {
        return None; // the pre-1.18 pointer format
    }
    let mut rest = &hdr[32..];
    let mut string = || -> Option<Vec<u8>> {
        let (mut n, mut shift, mut i) = (0u64, 0u32, 0usize);
        loop {
            let b = *rest.get(i)?;
            n |= ((b & 0x7f) as u64) << shift;
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
        let s = rest.get(i..i + n as usize)?.to_vec();
        rest = &rest[i + n as usize..];
        Some(s)
    };
    let _version = string()?;
    let raw = string()?;
    // the module info is wrapped in 16-byte sentinels (bytes, not text: they are cut before reading it as text)
    let modinfo =
        if raw.len() >= 33 && raw[raw.len() - 17] == b'\n' { crate::gotext::lossy(&raw[16..raw.len() - 16]) } else { String::new() };
    let (mut path_, mut main, mut deps) = (String::new(), String::new(), Vec::new());
    for line in modinfo.lines() {
        let mut f = line.split('\t');
        match f.next() {
            Some("path") => path_ = f.next().unwrap_or("").to_owned(),
            Some("mod") => main = f.next().unwrap_or("").to_owned(),
            Some("dep") => deps.push(f.next().unwrap_or("").to_owned()),
            _ => {}
        }
    }
    Some((vec![main, path_], deps))
}

/// A file's size, and when it was written.
type Stamp = (u64, i128);

/// What a look at a program's file finds: the modules it is built from, unless it is the file that was looked at before.
struct Looked {
    stamp: Stamp,
    modules: Option<(Vec<String>, Vec<String>)>,
}

fn look_at(path: &str, known: Option<Stamp>) -> Option<Looked> {
    // The kernel starts no program out of /proc. One in a mount namespace of its own can lie at such a path all the same, and what
    // lies there for us is the command line of a process, which that process can keep to itself for ever.
    if path.starts_with("/proc/") {
        return None;
    }
    let md = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    let stamp = (md.len(), crate::sources::mtime(&md).unix_nanos());
    Some(Looked { stamp, modules: (known != Some(stamp)).then(|| go_modules(path).unwrap_or_default()) })
}

/// The program's path as the kernel gives it, without its word that the file is gone.
fn path_of(exe: &str) -> &str {
    exe.strip_suffix(" (deleted)").unwrap_or(exe)
}

/// A remote-access tool, and what told it: "exe", "gomod" or "gomod-dep".
pub type Tool = (Provider, &'static str);

/// The answer for a program's file as it was then: the provider's place in the catalog, and what told it.
type Kept = (Stamp, Option<(usize, &'static str)>);

/// Recognises the remote-access tool a program is, by name or build info (kept by path while size and time stay the same).
pub struct Identifier {
    pub catalog: Catalog,
    cache: HashMap<String, Kept>,
    /// The look at a program's file, for the daemon's loop: it may lie on a drive that does not answer.
    aside: Aside<Option<Looked>>,
    /// The file that was looked at last: a late answer is about this one and no other.
    asked: String,
    look: fn(&str, Option<Stamp>) -> Option<Looked>,
}

impl Identifier {
    pub fn new(catalog: Catalog) -> Identifier {
        Identifier { catalog, cache: HashMap::new(), aside: Aside::default(), asked: String::new(), look: look_at }
    }

    /// For a command: its file is waited for.
    pub fn identify(&mut self, exe: &str, comm: &str) -> Option<Tool> {
        self.by_name(exe, comm).or_else(|| {
            let looked = (self.look)(path_of(exe), self.known(exe));
            self.keep(exe, looked)
        })
    }

    pub fn by_name(&self, exe: &str, comm: &str) -> Option<Tool> {
        self.catalog.match_exe(exe, comm).map(|p| (p.clone(), "exe"))
    }

    /// The tool that a program is built from, for the daemon's loop. None while its file does not answer: whoever asked for this
    /// one asks for it again later, and for no other before.
    pub fn by_file(&mut self, exe: &str) -> Option<Option<Tool>> {
        let looked = if self.aside.is_away() {
            (self.asked == path_of(exe)).then(|| self.aside.back()).flatten()?
        } else {
            let (look, path, known) = (self.look, path_of(exe).to_owned(), self.known(exe));
            self.asked.clone_from(&path);
            self.aside.ask("program", move || look(&path, known))?
        };
        Some(self.keep(exe, looked))
    }

    /// Whether a look did not come back in time since this was asked last.
    pub fn was_late(&mut self) -> bool {
        std::mem::take(&mut self.aside.late)
    }

    fn known(&self, exe: &str) -> Option<Stamp> {
        self.cache.get(path_of(exe)).map(|(stamp, _)| *stamp)
    }

    fn keep(&mut self, exe: &str, looked: Option<Looked>) -> Option<Tool> {
        let Looked { stamp, modules } = looked?;
        if let Some((main, deps)) = modules {
            let idx = |mods: &[String]| {
                self.catalog.match_go_modules(mods).and_then(|p| self.catalog.providers.iter().position(|x| x.id == p.id))
            };
            let tool = idx(&main).map(|i| (i, "gomod")).or_else(|| idx(&deps).map(|i| (i, "gomod-dep")));
            self.cache.insert(path_of(exe).to_owned(), (stamp, tool));
        }
        let (_, tool) = self.cache.get(path_of(exe))?;
        tool.map(|(i, signal)| (self.catalog.providers[i].clone(), signal))
    }

    /// Tests: `path` is a program that is built from ngrok's modules, once somebody writes into the named pipe that lies there.
    #[cfg(test)]
    pub(crate) fn of_a_drive_that_does_not_answer() -> Identifier {
        let look = |path: &str, _: Option<Stamp>| {
            #[expect(clippy::disallowed_methods, reason = "a test: it waits here on purpose")]
            let said = std::fs::read_to_string(path).unwrap();
            Some(Looked { stamp: (1, 1), modules: Some((vec![said], Vec::new())) })
        };
        Identifier { look, ..Identifier::new(Catalog::builtin()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalog_reads_and_matches() {
        let c = Catalog::builtin();
        assert!(c.providers.len() >= 20);
        assert_eq!(c.match_exe("/usr/bin/tailscaled", "").map(|p| p.id.as_str()), Some("tailscale"));
        assert_eq!(c.match_iface("tailscale0").map(|p| p.id.as_str()), Some("tailscale"));
        // Sunshine, the game-streaming server Moonlight connects to (a remote desktop: it sends the screen and takes input)
        assert_eq!(c.match_exe("/usr/bin/sunshine", "sunshine").map(|p| p.id.as_str()), Some("sunshine"));
        assert_eq!(c.match_package("sunshine").map(|p| p.kind.as_str()), Some("remote-desktop"));
        assert!(c.match_iface("eth0").is_none());
        assert!(glob(b"zt*", b"ztabc") && !glob(b"zt*", b"xzt"));
    }

    #[test]
    fn reads_a_go_programs_modules() {
        // the Go toolchain itself is a Go program: its main module is cmd
        if let Ok(go) = std::process::Command::new("go").args(["env", "GOROOT"]).output() {
            let root = String::from_utf8_lossy(&go.stdout).trim().to_string();
            if let Some((main, _)) = go_modules(&format!("{root}/bin/go")) {
                assert!(main.iter().any(|m| m.starts_with("cmd")), "{main:?}");
            }
        }
        assert!(go_modules("/bin/sh").is_none() || go_modules("/bin/sh").is_some_and(|(m, _)| m.iter().all(String::is_empty)));
    }

    /// The answer that was late is told of the program it was asked for (HEI-130).
    #[test]
    fn a_late_answer_is_no_other_programs() {
        let d = std::env::temp_dir().join(format!("heimdall-late-answer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let [held, other] = ["held", "other"].map(|n| d.join(n).to_str().unwrap().to_string());
        rustix::fs::mknodat(rustix::fs::CWD, &held, rustix::fs::FileType::Fifo, rustix::fs::Mode::RWXU, 0).unwrap();
        std::fs::write(&other, "example.com/harmless").unwrap();
        let mut id = Identifier::of_a_drive_that_does_not_answer();
        assert!(id.by_file(&held).is_none() && id.was_late());
        std::fs::write(&held, "golang.ngrok.com/ngrok").unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let tool = loop {
            assert!(id.by_file(&other).is_none(), "it got the other's answer, or was asked beside it");
            if let Some(tool) = id.by_file(&held) {
                break tool;
            }
            assert!(std::time::Instant::now() < until, "it never came back");
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert_eq!(tool.map(|(p, signal)| (p.id, signal)), Some(("ngrok".to_string(), "gomod")));
        assert!(id.by_file(&other).is_some_and(|tool| tool.is_none()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// For a reader outside, a program in a mount namespace of its own can lie where the command line of a process is (HEI-130).
    #[test]
    fn no_program_is_looked_at_in_proc() {
        let mine = std::env::current_exe().unwrap().to_str().unwrap().to_string();
        let looked = look_at(&mine, None).expect("this test is a program");
        assert!(looked.modules.is_some() && look_at(&mine, Some(looked.stamp)).is_some_and(|l| l.modules.is_none()));
        assert!(look_at(&format!("/proc/{}/cmdline", std::process::id()), None).is_none());
    }

    /// What a program's file says of itself is its author's word, and what is in its place by now may be no file (HEI-130).
    #[test]
    fn a_programs_file_neither_waits_nor_asks_for_much() {
        let d = std::env::temp_dir().join(format!("heimdall-go-modules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let at = |name: &str| d.join(name).to_str().unwrap().to_string();
        rustix::fs::mknodat(rustix::fs::CWD, d.join("pipe"), rustix::fs::FileType::Fifo, rustix::fs::Mode::RWXU, 0).unwrap();
        // a program with 4,000 sections of 64 KiB each (256 MiB of tables), and all of them there
        let mut elf = vec![0u8; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[40] = 64; // where the table begins
        elf[58..62].copy_from_slice(&[0, 0xff, 0xa0, 0x0f]); // the size of an entry, and how many
        std::fs::write(d.join("tables"), &elf).unwrap();
        std::fs::OpenOptions::new().write(true).open(d.join("tables")).unwrap().set_len(300 << 20).unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        for p in [at("pipe"), at("tables")] {
            let tell = tell.clone();
            std::thread::spawn(move || {
                let found = go_modules(&p);
                // what this thread has read so far ("rchar: BYTES")
                let io = std::fs::read_to_string("/proc/thread-self/io").unwrap_or_default();
                let read: u64 = io.split_whitespace().nth(1).map_or(0, |n| n.parse().unwrap());
                let _ = tell.send((found, read, p));
            });
            let (found, read, p) = told.recv_timeout(std::time::Duration::from_secs(20)).expect("it waited");
            assert!(found.is_none() && read < 4 << 20, "{p}: {read} bytes read, {found:?}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
