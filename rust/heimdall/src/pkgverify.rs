//! "Does pacman own this file, and is it what the package shipped?" from pacman's own database, read-only (Go:
//! internal/pkgverify): /var/lib/pacman/local/<pkg>/{files,mtree}.

use crate::detect::PackageVerifier;
use std::io::{BufRead, BufReader};

pub struct Verifier {
    pub dir: String,
}

impl Verifier {
    pub fn new(dir: &str) -> Verifier {
        Verifier { dir: dir.into() }
    }
}

/// A file of pacman's database.
#[expect(clippy::disallowed_methods, reason = "only root can write there, and thousands are opened for one question")]
fn open(path: &str) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

fn listed(files: &str, rel: &str) -> bool {
    let Ok(f) = open(files) else { return false };
    BufReader::new(f).split(b'\n').map_while(Result::ok).any(|l| l == rel.as_bytes())
}

/// What the package recorded for a path: the SHA-256 of the file; for a link that it ships, of the file this leads to in the
/// same package (what the file watch hashes there too).
fn digest(mtree: &str, rel: &str) -> String {
    let mut at = rel.to_owned();
    for _ in 0..8 {
        let entry = entry(mtree, &at);
        let field = |name: &str| crate::gotext::fields(&entry).find_map(|f| f.strip_prefix(name)).unwrap_or("");
        match (field("sha256digest="), field("link=")) {
            ("", "") => break,
            ("", to) => {
                let to = if to.starts_with('/') { to.into() } else { format!("{}/{to}", crate::gopath::dir(&format!("/{at}"))) };
                at = crate::gopath::clean(&to).trim_start_matches('/').into();
            }
            (sha, _) => return sha.into(),
        }
    }
    String::new()
}

/// The line for a path in an mtree: "./usr/bin/foo time=... size=... sha256digest=HEX", "./usr/bin/fo time=... type=link link=foo".
fn entry(mtree: &str, rel: &str) -> String {
    let Ok(f) = open(mtree) else { return String::new() };
    let want = format!("./{rel} ");
    let gz = flate2::read::GzDecoder::new(f);
    for line in BufReader::new(gz).split(b'\n') {
        let Ok(line) = line else { return String::new() };
        if line.len() > 1 << 20 {
            return String::new(); // Go's scanner stops at a line over 1 MiB
        }
        if line.starts_with(want.as_bytes()) {
            return crate::gotext::lossy(&line);
        }
    }
    String::new()
}

impl Verifier {
    /// (package, recorded SHA-256 or "", owned).
    pub fn expected(&self, path: &str) -> (String, String, bool) {
        if self.dir.is_empty() {
            return (String::new(), String::new(), false);
        }
        let rel = path.strip_prefix('/').unwrap_or(path);
        // (no package has a file there, and whoever may write there can have this asked for thousands of files, on the loop)
        if ["home/", "root/", "run/", "tmp/", "var/tmp/"].iter().any(|d| rel.starts_with(d)) {
            return (String::new(), String::new(), false);
        }
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return (String::new(), String::new(), false) };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for n in names {
            if listed(&format!("{}/{n}/files", self.dir), rel) {
                return (n.clone(), digest(&format!("{}/{n}/mtree", self.dir), rel), true);
            }
        }
        (String::new(), String::new(), false)
    }
}

/// The package that ships the file PATH under /usr with this very content. None: no package does, or it was changed.
pub fn shipped(packages: &dyn PackageVerifier, path: &str, sha: &str) -> Option<String> {
    if !path.starts_with("/usr/") || sha.is_empty() {
        return None;
    }
    let (pkg, recorded, owned) = packages.expected(path);
    (owned && recorded == sha).then_some(pkg)
}

impl PackageVerifier for Verifier {
    fn expected(&self, path: &str) -> (String, String, bool) {
        Verifier::expected(self, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Detector, Event, Fields, Severity};

    /// A link that a package ships is compared with the file it leads to: the file watch follows it since HEI-130, and an update
    /// must not look like an attack.
    #[test]
    fn a_link_of_a_package_is_the_file_it_leads_to() {
        let d = std::env::temp_dir().join(format!("heimdall-pkgverify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("tool-2-1")).unwrap();
        let mtree = "#mtree\n/set type=file uid=0 gid=0 mode=644\n\
            ./usr/lib/tool/run time=1.0 size=9 sha256digest=aa11\n\
            ./usr/lib/tool/there time=1.0 mode=777 type=link link=run\n\
            ./usr/bin/tool time=1.0 mode=777 type=link link=../lib/tool/there\n\
            ./usr/bin/tool2 time=1.0 mode=777 type=link link=/usr/lib/tool/run\n\
            ./usr/bin/out time=1.0 mode=777 type=link link=/opt/elsewhere\n\
            ./usr/bin/round time=1.0 mode=777 type=link link=round\n";
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, mtree.as_bytes()).unwrap();
        std::fs::write(d.join("tool-2-1/mtree"), gz.finish().unwrap()).unwrap();
        let paths = ["usr/lib/tool/run", "usr/lib/tool/there", "usr/bin/tool", "usr/bin/tool2", "usr/bin/out", "usr/bin/round"];
        std::fs::write(d.join("tool-2-1/files"), format!("%FILES%\n{}\n", paths.join("\n"))).unwrap();
        let v = Verifier::new(d.to_str().unwrap());
        let shas: Vec<String> =
            paths.iter().map(|p| v.expected(&format!("/{p}"))).map(|(_, sha, owned)| format!("{owned} {sha}")).collect();
        assert_eq!(shas, ["true aa11", "true aa11", "true aa11", "true aa11", "true ", "true "]);
        assert_eq!(v.expected("/usr/bin/none"), (String::new(), String::new(), false));
        // where any account can write nobody is asked for: what is found there by the thousand would hold up the loop
        std::fs::write(d.join("tool-2-1/files"), format!("%FILES%\nhome/x/f\n{}\n", paths.join("\n"))).unwrap();
        assert!(!v.expected("/home/x/f").2);

        let mut detector = crate::detect::simple::FileIntegrityDetector { verify: Some(Box::new(v)), trust: None };
        let mut told = |hash: &str| {
            let fields = [("path", "/usr/bin/tool"), ("new_hash", hash), ("link", "../lib/tool/there")];
            let fields = Fields::from(fields.map(|(k, v)| (k.to_string(), v.to_string())));
            let e = Event { kind: "file_modified".into(), fields, ..Default::default() };
            detector.inspect(&e).remove(0)
        };
        let update = told("aa11");
        assert_eq!(update.severity, Severity::Info);
        assert_eq!(
            update.summary,
            "/usr/bin/tool (a link to ../lib/tool/there) changed and now matches package tool-2-1 (a package update)"
        );
        assert_eq!(told("bb22").severity, Severity::Critical);
        std::fs::remove_dir_all(&d).unwrap();
    }

    struct Shipped;
    impl PackageVerifier for Shipped {
        fn expected(&self, _: &str) -> (String, String, bool) {
            ("addon-2-1".into(), "aa11".into(), true)
        }
    }
    struct NothingSigned;
    impl crate::detect::TrustJudge for NothingSigned {
        fn judge(&self, _: &str, _: &str, _: bool) -> (String, String) {
            ("unsigned".into(), "it is not on the signed list".into())
        }
    }

    /// HEI-104: an add-on that pacman installs or updates is no alarm (it could contain the agents by itself); the same file with
    /// other content, one outside /usr and what is no plain file are, as before.
    #[test]
    fn an_agents_file_that_its_package_ships_needs_no_signature() {
        let mut d = crate::detect::simple::FileIntegrityDetector { verify: Some(Box::new(Shipped)), trust: Some(Box::new(NothingSigned)) };
        let mut told = |kind: &str, path: &str, hash: &str, now: &str| {
            let fields = [("path", path), ("new_hash", hash), ("now", now)].map(|(k, v)| (k.to_string(), v.to_string()));
            let f = d.inspect(&Event { kind: kind.into(), fields: Fields::from(fields), ..Default::default() }).remove(0);
            (f.severity, f.summary)
        };
        let addon = "/usr/share/sarina/addons/tarot.json";
        let quiet = |verb: &str| (Severity::Info, format!("{addon}: {verb}, as package addon-2-1 ships it"));
        assert_eq!(told("file_created", addon, "aa11", ""), quiet("new file"));
        assert_eq!(told("file_modified", addon, "aa11", ""), quiet("changed"));
        for (path, hash, now) in
            [(addon, "bb22", ""), (addon, "", "a named pipe"), (addon, "aa11", "a folder"), ("/etc/sarina/a", "aa11", "")]
        {
            let (severity, summary) = told("file_modified", path, hash, now);
            assert_eq!(severity, Severity::Critical, "{path} {hash} {now}");
            assert!(summary.ends_with("it decides how an AI agent behaves"), "{summary}");
        }
        assert_eq!(told("file_deleted", addon, "", "").0, Severity::Critical, "(the judge says when one may go)");
    }
}
