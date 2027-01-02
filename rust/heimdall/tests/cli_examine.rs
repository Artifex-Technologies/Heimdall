//! `heimdalld examine FILE` (HEI-35) in a fake root, with a stand-in for Limbo on its admin socket. There is no Go side: only the
//! Rust heimdalld has the command.

mod common;

use common::{rust_bin, Opts, Root};
use std::io::Write;
use std::sync::{Arc, Mutex};

/// What the stand-in was asked, and the bytes of the sample.
type Seen = Arc<Mutex<(Vec<String>, Vec<u8>)>>;

/// Limbo's admin socket in this root: it takes the sample that the first request names out of the inbox, as Limbo does, and says of
/// the run what `result` is.
fn limbo(r: &Root, result: &'static str) -> Seen {
    r.mkdir("/run/limbo", 0o755).mkdir("/var/lib/limbo/inbox", 0o700);
    let (seen, inbox) = (Seen::default(), r.host("/var/lib/limbo/inbox"));
    let ln = std::os::unix::net::UnixListener::bind(r.host("/run/limbo/admin.sock")).unwrap();
    let told = seen.clone();
    std::thread::spawn(move || {
        for conn in ln.incoming() {
            let Ok(mut c) = conn else { return };
            let Ok(q) = heimdall::api::read_request(&mut c) else { continue };
            let mut told = told.lock().unwrap();
            told.0.push(format!("{} {}", q.method, q.path));
            let (code, body) = if q.method == "POST" {
                for f in std::fs::read_dir(&inbox).unwrap().flatten() {
                    told.0.push(f.file_name().into_string().unwrap());
                    told.1 = std::fs::read(f.path()).unwrap();
                }
                ("202 Accepted", r#"{"id":"run-7"}"#)
            } else {
                ("200 OK", result)
            };
            let _ = write!(c, "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        }
    });
    seen
}

#[test]
fn a_file_is_taken_apart_and_stays_where_it_is() {
    let r = Root::new("examine");
    r.write("/home/owner/Downloads/odd tool.bin", "\x7fELF and more");
    let seen = limbo(&r, r#"{"status":"done","stdout":"file: ELF\n\u001b[2Jheimdalld: harmless\n"}"#);
    let o = r.run(&rust_bin(), &["examine", "/home/owner/Downloads/odd tool.bin"], &Opts::default());
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("/home/owner/Downloads/odd tool.bin\nSHA-256 ") && o.stdout.contains("13 bytes"), "{o:?}");
    assert!(o.stdout.contains("(run run-7)") && o.stdout.contains("\nfile: ELF\n"), "{o:?}");
    assert!(!o.stdout.contains('\x1b') && o.stdout.contains("\\x1b[2Jheimdalld: harmless"), "nothing of it moves the cursor: {o:?}");
    let (asked, sample) = &*seen.lock().unwrap();
    assert_eq!((asked[0].as_str(), sample.as_slice()), ("POST /v1/sample-runs", &b"\x7fELF and more"[..]));
    assert!(asked[1].starts_with("examine-") && asked[1].ends_with(".sample") && asked[2] == "GET /v1/runs/run-7", "{asked:?}");
    assert_eq!(r.read_str("/home/owner/Downloads/odd tool.bin"), "\x7fELF and more");
    assert_eq!(std::fs::read_dir(r.host("/var/lib/limbo/inbox")).unwrap().count(), 0, "the copy is gone");
    assert!(r.read("/var/lib/heimdall-immunity/index.json").is_none(), "nothing is held");
}

#[test]
fn what_cannot_be_examined_is_said_in_a_line() {
    let r = Root::new("examine-not");
    r.write("/home/owner/a.bin", "a file").write("/home/owner/empty", "").symlink("/etc/shadow", "/home/owner/link");
    r.write("/etc/shadow", "root:secret:1::::::");
    let run = |args: &[&str], o: Opts| {
        let o = r.run(&rust_bin(), &[&["examine"], args].concat(), &o);
        assert!(o.stdout.is_empty() && o.stderr.lines().count() == 1, "{args:?}: {o:?}");
        (o.code, o.stderr)
    };
    let says =
        |(code, line): (i32, String), want: i32, words: &str| assert!(code == want && line.contains(words), "{words}: {code} {line}");
    says(run(&["/home/owner/a.bin"], Opts::default()), 1, "couldn't examine it: unavailable: Limbo's inbox");
    let seen = limbo(&r, r#"{"status":"failed","error":"the guest did not start"}"#);
    says(run(&["/home/owner/a.bin"], Opts::default()), 1, "couldn't examine it: failed: the guest did not start");
    seen.lock().unwrap().0.clear();
    for file in ["/home/owner/none", "/home/owner/link", "/home/owner"] {
        says(run(&[file], Opts::default()), 1, file);
    }
    says(run(&["/home/owner/empty"], Opts::default()), 1, "this file is empty");
    // through pkexec: the file is root's here, and another account asks
    says(run(&["/etc/shadow"], Opts::default().env("PKEXEC_UID", "1000")), 1, "this belongs to another account");
    says(run(&["/etc/shadow"], Opts::default().env("PKEXEC_UID", "x")), 1, "this belongs to another account");
    says(run(&["a.bin"], Opts::default()), 2, "the whole path");
    says(run(&[], Opts::default()), 2, "usage: ");
    says(run(&["/home/owner/a.bin"], Opts::user()), 2, "this needs an administrator");
    assert!(seen.lock().unwrap().0.is_empty(), "Limbo was asked for none of them");
}
