//! `heimdalld examine FILE` (HEI-35; the Rust heimdalld only): a file that nobody knows, taken apart in Limbo's sealed machine
//! without holding it. A copy goes there, as a held file's does (`immunity analyze`); the file itself stays where it is, nothing of
//! it is run, and nothing is kept here: the report is printed. The downloads scan offers it for a find it is not certain of, through
//! pkexec (polkit's `org.heimdall.examine`), so the password is what confirms it.

#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

use super::immunity::store::{hex_sha, Limbo};
use crate::gotext::escaped;
use rustix::fs::OFlags;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

/// The most Limbo takes for a sample.
const MOST: u64 = 64 << 20;

/// The whole file at `path`, opened without following a link anywhere on it. `asker`: the account that asked through pkexec, whose
/// file it has to be: root reads it, and the report would tell what is in it.
fn content(path: &str, asker: Option<u32>) -> Result<Vec<u8>, String> {
    let f = crate::safefs::open_no_links(path, OFlags::RDONLY | OFlags::NONBLOCK, 0)?;
    let m = f.metadata().map_err(|e| crate::goerr::path("stat", path, &e))?;
    if !m.is_file() {
        return Err(format!("{path}: this isn't a regular file"));
    }
    if asker.is_some_and(|uid| uid != m.uid()) {
        return Err(format!("{path}: this belongs to another account (use sudo heimdalld examine)"));
    }
    let mut b = Vec::new();
    f.take(MOST + 1).read_to_end(&mut b).map_err(|e| crate::goerr::path("read", path, &e))?;
    match b.len() as u64 {
        0 => Err(format!("{path}: this file is empty")),
        n if n > MOST => Err(format!("{path}: this is larger than {} MiB, the most Limbo accepts", MOST >> 20)),
        _ => Ok(b),
    }
}

pub fn main(args: &[String]) -> Option<i32> {
    let [path] = args else {
        eprintln!("usage: heimdalld examine FILE");
        return Some(2);
    };
    if !path.starts_with('/') {
        eprintln!("heimdalld examine: {}: use the whole path, starting with /", escaped(path));
        return Some(2);
    }
    if !rustix::process::geteuid().is_root() {
        eprintln!("heimdalld examine: this needs an administrator (use sudo), because Limbo's sealed machines belong to root");
        return Some(2);
    }
    // (pkexec says who asked; whatever else stands there asks for nobody's file)
    let asker = std::env::var_os("PKEXEC_UID").map(|v| v.to_str().and_then(|v| v.parse().ok()).unwrap_or(u32::MAX));
    let sample = match content(path, asker) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("heimdalld examine: {}", escaped(&e));
            return Some(1);
        }
    };
    let sha = hex_sha(&sample);
    // (a name of its own: the same file may be held, and its analysis under way)
    let name = format!("examine-{}-{}.sample", std::process::id(), &sha[..16]);
    let (status, run, error, output) = Limbo::default_limbo().examine(&sample, &name);
    if status != "done" {
        let why = if error.is_empty() { status } else { format!("{status}: {error}") };
        eprintln!("heimdalld examine: couldn't examine it: {}", escaped(&why));
        return Some(1);
    }
    println!("{}", escaped(path));
    println!("SHA-256 {sha}, {} bytes, taken apart in Limbo (run {})", sample.len(), escaped(&run));
    println!("What follows was read from the file: hints, not a verdict, and its author chose the words in it.\n");
    output.lines().for_each(|l| println!("{}", escaped(l).replace("\\t", "    ")));
    Some(0)
}
