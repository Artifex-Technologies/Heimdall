//! A program that a test writes and then runs, for the tests of every crate here (`#[path]`).

use std::path::Path;

/// A shell writes it. Linux runs no file that is open for writing ("Text file busy"), and a test beside this one may start a program
/// in the moment in which this process has it open: that child has it open too, until it runs its own program (HEI-150).
pub fn program(path: impl AsRef<Path>, text: impl AsRef<str>) {
    let sh = std::process::Command::new("/bin/sh")
        .args(["-c", r#"printf %s "$1" > "$0" && chmod 755 "$0""#])
        .arg(path.as_ref())
        .arg(text.as_ref())
        .status();
    assert!(sh.is_ok_and(|s| s.success()), "{} could not be written", path.as_ref().display());
}
