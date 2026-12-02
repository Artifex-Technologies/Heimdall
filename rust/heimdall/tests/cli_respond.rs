//! `heimdalld respond run-requests|list|release` (HEI-14; Rust only, the Go heimdalld never had holds) in fake roots: a
//! made-up tool with a service (a fake systemctl that keeps each unit's enabled and running state in /fake-units), a
//! process of its own holding real sockets in the fake root's own process and network namespaces, and its program outside
//! the packages (a fake pacman). Every `ss -K` is a fake that only records what it was asked; nothing on this computer is
//! stopped, cut or moved.

mod common;
use common::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// systemctl keeping "ENABLED ACTIVE" per unit in /fake-units/NAME; a unit without a file is not installed.
const SYSTEMCTL: &str = r#"cmd="$1"; shift
f="/fake-units/$1"
if [ -f "$f" ]; then read e a < "$f"; else e=""; a=inactive; fi
case "$cmd" in
  is-enabled) [ -f "$f" ] || { echo "Failed to get unit file state for $1: No such file or directory" >&2; exit 1; }
              echo "$e"; [ "$e" = enabled ];;
  is-active) echo "$a"; [ "$a" = active ];;
  stop) [ -f "$f" ] && echo "$e inactive" > "$f";;
  start) [ -f "$f" ] || { echo "Unit $1 not found." >&2; exit 5; }; echo "$e active" > "$f";;
  disable) [ -f "$f" ] && echo "disabled $a" > "$f";;
  enable) [ -f "$f" ] || { echo "Unit $1 not found." >&2; exit 1; }; echo "enabled $a" > "$f";;
  show) echo 0;;
  *) exit 1;;
esac
"#;

/// pacman -Qoq: only what is under /opt/pkgtool belongs to a package.
const PACMAN: &str = r#"case "$2" in /opt/pkgtool/*) echo pkgtool;; *) echo "error: No package owns $2" >&2; exit 1;; esac
"#;

const SWITCH: &str = "/etc/heimdall/remote-access-holds.json";
const APPROVALS: &str = "/etc/heimdall/remote-access-approved.json";
const REQUESTS: &str = "/var/lib/heimdall/hold-requests";
const HOLDS: &str = "/var/lib/heimdall-holds/holds.json";
const TOOL: &str = "/opt/cloudflared/cloudflared";

fn root(tag: &str) -> Root {
    let r = Root::new(tag);
    r.tool("systemctl", SYSTEMCTL).tool("ss", "exit 0\n").tool("pacman", PACMAN).tool("clamscan", "exit 0\n");
    r.mkdir("/fake-units", 0o755).mkdir("/etc/heimdall", 0o755).mkdir("/var/lib/heimdall", 0o750);
    r
}

fn switch_on(r: &Root) {
    r.write(SWITCH, "{\"auto_hold\": true}\n");
}

fn request(r: &Root, file: &str, provider: &str, signal: &str, pid: &str, exe: &str) {
    r.write(
        &format!("{REQUESTS}/{file}"),
        format!(
            "{{\"time\":\"2026-12-01T06:00:00Z\",\"provider\":\"{provider}\",\"signal\":\"{signal}\",\"reason\":\"seen by the test\",\"pid\":\"{pid}\",\"exe\":\"{exe}\",\"target\":\"\"}}"
        ),
    );
}

fn unit_state(r: &Root, u: &str) -> String {
    r.read_str(&format!("/fake-units/{u}")).trim().to_string()
}

fn waiting(r: &Root) -> usize {
    std::fs::read_dir(r.host(REQUESTS)).map(|d| d.count()).unwrap_or(0)
}

/// A real program to run as the tool: Python, copied under the tool's name (not a copy of sleep: on some systems that is one
/// program for every command, which picks the command by its own name). None when there is no Python.
fn python() -> Option<Vec<u8>> {
    std::fs::canonicalize("/usr/bin/python3").ok().and_then(|p| std::fs::read(p).ok())
}

/// What the tool runs: it listens on 4040 and holds a connection to itself.
const TOOL_PY: &str = "import socket,time\nl=socket.socket()\nl.bind(('127.0.0.1',4040))\nl.listen()\nc=socket.create_connection(('127.0.0.1',4040))\na,_=l.accept()\ntime.sleep(120)\n";

/// Opts for a run with `command` (inside the root) started first in the root's own process and network namespaces; the
/// run starts only once the tool's three sockets are there.
fn with_tool(command: &str) -> Opts {
    Opts {
        pid: true,
        net: true,
        setup: format!(
            "printf '%s' {} > \"$R/tmp/tool.py\"\n(cd \"$R\" && chroot \"$R\" {command} </dev/null >/dev/null 2>\"$R/tmp/tool.err\" &)\n\
             for i in $(seq 200); do [ \"$(grep -c ':0FC8 ' \"$R/proc/net/tcp\")\" -ge 3 ] && break; sleep 0.05; done\n",
            shell_quote(TOOL_PY)
        ),
        timeout: std::time::Duration::from_secs(120),
        ..Opts::default()
    }
}

/// The tool: cloudflared (a tunnel with a service in the catalog), its program outside the packages, its service on.
fn cloudflared(tag: &str, prog: &[u8]) -> Root {
    let r = root(tag);
    r.write_mode(TOOL, prog, 0o750);
    std::fs::set_permissions(r.host("/opt/cloudflared"), std::fs::Permissions::from_mode(0o755)).unwrap();
    r.write("/fake-units/cloudflared.service", "enabled active\n");
    request(&r, "cloudflared.json", "cloudflared", "iface", "", "");
    r
}

#[test]
fn a_hold_and_its_release_leave_the_service_and_the_program_as_they_were() {
    let Some(py) = python() else {
        eprintln!("a_hold_and_its_release_leave_the_service_and_the_program_as_they_were: skipped, no Python to run as the tool");
        return;
    };
    let r = cloudflared("respond-hold", &py);
    switch_on(&r);
    let before = std::fs::metadata(r.host(TOOL)).unwrap();
    let o = r.run(&rust_bin(), &["respond", "run-requests"], &with_tool(&format!("{TOOL} /tmp/tool.py")));
    assert_eq!(o.code, 0, "{o:?}\n{}", r.read_str("/tmp/tool.err"));
    assert!(o.stderr.contains("heimdalld respond: hold 1: Cloudflare Tunnel (tunnel): seen by the test"), "{}", o.stderr);
    let calls = r.calls();
    for want in ["systemctl is-enabled cloudflared.service", "systemctl stop cloudflared.service", "systemctl disable cloudflared.service"]
    {
        assert!(calls.lines().any(|l| l == want), "{want}\n{calls}");
    }
    // its connection, by both ends, and its listening socket, by its own
    let ss: Vec<&str> = calls.lines().filter(|l| l.starts_with("ss ")).collect();
    assert_eq!(ss.len(), 2, "{calls}");
    assert!(ss[0].starts_with("ss -K -H -n -t -u state connected exclude time-wait ( ( src 127.0.0.1:"), "{}", ss[0]);
    assert!(ss[0].contains("and dst 127.0.0.1:4040 )") && ss[0].contains("( src 127.0.0.1:4040 and dst 127.0.0.1:"), "{}", ss[0]);
    assert_eq!(ss[1], "ss -K -H -n -t -u -l ( src 127.0.0.1:4040 )");
    assert_eq!(unit_state(&r, "cloudflared.service"), "disabled inactive");
    assert!(r.read(TOOL).is_none(), "the program was moved");
    assert_eq!(waiting(&r), 0, "the request was taken");
    let holds = r.read_str(HOLDS);
    for want in [
        "\"status\": \"held\"",
        "\"enabled\": \"enabled\"",
        "\"active\": \"active\"",
        "\"what\": \"connections\"",
        "\"mode\": 488",
        "\"what\": \"program\"",
    ] {
        assert!(holds.contains(want), "{want}\n{holds}");
    }
    let imm = r.read_str("/var/lib/heimdall-immunity/immunity.json");
    assert!(imm.contains("\"status\": \"held\"") && imm.contains("\"source\": \"remote-access\""), "{imm}");

    // the list, for anyone
    let l = r.run(&rust_bin(), &["respond", "list"], &Opts::user());
    assert_eq!(l.code, 0, "{l:?}");
    for want in [
        "automatic holds: on\n",
        "hold 1: Cloudflare Tunnel (cloudflared), held ",
        "  why: seen by the test\n",
        "  cloudflared.service: was enabled and active; stopped and disabled\n",
        "  /opt/cloudflared/cloudflared (pid ",
        "connection(s) and listening socket(s) cut; that cannot be put back\n",
        "  /opt/cloudflared/cloudflared (mode 0750, owner 0:0): in quarantine (sha256 ",
        "  sudo heimdalld respond release 1 puts it back\n",
    ] {
        assert!(l.stdout.contains(want), "{want}\n{}", l.stdout);
    }

    // released: the program back, byte for byte, with its mode, owner and time; the service enabled and running again
    let o = r.run(&rust_bin(), &["respond", "release", "1"], &Opts::default());
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("/opt/cloudflared/cloudflared: put back (mode 0750, owner 0:0)\n"), "{}", o.stdout);
    assert!(o.stdout.contains("cloudflared.service: enabled and started again\n"), "{}", o.stdout);
    assert!(o.stdout.contains("the connections cut stay closed"), "{}", o.stdout);
    assert!(o.stdout.ends_with("released hold 1: Cloudflare Tunnel\n"), "{}", o.stdout);
    assert_eq!(r.read(TOOL).as_deref(), Some(&py[..]));
    let after = std::fs::metadata(r.host(TOOL)).unwrap();
    assert_eq!((after.mode() & 0o7777, after.uid(), after.gid(), after.mtime()), (0o750, before.uid(), before.gid(), before.mtime()));
    assert_eq!(unit_state(&r, "cloudflared.service"), "enabled active");
    assert!(r.read_str(HOLDS).contains("\"status\": \"released\""));
    // again: already done, nothing touched
    let n = r.calls().lines().count();
    let o = r.run(&rust_bin(), &["respond", "release", "1"], &Opts::default());
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("hold 1 was released on "), "{}", o.stdout);
    assert_eq!(r.calls().lines().count(), n);
    let o = r.run(&rust_bin(), &["respond", "release", "all"], &Opts::default());
    assert_eq!((o.code, o.stdout.as_str()), (0, "nothing is held\n"));
}

#[test]
fn a_script_named_like_the_tool_has_its_sockets_closed_but_keeps_its_interpreter() {
    let Some(py) = python() else {
        eprintln!("a_script_named_like_the_tool_has_its_sockets_closed_but_keeps_its_interpreter: skipped, no Python");
        return;
    };
    let r = root("respond-script");
    switch_on(&r);
    // a Python outside the packages (as pyenv's), running a script called cloudflared: the process is the tool by its
    // name, its program is not
    r.write_mode("/opt/py/python3", &py, 0o755);
    r.write_mode("/opt/tools/cloudflared", format!("#!/opt/py/python3\n{TOOL_PY}"), 0o755);
    request(&r, "cloudflared.json", "cloudflared", "iface", "", "");
    let o = r.run(&rust_bin(), &["respond", "run-requests"], &with_tool("/opt/tools/cloudflared"));
    assert_eq!(o.code, 0, "{o:?}\n{}", r.read_str("/tmp/tool.err"));
    assert!(o.stderr.contains("heimdalld respond: hold 1: Cloudflare Tunnel (tunnel): seen by the test\n"), "{}", o.stderr);
    assert!(o.stderr.contains("  /opt/py/python3 (pid "), "{}", o.stderr);
    assert_eq!(r.calls().lines().filter(|l| l.starts_with("ss -K")).count(), 2, "{}", r.calls());
    assert_eq!(r.read("/opt/py/python3").as_deref(), Some(&py[..]), "the interpreter stays");
    assert!(r.read("/opt/tools/cloudflared").is_some());
    let holds = r.read_str(HOLDS);
    assert!(holds.contains("\"what\": \"connections\"") && !holds.contains("\"what\": \"program\""), "{holds}");
}

#[test]
fn nothing_is_done_while_holds_are_switched_off() {
    let prog = vec![0x7fu8; 4096];
    for (name, switch) in [("no switch", None), ("off", Some("{\"auto_hold\": false}")), ("unreadable", Some("{\"auto_hold\": \"yes\"}"))] {
        let r = cloudflared("respond-off", &prog);
        if let Some(s) = switch {
            r.write(SWITCH, s);
        }
        let o = r.run(&rust_bin(), &["respond", "run-requests"], &Opts::default());
        assert_eq!(o.code, 0, "{name}: {o:?}");
        assert_eq!(
            o.stderr,
            "heimdalld respond: ignored a request to hold cloudflared: automatic holds are off (/etc/heimdall/remote-access-holds.json)\n",
            "{name}"
        );
        assert_eq!(r.calls(), "", "{name}: no tool was run");
        assert_eq!(unit_state(&r, "cloudflared.service"), "enabled active", "{name}");
        assert_eq!(r.read(TOOL).as_deref(), Some(&prog[..]), "{name}");
        assert_eq!(waiting(&r), 0, "{name}: the request is taken all the same (the path unit rests)");
        assert!(r.read(HOLDS).is_none(), "{name}");
        let l = r.run(&rust_bin(), &["respond", "list"], &Opts::user());
        assert_eq!((l.code, l.stdout.as_str()), (0, "automatic holds: off (/etc/heimdall/remote-access-holds.json)\nno holds\n"), "{name}");
    }
}

#[test]
fn an_approved_tool_the_kernel_and_unknown_requests_are_never_held() {
    let prog = vec![0x7fu8; 4096];
    let r = cloudflared("respond-approved", &prog);
    switch_on(&r);
    r.write(APPROVALS, "{\"approved\": [\"cloudflared\", \"tailscale\"]}\n");
    request(&r, "nfsd.json", "nfsd", "module", "", "");
    request(&r, "made-up.json", "made-up", "package", "", "");
    r.write(&format!("{REQUESTS}/broken.json"), "{\"provider\": 7");
    r.write(&format!("{REQUESTS}/Bad Name.json"), "{\"provider\": \"../x\"}");
    r.mkdir(&format!("{REQUESTS}/a-folder/inside"), 0o755);
    let o = r.run(&rust_bin(), &["respond", "run-requests"], &Opts::default());
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(
        o.stderr,
        "heimdalld respond: ignored an unreadable request (\"Bad Name.json\")\n\
         heimdalld respond: ignored an unreadable request (\"a-folder\")\n\
         heimdalld respond: ignored an unreadable request (\"broken.json\")\n\
         heimdalld respond: not holding Cloudflare Tunnel: the owner approved it\n\
         heimdalld respond: ignored a request to hold made-up: not a tool Heimdall knows\n\
         heimdalld respond: not holding nfsd, the kernel's NFS server: the kernel's own servers are never held\n"
    );
    assert_eq!(r.calls(), "");
    assert_eq!(unit_state(&r, "cloudflared.service"), "enabled active");
    assert_eq!(r.read(TOOL).as_deref(), Some(&prog[..]));
    assert_eq!(waiting(&r), 0);
    assert!(r.read(HOLDS).is_none());
}

/// A made-up Go program built from `module`: an ELF header, one writable loaded segment, and Go's build info in it, as Go
/// 1.18 and later write it (what Heimdall reads to know a renamed tool or an implant).
fn go_program(module: &str) -> Vec<u8> {
    let mut b = vec![0u8; 0x400];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // 64-bit
    b[5] = 1; // little-endian
    b[6] = 1;
    b[16] = 2; // an executable
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // program headers at 64
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[68..72].copy_from_slice(&6u32.to_le_bytes()); // read and write
    b[72..80].copy_from_slice(&0x200u64.to_le_bytes());
    let mut info = b"\xff Go buildinf:\x08\x02".to_vec();
    info.resize(32, 0);
    let mut string = |s: &[u8]| {
        info.push(s.len() as u8 & 0x7f | if s.len() > 127 { 0x80 } else { 0 });
        if s.len() > 127 {
            info.push((s.len() >> 7) as u8);
        }
        info.extend_from_slice(s);
    };
    string(b"go1.23.4");
    let mut modinfo = vec![0x30u8; 16];
    modinfo.extend_from_slice(format!("path\t{module}/implant\nmod\t{module}\t(devel)\t\n").as_bytes());
    modinfo.extend_from_slice(&[0x31u8; 16]);
    string(&modinfo);
    b[0x200..0x200 + info.len()].copy_from_slice(&info);
    b
}

#[test]
fn a_command_and_control_implant_is_held_even_if_approved() {
    let implant = "/opt/.updater/systemd-helper";
    let r = root("respond-c2");
    switch_on(&r);
    let prog = go_program("github.com/bishopfox/sliver");
    r.write_mode(implant, &prog, 0o700);
    std::fs::set_permissions(r.host("/opt/.updater"), std::fs::Permissions::from_mode(0o755)).unwrap();
    // a file a forged request names is not the implant: never moved
    r.write_mode("/opt/notes/readme", "only notes, long enough to be a sample if anything took it for one\n", 0o644);
    // approving an implant is refused by `remote approve`; one in the file by hand changes nothing
    r.write(APPROVALS, "{\"approved\": [\"sliver\"]}\n");
    request(&r, "sliver-99999.json", "sliver", "connection:gomod", "99999", implant);
    request(&r, "sliver-99998.json", "sliver", "connection:gomod", "99998", "/opt/notes/readme");
    let o = r.run(&rust_bin(), &["respond", "run-requests"], &Opts::default());
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains("heimdalld respond: hold 1: Sliver implant (c2): seen by the test\n"), "{}", o.stderr);
    assert!(o.stderr.contains("  /opt/.updater/systemd-helper (mode 0700, owner 0:0): in quarantine (sha256 "), "{}", o.stderr);
    assert!(r.read(implant).is_none(), "the implant was moved");
    assert!(r.read("/opt/notes/readme").is_some(), "what is not the implant stays");
    assert!(!r.calls().lines().any(|l| l.starts_with("systemctl stop") || l.starts_with("ss ")), "{}", r.calls());
    let o = r.run(&rust_bin(), &["respond", "release", "all"], &Opts::default());
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("/opt/.updater/systemd-helper: put back (mode 0700, owner 0:0)\n"), "{}", o.stdout);
    assert_eq!(r.read(implant).as_deref(), Some(&prog[..]));
    assert_eq!(std::fs::metadata(r.host(implant)).unwrap().mode() & 0o7777, 0o700);
}

#[test]
fn a_program_of_a_package_is_left_where_it_is() {
    let r = root("respond-pkg");
    switch_on(&r);
    // chisel, run from a package's folder: its program is the package manager's (pacman -R removes it, nothing is moved)
    r.write_mode("/opt/pkgtool/chisel", vec![0x7fu8; 4096], 0o755);
    r.write(
        &format!("{REQUESTS}/chisel.json"),
        "{\"provider\":\"chisel\",\"signal\":\"foothold\",\"reason\":\"a unit points at it\",\"target\":\"/opt/pkgtool/chisel\"}",
    );
    let o = r.run(&rust_bin(), &["respond", "run-requests"], &Opts::default());
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(
        o.stderr,
        "heimdalld respond: nothing of chisel held:\n\
         heimdalld respond:   /opt/pkgtool/chisel left where it is: it belongs to the package pkgtool (sudo pacman -R pkgtool removes it)\n"
    );
    assert!(r.read("/opt/pkgtool/chisel").is_some());
    assert!(r.read(HOLDS).is_none(), "nothing held, nothing recorded");
}

#[test]
fn release_of_an_unknown_hold_is_refused() {
    let r = root("respond-unknown");
    let o = r.run(&rust_bin(), &["respond", "release", "7"], &Opts::default());
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (2, "", "heimdalld respond: no hold \"7\" (heimdalld respond list)\n"));
    r.write(HOLDS, "{\"holds\": [{\"id\": \"1\", \"provider\": \"ngrok\", \"name\": \"ngrok\", \"status\": \"released\", \"held\": \"2026-12-01T06:00:00Z\", \"released\": \"2026-12-01T07:00:00Z\", \"steps\": []}]}\n");
    let o = r.run(&rust_bin(), &["respond", "release", "2"], &Opts::default());
    assert_eq!((o.code, o.stderr.as_str()), (2, "heimdalld respond: no hold \"2\" (heimdalld respond list)\n"));
    for bad in [
        &["respond", "release"][..],
        &["respond", "hold", "ngrok"],
        &["respond", "list", "x"],
        &["respond", "on", "now"],
        &["respond", "off", "x"],
        &["respond", "On"],
    ] {
        let o = r.run(&rust_bin(), bad, &Opts::default());
        assert_eq!(o.code, 2, "{bad:?}");
        assert!(o.stderr.starts_with("heimdalld respond: hold a remote-access tool"), "{bad:?}: {}", o.stderr);
    }
    assert_eq!(r.calls(), "");
}

#[test]
fn only_root_switches_releases_or_carries_out_requests() {
    let prog = vec![0x7fu8; 4096];
    let r = cloudflared("respond-user", &prog);
    switch_on(&r);
    r.write("/fake-units/heimdall-respond.path", "disabled inactive\n");
    r.write(HOLDS, "{\"holds\": [{\"id\": \"1\", \"provider\": \"cloudflared\", \"name\": \"Cloudflare Tunnel\", \"status\": \"held\", \"held\": \"2026-12-01T06:00:00Z\", \"steps\": [{\"what\": \"unit\", \"unit\": \"cloudflared.service\", \"enabled\": \"enabled\", \"active\": \"active\", \"stop\": true, \"disable\": true, \"done\": true}]}]}\n");
    let o = r.run(&rust_bin(), &["respond", "release", "1"], &Opts::user());
    assert_eq!((o.code, o.stderr.as_str()), (1, "heimdalld respond: releasing needs root (sudo)\n"));
    let o = r.run(&rust_bin(), &["respond", "run-requests"], &Opts::user());
    assert_eq!((o.code, o.stderr.as_str()), (1, "heimdalld respond: this needs root (heimdall-respond.service runs it)\n"));
    for w in ["on", "off"] {
        let o = r.run(&rust_bin(), &["respond", w], &Opts::user());
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (1, "", "heimdalld respond: switching holds on or off needs root (sudo)\n"),
            "{w}"
        );
    }
    assert_eq!(r.calls(), "");
    assert_eq!(waiting(&r), 1, "the request is left for root");
    assert!(r.read_str(HOLDS).contains("\"status\": \"held\""));
    assert_eq!(r.read_str(SWITCH), "{\"auto_hold\": true}\n", "the switch is as it was");
    assert_eq!(unit_state(&r, "heimdall-respond.path"), "disabled inactive");
}

/// The switch's mode, owner and group as this account sees them from outside the fake root.
fn switch_meta(r: &Root) -> (u32, u32, u32) {
    let m = std::fs::symlink_metadata(r.host(SWITCH)).unwrap();
    assert!(m.is_file(), "a plain file");
    (m.mode() & 0o7777, m.uid(), m.gid())
}

/// Root's ids inside a fake root, as seen from outside it: this account's (whose are the folders the test made).
fn root_ids(r: &Root) -> (u32, u32) {
    let m = std::fs::metadata(r.host("/etc")).unwrap();
    (m.uid(), m.gid())
}

/// What is in /etc/heimdall (the switch's temporary file must not be left there).
fn etc_heimdall(r: &Root) -> Vec<String> {
    let mut v: Vec<String> =
        std::fs::read_dir(r.host("/etc/heimdall")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

#[test]
fn switching_on_starts_the_unit_only_where_it_does_not_run_and_writes_the_switch() {
    // (the unit before, the switch before, what systemctl is asked to change, the first line said); the unit is enabled and
    // running after each
    type Case<'a> = (&'a str, Option<&'a str>, &'a [&'a str], &'a str);
    let cases: [Case; 4] = [
        (
            "disabled inactive",
            None,
            &["systemctl enable heimdall-respond.path", "systemctl start heimdall-respond.path"],
            "heimdall-respond.path: enabled and started",
        ),
        (
            "enabled inactive",
            Some("{\"auto_hold\": false}\n"),
            &["systemctl start heimdall-respond.path"],
            "heimdall-respond.path: started",
        ),
        (
            "disabled active",
            Some("{ \"auto_hold\": true }\n"),
            &["systemctl enable heimdall-respond.path"],
            "heimdall-respond.path: enabled",
        ),
        ("enabled active", Some("{\"auto_hold\": false}\n"), &[], "heimdall-respond.path: already enabled and running"),
    ];
    for (before, switch, changes, said) in cases {
        let r = root("respond-on");
        r.write("/fake-units/heimdall-respond.path", format!("{before}\n"));
        if let Some(s) = switch {
            // a switch root could only read (0600) gets the mode the daemon and Settings read it with
            r.write_mode(SWITCH, s, 0o600);
        }
        // a strict umask changes nothing: the switch is 0644
        let o = r.run(&rust_bin(), &["respond", "on"], &Opts { setup: "umask 077".into(), ..Opts::default() });
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (0, format!("{said}\nautomatic holds: on (/etc/heimdall/remote-access-holds.json)\n").as_str(), ""),
            "{before}"
        );
        assert_eq!(r.read_str(SWITCH), "{\"auto_hold\": true}\n", "{before}");
        let (uid, gid) = root_ids(&r);
        assert_eq!(switch_meta(&r), (0o644, uid, gid), "{before}: 0644, root's");
        assert_eq!(etc_heimdall(&r), ["remote-access-holds.json"], "{before}: no temporary file left");
        let calls = r.calls();
        let asked: Vec<&str> = calls.lines().filter(|l| l.starts_with("systemctl enable") || l.starts_with("systemctl start")).collect();
        assert_eq!(asked, changes, "{before}: the unit is enabled only when it is not, and started only when it does not run");
        assert!(calls.lines().all(|l| l.starts_with("systemctl ") && l.ends_with(" heimdall-respond.path")), "{calls}");
        assert_eq!(unit_state(&r, "heimdall-respond.path"), "enabled active", "{before}");
        let l = r.run(&rust_bin(), &["respond", "list"], &Opts::user());
        assert_eq!((l.code, l.stdout.as_str()), (0, "automatic holds: on\nno holds\n"), "{before}");
    }
}

#[test]
fn switching_on_replaces_a_link_and_never_writes_through_it() {
    let r = root("respond-link");
    r.write("/fake-units/heimdall-respond.path", "enabled active\n");
    r.write_mode("/root/elsewhere", "kept\n", 0o600);
    r.symlink("/root/elsewhere", SWITCH);
    let o = r.run(&rust_bin(), &["respond", "on"], &Opts::default());
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(r.read_str(SWITCH), "{\"auto_hold\": true}\n");
    assert_eq!(switch_meta(&r).0, 0o644, "the link is replaced by the switch itself");
    assert_eq!(r.read_str("/root/elsewhere"), "kept\n", "what the link pointed at is untouched");
}

#[test]
fn switching_on_without_its_unit_leaves_the_switch_as_it_was() {
    for switch in [None, Some("{\"auto_hold\": false}\n")] {
        let r = root("respond-nounit");
        if let Some(s) = switch {
            r.write(SWITCH, s);
        }
        // no /fake-units/heimdall-respond.path: systemctl knows no such unit
        let o = r.run(&rust_bin(), &["respond", "on"], &Opts::default());
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (
                1,
                "",
                "heimdalld respond: systemctl enable heimdall-respond.path: Unit heimdall-respond.path not found.\n\
                 heimdalld respond: the switch was not changed: heimdall-respond.path, which carries out the holds, does not run\n"
            ),
            "{switch:?}"
        );
        assert_eq!(r.read(SWITCH).as_deref(), switch.map(str::as_bytes), "{switch:?}");
        let l = r.run(&rust_bin(), &["respond", "list"], &Opts::user());
        assert!(l.stdout.starts_with("automatic holds: off ("), "{switch:?}: {}", l.stdout);
    }
}

#[test]
fn switching_off_writes_the_switch_and_leaves_the_unit_and_the_holds() {
    let held = "{\"holds\": [{\"id\": \"1\", \"provider\": \"ngrok\", \"name\": \"ngrok\", \"status\": \"held\", \"held\": \"2026-12-01T06:00:00Z\", \"steps\": []}]}\n";
    for (name, unit) in [("running", Some("enabled active")), ("not installed", None)] {
        let r = root("respond-off");
        switch_on(&r);
        if let Some(u) = unit {
            r.write("/fake-units/heimdall-respond.path", format!("{u}\n"));
        }
        r.write(HOLDS, held);
        let o = r.run(&rust_bin(), &["respond", "off"], &Opts { setup: "umask 077".into(), ..Opts::default() });
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (
                0,
                "automatic holds: off (/etc/heimdall/remote-access-holds.json); what is held stays held until released (heimdalld respond release)\n",
                ""
            ),
            "{name}"
        );
        assert_eq!(r.read_str(SWITCH), "{\"auto_hold\": false}\n", "{name}");
        let (uid, gid) = root_ids(&r);
        assert_eq!(switch_meta(&r), (0o644, uid, gid), "{name}");
        assert_eq!(etc_heimdall(&r), ["remote-access-holds.json"], "{name}");
        assert_eq!(r.calls(), "", "{name}: the unit is not asked about, let alone stopped");
        if let Some(u) = unit {
            assert_eq!(unit_state(&r, "heimdall-respond.path"), u, "{name}");
        }
        assert_eq!(r.read_str(HOLDS), held, "{name}: what is held stays held");
        let l = r.run(&rust_bin(), &["respond", "list"], &Opts::user());
        assert!(l.stdout.starts_with("automatic holds: off ("), "{name}: {}", l.stdout);
    }
    // a system without the folder: made as the package makes it, whatever the umask
    let r = root("respond-off-nodir");
    std::fs::remove_dir(r.host("/etc/heimdall")).unwrap();
    let o = r.run(&rust_bin(), &["respond", "off"], &Opts { setup: "umask 077".into(), ..Opts::default() });
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(r.read_str(SWITCH), "{\"auto_hold\": false}\n");
    assert_eq!(std::fs::metadata(r.host("/etc/heimdall")).unwrap().mode() & 0o7777, 0o755);
}
