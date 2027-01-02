//! `heimdalld dns-names on|off|attach|detach|status` (HEI-47) in fake roots: stand-ins for `busctl` (NetworkManager's DNS
//! mode), `systemctl` (which runs the real `attach` and `detach` where systemd would run the socket's ExecStartPost and
//! ExecStopPost) and `nmcli`, each recording its calls. Nothing here reaches this computer's NetworkManager, dnsmasq,
//! systemd or DNS.

mod common;
use common::*;
use heimdall::cli::dnsnames::{dropin_text, DNSMASQ_CONF, DROPIN, FILTERS};

const NM_CGROUP: &str = "/sys/fs/cgroup/system.slice/NetworkManager.service";
const DNSMASQ_LINES: &str = "log-queries\nlog-facility=/run/heimdall-dns-names/queries\n";

/// A computer whose NetworkManager runs `mode` as its DNS; systemd's stand-in starts and stops the socket as systemd would
/// (attach and detach) and fails a start when told to.
fn computer(tag: &str, mode: &str) -> Root {
    let r = Root::new(tag);
    r.tool("busctl", &format!("echo 's \"{mode}\"'\n"));
    r.tool("nmcli", "exit 0\n");
    r.tool(
        "systemctl",
        "case \"$*\" in\n\
         'start heimdall-dns-names.socket') [ -e /etc/fail-socket ] && exit 1; /usr/bin/heimdalld dns-names attach || exit 1; touch /run/socket-active ;;\n\
         'stop heimdall-dns-names.socket') rm -f /run/socket-active; /usr/bin/heimdalld dns-names detach ;;\n\
         'is-active heimdall-dns-names.socket') [ -e /run/socket-active ] && { echo active; exit 0; }; echo inactive; exit 3 ;;\n\
         'show -p ControlGroup --value NetworkManager.service') echo /system.slice/NetworkManager.service ;;\n\
         esac\nexit 0\n",
    );
    r
}

fn names(r: &Root, args: &[&str]) -> Out {
    r.run(&rust_bin(), &["dns-names"].iter().chain(args).copied().collect::<Vec<_>>(), &Opts::default())
}

fn calls(r: &Root) -> Vec<String> {
    r.calls().lines().map(str::to_string).collect()
}

fn mode_of(r: &Root, p: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(r.host(p)).unwrap().permissions().mode() & 0o7777
}

const MODE_CALL: &str = "busctl get-property org.freedesktop.NetworkManager /org/freedesktop/NetworkManager/DnsManager \
                         org.freedesktop.NetworkManager.DnsManager Mode";

#[test]
fn on_starts_the_feed_and_off_takes_it_all_back() {
    let r = computer("dnsnames-on", "dnsmasq");
    let out = names(&r, &["on"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(r.read_str(DROPIN), dropin_text());
    assert_eq!(mode_of(&r, DROPIN), 0o644);
    let conf = r.read_str(DNSMASQ_CONF);
    assert!(conf.ends_with(DNSMASQ_LINES), "{conf}");
    assert_eq!(mode_of(&r, DNSMASQ_CONF), 0o644);
    // NetworkManager's filters are not in force on its control group yet: NetworkManager itself starts again
    assert_eq!(
        calls(&r),
        [
            MODE_CALL,
            "systemctl daemon-reload",
            "systemctl start heimdall-dns-names.socket",
            "systemctl try-restart heimdall.service",
            "systemctl show -p ControlGroup --value NetworkManager.service",
            "systemctl restart NetworkManager.service",
        ]
    );
    assert_eq!(out.stdout.lines().last(), Some(format!("names beside addresses: on ({DROPIN})").as_str()));
    // no half-written file is left where dnsmasq or systemd read
    let tree = r.tree(&["/etc/NetworkManager", "/etc/systemd"]);
    assert!(tree.keys().all(|k| !k.contains(".tmp")), "{tree:?}");
    assert_eq!(names(&r, &[]).stdout, "names beside addresses: on\n");
    // on again: nothing is restarted
    std::fs::remove_file(r.host("/.fake-calls")).unwrap();
    let out = names(&r, &["on"]);
    assert_eq!((out.code, out.stdout.as_str()), (0, "names beside addresses: on (it was)\n"));
    assert_eq!(calls(&r), ["systemctl is-active heimdall-dns-names.socket"]);

    std::fs::remove_file(r.host("/.fake-calls")).unwrap();
    let out = names(&r, &["off"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert!(r.read(DROPIN).is_none() && r.read(DNSMASQ_CONF).is_none());
    // dnsmasq starts again without its lines before the socket stops, and heimdalld lets the FIFO go
    assert_eq!(
        calls(&r),
        [
            "systemctl daemon-reload",
            "nmcli general reload dns-full",
            "systemctl stop heimdall-dns-names.socket",
            "systemctl try-restart heimdall.service",
        ]
    );
    assert_eq!(out.stdout, "names beside addresses: off\n");
    assert_eq!(names(&r, &["status"]).stdout, "names beside addresses: off\n");

    // off again: nothing is restarted
    std::fs::remove_file(r.host("/.fake-calls")).unwrap();
    let out = names(&r, &["off"]);
    assert_eq!((out.code, out.stdout.as_str()), (0, "names beside addresses: off (it was)\n"));
    assert_eq!(calls(&r), ["systemctl is-active heimdall-dns-names.socket"]);
}

/// With NetworkManager's control group already carrying the filters (switched on before since it started), only its DNS
/// cache starts again.
#[test]
fn with_the_filters_in_force_only_dnsmasq_starts_again() {
    let r = computer("dnsnames-filters", "dnsmasq");
    r.mkdir(NM_CGROUP, 0o755);
    // journald's format: the allowed patterns, 0xff, the denied ones, each ended by a zero but the last
    let mut v = vec![0xffu8];
    v.extend(FILTERS.join("\0").as_bytes());
    if let Err(e) =
        rustix::fs::setxattr(r.host(NM_CGROUP).as_path(), "user.journald_log_filter_patterns", &v, rustix::fs::XattrFlags::empty())
    {
        eprintln!("with_the_filters_in_force_only_dnsmasq_starts_again: skipped, no user attributes on this file system ({e})");
        return;
    }
    let out = names(&r, &["on"]);
    assert_eq!(out.code, 0, "{out:?}");
    let c = calls(&r);
    assert_eq!(c.last().map(String::as_str), Some("nmcli general reload dns-full"), "{c:?}");
    assert!(!c.iter().any(|l| l == "systemctl restart NetworkManager.service"), "{c:?}");
}

#[test]
fn on_changes_nothing_without_dnsmasq_or_root() {
    for (tag, mode, busctl_fails) in [("dnsnames-resolved", "systemd-resolved", false), ("dnsnames-nonm", "dnsmasq", true)] {
        let r = computer(tag, mode);
        if busctl_fails {
            r.tool("busctl", "echo 'Failed to get property Mode: The name is not activatable' >&2\nexit 1\n");
        }
        let out = names(&r, &["on"]);
        assert_eq!(out.code, 1, "{tag}: {out:?}");
        assert!(out.stderr.contains("Nothing was changed"), "{tag}: {}", out.stderr);
        assert!(r.read(DROPIN).is_none() && r.read(DNSMASQ_CONF).is_none(), "{tag}");
        assert_eq!(calls(&r), [MODE_CALL], "{tag}");
    }
    let r = computer("dnsnames-user", "dnsmasq");
    for w in ["on", "off", "attach", "detach"] {
        let out = r.run(&rust_bin(), &["dns-names", w], &Opts::user());
        assert_eq!(out.code, 1, "{w}: {out:?}");
    }
    assert!(r.calls().is_empty(), "{}", r.calls());
    assert_eq!(r.run(&rust_bin(), &["dns-names"], &Opts::user()).stdout, "names beside addresses: off\n");
    assert_eq!(names(&r, &["sideways"]).code, 2);
}

/// The socket failing to start (its ExecStartPost, or the FIFO) leaves nothing switched on.
#[test]
fn a_socket_that_does_not_start_leaves_it_off() {
    let r = computer("dnsnames-nosocket", "dnsmasq");
    r.write("/etc/fail-socket", "");
    let out = names(&r, &["on"]);
    assert_eq!(out.code, 1, "{out:?}");
    assert!(r.read(DROPIN).is_none() && r.read(DNSMASQ_CONF).is_none());
    assert_eq!(calls(&r), [MODE_CALL, "systemctl daemon-reload", "systemctl start heimdall-dns-names.socket", "systemctl daemon-reload"]);
}

/// dnsmasq's lines go in only while switched on: a socket started by hand without the switch fails instead.
#[test]
fn attach_needs_the_switch() {
    let r = computer("dnsnames-attach", "dnsmasq");
    let out = names(&r, &["attach"]);
    assert_eq!(out.code, 1, "{out:?}");
    assert!(r.read(DNSMASQ_CONF).is_none());
    assert_eq!(names(&r, &["detach"]).code, 0, "nothing to take out is no failure");
    r.write(DROPIN, dropin_text());
    assert_eq!(names(&r, &["attach"]).code, 0);
    assert!(r.read_str(DNSMASQ_CONF).ends_with(DNSMASQ_LINES));
    assert_eq!(names(&r, &["detach"]).code, 0);
    assert!(r.read(DNSMASQ_CONF).is_none());
}
