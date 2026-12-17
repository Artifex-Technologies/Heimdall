"""packaging/install.sh into a temporary folder (nothing on this computer is touched), the layout after the switch
(docs/RUST_SWITCH.md, stage 2): /usr/bin/heimdalld is the Rust binary and the only one, no Go heimdalld and no Python Wi-Fi
helpers are installed, and the Wi-Fi helpers are links to heimdalld, started under their own names (the guard's and the
notifier's Python programs are gone since HEI-72; heimdall-wifi-check's stays in packaging/arch as its port's reference, never
installed). Without a Rust build the package is not made at all."""
import os
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
HELPERS = ("heimdall-wifi-check", "heimdall-wifi-guard", "heimdall-wifi-notify")
# what the fake Rust binary prints for the shell programs' build check in install.sh
USAGE = "heimdall-dns-blocklist: block known bad domains"


def install(with_rust):
    src = tempfile.mkdtemp()
    for d in ("packaging", "docs"):
        shutil.copytree(os.path.join(REPO, d), os.path.join(src, d), ignore=shutil.ignore_patterns("__pycache__"))
    for f in ("LICENSE", "README.md", "NOTICE-ATTACK"):
        shutil.copy(os.path.join(REPO, f), src)
    if with_rust:
        rs = os.path.join(src, "rust", "target", "release", "heimdalld-rs")
        os.makedirs(os.path.dirname(rs))
        with open(rs, "w") as f:
            f.write('#!/bin/sh\nn=$(basename "$0")\n'
                    '[ "$n" = heimdall-dns-blocklist ] && [ $# -eq 0 ] && { echo "%s"; exit 2; }\n'
                    'echo "rust $n"\n' % USAGE)
        os.chmod(rs, 0o755)
    dest = tempfile.mkdtemp()
    r = subprocess.run(["sh", os.path.join(src, "packaging", "install.sh"), dest], cwd=src, capture_output=True, text=True)
    return dest, r


class Layout(unittest.TestCase):
    def test_heimdalld_is_rust_and_nothing_else_is_installed_for_it(self):
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = subprocess.run([os.path.join(d, "usr/bin/heimdalld")], capture_output=True, text=True).stdout
        self.assertEqual(out, "rust heimdalld\n")
        # no Go heimdalld, no Python Wi-Fi helpers (stage 2), and one Rust binary, not a second copy for the helpers
        for gone in ("usr/lib/heimdall/heimdalld-go", "usr/lib/heimdall/python", "usr/lib/heimdall/heimdalld-rs"):
            self.assertFalse(os.path.lexists(os.path.join(d, gone)), gone)
        # nothing installed is a Python program
        for root, _, files in os.walk(d):
            for f in files:
                p = os.path.join(root, f)
                if os.path.isfile(p) and not os.path.islink(p):
                    with open(p, "rb") as fh:
                        self.assertNotIn(b"python", fh.readline(), p)

    def test_the_helpers_are_links_to_heimdalld(self):
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        for name in HELPERS:
            link = os.path.join(d, "usr/bin", name)
            self.assertTrue(os.path.islink(link), name)
            self.assertEqual(os.readlink(link), "heimdalld")
            # started through the link, the program sees the helper's name (what picks the helper)
            out = subprocess.run([link], capture_output=True, text=True).stdout
            self.assertEqual(out, "rust %s\n" % name)

    def test_without_the_rust_build_no_package(self):
        _, r = install(False)
        self.assertNotEqual(r.returncode, 0)

    def test_the_units_and_dispatcher_scripts_call_the_same_paths(self):
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        for f, want in [
            ("usr/lib/systemd/system/heimdall.service", "ExecStart=/usr/bin/heimdalld run"),
            ("usr/lib/systemd/system/heimdall-wifi-check@.service", "ExecStart=/usr/bin/heimdall-wifi-check --uuid %i"),
            ("usr/lib/NetworkManager/dispatcher.d/50-heimdall-wifi-guard", "/usr/bin/heimdall-wifi-guard"),
            ("usr/lib/NetworkManager/dispatcher.d/pre-up.d/50-heimdall-wifi-guard", "/usr/bin/heimdall-wifi-guard pre-up"),
            ("usr/lib/systemd/user/heimdall-wifi-notify.service", "ExecStart=/usr/bin/heimdall-wifi-notify"),
            ("usr/lib/systemd/system/heimdall-wifi-aps.service", "ExecStart=/usr/bin/heimdall-wifi-aps watch"),
            ("usr/lib/systemd/user/heimdall-wifi-aps-ask.service", "ExecStart=/usr/bin/heimdall-wifi-aps ask"),
            ("usr/lib/systemd/system/heimdall-net-gate-boot.service", "ExecStart=/usr/bin/heimdall-net-gate boot"),
            ("usr/lib/systemd/system/heimdall-net-gate.service", "ExecStart=/usr/bin/heimdall-net-gate sync"),
            ("usr/lib/systemd/system/heimdall-wifi-quiet.service", "ExecStart=/usr/bin/heimdall-wifi-guard boot"),
        ]:
            with open(os.path.join(d, f)) as fh:
                self.assertIn(want, fh.read(), f)

    def test_the_polkit_actions_name_installed_programs(self):
        """pkexec picks an action by its program (and, where the action says, the first argument): each must name what is
        installed, or the password box falls back to polkit's generic action for pkexec, which names only the program."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        actions = os.path.join(d, "usr/share/polkit-1/actions")
        found = {}
        for f in sorted(os.listdir(actions)):
            for a in ET.parse(os.path.join(actions, f)).getroot().iter("action"):
                notes = {n.get("key"): n.text for n in a.iter("annotate")}
                path = notes["org.freedesktop.policykit.exec.path"]
                self.assertTrue(os.path.lexists(os.path.join(d, path.lstrip("/"))), path)
                found[a.get("id")] = (f, path, notes.get("org.freedesktop.policykit.exec.argv1"),
                                      a.find("defaults/allow_active").text, a.find("defaults/allow_any").text)
        # Settings' switch and Release: `pkexec /usr/bin/heimdalld respond ...` only (Settings looks for this file)
        self.assertEqual(found["org.heimdall.respond"],
                         ("org.heimdall.respond.policy", "/usr/bin/heimdalld", "respond", "auth_admin_keep", "no"))
        # Settings' names beside addresses: `pkexec /usr/bin/heimdalld dns-names on|off` only
        self.assertEqual(found["org.heimdall.dns-names"],
                         ("org.heimdall.dns-names.policy", "/usr/bin/heimdalld", "dns-names", "auth_admin_keep", "no"))
        # no action covers every heimdalld command: one for heimdalld always names its first argument
        for action, (_, path, argv1, _, _) in found.items():
            if path == "/usr/bin/heimdalld":
                self.assertIsNotNone(argv1, action)

    def test_names_beside_addresses_start_only_when_switched_on(self):
        """HEI-47: nothing of the feed runs with the package alone (no wants link, no [Install]: only the switch's drop-in
        starts the socket); the socket holds the FIFO for heimdalld, writes dnsmasq's lines only while it holds it, and
        the switch goes off before Heimdall is removed."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(d, "usr/lib/systemd/system/heimdall-dns-names.socket")) as fh:
            unit = fh.read()
        for line in ("ListenFIFO=/run/heimdall-dns-names/queries", "FileDescriptorName=dns-names", "SocketMode=0600",
                     "DirectoryMode=0700", "PipeSize=1M", "RemoveOnStop=yes", "Service=heimdall.service",
                     "ExecStartPost=/usr/bin/heimdalld dns-names attach", "ExecStopPost=/usr/bin/heimdalld dns-names detach"):
            self.assertRegex(unit, r"(?m)^" + line.replace(".", r"\.") + "$")
        self.assertNotIn("[Install]", unit)
        for root, _, files in os.walk(d):
            if root.endswith(".wants"):
                for f in files:
                    self.assertNotIn("dns-names", f, os.path.join(root, f))
        self.assertFalse(os.path.lexists(os.path.join(d, "etc/NetworkManager/dnsmasq.d/heimdall-dns-names.conf")))
        self.assertFalse(os.path.lexists(os.path.join(d, "etc/systemd/system/NetworkManager.service.d")))
        with open(os.path.join(d, "usr/share/libalpm/hooks/heimdall-dns-names-off.hook")) as fh:
            hook = fh.read()
        for line in ("Operation = Remove", "Type = Path", "Target = usr/bin/heimdalld", "When = PreTransaction",
                     "Exec = /usr/bin/heimdalld dns-names off"):
            self.assertRegex(hook, r"(?m)^" + line.replace(".", r"\.") + "$")

    def test_the_quiet_table_is_on_with_the_package_before_any_network(self):
        """HEI-17: the quiet table from power-on. On with the package, as the guard's dispatcher scripts are, so an upgrade
        gets it too (the first-install hook runs once); before NetworkManager brings a network up, and after a firewall that
        loads a whole ruleset at boot, which would take the table away again."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        wants = os.path.join(d, "usr/lib/systemd/system/multi-user.target.wants/heimdall-wifi-quiet.service")
        self.assertEqual(os.readlink(wants), "../heimdall-wifi-quiet.service")
        self.assertTrue(os.path.isfile(wants))
        with open(os.path.join(d, "usr/lib/systemd/system/heimdall-wifi-quiet.service")) as fh:
            unit = fh.read()
        self.assertRegex(unit, r"(?m)^Before=NetworkManager\.service network-pre\.target\b")
        self.assertRegex(unit, r"(?m)^After=.*\bnftables\.service\b.*\bufw\.service\b")
        self.assertRegex(unit, r"(?m)^DefaultDependencies=no$")
        self.assertRegex(unit, r"(?m)^Type=oneshot$")
        # nothing in it may keep nft from the real network's tables
        self.assertNotRegex(unit, r"(?m)^PrivateNetwork=")
        self.assertRegex(unit, r"(?m)^CapabilityBoundingSet=CAP_NET_ADMIN$")

    def test_the_package_scan_queues_in_the_transaction_and_scans_after_it(self):
        """HEI-34: the hook only queues (pacman never waits for ClamAV), the root unit scans at idle priority, the path unit
        watches the folder the hook writes, and a burst of transactions never stops either unit."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(d, "usr/share/libalpm/hooks/heimdall-pkgscan.hook")) as fh:
            hook = fh.read()
        for line in ("Operation = Install", "Operation = Upgrade", "Type = Package", "Target = *", "When = PostTransaction",
                     "Exec = /usr/bin/heimdalld pkgscan queue", "NeedsTargets"):
            self.assertRegex(hook, r"(?m)^" + line.replace("*", r"\*") + "$")
        self.assertNotIn("AbortOnFail", hook)
        units = os.path.join(d, "usr/lib/systemd/system")
        with open(os.path.join(units, "heimdall-pkgscan.service")) as fh:
            svc = fh.read()
        for line in ("ExecStart=/usr/bin/heimdalld pkgscan run", "Nice=19", "IOSchedulingClass=idle", "Type=oneshot",
                     "StateDirectory=heimdall-pkgscan", "StateDirectoryMode=0755", "ProtectSystem=strict"):
            self.assertRegex(svc, r"(?m)^" + line + "$")
        self.assertRegex(svc, r"(?ms)^\[Unit\].*^StartLimitIntervalSec=0$.*^\[Service\]")
        with open(os.path.join(units, "heimdall-pkgscan.path")) as fh:
            path = fh.read()
        self.assertRegex(path, r"(?m)^DirectoryNotEmpty=/var/lib/heimdall-pkgscan/queue$")
        self.assertRegex(path, r"(?ms)^\[Path\].*^TriggerLimitIntervalSec=0$")
        # the folder the Rust command writes is the one watched
        with open(os.path.join(REPO, "rust/heimdall/src/cli/pkgscan.rs")) as fh:
            self.assertIn('pub const DIR: &str = "/var/lib/heimdall-pkgscan";', fh.read())
        # switched on with the rest on a first install (heimdall-enable-defaults)
        with open(os.path.join(REPO, "packaging/net/heimdall-enable-defaults")) as fh:
            self.assertIn("heimdall-pkgscan.path", fh.read())
        # ClamAV's signatures arriving start the scan of what waited for them (HEI-107): with the queue's watch, on upgrades
        # too (a link in its wants, not the first-install hook), a change and never a state, and never making ClamAV's folder
        link = os.path.join(units, "heimdall-pkgscan.path.wants", "heimdall-pkgscan-db.path")
        self.assertEqual(os.readlink(link), "../heimdall-pkgscan-db.path")
        with open(link) as fh:
            db = fh.read()
        for line in ("PartOf=heimdall-pkgscan.path", "PathChanged=/var/lib/clamav", "Unit=heimdall-pkgscan.service",
                     "TriggerLimitIntervalSec=0"):
            self.assertRegex(db, r"(?m)^" + line + "$")
        self.assertNotRegex(db, r"(?m)^(MakeDirectory|PathExists|PathExistsGlob|DirectoryNotEmpty|Condition\w*)=")
        self.assertNotIn("[Install]", db)
        with open(os.path.join(REPO, "rust/heimdall/src/cli/pkgscan.rs")) as fh:
            self.assertIn('pub const SIGNATURES: &str = "/var/lib/clamav";', fh.read())

    def test_the_network_gate_is_on_with_the_package(self):
        """An upgrade must get the gate's units too (the first-install hook runs once), and the gate is heimdalld."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        link = os.path.join(d, "usr/bin/heimdall-net-gate")
        self.assertEqual(os.readlink(link), "heimdalld")
        self.assertEqual(subprocess.run([link], capture_output=True, text=True).stdout, "rust heimdall-net-gate\n")
        wants = os.path.join(d, "usr/lib/systemd/system/multi-user.target.wants")
        for unit in ("heimdall-net-gate-boot.service", "heimdall-net-gate.path"):
            self.assertEqual(os.readlink(os.path.join(wants, unit)), "../" + unit)
            self.assertTrue(os.path.isfile(os.path.join(wants, unit)), unit)
        # the boot unit runs before NetworkManager reads its state file
        with open(os.path.join(d, "usr/lib/systemd/system/heimdall-net-gate-boot.service")) as fh:
            self.assertRegex(fh.read(), r"(?m)^Before=NetworkManager\.service\b")
        # a burst of sign-in writes must never stop the watch: no start limit on the job, no trigger limit on the watch
        # (found in a virtual machine: five session writes in a second failed both units until the next restart)
        units = os.path.join(d, "usr/lib/systemd/system")
        with open(os.path.join(units, "heimdall-net-gate.service")) as fh:
            self.assertRegex(fh.read(), r"(?ms)^\[Unit\].*^StartLimitIntervalSec=0$.*^\[Service\]")
        with open(os.path.join(units, "heimdall-net-gate.path")) as fh:
            self.assertRegex(fh.read(), r"(?ms)^\[Path\].*^TriggerLimitIntervalSec=0$")
        # no default file from this package: the operating system's recipe adds one where the answer is no
        self.assertFalse(os.path.lexists(os.path.join(d, "usr/share/heimdall/net-before-signin")))


if __name__ == "__main__":
    unittest.main()
