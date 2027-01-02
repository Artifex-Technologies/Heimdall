"""packaging/install.sh into a temporary folder (nothing on this computer is touched), the layout after the switch
(docs/RUST_SWITCH.md, stage 2): /usr/bin/heimdalld is the Rust binary and the only one, no Go heimdalld and no Python Wi-Fi
helpers are installed, and the Wi-Fi helpers are links to heimdalld, started under their own names (the guard's and the
notifier's Python programs are gone since HEI-72; heimdall-wifi-check's stays in packaging/arch as its port's reference, never
installed). Without a Rust build the package is not made at all."""
import glob
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
HELPERS = ("heimdall-wifi-check", "heimdall-wifi-guard", "heimdall-wifi-notify")
# what the fake Rust binary prints for the shell programs' build check in install.sh
USAGE = "heimdall-dns-blocklist: block known bad domains"


def install(with_rust, part=None):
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
    if part == "private-mic":
        # its builds as empty stand-ins: only where they go is looked at
        for f in ("heimdall-scrub", "heimdall-private-mic", "libheimdall_scrub_ladspa.so", "heimdall-fileguard",
                  "heimdall-strip"):
            open(os.path.join(src, "rust", "target", "release", f), "w").close()
        os.makedirs(os.path.join(src, "rust", "scrub"))
        shutil.copy(os.path.join(REPO, "rust", "scrub", "NOTICE"), os.path.join(src, "rust", "scrub"))
    dest = tempfile.mkdtemp()
    r = subprocess.run(["sh", os.path.join(src, "packaging", "install.sh"), dest, *([part] if part else [])], cwd=src,
                       capture_output=True, text=True)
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
            ("usr/lib/systemd/user/heimdall-wifi-notify.service", "ExecStart=/usr/bin/heimdall-wifi-notify --retry 300"),
            ("usr/lib/systemd/system/heimdall-wifi-aps.service", "ExecStart=/usr/bin/heimdall-wifi-aps watch"),
            ("usr/lib/systemd/user/heimdall-wifi-aps-ask.service", "ExecStart=/usr/bin/heimdall-wifi-aps ask"),
            ("usr/lib/systemd/system/heimdall-net-gate-boot.service", "ExecStart=/usr/bin/heimdall-net-gate boot"),
            ("usr/lib/systemd/system/heimdall-net-gate.service", "ExecStart=/usr/bin/heimdall-net-gate sync"),
            ("usr/lib/systemd/system/heimdall-wifi-quiet.service", "ExecStart=/usr/bin/heimdall-wifi-guard boot"),
        ]:
            with open(os.path.join(d, f)) as fh:
                self.assertIn(want, fh.read(), f)

    def test_a_daemon_that_stands_still_is_ended_and_started_again(self):
        """HEI-130: systemd waits for the word of heimdalld's loop, long enough for a small computer that is busy (the longest
        silence measured: 35 s with a twentieth of a core), and writes none of its memory to a disk."""
        for unit in ("heimdall.service", "heimdall-shadow.service"):
            with open(os.path.join(REPO, "packaging/arch", unit)) as fh:
                text = fh.read()
            self.assertGreaterEqual(int(re.search(r"(?m)^WatchdogSec=(\d+)min$", text).group(1)), 10, unit)
            for line in ("WatchdogSignal=SIGKILL", "LimitCORE=0", "Restart=on-failure"):
                self.assertRegex(text, r"(?m)^" + line + "$", unit)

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
        # the downloads scan's "Examine in Limbo": `pkexec /usr/bin/heimdalld examine FILE` only, with a password each time
        self.assertEqual(found["org.heimdall.examine"],
                         ("org.heimdall.examine.policy", "/usr/bin/heimdalld", "examine", "auth_admin", "no"))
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
        for line in ("ExecStart=/usr/bin/heimdalld pkgscan run", "Nice=19", "IOSchedulingClass=idle", "Type=exec", "RuntimeMaxSec=1d",
                     "StateDirectory=heimdall-pkgscan", "StateDirectoryMode=0755", "ProtectSystem=strict"):
            self.assertRegex(svc, r"(?m)^" + line + "$")
        self.assertNotRegex(svc, r"(?m)^TimeoutStartSec=")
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

    def test_no_number_of_requests_stops_the_request_queue(self):
        """HEI-113: any account may ask, as often as it likes. With systemd's own start limit the sixth in ten seconds failed both
        units, and the queue stood still; without any limit a request root cannot remove started the service about 30 times a second.
        So no start limit, and a pause after every run, a failed one too, which also keeps the path unit's own limit (200
        starts in 2 seconds) out of reach. And no start job stays open while a run waits, or systemd would say "starting"."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        units = os.path.join(d, "usr/lib/systemd/system")
        with open(os.path.join(units, "heimdall-requests.service")) as fh:
            svc = fh.read()
        self.assertRegex(svc, r"(?ms)^\[Unit\].*^StartLimitIntervalSec=0$.*^\[Service\]")
        self.assertRegex(svc, r"(?ms)^\[Service\].*^ExecStopPost=/usr/bin/sleep [1-9]\d*$")
        for line in ("Type=exec", "ExecStart=/usr/bin/heimdalld immunity run-requests"):
            self.assertRegex(svc, r"(?m)^" + line + "$")
        with open(os.path.join(units, "heimdall-requests.path")) as fh:
            path = fh.read()
        # the folder is heimdalld's own, inside its state folder: one systemd made would be root's, and heimdalld could not write there
        with open(os.path.join(REPO, "rust/heimdall/src/immunity.rs")) as fh:
            folder = re.search(r'pub const REQUEST_DIR: &str = "(.+)";', fh.read()).group(1)
        self.assertRegex(folder, r"^/var/lib/heimdall/[^/]+$")
        self.assertRegex(path, r"(?m)^DirectoryNotEmpty=" + folder + "$")
        self.assertNotRegex(path, r"(?m)^MakeDirectory=")
        with open(os.path.join(units, "heimdall.service")) as fh:
            self.assertEqual(re.findall(r"(?m)^(?:StateDirectory|ReadWritePaths)=(.*)$", fh.read()), ["heimdall", "/var/lib/heimdall"])
        # a second line would win over the first, and the path unit may not have a limit of its own either
        for text, limits in ((svc, ["StartLimitIntervalSec"]), (path, [])):
            self.assertEqual(re.findall(r"(?m)^\s*((?:Start|Trigger)Limit\w*)\s*=", text), limits)
        # the longest run (140 minutes, most of them analyses) and its wait for a request it cannot remove end before systemd stops it
        with open(os.path.join(REPO, "rust/heimdall/src/cli/immunity.rs")) as fh:
            wait = re.search(r"const STUCK_WAIT: std::time::Duration = std::time::Duration::from_secs\((\d+) \* 60\);", fh.read())
        limit = re.search(r"(?m)^RuntimeMaxSec=(\d+)h$", svc)
        self.assertLess(140 + int(wait.group(1)), int(limit.group(1)) * 60)

    def test_no_number_of_requests_switches_a_watch_off(self):
        """HEI-144: at systemd's own start limit (5 in 10 seconds) a service fails, its path unit fails with it, and what it watches for
        is not carried out until the computer restarts. So the service of every path unit has none. And the path unit's own limit
        (200 in 2 seconds) is off where it watches for a change. Where it watches a state, which starts the service again as long as
        it lasts, the service rests after each run or stays "active" after the first."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # a session's few verdicts and questions; and reading Sarina's folder, which runs once
        few = {"heimdall-wifi-notify", "heimdall-wifi-aps-ask"}
        once = {"heimdall-sarina-access"}
        seen = set()
        for folder in ("system", "user"):
            units = os.path.join(d, "usr/lib/systemd", folder)
            for name in sorted(n[:-5] for n in os.listdir(units) if n.endswith(".path")):
                with open(os.path.join(units, name + ".path")) as fh:
                    path = fh.read()
                named = re.search(r"(?m)^Unit=(.+)\.service$", path)
                with open(os.path.join(units, (named.group(1) if named else name) + ".service")) as fh:
                    svc = fh.read()
                seen.add(name)
                with self.subTest(name):
                    if name in once:
                        self.assertRegex(svc, r"(?m)^RemainAfterExit=yes$")
                        continue
                    self.assertRegex(svc, r"(?ms)^\[Unit\].*^StartLimitIntervalSec=0$.*^\[Service\]")
                    unlimited = re.search(r"(?m)^TriggerLimitIntervalSec=0$", path) is not None
                    rests = re.search(r"(?m)^ExecStopPost=/usr/bin/sleep [1-9]\d*$", svc) is not None
                    self.assertTrue(unlimited or rests or name in few)
                    # a oneshot that rests misses a change that comes during the rest; a state is looked at again
                    self.assertFalse(rests and "PathChanged=" in path)
        self.assertLessEqual({"heimdall-contain", "heimdall-respond", "heimdall-requests", "heimdall-pkgscan"} | few | once, seen)

    def test_the_folder_any_account_could_write_to_is_closed_and_removed(self):
        """HEI-113: at the update (the package manager's hook: --create) the old folder is closed, at the next start it goes, if it is
        empty. What others left in it is neither followed nor gone through, and a link in its place leads nowhere."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(d, "usr/lib/tmpfiles.d/heimdall-requests.conf")) as fh:
            conf = fh.read()
        lines = [l for l in conf.splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines, ["z /var/lib/heimdall-requests 0700 root root -", "r! /var/lib/heimdall-requests"])
        if not shutil.which("systemd-tmpfiles"):
            self.skipTest("no systemd-tmpfiles")
        with tempfile.TemporaryDirectory() as t:
            old, other = os.path.join(t, "var/lib/heimdall-requests"), os.path.join(t, "other")
            mine = os.path.join(t, "mine.conf")
            with open(mine, "w") as fh:
                fh.write(conf.replace(" root root ", " - - "))  # the test is not root
            os.makedirs(os.path.dirname(old))
            os.mkdir(other, 0o755)
            run = lambda *a: subprocess.run(["systemd-tmpfiles", "--root=" + t, *a, mine], capture_output=True, text=True)
            update, start = (lambda: run("--create")), (lambda: run("--create", "--remove", "--boot"))
            for left in ([], ["a-request.json"]):
                os.mkdir(old)
                os.chmod(old, 0o1733)
                for name in left:
                    open(os.path.join(old, name), "w").close()
                self.assertEqual(update().returncode, 0)
                self.assertEqual(stat.S_IMODE(os.stat(old).st_mode), 0o700)
                out = start()
                self.assertEqual(os.path.exists(old), bool(left), out.stderr)
            self.assertIn("Directory not empty", out.stderr)
            self.assertEqual(os.listdir(old), ["a-request.json"])
            shutil.rmtree(old)
            os.symlink("../../other", old)
            update()
            self.assertEqual(stat.S_IMODE(os.stat(other).st_mode), 0o755)
            start()
            self.assertFalse(os.path.lexists(old))
            self.assertTrue(os.path.isdir(other))
            self.assertEqual((update().returncode, start().returncode), (0, 0))  # and nothing once it is gone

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
        # the boot unit runs before NetworkManager reads its state file, and once more at power-off, when it has stopped, to mark
        # the next start (HEI-134); in between nobody starts or stops it by hand, which would mark a computer that is running
        with open(os.path.join(d, "usr/lib/systemd/system/heimdall-net-gate-boot.service")) as fh:
            boot = fh.read()
        self.assertRegex(boot, r"(?m)^Before=NetworkManager\.service\b")
        # ... and after a firewall that empties the tables: the rules for a system disk on the network are one (HEI-146)
        self.assertRegex(boot, r"(?m)^After=.*\bnftables\.service\b.*\bufw\.service\b")
        for line in ("RemainAfterExit=yes", "ExecStop=/usr/bin/heimdall-net-gate shutdown", "Conflicts=shutdown.target",
                     "RefuseManualStart=yes", "RefuseManualStop=yes",
                     # (what it could not do is done by the other run, also where no login screen starts that one: HEI-135)
                     "OnFailure=heimdall-net-gate.service"):
            self.assertIn("\n" + line + "\n", boot)
        # a burst of sign-in writes must never stop the watch: no start limit on the job, no trigger limit on the watch
        # (found in a virtual machine: five session writes in a second failed both units until the next restart)
        units = os.path.join(d, "usr/lib/systemd/system")
        with open(os.path.join(units, "heimdall-net-gate.service")) as fh:
            self.assertRegex(fh.read(), r"(?ms)^\[Unit\].*^StartLimitIntervalSec=0$.*^\[Service\]")
        with open(os.path.join(units, "heimdall-net-gate.path")) as fh:
            self.assertRegex(fh.read(), r"(?ms)^\[Path\].*^TriggerLimitIntervalSec=0$")
        # no default file from this package: the operating system's recipe adds one where the answer is no
        self.assertFalse(os.path.lexists(os.path.join(d, "usr/share/heimdall/net-before-signin")))


# heimdall-enable-defaults' `systemctl --global enable UNIT`, in the script and in its Rust port (the one installed)
GLOBAL_ENABLE = [("packaging/net/heimdall-enable-defaults", r"systemctl --global enable (\S+)"),
                 ("rust/heimdall/src/cli/shtools/enable_defaults.rs", r'"--global", "enable", "([^"]+)"')]


def user_units():
    """The user units heimdall-git and heimdall-private-mic-git install (name: text), and the names of those on for every
    account: a link the package makes in a target's wants, heimdall-enable-defaults' global enable, or an [Install] section,
    which lets an operating system enable it for every account."""
    units, on = {}, set()
    for part in (None, "private-mic"):
        d, r = install(True, part)
        assert r.returncode == 0, r.stderr
        top = os.path.join(d, "usr/lib/systemd/user")
        for root, _, files in os.walk(top):
            for f in files:
                if root == top:
                    with open(os.path.join(root, f)) as fh:
                        units[f] = fh.read()
                elif root.endswith(".wants"):
                    on.add(f)
    for f, pattern in GLOBAL_ENABLE:
        with open(os.path.join(REPO, f)) as fh:
            named = re.findall(pattern, fh.read())
        assert named, f
        on.update(named)
    on.update(u for u, text in units.items() if re.search(r"(?m)^\[Install\]$", text))
    return units, sorted(on)


def settings(unit, wanted, prefix=""):
    """The lines of a unit's section (`[Unit]`) that begin with `prefix`, comments left out."""
    section, out = "", []
    for line in unit.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == wanted and line and not line.startswith("#") and line.startswith(prefix):
            out.append(line)
    return out


def conditions(unit):
    """The condition lines of a unit's [Unit] section."""
    return settings(unit, "[Unit]", "Condition")


def holds_as(uid, conds):
    """systemd's own answer to `conds` as `uid` (a user namespace maps this account to it), or None where that cannot be
    asked here (no unshare or systemd-analyze, or no user namespaces)."""
    try:
        o = subprocess.run(["unshare", "--map-user=%d" % uid, "--map-group=%d" % uid, "systemd-analyze", "condition",
                            *conds], capture_output=True, text=True)
    except OSError:
        return None
    said = o.stdout + o.stderr
    if "Conditions succeeded." in said:
        return True
    if "Conditions failed." in said:
        return False
    return None


class UserUnits(unittest.TestCase):
    """HEI-108: the user units on for every account start only in people's accounts. The login screen's greeter (greetd's
    `greeter`, a system account whose home is /) has a user manager of its own, so heimdall-wifi-notify.path watched there
    too, and after each Wi-Fi check the notifier there failed to make /.local/state/heimdall. The guard is on what is
    switched on, not on the services the path units start: in a system account those are never started, and started by
    hand they run anywhere. The Wi-Fi notifier's service has the guard too, because its path unit also starts it once by
    itself (Wants=, which systemd follows even where the path unit's own condition fails)."""

    GUARDED = ["heimdall-fileguard.service", "heimdall-wifi-aps-ask.path", "heimdall-wifi-notify.path"]

    def test_every_unit_on_for_every_account_starts_only_for_people(self):
        units, on = user_units()
        self.assertEqual(on, self.GUARDED)
        for u in self.GUARDED:
            self.assertEqual(conditions(units[u]), ["ConditionUser=!@system"], u)
            if u.endswith(".path"):
                service = u[:-len(".path")] + ".service"
                started = "Wants=" + service in settings(units[u], "[Unit]")
                self.assertEqual(conditions(units[service]), ["ConditionUser=!@system"] if started else [], u)

    def test_the_wifi_notifier_belongs_to_the_graphical_session(self):
        """HEI-110: a text-only login has nothing that shows a notification, so nothing watches there; the notifier runs
        once when a graphical session starts, for the verdict that came before the sign-in, and ends with the session."""
        units, _ = user_units()
        path, service = units["heimdall-wifi-notify.path"], units["heimdall-wifi-notify.service"]
        self.assertEqual(settings(path, "[Install]"), ["WantedBy=graphical-session.target"])
        self.assertEqual(settings(service, "[Install]"), [], "one switch for both: the path unit")
        for unit in (path, service):
            self.assertIn("PartOf=graphical-session.target", settings(unit, "[Unit]"))
        self.assertIn("Wants=heimdall-wifi-notify.service", settings(path, "[Unit]"))
        # at a start limit the path unit would fail too, and nothing more would be shown in this session
        self.assertIn("StartLimitIntervalSec=0", settings(service, "[Unit]"))
        self.assertIn("After=graphical-session.target", settings(service, "[Unit]"))
        # systemd's own Restart= needs a start limit, and one that is reached switches off the path unit too
        self.assertEqual(settings(service, "[Service]", "Restart"), [])
        # a path unit is ordered before paths.target, which the session's target comes after: this would be a cycle
        self.assertEqual(settings(path, "[Unit]", "After="), [])

    def test_the_question_belongs_to_the_graphical_session(self):
        """HEI-126: nothing shows the "Join it" question in a text-only login; it is on by a link in the package."""
        units, _ = user_units()
        self.assertEqual(settings(units["heimdall-wifi-aps-ask.path"], "[Install]"), ["WantedBy=graphical-session.target"])
        for unit in ("heimdall-wifi-aps-ask.path", "heimdall-wifi-aps-ask.service"):
            self.assertIn("PartOf=graphical-session.target", settings(units[unit], "[Unit]"))
            # ordered before paths.target, which the session's target comes after: this would be a cycle
            self.assertEqual(settings(units[unit], "[Unit]", "After="), [])
        d, _ = install(True)
        top = os.path.join(d, "usr/lib/systemd/user")
        links = [os.path.relpath(p, top) for p in glob.glob(os.path.join(top, "*.wants/heimdall-wifi-aps-ask.path"))]
        self.assertEqual(links, ["graphical-session.target.wants/heimdall-wifi-aps-ask.path"])

    def test_an_upgrade_moves_the_notifier_to_the_graphical_session(self):
        """HEI-110: the path unit was on for every login (default.target), by a link heimdall-enable-defaults made; it never
        runs again on an upgrade. The hook moves the link, and switches nothing on that was off. A package that is removed
        leaves the link, so the hook runs on an install too, before heimdall-enable-defaults switches the unit on."""
        d, r = install(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(d, "usr/share/libalpm/hooks/20-heimdall-wifi-notify.hook")) as fh:
            hook = fh.read()
        self.assertEqual(settings(hook, "[Trigger]"), ["Operation = Install", "Operation = Upgrade", "Type = Path",
                                                       "Target = usr/lib/systemd/user/heimdall-wifi-notify.path"])
        # pacman runs the hooks in the order of their names
        self.assertEqual(sorted(h for h in os.listdir(os.path.join(d, "usr/share/libalpm/hooks"))
                                if h in ("20-heimdall-wifi-notify.hook", "heimdall-install.hook"))[0],
                         "20-heimdall-wifi-notify.hook")
        run = settings(hook, "[Action]", "Exec = ")[0][len("Exec = "):]
        self.assertIn("When = PostTransaction", settings(hook, "[Action]"))
        if not shutil.which("systemctl"):
            self.skipTest("no systemctl here")
        # the hook's own command on the installed tree instead of this computer
        run = run.replace("/etc/systemd", d + "/etc/systemd").replace("systemctl ", "systemctl --root=%s " % d)
        links = os.path.join(d, "etc/systemd/user")
        unit = "heimdall-wifi-notify.path"
        old, new = os.path.join(links, "default.target.wants", unit), os.path.join(links, "graphical-session.target.wants", unit)

        def upgrade():
            r = subprocess.run(shlex.split(run), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return os.path.lexists(old), os.path.lexists(new)
        self.assertEqual(upgrade(), (False, False), "switched off: it stays off")
        os.makedirs(os.path.dirname(old))
        os.symlink("/usr/lib/systemd/user/" + unit, old)
        self.assertEqual(upgrade(), (False, True), "on in every login: now in the graphical session")
        self.assertEqual(upgrade(), (False, True), "the next upgrade changes nothing")
        # the old package removed, the new one installed: its link is still there, and what the install step switches on
        os.remove(new)
        os.makedirs(os.path.dirname(old), exist_ok=True)
        os.symlink("/usr/lib/systemd/user/" + unit, old)
        self.assertEqual(upgrade(), (False, True))
        r = subprocess.run(["systemctl", "--root=" + d, "--global", "enable", unit], capture_output=True, text=True)
        self.assertEqual((r.returncode, os.path.lexists(old), os.path.lexists(new)), (0, False, True), r.stderr)

    def test_systemd_skips_them_for_a_system_account_and_starts_them_for_a_person(self):
        units, _ = user_units()
        for u in self.GUARDED:
            conds = conditions(units[u])
            # with none, systemd-analyze only says "Too few arguments", which would read as not askable here
            self.assertTrue(conds, u)
            # 955: greetd's greeter in a Labyrinth OS virtual machine; 1000 and 60000: the first account and one near the
            # top of the range
            said = [holds_as(uid, conds) for uid in (955, 1000, 60000)]
            if None in said:
                self.skipTest("systemd-analyze in a user namespace is not available here")
            self.assertEqual(said, [False, True, True], u)


if __name__ == "__main__":
    unittest.main()
