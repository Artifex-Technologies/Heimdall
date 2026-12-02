"""packaging/net/dispatcher.d/50-heimdall-wifi-guard, run as NetworkManager's dispatcher runs it, with a stand-in systemd-run
that only notes its arguments (nothing on this computer is touched): a connection's up and down go to heimdall-wifi-guard as
before, and NetworkManager saying the computer is online (connectivity-change to FULL) starts `heimdall-wifi-guard online`,
which switches NetworkManager's online check off on a Wi-Fi network other than home without the VPN's lockdown that was not
online at connect (HEI-26, HEI-93)."""
import os
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "net", "dispatcher.d", "50-heimdall-wifi-guard")


class DispatcherTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.log = os.path.join(self.d, "calls")
        fake = os.path.join(self.d, "systemd-run")
        with open(fake, "w") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$*" >> "$LOG"\n')
        os.chmod(fake, 0o755)

    def run_script(self, args, **env):
        e = {"PATH": self.d + ":/usr/bin:/bin", "LOG": self.log}
        e.update(env)
        r = subprocess.run(["sh", SCRIPT] + args, env=e, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""), args)
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            calls = f.read().splitlines()
        os.remove(self.log)
        return calls

    def test_online_starts_the_guard(self):
        calls = self.run_script(["", "connectivity-change"], CONNECTIVITY_STATE="FULL")
        self.assertEqual(len(calls), 1, calls)
        self.assertRegex(calls[0], r"^--quiet --no-block --collect --unit=heimdall-wifi-guard-online-[0-9]+ /usr/bin/heimdall-wifi-guard online$")

    def test_other_connectivity_changes_start_nothing(self):
        for state in ("PORTAL", "LIMITED", "NONE", "UNKNOWN", ""):
            self.assertEqual(self.run_script(["", "connectivity-change"], CONNECTIVITY_STATE=state), [], state)
        self.assertEqual(self.run_script(["", "connectivity-change"]), [])

    def test_up_and_down_as_before(self):
        uuid = "5c4fe0b2-1111-4222-8333-944455556666"
        for action in ("up", "down"):
            calls = self.run_script(["wlan0", action], CONNECTION_UUID=uuid, CONNECTIVITY_STATE="FULL")
            self.assertEqual(len(calls), 1, calls)
            self.assertTrue(calls[0].endswith("/usr/bin/heimdall-wifi-guard %s wlan0 %s" % (action, uuid)), calls)
        self.assertEqual(self.run_script(["wlan0", "dhcp4-change"], CONNECTION_UUID=uuid), [])
        self.assertEqual(self.run_script(["wlan0", "up"]), [], "no connection named")


if __name__ == "__main__":
    unittest.main()
