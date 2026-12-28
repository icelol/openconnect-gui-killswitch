#!/usr/bin/env python3
"""Exercise administrator recovery with sandbox files and fake system commands.

The shipped script is copied and its fixed installed paths and system mutators
are replaced before execution. No sudo, launchd or live PF operation is possible.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform == "darwin", "requires macOS plutil")
class RecoveryScriptTest(unittest.TestCase):
    def run_recovery(self, state, boot, *, release_failure=False, clear_failure=False, office=(), service=False, break_command="", copies=0):
        sandbox = tempfile.TemporaryDirectory(prefix="ocgui-recovery-test-")
        self.addCleanup(sandbox.cleanup)
        base = pathlib.Path(sandbox.name)
        support = base / "support"
        runtime = base / "runtime"
        support.mkdir()
        runtime.mkdir()
        (runtime / "state.json").write_text(state)
        (support / "boot.json").write_text(boot)
        for name in office:
            (support / name).write_text("{}")
        # Set aside by earlier repairs, the first one longest ago.
        for number in range(copies):
            for folder, name in ((support, "boot.json"), (runtime, "state.json")):
                (folder / f"{name}.corrupt.{'zyxwvu'[number] * 6}").write_text(f"earlier {number}")
            time.sleep(0.02)
        calls = base / "calls.jsonl"
        stub = base / "fake-system"
        stub.write_text("#!/usr/bin/env python3\n" +
            "import json,os,sys\n" +
            f"with open({str(calls)!r},'a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')\n" +
            # What the service finds when it is started again.
            f"if 'bootstrap' in sys.argv: open({str(base / 'found')!r},'w').write(' '.join(sorted(os.listdir({str(support)!r}))))\n" +
            f"sys.exit(1 if ({release_failure!r} and '-X' in sys.argv) or " +
            f"({clear_failure!r} and '-f' in sys.argv) else 0)\n")
        stub.chmod(0o700)
        script = (ROOT / "scripts/recover-killswitch.sh").read_text()
        marker = 'if [ "$(id -u)" != 0 ]; then'
        self.assertEqual(script.count(marker), 1)
        script = script.replace(marker, "if false; then")
        script = script.replace("/Library/Application Support/OpenConnect-GUI-KillSwitch", str(support))
        script = script.replace("/var/run/openconnect-gui-killswitch", str(runtime))
        script = script.replace("/Library/LaunchDaemons/net.openconnect-vpn.killswitch.service.plist", str(base / "daemon"))
        script = script.replace("/Library/PrivilegedHelperTools/OpenConnect-KillSwitch/Runtime.app/Contents/MacOS/OpenConnect-GUI-KillSwitch", str(stub))
        if service:
            (base / "daemon").write_text("")
        for command in ("/bin/launchctl", "/usr/bin/killall", "/sbin/pfctl", "/usr/sbin/chown"):
            script = script.replace(command, str(stub))
        if break_command:
            self.assertIn(break_command, script)
            script = script.replace(break_command, "/usr/bin/false")
        copied = base / "recover.sh"
        copied.write_text(script)
        result = subprocess.run(["/bin/sh", str(copied)], capture_output=True, text=True, timeout=5)
        recorded = [json.loads(line) for line in calls.read_text().splitlines()]
        # Every firewall mutation has the exact owned anchor or a saved token.
        for args in recorded:
            self.assertNotIn("-d", args)
            self.assertNotIn("-F", args)
            if "-f" in args:
                self.assertEqual(args[:2], ["-a", "com.apple/000.openconnect-gui-killswitch"])
        return result, support, runtime, recorded

    def test_corrupt_files_do_not_prevent_off(self):
        result, support, runtime, calls = self.run_recovery('{"token":', '{"enabled":')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(json.loads((support / "boot.json").read_text())["enabled"])
        self.assertTrue(list(support.glob("boot.json.corrupt.*")))
        self.assertTrue(list(runtime.glob("state.json.corrupt.*")))
        self.assertFalse(any("-X" in args for args in calls))

    def test_of_files_damaged_again_and_again_three_copies_stay(self):
        result, support, runtime, _ = self.run_recovery('{"token":', '{"enabled":', copies=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        for folder, name, damaged in ((support, "boot.json", '{"enabled":'), (runtime, "state.json", '{"token":')):
            kept = sorted(copy.read_text() for copy in folder.glob(name + ".corrupt.*"))
            self.assertEqual(kept, sorted(["earlier 3", "earlier 4", damaged]))
        # Fewer than that are all kept.
        result, support, runtime, _ = self.run_recovery('{"token":', '{"enabled":', copies=2)
        self.assertEqual(len(list(support.glob("boot.json.corrupt.*"))), 3)
        self.assertEqual(len(list(runtime.glob("state.json.corrupt.*"))), 3)

    def test_valid_boot_policy_is_not_treated_as_damaged(self):
        # "plutil -lint" rejects JSON, so every healthy file used to be moved
        # aside as corrupt and reported as invalid metadata.
        saved = '{"schema":1,"enabled":true,"host":"vpn.example.test","port":443,"addresses":["203.0.113.10"]}'
        result, support, _, _ = self.run_recovery('{"schema":1,"token":"123"}', saved)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(support.glob("boot.json.corrupt.*")), [])
        self.assertNotIn("Invalid recovery metadata", result.stderr)
        self.assertFalse(json.loads((support / "boot.json").read_text())["enabled"])

    def test_damaged_boot_policy_is_kept_for_diagnosis(self):
        for damaged in ('{"schema":1,"enabled":true,', '', 'not json'):
            with self.subTest(damaged=damaged):
                result, support, _, _ = self.run_recovery('{"schema":1,"token":"123"}', damaged)
                self.assertEqual(result.returncode, 0, result.stderr)
                kept = list(support.glob("boot.json.corrupt.*"))
                self.assertEqual(len(kept), 1)
                self.assertEqual(kept[0].read_text(), damaged)
                self.assertFalse(json.loads((support / "boot.json").read_text())["enabled"])

    def test_invalid_schema_or_token_is_never_released(self):
        for state in ('{"schema":9,"token":"123"}', '{"schema":1,"token":"invalid"}'):
            with self.subTest(state=state):
                result, _, runtime, calls = self.run_recovery(state, '{}')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(list(runtime.glob("state.json.corrupt.*")))
                self.assertFalse(any("-X" in args for args in calls))

    def test_valid_reference_is_released(self):
        result, _, runtime, calls = self.run_recovery('{"schema":1,"token":"123"}', '{}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["-X", "123"], calls)
        self.assertFalse((runtime / "state.json").exists())

    def test_reference_failure_preserves_journal(self):
        result, support, runtime, _ = self.run_recovery('{"schema":1,"token":"123"}', '{}', release_failure=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((runtime / "state.json").exists())
        self.assertFalse(json.loads((support / "boot.json").read_text())["enabled"])

    # Blocking outside the office closes by itself: without this note it would
    # do so again as soon as the service runs.
    def test_recovery_pauses_blocking_outside_the_office_for_a_day(self):
        for office in (["office.json"], ["office-state.json", "office-suspended"]):
            with self.subTest(office=office):
                before = int(time.time())
                result, support, _, calls = self.run_recovery('{"schema":1,"token":"123"}', '{}', office=office, service=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                note = support / "office-suspended"
                text = note.read_text()
                self.assertRegex(text, r"\A[0-9]+\n\Z")
                self.assertTrue(before + 86400 <= int(text) <= time.time() + 86400, text)
                self.assertEqual(note.stat().st_mode & 0o777, 0o600)
                self.assertTrue(any(args[0] == "root:wheel" and ".office-suspended." in args[1] for args in calls))
                self.assertEqual(list(support.glob(".office-suspended.*")), [])
                self.assertIn("office-suspended", (support.parent / "found").read_text().split())
                self.assertIn("paused for 24 hours", result.stdout)

    def test_without_the_mode_nothing_is_paused(self):
        result, support, _, _ = self.run_recovery('{"schema":1,"token":"123"}', '{}', service=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((support / "office-suspended").exists())
        self.assertNotIn("office", result.stdout)

    def test_service_stays_stopped_when_the_pause_cannot_be_saved(self):
        for command in ("/bin/date", '/usr/bin/mktemp "$support/.office-suspended.XXXXXX"', '/bin/mv -f "$temporary" "$suspended"'):
            with self.subTest(command=command):
                result, support, _, calls = self.run_recovery('{"schema":1,"token":"123"}', '{}', office=["office.json"],
                                                              service=True, break_command=command)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((support / "office-suspended").exists())
                self.assertEqual(list(support.glob(".office-suspended.*")), [])
                self.assertFalse(any("bootstrap" in args for args in calls))
                # The network is open all the same.
                self.assertIn(["-a", "com.apple/000.openconnect-gui-killswitch", "-f", "/dev/null"], calls)

    def test_failed_rule_removal_never_releases_reference(self):
        result, _, runtime, calls = self.run_recovery('{"schema":1,"token":"123"}', '{}', clear_failure=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((runtime / "state.json").exists())
        self.assertFalse(any("-X" in args for args in calls))


if __name__ == "__main__":
    unittest.main()
