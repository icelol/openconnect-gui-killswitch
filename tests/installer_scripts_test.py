#!/usr/bin/env python3
"""Sandbox installer scripts: no real launchd, process, PF or system-path writes."""
import base64
import concurrent.futures
import hashlib
import json
import os
import pathlib
import plistlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[1]

class InstallerScriptsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="ocgui-installer-fixture-")
        self.addCleanup(self.directory.cleanup)
        self.base = pathlib.Path(self.directory.name)
        self.calls = self.base / "calls.txt"
        self.env = dict(os.environ, TEST_OS="27.2.1", TEST_ARCH="arm64", TEST_ARM64_HW="1", FAIL="", TEST_CONSOLE="501")
        self.stub = self.base / "command"
        self.stub.write_text("""#!/bin/sh
printf '%s\\n' "$*" >> 'CALLS'
case "$1" in
 sw_vers) printf '%s\\n' "$TEST_OS" ;;
 uname) printf '%s\\n' "$TEST_ARCH" ;;
 sysctl) if [ -n "$TEST_ARM64_HW" ]; then printf '%s\\n' "$TEST_ARM64_HW"; else exit 1; fi ;;
 stat) case "$4" in /dev/console) printf '%s\\n' "$TEST_CONSOLE" ;; */of-502) echo 502 ;; */of-root) echo 0 ;; *) echo 501 ;; esac ;;
 id) printf 'fixtureuser\\n' ;;
 dscl) printf 'NFSHomeDirectory: HOME\\n' ;;
 plist) case "$3" in *CFBundleIdentifier*) echo net.openconnect-vpn.gui.killswitch.boot ;; *) echo 1.2.2 ;; esac ;;
 launchctl)
  if [ "$FAIL" = service-bootstrap ] && [ "$2" = bootstrap ] && [ "$3" = system ]; then exit 5; fi
  if [ "$FAIL" = login-item ] && [ "$2" = bootstrap ] && [ "$3" != system ]; then exit 5; fi ;;
 binary)
  if [ "$2" = --check-storage ] && [ "$FAIL" = storage ]; then exit 42; fi
  if [ "$2" = --prepare-boot ] && [ "$FAIL" = boot ]; then exit 33; fi
  if [ "$2" = --boot-guard ] && [ "$FAIL" = boot ]; then exit 34; fi
  if [ "$2" = --service-ready ] && [ "$FAIL" = ready ]; then exit 1; fi
  if [ "$2" = --office-policy-install ] && ! grep -q schema "$3"; then echo 'office.json was not installed.'; exit 1; fi
  ;;
esac
exit 0
""".replace("CALLS", str(self.calls)).replace("HOME", str(self.base / "home")))
        self.stub.chmod(0o700)

    def replace_command(self, script, command, kind):
        return script.replace(command, str(self.stub) + " " + kind)

    def execute(self, script, name):
        path = self.base / name
        path.write_text(script)
        result = subprocess.run(["/bin/sh", str(path)], env=self.env,
                                capture_output=True, text=True, timeout=10)
        calls = self.calls.read_text() if self.calls.exists() else ""
        return result, calls

    def preinstall(self, version="27.2.1", arch="arm64", requirements=True, arm64_hardware=None):
        if arm64_hardware is None:
            arm64_hardware = arch == "arm64"
        # An Intel Mac has no hw.optional.arm64 key: sysctl fails without output.
        self.env.update(TEST_OS=version, TEST_ARCH=arch, TEST_ARM64_HW="1" if arm64_hardware else "")
        if requirements:
            (self.base / "requirements.conf").write_text(
                "OCGUI_MINIMUM_MACOS='27.0'\nOCGUI_PAYLOAD_ARCHS='arm64'\n")
        script = (ROOT / "scripts/installer/preinstall").read_text()
        for command, kind in (("/usr/bin/sw_vers", "sw_vers"), ("/usr/bin/uname", "uname"),
                              ("/usr/sbin/sysctl", "sysctl"),
                              ("/bin/launchctl", "launchctl"), ("/usr/bin/killall", "killall")):
            script = self.replace_command(script, command, kind)
        return self.execute(script, "preinstall")

    def postinstall(self, fail="", boot_exists=True):
        self.env["FAIL"] = fail
        support = self.base / "support"
        support.mkdir()
        (support / "VERSION").write_text("1.2.2\n")
        if boot_exists:
            (support / "boot.json").write_text('{"schema":1,')
        script = (ROOT / "scripts/installer/postinstall").read_text()
        script = script.replace("/Library/Application Support/OpenConnect-GUI-KillSwitch", str(support))
        script = script.replace("/Library/PrivilegedHelperTools/OpenConnect-KillSwitch", str(self.base / "helper"))
        script = script.replace("/Library/LaunchDaemons", str(self.base / "daemons"))
        script = script.replace("agent='/Library/LaunchAgents/", "agent='" + str(self.base / "agents") + "/")
        script = script.replace("in /Users/*;", "in '" + str(self.base / "homes") + "'/*;")
        binary = str(self.base / "helper/Runtime.app/Contents/MacOS/OpenConnect-GUI-KillSwitch")
        # The variable must remain one executable path, not shell command text.
        helper = pathlib.Path(binary)
        helper.parent.mkdir(parents=True)
        helper.write_text("#!/bin/sh\nexec '" + str(self.stub) + "' binary \"$@\"\n")
        helper.chmod(0o700)
        for command, kind in (("/usr/bin/stat", "stat"), ("/usr/bin/id", "id"),
                              ("/usr/bin/dscl", "dscl"), ("/usr/libexec/PlistBuddy", "plist"),
                              ("/usr/sbin/chown", "chown"), ("/usr/bin/install", "install"),
                              ("/usr/bin/sudo", "sudo"), ("/bin/mkdir", "mkdir"),
                              ("/bin/launchctl", "launchctl"), ("/bin/rm", "rm")):
            script = self.replace_command(script, command, kind)
        return self.execute(script, "postinstall")

    def test_supported_mac_reaches_stop_only_after_preflight(self):
        for version in ("27.0", "27.2.1", "28.0"):
            with self.subTest(version=version):
                result, calls = self.preinstall(version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("OPENCONNECT_INSTALL_PREFLIGHT", result.stdout)
                self.assertIn("launchctl bootout system/net.openconnect", calls)

    def test_old_os_never_stops_working_client(self):
        result, calls = self.preinstall("26.9")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("macOS 27.0 or later", result.stderr)
        self.assertNotIn("launchctl", calls)
        self.assertNotIn("killall", calls)

    def test_wrong_architecture_never_stops_working_client(self):
        result, calls = self.preinstall(arch="x86_64")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("x86_64", result.stderr)
        self.assertNotIn("launchctl", calls)

    def test_rosetta_shell_on_apple_silicon_is_not_reported_as_intel(self):
        # Installer on macOS 26 ran the scripts translated: uname said x86_64.
        result, calls = self.preinstall("27.2.1", arch="x86_64", arm64_hardware=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("arch=arm64", result.stdout)
        self.calls.unlink()
        result, calls = self.preinstall("26.5.2", arch="x86_64", arm64_hardware=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("macOS 27.0 or later", result.stderr)
        self.assertNotIn("x86_64", result.stderr)
        self.assertNotIn("launchctl", calls)

    def test_the_login_item_of_the_package_takes_the_place_of_those_in_the_homes(self):
        agent = "net.openconnect-vpn.killswitch.gui.plist"
        for home in ("of-501", "of-502", "of-root", "without", "with a space"):
            folder = self.base / "homes" / home / "Library/LaunchAgents"
            folder.mkdir(parents=True)
            if home != "without":
                (folder / agent).write_text("<plist/>")
        (self.base / "homes/dangling/Library/LaunchAgents").mkdir(parents=True)
        (self.base / "homes/dangling/Library/LaunchAgents" / agent).symlink_to(self.base / "nowhere")
        result, calls = self.postinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        # Every one goes with the rights of its owner, never with those of root.
        removed = sorted(line for line in calls.splitlines() if agent in line and " rm" in line)
        self.assertEqual(removed, sorted("sudo -u #" + owner + " " + str(self.stub) + " rm -f -- " + str(self.base / "homes" / home / "Library/LaunchAgents" / agent)
                                         for home, owner in (("of-501", "501"), ("of-502", "502"), ("with a space", "501"), ("dangling", "501"))))
        # The person at the screen gets the new one at once; the job of the old one is gone by then.
        jobs = [line for line in calls.splitlines() if line.startswith("launchctl") and "gui/" in line]
        self.assertEqual(jobs, ["launchctl bootout gui/501/net.openconnect-vpn.killswitch.gui",
                                "launchctl bootstrap gui/501 " + str(self.base / "agents" / agent)])

    def test_a_login_item_that_is_switched_off_stops_no_installation(self):
        result, calls = self.postinstall("login-item")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("launchctl bootstrap gui/501", calls)
        self.assertIn("the application was not opened", result.stderr)

    def test_nobody_has_to_be_signed_in(self):
        # The login window, the assistant of a new Mac and the guest: none is a person of this Mac.
        for console in ("0", "248", "201"):
            with self.subTest(console):
                self.setUp()
                self.env["TEST_CONSOLE"] = console
                result, calls = self.postinstall()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("binary --service-users keep", calls)
                self.assertIn("binary --service-ready", calls)
                self.assertNotIn("--migrate-preferences", calls)
                self.assertNotIn("gui/", calls)
        self.setUp()
        result, calls = self.postinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("binary --migrate-preferences 501", calls)

    def test_who_controls_the_service_is_kept_by_the_program_itself(self):
        result, calls = self.postinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = calls.splitlines()
        self.assertEqual(lines.count("binary --service-users keep"), 1)
        # Before the service reads it; the script itself writes nothing there.
        self.assertLess(lines.index("binary --service-users keep"),
                        next(i for i, line in enumerate(lines) if line.startswith("launchctl bootstrap system")))
        self.assertFalse((self.base / "support/service.json").exists())
        self.assertNotIn("service.json", (ROOT / "scripts/installer/postinstall").read_text())

    def test_missing_requirements_never_stops_client(self):
        result, calls = self.preinstall(requirements=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("launchctl", calls)

    def test_existing_bad_boot_keeps_authenticated_recovery_available(self):
        result, calls = self.postinstall("boot")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("needs recovery", result.stderr)
        self.assertIn("binary --service-ready", calls)
        self.assertEqual((self.base / "support/boot.json").read_text(), '{"schema":1,')

    def test_failure_to_create_fresh_boot_remains_fatal(self):
        result, calls = self.postinstall("boot", boot_exists=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("stage=boot-configuration", result.stderr)
        self.assertNotIn("launchctl bootstrap system", calls)

    def test_diagnostic_names_failing_storage_step(self):
        result, calls = self.postinstall("storage")
        self.assertEqual(result.returncode, 42)
        self.assertIn("stage=protected-storage", result.stderr)
        self.assertNotIn("launchctl bootstrap system", calls)

    def test_diagnostic_names_failing_service_bootstrap(self):
        result, _ = self.postinstall("service-bootstrap")
        self.assertEqual(result.returncode, 5)
        self.assertIn("stage=service-bootstrap", result.stderr)

    def default_servers_calls(self, prepare):
        package = self.base / "media"
        package.mkdir()
        prepare(package)
        self.env["PACKAGE_PATH"] = str(package / "OpenConnect.pkg")
        result, calls = self.postinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line for line in calls.splitlines() if "default-servers.json" in line], result

    def test_server_list_next_to_the_package_is_installed_for_all_users(self):
        written, _ = self.default_servers_calls(
            lambda package: (package / "default-servers.json").write_text('{"servers":[]}'))
        self.assertEqual(len(written), 1, written)
        self.assertTrue(written[0].startswith("install -m 644 -o root -g wheel "), written[0])
        self.assertTrue(written[0].endswith("/support/default-servers.json"), written[0])

    def test_no_server_list_means_nothing_is_installed(self):
        written, _ = self.default_servers_calls(lambda package: None)
        self.assertEqual(written, [])

    def test_linked_or_oversized_server_list_is_ignored_without_failing(self):
        def link(package):
            (self.base / "elsewhere.json").write_text('{"servers":[]}')
            (package / "default-servers.json").symlink_to(self.base / "elsewhere.json")
        written, _ = self.default_servers_calls(link)
        self.assertEqual(written, [])

    def test_oversized_server_list_is_ignored_with_a_warning(self):
        written, result = self.default_servers_calls(
            lambda package: (package / "default-servers.json").write_text("x" * 70000))
        self.assertEqual(written, [])
        self.assertIn("larger than 64 KB", result.stderr)

    def test_list_carried_by_a_preset_package_is_installed(self):
        # A package built with a preset has the list among its scripts.
        (self.base / "default-servers.json").write_text('{"servers":[]}')
        written, _ = self.default_servers_calls(lambda package: None)
        self.assertEqual(len(written), 1, written)
        self.assertEqual(written[0], "install -m 644 -o root -g wheel " + str(self.base / "default-servers.json")
                         + " " + str(self.base / "support/default-servers.json"))

    def test_list_next_to_the_package_wins_over_the_carried_one(self):
        (self.base / "default-servers.json").write_text('{"servers":[]}')
        written, _ = self.default_servers_calls(
            lambda package: (package / "default-servers.json").write_text('{"servers":[]}'))
        self.assertEqual(len(written), 1, written)
        self.assertIn(" " + str(self.base / "media/default-servers.json") + " ", written[0])

    def test_unusable_list_next_to_the_package_leaves_the_carried_one(self):
        (self.base / "default-servers.json").write_text('{"servers":[]}')
        written, result = self.default_servers_calls(
            lambda package: (package / "default-servers.json").write_text("x" * 70000))
        self.assertIn("larger than 64 KB", result.stderr)
        self.assertEqual(len(written), 1, written)
        self.assertIn(" " + str(self.base / "default-servers.json") + " ", written[0])

    def office_calls(self, beside=None, carried=None):
        """Which office.json the package hands to the program. The stub refuses
        a file without a "schema", as the program refuses a damaged one."""
        package = self.base / "media with a space"
        package.mkdir()
        for folder, contents in ((package, beside), (self.base, carried)):
            if contents is not None:
                (folder / "office.json").write_text(contents)
        self.env["PACKAGE_PATH"] = str(package / "OpenConnect.pkg")
        result, calls = self.postinstall()
        # Whatever is wrong with the file, the installation goes on to its end.
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = calls.splitlines()
        handed = [index for index, line in enumerate(lines) if "office.json" in line]
        started = next(index for index, line in enumerate(lines) if line.startswith("launchctl bootstrap system"))
        self.assertTrue(all(index < started for index in handed), calls)
        self.assertIn("binary --service-ready", calls)
        for index in handed:
            self.assertTrue(lines[index].startswith("binary --office-policy-install " + str(self.base)), lines[index])
        names = {str(package / "office.json"): "beside", str(self.base / "office.json"): "carried"}
        # The program is told who asks: it then keeps a copy to go back to.
        for index in handed:
            self.assertTrue(lines[index].endswith("office.json --from-installer"), lines[index])
        return [names[lines[index].split(" ", 2)[2].removesuffix(" --from-installer")] for index in handed], result

    def test_office_policy_is_installed_by_the_program_itself(self):
        # Beside the package first; the one inside a package with a preset next.
        for beside, carried, handed, warnings in (
                ('{"schema":1}', None, ["beside"], 0), (None, '{"schema":1}', ["carried"], 0),
                ('{"schema":1}', '{"schema":1}', ["beside"], 0), (None, None, [], 0),
                ("damaged", None, ["beside"], 1), ("damaged", '{"schema":1}', ["beside", "carried"], 1),
                ("damaged", "damaged", ["beside", "carried"], 2)):
            with self.subTest(beside=beside, carried=carried):
                self.setUp()
                calls, result = self.office_calls(beside, carried)
                self.assertEqual(calls, handed)
                self.assertEqual(result.stderr.count("office.json was not installed"), warnings, result.stderr)

    def test_restore_step_tells_the_helper_it_runs_from_the_installer(self):
        # With this flag a saved ON without a gateway address that is not
        # loaded is left OFF instead of blocking the network during an update.
        result, calls = self.postinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        restore = [line for line in calls.splitlines() if line.startswith("binary --boot-guard")]
        self.assertEqual(restore, ["binary --boot-guard --installer"], calls)
        # The restore step comes before the service is started.
        lines = calls.splitlines()
        self.assertLess(lines.index("binary --boot-guard --installer"),
                        next(i for i, line in enumerate(lines) if line.startswith("launchctl bootstrap system")))

    def test_normal_install_confirms_service_ready(self):
        result, calls = self.postinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("binary --service-ready", calls)


SAMPLE_KEYS = ["sha256/" + base64.b64encode(bytes(range(first, first + 32))).decode() for first in (5, 105)]
SAMPLE_OFFICE = {"schema": 1, "version": 3, "servers": ["203.0.113.57:8443", "[2001:db8::57]:8443"], "keys": SAMPLE_KEYS}


def office(**changes):
    """SAMPLE_OFFICE as text; a field set to None is left out."""
    document = {key: value for key, value in dict(SAMPLE_OFFICE, **changes).items() if value is not None}
    return json.dumps(document)


SAMPLE_RECORDS = ["intranet.preset.example.org A 203.0.113.80", "six.preset.example.org AAAA 2001:db8::80",
                  "_office.preset.example.org TXT the first floor"]


def names(*records, dns=("203.0.113.53", "2001:db8::53"), **changes):
    """The same with name servers in place of servers with a key."""
    return office(servers=None, keys=None, dns=list(dns), records=list(records or SAMPLE_RECORDS), **changes)


# The files that wrongFiles() in tests/OfficeTest.cpp shows to Policy::parse,
# under the same names, and below them the ways around a check in Python.
WRONG_OFFICES = {
    "not json": "{",
    "a list": "[]",
    "unknown field": office(obsreve=True),
    "another schema": office(schema=2),
    "no version": office(version=None),
    "no servers": office(servers=[]),
    "a name for a server": office(servers=["check.example.com:8443"]),
    "no port": office(servers=["203.0.113.57"]),
    "a short address": office(servers=["203.0:8443"]),
    "this computer": office(servers=["127.0.0.1:8443"]),
    "IPv6 without brackets": office(servers=["2001:db8::57:8443"]),
    "a short key": office(keys=["abcd"]),
    "a key that is no number": office(keys=["z" * 64]),
    "a network without a length": office(networks=["10.20.0.0"]),
    "a network with a silly length": office(networks=["10.20.0.0/33"]),
    "a flag in quotes": office(observe="true"),
    "a number for the login page": office(portalCheck=1),
    "a flag as a number": office(localNetwork=0),
    "days as a fraction": office(rememberDays=1.5),
    "too many days": office(rememberDays=365),
    "another mode": office(mode="sometimes"),
    "another method": office(method="b"),
    "locked without a mode": office(locked=True),
    "locked with an older mode": office(locked=True, mode="always"),
    "a log server as a text": office(logs="https://logs.example.org/upload"),
    "a log server without an address": office(logs={"everyHours": 2}),
    "a log server with an address that is no text": office(logs={"url": 7}),
    "a log server with an unknown field": office(logs={"url": "https://logs.example.org/upload", "password": "x"}),
    **{"the log server " + url: office(logs={"url": url}) for url in (
        "", "logs.example.org/upload", "http://logs.example.org/upload", "https://logs/upload", "https://Logs.example.org/upload",
        "HTTPS://logs.example.org/upload", "https://logs.example.org/upload?key=1", "https://logs.example.org/upload#x",
        "https://logs.example.org/up load", "https://user@logs.example.org/upload", "https://user:word@logs.example.org/upload",
        "https://logs.example.org:0/upload", "https://logs.example.org:65536/upload", "https://logs.example.org:08443/upload",
        "https://127.0.0.1/upload", "https://203.0/upload", "https://203.0.113.9.1/upload", "https://[::1]/upload",
        "https://2001:db8::9/upload", "https://[2001:0db8::9]/upload", "https://[203.0.113.9]/upload", "https://logs..example.org/upload",
        "https://-logs.example.org/upload", "https://logs_1.example.org/upload", "https:///upload", "https://logs.example.org/upload\n",
        "https://logs.example.org/\u00e4", "https://logs.example.org/" + "x" * 1024, "https://[::ffff:cb00:7109]/upload",
        "https://[2001:db8::9%en0]/upload", "https://0.0.0.0/upload", "https://255.255.255.255/upload", "https://[ff02::1]/upload",
        "https://169.254.0.9/upload", "https://logs.example.org:\u0668\u0664\u0664\u0663/upload")},
    "an empty list of log keys": office(logs={"url": "https://logs.example.org/upload", "keys": []}),
    "a short log key": office(logs={"url": "https://logs.example.org/upload", "keys": ["abcd"]}),
    "a log key that is no text": office(logs={"url": "https://logs.example.org/upload", "keys": [7]}),
    "log keys that are no list": office(logs={"url": "https://logs.example.org/upload", "keys": "c7" * 32}),
    "nine log keys": office(logs={"url": "https://logs.example.org/upload", "keys": ["c7" * 32] * 9}),
    "log hours as a fraction": office(logs={"url": "https://logs.example.org/upload", "everyHours": 1.5}),
    "no log hours": office(logs={"url": "https://logs.example.org/upload", "everyHours": 0}),
    "too many log hours": office(logs={"url": "https://logs.example.org/upload", "everyHours": 25}),
    "log hours as a text": office(logs={"url": "https://logs.example.org/upload", "everyHours": "2"}),
    "log hours as a flag": office(logs={"url": "https://logs.example.org/upload", "everyHours": True}),
    "the login of the log as a text": office(logs={"url": "https://logs.example.org/upload", "user": "yes"}),
    "the login of the log as a number": office(logs={"url": "https://logs.example.org/upload", "user": 1}),
    "no log server at all": office(logs=[]),

    "nothing to recognise it by": office(servers=None, keys=None),
    "name servers without a record": office(servers=None, keys=None, dns=["203.0.113.53"]),
    "a record without name servers": office(servers=None, keys=None, records=SAMPLE_RECORDS),
    "keys and no name for them": office(records=SAMPLE_RECORDS),
    "servers without a key next to it": office(keys=None, dns=["203.0.113.53"], records=SAMPLE_RECORDS),
    "an empty list of name servers": names(dns=[]),
    "an empty list of records": office(servers=None, keys=None, dns=["203.0.113.53"], records=[]),
    "nine name servers": names(dns=["203.0.113.%d" % number for number in range(1, 10)]),
    "nine records": names(*["a%d.example.org A 203.0.113.80" % number for number in range(9)]),
    "a name server with a port": names(dns=["203.0.113.53:53"]),
    "a name server in brackets": names(dns=["[2001:db8::53]"]),
    "a name server by name": names(dns=["dns.example.org"]),
    "this computer as a name server": names(dns=["127.0.0.1"]),
    "a record as a number": names(5),
    **{"the record " + repr(record)[1:60]: names(record) for record in (
        "", " ", "intranet.example.org", "intranet.example.org 203.0.113.80", "intranet.example.org A", "intranet.example.org A 203.0",
        "intranet A 203.0.113.80", "intranet.example.org A 2001:db8::80", "intranet.example.org AAAA 203.0.113.80",
        "intranet.example.org AAAA 2001:0db8::80", "intranet.example.org A 127.0.0.1", "intranet.example.org A 0.0.0.0",
        "intranet.example.org MX mail.example.org", "intranet..example.org A 203.0.113.80", ".example.org A 203.0.113.80",
        "-intranet.example.org A 203.0.113.80", "intranet-.example.org A 203.0.113.80", "intranet.example.org.. A 203.0.113.80",
        "intranet.example.org A 203.0.113.80 203.0.113.81", "intranet.example.org A 203.0.113.80\nx", "intr\u00e4net.example.org A 203.0.113.80",
        "intranet\u00a0A 203.0.113.80", "office.example.org TXT", "office.example.org TXT  ", "office.example.org TXT " + "x" * 256,
        "office.example.org TXT " + "\u00e4" * 128, "x" * 64 + ".example.org A 203.0.113.80", "x." * 127 + "org A 203.0.113.80")},

    "empty": "",
    "nothing in it": "{}",
    "text behind the end": office() + "}",
    "a field twice": office()[:-1] + ', "version": 4}',
    "a number JSON does not know": office()[:-1] + ', "rememberDays": NaN}',
    "a number without end": office()[:-1] + ', "rememberDays": 1e999}',
    "deeper than anybody writes": "[" * 60000,
    "larger than 64 KB": office() + " " * 65536,
    "version zero": office(version=0),
    "version as a text": office(version="3"),
    "version as a flag": office(version=True),
    "no keys": office(keys=None),
    "nine servers": office(servers=["203.0.113.%d:8443" % number for number in range(1, 10)]),
    "33 networks": office(networks=["10.%d.0.0/16" % number for number in range(20, 53)]),
    "a number among the servers": office(servers=[8443]),
    "port zero": office(servers=["203.0.113.57:0"]),
    "a port too large": office(servers=["203.0.113.57:65536"]),
    "a port with a zero before it": office(servers=["203.0.113.57:08443"]),
    "a port in other digits": office(servers=["203.0.113.57:\u0668\u0664\u0664\u0663"]),
    "a line end behind the port": office(servers=["203.0.113.57:8443\n"]),
    "an address in another notation": office(servers=["0xcb.0.0.1:8443"]),
    "an IPv6 address in another notation": office(servers=["[2001:0db8::57]:8443"]),
    "IPv4 written as IPv6": office(servers=["[::ffff:cb00:7139]:8443"]),
    "an address of one connection": office(servers=["[2001:db8::57%en0]:8443"]),
    "every address": office(servers=["0.0.0.0:8443"]),
    "broadcast": office(servers=["255.255.255.255:8443"]),
    "multicast": office(servers=["[ff02::1]:8443"]),
    "link-local": office(servers=["169.254.0.5:8443"]),
    "a key of another length": office(keys=["sha256/" + base64.b64encode(b"x" * 31).decode()]),
    "a key with a letter base64 does not have": office(keys=["sha256/-" + SAMPLE_KEYS[0][8:]]),
    "a key with a space in it": office(keys=[SAMPLE_KEYS[0][:20] + " " + SAMPLE_KEYS[0][20:]]),
    "a key with bits behind its end": office(keys=[SAMPLE_KEYS[0][:-2] + "9="]),
    "a key with one sign too many": office(keys=[SAMPLE_KEYS[0] + "="]),
    "a key and something behind it": office(keys=[SAMPLE_KEYS[0] + "AAAA"]),
    "the certificate in place of its hash": office(keys=["-----BEGIN CERTIFICATE-----"]),
    "an entry of another kind among the networks": office(networks=["10.20.0.0/16", None]),
    "a network as a name": office(networks=["office/16"]),
}
GOOD_OFFICES = {
    "the least": office(),
    "everything": office(networks=["10.20.0.0/16", "2001:db8::/32", "10.20.30.40/32"], checkAddress=False, rememberDays=0,
                         mode="outside", method="watch", observe=False, locked=True, portalCheck=False, localNetwork=False),
    "name servers": names(),
    "both kinds of check": office(dns=["203.0.113.53"], records=SAMPLE_RECORDS),
    "records as people write them": names("  Intranet.Example.ORG.  a\t203.0.113.80 ", "six.example.org aaaa 2001:DB8::80", "x.org TXT \"in quotes\"",
                                          "o.example.org TXT " + "\u00e4" * 127, "o.example.org txt \u00a0", 'o.example.org TXT ""', "a-b._c.example.org A 203.0.113.80"),
    "a longest name and a single quote": names("x" * 63 + ".example.org A 203.0.113.80", 'o.example.org TXT "'),
    "chosen by the person": office(mode="never", method="exception", observe=True, locked=False, rememberDays=30),
    "whole numbers written with a point": office(version=1.0, rememberDays=7.0),
    "a key in hexadecimal digits": office(keys=["A7" * 32]),
    "a mark at the beginning, as Notepad writes it": "\ufeff" + office(),
    "a log server": office(logs={"url": "https://logs.example.org"}),
    "a log server with everything": office(logs={"url": "https://logs.example.org:8443/in/upload-1.0;v=1", "keys": ["c7" * 32, SAMPLE_KEYS[0]],
                                                 "everyHours": 24.0, "user": False}),
    "a log server by its address": office(logs={"url": "https://203.0.113.9/"}),
    "a log server by its IPv6 address": office(logs={"url": "https://[2001:db8::9]:8443/upload"}),
    "a log server with a long name": office(logs={"url": "https://" + "x" * 63 + ".a1.example.org/%20"}),
    "the example of the documents": (ROOT / "docs/office.example.json").read_text(encoding="utf-8"),
}

PRESET_TOOL = ROOT / "scripts/preset-builds.py"
# Addresses of the documentation ranges only: no real server is named in a test.
SAMPLE_LIST = {"selected": "Sample", "servers": [{"name": "Sample", "gateway": "vpn.preset.example.org"}]}


class LaunchdLogsTest(unittest.TestCase):
    """launchd opens the logs; the program keeps them short by their names."""

    def test_the_program_knows_the_logs_by_the_names_launchd_gives_them(self):
        limits = (ROOT / "src/DiskLimits.h").read_text()
        named = dict(re.findall(r'inline QString (\w+)\(\) \{ return QStringLiteral\("(/var/log/[^"]+)"\); \}', limits))
        lists = {name: plistlib.loads((ROOT / "scripts/installer" / f"net.openconnect-vpn.killswitch.{name}.plist").read_bytes())
                 for name in ("service", "boot", "gui")}
        self.assertEqual(named, {
            "scriptLogFile": lists["service"]["StandardOutPath"],
            "bootLogFile": lists["boot"]["StandardOutPath"],
            "bootErrorFile": lists["boot"]["StandardErrorPath"]})
        # The fourth one changes its file by itself (src/ServiceLog.cpp).
        service = (ROOT / "src/NetworkService.cpp").read_text()
        self.assertIn(f'return "{lists["service"]["StandardErrorPath"]}";', service)
        # The login item only opens the application: nothing of it is written anywhere.
        self.assertFalse({"StandardOutPath", "StandardErrorPath"} & set(lists["gui"]))
        # The early start looks before it prints anything, the service with every line.
        boot = (ROOT / "src/MacBootGuard.cpp").read_text()
        start = boot.index("int runBootProtection(")
        looks = [boot.index(f"Disk::keepEnd({number}, Disk::{name}(), Disk::bootLog);", start)
                 for number, name in (("STDOUT_FILENO", "bootLogFile"), ("STDERR_FILENO", "bootErrorFile"))]
        here = boot.index("#else", start)  # what is compiled for macOS
        self.assertLess(here, min(looks))
        self.assertLess(max(looks), boot.index(" << ", here))
        self.assertEqual(service.count("keepScriptLogShort();"), 2)
        self.assertIn("if (index) ServiceLog::written(); else keepScriptLogShort();", service)

    def test_removal_takes_every_log_along(self):
        limits = (ROOT / "src/DiskLimits.h").read_text()
        for script in ("clean-macos-all.sh", "uninstall-macos-test-build.sh"):
            text = (ROOT / "scripts" / script).read_text()
            for path in re.findall(r'"(/var/log/[^"]+)"', limits) + [
                    "/var/log/openconnect-network-service-error.log", "/var/log/openconnect-network-service-error.log.previous"]:
                with self.subTest(script=script, path=path):
                    self.assertIn(path, text)


class RemovalScriptsTest(unittest.TestCase):
    """The removal scripts delete for good, so they are only read here."""

    def test_the_files_of_blocking_outside_the_office_go_with_the_program(self):
        # office.json, office-state.json, office-confirmed.json, the two parts of
        # the journal and office-suspended all lie in the support directory. It
        # has to go as a whole, whatever else is put into it later.
        recovery = (ROOT / "scripts/recover-killswitch.sh").read_text()
        support = re.search(r"^support='([^']+)'$", recovery, re.M)[1]
        for name in ("uninstall-macos-test-build.sh", "clean-macos-all.sh"):
            with self.subTest(script=name):
                script = (ROOT / "scripts" / name).read_text()
                (targets, body), = re.findall(r"^for target in (.*?); do\n(.*?)^done$", script, re.M | re.S)
                self.assertIn(support, shlex.split(targets.replace("\\\n", " ")))
                # The login item of every account goes with it.
                self.assertIn("/Library/LaunchAgents/net.openconnect-vpn.killswitch.gui.plist", shlex.split(targets.replace("\\\n", " ")))
                self.assertIn('/bin/rm -rf -- "$target"', body)
                # The service that writes them is stopped before.
                self.assertLess(script.index("bootout system/net.openconnect-vpn.killswitch.service"), script.index("for target in"))


class PresetBuildsTest(unittest.TestCase):
    """Installers with the settings of a company inside: presets/<name>/."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="ocgui-preset-fixture-")
        self.addCleanup(self.directory.cleanup)
        self.base = pathlib.Path(self.directory.name)
        self.presets = self.base / "presets"
        self.presets.mkdir()
        self.env = dict(os.environ, OCGUI_PRESETS_DIR=str(self.presets), OCGUI_DIST_DIR=str(self.base / "dist"))

    def preset(self, name="sample", document=SAMPLE_LIST, office=None):
        (self.presets / name).mkdir()
        if document is not None:
            (self.presets / name / "default-servers.json").write_text(json.dumps(document, ensure_ascii=False),
                                                                        encoding="utf-8")
        if office is not None:
            (self.presets / name / "office.json").write_text(office, encoding="utf-8")

    def tool(self, *arguments, env=None):
        return subprocess.run([sys.executable, str(PRESET_TOOL), *map(str, arguments)], env=env or self.env,
                              capture_output=True, text=True, timeout=120)

    def test_presets_are_the_directories_that_hold_one_of_the_two_files(self):
        self.preset("beta")
        self.preset("alpha", office=office())
        self.preset("gamma", document=None, office=office())
        (self.presets / "notes").mkdir()
        result = self.tool("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["alpha", "beta", "gamma"])
        held = {(preset, name): self.tool("file", preset, name) for preset in ("alpha", "beta", "gamma")
                for name in ("default-servers.json", "office.json")}
        missing = [("beta", "office.json"), ("gamma", "default-servers.json")]
        for (preset, name), result in held.items():
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "" if (preset, name) in missing
                             else str((self.presets / preset / name).resolve()) + "\n")
        self.assertIn("No such preset", self.tool("file", "delta", "office.json").stderr)

    @staticmethod
    def installer(*blocks, tail=b""):
        """What NSIS makes: a program, its header, files with their size in front, a checksum."""
        body = b"".join(struct.pack("<I", len(block) | (0x80000000 if packed else 0)) + block for block, packed in blocks)
        start = b"MZ" + bytes(1022)
        head = struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + struct.pack("<II", 10, 28 + len(body) + 4)
        data = start + head + body
        return data + struct.pack("<I", zlib.crc32(data[512:])) + tail

    def test_an_office_is_written_into_a_finished_installer(self):
        room = self.base / "room"
        self.assertEqual(self.tool("make-room", room).returncode, 0)
        room = room.read_bytes()
        blocks = [(b"a program" * 50, True), (room, False), (b"another" * 9, True)]
        source, output, policy = self.base / "Setup.exe", self.base / "Filled.exe", self.base / "office.json"
        policy.write_text(office() + "\n", encoding="utf-8")
        for tail in (b"", b"what a signature adds"):
            source.write_bytes(self.installer(*blocks, tail=tail))
            result = self.tool("fill-office", source, policy, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            filled = policy.read_bytes().ljust(len(room))
            self.assertEqual(output.read_bytes(), self.installer(blocks[0], (filled, False), blocks[2], tail=tail))
            # Neither the addresses nor the key are in the output of the tool.
            self.assertNotIn("10.20", result.stdout + result.stderr)
        # Once filled there is no room any more, and the first one stays as it was.
        self.assertIn("no empty room", self.tool("fill-office", output, policy, self.base / "Again.exe").stderr)
        output.unlink()
        # The sources stay what they are, and nothing half-written is left.
        before = source.read_bytes(), policy.read_bytes()
        for same in (source, policy):
            self.assertIn("another file", self.tool("fill-office", source, policy, same).stderr)
        (self.base / "taken").mkdir()
        self.assertIn("could not be written", self.tool("fill-office", source, policy, self.base / "taken").stderr)
        self.assertEqual((source.read_bytes(), policy.read_bytes()), before)
        self.assertEqual(sorted(self.base.glob("*.part")), [])
        for name, damaged, reason in (
                ("no room", self.installer(blocks[0]), "no empty room"),
                ("packed", self.installer((room, True)), "no empty room"),
                ("two", self.installer((room, False), (room, False)), "no empty room"),
                ("no installer", b"MZ" + room, "no installer"),
                ("cut off", self.installer(*blocks)[:-10], "not complete"),
                ("changed", self.installer(*blocks).replace(b"another", b"anothes", 1), "checksum")):
            with self.subTest(name):
                source.write_bytes(damaged)
                self.assertIn(reason, self.tool("fill-office", source, policy, output).stderr)
                self.assertFalse(output.exists())
        source.write_bytes(self.installer(*blocks))
        for text, reason in ((office() + "\n" * 16384, "larger than the room"), ("{}", "office.json: ")):
            policy.write_text(text, encoding="utf-8")
            self.assertIn(reason, self.tool("fill-office", source, policy, output).stderr)
            self.assertFalse(output.exists())

    def test_no_presets_directory_means_no_presets(self):
        result = self.tool("list", env=dict(self.env, OCGUI_PRESETS_DIR=str(self.base / "absent")))
        self.assertEqual((result.returncode, result.stdout), (0, ""), result.stderr)

    def test_a_list_the_application_would_not_take_stops_the_build(self):
        cases = {
            "a user name is not part of the format": {"servers": [dict(SAMPLE_LIST["servers"][0], username="someone")]},
            "nor a password": {"servers": [dict(SAMPLE_LIST["servers"][0], password="x")]},
            "nor credentials inside the address": {"servers": [{"name": "A", "gateway": "https://someone@vpn.example.org"}]},
            "plain http": {"servers": [{"name": "A", "gateway": "http://vpn.example.org"}]},
            "no servers": {"servers": []},
            "selected names nothing": {"selected": "B", "servers": [{"name": "A", "gateway": "vpn.example.org"}]},
            "a name the application refuses": {"servers": [{"name": "a/b", "gateway": "vpn.example.org"}]},
        }
        for index, (reason, document) in enumerate(cases.items()):
            with self.subTest(reason):
                self.preset("case" + str(index), document)
                result = self.tool("list")
                self.assertNotEqual(result.returncode, 0, reason)
                self.assertTrue(result.stderr.startswith("Preset case" + str(index) + ": "), result.stderr)
                shutil.rmtree(self.presets / ("case" + str(index)))

    def judge(self, contents):
        """Every text as the office.json of a preset of its own.
        {name: (the file, the reason of the preset tool or "" if it takes it)}"""
        def verdict(case):
            number, text = case
            root = self.base / "cases" / str(number)
            (root / "sample").mkdir(parents=True)
            file = root / "sample/office.json"
            file.write_text(text, encoding="utf-8")
            result = self.tool("list", env=dict(self.env, OCGUI_PRESETS_DIR=str(root)))
            self.assertEqual(result.returncode == 0, result.stdout == "sample\n", result.stdout + result.stderr)
            return file, result.stderr
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            return dict(zip(contents, pool.map(verdict, enumerate(contents.values()))))

    def test_an_office_the_service_would_not_take_stops_the_build(self):
        for name, (_, reason) in self.judge({**WRONG_OFFICES, **GOOD_OFFICES}).items():
            with self.subTest(name):
                if name in GOOD_OFFICES:
                    self.assertEqual(reason, "")
                    continue
                self.assertRegex(reason, r"\APreset sample: office\.json[: ].+\n\Z")
                # The build log says what is wrong, not what is written there.
                for value in ("203.0", "::57", "check.example", "example.org", "sometimes", "obsreve", SAMPLE_KEYS[0][7:]):
                    self.assertNotIn(value, reason)

    def test_an_office_that_is_no_ordinary_file_stops_the_build(self):
        (self.base / "elsewhere.json").write_text(office())
        for name, make in (("linked", lambda path: path.symlink_to(self.base / "elsewhere.json")),
                           ("dangling", lambda path: path.symlink_to(self.base / "nowhere.json")),
                           ("folder", lambda path: path.mkdir())):
            with self.subTest(name):
                self.preset(name)
                make(self.presets / name / "office.json")
                result = self.tool("list")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr, "Preset " + name + ": office.json must be a regular file\n")
                shutil.rmtree(self.presets / name)

    def test_the_preset_tool_is_as_strict_as_the_application(self):
        # Every rule exists twice, in Python for the build and in C++ for the
        # service. A file the build lets through must be a file the service takes.
        program = os.environ.get("OCGUI_PROGRAM")
        if not program or not os.access(program, os.X_OK):
            self.skipTest("needs the built application (ctest names it)")
        def answer(case):
            name, (file, reason) = case
            result = subprocess.run([program, "--office-policy-check", str(file)], capture_output=True, text=True, timeout=60)
            return name, reason, result
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            answers = list(pool.map(answer, self.judge({**WRONG_OFFICES, **GOOD_OFFICES}).items()))
        for name, reason, result in answers:
            with self.subTest(name):
                self.assertIn(result.returncode, (0, 1), result.stderr)
                if name in GOOD_OFFICES or not reason:
                    self.assertEqual(result.returncode, 0, result.stdout)

    def test_a_preset_name_must_fit_into_a_file_name(self):
        self.preset("Bad Name")
        result = self.tool("list")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the directory name must be", result.stderr)

    def test_normal_build_with_a_preset_address_in_it_is_refused(self):
        self.preset()
        stage = self.base / "stage"
        (stage / "docs").mkdir(parents=True)
        (stage / "clean.txt").write_text("https://vpn.example.com")
        self.assertEqual(self.tool("check-clean", stage).returncode, 0)
        for name, data in (("plain", b"x vpn.preset.example.org y"), ("upper", b"VPN.Preset.Example.ORG"),
                           ("wide", "vpn.preset.example.org".encode("utf-16-le"))):
            with self.subTest(name):
                leak = stage / "docs" / name
                leak.write_bytes(data)
                result = self.tool("check-clean", stage)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(str(leak), result.stderr)
                # Build logs must not repeat the address.
                self.assertNotIn("preset.example", (result.stdout + result.stderr).replace(str(self.base), ""))
                leak.unlink()

    def test_normal_build_with_something_of_an_office_in_it_is_refused(self):
        self.preset(document=None, office=office(networks=["10.20.0.0/16"]))
        stage = self.base / "stage"
        (stage / "docs").mkdir(parents=True)
        # Not a sign of anybody: the ranges, which the program itself names, and
        # the digits of a server inside the longer name of an algorithm.
        (stage / "clean").write_bytes(b"10.20.0.0/16 1.2.203.0.113.57 203.0.113.574 0"
                                      + "1.203.0.113.57 203.0.113.571".encode("utf-16-le"))
        self.assertEqual(self.tool("check-clean", stage).returncode, 0)
        key = SAMPLE_KEYS[1][7:]
        for name, data in (("address", b"x 203.0.113.57:8443 y"), ("wide", "203.0.113.57:8443".encode("utf-16-le")),
                           ("ipv6", b"[2001:DB8::57]:8443"), ("key", key.encode()), ("shorter", key.rstrip("=").encode()),
                           ("digits", base64.b64decode(key).hex().upper().encode()),
                           ("office.json", b"{}"), ("default-servers.json", b"{}")):
            with self.subTest(name):
                leak = stage / "docs" / name
                leak.write_bytes(data)
                for checked in (stage, leak):
                    result = self.tool("check-clean", checked)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(str(leak), result.stderr)
                    for value in ("203.0.113", "2001:", key[:20]):
                        self.assertNotIn(value, (result.stdout + result.stderr).replace(str(self.base), ""))
                leak.unlink()

    def test_normal_build_with_a_record_of_an_office_in_it_is_refused(self):
        self.preset(document=None, office=names())
        stage = self.base / "stage"
        stage.mkdir()
        (stage / "clean").write_bytes(b"the first floor, example.org, 203.0.113.5 203.0.113.808") # words anybody may write
        self.assertEqual(self.tool("check-clean", stage).returncode, 0)
        for data in ("203.0.113.53", "2001:db8::53", "Intranet.Preset.Example.org", "203.0.113.80", "2001:DB8::80", "_office.preset.example.org"):
            for encoding in ("ascii", "utf-16-le"):
                with self.subTest(data + " as " + encoding):
                    (stage / "leak").write_bytes(("x " + data + " y").encode(encoding))
                    result = self.tool("check-clean", stage)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(str(stage / "leak"), result.stderr)

    def test_normal_build_with_the_log_server_of_a_company_in_it_is_refused(self):
        key = "c7" * 32
        self.preset(document=None, office=names(logs={"url": "https://logs.preset.example.org:8443/upload", "keys": [key]}))
        stage = self.base / "stage"
        stage.mkdir()
        (stage / "clean").write_bytes(b"https://logs.example.org/upload, example.org:8443, c7c7") # words anybody may write
        self.assertEqual(self.tool("check-clean", stage).returncode, 0)
        for data in ("https://Logs.Preset.Example.org/x", key.upper(), base64.b64encode(bytes.fromhex(key)).decode()):
            for encoding in ("ascii", "utf-16-le"):
                with self.subTest(data + " as " + encoding):
                    (stage / "leak").write_bytes(("x " + data + " y").encode(encoding))
                    result = self.tool("check-clean", stage)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(str(stage / "leak"), result.stderr)
                    self.assertNotIn("preset.example", (result.stdout + result.stderr).replace(str(self.base), ""))

    def test_presets_of_this_project_are_valid_and_named_nowhere_else(self):
        # presets/ is internal. Everything else must stay free of what it holds.
        environment = {key: value for key, value in os.environ.items() if key != "OCGUI_PRESETS_DIR"}
        listed = self.tool("list", env=environment)
        self.assertEqual(listed.returncode, 0, listed.stderr)
        if not listed.stdout.split():
            self.skipTest("this copy of the project has no presets")
        elsewhere = [path for path in ROOT.iterdir()
                     if path.name not in ("presets", "build", "dist", ".git") and not path.name.startswith("build")]
        result = self.tool("check-clean", *elsewhere, env=environment)
        self.assertEqual(result.returncode, 0, result.stderr)

    def fixture_application(self):
        """The least an application bundle needs for build-macos-installer.sh."""
        if sys.platform != "darwin" or not all(shutil.which(tool) for tool in ("cc", "pkgbuild", "productbuild", "pkgutil")):
            self.skipTest("needs the macOS packaging tools")
        app = self.base / "OpenConnect-GUI-KillSwitch.app"
        (app / "Contents/MacOS").mkdir(parents=True)
        with (app / "Contents/Info.plist").open("wb") as stream:
            plistlib.dump({"CFBundleIdentifier": "net.openconnect-vpn.gui.killswitch", "CFBundleVersion": "0.0.0",
                           "CFBundleExecutable": "OpenConnect-GUI-KillSwitch", "LSMinimumSystemVersion": "14.4",
                           "CFBundlePackageType": "APPL"}, stream)
        source = self.base / "main.c"
        source.write_text("int main(void) { return 0; }\n")
        built = subprocess.run(["cc", "-arch", "arm64", "-o", str(app / "Contents/MacOS/OpenConnect-GUI-KillSwitch"),
                                str(source)], capture_output=True, text=True, timeout=120)
        if built.returncode:
            self.skipTest("no C compiler for the fixture: " + built.stderr[-200:])
        return app

    def build_package(self, app, *preset):
        return subprocess.run(["/bin/sh", str(ROOT / "scripts/build-macos-installer.sh"), str(app), *preset],
                              env=self.env, capture_output=True, text=True, timeout=300)

    def expanded_scripts(self, package):
        target = self.base / ("expanded-" + package.stem)
        subprocess.run(["pkgutil", "--expand", str(package), str(target)], check=True, capture_output=True, timeout=120)
        return target / "Install.pkg/Scripts"

    def test_preset_package_carries_its_files_and_the_normal_one_does_not(self):
        app = self.fixture_application()
        self.preset(document=dict(SAMPLE_LIST, servers=[{"name": "Пример", "gateway": "vpn.preset.example.org"}],
                                  selected="Пример"), office=office())
        self.preset("office", document=None, office=office())
        version = (ROOT / "VERSION").read_text().strip()
        arch = subprocess.check_output(["uname", "-m"], text=True).strip()
        for preset in ((), ("sample",), ("office",)):
            result = self.build_package(app, *preset)
            self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        dist = self.base / "dist"
        normal, carrying, only_office = [
            dist / ("OpenConnect-GUI-KillSwitch-Setup-" + arch + "-v" + version + ending + ".pkg") for ending in ("", "-sample", "-office")]
        self.assertEqual(sorted(path.name for path in dist.glob("*.pkg")),
                         sorted(path.name for path in (normal, carrying, only_office)))
        self.assertTrue((dist / (carrying.name + ".sha256")).is_file())
        # Apart from these files the packages run the same scripts.
        # ("._" files hold the extended attributes pkgbuild found; no content of ours.)
        names = lambda folder: sorted(path.name for path in folder.iterdir() if not path.name.startswith("._"))
        plain = self.expanded_scripts(normal)
        for package, preset, files in ((normal, "", []), (carrying, "sample", ["default-servers.json", "office.json"]),
                                       (only_office, "office", ["office.json"])):
            scripts = plain if package == normal else self.expanded_scripts(package)
            self.assertEqual([name for name in names(scripts) if name in ("default-servers.json", "office.json")], files)
            self.assertEqual([name for name in names(scripts) if name not in files], names(plain))
            for name in files:
                self.assertEqual((scripts / name).read_bytes(), (self.presets / preset / name).read_bytes())
                self.assertEqual((scripts / name).stat().st_mode & 0o777, 0o644)
        scripts = self.base / ("expanded-" + carrying.stem) / "Install.pkg/Scripts"
        for name in names(plain):
            self.assertEqual((scripts / name).read_bytes(), (plain / name).read_bytes(), name)
        # The login item belongs to the Mac, not to an account, and everybody can
        # reach the list of servers that postinstall puts into the support folder.
        modes = {}
        for line in subprocess.check_output(["lsbom", "-p", "fmUG", str(plain.parent / "Bom")], text=True).splitlines():
            path, mode, *owner = line.split("\t")
            modes[path] = (mode, owner)
        self.assertEqual(modes["./Library/LaunchAgents/net.openconnect-vpn.killswitch.gui.plist"], ("100644", ["root", "wheel"]))
        self.assertEqual(modes["./Library/Application Support/OpenConnect-GUI-KillSwitch"][0], "40755")
        self.assertNotIn("./Library/Application Support/OpenConnect-GUI-KillSwitch/net.openconnect-vpn.killswitch.gui.plist", modes)
        # The script that is packaged is the one the sandbox tests above run.
        self.assertEqual((scripts / "postinstall").read_bytes(), (ROOT / "scripts/installer/postinstall").read_bytes())

    def test_normal_package_with_a_preset_address_in_it_is_not_built(self):
        app = self.fixture_application()
        self.preset()
        (app / "Contents/Resources").mkdir()
        (app / "Contents/Resources/leftover.json").write_text('{"gateway":"vpn.preset.example.org"}')
        result = self.build_package(app)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preset sample", result.stderr)
        self.assertEqual(list((self.base / "dist").glob("*.pkg")), [])
        # The same application is accepted for the package that is meant to carry the list.
        result = self.build_package(app, "sample")
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])

    def test_release_build_gives_one_disk_image_per_preset_and_no_separate_package(self):
        # A build with a preset is published as one file for macOS: the disk
        # image. Its package exists only inside that image.
        app = self.fixture_application()
        self.preset()
        script = (ROOT / "scripts/build-macos.sh").read_text(encoding="utf-8")
        begin = "# -- packages and disk images: begin"
        end = "# -- packages and disk images: end --"
        self.assertEqual((script.count(begin), script.count(end)), (1, 1))
        part = script[script.index(begin):script.index(end)]
        # hdiutil is replaced: the image is a file that names its folder, and
        # the folder it was made from is kept next to this test's files.
        tools = self.base / "tools"
        tools.mkdir()
        images = self.base / "images"
        images.mkdir()
        (tools / "hdiutil").write_text(
            "#!/bin/sh\nset -eu\nsource=\nprevious=\nimage=\nfor word; do\n"
            "    if [ \"$previous\" = -srcfolder ]; then source=$word; fi\n    previous=$word\n    image=$word\ndone\n"
            "cp -R \"$source\" \"$OCGUI_TEST_IMAGES/$(basename \"$image\")\"\n"
            "printf '%s\\n' \"$(basename \"$image\")\" > \"$image\"\n")
        (tools / "hdiutil").chmod(0o755)
        dist = self.base / "dist"
        version = (ROOT / "VERSION").read_text().strip()
        prelude = "set -eu\nproject_dir={}\nrelease_version={}\ndist_dir={}\napp={}\nmkdir -p \"$dist_dir\"\n".format(
            *map(shlex.quote, (str(ROOT), version, str(dist), str(app))))
        environment = dict(self.env, PATH=str(tools) + os.pathsep + os.environ["PATH"], OCGUI_TEST_IMAGES=str(images),
                           OCGUI_DIST_DIR=str(self.base / "elsewhere"))
        result = subprocess.run(["/bin/sh", "-c", prelude + part], env=environment, capture_output=True, text=True,
                                timeout=600)
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        arch = subprocess.check_output(["uname", "-m"], text=True).strip()
        package = "OpenConnect-GUI-KillSwitch-Setup-" + arch + "-v" + version
        image = "OpenConnect-GUI-KillSwitch-" + arch + "-v" + version
        # Nothing else is left: no package of the preset, no working folder.
        self.assertEqual(sorted(path.name for path in dist.iterdir()), sorted([
            package + ".pkg", package + ".pkg.sha256", image + ".dmg", image + ".dmg.sha256",
            image + "-sample.dmg", image + "-sample.dmg.sha256"]))
        self.assertFalse((self.base / "elsewhere").exists())
        for name in (image + ".dmg", image + "-sample.dmg"):
            digest = hashlib.sha256((dist / name).read_bytes()).hexdigest()
            self.assertEqual((dist / (name + ".sha256")).read_text().split(), [digest, name])
        # The two images hold the same files around their package.
        inside = lambda name: sorted(str(path.relative_to(images / name)) for path in (images / name).rglob("*")
                                     if path.is_file() and path.suffix != ".pkg")
        self.assertEqual(inside(image + ".dmg"), inside(image + "-sample.dmg"))
        self.assertEqual([path.name for path in (images / (image + ".dmg")).glob("*.pkg")], [package + ".pkg"])
        self.assertEqual([path.name for path in (images / (image + "-sample.dmg")).glob("*.pkg")],
                         [package + "-sample.pkg"])
        self.assertEqual((images / (image + ".dmg") / (package + ".pkg")).read_bytes(),
                         (dist / (package + ".pkg")).read_bytes())
        carried = self.expanded_scripts(images / (image + "-sample.dmg") / (package + "-sample.pkg"))
        self.assertEqual((carried / "default-servers.json").read_bytes(),
                         (self.presets / "sample/default-servers.json").read_bytes())
        self.assertFalse((self.expanded_scripts(dist / (package + ".pkg")) / "default-servers.json").exists())


def nsis_words(line):
    """One line of an NSIS script split the way makensis does it."""
    words, index = [], 0
    while index < len(line):
        if line[index].isspace():
            index += 1
            continue
        if line[index] in ";#":
            break
        if line[index] in "\"'`":
            quote, start = line[index], index + 1
            index = start
            while True:
                if index >= len(line):
                    raise ValueError("unterminated " + quote + " in: " + line)
                if line.startswith("$\\", index):
                    index += 3
                    continue
                if line[index] == quote:
                    break
                index += 1
            words.append(line[start:index])
            index += 1
        else:
            start = index
            while index < len(line) and not line[index].isspace():
                index += 1
            words.append(line[start:index])
    return words


class WindowsInstallerScriptTest(unittest.TestCase):
    """The NSIS script cannot be compiled outside Windows; these read it."""

    def setUp(self):
        self.script = (ROOT / "nsis/windows-killswitch.nsi").read_bytes()
        self.text = self.script.decode("utf-8")
        self.lines = [nsis_words(line) for line in self.text.splitlines()]
        self.strings = {}
        for line in (ROOT / "nsis/windows-killswitch-strings.nsh").read_text(encoding="utf-8").splitlines():
            words = nsis_words(line)
            if words:
                self.assertEqual((words[0], len(words)), ("LangString", 4), line)
                self.strings.setdefault(words[1], {})[words[2]] = words[3]

    def section(self, start, end):
        begin = self.text.index(start)
        return self.text[begin:self.text.index(end, begin)]

    def test_script_is_ascii_and_its_texts_are_read_as_utf8(self):
        # Without a byte-order mark makensis reads a script in the code page of
        # the build machine; Cyrillic in it would depend on that machine.
        self.script.decode("ascii")
        self.assertEqual(self.lines[0], ["Unicode", "true"])
        self.assertIn(["!include", "/CHARSET=UTF8", "windows-killswitch-strings.nsh"], self.lines)

    def test_every_text_has_english_and_russian(self):
        self.assertGreater(len(self.strings), 10)
        for name, texts in self.strings.items():
            with self.subTest(name):
                self.assertEqual(sorted(texts), ["${LANG_ENGLISH}", "${LANG_RUSSIAN}"])
                texts["${LANG_ENGLISH}"].encode("ascii")
                self.assertRegex(texts["${LANG_RUSSIAN}"], "[а-яё]")
                for text in texts.values():
                    # A lone $ or a quote would end or change the string for makensis.
                    self.assertNotRegex(text, r'["$]')
                    self.assertLess(len(text), 900)

    def test_everything_the_installer_says_comes_from_those_texts(self):
        used = set(re.findall(r"\$\(([A-Za-z0-9]+)\)", self.text))
        self.assertEqual(used, set(self.strings))
        said = [words for words in self.lines if words and words[0] in ("MessageBox", "DetailPrint", "Section")]
        self.assertGreater(len([words for words in said if words[0] == "MessageBox"]), 9)
        for words in said:
            text = words[2] if words[0] == "MessageBox" else words[1]
            if words[0] == "Section" and (text == "Uninstall" or text.startswith("-")):
                continue  # not shown to the user
            with self.subTest(" ".join(words)):
                self.assertRegex(text, r"\A\$\([A-Za-z0-9]+\)\Z")

    def test_no_program_writes_into_the_list_of_details(self):
        # icacls answered in the OEM code page, one line per file: unreadable
        # in the details of a Unicode installer on a Russian Windows.
        self.assertNotIn("ExecToLog", self.text)
        calls = [words for words in self.lines if words and words[0].startswith("nsExec::")]
        self.assertEqual(calls, [["nsExec::ExecToStack", "/OEM", "${COMMAND}"]])
        for words in self.lines:
            if words[:1] == ["!insertmacro"] and words[1] == "Run" and "icacls.exe" in words[4]:
                self.assertTrue(words[4].endswith(" /Q"), words[4])
        # The log is appended to, not written over from its first byte.
        log = self.section("Function ${UN}LogCommand", "FunctionEnd")
        self.assertLess(log.index("FileSeek $R8 0 END"), log.index("FileWrite"))

    def test_the_log_of_the_installer_does_not_grow_without_end(self):
        # Every command of every installation adds to it. The function that
        # does so is carried out here as it is written, with a file of the test.
        body = [words for words in map(nsis_words, self.section("Function ${UN}LogCommand", "FunctionEnd").splitlines()[1:]) if words]
        log = pathlib.Path(tempfile.mkdtemp(prefix="ocgui-installer-log-")) / "installer.log"
        self.addCleanup(shutil.rmtree, log.parent)

        def run(title, code, output):
            values = {"$R7": title, "$0": code, "$2": output}
            text = lambda words: re.sub(r"\$\\r\$\\n", "\r\n", re.sub(r"\$(R\d|\d)", lambda name: str(values[name.group(0)]), words))
            skipping, file, errors = [], None, False
            for words in body:
                if words[0] in ("${If}", "${IfNot}"):
                    if words[1] == "${Errors}":
                        met = errors
                    else:
                        self.assertEqual(words[2], ">")
                        met = int(values[words[1]]) > int(words[3])
                    skipping.append(any(skipping) or met == (words[0] == "${IfNot}"))
                elif words[0] == "${EndIf}":
                    skipping.pop()
                elif any(skipping):
                    continue
                elif words[0] == "ClearErrors":
                    errors = False
                elif words[0] == "FileOpen":
                    self.assertEqual((words[1], words[2]), ("$R8", "$INSTDIR\\installer.log"))
                    # "a" of NSIS: for reading and writing, from the first byte, the contents kept.
                    file = open(log, {"a": "r+b" if log.exists() else "w+b", "w": "w+b"}[words[3]])
                elif words[0] == "FileSeek":
                    self.assertEqual(words[1:4], ["$R8", "0", "END"])
                    values[words[4]] = file.seek(0, os.SEEK_END)
                elif words[0] == "FileWrite":
                    file.write(text(words[2]).encode())
                elif words[0] == "FileClose":
                    file.close()
                else:
                    self.fail(" ".join(words))
            self.assertEqual(skipping, [])

        output = "processed file: C:\\Program Files\\OpenConnect-GUI-KillSwitch\\file\r\n" * 100
        largest = 0
        for number in range(400):
            run(f"Command {number}", 0, output)
            largest = max(largest, log.stat().st_size)
        self.assertGreater(400 * len(output), 3 * 512 * 1024)
        self.assertGreater(largest, 512 * 1024)
        self.assertLessEqual(largest, 512 * 1024 + len(output) + 100)
        written = log.read_bytes()
        self.assertTrue(written.endswith(b"Command 399: exit=0\r\n" + output.encode() + b"\r\n"))
        self.assertTrue(written.startswith(b"Command "))  # a whole entry begins the new file

    def test_update_closes_the_interface_itself_before_the_service_is_touched(self):
        main = self.section('Section "$(SecMain)" Main', "SectionEnd")
        order = [main.index(mark) for mark in (
            'File "${STAGE}\\close-interface.exe"', '!insertmacro CloseInterface ""', "$(MsgInterfaceNotClosed)",
            "Abort", "--stop-service", 'File /r "${STAGE}\\*"', '"Install the service"')]
        self.assertEqual(order, sorted(order))
        # A fresh installation has nothing to close and nothing to stop.
        self.assertLess(main.index('IfFileExists "$INSTDIR\\openconnect-gui.exe" 0 fresh'), order[0])
        self.assertLess(order[4], main.index("fresh:"))
        # The old way, "close the interface and retry", is gone from the installer.
        self.assertNotIn("--check-interface-closed", main)

    def test_an_installed_program_can_be_updated_replaced_or_removed(self):
        self.assertLess(self.text.index("MUI_PAGE_WELCOME"), self.text.index("Page custom ChoicePage ChoicePageLeave"))
        self.assertLess(self.text.index("Page custom ChoicePage"), self.text.index("MUI_PAGE_COMPONENTS"))
        page = self.section("Function ChoicePage\n", "FunctionEnd")
        self.assertIn("!define MUI_COMPONENTSPAGE_NODESC", self.text)
        # A computer without the program sees no question.
        self.assertIn('${IfNot} ${FileExists} "$INSTDIR\\Uninstall.exe"\n    Abort', page)
        leave = self.section("Function ChoicePageLeave", "FunctionEnd")
        self.assertLess(leave.index("Call OfferEverything"), leave.index("Call KeepEarlierChoices"))
        self.assertIn("Quit", leave[:leave.index("Call OfferEverything")])
        # Silent: an update, as before; "/CLEAN" asks for the other one.
        begin = self.section("Function .onInit", "FunctionEnd")
        self.assertLess(begin.index('StrCpy $Choice "update"'), begin.index('${GetOptions} $R0 "/CLEAN" $R1'))
        # The installed version removes itself, before anything of the new one
        # is there, and a failure of it stops the installation.
        main = self.section('Section "$(SecMain)" Main', "SectionEnd")
        self.assertLess(main.index("Call RemoveInstalledProgram"), main.index("$(StatusClosing)"))
        clean = self.section("Function RemoveInstalledProgram", "FunctionEnd")
        order = [clean.index(mark) for mark in ('!insertmacro CloseInterface ""', '"$INSTDIR\\close-interface.exe" --forget-user',
                 'SetOutPath "$PLUGINSDIR"', 'CopyFiles /SILENT "$INSTDIR\\Uninstall.exe"', "/S _?=$INSTDIR", "$(MsgNotRemoved)")]
        self.assertEqual(order, sorted(order))
        self.assertIn("SetErrorLevel 1\n    Abort", clean[clean.index("$(MsgNotRemoved)"):])
        # Removing the program alone keeps the servers and passwords of people.
        begin = self.section("Function un.onInit", "FunctionEnd")
        self.assertLess(begin.index("StrCpy $ForgetUser 0"), begin.index('"/USERDATA"'))
        uninstall = self.section('Section "Uninstall"', "SectionEnd")
        self.assertIn('${If} $ForgetUser == 1\n  ${AndIf} ${FileExists} "$INSTDIR\\close-interface.exe"', uninstall)
        self.assertLess(uninstall.index("--forget-user"), uninstall.index("--uninstall-service"))

    def test_what_is_forgotten_has_the_names_the_program_uses(self):
        helper = (ROOT / "nsis/close-interface.cpp").read_text(encoding="utf-8")
        store = (ROOT / "src/SecretStoreWin.cpp").read_text(encoding="utf-8")
        self.assertIn('kService[] = L"OpenConnect-GUI-KillSwitch/vpn-password"', store)
        self.assertIn('CredEnumerateW(L"OpenConnect-GUI-KillSwitch/vpn-password*"', helper)
        settings = (ROOT / "src/OcSettings.h").read_text(encoding="utf-8")
        self.assertIn('"OpenConnect-GUI Team"', settings)
        self.assertIn('"OpenConnect-GUI-KillSwitch"', settings)
        self.assertIn('L"Software\\\\OpenConnect-GUI Team\\\\OpenConnect-GUI-KillSwitch"', helper)

    def test_no_file_in_use_is_passed_over_in_silence(self):
        main = self.section('Section "$(SecMain)" Main', "SectionEnd")
        order = [main.index(mark) for mark in (
            '"$INSTDIR\\openconnect-gui.exe" --stop-service', 'FileOpen $3 "$INSTDIR\\openconnect-gui.exe" a',
            "  fresh:\n", "SetOverwrite try", "  copy_files:\n", 'File /r "${STAGE}\\*"', "SetOverwrite on")]
        self.assertEqual(order, sorted(order))
        copying = main[main.index("  copy_files:\n"):main.index("SetOverwrite on")]
        self.assertIn('ClearErrors\n  File /r "${STAGE}\\*"\n  ${If} ${Errors}\n', copying)
        for part in (main[main.index("  program_in_use:\n"):main.index("  fresh:\n")], copying):
            # The old service runs again, and the installer says that it has failed.
            end = [part.index(mark) for mark in ("--install-service", 'MessageBox MB_ICONSTOP "$(MsgFilesInUse)" /SD IDOK',
                                                 "SetErrorLevel 1", "    Abort\n")]
            self.assertEqual(end, sorted(end))
        service = (ROOT / "src/WindowsSystemService.cpp").read_text(encoding="utf-8")
        stop = service[service.index("bool stopService(SC_HANDLE service)"):]
        self.assertLess(stop.index("serviceProcess(service)"), stop.index("SERVICE_CONTROL_STOP"))
        self.assertLess(stop.index("== SERVICE_STOPPED"), stop.index("WaitForSingleObject(process.value"))

    def test_removal_closes_the_interface_itself_before_the_service_is_touched(self):
        removal = self.section('Section "Uninstall"', "SectionEnd")
        order = [removal.index(mark) for mark in (
            '!insertmacro CloseInterface "un."', "$(MsgInterfaceNotClosed)", "Abort", "--uninstall-service", "RMDir /r")]
        self.assertEqual(order, sorted(order))

    def test_closing_reports_failure_and_only_reopens_what_it_closed(self):
        close = self.section("!macro CloseInterface UN", "!macroend")
        self.assertIn('"$INSTDIR\\close-interface.exe" "$INSTDIR\\openconnect-gui.exe"', close)
        # 10 and 11 are the two "closed" answers; anything else stays a failure.
        self.assertEqual(re.findall(r"\$\{(?:Else)?If\} \$0 == (\d+)", close), ["10", "11"])
        again = self.section('Section "-Open the interface again"', "SectionEnd")
        self.assertIn("${If} $InterfaceWasOpen == 1", again)
        self.assertIn('close-interface.exe" --start "$INSTDIR\\openconnect-gui.exe"', again)
        self.assertNotIn("Abort", again)
        self.assertGreater(self.text.index(again), self.text.index('Section "$(SecStartup)" Startup'))

    def test_only_the_login_item_starts_without_a_window(self):
        run_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        login = [words for words in self.lines if words[:3] == ["WriteRegStr", "HKLM", run_key]]
        self.assertEqual(login, [["WriteRegStr", "HKLM", run_key, "OpenConnectKillSwitch",
                                  '$\\"$INSTDIR\\openconnect-gui.exe$\\" --autostart']])
        shortcuts = [words for words in self.lines if words[:1] == ["CreateShortCut"] and words[2].endswith("openconnect-gui.exe")]
        self.assertEqual([words[1:] for words in shortcuts], [
            ["$SMPROGRAMS\\OpenConnect Kill Switch\\OpenConnect.lnk", "$INSTDIR\\openconnect-gui.exe"],
            ["$DESKTOP\\OpenConnect.lnk", "$INSTDIR\\openconnect-gui.exe"]])
        # After an update the window comes back, except after a silent one.
        again = self.section('Section "-Open the interface again"', "SectionEnd")
        quietly = again.index('openconnect-gui.exe" --tray')
        self.assertLess(again.index("${If} ${Silent}"), quietly)
        self.assertLess(quietly, again.index("${Else}"))
        helper = (ROOT / "nsis/close-interface.cpp").read_text()
        self.assertIn('lstrcmpW(argv[3], L"--tray") == 0', helper)
        self.assertIn('quietly ? L" --tray" : L""', helper)
        # The login item of macOS says the same.
        with open(ROOT / "scripts/installer/net.openconnect-vpn.killswitch.gui.plist", "rb") as plist:
            agent = plistlib.load(plist)
        self.assertEqual(agent["ProgramArguments"][-2:], ["--args", "--autostart"])

    def test_desktop_shortcut_is_offered_once_and_removed_with_the_program(self):
        shortcut = "$DESKTOP\\OpenConnect.lnk"
        self.assertIn('Section "$(SecDesktop)" Desktop', self.text)  # chosen unless the person says no
        settle = self.section('Section "-Settle the desktop shortcut"', "SectionEnd")
        # Never a file of that name that this installer did not make: the mark
        # says 1 only where the shortcut was made here.
        self.assertRegex(settle, r'\$\{If\} \$0 == 0\n  \$\{AndIf\} \$1 == "1"\n    Delete "\$DESKTOP')
        self.assertLess(settle.index("ReadRegStr $1"), settle.index("WriteRegStr"))
        self.assertIn('"DesktopShortcut" "$0"', settle)
        removal = self.section('Section "Uninstall"', "SectionEnd")
        order = [removal.index(mark) for mark in ('"DesktopShortcut"', '${If} $0 == "1"', 'Delete "' + shortcut + '"', "DeleteRegKey HKLM")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(self.text.count('Delete "' + shortcut + '"'), 2)

    def test_an_update_keeps_what_was_switched_off(self):
        start = self.section("Function .onInit", "FunctionEnd")
        # The registry view and the folder come first: the choices are read there.
        order = [start.index(mark) for mark in ("SetRegView 64", "SetShellVarContext all", "StrCpy $INSTDIR", "Call KeepEarlierChoices")]
        self.assertEqual(order, sorted(order))
        keep = self.section("Function KeepEarlierChoices", "FunctionEnd")
        # A new computer gets everything, and so does one where the first
        # installation stopped half-way: only a finished one is asked.
        self.assertLess(keep.index('"DisplayVersion"'), keep.index("Return"))
        self.assertLess(keep.index("Return"), keep.index('CurrentVersion\\Run"'))
        main = self.section('Section "$(SecMain)" Main', "SectionEnd")
        self.assertGreater(main.index('"DisplayVersion"'), main.rindex("Abort"))
        self.assertGreater(main.index('DeleteRegValue HKLM "Software\\Microsoft\\Windows\\CurrentVersion\\Run"'), main.rindex("Abort"))
        self.assertEqual(re.findall(r"SectionSetFlags \$\{(\w+)\}", keep), ["Startup", "Desktop"])
        # Numbers of sections exist only after the sections.
        self.assertGreater(self.text.index("Function KeepEarlierChoices"), self.text.index('Section "$(SecDesktop)" Desktop'))

    def test_interface_and_closing_program_share_one_event_name(self):
        helper = (ROOT / "nsis/close-interface.cpp").read_text()
        service = (ROOT / "src/WindowsSystemService.cpp").read_text()
        main = (ROOT / "src/main.cpp").read_text()
        for source in (helper, service):
            self.assertIn('#include "WindowsInterfaceQuit.h"', source)
            self.assertIn("OCGUI_INTERFACE_QUIT_EVENT_PREFIX", source)
        self.assertIn("OpenEventW(EVENT_MODIFY_STATE", helper)
        # Asked by the installer, the interface exits without the paths that ask or disconnect.
        asked = main[main.index("WindowsSystemService::interfaceQuitEvent()"):main.index("#endif", main.index("WindowsSystemService::interfaceQuitEvent()"))]
        self.assertIn("app.exit(0)", asked)
        for other in ("quit()", "close()", "actionQuit", "disconnect"):
            self.assertNotIn(other, asked)

    def test_an_office_policy_is_installed_by_the_program_and_never_stops_the_installer(self):
        main = self.section('Section "$(SecMain)" Main', "SectionEnd")
        part = self.section("  ; office.json says how", '  DetailPrint "$(StatusService)"')
        self.assertNotRegex(part, "Abort|SetErrorLevel|CopyFiles")
        # The files are protected before a file in this folder is believed, and
        # the service starts after it. The one next to the installer comes first.
        order = [main.index(mark) for mark in (
            'File /r "${STAGE}\\*"', "icacls.exe", '--office-policy-install "$EXEDIR\\office.json"',
            '--office-policy-install "$PLUGINSDIR\\office.json"', '"Install the service"')]
        self.assertEqual(order, sorted(order))
        # The one inside is unpacked and used only if the other was not taken.
        carried = part[part.index("!ifdef PRESET_OFFICE\n"):part.index("!endif")]
        inside = [carried.index(mark) for mark in ("${If} $0 != 0", "InitPluginsDir",
                  'File "/oname=$PLUGINSDIR\\office.json" "${PRESET_OFFICE}"', "--office-policy-install")]
        self.assertEqual(inside, sorted(inside))
        self.assertLess(part.index("StrCpy $0 1"), part.index("${If}"))
        self.assertEqual((self.text.count("PRESET_OFFICE\n") + self.text.count("${PRESET_OFFICE}"), self.text.count("PRESET_OFFICE_ROOM")), (2, 2))
        # The room for one is replaced byte by byte, so it is not compressed;
        # everything after it is again. Empty, it is no file for the program.
        room = part[part.index("!ifdef PRESET_OFFICE_ROOM"):]
        inside = [room.index(mark) for mark in ("${If} $0 != 0", "InitPluginsDir", "SetCompress off",
                  'File "/oname=$PLUGINSDIR\\office.json" "${PRESET_OFFICE_ROOM}"', "SetCompress auto", "FileRead", "StrCpy $2 $2 17",
                  '${If} $2 != "OCGUI-OFFICE-ROOM"', "--office-policy-install")]
        self.assertEqual(inside, sorted(inside))
        self.assertEqual(self.text.count("SetCompress"), 2)
        tool = PRESET_TOOL.read_text(encoding="utf-8")
        self.assertIn('ROOM = b"OCGUI-OFFICE-ROOM\\n"', tool)
        self.assertEqual(len("OCGUI-OFFICE-ROOM"), 17)
        # Whichever it is, the program keeps a copy the settings can put back.
        self.assertEqual(re.findall(r'--office-policy-install "[^"]*"(.*)', self.text), [" --from-installer'"] * 3)
        # Uninstalling takes the whole folder; nothing in the installer removes it before.
        self.assertIn('RMDir /r "$INSTDIR"', self.section('Section "Uninstall"', "SectionEnd"))
        self.assertNotRegex(self.text, r"Delete .*office\.json")

    def test_windows_build_gives_each_preset_installer_its_own_files(self):
        """The loop of build-windows.sh with a makensis that writes down its arguments."""
        build = (ROOT / "scripts/build-windows.sh").read_text(encoding="utf-8")
        loop = build[build.index("for preset in "):build.index("done\n") + len("done\n")]
        with tempfile.TemporaryDirectory(prefix="ocgui windows build ") as folder:
            base = pathlib.Path(folder)
            for name, files in (("both", ("default-servers.json", "office.json")), ("list", ("default-servers.json",)),
                                ("office", ("office.json",))):
                (base / "presets" / name).mkdir(parents=True)
                for file in files:
                    (base / "presets" / name / file).write_text(office() if file == "office.json" else json.dumps(SAMPLE_LIST))
            (base / "makensis").write_text('#!/bin/sh\nfor word; do printf "%s\\n" "$word"; done >> "$CALLS"\necho >> "$CALLS"\n')
            (base / "cygpath").write_text('#!/bin/sh\nprintf "W:%s\\n" "$2"\n')
            for tool in ("makensis", "cygpath"):
                (base / tool).chmod(0o755)
            environment = dict(os.environ, OCGUI_PRESETS_DIR=str(base / "presets"), CALLS=str(base / "calls"),
                               PATH=str(base) + os.pathsep + os.environ["PATH"])
            (base / "build").mkdir()
            result = subprocess.run(["/bin/sh", "-c", "set -eu\nversion=1.2.3 stage='" + str(base) + "/stage' project_dir='" + str(base)
                                     + "' installer='" + str(base) + "/Setup'\n" + loop], cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = [call.splitlines() for call in (base / "calls").read_text().strip().split("\n\n")]
            real = base.resolve()
            for (name, files), call in zip((("both", ("SERVERS", "OFFICE")), ("list", ("SERVERS",)), ("office", ("OFFICE",))), calls):
                source = {"SERVERS": "default-servers.json", "OFFICE": "office.json"}
                room = [] if "OFFICE" in files else ["-DPRESET_OFFICE_ROOM=W:" + str(base / "build/office-room.json")]
                self.assertEqual(call, ["-DVERSION=1.2.3", "-DSTAGE=W:" + str(base / "stage"),
                                        *["-DPRESET_" + file + "=W:" + str(real / "presets" / name / source[file]) for file in files], *room,
                                        "-DOUTFILE=W:" + str(base / "Setup") + "-" + name + ".exe", "nsis/windows-killswitch.nsi"])
            self.assertEqual(len(calls), 3)
            self.assertEqual(len((base / "build/office-room.json").read_bytes()), 16384)

    def test_preset_list_is_installed_before_a_list_next_to_the_installer(self):
        main = self.section('Section "$(SecMain)" Main', "SectionEnd")
        carried = main.index('!ifdef PRESET_SERVERS\n    File "/oname=default-servers.json" "${PRESET_SERVERS}"\n  !endif')
        self.assertLess(main.index('File /r "${STAGE}\\*"'), carried)
        self.assertLess(carried, main.index('CopyFiles /SILENT "$EXEDIR\\default-servers.json" "$INSTDIR\\default-servers.json"'))

    def test_windows_build_makes_the_closing_program_and_the_preset_installers(self):
        build = (ROOT / "scripts/build-windows.sh").read_text()
        order = [build.index(mark) for mark in (
            'nsis/close-interface.cpp -o "$stage/close-interface.exe"', 'package-windows.py "$stage" --dependencies',
            'preset-builds.py check-clean "$stage"', '-DOUTFILE="$(cygpath -w "$installer.exe")"',
            "for preset in $(python3 scripts/preset-builds.py list)", '-DPRESET_SERVERS=',
            '-DOUTFILE="$(cygpath -w "$installer-$preset.exe")"')]
        self.assertEqual(order, sorted(order))
        # Only the preset installers are compiled with a list inside.
        self.assertEqual((build.count("-DPRESET_SERVERS="), build.count("-DPRESET_OFFICE=")), (1, 1))
        # They are uploaded as an artifact of their own, apart from the release files.
        workflow = (ROOT / ".github/workflows/windows.yml").read_text()
        self.assertIn("name: windows-x64-preset-installers", workflow)
        self.assertEqual(workflow.count("            dist/*-windows-x64-v*-*.exe\n"), 1)
        self.assertEqual(workflow.count("            !dist/*-windows-x64-v*-*.exe\n"), 1)
        smoke = (ROOT / "tests/windows_smoke.py").read_text()
        self.assertIn("'OpenConnect-GUI-KillSwitch-Setup-windows-x64-v'+version+'.exe'", smoke)
        self.assertNotIn("glob('*Setup-windows-x64-*.exe')", smoke)


class PreviewStartTest(unittest.TestCase):
    """src/main.cpp is part of no test program; this reads it."""

    def test_preview_never_reaches_the_password_store_of_the_system(self):
        main = (ROOT / "src/main.cpp").read_text(encoding="utf-8")
        # One place replaces the store, for the preview only, before the window
        # (the first user of the store) exists.
        self.assertEqual(main.count("SecretStore::setBackendForTests("), 1)
        replaced = main.index("if (preview) SecretStore::setBackendForTests(std::make_shared<NoSecretStore>());")
        self.assertLess(main.index("QtSingleApplication app(argc, argv);"), replaced)
        self.assertLess(replaced, main.index("MainWindow mainWindow("))
        # The store it gets keeps nothing, returns nothing and never asks.
        store = main[main.index("class NoSecretStore : public SecretStore::Backend"):main.index("int main(")]
        for line in ("bool available() const override { return false; }",
                     "bool save(const QString&, const QString&, QString*) override { return false; }",
                     "bool has(const QString&) const override { return false; }",
                     "void remove(const QString&) override {}",
                     "done(SecretStore::Result::Unavailable, {}, {});"):
            self.assertIn(line, store)

    def test_a_person_gets_the_window_and_the_login_item_does_not(self):
        main = (ROOT / "src/main.cpp").read_text(encoding="utf-8")
        self.assertIn('atSignIn |= arg == "--autostart";', main)
        self.assertIn('iconOnly |= arg == "--tray";', main)
        for option in ("autostart", "tray"):  # an unknown one would end the program
            self.assertIn('parser.addOption({"' + option + '",', main)
        self.assertIn("if (!mainWindow.startsHidden(atSignIn, iconOnly) || preview)\n        mainWindow.show();", main)
        # macOS must not reopen the application by itself, without that word.
        self.assertIn("if (!preview) leaveSignInToTheLoginItem();", main)
        self.assertIn("disableRelaunchOnLogin", (ROOT / "src/MacRelaunch.mm").read_text())
        # A second start brings the running copy forward, unless it is the login item.
        second = main[main.index("if (app.isRunning() && !preview) {"):main.index("app.setApplicationDisplayName(")]
        self.assertEqual(second.count('app.sendMessage("Wake up!");'), 2)
        self.assertIn('if (!atSignIn && !iconOnly) app.sendMessage("Wake up!");', second)
        windows = second[second.index("#else"):]
        order = [windows.index(mark) for mark in
                 ("if (atSignIn || iconOnly) return 0;", "AllowSetForegroundWindow(ASFW_ANY);", 'app.sendMessage("Wake up!");')]
        self.assertEqual(order, sorted(order))


class WindowsTestProgramsTest(unittest.TestCase):
    """The test programs for Windows are linked nowhere but there; this reads their lists."""

    def test_whoever_carries_the_service_carries_what_it_calls(self):
        service = (ROOT / "src/WindowsSystemService.cpp").read_text(encoding="utf-8")
        # The log that changes its file has a source of its own.
        self.assertIn("ServiceLog::follow(", service)
        lists = [found.split() for found in re.findall(r"(?:add_executable|target_sources)\(([^)]*)\)", (ROOT / "tests/CMakeLists.txt").read_text(encoding="utf-8"))
                 if "WindowsSystemService.cpp" in found]
        self.assertGreaterEqual(len(lists), 11)
        for sources in lists:
            with self.subTest(sources[0]):
                self.assertIn("../src/ServiceLog.cpp", sources)


if __name__ == "__main__":
    unittest.main()
