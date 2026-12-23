#!/usr/bin/env python3
"""Sandbox installer scripts: no real launchd, process, PF or system-path writes."""
import hashlib
import json
import os
import pathlib
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class InstallerScriptsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="ocgui-installer-fixture-")
        self.addCleanup(self.directory.cleanup)
        self.base = pathlib.Path(self.directory.name)
        self.calls = self.base / "calls.txt"
        self.env = dict(os.environ, TEST_OS="27.2.1", TEST_ARCH="arm64", TEST_ARM64_HW="1", FAIL="")
        self.stub = self.base / "command"
        self.stub.write_text("""#!/bin/sh
printf '%s\\n' "$*" >> 'CALLS'
case "$1" in
 sw_vers) printf '%s\\n' "$TEST_OS" ;;
 uname) printf '%s\\n' "$TEST_ARCH" ;;
 sysctl) if [ -n "$TEST_ARM64_HW" ]; then printf '%s\\n' "$TEST_ARM64_HW"; else exit 1; fi ;;
 stat) printf '501\\n' ;;
 id) printf 'fixtureuser\\n' ;;
 dscl) printf 'NFSHomeDirectory: HOME\\n' ;;
 plist) case "$3" in *CFBundleIdentifier*) echo net.openconnect-vpn.gui.killswitch.boot ;; *) echo 1.2.2 ;; esac ;;
 launchctl) if [ "$FAIL" = service-bootstrap ] && [ "$2" = bootstrap ] && [ "$3" = system ]; then exit 5; fi ;;
 binary)
  if [ "$2" = --check-storage ] && [ "$FAIL" = storage ]; then exit 42; fi
  if [ "$2" = --prepare-boot ] && [ "$FAIL" = boot ]; then exit 33; fi
  if [ "$2" = --boot-guard ] && [ "$FAIL" = boot ]; then exit 34; fi
  if [ "$2" = --service-ready ] && [ "$FAIL" = ready ]; then exit 1; fi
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
        (self.base / "home/Library/LaunchAgents").mkdir(parents=True)
        script = (ROOT / "scripts/installer/postinstall").read_text()
        script = script.replace("/Library/Application Support/OpenConnect-GUI-KillSwitch", str(support))
        script = script.replace("/Library/PrivilegedHelperTools/OpenConnect-KillSwitch", str(self.base / "helper"))
        script = script.replace("/Library/LaunchDaemons", str(self.base / "daemons"))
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

    def test_login_agent_is_written_with_the_desktop_users_rights(self):
        result, calls = self.postinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        written = [line for line in calls.splitlines() if "net.openconnect-vpn.killswitch.gui.plist" in line
                   and " install " in line]
        self.assertEqual(len(written), 1, calls)
        self.assertTrue(written[0].startswith("sudo -u fixtureuser "), written[0])
        self.assertNotIn(" -o ", written[0])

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

PRESET_TOOL = ROOT / "scripts/preset-builds.py"
# Addresses of the documentation ranges only: no real server is named in a test.
SAMPLE_LIST = {"selected": "Sample", "servers": [{"name": "Sample", "gateway": "vpn.preset.example.org"}]}


class PresetBuildsTest(unittest.TestCase):
    """Installers that carry a list of servers: presets/<name>/default-servers.json."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="ocgui-preset-fixture-")
        self.addCleanup(self.directory.cleanup)
        self.base = pathlib.Path(self.directory.name)
        self.presets = self.base / "presets"
        self.presets.mkdir()
        self.env = dict(os.environ, OCGUI_PRESETS_DIR=str(self.presets), OCGUI_DIST_DIR=str(self.base / "dist"))

    def preset(self, name="sample", document=SAMPLE_LIST):
        (self.presets / name).mkdir()
        (self.presets / name / "default-servers.json").write_text(json.dumps(document, ensure_ascii=False),
                                                                    encoding="utf-8")

    def tool(self, *arguments, env=None):
        return subprocess.run([sys.executable, str(PRESET_TOOL), *map(str, arguments)], env=env or self.env,
                              capture_output=True, text=True, timeout=120)

    def test_presets_are_the_directories_that_hold_a_list(self):
        self.preset("beta")
        self.preset("alpha")
        (self.presets / "notes").mkdir()
        result = self.tool("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["alpha", "beta"])
        self.assertEqual(self.tool("file", "beta").stdout.strip(),
                         str((self.presets / "beta/default-servers.json").resolve()))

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

    def test_preset_package_carries_the_list_and_the_normal_one_does_not(self):
        app = self.fixture_application()
        self.preset(document=dict(SAMPLE_LIST, servers=[{"name": "Пример", "gateway": "vpn.preset.example.org"}],
                                  selected="Пример"))
        version = (ROOT / "VERSION").read_text().strip()
        arch = subprocess.check_output(["uname", "-m"], text=True).strip()
        for preset in ((), ("sample",)):
            result = self.build_package(app, *preset)
            self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        dist = self.base / "dist"
        normal = dist / ("OpenConnect-GUI-KillSwitch-Setup-" + arch + "-v" + version + ".pkg")
        carrying = dist / ("OpenConnect-GUI-KillSwitch-Setup-" + arch + "-v" + version + "-sample.pkg")
        self.assertEqual(sorted(path.name for path in dist.glob("*.pkg")), [carrying.name, normal.name])
        self.assertTrue((dist / (carrying.name + ".sha256")).is_file())
        scripts = self.expanded_scripts(carrying)
        self.assertEqual((scripts / "default-servers.json").read_bytes(),
                         (self.presets / "sample/default-servers.json").read_bytes())
        plain = self.expanded_scripts(normal)
        self.assertFalse((plain / "default-servers.json").exists())
        # Apart from the list the two packages run the same scripts.
        # ("._" files hold the extended attributes pkgbuild found; no content of ours.)
        names = lambda folder: sorted(path.name for path in folder.iterdir() if not path.name.startswith("._"))
        self.assertEqual([name for name in names(scripts) if name != "default-servers.json"], names(plain))
        for name in names(plain):
            self.assertEqual((scripts / name).read_bytes(), (plain / name).read_bytes(), name)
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

    def test_update_closes_the_interface_itself_before_the_service_is_touched(self):
        main = self.section('Section "$(SecMain)" Main', "SectionEnd")
        order = [main.index(mark) for mark in (
            'File "${STAGE}\\close-interface.exe"', '!insertmacro CloseInterface ""', "$(MsgInterfaceNotClosed)",
            "Abort", "--stop-service", 'File /r "${STAGE}\\*"', "--install-service")]
        self.assertEqual(order, sorted(order))
        # A fresh installation has nothing to close and nothing to stop.
        self.assertLess(main.index('IfFileExists "$INSTDIR\\openconnect-gui.exe" 0 fresh'), order[0])
        self.assertLess(order[4], main.index("fresh:"))
        # The old way, "close the interface and retry", is gone from the installer.
        self.assertNotIn("--check-interface-closed", main)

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
        self.assertEqual(build.count("-DPRESET_SERVERS="), 1)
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


if __name__ == "__main__":
    unittest.main()
