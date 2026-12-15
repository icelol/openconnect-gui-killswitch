#!/usr/bin/env python3
"""Validate release source without macOS, credentials or network access."""
import pathlib
import plistlib
import re
import subprocess
import xml.etree.ElementTree as ET

root = pathlib.Path(__file__).resolve().parent.parent
version = (root / "VERSION").read_text().strip()
assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Invalid VERSION"
distribution = ET.parse(root / "scripts/installer/Distribution.xml").getroot()
for package in distribution.findall("pkg-ref"):
    assert package.attrib["version"] == version, "Installer version differs from VERSION"
assert "v" + version in distribution.findtext("title"), "Installer title has wrong version"
# Filled from the payload at build time; a literal value here could disagree
# with the binaries that are actually packaged.
assert distribution.find("options").attrib.get("hostArchitectures") == "@OCGUI_PAYLOAD_ARCHS@", \
    "Installer must declare payload architectures so scripts run natively"
assert distribution.find("volume-check/allowed-os-versions/os-version").attrib.get("min") == "@OCGUI_MINIMUM_MACOS@", \
    "Installer must reject an unsupported macOS before extraction"
# Every bundled macOS library is built from these pinned inputs.
import json
dependencies = json.loads((root / "scripts/macos-dependencies.json").read_text())
assert re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", dependencies["minimum_macos"]), "Invalid minimum macOS"
assert dependencies["vpnc_script"]["url"].startswith("https://"), "Insecure vpnc-script URL"
assert re.fullmatch(r"[a-f0-9]{64}", dependencies["vpnc_script"]["sha256"]), "Invalid vpnc-script SHA-256"
assert re.fullmatch(r"[a-f0-9]{64}", dependencies["vpnc_script"]["patched_sha256"]), "Invalid patched vpnc-script SHA-256"
assert (root / dependencies["vpnc_script"]["patch"]).is_file(), "vpnc-script patch is missing"
names = [component["name"] for component in dependencies["components"]]
assert len(names) == len(set(names)), "Duplicate macOS dependency"
for component in dependencies["components"]:
    assert component["files"] and component["sources"], "Incomplete macOS dependency: " + component["name"]
    for source in component["sources"]:
        assert source["url"].startswith("https://"), "Insecure source URL: " + component["name"]
        assert re.fullmatch(r"[a-f0-9]{64}", source["sha256"]), "Invalid source SHA-256: " + component["name"]
for folder in ("src", "scripts", "tests"):
    for path in (root / folder).rglob("*"):
        if not path.is_file():
            continue
        if path.stat().st_size < 2_000_000:
            data = path.read_bytes()
            assert not re.search(rb"(?:glpat-|gh[pousr]_|github_pat_)[A-Za-z0-9_\-]{20,}", data), "Possible token: " + str(path)
            assert not re.search(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", data), "Private key: " + str(path)
        if path.suffix in (".sh", ".command") or path.name in ("preinstall", "postinstall"):
            subprocess.run(["/bin/sh", "-n", str(path)], check=True)
        elif path.suffix == ".py":
            compile(path.read_bytes(), str(path), "exec")
        elif path.suffix in (".ui", ".xml"):
            ET.parse(path)
        elif path.suffix == ".plist":
            with path.open("rb") as stream:
                plistlib.load(stream)
assert (root / "LICENSE.txt").is_file()
assert (root / "docs/third-party/pfctl-rs-MIT.txt").is_file()
assert "OCGUI_RELEASE_VERSION" in (root / "CMakeLists.txt").read_text()
assert (root / "scripts/clean-macos-all.sh").read_bytes() == (root / "scripts/uninstall-macos-test-build.sh").read_bytes()
print("PASS: release", version, "versions, shell/Python/XML/plist syntax and license files")
