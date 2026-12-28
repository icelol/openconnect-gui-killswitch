#!/usr/bin/env python3
"""Read-only audit: bundled Mach-O dependencies and truthful minimum OS."""
import json
from pathlib import Path
import plistlib
import re
import subprocess
import sys

app = Path(sys.argv[1]).resolve()
# Optional deployment floor: no bundled binary may require a newer macOS.
floor = tuple(map(int, sys.argv[2].split("."))) if len(sys.argv) > 2 else None
frameworks = app / "Contents/Frameworks"
executable_dir = app / "Contents/MacOS"
magic = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}
failures = []
count = 0
minimum = (0,)

for path in app.rglob("*"):
    if not path.is_file() or path.is_symlink():
        continue
    with path.open("rb") as file:
        if file.read(4) not in magic:
            continue
    count += 1
    load_commands = subprocess.check_output(['/usr/bin/otool', '-l', str(path)], text=True)
    for runpath in re.findall(r'cmd LC_RPATH\s+cmdsize \d+\s+path (.+?) \(offset', load_commands):
        if runpath.startswith('/') and not runpath.startswith(('/System/', '/usr/lib/')):
            failures.append(f"{path.relative_to(app)}: external runpath {runpath}")
    output = subprocess.check_output(["/usr/bin/otool", "-L", str(path)], text=True)
    identifiers = subprocess.check_output(["/usr/bin/otool", "-D", str(path)], text=True).splitlines()[1:]
    own_ids = {line.strip() for line in identifiers}
    for line in output.splitlines()[1:]:
        dependency = line.strip().split(" (", 1)[0]
        if dependency in own_ids:
            continue  # LC_ID_DYLIB is metadata, not a loaded dependency.
        if dependency.startswith(("/System/", "/usr/lib/")):
            continue
        if dependency.startswith("@rpath/"):
            candidate = frameworks / dependency[len("@rpath/"):]
        elif dependency.startswith("@executable_path/"):
            candidate = executable_dir / dependency[len("@executable_path/"):]
        elif dependency.startswith("@loader_path/"):
            candidate = path.parent / dependency[len("@loader_path/"):]
        else:
            failures.append(f"{path.relative_to(app)}: external dependency {dependency}")
            continue
        if not candidate.is_file():
            failures.append(f"{path.relative_to(app)}: missing dependency {dependency}")
    # A path under a home directory names the build host's account and a place
    # that account can write; libraries must not look anything up there.
    for line in subprocess.check_output(["/usr/bin/strings", "-a", str(path)], text=True, errors="replace").splitlines():
        if "/Users/" in line or "/home/" in line:
            failures.append(f"{path.relative_to(app)}: build-host path {line.strip()[:120]}")
            break
    build = subprocess.check_output(["/usr/bin/xcrun", "vtool", "-show-build", str(path)], text=True)
    for version in re.findall(r"\bminos\s+([0-9.]+)", build):
        required = tuple(map(int, version.split(".")))
        minimum = max(minimum, required)
        if floor and required > floor:
            failures.append(f"{path.relative_to(app)}: requires macOS {version}, above the floor {sys.argv[2]}")
    if floor and not re.search(r"\bminos\s+[0-9.]+", build):
        failures.append(f"{path.relative_to(app)}: no minimum macOS recorded")

with (app / "Contents/Info.plist").open("rb") as file:
    info = plistlib.load(file)
declared = tuple(map(int, info["LSMinimumSystemVersion"].split(".")))
if declared < minimum:
    failures.append(f"Info.plist claims {declared}, bundled binaries require {minimum}")
if floor and declared != floor:
    failures.append(f"Info.plist claims {declared}, the build floor is {floor}")

# The root service runs this script for every connection: it must be the
# pinned upstream revision with the pinned patch, and it must be present.
import hashlib
pinned = json.loads((Path(__file__).resolve().parent / "macos-dependencies.json").read_text())["vpnc_script"]["patched_sha256"]
script = app / "Contents/Resources/vpnc-script"
if not script.is_file():
    failures.append("Contents/Resources/vpnc-script is missing")
elif floor and hashlib.sha256(script.read_bytes()).hexdigest() != pinned:
    failures.append("Contents/Resources/vpnc-script is not the pinned revision")

# IKEv2: the program, and what OpenSSL needs for a login with a password.
for name in ("Contents/MacOS/ocgui-ikev2", "Contents/Frameworks/ossl-modules/legacy.dylib"):
    if floor and not (app / name).is_file():
        failures.append(name + " is missing")

print(json.dumps({"macho_files": count, "minimum_macos": ".".join(map(str, minimum)),
    "declared_minimum": info["LSMinimumSystemVersion"], "errors": failures}, indent=2))
sys.exit(bool(failures) or count == 0)
