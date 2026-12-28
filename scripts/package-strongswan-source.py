#!/usr/bin/env python3
"""Distribute the corresponding source of the IKEv2 engine's library: the archive
of the project as it is, and the patch that is applied to it."""
import gzip
import hashlib
import io
import pathlib
import tarfile

root = pathlib.Path(__file__).resolve().parent.parent
version = (root / "VERSION").read_text().strip()
name = "strongswan-6.2.0"
patches = sorted((root / "patches").glob(name + "-*.patch"))
archive = root / "build/deps" / (name + ".tar.bz2")
data = archive.read_bytes()
assert hashlib.sha256(data).hexdigest() == "d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c"
target = root / "dist" / (name + "-ocgui-v" + version + "-source.tar.gz")
target.parent.mkdir(exist_ok=True)
with target.open("wb") as output, gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as packed, \
        tarfile.open(fileobj=packed, mode="w|") as destination:
    for path, content in [(archive.name, data)] + [(patch.name, patch.read_bytes()) for patch in patches] + \
            [("build-strongswan.sh", (root / "scripts/build-strongswan.sh").read_bytes())]:
        member = tarfile.TarInfo(name + "-ocgui/" + path)
        member.size = len(content); member.mode = 0o644; member.mtime = 0
        destination.addfile(member, io.BytesIO(content))
digest = hashlib.sha256(target.read_bytes()).hexdigest()
pathlib.Path(str(target) + ".sha256").write_text(digest + "  " + target.name + "\n")
print("Created corresponding GPL source:", target.name)
