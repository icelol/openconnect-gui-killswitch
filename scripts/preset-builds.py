#!/usr/bin/env python3
"""Installers that carry a list of servers inside them ("presets").

Every directory presets/<name>/ that holds a default-servers.json gives one more
installer per platform, named like the normal one with "-<name>" before the
extension. It installs the same files plus that list, so nobody has to put a
file next to the installer. The format of the list is the one of
docs/default-servers.example.json.

  preset-builds.py list                  names of the presets, one per line
  preset-builds.py file <name>           path of the list of that preset
  preset-builds.py check-clean PATH...   fail if a server address of any preset
                                         is found in PATH (files or directories
                                         of a normal build)

The directory is presets/ in the project, or OCGUI_PRESETS_DIR. No directory, or
an empty one, means no presets: only the normal installers are built.
"""
import json
import os
import pathlib
import re
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIST_NAME = "default-servers.json"
SERVER_KEYS = {"name", "gateway", "protocol", "group", "tls12Only", "legacyAuth", "disableUdp", "options"}


def presets_dir():
    return pathlib.Path(os.environ.get("OCGUI_PRESETS_DIR") or ROOT / "presets")


def gateway_host(text):
    """The host of a gateway written as the application accepts it, or None."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text or len(text) > 512:
        return None
    if "://" not in text:
        text = "https://" + text
    try:
        url = urllib.parse.urlsplit(text)
        url.port
    except ValueError:
        return None
    if url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None \
            or url.query or url.fragment:
        return None
    return url.hostname.lower()


def check(name, path):
    """The rules the application applies to a list, applied at build time: a
    preset that the application would skip must not become an installer."""
    def bad(reason):
        raise SystemExit("Preset " + name + ": " + reason)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", name):
        bad("the directory name must be lower-case letters, digits and hyphens")
    if path.is_symlink() or not path.is_file():
        bad(LIST_NAME + " must be a regular file")
    data = path.read_bytes()
    if not data or len(data) > 65536:
        bad(LIST_NAME + " is empty or larger than 64 KB")
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        bad(LIST_NAME + " is not JSON in UTF-8")
    if not isinstance(document, dict) or set(document) - {"servers", "selected"}:
        bad('only "servers" and "selected" are allowed at the top')
    servers = document.get("servers")
    if not isinstance(servers, list) or not 1 <= len(servers) <= 32:
        bad("1 to 32 servers are expected")
    names, hosts = [], []
    for entry in servers:
        if not isinstance(entry, dict):
            bad("a server must be an object")
        unknown = set(entry) - SERVER_KEYS
        if unknown:
            # No field of the format holds a user name or a password, and none may be added here.
            bad("unknown field: " + ", ".join(sorted(unknown)))
        label = entry.get("name")
        if not isinstance(label, str) or not label or len(label) > 64 or label != label.strip() \
                or re.search(r"[\x00-\x1f\x7f/\\]", label) or label in names:
            bad("a server needs a unique name of 1 to 64 characters without slashes")
        host = gateway_host(entry.get("gateway"))
        if host is None:
            bad('the gateway of "' + label + '" is not an https address without a user name')
        if "protocol" in entry and not (isinstance(entry["protocol"], str)
                                        and re.fullmatch(r"[a-z0-9-]{1,32}", entry["protocol"])):
            bad('the protocol of "' + label + '" is not a protocol name')
        if not isinstance(entry.get("options", {}), dict):
            bad('the options of "' + label + '" must be an object')
        names.append(label)
        hosts.append(host)
    if "selected" in document and document["selected"] not in names:
        bad('"selected" names no server of the list')
    return hosts


def presets():
    """{name: (path of the list, [gateway hosts])}, every list checked."""
    directory = presets_dir()
    found = {}
    if directory.is_dir():
        for entry in sorted(directory.iterdir()):
            path = entry / LIST_NAME
            if entry.is_dir() and (path.exists() or path.is_symlink()):
                found[entry.name] = (path, check(entry.name, path))
    return found


def check_clean(paths):
    """A normal installer must not contain the address of anybody's VPN."""
    needles = {}
    for name, (_, hosts) in presets().items():
        for host in hosts:
            for encoded in (host.encode("ascii", "ignore"), host.encode("utf-16-le")):
                if encoded:
                    needles[encoded] = name
    files = []
    for path in map(pathlib.Path, paths):
        if not path.exists():
            raise SystemExit("Not found: " + str(path))
        files += [item for item in path.rglob("*") if item.is_file()] if path.is_dir() else [path]
    for item in files:
        data = item.read_bytes().lower()
        for needle, name in needles.items():
            if needle in data:
                # The address itself is not printed: this output goes to build logs.
                raise SystemExit("A server address of preset " + name + " is in a file of the normal build: " + str(item))
    print("PASS: no preset server address in", len(files), "file(s) of the normal build")


def main(arguments):
    # Shell scripts read these lines; a Windows Python must not end them with CR LF.
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    if arguments == ["list"]:
        for name in presets():
            print(name)
    elif len(arguments) == 2 and arguments[0] == "file":
        found = presets()
        if arguments[1] not in found:
            raise SystemExit("No such preset: " + arguments[1])
        print(found[arguments[1]][0].resolve())
    elif len(arguments) >= 2 and arguments[0] == "check-clean":
        check_clean(arguments[1:])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
