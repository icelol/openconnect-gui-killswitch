#!/usr/bin/env python3
"""Installers that carry the settings of a company inside them ("presets").

Every directory presets/<name>/ that holds a default-servers.json (the servers
of the VPN), an office.json (how the office is recognised) or both gives one more
installer per platform, named like the normal one with "-<name>" before the
extension. It installs the same files plus these, so nobody has to put a file
next to the installer. The formats are those of docs/default-servers.example.json
and docs/office.example.json.

  preset-builds.py list                  names of the presets, one per line
  preset-builds.py file <name> <file>    path of that file of the preset; nothing
                                         if the preset has none
  preset-builds.py check-clean PATH...   fail if one of these files, or a server
                                         address, a DNS record or a key out of
                                         any preset, is found in PATH (files or
                                         directories of a normal build)
  preset-builds.py make-room FILE        write the empty room for an office.json
                                         that goes into a Windows installer whose
                                         preset has none
  preset-builds.py fill-office INSTALLER OFFICE.JSON OUTPUT
                                         copy such a finished installer with this
                                         office.json in it, on any computer

The directory is presets/ in the project, or OCGUI_PRESETS_DIR. No directory, or
an empty one, means no presets: only the normal installers are built.
"""
import base64
import ipaddress
import json
import os
import pathlib
import re
import struct
import sys
import urllib.parse
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIST_NAME = "default-servers.json"
OFFICE_NAME = "office.json"
# The room for an office.json in a finished installer; the first line is known to
# nsis/windows-killswitch.nsi.
ROOM_SIZE = 16384
ROOM = b"OCGUI-OFFICE-ROOM\n".ljust(ROOM_SIZE)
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


def literal(text):
    """An address written the way the application writes it, or None."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    # IPv4 dressed up as IPv6 ("::ffff:10.20.0.5") is no address of a server.
    if str(address) != text.lower() or (address.version == 6 and int(address) >> 48 == 0):
        return None
    return address


def office_address(text):
    """The address of one computer somewhere else, or None."""
    address = literal(text)
    if address is None or address.is_loopback or address.is_multicast or address.is_link_local \
            or address.is_unspecified or text == "255.255.255.255":
        return None
    return address


def office_name_server(text):
    """The address of a name server, "10.20.0.2" or "2001:db8::2", or None."""
    address = office_address(text)
    return None if address is None else str(address)


def office_record(text):
    """What tells the company: name and address of "intranet.example.com A 10.20.0.80",
    the name alone of "office.example.com TXT any text". Or None."""
    match = re.fullmatch(r"\s*(\S+)\s+(A|AAAA|TXT)\s+(.*\S)\s*", text, re.ASCII | re.IGNORECASE)
    if not match:
        return None
    name, kind, value = match[1].lower(), match[2].upper(), match[3]
    name = name[:-1] if name.endswith(".") else name
    label = "[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
    if len(name) > 253 or not re.fullmatch("(%s\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?" % label, name):
        return None
    if kind == "TXT":
        if len(value) > 2 and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        return (name,) if len(value.encode("utf-8", "surrogatepass")) <= 255 else None
    address = office_address(value)
    return (name, str(address)) if address is not None and address.version == (4 if kind == "A" else 6) else None


def office_server(text):
    """The address of a check server "10.20.0.5:8443" or "[2001:db8::5]:8443", or None."""
    match = re.fullmatch(r"(?:\[([0-9a-fA-F:]+)\]|([0-9.]+)):([1-9][0-9]{0,4})", text)
    address = office_address(match[1] or match[2]) if match and int(match[3]) <= 65535 else None
    return None if address is None else str(address)


def office_key(text):
    """The SHA-256 value "sha256/<base64>", also accepted as 64 hexadecimal digits, or None."""
    text = text.strip()
    if text.startswith("sha256/"):
        try:
            value = base64.b64decode(text[7:])
        except ValueError:
            return None
        # Written back it must be the same text: how much a decoder forgives
        # is different in every version of Python.
        return value if len(value) == 32 and base64.b64encode(value).decode() == text[7:] else None
    return bytes.fromhex(text) if re.fullmatch(r"[0-9a-fA-F]{64}", text) else None


def office_log_server(text):
    """The host of "https://logs.example.com:8443/upload", a full name or an address, or None."""
    match = re.fullmatch(r"https://(?:\[([0-9a-f:]+)\]|([a-z0-9.-]+))(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?", text)
    if not match or len(text) > 1024 or (match[3] and int(match[3]) > 65535):
        return None
    name = match[2]
    if name is None or re.fullmatch(r"[0-9.]+", name):
        address = office_address(match[1] if name is None else name)
        return str(address) if address is not None and (address.version == 6) == (name is None) else None
    label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    return name if len(name) <= 253 and re.fullmatch("(%s\\.)+%s" % (label, label), name) else None


def office_logs(logs):
    """The rules of parseLogs() in src/OfficePolicy.cpp for "logs". Returns
    the host of the server and its keys."""
    if not isinstance(logs, dict) or not isinstance(logs.get("url"), str):
        raise ValueError('"logs" must be an object with a text "url"')
    if set(logs) - {"url", "keys", "everyHours", "user"}:
        raise ValueError('"logs" has an unknown field')
    host = office_log_server(logs["url"])
    if host is None:
        raise ValueError('"url" of "logs" is not written like https://logs.example.com/upload')
    keys = logs.get("keys", [])
    if "keys" in logs and (not isinstance(keys, list) or not 1 <= len(keys) <= 8
                           or not all(isinstance(key, str) and office_key(key) for key in keys)):
        raise ValueError('"keys" of "logs" must be 1 to 8 keys, each 64 hexadecimal digits or sha256/<44 characters>')
    every = logs.get("everyHours", 2)
    if isinstance(every, bool) or not isinstance(every, (int, float)) or not 1 <= every <= 24 or every != int(every):
        raise ValueError('"everyHours" of "logs" must be a whole number from 1 to 24')
    if not isinstance(logs.get("user", True), bool):
        raise ValueError('"user" of "logs" must be true or false')
    return host, [office_key(key) for key in keys]


def office_range(text):
    address, slash, length = text.partition("/")
    network = literal(address)
    return network is not None and re.fullmatch(r"0|[1-9][0-9]{0,2}", length) is not None \
        and int(length) <= network.max_prefixlen


def check_office(data):
    """The rules of Policy::parse in src/OfficePolicy.cpp, applied at build time.
    Raises ValueError; the reason names the field and never repeats its value,
    because the output of a build is kept in logs. Returns the texts that must
    not be found in a normal build."""
    def fields(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("a field is there twice")
        return dict(pairs)

    try:
        policy = json.loads(data.decode("utf-8-sig"), object_pairs_hook=fields)
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError("it is not valid JSON in UTF-8 (" + str(error) + ")") from None
    if not isinstance(policy, dict):
        raise ValueError("it must be an object in braces")
    if set(policy) - {"schema", "version", "dns", "records", "servers", "keys", "networks", "checkAddress",
                      "rememberDays", "mode", "method", "observe", "locked", "portalCheck", "localNetwork", "logs"}:
        raise ValueError("it has an unknown field")

    def number(field, least, most, fallback=None):
        value = policy.get(field, fallback)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not least <= value <= most \
                or value != int(value):
            raise ValueError('"%s" must be a whole number from %d to %d' % (field, least, most))

    def texts(field, least, most, valid, example):
        values = policy.get(field, [] if least == 0 else None)
        if not isinstance(values, list) or not least <= len(values) <= most \
                or not all(isinstance(value, str) for value in values):
            raise ValueError('"%s" must be a list of %d to %d texts' % (field, least, most))
        if not all(valid(value) for value in values):
            raise ValueError('an entry of "%s" is not written like %s' % (field, example))
        return values

    number("schema", 1, 1)
    number("version", 1, 1000000000)
    number("rememberDays", 0, 30, 7)
    # Two kinds of check, each with its two fields.
    for first, second in (("dns", "records"), ("servers", "keys")):
        if (first in policy) != (second in policy):
            raise ValueError('"%s" and "%s" belong together, one of them is missing' % (first, second))
    if "dns" not in policy and "servers" not in policy:
        raise ValueError('it does not say how to recognise the office: "dns" and "records" are missing')
    def there(field, valid, example):
        return texts(field, 1, 8, valid, example) if field in policy else []
    names = there("dns", office_name_server, "10.20.0.2")
    records = [office_record(record) for record in
               there("records", office_record, "intranet.example.com A 10.20.0.80 or office.example.com TXT any text")]
    servers = there("servers", office_server, "10.20.0.5:8443 or [2001:db8::5]:8443")
    keys = there("keys", office_key, "sha256/<44 characters> or 64 hexadecimal digits")
    texts("networks", 0, 32, office_range, "10.20.0.0/16")
    for field in ("checkAddress", "observe", "locked", "portalCheck", "localNetwork"):
        if not isinstance(policy.get(field, False), bool):
            raise ValueError('"%s" must be true or false' % field)
    for field, values in (("mode", ("never", "outside", "always")), ("method", ("exception", "watch"))):
        if field in policy and policy[field] not in values:
            raise ValueError('"%s" must be one of: %s' % (field, ", ".join(values)))
    if policy.get("locked") and policy.get("mode") != "outside":
        raise ValueError('"locked" needs "mode": "outside"')
    log_server, log_keys = office_logs(policy["logs"]) if "logs" in policy else (None, [])
    values = [office_key(key) for key in keys] + log_keys
    return [office_name_server(server) for server in names] + [text for record in records for text in record] \
        + [office_server(server) for server in servers] + [value.hex() for value in values] \
        + [base64.b64encode(value).decode().rstrip("=") for value in values] + ([log_server] if log_server else [])


def check_list(name, path):
    """The rules the application applies to a list, applied at build time: a
    preset that the application would skip must not become an installer."""
    def bad(reason):
        raise SystemExit("Preset " + name + ": " + reason)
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


def check(name, files):
    """Everything of one preset. Returns the texts a normal build must not hold."""
    def bad(reason):
        raise SystemExit("Preset " + name + ": " + reason)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", name):
        bad("the directory name must be lower-case letters, digits and hyphens")
    secrets = check_list(name, files[LIST_NAME]) if LIST_NAME in files else []
    if OFFICE_NAME in files:
        path = files[OFFICE_NAME]
        if path.is_symlink() or not path.is_file():
            bad(OFFICE_NAME + " must be a regular file")
        data = path.read_bytes()
        if len(data) > 65536:
            bad(OFFICE_NAME + " is larger than 64 KB")
        try:
            secrets += check_office(data)
        except ValueError as error:
            bad(OFFICE_NAME + ": " + str(error))
    return secrets


def presets():
    """{name: ({file name: path}, [texts of it])}, every file checked."""
    directory = presets_dir()
    found = {}
    if directory.is_dir():
        for entry in sorted(directory.iterdir()):
            files = {name: entry / name for name in (LIST_NAME, OFFICE_NAME)
                     if (entry / name).exists() or (entry / name).is_symlink()}
            if entry.is_dir() and files:
                found[entry.name] = (files, check(entry.name, files))
    return found


def mentions(data, text):
    """Is the text in the contents of a file, whatever the case, as ASCII or UTF-16?"""
    for encoding, zero in (("ascii", b""), ("utf-16-le", b"\0")):
        needle = text.lower().encode(encoding, "ignore")
        if not needle or needle not in data:
            continue
        # "10.3.4.1" also ends "1.3.6.1.4.1.311.10.3.4.1", the name of an
        # algorithm in the libraries: an address counts only as a whole.
        if not re.fullmatch(r"[0-9.]+", text) or re.search(
                b"(?<![0-9.]" + zero + b")" + re.escape(needle) + b"(?![0-9]" + zero + b")", data):
            return True
    return False


def check_clean(paths):
    """A normal installer must not contain the settings of anybody's company."""
    known = presets()
    files = []
    for path in map(pathlib.Path, paths):
        if not path.exists():
            raise SystemExit("Not found: " + str(path))
        files += [item for item in path.rglob("*") if item.is_file()] if path.is_dir() else [path]
    for item in files:
        if item.name in (LIST_NAME, OFFICE_NAME):
            raise SystemExit("The normal build carries a file that belongs to a preset: " + str(item))
        data = item.read_bytes().lower()
        for name, (_, texts) in known.items():
            if any(mentions(data, text) for text in texts):
                # The address itself is not printed: this output goes to build logs.
                raise SystemExit("A server address or a key of preset " + name + " is in a file of the normal build: " + str(item))
    print("PASS: nothing of a preset in", len(files), "file(s) of the normal build")


def nsis_checksum(data):
    """(where it is, what it has to be) of a finished installer. It covers everything
    from byte 512 on; behind it nothing belongs to the installer any more."""
    sign = data.find(b"\xef\xbe\xad\xdeNullsoftInst")
    if sign < 516 or len(data) < sign + 24:
        raise SystemExit("This is no installer of this program")
    end = sign - 4 + struct.unpack("<I", data[sign + 20:sign + 24])[0]
    if not sign + 28 <= end <= len(data):
        raise SystemExit("The installer is not complete")
    return end - 4, struct.pack("<I", zlib.crc32(data[512:end - 4]))


def fill_office(installer, office, output):
    output = pathlib.Path(output)
    # The empty one is needed again for the next file.
    if output.exists() and any(output.samefile(source) for source in (installer, office)):
        raise SystemExit("OUTPUT has to be another file")
    text = pathlib.Path(office).read_bytes()
    try:
        check_office(text)
    except ValueError as error:
        raise SystemExit(OFFICE_NAME + ": " + str(error)) from None
    # The program takes the blanks behind it away again.
    if len(text.rstrip(b" ")) > ROOM_SIZE:
        raise SystemExit("%s is larger than the room for it, %d bytes" % (OFFICE_NAME, ROOM_SIZE))
    data = bytearray(pathlib.Path(installer).read_bytes())
    where, checksum = nsis_checksum(data)
    if data[where:where + 4] != checksum:
        raise SystemExit("The installer is damaged: its checksum is wrong")
    room = data.find(ROOM)
    # In front of a file stands its size; the highest bit would mean "compressed".
    if room < 4 or data.find(ROOM, room + 1) >= 0 or data[room - 4:room] != struct.pack("<I", ROOM_SIZE):
        raise SystemExit("The installer has no empty room for an " + OFFICE_NAME
                         + ": it was built without one, or a file was written into it already")
    data[room:room + ROOM_SIZE] = text.rstrip(b" ").ljust(ROOM_SIZE)
    where, checksum = nsis_checksum(data)
    data[where:where + 4] = checksum
    part = output.with_name(output.name + ".part")
    try:
        part.write_bytes(data)
        os.replace(part, output)
    except OSError as error:
        part.unlink(missing_ok=True)
        raise SystemExit("The installer could not be written: " + str(error)) from None
    print("PASS:", OFFICE_NAME, "is in", output.name)


def main(arguments):
    # Shell scripts read these lines; a Windows Python must not end them with CR LF.
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    if arguments == ["list"]:
        for name in presets():
            print(name)
    elif len(arguments) == 3 and arguments[0] == "file" and arguments[2] in (LIST_NAME, OFFICE_NAME):
        found = presets()
        if arguments[1] not in found:
            raise SystemExit("No such preset: " + arguments[1])
        path = found[arguments[1]][0].get(arguments[2])
        if path:
            print(path.resolve())
    elif len(arguments) >= 2 and arguments[0] == "check-clean":
        check_clean(arguments[1:])
    elif len(arguments) == 2 and arguments[0] == "make-room":
        pathlib.Path(arguments[1]).write_bytes(ROOM)
    elif len(arguments) == 4 and arguments[0] == "fill-office":
        fill_office(*arguments[1:])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
