#!/usr/bin/env python3
"""Read-only audit: system symbols a bundle needs at load time on an older macOS.

A binary built with a new SDK loads on an older macOS only if every strongly
bound system symbol exists there. Weak imports are availability-guarded by the
compiler and may be absent. Compare the strong imports with the text stubs of
an older SDK: a symbol missing from that SDK cannot be relied on for any macOS
up to that SDK's version.

Usage: audit-macos-symbols.py APP_OR_DIRECTORY OLD_SDK_PATH
Exit status 1 lists the offending symbols. An older SDK cannot prove symbols
introduced before its own version; real installations remain the final test.
"""
import json
from pathlib import Path
import re
import subprocess
import sys

target = Path(sys.argv[1]).resolve()
sdk = Path(sys.argv[2]).resolve()
assert (sdk / 'usr/lib/libSystem.B.tbd').is_file(), 'Not a macOS SDK: ' + str(sdk)
magic = {b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'}
token = re.compile(r"[A-Za-z_.$][\w.$]*")
stub_cache = {}


def stub_symbols(install_name):
    """Names exported by the SDK stub of one system library, re-exports included."""
    if install_name in stub_cache:
        return stub_cache[install_name]
    relative = install_name.lstrip('/')
    candidates = [sdk / relative]
    candidates.append(candidates[0].with_suffix('.tbd') if candidates[0].suffix == '.dylib'
                      else Path(str(candidates[0]) + '.tbd'))
    stub = next((path for path in candidates if path.suffix == '.tbd' and path.is_file()), None)
    stub_cache[install_name] = names = set()
    if stub is None:
        stub_cache[install_name] = None
        return None
    text = stub.read_text(errors='replace')
    # Quoted names first (ObjC selectors-like or '$ld$' symbols), then plain ones.
    names.update(re.findall(r"'([^']+)'", text))
    names.update(token.findall(text))
    # Text stubs list Objective-C classes and ivars without their prefixes.
    for section, prefixes in (('objc-classes', ('_OBJC_CLASS_$_', '_OBJC_METACLASS_$_')),
                              ('objc-eh-types', ('_OBJC_EHTYPE_$_',)), ('objc-ivars', ('_OBJC_IVAR_$_',))):
        for block in re.findall(section + r":\s*\[([^\]]*)\]", text):
            for name in token.findall(block):
                names.update(prefix + name.lstrip('_') for prefix in prefixes)
                names.update(prefix + name for prefix in prefixes)
    for reexport in re.findall(r"(/(?:usr/lib|System)/[^\s,'\]]+)", text):
        if reexport != install_name:
            other = stub_symbols(reexport)
            if other:
                names.update(other)
    return names


files = [target] if target.is_file() else [path for path in target.rglob('*')
                                           if path.is_file() and not path.is_symlink()]
problems = []
unknown_libraries = set()
checked = imports = 0
for path in sorted(files):
    with path.open('rb') as stream:
        if stream.read(4) not in magic:
            continue
    checked += 1
    listing = subprocess.check_output(['/usr/bin/nm', '-m', '-u', str(path)], text=True, stderr=subprocess.DEVNULL)
    libraries = {}
    for line in subprocess.check_output(['/usr/bin/otool', '-L', str(path)], text=True).splitlines()[1:]:
        name = line.strip().split(' (', 1)[0]
        if name.startswith(('/usr/lib/', '/System/')):
            libraries[Path(name).name.split('.')[0]] = name
    for line in listing.splitlines():
        match = re.search(r"\(undefined\) (weak )?external (\S+) \(from ([^)]+)\)", line)
        if not match or match.group(1):
            continue
        symbol, short = match.group(2), match.group(3)
        install_name = libraries.get(short)
        if install_name is None:
            continue  # bundled library: resolved inside the bundle
        imports += 1
        names = stub_symbols(install_name)
        if names is None:
            unknown_libraries.add(install_name)
        elif symbol not in names:
            problems.append({'file': str(path.relative_to(target) if target.is_dir() else path.name),
                             'symbol': symbol, 'library': install_name})

print(json.dumps({'sdk': sdk.name, 'macho_files': checked, 'strong_system_imports': imports,
                  'libraries_missing_from_sdk': sorted(unknown_libraries),
                  'symbols_missing_from_sdk': problems}, indent=2))
sys.exit(bool(problems or unknown_libraries) or checked == 0)
