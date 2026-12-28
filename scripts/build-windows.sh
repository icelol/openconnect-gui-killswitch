#!/bin/sh
# Native UCRT64 build; invoke from MSYS2, not a Unix cross-compiler.
set -eu
case "$(uname -s)" in MINGW*|MSYS*) ;; *) printf '%s\n' 'Use an MSYS2 UCRT64 shell on Windows.' >&2;exit 1;;esac
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"
sh scripts/build-openconnect.sh
sh scripts/build-strongswan.sh
export PKG_CONFIG_PATH="$project_dir/build/deps/openconnect/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DOCGUI_SYSTEM_DEPS=ON -DBUILD_TESTING=ON
cmake --build build -j 4 -- -k 0
ctest --test-dir build --output-on-failure
# A call that the compiler or the linker resolved to address 0 (a virtual call
# it judged impossible, a missing weak symbol) is encoded as a call to the
# 4 GiB boundary below the image. 1.4.0 shipped with four of them in the code
# that asks Windows about Windows Hello, and crashed there. None may remain.
null_calls=$(objdump -d --no-show-raw-insn build/bin/openconnect-gui.exe | grep -cE 'call[a-z]*[[:space:]]+0x100000000([^0-9a-f]|$)' || true)
if [ "$null_calls" != 0 ]; then
    printf 'openconnect-gui.exe contains %s call(s) to address 0:\n' "$null_calls" >&2
    objdump -d --no-show-raw-insn build/bin/openconnect-gui.exe \
        | awk '/^[0-9a-f]+ <.*>:$/ { name = $2 } /call[a-z]*[[:space:]]+0x100000000([^0-9a-f]|$)/ { print "  " name " " $1 }' >&2
    exit 1
fi
printf 'PASS: no call to address 0 in openconnect-gui.exe\n'
stage="$project_dir/dist/windows-stage"
if [ -d "$stage" ]; then rm -rf "$stage"; fi
mkdir -p "$stage" "$project_dir/dist"
cp build/bin/openconnect-gui.exe "$stage/"
# The program that speaks IKEv2 for the service; the names of its functions stay here.
strip --strip-all -o "$stage/ocgui-ikev2.exe" build/bin/ocgui-ikev2.exe
cp build/external/vpnc-script.js "$stage/"
# The installer and the uninstaller close a running interface with this small
# program before they touch the service. It is built without the Qt runtime:
# an update runs it while the files of the installed version are still in use.
g++ -std=c++17 -O2 -s -Wall -Wextra -municode -static -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 \
    -I src nsis/close-interface.cpp -o "$stage/close-interface.exe" -ladvapi32 -luser32 -lshell32 -lole32 -luuid
python3 scripts/package-windows.py "$stage"
if command -v windeployqt6 >/dev/null 2>&1;then deploy=windeployqt6;else deploy=windeployqt;fi
"$deploy" --release --no-translations --no-opengl-sw --compiler-runtime --dir "$stage" "$stage/openconnect-gui.exe"
python3 scripts/package-windows.py "$stage" --dependencies
version=$(cat VERSION)
installer="$project_dir/dist/OpenConnect-GUI-KillSwitch-Setup-windows-x64-v$version"
# Nothing a preset adds may be in the files of the normal installer.
python3 scripts/preset-builds.py check-clean "$stage"
makensis -DVERSION="$version" -DSTAGE="$(cygpath -w "$stage")" \
    -DOUTFILE="$(cygpath -w "$installer.exe")" nsis/windows-killswitch.nsi
python3 scripts/preset-builds.py check-clean "$installer.exe"
# One more installer for every presets/<name>/: the same files, with the list of
# servers and the office.json of that directory inside, whichever of the two it
# has (docs/windows.md, "Presets").
for preset in $(python3 scripts/preset-builds.py list); do
    servers=$(python3 scripts/preset-builds.py file "$preset" default-servers.json)
    office=$(python3 scripts/preset-builds.py file "$preset" office.json)
    # Without one there is room for it: "preset-builds.py fill-office" writes it
    # into the finished installer, on any computer.
    room=
    if [ -z "$office" ]; then room="$project_dir/build/office-room.json"; python3 scripts/preset-builds.py make-room "$room"; fi
    makensis -DVERSION="$version" -DSTAGE="$(cygpath -w "$stage")" \
        ${servers:+-DPRESET_SERVERS="$(cygpath -w "$servers")"} \
        ${office:+-DPRESET_OFFICE="$(cygpath -w "$office")"} \
        ${room:+-DPRESET_OFFICE_ROOM="$(cygpath -w "$room")"} \
        -DOUTFILE="$(cygpath -w "$installer-$preset.exe")" nsis/windows-killswitch.nsi
done
python3 scripts/verify-windows-package.py "$stage"
python3 scripts/package-openconnect-source.py
python3 scripts/package-strongswan-source.py
python3 - <<'PY'
import hashlib, pathlib
for path in pathlib.Path('dist').iterdir():
    if path.name.endswith(('.exe', '-source.tar.gz')):
        # LF, or shasum -c looks for a file whose name ends with CR.
        path.with_name(path.name+'.sha256').write_bytes((hashlib.sha256(path.read_bytes()).hexdigest()+'  '+path.name+'\n').encode())
PY
