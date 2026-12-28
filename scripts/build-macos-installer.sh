#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
release_version=$(cat "$project_dir/VERSION")
app=${1:?Usage: build-macos-installer.sh /path/to/OpenConnect-GUI-KillSwitch.app [preset]}
# With a preset name (a directory of presets/ holding a default-servers.json, an
# office.json or both) the package is the same, named "...-<preset>.pkg", and
# carries these files among its scripts; postinstall installs them.
preset=${2:-}
dist_dir=${OCGUI_DIST_DIR:-"$project_dir/dist"}
mkdir -p "$dist_dir"
stage=$(mktemp -d "$dist_dir/pkg-stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT HUP INT TERM
payload="$stage/root"
scripts="$stage/scripts"
remove_scripts="$stage/remove-scripts"
resources="$stage/resources"
support="$payload/Library/Application Support/OpenConnect-GUI-KillSwitch"
runtime="$payload/Library/PrivilegedHelperTools/OpenConnect-KillSwitch"
mkdir -p "$payload/Applications" "$payload/Library/LaunchDaemons" "$payload/Library/LaunchAgents" "$support" "$scripts" "$runtime" "$remove_scripts" "$resources"
ditto --norsrc --noextattr --noqtn --noacl "$app" "$payload/Applications/OpenConnect-GUI-KillSwitch.app"
# A launchd root executable must live outside the admin-writable /Applications
# directory. Keep its complete runtime under a root-owned protected parent.
ditto --norsrc --noextattr --noqtn --noacl "$app" "$runtime/Runtime.app"
# Preserve the v5 helper's bundle identity at this fixed path. Changing it makes
# Installer put the new runtime in Runtime.localized instead of replacing v5,
# even when BundleIsRelocatable is false. The launchd SERVICE label is separate.
/usr/libexec/PlistBuddy -c 'Set :CFBundleIdentifier net.openconnect-vpn.gui.killswitch.boot' "$runtime/Runtime.app/Contents/Info.plist"
/usr/libexec/PlistBuddy -c 'Add :LSBackgroundOnly bool true' "$runtime/Runtime.app/Contents/Info.plist"
codesign --force --deep --sign - "$runtime/Runtime.app"
codesign --verify --deep --strict "$runtime/Runtime.app"
cp -X "$project_dir/scripts/installer/net.openconnect-vpn.killswitch.service.plist" "$payload/Library/LaunchDaemons/"
# The login item of every account, not of the one that installs the package.
cp -X "$project_dir/scripts/installer/net.openconnect-vpn.killswitch.gui.plist" "$payload/Library/LaunchAgents/"
cp -X "$project_dir/scripts/recover-killswitch.sh" "$support/recover-killswitch.sh"
cp -X "$project_dir/scripts/clean-macos-all.sh" "$support/clean-macos-all.sh"
cp -X "$project_dir/README.md" "$support/README.md"
cp -X "$project_dir/README.ru.md" "$support/README.ru.md"
cp -X "$project_dir/VERSION" "$support/VERSION"
cp -X "$project_dir/scripts/installer/preinstall" "$scripts/preinstall"
cp -X "$project_dir/scripts/installer/postinstall" "$scripts/postinstall"
if [ -n "$preset" ]; then
    for name in default-servers.json office.json; do
        file=$(python3 "$project_dir/scripts/preset-builds.py" file "$preset" "$name")
        if [ -n "$file" ]; then cp -X "$file" "$scripts/$name"; chmod 644 "$scripts/$name"; fi
    done
fi
python3 - "$app" "$scripts/requirements.conf" "$project_dir/scripts/installer/Distribution.xml" "$stage/Distribution.xml" <<'PY'
import pathlib, plistlib, re, subprocess, sys
app = pathlib.Path(sys.argv[1])
with (app / 'Contents/Info.plist').open('rb') as stream:
    info = plistlib.load(stream)
minimum = info['LSMinimumSystemVersion']
assert re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,2}', minimum)
binary = app / 'Contents/MacOS' / info['CFBundleExecutable']
archs = subprocess.check_output(['/usr/bin/lipo', '-archs', str(binary)], text=True).split()
assert archs and set(archs) <= {'arm64', 'x86_64'}
pathlib.Path(sys.argv[2]).write_text("OCGUI_MINIMUM_MACOS='" + minimum + "'\nOCGUI_PAYLOAD_ARCHS='" + ' '.join(archs) + "'\n")
# Installer must run the scripts natively and reject an older macOS before
# anything is extracted; both values come from the payload measured above.
distribution = pathlib.Path(sys.argv[3]).read_text(encoding='utf-8')
for name, value in (('@OCGUI_PAYLOAD_ARCHS@', ','.join(archs)), ('@OCGUI_MINIMUM_MACOS@', minimum)):
    assert distribution.count(name) == 1, 'Distribution template lacks ' + name
    distribution = distribution.replace(name, value)
assert '@OCGUI_' not in distribution
pathlib.Path(sys.argv[4]).write_text(distribution, encoding='utf-8')
PY
chmod 644 "$scripts/requirements.conf"
chmod 755 "$scripts/preinstall" "$scripts/postinstall" "$support/recover-killswitch.sh" "$support/clean-macos-all.sh"
chmod 644 "$payload/Library/LaunchDaemons/"*.plist "$payload/Library/LaunchAgents/"*.plist
# Never let Installer relocate this bundle to a development/dist copy, and
# replace an earlier local build even when its upstream version is identical.
python3 - "$stage/components.plist" <<'PY'
import plistlib
import sys
path = sys.argv[1]
components = [dict(RootRelativeBundlePath=bundle, BundleIsRelocatable=False,
    BundleIsVersionChecked=False, BundleOverwriteAction='upgrade',
    BundleHasStrictIdentifier=True) for bundle in (
        'Applications/OpenConnect-GUI-KillSwitch.app',
        'Library/PrivilegedHelperTools/OpenConnect-KillSwitch/Runtime.app')]
with open(path, 'wb') as stream:
    plistlib.dump(components, stream)
PY
pkgbuild --root "$payload" --scripts "$scripts" --ownership recommended \
    --component-plist "$stage/components.plist" \
    --identifier net.openconnect-vpn.gui.killswitch --version "$release_version" \
    --install-location / "$stage/Install.pkg"
cp -X "$project_dir/scripts/clean-macos-all.sh" "$remove_scripts/postinstall"
chmod 755 "$remove_scripts/postinstall"
pkgbuild --nopayload --scripts "$remove_scripts" \
    --identifier net.openconnect-vpn.gui.killswitch.remove --version "$release_version" \
    "$stage/Remove.pkg"
cp -X "$project_dir/scripts/installer/welcome.html" "$resources/"
# Nothing a preset adds may be in the files of the normal package.
if [ -z "$preset" ]; then
    python3 "$project_dir/scripts/preset-builds.py" check-clean "$payload" "$scripts" "$remove_scripts" "$resources" "$stage/Distribution.xml"
fi
product="$dist_dir/OpenConnect-GUI-KillSwitch-Setup-$(uname -m)-v$release_version${preset:+-$preset}.pkg"
productbuild --distribution "$stage/Distribution.xml" \
    --package-path "$stage" --resources "$resources" "$product"
(cd "$dist_dir" && shasum -a 256 "$(basename "$product")") > "$product.sha256"
