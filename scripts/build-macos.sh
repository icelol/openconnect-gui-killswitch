#!/bin/sh
set -eu

if [ "$(uname -s)" != Darwin ]; then
    printf '%s\n' 'This build script requires macOS.' >&2
    exit 1
fi
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
release_version=$(cat "$project_dir/VERSION")
python3 "$project_dir/scripts/validate-release.py"
build_dir="$project_dir/build"
dist_dir="$project_dir/dist"
# One build serves every supported macOS: the floor comes from the dependency
# manifest, not from the build host. All bundled libraries are built from
# pinned sources for that floor into a private prefix.
target_version=${OCGUI_DEPLOYMENT_TARGET:-"$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["minimum_macos"])' "$project_dir/scripts/macos-dependencies.json")"}
OCGUI_DEPLOYMENT_TARGET=$target_version
MACOSX_DEPLOYMENT_TARGET=$target_version
export OCGUI_DEPLOYMENT_TARGET MACOSX_DEPLOYMENT_TARGET

for program in cmake ninja glibtool pkg-config brew python3; do
    if ! command -v "$program" >/dev/null 2>&1; then
        printf 'Missing build dependency: %s\n' "$program" >&2
        exit 1
    fi
done

OCGUI_DEPS_SDK=$(python3 "$project_dir/scripts/build-macos-deps.py" --deps-sdk)
export OCGUI_DEPS_SDK
python3 "$project_dir/scripts/build-macos-deps.py"
OCGUI_DEPS_PREFIX="$project_dir/build/deps/macos-$target_version"
export OCGUI_DEPS_PREFIX
if [ ! -x "$OCGUI_DEPS_PREFIX/bin/macdeployqt" ]; then
    printf '%s\n' 'The private dependency prefix is incomplete.' >&2; exit 1
fi
PATH="$OCGUI_DEPS_PREFIX/bin:$PATH"
export PATH
sh "$project_dir/scripts/build-openconnect.sh"
# Only the private prefix and the pinned OpenConnect are visible to the build.
PKG_CONFIG_LIBDIR="$project_dir/build/deps/openconnect/lib/pkgconfig:$OCGUI_DEPS_PREFIX/lib/pkgconfig"
export PKG_CONFIG_LIBDIR
unset PKG_CONFIG_PATH
sh "$project_dir/scripts/build-strongswan.sh"

cmake --fresh -S "$project_dir" -B "$build_dir" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_DEPLOYMENT_TARGET="$target_version" \
    -DCMAKE_PREFIX_PATH="$OCGUI_DEPS_PREFIX" \
    -DOCGUI_VPNC_SCRIPT="$OCGUI_DEPS_PREFIX/etc/vpnc/vpnc-script" \
    -DCMAKE_IGNORE_PREFIX_PATH='/opt/homebrew;/usr/local;/opt/local'
if ! grep -q '^#define OCGUI_HAVE_TLS12_API' "$build_dir/src/config.h" \
    || ! grep -q '^#define OCGUI_HAVE_SESSION_OPTIONS' "$build_dir/src/config.h"; then
    printf '%s\n' 'Release requires the pinned OpenConnect compatibility API.' >&2; exit 1
fi
cmake --build "$build_dir" -j 6
ctest --test-dir "$build_dir" -j 4 --output-on-failure
mkdir -p "$dist_dir"
mkdir -p "$dist_dir/.app-build.noindex"
app="$dist_dir/.app-build.noindex/OpenConnect-GUI-KillSwitch.app"
# Replacing only this build artifact is intentional; no installed app is touched.
if [ -d "$app" ]; then
    rm -rf "$app"
fi
ditto --norsrc --noextattr --noqtn --noacl "$build_dir/bin/OpenConnect-GUI-KillSwitch.app" "$app"
cp -X "$(brew --prefix ca-certificates)/share/ca-certificates/cacert.pem" "$app/Contents/Resources/ca-bundle.crt"
# The program that speaks IKEv2 for the service, without the names of its
# functions, and the module of OpenSSL a login with a password needs.
/usr/bin/strip -x -o "$app/Contents/MacOS/ocgui-ikev2" "$build_dir/bin/ocgui-ikev2"
mkdir -p "$app/Contents/Frameworks/ossl-modules"
cp -X "$OCGUI_DEPS_PREFIX/lib/ossl-modules/legacy.dylib" "$app/Contents/Frameworks/ossl-modules/"
mkdir -p "$app/Contents/Resources/licenses"
cp -X "$project_dir/docs/third-party/pfctl-rs-MIT.txt" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/docs/third-party/openconnect-LGPL-2.1.txt" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/docs/third-party/qt-solutions-BSD-3-Clause.txt" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/patches/openconnect-9.21-upstream-b2de2e63.patch" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/patches/openconnect-9.21-tls12-policy.patch" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/patches/openconnect-9.21-session-options.patch" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/patches/openconnect-9.21-cancellable-handshake.patch" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/patches/openconnect-9.21-ucrt.patch" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/patches/vpnc-script-macos-gateway-route.patch" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/docs/third-party/strongswan-6.2.0-LICENSE.txt" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/docs/third-party/strongswan-6.2.0-COPYING.txt" "$app/Contents/Resources/licenses/"
cp -X "$project_dir/patches/strongswan-6.2.0-rekey-widen.patch" "$app/Contents/Resources/licenses/"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $release_version" "$app/Contents/Info.plist"
macdeployqt "$app" -no-codesign -verbose=1 -libpath="$OCGUI_DEPS_PREFIX/lib" \
    -executable="$app/Contents/MacOS/ocgui-ikev2" -executable="$app/Contents/Frameworks/ossl-modules/legacy.dylib"
# Remove build-host search paths and provide the packaged dependency root.
python3 "$project_dir/scripts/relocate-macos-bundle.py" "$app"
python3 "$project_dir/scripts/package-macos-dependencies.py" "$app" "$OCGUI_DEPS_PREFIX"
codesign --force --deep --sign - "$app"
codesign --verify --deep --strict "$app"
python3 "$project_dir/scripts/verify-macos-bundle.py" "$app" "$target_version"
# Strongly bound system symbols must exist in the oldest installed SDK too.
python3 "$project_dir/scripts/audit-macos-symbols.py" "$app" "$OCGUI_DEPS_SDK"

# -- packages and disk images: begin (tests/installer_scripts_test.py runs this part) --
OCGUI_DIST_DIR="$dist_dir" sh "$project_dir/scripts/build-macos-installer.sh" "$app"

# make_image "" DIR: the normal disk image around the package found in DIR.
# make_image "-<preset>" DIR: the same image around the package that carries
# the files of that preset.
stage=
preset_packages=
trap 'if [ -n "$stage" ]; then rm -rf "$stage"; fi
if [ -n "$preset_packages" ]; then rm -rf "$preset_packages"; fi' EXIT HUP INT TERM
make_image() {
    stage=$(mktemp -d "$dist_dir/dmg-stage.XXXXXX")
    cp -X "$project_dir/LICENSE.txt" "$stage/LICENSE.txt"
    cp -X "$project_dir/scripts/recover-killswitch.sh" "$stage/Recover Kill Switch.command"
    cp -X "$project_dir/scripts/clean-macos-all.sh" "$stage/Clean OpenConnect.command"
    cp -X "$project_dir/README.md" "$stage/README.md"
    cp -X "$project_dir/README.ru.md" "$stage/README.ru.md"
    cp -X "$project_dir/UPSTREAM.md" "$stage/UPSTREAM.md"
    cp -X "$project_dir/AUTHORS" "$stage/AUTHORS"
    mkdir -p "$stage/docs"
    for document in windows.md windows.ru.md windows-architecture.md macos-killswitch.md \
        office-mode.md office.example.json; do
        cp -X "$project_dir/docs/$document" "$stage/docs/$document"
    done
    cp -X "$project_dir/docs/macos-killswitch.md" "$stage/ARCHITECTURE.md"
    cp -X "$2/OpenConnect-GUI-KillSwitch-Setup-$(uname -m)-v$release_version$1.pkg" "$stage/"
    # Nothing a preset adds may be in the normal disk image.
    if [ -z "$1" ]; then python3 "$project_dir/scripts/preset-builds.py" check-clean "$stage"; fi
    image="$dist_dir/OpenConnect-GUI-KillSwitch-$(uname -m)-v$release_version$1.dmg"
    hdiutil create -ov -volname 'OpenConnect Kill Switch' -srcfolder "$stage" \
        -format UDZO "$image"
    (cd "$dist_dir" && shasum -a 256 "$(basename "$image")") > "$image.sha256"
    rm -rf "$stage"
    stage=
    printf '\nCreated: %s\n' "$image"
}
make_image "" "$dist_dir"
# One more disk image for every presets/<name>/ with a default-servers.json, an
# office.json or both. A build with a preset is one file, the disk image: its
# package is made in a folder of its own and is kept only inside that image.
for preset in $(python3 "$project_dir/scripts/preset-builds.py" list); do
    preset_packages=$(mktemp -d "$dist_dir/preset-stage.XXXXXX")
    OCGUI_DIST_DIR="$preset_packages" sh "$project_dir/scripts/build-macos-installer.sh" "$app" "$preset"
    make_image "-$preset" "$preset_packages"
    rm -rf "$preset_packages"
    preset_packages=
done
# -- packages and disk images: end --
python3 "$project_dir/scripts/package-openconnect-source.py"
python3 "$project_dir/scripts/package-strongswan-source.py"
