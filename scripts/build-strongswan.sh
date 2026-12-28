#!/bin/sh
# The parts of strongSwan the IKEv2 engine is made of (src/ikev2), as static
# libraries in build/deps/strongswan. Pinned source, nothing is installed.
# MSYS2 UCRT64 on Windows, the private dependency prefix on macOS.
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=6.2.0
expected='d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c'
deps="$project_dir/build/deps"
archive="$deps/strongswan-$version.tar.bz2"
root="$deps/strongswan"
source="$root/source"
# A client learns new networks when a CHILD_SA is rekeyed (see the patch).
patch_file="$project_dir/patches/strongswan-$version-rekey-widen.patch"
# What a login with a user name and a password to a gateway with a certificate
# needs. No plugin that reads a file, runs a program or listens to anybody:
# addresses, IPsec and the settings come from the engine itself.
options='--disable-defaults --disable-dependency-tracking --enable-monolithic --enable-static --disable-shared
    --enable-ikev2 --enable-libipsec --enable-nonce --enable-openssl --enable-pem --enable-pkcs1 --enable-pkcs8
    --enable-x509 --enable-pubkey --enable-constraints --enable-eap-identity --enable-eap-mschapv2 --enable-eap-gtc'
flags='-O2 -g'
case "$(uname -s)" in
    # The programs are not built, but without one the libraries are not either.
    MINGW*|MSYS*) options="$options --host=x86_64-w64-mingw32 --enable-svc --enable-socket-win"
        # strongSwan's own Windows build needs the first (scripts/test.sh there).
        flags="$flags -mno-ms-bitfields -Wno-incompatible-pointer-types" ;;
    Darwin) options="$options --enable-charon --enable-socket-default"
        flags="$flags -ffile-prefix-map=$source=. -ffile-prefix-map=$root=." ;;
    *) options="$options --enable-charon --enable-socket-default" ;;
esac
# The libraries are static: another OpenSSL needs another build.
openssl_version=$(pkg-config --modversion libcrypto 2>/dev/null || true)
stamp="$expected:$openssl_version:$(shasum -a 256 "$patch_file" | cut -d ' ' -f 1):$(printf '%s' "$options" | shasum -a 256 | cut -d ' ' -f 1):$flags:${MACOSX_DEPLOYMENT_TARGET:-}:${OCGUI_DEPS_PREFIX:-}:v3"
if [ -f "$root/stamp" ] && [ "$(cat "$root/stamp")" = "$stamp" ]; then
    printf '%s\n' "Pinned strongSwan $version is ready."
    exit 0
fi
mkdir -p "$deps"
if [ ! -f "$archive" ]; then
    curl --fail --silent --show-error --location --retry 3 --connect-timeout 10 --max-time 240 \
        "https://github.com/strongswan/strongswan/releases/download/$version/strongswan-$version.tar.bz2" -o "$archive"
fi
actual=$(shasum -a 256 "$archive" | cut -d ' ' -f 1)
if [ "$actual" != "$expected" ]; then
    printf '%s\n' 'strongSwan source SHA-256 mismatch.' >&2; exit 1
fi
# Only this pinned, generated dependency directory is replaced.
if [ -d "$root" ]; then rm -rf "$root"; fi
mkdir -p "$root/build"
tar -xjf "$archive" -C "$root"
mv "$root/strongswan-$version" "$source"
patch -d "$source" -p1 < "$patch_file"
if [ -n "${OCGUI_DEPS_PREFIX:-}" ]; then
    sdk=${OCGUI_DEPS_SDK:-$(/usr/bin/xcrun --sdk macosx --show-sdk-path)}
    SDKROOT=$sdk
    export SDKROOT
    CPPFLAGS="-I$OCGUI_DEPS_PREFIX/include"
    LDFLAGS="-L$OCGUI_DEPS_PREFIX/lib"
    export CPPFLAGS LDFLAGS
fi
cd "$root/build"
# Regular expressions in identities are of no use here and would bring four
# more libraries to Windows.
# shellcheck disable=SC2086
ac_cv_search_regcomp=no "$source/configure" --quiet $options CFLAGS="$flags" || { tail -40 config.log >&2; exit 1; }
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc)
for part in libstrongswan libipsec libcharon; do make -s -j "$jobs" -C "src/$part"; done
printf '%s\n' "$stamp" > "$root/stamp"
