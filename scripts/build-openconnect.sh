#!/bin/sh
# Reproducible dependency build; no system installation or trust-store changes.
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
deps="$project_dir/build/deps"
prefix="$deps/openconnect"
source="$deps/source/openconnect-9.21"
archive="$deps/openconnect-9.21.tar.gz"
# Upstream changes after the 9.21 release (git b2de2e63, 2026-12-08): library
# sources only, so the release tarball's generated configure stays valid.
upstream_patch="$project_dir/patches/openconnect-9.21-upstream-b2de2e63.patch"
patch_file="$project_dir/patches/openconnect-9.21-tls12-policy.patch"
expected='5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58'
mkdir -p "$deps/source"
patch_hash=$(shasum -a 256 "$upstream_patch" | cut -d ' ' -f 1)
patch_hash="$patch_hash:$(shasum -a 256 "$patch_file" | cut -d ' ' -f 1)"
options_patch="$project_dir/patches/openconnect-9.21-session-options.patch"
patch_hash="$patch_hash:$(shasum -a 256 "$options_patch" | cut -d ' ' -f 1)"
# A stalled TLS handshake must not hold up Cancel (see the patch header comment).
handshake_patch="$project_dir/patches/openconnect-9.21-cancellable-handshake.patch"
patch_hash="$patch_hash:$(shasum -a 256 "$handshake_patch" | cut -d ' ' -f 1)"
ucrt_patch="$project_dir/patches/openconnect-9.21-ucrt.patch"
patch_hash="$patch_hash:$(shasum -a 256 "$ucrt_patch" | cut -d ' ' -f 1)"
stamp="$expected:$patch_hash:$(uname -s):${MACOSX_DEPLOYMENT_TARGET:-}:${OCGUI_DEPS_PREFIX:-}:${OCGUI_DEPS_SDK:-}:private-prefix-v1"
if [ -f "$prefix/ocgui-build-stamp" ] && [ -f "$prefix/include/openconnect.h" ] \
    && [ "$(cat "$prefix/ocgui-build-stamp")" = "$stamp" ]; then
    printf '%s\n' 'Pinned OpenConnect + TLS compatibility API is ready.'
    exit 0
fi
if [ -n "${OCGUI_DEPS_PREFIX:-}" ]; then
    # macOS: link only the private dependency prefix built for the deployment
    # floor. The host package manager's libraries target the build host's OS.
    sdk=${OCGUI_DEPS_SDK:-$(/usr/bin/xcrun --sdk macosx --show-sdk-path)}
    SDKROOT=$sdk
    PKG_CONFIG_LIBDIR="$OCGUI_DEPS_PREFIX/lib/pkgconfig"
    # System libraries ship without pkg-config files.
    LIBXML2_CFLAGS="-I$sdk/usr/include/libxml2"
    LIBXML2_LIBS='-lxml2'
    ZLIB_CFLAGS=''
    ZLIB_LIBS='-lz'
    export SDKROOT PKG_CONFIG_LIBDIR LIBXML2_CFLAGS LIBXML2_LIBS ZLIB_CFLAGS ZLIB_LIBS
    unset PKG_CONFIG_PATH
fi
if [ ! -f "$archive" ]; then
    # The same file from three places: the first does not always answer. What
    # counts is the pinned SHA-256 below, not where it comes from.
    for address in 'https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz' \
        'https://deb.debian.org/debian/pool/main/o/openconnect/openconnect_9.21.orig.tar.gz' \
        'https://distfiles.macports.org/openconnect/openconnect-9.21.tar.gz'; do
        # Not the exit code: the curl of macOS reports success after --retry in vain.
        rm -f "$archive.part"
        curl --fail --location --retry 2 --connect-timeout 10 --max-time 240 "$address" -o "$archive.part" || :
        if [ -f "$archive.part" ] && [ "$(shasum -a 256 "$archive.part" | cut -d ' ' -f 1)" = "$expected" ]; then
            mv "$archive.part" "$archive"; break
        fi
    done
    [ -f "$archive" ] || { printf '%s\n' 'OpenConnect source could not be downloaded.' >&2; exit 1; }
fi
actual=$(shasum -a 256 "$archive" | cut -d ' ' -f 1)
if [ "$actual" != "$expected" ]; then
    printf '%s\n' 'OpenConnect source SHA-256 mismatch.' >&2; exit 1
fi
# Only this pinned, generated dependency directory is replaced.
if [ -d "$source" ]; then rm -rf "$source"; fi
tar -xzf "$archive" -C "$deps/source"
patch -d "$source" -p1 < "$upstream_patch"
patch -d "$source" -p1 < "$patch_file"
patch -d "$source" -p1 < "$options_patch"
patch -d "$source" -p1 < "$handshake_patch"
patch -d "$source" -p1 < "$ucrt_patch"
case "$(uname -s)" in
    MINGW*|MSYS*) vpnc_script='vpnc-script.js' ;;
    *) vpnc_script='/etc/vpnc/vpnc-script' ;;
esac
cd "$source"
./configure --prefix="$prefix" --with-gnutls --without-openssl --without-libproxy \
    --without-libpskc --without-libpcsclite --with-vpnc-script="$vpnc_script" \
    --disable-nls --disable-static --enable-shared \
    CFLAGS="-O2 -ffile-prefix-map=$source=."
make -j 6 libopenconnect.la
make install-libLTLIBRARIES install-includeHEADERS install-pkgconfigDATA
printf '%s\n' "$stamp" > "$prefix/ocgui-build-stamp"
