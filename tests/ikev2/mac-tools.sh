#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Puts the test gateway and what it needs of OpenSSL into one folder that works on
# another Mac (tests/ikev2/mac_scenario.py).   mac-tools.sh <folder>
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
out=$1
library=$(otool -L "$project_dir/build/bin/ikev2-test-gateway" | awk '/libcrypto/ { print $1 }')
name=$(basename "$library")
mkdir -p "$out/ossl-modules"
cp "$project_dir/build/bin/ikev2-test-gateway" "$library" "$out/"
cp "$(dirname "$library")/ossl-modules/legacy.dylib" "$out/ossl-modules/"
chmod u+w "$out/$name" "$out/ossl-modules/legacy.dylib"
install_name_tool -change "$library" "@executable_path/$name" "$out/ikev2-test-gateway" 2>/dev/null
install_name_tool -change "$library" "@executable_path/$name" "$out/ossl-modules/legacy.dylib" 2>/dev/null
for file in "$out/$name" "$out/ossl-modules/legacy.dylib" "$out/ikev2-test-gateway"; do codesign --force --sign - "$file" 2>/dev/null; done
otool -L "$out/ikev2-test-gateway"
