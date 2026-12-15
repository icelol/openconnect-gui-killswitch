#!/usr/bin/env python3
"""Build every bundled macOS library from pinned sources for one deployment floor.

Package-manager bottles target the build host's macOS and fail to load on an
older system. This script builds the inputs listed in macos-dependencies.json
into a private prefix under build/deps; it installs nothing system-wide and
does not read or relink the host package manager's libraries.

Usage: build-macos-deps.py [component ...]   (default: all, in manifest order)
       build-macos-deps.py --deps-sdk          (print the SDK used for C libraries)
Prints the prefix on the last line.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / 'scripts/macos-dependencies.json').read_text())
TARGET = os.environ.get('OCGUI_DEPLOYMENT_TARGET', MANIFEST['minimum_macos'])
assert re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,2}', TARGET), 'Invalid OCGUI_DEPLOYMENT_TARGET'
ARCH = os.uname().machine
PREFIX = ROOT / 'build/deps' / ('macos-' + TARGET)
WORK = ROOT / 'build/deps' / ('macos-src-' + TARGET)
CACHE = ROOT / 'build/dependency-source-cache'
STAMPS = PREFIX / '.ocgui-stamps'
JOBS = str(os.cpu_count() or 4)
# Configuration directory compiled into GnuTLS, p11-kit and OpenSSL. These
# libraries run inside the root service: a trust store, PKCS#11 module list or
# library configuration read from a user-writable place (such as a package
# manager's etc directory) would let an unprivileged process add a trusted CA
# or load code into it. The directory below is created root-owned by the
# installer's payload parent and normally does not exist, so only the CA
# bundle shipped inside the application is trusted. Nothing is installed there.
RUNTIME_ETC = os.environ.get('OCGUI_RUNTIME_ETC', '/Library/PrivilegedHelperTools/OpenConnect-KillSwitch/etc')
# Components whose build embeds RUNTIME_ETC.
RUNTIME_ETC_USERS = {'p11-kit', 'gnutls', 'openssl'}

def sdk_path(variable, oldest=False):
    value = os.environ.get(variable)
    if not value:
        value = subprocess.check_output(['/usr/bin/xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip()
        if oldest:
            # Versioned SDKs installed next to the default one, lowest first.
            versions = {}
            for path in Path(value).resolve().parent.glob('MacOSX*.sdk'):
                match = re.fullmatch(r'MacOSX(\d+(?:\.\d+)*)\.sdk', path.resolve().name)
                if match:
                    versions[tuple(map(int, match.group(1).split('.')))] = path.resolve()
            if versions:
                value = str(versions[min(versions)])
    assert Path(value, 'usr/include').is_dir(), 'Missing macOS SDK: ' + value
    return str(Path(value).resolve())


# Plain C libraries probe functions by linking, which finds symbols that are
# newer than the deployment floor. Build them against the oldest installed SDK
# (override: OCGUI_DEPS_SDK); Qt and the application guard newer APIs
# themselves and use the default SDK (override: OCGUI_QT_SDK).
DEPS_SDK = sdk_path('OCGUI_DEPS_SDK', oldest=True)
QT_SDK = sdk_path('OCGUI_QT_SDK')


# Source and prefix locations of the build host must not end up in shipped
# binaries (assert messages, recorded compiler flags): they name a local
# account and a directory that account can write.
PATH_MAP = ' -ffile-prefix-map=' + str(WORK) + '=/ocgui-src -ffile-prefix-map=' + str(PREFIX) + '=/ocgui-deps'


def environment(sdk=DEPS_SDK):
    env = dict(os.environ)
    for name in ('PKG_CONFIG_PATH', 'CPATH', 'LIBRARY_PATH', 'CMAKE_PREFIX_PATH', 'CFLAGS', 'CXXFLAGS',
                 'CPPFLAGS', 'LDFLAGS', 'DYLD_LIBRARY_PATH', 'MAKEFLAGS'):
        env.pop(name, None)
    env.update(
        MACOSX_DEPLOYMENT_TARGET=TARGET, SDKROOT=sdk, CC='/usr/bin/clang', CXX='/usr/bin/clang++',
        CFLAGS='-O2 -arch ' + ARCH + PATH_MAP, CXXFLAGS='-O2 -arch ' + ARCH + PATH_MAP,
        CPPFLAGS='-I' + str(PREFIX / 'include'), LDFLAGS='-arch ' + ARCH + ' -L' + str(PREFIX / 'lib'),
        PKG_CONFIG_LIBDIR=str(PREFIX / 'lib/pkgconfig'),
        # System libraries ship without pkg-config files.
        LIBFFI_CFLAGS='-I' + sdk + '/usr/include/ffi', LIBFFI_LIBS='-lffi',
        LIBXML2_CFLAGS='-I' + sdk + '/usr/include/libxml2', LIBXML2_LIBS='-lxml2',
        ZLIB_CFLAGS='', ZLIB_LIBS='-lz')
    return env


def run(*command, cwd, env=None):
    print('+ ' + ' '.join(map(str, command)), flush=True)
    subprocess.run(list(map(str, command)), cwd=cwd, env=env or environment(), check=True)


def fetch(source):
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / source['sha256']
    if not path.is_file():
        print('Fetching ' + source['url'], flush=True)
        request = urllib.request.Request(source['url'], headers={'User-Agent': 'OpenConnect-release-source-inputs'})
        with urllib.request.urlopen(request, timeout=240) as response:
            data = response.read()
        assert hashlib.sha256(data).hexdigest() == source['sha256'], 'Source SHA-256 mismatch: ' + source['url']
        path.write_bytes(data)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == source['sha256'], 'Cached source SHA-256 mismatch'
    return path


def unpack(component):
    folder = WORK / component['name']
    if folder.exists():
        shutil.rmtree(folder)  # only this generated source directory
    folder.mkdir(parents=True)
    sources = [fetch(source) for source in component['sources']]
    run('/usr/bin/tar', '-xf', sources[0], '-C', folder, '--strip-components', '1', cwd=WORK)
    for patch in sources[1:]:
        run('/usr/bin/patch', '-p1', '-i', patch, cwd=folder)
    return folder


def configure(folder, *arguments, env=None, staged=False):
    env = env or environment()
    run('./configure', '--prefix=' + str(PREFIX), '--disable-dependency-tracking', '--disable-silent-rules',
        *arguments, cwd=folder, env=env)
    run('make', '-j' + JOBS, cwd=folder, env=env)
    if not staged:
        run('make', 'install', cwd=folder, env=env)
        return
    # The compiled-in configuration directory belongs to the user's machine.
    # Install through a stage and keep only what lands in the private prefix.
    stage = folder / '_stage'
    run('make', 'install', 'DESTDIR=' + str(stage), cwd=folder, env=env)
    run('/usr/bin/ditto', str(stage) + str(PREFIX), PREFIX, cwd=folder)


def cmake(folder, *arguments, sdk=DEPS_SDK):
    env = environment(sdk)
    build = folder / '_build'
    run('cmake', '-S', folder, '-B', build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
        '-DCMAKE_INSTALL_PREFIX=' + str(PREFIX), '-DCMAKE_PREFIX_PATH=' + str(PREFIX),
        '-DCMAKE_IGNORE_PREFIX_PATH=/opt/homebrew;/usr/local;/opt/local',
        '-DCMAKE_OSX_DEPLOYMENT_TARGET=' + TARGET, '-DCMAKE_OSX_ARCHITECTURES=' + ARCH,
        '-DCMAKE_OSX_SYSROOT=' + sdk, '-DCMAKE_INSTALL_NAME_DIR=' + str(PREFIX / 'lib'),
        *arguments, cwd=folder, env=env)
    run('cmake', '--build', build, cwd=folder, env=env)
    run('cmake', '--install', build, cwd=folder, env=env)


def build_gmp(folder):
    cpu = 'aarch64' if ARCH == 'arm64' else ARCH
    configure(folder, '--disable-static', '--enable-shared', '--with-pic',
              '--build=' + cpu + '-apple-darwin' + os.uname().release)


def build_nettle(folder):
    configure(folder, '--enable-shared', '--disable-static', '--disable-documentation', '--disable-openssl')


def build_libtasn1(folder):
    configure(folder, '--disable-static', '--disable-doc')


def build_libunistring(folder):
    env = environment()
    env['am_cv_func_iconv_works'] = 'yes'
    configure(folder, '--disable-static', env=env)


def build_libidn2(folder):
    configure(folder, '--disable-static', '--disable-nls', '--disable-doc')


def build_p11_kit(folder):
    configure(folder, '--sysconfdir=' + RUNTIME_ETC,
              '--with-module-config=' + RUNTIME_ETC + '/pkcs11/modules',
              '--with-trust-paths=' + RUNTIME_ETC + '/ca-certificates/cert.pem',
              '--with-module-path=' + RUNTIME_ETC + '/pkcs11/lib',
              '--without-systemd', '--without-bash-completion', '--disable-nls', '--disable-doc', staged=True)


def build_gnutls(folder):
    configure(folder, '--disable-libdane', '--disable-static', '--disable-heartbeat-support', '--with-p11-kit',
              '--sysconfdir=' + RUNTIME_ETC,
              '--with-default-trust-store-file=' + RUNTIME_ETC + '/gnutls/cert.pem',
              '--disable-nls', '--disable-doc', '--disable-tests', '--disable-tools', '--disable-cxx',
              '--without-brotli', '--without-zstd', '--without-tpm', '--without-tpm2', staged=True)


def build_lz4(folder):
    env = environment()
    run('make', '-C', 'lib', '-j' + JOBS, 'install', 'PREFIX=' + str(PREFIX), 'BUILD_STATIC=no', cwd=folder, env=env)


def libtom(folder, env):
    # makefile.shared needs GNU libtool; macOS /usr/bin/libtool is a different tool.
    run('make', '-f', 'makefile.shared', '-j' + JOBS, 'install', 'PREFIX=' + str(PREFIX), 'LIBTOOL=glibtool',
        cwd=folder, env=env)


def build_libtommath(folder):
    libtom(folder, environment())


def build_libtomcrypt(folder):
    env = environment()
    env['CFLAGS'] += ' -DUSE_GMP -DGMP_DESC -DUSE_LTM -DLTM_DESC -I' + str(PREFIX / 'include')
    env['EXTRALIBS'] = '-L' + str(PREFIX / 'lib') + ' -lgmp -ltommath'
    libtom(folder, env)


def build_stoken(folder):
    # Only libstoken is bundled. The release archive has no generated configure;
    # compiling its five sources directly avoids an automake build dependency.
    header = (folder / 'src/stoken.h').read_text()
    major, minor = (re.search(r'#define STOKEN_API_VER_' + part + r'\s+(\d+)', header).group(1)
                    for part in ('MAJOR', 'MINOR'))
    (folder / 'config.h').write_text(''.join('#define ' + name + ' 1\n' for name in (
        'HAVE_MLOCKALL', 'HAVE_MKSTEMPS', 'HAVE_STRCASESTR', 'HAVE_ASPRINTF', 'HAVE_GMTIME_R', 'HAVE_TIMEGM'))
        + '#define PACKAGE_VERSION "0.93"\n#define VERSION "0.93"\n')
    env = environment()
    library = PREFIX / 'lib' / ('libstoken.' + major + '.dylib')
    version = str(int(major) + int(minor)) + '.0.0'  # libtool -version-number on Darwin
    run('/usr/bin/clang', *env['CFLAGS'].split(), '-DLTM_DESC', '-DLIBSTOKEN_BUILD',
        '-DDATA_DIR="' + str(PREFIX / 'share') + '"', '-I.', '-Isrc', '-I' + str(PREFIX / 'include'),
        *env['LIBXML2_CFLAGS'].split(), '-dynamiclib', '-install_name', library,
        '-compatibility_version', version, '-current_version', version, '-o', library,
        'src/library.c', 'src/securid.c', 'src/sdtid.c', 'src/compat.c', 'src/stc-tomcrypt.c',
        '-L' + str(PREFIX / 'lib'), '-ltomcrypt', '-lxml2', cwd=folder, env=env)
    link = PREFIX / 'lib/libstoken.dylib'
    if link.is_symlink() or link.exists():
        link.unlink()
    link.symlink_to(library.name)
    shutil.copy2(folder / 'src/stoken.h', PREFIX / 'include/stoken.h')
    (PREFIX / 'lib/pkgconfig/stoken.pc').write_text(
        'prefix=' + str(PREFIX) + '\nlibdir=${prefix}/lib\nincludedir=${prefix}/include\n\n'
        'Name: stoken\nDescription: Software token\nVersion: 0.93\n'
        'Libs: -L${libdir} -lstoken\nLibs.private: -ltomcrypt -lxml2\nCflags: -I${includedir}\n')


def build_openssl(folder):
    env = environment()
    # OpenSSL has no dependencies in the prefix; without these the recorded
    # compiler command line would carry the prefix path.
    env.pop('CPPFLAGS'); env.pop('LDFLAGS')
    # OpenSSL stores its compiler command line in the library and compiles with
    # relative source paths, so the path map would only add the paths it hides.
    env['CFLAGS'] = env['CFLAGS'].replace(PATH_MAP, ''); env['CXXFLAGS'] = env['CXXFLAGS'].replace(PATH_MAP, '')
    # Providers are looked up in a compiled-in directory. Point it at the
    # root-owned runtime directory, never at the build prefix.
    modules = 'MODULESDIR=' + RUNTIME_ETC + '/openssl@4/ossl-modules'
    run('./Configure', 'darwin64-' + ARCH + '-cc', 'shared', 'no-tests', 'no-docs', '--prefix=' + str(PREFIX),
        '--libdir=lib', '--openssldir=' + RUNTIME_ETC + '/openssl@4', cwd=folder, env=env)
    run('make', '-j' + JOBS, modules, cwd=folder, env=env)
    # Libraries and headers only: nothing is written to the runtime directory.
    run('make', 'install_dev', modules, cwd=folder, env=env)


def build_fmt(folder):
    cmake(folder, '-DBUILD_SHARED_LIBS=ON', '-DFMT_TEST=OFF', '-DFMT_DOC=OFF')


def build_spdlog(folder):
    tweak = folder / 'include/spdlog/tweakme.h'
    text = tweak.read_text()
    assert '// #define SPDLOG_FMT_EXTERNAL' in text
    tweak.write_text(text.replace('// #define SPDLOG_FMT_EXTERNAL',
                                  '#ifndef SPDLOG_FMT_EXTERNAL\n#define SPDLOG_FMT_EXTERNAL\n#endif', 1))
    cmake(folder, '-DSPDLOG_BUILD_SHARED=ON', '-DSPDLOG_FMT_EXTERNAL=ON', '-DSPDLOG_BUILD_EXAMPLE=OFF',
          '-DSPDLOG_BUILD_TESTS=OFF', '-DSPDLOG_BUILD_BENCH=OFF')


def build_qtbase(folder):
    # Qt's own copies replace the package-manager libraries used by 1.2.x;
    # GLib, D-Bus and ICU are not needed on macOS. TLS stays OpenSSL as before.
    cmake(folder, '-DQT_BUILD_EXAMPLES=OFF', '-DQT_BUILD_TESTS=OFF', '-DQT_NO_APPLE_SDK_AND_XCODE_CHECK=ON',
          '-DFEATURE_relocatable=ON', '-DFEATURE_framework=ON', '-DFEATURE_pkg_config=OFF',
          '-DFEATURE_openssl_linked=ON', '-DOPENSSL_ROOT_DIR=' + str(PREFIX),
          '-DFEATURE_system_doubleconversion=OFF', '-DFEATURE_system_freetype=OFF',
          '-DFEATURE_system_harfbuzz=OFF', '-DFEATURE_system_jpeg=OFF', '-DFEATURE_system_libb2=OFF',
          '-DFEATURE_system_pcre2=OFF', '-DFEATURE_system_png=OFF', '-DFEATURE_system_zlib=ON',
          '-DFEATURE_system_textmarkdownreader=OFF',
          '-DFEATURE_glib=OFF', '-DFEATURE_dbus=OFF', '-DFEATURE_icu=OFF', '-DFEATURE_brotli=OFF',
          '-DFEATURE_zstd=OFF', '-DFEATURE_sql=OFF', '-DFEATURE_cups=OFF', sdk=QT_SDK)


def build_qt_module(folder):
    cmake(folder, '-DQT_BUILD_EXAMPLES=OFF', '-DQT_BUILD_TESTS=OFF', '-DQT_NO_APPLE_SDK_AND_XCODE_CHECK=ON',
          sdk=QT_SDK)


# (builder, recipe revision): bump the revision when a recipe changes.
RECIPES = {
    'gmp': (build_gmp, 2), 'nettle': (build_nettle, 2), 'libtasn1': (build_libtasn1, 2),
    'libunistring': (build_libunistring, 2), 'libidn2': (build_libidn2, 2), 'p11-kit': (build_p11_kit, 2),
    'gnutls': (build_gnutls, 2), 'lz4': (build_lz4, 2), 'libtommath': (build_libtommath, 2),
    'libtomcrypt': (build_libtomcrypt, 2), 'stoken': (build_stoken, 2), 'openssl': (build_openssl, 3),
    'fmt': (build_fmt, 2), 'spdlog': (build_spdlog, 2), 'qtbase': (build_qtbase, 2),
    'qtsvg': (build_qt_module, 2), 'qtscxml': (build_qt_module, 2),
}


def main():
    names = [component['name'] for component in MANIFEST['components']]
    assert set(names) == set(RECIPES), 'Manifest and recipes differ'
    if sys.argv[1:] == ['--deps-sdk']:
        print(DEPS_SDK)
        return
    selected = sys.argv[1:] or names
    assert set(selected) <= set(names), 'Unknown component'
    for folder in (PREFIX / 'lib/pkgconfig', PREFIX / 'include', STAMPS, WORK):
        folder.mkdir(parents=True, exist_ok=True)
    # The system libxml2 ships without a pkg-config file, yet openconnect.pc
    # names it; describe the SDK's copy so the restricted search path resolves.
    header = Path(DEPS_SDK, 'usr/include/libxml2/libxml/xmlversion.h').read_text(errors='replace')
    libxml_version = re.search(r'#define LIBXML_DOTTED_VERSION "([0-9.]+)"', header).group(1)
    (PREFIX / 'lib/pkgconfig/libxml-2.0.pc').write_text(
        'Name: libXML\nDescription: macOS system libxml2\nVersion: ' + libxml_version
        + '\nLibs: -lxml2\nCflags: -I' + DEPS_SDK + '/usr/include/libxml2\n')
    # The root service executes this script: take the pinned upstream revision,
    # never whatever the build host happens to have installed.
    script = PREFIX / 'etc/vpnc/vpnc-script'
    script.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(fetch(MANIFEST['vpnc_script']), script)
    # One reviewed change on top of upstream; the result is pinned as well, so
    # neither the download nor the patch tool can alter what root will run.
    subprocess.run(['/usr/bin/patch', '-s', '-p1', '--no-backup-if-mismatch', str(script),
                    str(ROOT / MANIFEST['vpnc_script']['patch'])], check=True, cwd=script.parent)
    assert hashlib.sha256(script.read_bytes()).hexdigest() == MANIFEST['vpnc_script']['patched_sha256'], \
        'Patched vpnc-script SHA-256 mismatch'
    script.chmod(0o755)
    for component in MANIFEST['components']:
        name = component['name']
        if name not in selected:
            continue
        builder, revision = RECIPES[name]
        sdk = QT_SDK if name.startswith('qt') else DEPS_SDK
        stamp = ':'.join([component['version'], *(source['sha256'] for source in component['sources']),
                          TARGET, ARCH, Path(sdk).name, RUNTIME_ETC if name in RUNTIME_ETC_USERS else '-',
                          str(revision)])
        marker = STAMPS / name
        if marker.is_file() and marker.read_text() == stamp:
            print('Ready: ' + name + ' ' + component['version'], flush=True)
            continue
        print('\n=== ' + name + ' ' + component['version'] + ' for macOS ' + TARGET + ' ===', flush=True)
        if marker.exists():
            marker.unlink()
        builder(unpack(component))
        marker.write_text(stamp)
    print(PREFIX)


if __name__ == '__main__':
    main()
