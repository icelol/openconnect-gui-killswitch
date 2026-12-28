// SPDX-License-Identifier: GPL-2.0-or-later
#include "MacBootGuard.h"
#include "DiskLimits.h"
#include "NetworkGuard.h"
#include "MacPfStates.h"
#include "MacPreferencesMigration.h"
#include "OfficeMode.h"
#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QHostInfo>
#include <QNetworkInterface>
#include <QProcess>
#include <QTextStream>
#include <QTemporaryDir>
extern "C" {
#include <openconnect.h>
}
#ifdef Q_OS_MACOS
#include <unistd.h>
#endif

QString bootProtectionPath()
{
    return QStringLiteral("/Library/Application Support/OpenConnect-GUI-KillSwitch/boot.json");
}

namespace {
void quietProgress(void*, int, const char*, ...) {}

// macOS may start PF with an empty root ruleset. In that case only, load
// the administrator's existing /etc/pf.conf. Never replace a live ruleset.
bool bootstrapEmptyPf(QString& error)
{
    auto run = [](const QStringList& args, QString& output) {
        QProcess process;
        process.start("/sbin/pfctl", args);
        if (!process.waitForStarted(3000) || !process.waitForFinished(5000)) {
            process.kill();
            process.waitForFinished(1000);
            return false;
        }
        output = QString::fromUtf8(process.readAllStandardOutput()).trimmed();
        return process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0;
    };
    QString filter, nat, anchors, ignored;
    if (!run({"-sr"}, filter) || !run({"-sn"}, nat) || !run({"-s", "Anchors"}, anchors)) {
        error = "Cannot inspect PF before boot protection";
        return false;
    }
    if (!filter.isEmpty())
        return true;
    if (!nat.isEmpty() || !anchors.isEmpty()) {
        error = "PF has NAT or anchors but no root hook; refusing to replace its configuration";
        return false;
    }
    if (!run({"-n", "-f", "/etc/pf.conf"}, ignored)
        || !run({"-f", "/etc/pf.conf"}, ignored)) {
        error = "Cannot initialize the empty PF ruleset from /etc/pf.conf";
        return false;
    }
    return true;
}
}

int restoreSavedProtection(NetworkGuard& guard, bool installer, const QString& host, QTextStream& out, QTextStream& err)
{
    QString error;
    // "--installer": the package's own restore step. An update must not cut
    // the user off: a saved ON without any gateway address, not loaded in the
    // firewall at this moment, would block everything including the VPN.
    bool leftOff = false;
    const bool restored = installer
        ? guard.restoreBootProtectionForInstaller(error, leftOff) : guard.restoreBootProtection(error);
    if (!restored || !guard.verify(error)) {
        err << error << '\n';
        return 1;
    }
    if (leftOff)
        out << "OPENCONNECT_KILLSWITCH_LEFT_OFF: the kill switch was saved as ON for " << host
            << " without a gateway address and was not active; it was left OFF so that this update does not"
               " block the network. Enable it again in the application.\n";
    else
        out << (guard.isArmed() ? "Boot kill switch armed; only VPN gateway and link setup are allowed\n"
                               : "Boot protection was explicitly disabled\n");
    return 0;
}

int runBootProtection(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    QTextStream out(stdout), err(stderr);
#ifndef Q_OS_MACOS
    err << "Boot protection requires macOS\n";
    return 1;
#else
    // launchd adds what is printed here to two files at every start of the
    // computer, and every ten seconds for as long as the early start fails.
    Disk::keepEnd(STDOUT_FILENO, Disk::bootLogFile(), Disk::bootLog);
    Disk::keepEnd(STDERR_FILENO, Disk::bootErrorFile(), Disk::bootLog);
    if (::geteuid() != 0) {
        err << "Administrator access is required for boot protection\n";
        return 1;
    }
    const auto arguments = app.arguments();
    QString error;
    if (arguments.contains("--migrate-preferences")) {
        bool valid = false;
        const int index = arguments.indexOf("--migrate-preferences") + 1;
        const auto uid = arguments.value(index).toUInt(&valid);
        if (!valid || !migrateLegacyPreferences(uid, error)) { err << error << '\n'; return 1; }
        out << "PASS: application preferences migrated to desktop user without logging values\n";
        return 0;
    }
    if (arguments.contains("--check-pf-abi")) {
        QList<MacPfStates::State> states;
        if (!MacPfStates::read(states, error)) { err << error << '\n'; return 1; }
        out << "PASS: macOS PF state ABI; " << states.size() << " states inspected without mutation\n";
        return 0;
    }
    if (arguments.contains("--check-storage")) {
        // Reproduce Authorization Services: real desktop UID, effective root.
        // Only a private temporary file is changed; no live policy or PF calls.
        QTemporaryDir directory("/private/tmp/ocgui-storage-check.XXXXXX");
        NetworkGuard::Policy test;
        test.host = "storage-check.invalid";
        const auto path = directory.filePath("boot.json");
        if (!directory.isValid() || !NetworkGuard::writeBootPolicy(path, test, false, error)) {
            err << error << '\n';
            return 1;
        }
        QProcess console;
        console.start("/usr/bin/stat", {"-f", "%u", "/dev/console"});
        if (!console.waitForFinished(3000))
            return 1;
        bool valid;
        const auto uid = QString::fromUtf8(console.readAllStandardOutput()).trimmed().toUInt(&valid);
        if (valid && uid < 500) { // installed over the network, nobody has signed in yet
            out << "PASS: protected settings can be written; nobody is signed in\n";
            return 0;
        }
        if (!valid || ::setreuid(uid, 0) != 0)
            return 1;
        const bool saved = NetworkGuard::writeBootPolicy(path, test, true, error)
            && NetworkGuard::writeBootPolicy(path, test, false, error);
        ::setreuid(0, 0);
        if (!saved) {
            err << error << '\n';
            return 1;
        }
        out << "PASS: protected settings toggle ON/OFF with desktop real UID and effective root\n";
        return 0;
    }
    if (arguments.contains("--check-tun")) {
        openconnect_init_ssl();
        auto vpn = openconnect_vpninfo_new("OpenConnect interface check", nullptr,
            nullptr, nullptr, quietProgress, nullptr);
        if (!vpn)
            return 1;
        const int result = openconnect_setup_tun_device(vpn, "/usr/bin/true", nullptr);
        const auto name = openconnect_get_ifname(vpn);
        const bool ok = result == 0 && name && QString::fromUtf8(name).startsWith("utun");
        openconnect_vpninfo_free(vpn);
        out << (ok ? "PASS: automatic utun allocation; no routes or VPN credentials used\n"
                   : "FAIL: automatic utun allocation\n");
        return ok ? 0 : 1;
    }
    NetworkGuard::Policy policy;
    bool enabled = true;
    if (arguments.contains("--prepare-boot")) {
        // Installation must work offline and must not activate protection.
        if (QFile::exists(bootProtectionPath())) {
            if (!NetworkGuard::readBootPolicy(bootProtectionPath(), policy, enabled, error)) {
                err << error << '\n';
                return 1;
            }
        } else {
            policy.host = "unconfigured.invalid";
            policy.port = 443;
            policy.udpPorts = {443};
            // Fresh installs leave the normal network available. Only an
            // explicit switch in the GUI may enable boot protection.
            if (!NetworkGuard::writeBootPolicy(bootProtectionPath(), policy, false, error)) {
                err << error << '\n';
                return 1;
            }
        }
        out << "Boot protection configuration is ready; no credentials stored\n";
        return 0;
    }
    if (!NetworkGuard::readBootPolicy(bootProtectionPath(), policy, enabled, error)) {
        err << error << '\n';
        return 1;
    }
    if (!enabled) {
        out << "Boot protection was explicitly disabled\n";
        return 0;
    }
    if (arguments.contains("--check-boot")) {
        out << "Boot protection is configured for " << policy.host << '\n';
        return 0;
    }
    if (arguments.contains("--verify-guard")) {
        NetworkGuard guard;
        if (!guard.verifySavedState(error)) {
            err << error << '\n';
            return 1;
        }
        out << "PASS: active PF protection matches its saved policy\n";
        return 0;
    }
    // The installer does not prepare PF for a policy it is about to leave off.
    const bool mayLeaveOff = arguments.contains("--installer") && policy.addresses.isEmpty();
    if (!mayLeaveOff && !bootstrapEmptyPf(error)) {
        err << error << '\n';
        return 1;
    }
    NetworkGuard guard({}, "/var/run/openconnect-gui-killswitch/state.json", bootProtectionPath());
    guard.setLog([&out](const QString& line) { out << line << '\n'; });
    // The office is open in a saved block as well: an update must not be felt
    // there, not even until the service runs again.
    if (!guard.setAccess(OfficeMode::savedAccess(QFileInfo(bootProtectionPath()).path()), error)) out << error << '\n';
    return restoreSavedProtection(guard, arguments.contains("--installer"), policy.host, out, err);
#endif
}
