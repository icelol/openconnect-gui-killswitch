// SPDX-License-Identifier: GPL-2.0-or-later
#include "ServiceUsers.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QTextStream>
#include <cstdio>
#ifdef Q_OS_WIN
#include "WindowsSystemService.h"
#include <windows.h>
#include <shlobj.h>
#else
#include <QProcess>
#include <Security/AuthSession.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <bsm/libbsm.h>
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#ifndef Q_OS_WIN
QString ServiceUsers::file() { return QStringLiteral("/Library/Application Support/OpenConnect-GUI-KillSwitch/service.json"); }

bool ServiceUsers::read(const QString& path, ServiceUsers& users, QJsonObject* fields)
{
    struct stat info{};
    if (::lstat(QFile::encodeName(path).constData(), &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != ::geteuid() || (info.st_mode & 0077)) return false;
    QFile config(path);
    return config.open(QIODevice::ReadOnly) && config.size() <= 4096 && parse(config.readAll(), users, fields);
}

bool ServiceUsers::write(const QString& path, const QJsonObject& fields, QString& error) const
{
    struct stat info{};
    const auto directory = QFileInfo(path).absolutePath();
    if (::lstat(QFile::encodeName(directory).constData(), &info) != 0 || !S_ISDIR(info.st_mode)
        || info.st_uid != ::geteuid() || (info.st_mode & 0022)) {
        error = QStringLiteral("%1 is missing, or not only administrators can write there").arg(directory);
        return false;
    }
    const auto contents = toJson(fields);
    const auto fresh = QFile::encodeName(path + QStringLiteral(".new")), target = QFile::encodeName(path);
    ::unlink(fresh.constData()); // left by a run that was cut off
    const int file = ::open(fresh.constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    bool done = file >= 0 && (::geteuid() != 0 || ::fchown(file, 0, 0) == 0) && ::fchmod(file, 0600) == 0
        && ::write(file, contents.constData(), size_t(contents.size())) == ssize_t(contents.size()) && ::fsync(file) == 0;
    if (file >= 0) done = ::close(file) == 0 && done;
    // One step: there is always either the old file or the new one.
    done = done && ::rename(fresh.constData(), target.constData()) == 0;
    if (!done) { ::unlink(fresh.constData()); error = QStringLiteral("%1 cannot be written").arg(path); }
    return done;
}

uint ServiceUsers::atScreen()
{
    uid_t uid = 0;
    const auto name = SCDynamicStoreCopyConsoleUser(nullptr, &uid, nullptr);
    if (!name) return 0; // the login window
    CFRelease(name);
    return uid;
}

ServiceUsers::Seat ServiceUsers::seatAfter(int error)
{
    // Only a system that does not know the question leaves it open. Any other
    // failure a caller can bring about itself: it hangs up, or lets a program
    // that has ended speak for it, and what it sent is still read.
    return error == ENOSYS || error == ENOTSUP || error == EOPNOTSUPP || error == ENOPROTOOPT || error == EPERM ? Seat::Untold : Seat::Gone;
}

ServiceUsers::Seat ServiceUsers::seatOf(int socket, quint32& bits)
{
    static_assert(sessionHasGraphicAccess == 0x0010 && sessionIsRemote == 0x1000, "ServiceUsers::seat() reads these bits");
    audit_token_t caller;
    socklen_t size = sizeof caller;
    if (::getsockopt(socket, SOL_LOCAL, LOCAL_PEERTOKEN, &caller, &size) != 0) return seatAfter(errno);
    if (size != sizeof caller) return Seat::Gone;
    SessionAttributeBits told = 0;
    const OSStatus status = SessionGetInfo(SecuritySessionId(audit_token_to_asid(caller)), nullptr, &told);
    if (status == errSessionSuccess) return seat(bits = told);
    // It hands on what the system call said, counted from errSecErrnoBase.
    constexpr OSStatus errnoBase = 100000, errnoLimit = 100255;
    return seatAfter(status > errnoBase && status <= errnoLimit ? status - errnoBase : EINVAL);
}

QString ServiceUsers::personHere()
{
    const auto uid = atScreen();
    return uid >= firstPerson ? QString::number(uid) : QString();
}
#endif

int ServiceUsers::choose(const QString& wish, const QString& path, const QString& person, QTextStream& out, bool& changed)
{
    changed = false;
    ServiceUsers users;
    QJsonObject fields;
    const bool known = read(path, users, &fields);
    if (wish.isEmpty() && !known) { out << "service.json is missing or damaged. Install the program again.\n"; return 1; }
    if (!wish.isEmpty()) {
        auto next = installed(known ? std::optional(users) : std::nullopt, person);
        if (wish != QLatin1String("keep")) next.everyone = wish == QLatin1String("everyone");
        if (!next.everyone && next.account.isEmpty() && wish == QLatin1String("installer")) {
            out << "Nothing was changed. The program was installed while nobody was signed in, and nobody is signed in now: "
                   "there is no account to choose. Repeat this while the person is at the computer.\n";
            return 1;
        }
        QString error;
        if (!next.write(path, fields, error)) { out << "Nothing was changed. " << error << ".\n"; return 1; }
        changed = !known || !(next == users);
        users = next;
    }
    if (users.everyone) out << "Every person who is signed in at this computer controls the program.\n";
    else if (users.account.isEmpty()) out << "Only administrators control the program.\n";
    else out << "Only the account " << users.account << " and administrators control the program.\n";
    return 0;
}

int runServiceUsersTool(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const auto arguments = app.arguments().mid(1);
    const auto wish = arguments.value(1);
    QString text;
    QTextStream out(&text);
    int code = 2;
    if (arguments.value(0) != QLatin1String("--service-users") || arguments.size() > 2
        || (arguments.size() == 2 && !QStringList{"everyone", "installer", "keep"}.contains(wish))) {
        out << "--service-users            who controls the program on this computer?\n"
               "--service-users everyone   every person who is signed in at the computer. So it is after an installation\n"
               "--service-users installer  only the account it was installed from, and administrators\n"
               "All three as administrator. An update keeps the choice.\n";
#ifdef Q_OS_WIN
    } else if (!IsUserAnAdmin()) {
#else
    } else if (::geteuid() != 0) {
#endif
        out << "Run this command as administrator.\n";
        code = 1;
    } else {
        bool changed = false;
        code = ServiceUsers::choose(wish, ServiceUsers::file(), ServiceUsers::personHere(), out, changed);
        // The installers start the service themselves.
        if (code == 0 && changed && wish != QLatin1String("keep")) {
#ifdef Q_OS_WIN
            const bool again = WindowsSystemService::restart();
#else
            // launchd starts it again at once. The rules stay loaded meanwhile.
            QProcess launchctl;
            launchctl.start(QStringLiteral("/bin/launchctl"), {"kill", "SIGTERM", "system/net.openconnect-vpn.killswitch.service"});
            const bool again = launchctl.waitForFinished(10000) && launchctl.exitStatus() == QProcess::NormalExit && launchctl.exitCode() == 0;
#endif
            out << (again ? "The service starts again with it: a VPN that was connected ends, the block stays as it was.\n"
                          : "The service could not be started again. The change applies after a restart of the computer.\n");
        }
    }
    const auto bytes = text.toLatin1();
    std::fwrite(bytes.constData(), 1, size_t(bytes.size()), stdout);
    std::fflush(stdout);
    return code;
}
