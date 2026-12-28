// SPDX-License-Identifier: GPL-2.0-or-later
#include "OfficeTool.h"

#include "Digest.h"
#include "NetworkLinks.h"
#include "OfficeCheck.h"
#include "OfficeDraft.h"
#include "OfficePolicy.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QLockFile>
#include <QTextStream>
#include <QThreadPool>
#include <QtConcurrent>
#include <algorithm>
#include <cstdio>
#ifdef Q_OS_WIN
#include "WindowsSystemService.h"
// clang-format off
#include <windows.h>
#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#include <sddl.h>
#include <shlobj.h>
// clang-format on
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using Office::Answer;
using Office::Link;
using Office::Policy;

namespace {

constexpr qint64 largestFile = 64 * 1024; // the service reads no more (Policy::read)
constexpr int checkLimitMs = 2500;

void say(QTextStream& out, const QString& fact) { out << fact << '\n'; }

QString shown(const QString& path) { return QDir::toNativeSeparators(path); }

QString shown(const Office::CheckServer& server)
{
    if (server.dns) return server.address + QStringLiteral(" (DNS)");
    const auto address = server.address.contains(QLatin1Char(':')) ? QLatin1Char('[') + server.address + QLatin1Char(']') : server.address;
    return address + QLatin1Char(':') + QString::number(server.port);
}

// The installers run this as administrator on a file that lies where anybody
// can put it. A link is refused, and what was looked at is what is read.
int openOrdinaryFile(const QString& path)
{
#ifdef Q_OS_WIN
    const auto native = QDir::toNativeSeparators(path).toStdWString();
    const auto open = [&native](DWORD flags) {
        return CreateFileW(native.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, flags, nullptr);
    };
    // A link is two files here: itself and the one it leads to. Its attribute
    // does not tell: what OneDrive keeps, often the whole desktop, has it too.
    const auto itself = open(FILE_FLAG_OPEN_REPARSE_POINT), handle = open(FILE_ATTRIBUTE_NORMAL);
    BY_HANDLE_FILE_INFORMATION named{}, opened{};
    const bool ordinary = itself != INVALID_HANDLE_VALUE && handle != INVALID_HANDLE_VALUE
        && GetFileInformationByHandle(itself, &named) && GetFileInformationByHandle(handle, &opened)
        && named.dwVolumeSerialNumber == opened.dwVolumeSerialNumber
        && named.nFileIndexHigh == opened.nFileIndexHigh && named.nFileIndexLow == opened.nFileIndexLow;
    if (itself != INVALID_HANDLE_VALUE) CloseHandle(itself);
    const int file = ordinary ? _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_RDONLY) : -1;
    if (file < 0 && handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    return file;
#else
    const int file = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat info{};
    if (file < 0 || (::fstat(file, &info) == 0 && S_ISREG(info.st_mode))) return file;
    ::close(file);
    return -1;
#endif
}

// The settings read a file without the mark some editors of Windows put in
// front, a person takes the number of the file as it is: both are this file.
bool hasDigest(const QByteArray& contents, const QByteArray& digest)
{
    const auto of = [](const QByteArray& bytes) { return Digest::sha256(bytes); };
    const QByteArray mark("\xEF\xBB\xBF");
    return of(contents) == digest || (contents.startsWith(mark) ? of(contents.mid(mark.size())) : of(mark + contents)) == digest;
}

// A file of the administrator. Its owner does not matter here, unlike in
// Policy::read(): that is what makes a file trusted by the service.
// "digest": of the file somebody was asked about. Another one is not looked at.
bool readPolicy(const QString& path, Policy& policy, QByteArray& contents, QString& error, const QByteArray& digest = {})
{
    const QFileInfo info(path);
    if (!info.exists() && !info.isSymLink()) { error = QStringLiteral("There is no file %1").arg(shown(path)); return false; }
    QFile file;
    const int descriptor = openOrdinaryFile(path);
    if (descriptor < 0 || !file.open(descriptor, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        error = QStringLiteral("%1 cannot be read. An ordinary file is expected, not a link or a directory").arg(shown(path));
        return false;
    }
    contents = file.read(largestFile + 1);
    if (contents.size() > largestFile) { error = QStringLiteral("%1 is larger than 64 KB").arg(shown(path)); return false; }
    if (!digest.isEmpty() && !hasDigest(contents, digest)) {
        error = QStringLiteral("The file is not the one that was handed over: its SHA-256 is another");
        return false;
    }
    return Policy::parse(contents, policy, error);
}

bool onlyAdministratorsWrite(const QString& directory)
{
#ifdef Q_OS_WIN
    return WindowsSystemService::trustedFile(directory);
#else
    struct stat info{};
    return ::lstat(QFile::encodeName(directory).constData(), &info) == 0 && S_ISDIR(info.st_mode)
        && info.st_uid == ::geteuid() && !(info.st_mode & 0022);
#endif
}

// A new file that nobody else has prepared, with the rights the service asks for.
bool writeNewFile(const QString& path, const QByteArray& contents)
{
    QFile::remove(path); // left by a run that was cut off
#ifdef Q_OS_WIN
    const auto native = QDir::toNativeSeparators(path).toStdWString();
    const auto file = CreateFileW(native.c_str(), GENERIC_WRITE | WRITE_OWNER, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    // The rights come from the program directory. The owner does not always: on
    // some computers it is the account that runs the installer, and the service
    // believes only a file of the administrators.
    PSID administrators = nullptr;
    DWORD written = 0;
    const bool done = ConvertStringSidToSidW(L"S-1-5-32-544", &administrators)
        && SetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, administrators, nullptr, nullptr, nullptr) == ERROR_SUCCESS
        && WriteFile(file, contents.constData(), DWORD(contents.size()), &written, nullptr) && written == DWORD(contents.size())
        && FlushFileBuffers(file);
    if (administrators) LocalFree(administrators);
    return CloseHandle(file) && done;
#else
    const int file = ::open(QFile::encodeName(path).constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (file < 0) return false;
    const bool done = (::geteuid() != 0 || ::fchown(file, 0, 0) == 0) && ::fchmod(file, 0644) == 0
        && ::write(file, contents.constData(), size_t(contents.size())) == ssize_t(contents.size()) && ::fsync(file) == 0;
    return ::close(file) == 0 && done;
#endif
}

// One step: there is always either the old file or the new one. A link that
// stands at the target is replaced itself.
bool moveOver(const QString& from, const QString& to)
{
#ifdef Q_OS_WIN
    const auto source = QDir::toNativeSeparators(from).toStdWString(), target = QDir::toNativeSeparators(to).toStdWString();
    // The service or a virus scanner may be reading one of the two right now.
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
        Sleep(100);
    }
    return false;
#else
    return ::rename(QFile::encodeName(from).constData(), QFile::encodeName(to).constData()) == 0;
#endif
}

// Writes the file next to the target first. Empty: it stands there now.
QString place(const QByteArray& contents, const QString& target)
{
    const auto fresh = target + QStringLiteral(".new");
    Policy policy; QByteArray before; QString error;
    error = !writeNewFile(fresh, contents) ? QStringLiteral("%1 cannot be written").arg(shown(fresh))
        // Asked before the old file is gone: will the service believe this one?
        : !Policy::read(fresh, policy, before, error) ? QStringLiteral("The service would not use it: %1").arg(error)
        : !moveOver(fresh, target) ? QStringLiteral("%1 cannot be replaced").arg(shown(target)) : QString();
    if (!error.isEmpty()) QFile::remove(fresh);
    return error;
}

// Of two installations at the same time the greater version has to win, and
// nothing is written where not only administrators can write.
QString closeDoor(QLockFile& lock, const QString& directory)
{
    if (!onlyAdministratorsWrite(directory)) return QStringLiteral("%1 is missing, or not only administrators can write there").arg(shown(directory));
    return lock.tryLock(10000) ? QString() : QStringLiteral("%1 cannot be written, or another installation is running").arg(shown(directory));
}

bool sameText(const QByteArray& one, const QByteArray& other)
{
    // Line ends and spaces are no difference.
    return QJsonDocument::fromJson(one) == QJsonDocument::fromJson(other);
}

// An installer that is older than the one before does not take its copy away.
void keepBrought(const Policy& policy, const QByteArray& contents, const QString& target, QTextStream& out)
{
    const auto file = OfficeTool::broughtFile(target);
    Policy kept; QByteArray before; QString error;
    if (Policy::read(file, kept, before, error) && (kept.version > policy.version || before == contents)) return;
    if (error = place(contents, file); !error.isEmpty()) say(out, QStringLiteral("The copy to put back later was not kept: %1.").arg(error));
}

QString describe(const Link& link)
{
    auto text = QStringLiteral("Connection %1: %2").arg(link.name, link.addresses.join(QStringLiteral(", ")));
    if (link.kind == Link::Kind::Tunnel) return text + QStringLiteral(". A VPN: not asked.");
    if (link.kind == Link::Kind::Neighbour) return text + QStringLiteral(". No router: not asked.");
    text += QStringLiteral(". Router %1 (%2)").arg(link.router, link.hardware.isEmpty() ? QStringLiteral("hardware address unknown") : link.hardware);
    if (link.primary) text += QStringLiteral(". Ordinary traffic goes here");
    return text + QLatin1Char('.');
}

QString describe(const Office::CheckResult& result)
{
    switch (result.answer) {
    case Answer::Office: return QStringLiteral("the office");
    case Answer::OtherKey: return QStringLiteral("another key");
    case Answer::OtherPath: return QStringLiteral("another way");
    case Answer::Silent: break;
    }
    return result.reached ? QStringLiteral("no proof") : QStringLiteral("no answer");
}

QString shown(const Office::Record& record)
{
    const auto type = record.text ? "TXT" : record.value.contains(QLatin1Char(':')) ? "AAAA" : "A";
    return QStringLiteral("%1 %2 %3").arg(record.name, QLatin1String(type), record.value);
}

bool administrator()
{
#ifdef Q_OS_WIN
    return IsUserAnAdmin();
#else
    return ::geteuid() == 0;
#endif
}

void print(const QString& text)
{
#ifdef Q_OS_WIN
    // Shells and the installer read what a program prints in the OEM code page;
    // names of connections are in the language of the system.
    const auto wide = text.toStdWString();
    QByteArray bytes(WideCharToMultiByte(CP_OEMCP, 0, wide.data(), int(wide.size()), nullptr, 0, nullptr, nullptr), '\0');
    WideCharToMultiByte(CP_OEMCP, 0, wide.data(), int(wide.size()), bytes.data(), int(bytes.size()), nullptr, nullptr);
#else
    const auto bytes = text.toLocal8Bit();
#endif
    std::fwrite(bytes.constData(), 1, size_t(bytes.size()), stdout);
    std::fflush(stdout);
}

} // namespace

int OfficeTool::checkPolicy(const QString& file, QTextStream& out)
{
    Policy policy; QByteArray contents; QString error;
    if (!readPolicy(file, policy, contents, error)) { say(out, error); return 1; }
    say(out, QStringLiteral("office.json is right. Version %1.").arg(policy.version));
    const auto& proofs = policy.proofs;
    for (const auto& server : policy.servers) say(out, (server.dns ? QStringLiteral("Name server: %1") : QStringLiteral("Check server: %1")).arg(server.dns ? server.address : shown(server)));
    for (const auto& record : proofs.records) say(out, QStringLiteral("Record: %1").arg(shown(record)));
    for (const auto& key : proofs.keys) say(out, QStringLiteral("Key: sha256/%1").arg(QString::fromLatin1(key.toBase64())));
    for (const auto& range : policy.networks) say(out, QStringLiteral("Company range: %1").arg(range));
    if (!proofs.keys.isEmpty())
        say(out, proofs.checkAddress ? QStringLiteral("The check server has to see the address the computer really has.")
                                     : QStringLiteral("The address the check server sees is not compared: the key alone decides."));
    say(out, policy.rememberDays ? QStringLiteral("A recognised office opens at once for %1 day(s), then it has to answer again.").arg(policy.rememberDays)
                                 : QStringLiteral("An office opens only after an answer of a server."));
    const bool observe = policy.observe.value_or(false);
    if (!policy.mode) say(out, QStringLiteral("Mode: chosen by the person."));
    else if (*policy.mode == QLatin1String("outside") && observe) say(out, QStringLiteral("Mode: outside, on trial. Nothing is closed, the journal says where it would have been."));
    else say(out, QStringLiteral("Mode: %1.").arg(*policy.mode));
    if (observe && !policy.mode) say(out, QStringLiteral("Trial: the journal says where the mode \"outside\" would have closed."));
    say(out, QStringLiteral("Method: %1.").arg(policy.method ? Office::methodName(*policy.method) : QStringLiteral("chosen by the person")));
    if (policy.locked) say(out, QStringLiteral("The person cannot change mode, method and trial."));
    if (!policy.portalCheck) say(out, QStringLiteral("Outside, nobody looks whether a Wi-Fi network wants a login first."));
    if (!policy.localNetwork) say(out, QStringLiteral("Printers and other devices at home cannot be allowed while the block is on."));
    if (const auto& logs = policy.logs; logs.wanted()) {
        say(out, QStringLiteral("Log of the service: sent to %1 through the VPN, a minute after it is connected and then every %2 hour(s).").arg(logs.url()).arg(logs.everyHours));
        say(out, logs.user ? QStringLiteral("The VPN login goes with the log.") : QStringLiteral("The VPN login does not go with the log."));
        say(out, logs.keys.isEmpty() ? QStringLiteral("The log server is believed with a certificate for its name from an authority the computer trusts.")
                                     : QStringLiteral("The log server is believed with one of %1 key(s), whatever its certificate says.").arg(logs.keys.size()));
        for (const auto& key : logs.keys) say(out, QStringLiteral("Key of the log server: %1").arg(QString::fromLatin1(key.toHex())));
    }

    if (policy.servers.size() == 1) say(out, QStringLiteral("Note: there is only one server to ask. While it is down, a new office does not open."));
    if (proofs.keys.size() == 1) say(out, QStringLiteral("Note: there is no reserve key. Before this one is replaced every computer needs a new office.json."));
    for (const auto& server : policy.servers)
        if (Office::publicAddress(server.address)) say(out, QStringLiteral("Note: %1 is an address of the internet. If it answers everywhere, every network is an office.").arg(server.address));
    for (const auto& record : proofs.records)
        if (!record.text && Office::publicAddress(record.value)) say(out, QStringLiteral("Note: %1 leads into the internet, so its record is probably known there as well. Only one that nobody outside gets to see tells an office from a hotel.").arg(record.name));
    for (const auto& range : policy.networks)
        if (Office::commonRange(range)) say(out, QStringLiteral("Note: %1 is in use in many homes and hotels. There only the exact address of the computer is opened, not the range.").arg(range));
    return 0;
}

int OfficeTool::installPolicy(const QString& file, const QString& target, QTextStream& out, bool fromInstaller, const QByteArray& digest)
{
    const auto refuse = [&out](const QString& why) { say(out, QStringLiteral("office.json was not installed. ") + why); return 1; };
    Policy policy, installed; QByteArray contents, before; QString error;
    if (!readPolicy(file, policy, contents, error, digest)) return refuse(error + QLatin1Char('.'));
    // An installer has more room for the file than it needs and fills it with blanks.
    while (contents.endsWith(' ')) contents.chop(1);
    QLockFile lock(target + QStringLiteral(".lock"));
    if (error = closeDoor(lock, QFileInfo(target).absolutePath()); !error.isEmpty()) return refuse(error + QLatin1Char('.'));
    if (fromInstaller) keepBrought(policy, contents, target, out);

    auto history = QStringLiteral("There was none before.");
    const QFileInfo present(target);
    if (present.exists() || present.isSymLink()) {
        if (!Policy::read(target, installed, before, error)) {
            history = QStringLiteral("The one before could not be used: %1.").arg(error);
        } else if (installed.version > policy.version) {
            say(out, QStringLiteral("office.json version %1 is installed already and stays. Version %2 is older.").arg(installed.version).arg(policy.version));
            return 0;
        } else if (installed.version == policy.version) {
            if (sameText(before, contents)) {
                say(out, QStringLiteral("office.json version %1 is installed already.").arg(policy.version));
                return 0;
            }
            return refuse(QStringLiteral("The installed one has the same version %1 but says something else. Give the new file a greater \"version\".").arg(policy.version));
        } else {
            history = QStringLiteral("It takes the place of version %1.").arg(installed.version);
        }
    }
    if (error = place(contents, target); !error.isEmpty()) return refuse(error + QLatin1Char('.'));
    say(out, QStringLiteral("office.json version %1 is installed. A running service reads it within a minute.").arg(policy.version));
    say(out, history);
    return 0;
}

int OfficeTool::resetPolicy(const QString& target, QTextStream& out, const QByteArray& digest)
{
    const auto refuse = [&out](const QString& why) { say(out, QStringLiteral("office.json was not put back. %1.").arg(why)); return 1; };
    const auto brought = broughtFile(target);
    QLockFile lock(target + QStringLiteral(".lock"));
    QString error = closeDoor(lock, QFileInfo(target).absolutePath());
    if (!error.isEmpty()) return refuse(error);
    if (const QFileInfo info(brought); !info.exists() && !info.isSymLink())
        return refuse(QStringLiteral("No installer has brought one: there is no file %1").arg(shown(brought)));
    // Only a file the service itself would believe.
    Policy policy, installed; QByteArray contents, before;
    if (!Policy::read(brought, policy, contents, error)) return refuse(QStringLiteral("%1: %2").arg(shown(brought), error));
    // An installer may have brought another one since the settings said what this one does.
    if (!digest.isEmpty() && !hasDigest(contents, digest))
        return refuse(QStringLiteral("The file of the installer is not the one that was shown: its SHA-256 is another"));
    if (Policy::read(target, installed, before, error) && sameText(before, contents)) {
        say(out, QStringLiteral("office.json is the one of the installer already, version %1.").arg(policy.version));
        return 0;
    }
    if (error = place(contents, target); !error.isEmpty()) return refuse(error);
    say(out, QStringLiteral("office.json of the installer is back, version %1. A running service reads it within a minute.").arg(policy.version));
    return 0;
}

QList<OfficeTool::Asked> OfficeTool::ask(const Policy& policy, const std::atomic<bool>* cancelled)
{
    // The one that does not answer needs its 2.5 seconds, and nobody should
    // wait for that several times.
    QThreadPool pool;
    pool.setMaxThreadCount(64);
    QList<QFuture<Office::CheckResult>> running;
    const auto links = NetworkLinks::read();
    for (const auto& link : links)
        if (link.kind == Link::Kind::Uplink)
            for (const auto& server : policy.servers)
                running << QtConcurrent::run(&pool, [link, server, &policy, cancelled] { return Office::check(link, server, policy.proofs, checkLimitMs, cancelled); });
    QList<Asked> all;
    auto answer = running.begin();
    for (const auto& link : links) {
        all << Asked{link, {}};
        if (link.kind == Link::Kind::Uplink)
            for (qsizetype count = policy.servers.size(); count > 0; --count) all.last().answers << (answer++)->result();
    }
    return all;
}

int OfficeTool::checkOffice(const QString& file, QTextStream& out)
{
    Policy policy; QByteArray contents; QString error;
    if (!readPolicy(file, policy, contents, error)) { say(out, error); return 2; }
    say(out, QStringLiteral("office.json version %1, %2 server(s) to ask.").arg(policy.version).arg(policy.servers.size()));
    const auto all = ask(policy);
    if (std::none_of(all.begin(), all.end(), [](const Asked& asked) { return !asked.answers.isEmpty(); }))
        say(out, QStringLiteral("There is no connection with a router: nobody can be asked."));

    QStringList offices, bare;
    bool silent = false;
    for (const auto& [link, answers] : all) {
        // Every Mac has half a dozen of these for its own purposes (AirDrop and
        // the like); a line for each would hide the few that matter.
        if (link.kind != Link::Kind::Uplink && link.addresses.isEmpty()) { bare << link.name; continue; }
        say(out, describe(link));
        for (qsizetype index = 0; index < answers.size(); ++index) {
            const auto& result = answers.at(index);
            const bool office = result.answer == Answer::Office;
            const auto words = describe(result);
            // Which record it was; a key only if it is not one of office.json.
            auto detail = result.detail.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(result.detail);
            detail.remove(words + QStringLiteral(": ")); // "another key: sha256/...": the words are there already
            say(out, QStringLiteral("  %1: %2, %3 ms%4").arg(shown(policy.servers.at(index)), words).arg(result.elapsedMs).arg(detail));
            if (office && !offices.contains(link.name)) offices << link.name;
            silent |= !result.reached;
        }
    }
    if (!bare.isEmpty()) say(out, QStringLiteral("Without an address, not asked: %1.").arg(bare.join(QStringLiteral(", "))));
    if (!offices.isEmpty()) { say(out, QStringLiteral("Result: this is the office (%1).").arg(offices.join(QStringLiteral(", ")))); return 0; }
    say(out, QStringLiteral("Result: this is not the office."));
#ifdef Q_OS_WIN
    if (silent) say(out, QStringLiteral("While the network is blocked only the service reaches these servers. Unblock it before this test."));
#else
    // The rules name the servers that the service asks. Those of a file that is
    // not installed yet are closed for root as well.
    if (silent) say(out, administrator()
        ? QStringLiteral("While the network is blocked only the servers that the service asks are reached. Unblock it to ask others.")
        : QStringLiteral("While the network is blocked only root reaches the servers, and only those that the service asks. Repeat this test with sudo or unblock the network first."));
#endif
    return 1;
}

int runOfficeTool(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const auto wanted = OfficeTool::request(app.arguments().mid(1));
    using Kind = OfficeTool::Request::Kind;
    QString text;
    QTextStream out(&text);
    int code = 2;
    switch (wanted.kind) {
    case Kind::CheckPolicy:
        code = OfficeTool::checkPolicy(wanted.file, out);
        break;
    case Kind::Install:
        if (administrator()) code = OfficeTool::installPolicy(wanted.file, Policy::systemFile(), out, wanted.fromInstaller, wanted.digest);
        else say(out, QStringLiteral("office.json was not installed. Run this command as administrator."));
        break;
    case Kind::Reset:
        if (administrator()) code = OfficeTool::resetPolicy(Policy::systemFile(), out, wanted.digest);
        else say(out, QStringLiteral("office.json was not put back. Run this command as administrator."));
        break;
    case Kind::CheckOffice:
        code = OfficeTool::checkOffice(wanted.file.isEmpty() ? Policy::systemFile() : wanted.file, out);
        break;
    case Kind::None:
        say(out, QStringLiteral("--office-policy-check FILE    is this office.json right, and what does it say?"));
        say(out, QStringLiteral("--office-policy-install FILE  makes it the office.json of this computer; as administrator"));
        say(out, QStringLiteral("--office-policy-reset         puts back the one the installer brought; as administrator"));
        say(out, QStringLiteral("    ... --sha256 HEX          both: only if the file has this SHA-256"));
        say(out, QStringLiteral("--office-check [FILE]         asks its servers now: is this the office?"));
        break;
    }
    print(text);
    return code;
}
