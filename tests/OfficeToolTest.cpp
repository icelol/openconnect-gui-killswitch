// SPDX-License-Identifier: GPL-2.0-or-later
// The commands for administrators: what they say, what they replace and what
// they leave alone. The connections and the check servers are made up here.
#include "OfficeTool.h"

#include "NetworkLinks.h"
#include "OfficeCheck.h"
#include "OfficePolicy.h"

#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QMutex>
#include <QProcess>
#include <QTemporaryDir>
#include <QTest>
#include <QTextStream>
#include <QtConcurrent>
#ifdef Q_OS_WIN
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

using Office::Answer;
using Office::Link;

namespace {

QList<Link> connections;
QMutex guard;
QStringList asked; // "en0 10.20.0.5"

const QByteArray keyA = "sha256/" + QByteArray(32, 'a').toBase64(), keyB = "sha256/" + QByteArray(32, 'b').toBase64();
const QByteArray otherKey = "sha256/" + QByteArray(32, 'x').toBase64();

QByteArray policy(int version, const QByteArray& extra = {})
{
    return "{\"schema\":1,\"version\":" + QByteArray::number(version) + ",\"servers\":[\"10.20.0.5:8443\",\"[2001:db8::5]:8443\"],"
           "\"keys\":[\"" + keyA + "\",\"" + keyB + "\"]" + extra + "}";
}

const QByteArray names = "{\"schema\":1,\"version\":4,\"dns\":[\"10.20.0.2\",\"2001:db8::53\"],\"records\":[\"intranet.example.com A 10.20.0.80\","
                         "\"six.example.com AAAA fd00:20::80\",\"office.example.com TXT the first floor\"]}";

Link uplink(const QString& name, bool primary)
{
    Link link;
    link.name = name; link.addresses = QStringList{QStringLiteral("10.20.1.30/23")};
    link.router = QStringLiteral("10.20.0.1"); link.hardware = QStringLiteral("00:00:5e:00:53:01"); link.primary = primary;
    return link;
}

} // namespace

// What part of the program does otherwise.
QList<Link> NetworkLinks::read(const QString&, bool) { return connections; }

Office::CheckResult Office::check(const Link& link, const CheckServer& server, const Proofs& proofs, int limitMs, const std::atomic<bool>*)
{
    { QMutexLocker locked(&guard); asked << link.name + QLatin1Char(' ') + server.address; }
    CheckResult result;
    result.server = server; result.elapsedMs = 35;
    if (limitMs != 2500) return result;
    if (server.dns) {
        result.reached = link.name != QLatin1String("silent");
        if (link.name == QLatin1String("office")) result.answer = Answer::Office;
        result.detail = proofs.records.value(0).name + (link.name == QLatin1String("office") ? QString() : QStringLiteral(": no such name"));
        if (!result.reached) result.detail = QStringLiteral("no connection in time");
        return result;
    }
    if (proofs.keys.size() != 2 || !proofs.checkAddress) return result;
    result.reached = link.name != QLatin1String("silent");
    if (link.name == QLatin1String("office")) result.answer = Answer::Office;
    if (link.name == QLatin1String("other")) { result.answer = Answer::OtherKey; result.detail = QStringLiteral("another key: ") + QString::fromLatin1(otherKey); }
    if (link.name == QLatin1String("relay")) { result.answer = Answer::OtherPath; result.detail = QStringLiteral("the server sees 203.0.113.9"); }
    if (link.name == QLatin1String("slow")) QThread::msleep(100);
    return result;
}

class OfficeToolTest : public QObject {
    Q_OBJECT

    std::unique_ptr<QTemporaryDir> m_folder;
    QString m_installed; // where office.json of "this computer" is
    QString m_output;

    QString write(const QString& name, const QByteArray& contents) const
    {
        QFile file(m_folder->filePath(name));
        if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size()) qFatal("cannot write a test file");
        return file.fileName();
    }
    static QByteArray read(const QString& path)
    {
        QFile file(path);
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    }
    template <typename Command> int run(Command command)
    {
        m_output.clear();
        QTextStream out(&m_output);
        return command(out);
    }
    int install(const QByteArray& contents) { return installFile(write(QStringLiteral("new.json"), contents)); }
    int installFile(const QString& file) { return run([&](QTextStream& out) { return OfficeTool::installPolicy(file, m_installed, out); }); }
    int check(const QString& file) { return run([&](QTextStream& out) { return OfficeTool::checkPolicy(file, out); }); }
    int ask(const QList<Link>& links, const QByteArray& file = policy(3))
    {
        connections = links; asked.clear();
        return run([&](QTextStream& out) { return OfficeTool::checkOffice(write(QStringLiteral("office.json"), file), out); });
    }
    static QByteArray digest(const QByteArray& contents) { return QCryptographicHash::hash(contents, QCryptographicHash::Sha256); }
    QStringList installedNames() const { return QDir(QFileInfo(m_installed).path()).entryList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot); }

private slots:
    void init()
    {
        m_folder = std::make_unique<QTemporaryDir>();
        QVERIFY(m_folder->isValid());
        const auto program = m_folder->filePath(QStringLiteral("program"));
        QVERIFY(QDir().mkdir(program));
#ifdef Q_OS_WIN
        // The program directory as the installer leaves it (nsis/windows-killswitch.nsi).
        const auto native = QDir::toNativeSeparators(program);
        if (QProcess::execute(QStringLiteral("icacls"), {native, QStringLiteral("/setowner"), QStringLiteral("*S-1-5-32-544"), QStringLiteral("/Q")})
            || QProcess::execute(QStringLiteral("icacls"), {native, QStringLiteral("/inheritance:r"), QStringLiteral("/grant:r"),
                   QStringLiteral("*S-1-5-18:(OI)(CI)F"), QStringLiteral("*S-1-5-32-544:(OI)(CI)F"), QStringLiteral("*S-1-5-32-545:(OI)(CI)RX"), QStringLiteral("/Q")}))
            QSKIP("This test needs the rights of an administrator");
#else
        QCOMPARE(::chmod(QFile::encodeName(program).constData(), 0755), 0);
#endif
        m_installed = program + QStringLiteral("/office.json");
    }

    // --- --office-policy-check ----------------------------------------------
    void aRightFileIsExplained()
    {
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(3, ",\"networks\":[\"10.20.30.40/16\",\"192.168.1.0/24\"],\"mode\":\"outside\",\"method\":\"watch\",\"locked\":true,\"portalCheck\":false,\"localNetwork\":false"))), 0);
        for (const auto text : {"nobody looks whether a Wi-Fi network wants a login first.\n", "Printers and other devices at home cannot be allowed",
                 "Version 3.", "Check server: 10.20.0.5:8443\n", "Check server: [2001:db8::5]:8443\n", "Company range: 10.20.0.0/16\n",
                 "see the address", "for 7 day(s)", "Mode: outside.\n", "Method: watch.\n", "cannot change", "Note: 192.168.1.0/24 "})
            QVERIFY2(m_output.contains(QLatin1String(text)), qPrintable(QLatin1String(text) + QStringLiteral(" is missing in:\n") + m_output));
        QVERIFY(m_output.contains(QStringLiteral("Key: ") + QString::fromLatin1(keyA)) && m_output.contains(QStringLiteral("Key: ") + QString::fromLatin1(keyB)));
        QCOMPARE(m_output.count(QStringLiteral("Note:")), 1);
    }
    void theServerForTheLogIsExplained()
    {
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(3, ",\"logs\":{\"url\":\"https://logs.example.com:8443/upload\",\"everyHours\":6}"))), 0);
        for (const auto text : {"Log of the service: sent to https://logs.example.com:8443/upload through the VPN, a minute after it is connected and then every 6 hour(s).\n",
                 "The VPN login goes with the log.\n", "a certificate for its name from an authority the computer trusts.\n"})
            QVERIFY2(m_output.contains(QLatin1String(text)), qPrintable(QLatin1String(text) + QStringLiteral(" is missing in:\n") + m_output));
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(3, ",\"logs\":{\"url\":\"https://10.20.0.9/\",\"keys\":[\"" + QByteArray(64, 'c') + "\"],\"user\":false}"))), 0);
        for (const auto text : {"sent to https://10.20.0.9/ through the VPN", "every 2 hour(s)", "The VPN login does not go with the log.\n",
                 "with one of 1 key(s), whatever its certificate says.\n", "Key of the log server: cccccccc"})
            QVERIFY2(m_output.contains(QLatin1String(text)), qPrintable(QLatin1String(text) + QStringLiteral(" is missing in:\n") + m_output));
        // Without the field not a word about it.
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(3))), 0);
        QVERIFY2(!m_output.contains(QStringLiteral("log"), Qt::CaseInsensitive), qPrintable(m_output));
    }
    void theRecordsAreExplained()
    {
        QCOMPARE(check(write(QStringLiteral("a.json"), names)), 0);
        QCOMPARE(m_output, QStringLiteral(
            "office.json is right. Version 4.\n"
            "Name server: 10.20.0.2\n"
            "Name server: 2001:db8::53\n"
            "Record: intranet.example.com A 10.20.0.80\n"
            "Record: six.example.com AAAA fd00:20::80\n"
            "Record: office.example.com TXT the first floor\n"
            "A recognised office opens at once for 7 day(s), then it has to answer again.\n"
            "Mode: chosen by the person.\n"
            "Method: chosen by the person.\n"));
    }
    void aSignThatIsSeenEverywhereIsRemarkedOn()
    {
        QCOMPARE(check(write(QStringLiteral("a.json"), "{\"schema\":1,\"version\":1,\"dns\":[\"1.1.1.1\"],\"records\":[\"intranet.example.com A 10.20.0.80\",\"wiki.example.com A 8.8.8.8\"]}")), 0);
        for (const auto text : {"Note: there is only one server to ask.", "Note: 1.1.1.1 is an address of the internet.", "Note: wiki.example.com leads into the internet"})
            QVERIFY2(m_output.contains(QLatin1String(text)), qPrintable(QLatin1String(text) + QStringLiteral(" is missing in:\n") + m_output));
        QCOMPARE(m_output.count(QStringLiteral("Note:")), 3);
    }
    void aTrialIsCalledATrial()
    {
        // The one combination that reads like a mode in force and closes nothing.
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(1, ",\"mode\":\"outside\",\"observe\":true"))), 0);
        QVERIFY2(m_output.contains(QStringLiteral("Mode: outside, on trial. Nothing is closed")), qPrintable(m_output));
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(1, ",\"mode\":\"outside\",\"observe\":false"))), 0);
        QVERIFY2(m_output.contains(QStringLiteral("Mode: outside.\n")), qPrintable(m_output));
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(1, ",\"observe\":true"))), 0);
        QVERIFY2(m_output.contains(QStringLiteral("Mode: chosen by the person.\nTrial:")), qPrintable(m_output));
    }
    void oneServerAndOneKeyAreRemarkedOn()
    {
        QCOMPARE(check(write(QStringLiteral("a.json"), "{\"schema\":1,\"version\":1,\"servers\":[\"10.20.0.5:8443\"],\"keys\":[\"" + keyA + "\"]}")), 0);
        QVERIFY2(m_output.contains(QStringLiteral("Note: there is only one server to ask.")) && m_output.contains(QStringLiteral("Note: there is no reserve key.")), qPrintable(m_output));
    }
    void aWrongFileIsRefusedWithTheReason()
    {
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(3, ",\"obsreve\":true"))), 1);
        QCOMPARE(m_output, QStringLiteral("office.json has an unknown field \"obsreve\"\n"));
        QCOMPARE(check(m_folder->filePath(QStringLiteral("nothing.json"))), 1);
        QVERIFY2(m_output.startsWith(QStringLiteral("There is no file ")), qPrintable(m_output));
        QCOMPARE(check(m_folder->path()), 1);
        QVERIFY2(m_output.contains(QStringLiteral("cannot be read")), qPrintable(m_output));
        QCOMPARE(check(write(QStringLiteral("a.json"), policy(3) + QByteArray(65536, ' '))), 1);
        QVERIFY2(m_output.contains(QStringLiteral("larger than 64 KB")), qPrintable(m_output));
    }
    void onlyAnOrdinaryFileIsRead()
    {
        const auto file = write(QStringLiteral("a.json"), policy(3));
        const auto link = m_folder->filePath(QStringLiteral("link.json"));
#ifdef Q_OS_WIN
        // QFile::link() makes a shortcut, which is a file like any other.
        const auto name = QDir::toNativeSeparators(link).toStdWString(), target = QDir::toNativeSeparators(file).toStdWString();
        QVERIFY(CreateSymbolicLinkW(name.c_str(), target.c_str(), 0));
        const QStringList others{link};
#else
        const auto pipe = m_folder->filePath(QStringLiteral("pipe.json"));
        QVERIFY(QFile::link(file, link));
        QCOMPARE(::mkfifo(QFile::encodeName(pipe).constData(), 0600), 0);
        const QStringList others{link, pipe}; // a pipe nobody writes to must not hang an installer
#endif
        for (const auto& path : others) {
            QCOMPARE(check(path), 1);
            QVERIFY2(m_output.contains(QStringLiteral("cannot be read")), qPrintable(m_output));
            QCOMPARE(installFile(path), 1);
            QVERIFY(installedNames().isEmpty());
        }
        QCOMPARE(check(file), 0);
    }

    // --- --office-policy-install --------------------------------------------
    void theFirstFileIsInstalled()
    {
        const auto contents = policy(3) + "\r\n";
        QCOMPARE(install(contents), 0);
        QVERIFY2(m_output.contains(QStringLiteral("version 3 is installed")) && m_output.contains(QStringLiteral("There was none before.")), qPrintable(m_output));
        QCOMPARE(read(m_installed), contents);
        QCOMPARE(installedNames(), QStringList{QStringLiteral("office.json")}); // nothing else stays there
        Office::Policy policy; QByteArray text; QString error;
        QVERIFY2(Office::Policy::read(m_installed, policy, text, error), qPrintable(error)); // the service will take it
#ifdef Q_OS_WIN
        // --office-check without administrator rights reads the installed file.
        QProcess access;
        access.start(QStringLiteral("icacls"), {QDir::toNativeSeparators(m_installed), QStringLiteral("/findsid"), QStringLiteral("*S-1-5-32-545")});
        QVERIFY(access.waitForFinished() && access.readAllStandardOutput().contains("office.json"));
#else
        struct stat info{};
        QCOMPARE(::stat(QFile::encodeName(m_installed).constData(), &info), 0);
        QCOMPARE(int(info.st_mode & 07777), 0644);
#endif
    }
    void theBlanksOfAnInstallerWithRoomForItAreNotInstalled()
    {
        QCOMPARE(install(policy(3) + "\n" + QByteArray(9000, ' ')), 0);
        QCOMPARE(read(m_installed), policy(3) + "\n");
        // Later the same file comes without them.
        QCOMPARE(install(policy(3) + "\n"), 0);
        QVERIFY2(m_output.contains(QStringLiteral("version 3 is installed already.")), qPrintable(m_output));
    }
    void onlyAGreaterVersionReplaces()
    {
        QCOMPARE(install(policy(3)), 0);
        QCOMPARE(install(policy(4, ",\"observe\":true")), 0);
        QVERIFY2(m_output.contains(QStringLiteral("It takes the place of version 3.")), qPrintable(m_output));
        const auto fourth = read(m_installed);
        QCOMPARE(fourth, policy(4, ",\"observe\":true"));
        // An installer that carries an older file: nothing to complain about.
        QCOMPARE(install(policy(3)), 0);
        QVERIFY2(m_output.contains(QStringLiteral("version 4 is installed already and stays")), qPrintable(m_output));
        // The same installer once more; the file may have other line ends.
        QCOMPARE(install(policy(4, ",\r\n\"observe\": true")), 0);
        QVERIFY2(m_output.contains(QStringLiteral("version 4 is installed already.")), qPrintable(m_output));
        // The administrator changed something and forgot the version.
        QCOMPARE(install(policy(4, ",\"observe\":false")), 1);
        QVERIFY2(m_output.contains(QStringLiteral("a greater \"version\"")), qPrintable(m_output));
        QCOMPARE(read(m_installed), fourth);
    }
    void aRefusedFileChangesNothing()
    {
        QCOMPARE(install(policy(3)), 0);
        for (const auto& wrong : {policy(4, ",\"obsreve\":true"), policy(4).left(80), QByteArray(), policy(4) + QByteArray(65536, ' ')}) {
            QCOMPARE(install(wrong), 1);
            QVERIFY2(m_output.startsWith(QStringLiteral("office.json was not installed. ")), qPrintable(m_output));
            QCOMPARE(read(m_installed), policy(3));
        }
        QCOMPARE(installFile(m_folder->filePath(QStringLiteral("nothing.json"))), 1);
        QCOMPARE(read(m_installed), policy(3));
    }
    void anUnusableFileIsReplacedByAnyVersion()
    {
        QFile broken(m_installed);
        QVERIFY(broken.open(QIODevice::WriteOnly) && broken.write("{\"schema\":1,\"version\":900}") > 0);
        broken.close();
        QCOMPARE(install(policy(2)), 0);
        QVERIFY2(m_output.contains(QStringLiteral("The one before could not be used: ")), qPrintable(m_output));
        QCOMPARE(read(m_installed), policy(2));
    }
#ifndef Q_OS_WIN
    void aFileOthersCanChangeIsReplacedByAnyVersion()
    {
        QCOMPARE(install(policy(900)), 0);
        QCOMPARE(::chmod(QFile::encodeName(m_installed).constData(), 0666), 0);
        QCOMPARE(install(policy(2)), 0);
        QCOMPARE(read(m_installed), policy(2));
        QCOMPARE(int(QFile::permissions(m_installed) & (QFile::WriteGroup | QFile::WriteOther)), 0);
    }
    void linksAreReplacedNotFollowed()
    {
        const auto elsewhere = write(QStringLiteral("elsewhere"), "precious");
        // office.json itself, the new file and the lock next to it.
        for (const auto name : {"", ".new"}) {
            QVERIFY(QFile::link(elsewhere, m_installed + QLatin1String(name)));
            QCOMPARE(install(policy(2)), 0);
            QCOMPARE(read(elsewhere), QByteArray("precious"));
            QVERIFY(!QFileInfo(m_installed).isSymLink());
            QCOMPARE(read(m_installed), policy(2));
            QCOMPARE(installedNames(), QStringList{QStringLiteral("office.json")});
            QVERIFY(QFile::remove(m_installed));
        }
    }
    void aDirectoryOthersCanChangeIsNotUsed()
    {
        const auto program = QFile::encodeName(QFileInfo(m_installed).path());
        for (const auto mode : {0777, 0775}) {
            QCOMPARE(::chmod(program.constData(), mode_t(mode)), 0);
            QCOMPARE(install(policy(2)), 1);
            QVERIFY2(m_output.contains(QStringLiteral("not only administrators")), qPrintable(m_output));
            QVERIFY(installedNames().isEmpty());
        }
        QCOMPARE(::chmod(program.constData(), 0755), 0);
        const auto real = m_installed;
        QVERIFY(QFile::link(QFileInfo(real).path(), m_folder->filePath(QStringLiteral("program-link"))));
        m_installed = m_folder->filePath(QStringLiteral("program-link/office.json"));
        QCOMPARE(install(policy(2)), 1);
        m_installed = m_folder->filePath(QStringLiteral("not-installed/office.json"));
        QCOMPARE(install(policy(2)), 1);
        QVERIFY(!QFile::exists(real) && !QFile::exists(m_installed));
    }
    void aFailedWriteLeavesTheOldFile()
    {
        QCOMPARE(install(policy(2)), 0);
        // Something that cannot be moved away stands where the new file has to be made.
        QVERIFY(QDir().mkpath(m_installed + QStringLiteral(".new/full")));
        QCOMPARE(install(policy(3)), 1);
        QVERIFY2(m_output.contains(QStringLiteral("cannot be written")), qPrintable(m_output));
        QCOMPARE(read(m_installed), policy(2));
        QVERIFY(QDir(m_installed + QStringLiteral(".new")).removeRecursively());
        // And where the file itself has to be.
        QVERIFY(QFile::remove(m_installed) && QDir().mkpath(m_installed + QStringLiteral("/full")));
        QCOMPARE(install(policy(3)), 1);
        QVERIFY2(m_output.contains(QStringLiteral("cannot be replaced")), qPrintable(m_output));
        QCOMPARE(installedNames(), QStringList{QStringLiteral("office.json")});
    }
#else
    void aFileTheServiceWouldNotBelieveIsNotInstalled()
    {
        QCOMPARE(install(policy(2)), 0);
        // Everybody may change new files here, but not the directory itself.
        QCOMPARE(QProcess::execute(QStringLiteral("icacls"), {QDir::toNativeSeparators(QFileInfo(m_installed).path()),
            QStringLiteral("/grant"), QStringLiteral("*S-1-5-32-545:(OI)(IO)M"), QStringLiteral("/Q")}), 0);
        QCOMPARE(install(policy(3)), 1);
        QVERIFY2(m_output.contains(QStringLiteral("The service would not use it")), qPrintable(m_output));
        QCOMPARE(read(m_installed), policy(2));
        QCOMPARE(installedNames(), QStringList{QStringLiteral("office.json")});
    }
#endif
    void ofManyAtOnceTheGreatestVersionStays()
    {
        QStringList files;
        for (int version = 1; version <= 5; ++version) files << write(QStringLiteral("%1.json").arg(version), policy(version));
        QThreadPool pool;
        pool.setMaxThreadCount(int(files.size()));
        QList<QFuture<int>> results;
        for (const auto& file : files)
            results << QtConcurrent::run(&pool, [file, this] {
                QString text; QTextStream out(&text);
                return OfficeTool::installPolicy(file, m_installed, out);
            });
        for (auto& result : results) QCOMPARE(result.result(), 0);
        QCOMPARE(read(m_installed), policy(5));
        QCOMPARE(installedNames(), QStringList{QStringLiteral("office.json")});
    }

private:
    int bring(const QByteArray& contents)
    {
        const auto file = write(QStringLiteral("new.json"), contents);
        return run([&](QTextStream& out) { return OfficeTool::installPolicy(file, m_installed, out, true); });
    }
    int reset() { return run([&](QTextStream& out) { return OfficeTool::resetPolicy(m_installed, out); }); }
    QByteArray brought() const { return read(OfficeTool::broughtFile(m_installed)); }

private slots:
    // --- the file the installer brought, and the way back to it --------------
    void theFileOfTheInstallerComesBack()
    {
        const QStringList both{QStringLiteral("office.default.json"), QStringLiteral("office.json")};
        QCOMPARE(bring(policy(3) + QByteArray(900, ' ')), 0);
        QCOMPARE(read(m_installed), policy(3));
        QCOMPARE(brought(), policy(3));
        QCOMPARE(installedNames(), both);
        QCOMPARE(reset(), 0); // nothing to do
        QVERIFY2(m_output.contains(QStringLiteral("is the one of the installer already, version 3")), qPrintable(m_output));
        // Changed by a person: the copy stays what it was, and is put back over a greater version.
        QCOMPARE(install(policy(4, ",\"rememberDays\":3")), 0);
        QCOMPARE(brought(), policy(3));
        QCOMPARE(reset(), 0);
        QVERIFY2(m_output.contains(QStringLiteral("is back, version 3.")), qPrintable(m_output));
        QCOMPARE(read(m_installed), policy(3));
        QCOMPARE(installedNames(), both);
        Office::Policy believed; QByteArray text; QString error;
        QVERIFY2(Office::Policy::read(m_installed, believed, text, error), qPrintable(error));
        // Damaged or gone, it comes back as well.
        QFile broken(m_installed);
        QVERIFY(broken.open(QIODevice::WriteOnly) && broken.write("{") == 1);
        broken.close();
        QCOMPARE(reset(), 0);
        QCOMPARE(read(m_installed), policy(3));
        QVERIFY(QFile::remove(m_installed));
        QCOMPARE(reset(), 0);
        QCOMPARE(read(m_installed), policy(3));
    }
    void anUpdateKeepsWhatWasChangedHere()
    {
        QCOMPARE(bring(policy(3)), 0);
        const auto here = policy(5, ",\"rememberDays\":3");
        QCOMPARE(install(here), 0);
        // An update that brings the next file of the company, but no greater version.
        QCOMPARE(bring(policy(4)), 0);
        QVERIFY2(m_output.contains(QStringLiteral("version 5 is installed already and stays")), qPrintable(m_output));
        QCOMPARE(read(m_installed), here);
        QCOMPARE(brought(), policy(4));
        QCOMPARE(bring(policy(5)), 1); // the same number, another text: said, and kept all the same
        QCOMPARE(read(m_installed), here);
        QCOMPARE(brought(), policy(5));
        // An installer from the shelf does not take the newer copy away.
        QCOMPARE(bring(policy(3)), 0);
        QCOMPARE(brought(), policy(5));
        QCOMPARE(bring(policy(6)), 0);
        QCOMPARE(read(m_installed), policy(6));
        QCOMPARE(brought(), policy(6));
        // What cannot be used is not kept.
        QCOMPARE(bring("{\"schema\":1}"), 1);
        QCOMPARE(brought(), policy(6));
    }
    void withoutACopyNothingIsPutBack()
    {
        QCOMPARE(reset(), 1);
        QVERIFY2(m_output.contains(QStringLiteral("No installer has brought one")), qPrintable(m_output));
        QVERIFY(installedNames().isEmpty());
        QCOMPARE(install(policy(2)), 0);
        QCOMPARE(reset(), 1);
        QCOMPARE(read(m_installed), policy(2));
        QCOMPARE(installedNames(), QStringList{QStringLiteral("office.json")});
    }
#ifndef Q_OS_WIN
    void aCopyOthersCanChangeIsNotBelieved()
    {
        QCOMPARE(bring(policy(3)), 0);
        QCOMPARE(install(policy(4)), 0);
        const auto copy = OfficeTool::broughtFile(m_installed);
        QCOMPARE(::chmod(QFile::encodeName(copy).constData(), 0666), 0);
        QCOMPARE(reset(), 1);
        QVERIFY2(m_output.startsWith(QStringLiteral("office.json was not put back. ")), qPrintable(m_output));
        QCOMPARE(read(m_installed), policy(4));
        // Nor one that leads somewhere else. The next installer replaces it itself.
        const auto elsewhere = write(QStringLiteral("elsewhere.json"), policy(9));
        QVERIFY(QFile::remove(copy) && QFile::link(elsewhere, copy));
        QCOMPARE(reset(), 1);
        QCOMPARE(read(m_installed), policy(4));
        QCOMPARE(bring(policy(3)), 0);
        QVERIFY(!QFileInfo(copy).isSymLink());
        QCOMPARE(brought(), policy(3));
        QCOMPARE(read(elsewhere), policy(9));
        // Where not only administrators can write nothing is put back.
        QCOMPARE(::chmod(QFile::encodeName(QFileInfo(m_installed).path()).constData(), 0777), 0);
        QCOMPARE(reset(), 1);
        QCOMPARE(read(m_installed), policy(4));
    }
#endif

    // --- the file somebody was asked about, and no other ------------------------
    void onlyTheFileThatWasHandedOverIsInstalled()
    {
        const auto installAs = [this](const QByteArray& there, const QByteArray& expected, bool fromInstaller = false) {
            const auto file = write(QStringLiteral("new.json"), there);
            return run([&](QTextStream& out) { return OfficeTool::installPolicy(file, m_installed, out, fromInstaller, expected); });
        };
        QCOMPARE(install(policy(3)), 0);
        // Another file stood there when the administrator had said yes. Whatever
        // it says, and whether it says anything: it is not looked at.
        for (const auto& foreign : {policy(999, ",\"mode\":\"never\""), QByteArray("{"), QByteArray(), policy(4) + " "}) {
            QCOMPARE(installAs(foreign, digest(policy(4)), true), 1);
            QCOMPARE(m_output, QStringLiteral("office.json was not installed. The file is not the one that was handed over: its SHA-256 is another.\n"));
            QCOMPARE(read(m_installed), policy(3));
            QCOMPARE(installedNames(), QStringList{QStringLiteral("office.json")}); // no copy of it either
        }
        QCOMPARE(installAs(policy(4), digest(policy(4))), 0);
        QCOMPARE(read(m_installed), policy(4));
        // The mark some editors of Windows put in front: the settings read a
        // file without it, a person takes the number of the file as it is.
        const QByteArray mark("\xEF\xBB\xBF");
        QCOMPARE(installAs(mark + policy(5), digest(policy(5))), 0);
        QCOMPARE(installAs(mark + policy(6), digest(mark + policy(6))), 0);
        QCOMPARE(installAs(mark + policy(7), digest(policy(6))), 1);
        Office::Policy believed; QByteArray text; QString error;
        QVERIFY2(Office::Policy::read(m_installed, believed, text, error), qPrintable(error));
        QCOMPARE(believed.version, 6);
    }
    void onlyTheCopyThatWasShownIsPutBack()
    {
        const auto resetAs = [this](const QByteArray& expected) { return run([&](QTextStream& out) { return OfficeTool::resetPolicy(m_installed, out, expected); }); };
        QCOMPARE(bring(policy(3)), 0);
        const auto here = policy(4, ",\"rememberDays\":3");
        QCOMPARE(install(here), 0);
        // An installer brought another one while the window was open.
        QCOMPARE(resetAs(digest(policy(2))), 1);
        QCOMPARE(m_output, QStringLiteral("office.json was not put back. The file of the installer is not the one that was shown: its SHA-256 is another.\n"));
        QCOMPARE(read(m_installed), here);
        QCOMPARE(resetAs(digest(policy(3))), 0);
        QCOMPARE(read(m_installed), policy(3));
        // Also where there is nothing to do: the window said something else.
        QCOMPARE(resetAs(digest(policy(2))), 1);
        QCOMPARE(resetAs(digest(policy(3))), 0);
        QVERIFY2(m_output.contains(QStringLiteral("is the one of the installer already")), qPrintable(m_output));
    }
    void theCommandLineIsTakenApart()
    {
        using Kind = OfficeTool::Request::Kind;
        const QByteArray number(32, '\xab');
        const auto hex = QString::fromLatin1(number.toHex());
        const QString install = QStringLiteral("--office-policy-install"), reset = QStringLiteral("--office-policy-reset"),
            sha = QStringLiteral("--sha256"), installer = QStringLiteral("--from-installer"), file = QStringLiteral("C:\\a b\\office.json");
        // As the installers and the documents have always called it.
        auto wanted = OfficeTool::request({install, file});
        QVERIFY(wanted.kind == Kind::Install && wanted.file == file && !wanted.fromInstaller && wanted.digest.isEmpty());
        wanted = OfficeTool::request({install, file, installer});
        QVERIFY(wanted.kind == Kind::Install && wanted.file == file && wanted.fromInstaller && wanted.digest.isEmpty());
        wanted = OfficeTool::request({reset});
        QVERIFY(wanted.kind == Kind::Reset && wanted.file.isEmpty() && wanted.digest.isEmpty());
        wanted = OfficeTool::request({QStringLiteral("--office-policy-check"), file});
        QVERIFY(wanted.kind == Kind::CheckPolicy && wanted.file == file);
        QVERIFY(OfficeTool::request({QStringLiteral("--office-check")}).kind == Kind::CheckOffice);
        wanted = OfficeTool::request({QStringLiteral("--office-check"), file});
        QVERIFY(wanted.kind == Kind::CheckOffice && wanted.file == file);
        // With the number of the file.
        for (const auto& line : {QStringList{install, file, sha, hex}, QStringList{install, file, sha, hex.toUpper()},
                 QStringList{install, file, installer, sha, hex}, QStringList{install, file, sha, hex, installer}, QStringList{reset, sha, hex}}) {
            wanted = OfficeTool::request(line);
            QVERIFY2(wanted.kind == (line.first() == reset ? Kind::Reset : Kind::Install), qPrintable(line.join(' ')));
            QCOMPARE(wanted.digest, number);
            QCOMPARE(wanted.fromInstaller, line.contains(installer));
            QCOMPARE(wanted.file, line.first() == reset ? QString() : file);
        }
        // Anything else is not carried out at all.
        const QList<QStringList> wrong{{}, {install}, {install, file, file}, {install, file, sha}, {install, file, sha, hex.left(63)},
            {install, file, sha, hex + QLatin1Char('0')}, {install, file, sha, QLatin1Char('g') + hex.mid(1)}, {install, file, sha, hex.left(62) + QStringLiteral("\u0430\u0431")},
            {install, file, sha, hex, sha, hex}, {install, file, installer, installer}, {install, file, QStringLiteral("--sha-256"), hex},
            {reset, installer}, {reset, file}, {reset, sha}, {reset, sha, QString()}, {reset, sha, hex, hex},
            {QStringLiteral("--office-policy-check")}, {QStringLiteral("--office-policy-check"), file, sha, hex},
            {QStringLiteral("--office-check"), file, file}, {QStringLiteral("--office-policy")}, {file}};
        for (const auto& line : wrong) QVERIFY2(OfficeTool::request(line).kind == Kind::None, qPrintable(line.join(' ')));
    }

    // --- --office-check -------------------------------------------------------
    void theWindowGetsTheAnswersAsTheyAre()
    {
        Office::Policy known; QString error;
        QVERIFY(Office::Policy::parse(names, known, error));
        Link tunnel; tunnel.name = QStringLiteral("utun4"); tunnel.kind = Link::Kind::Tunnel;
        connections = {uplink(QStringLiteral("home"), true), tunnel, uplink(QStringLiteral("office"), false)};
        const auto answers = OfficeTool::ask(known);
        QCOMPARE(answers.size(), 3);
        QCOMPARE(answers.at(0).link.name, QStringLiteral("home"));
        QCOMPARE(answers.at(0).answers.size(), 2);
        QCOMPARE(answers.at(0).answers.at(1).server.address, QStringLiteral("2001:db8::53"));
        QVERIFY(answers.at(0).answers.at(0).answer == Answer::Silent && answers.at(0).answers.at(0).reached);
        QVERIFY(answers.at(1).answers.isEmpty());
        QCOMPARE(answers.at(2).answers.size(), 2);
        QVERIFY(answers.at(2).answers.at(0).answer == Answer::Office && answers.at(2).answers.at(1).answer == Answer::Office);
    }
    void theOfficeIsRecognised()
    {
        auto machines = uplink(QStringLiteral("bridge100"), false), vpn = uplink(QStringLiteral("utun4"), false);
        machines.kind = Link::Kind::Neighbour; vpn.kind = Link::Kind::Tunnel;
        // Of the system itself; there are always several.
        auto airDrop = machines, tunnel = vpn;
        airDrop.name = QStringLiteral("awdl0"); tunnel.name = QStringLiteral("utun0");
        airDrop.addresses.clear(); tunnel.addresses.clear();
        QCOMPARE(ask({uplink(QStringLiteral("office"), true), airDrop, uplink(QStringLiteral("silent"), false), machines, tunnel, vpn}), 0);
        asked.sort();
        QCOMPARE(asked, (QStringList{QStringLiteral("office 10.20.0.5"), QStringLiteral("office 2001:db8::5"),
                            QStringLiteral("silent 10.20.0.5"), QStringLiteral("silent 2001:db8::5")}));
        QCOMPARE(m_output, QStringLiteral(
            "office.json version 3, 2 server(s) to ask.\n"
            "Connection office: 10.20.1.30/23. Router 10.20.0.1 (00:00:5e:00:53:01). Ordinary traffic goes here.\n"
            "  10.20.0.5:8443: the office, 35 ms\n"
            "  [2001:db8::5]:8443: the office, 35 ms\n"
            "Connection silent: 10.20.1.30/23. Router 10.20.0.1 (00:00:5e:00:53:01).\n"
            "  10.20.0.5:8443: no answer, 35 ms\n"
            "  [2001:db8::5]:8443: no answer, 35 ms\n"
            "Connection bridge100: 10.20.1.30/23. No router: not asked.\n"
            "Connection utun4: 10.20.1.30/23. A VPN: not asked.\n"
            "Without an address, not asked: awdl0, utun0.\n"
            "Result: this is the office (office).\n"));
    }
    void theNameServersAreAsked()
    {
        QCOMPARE(ask({uplink(QStringLiteral("office"), true), uplink(QStringLiteral("other"), false), uplink(QStringLiteral("silent"), false)}, names), 0);
        QCOMPARE(m_output, QStringLiteral(
            "office.json version 4, 2 server(s) to ask.\n"
            "Connection office: 10.20.1.30/23. Router 10.20.0.1 (00:00:5e:00:53:01). Ordinary traffic goes here.\n"
            "  10.20.0.2 (DNS): the office, 35 ms (intranet.example.com)\n"
            "  2001:db8::53 (DNS): the office, 35 ms (intranet.example.com)\n"
            "Connection other: 10.20.1.30/23. Router 10.20.0.1 (00:00:5e:00:53:01).\n"
            "  10.20.0.2 (DNS): no proof, 35 ms (intranet.example.com: no such name)\n"
            "  2001:db8::53 (DNS): no proof, 35 ms (intranet.example.com: no such name)\n"
            "Connection silent: 10.20.1.30/23. Router 10.20.0.1 (00:00:5e:00:53:01).\n"
            "  10.20.0.2 (DNS): no answer, 35 ms (no connection in time)\n"
            "  2001:db8::53 (DNS): no answer, 35 ms (no connection in time)\n"
            "Result: this is the office (office).\n"));
        // Whoever answers is no sign of a blocked network.
        QCOMPARE(ask({uplink(QStringLiteral("other"), true)}, names), 1);
        QVERIFY2(!m_output.contains(QStringLiteral("While the network is blocked")), qPrintable(m_output));
        QCOMPARE(ask({uplink(QStringLiteral("silent"), true)}, names), 1);
        QVERIFY2(m_output.contains(QStringLiteral("While the network is blocked")), qPrintable(m_output));
    }
    void anotherKeyIsNamedAndAPinnedOneIsNot()
    {
        QCOMPARE(ask({uplink(QStringLiteral("other"), true)}), 1);
        QVERIFY2(m_output.contains(QStringLiteral("  10.20.0.5:8443: another key, 35 ms (%1)\n").arg(QString::fromLatin1(otherKey))), qPrintable(m_output));
        QVERIFY2(m_output.contains(QStringLiteral("Result: this is not the office.\n")), qPrintable(m_output));
        QVERIFY(!m_output.contains(QString::fromLatin1(keyA)) && !m_output.contains(QStringLiteral("blocked")));
        QCOMPARE(ask({uplink(QStringLiteral("relay"), true)}), 1);
        QVERIFY2(m_output.contains(QStringLiteral("another way, 35 ms (the server sees 203.0.113.9)")), qPrintable(m_output));
    }
    void silenceMayComeFromTheBlock()
    {
        QCOMPARE(ask({uplink(QStringLiteral("silent"), true)}), 1);
        QVERIFY2(m_output.contains(QStringLiteral("While the network is blocked only ")), qPrintable(m_output));
        QVERIFY2(m_output.contains(QStringLiteral("nblock ")), qPrintable(m_output)); // sudo does not help before the file is installed
        QCOMPARE(ask({}), 1);
        QVERIFY2(m_output.contains(QStringLiteral("There is no connection with a router")), qPrintable(m_output));
    }
    void everybodyIsAskedAtTheSameTime()
    {
        QList<Link> links;
        for (int i = 0; i < 8; ++i) links << uplink(QStringLiteral("slow"), false);
        QElapsedTimer time; time.start();
        QCOMPARE(ask(links), 1);
        QCOMPARE(asked.size(), 16);
        QVERIFY2(time.elapsed() < 800, qPrintable(QString::number(time.elapsed()))); // one after another: 1600 ms
    }
    void withoutAUsableFileNobodyIsAsked()
    {
        connections = {uplink(QStringLiteral("office"), true)}; asked.clear();
        QCOMPARE(run([&](QTextStream& out) { return OfficeTool::checkOffice(m_folder->filePath(QStringLiteral("nothing.json")), out); }), 2);
        QCOMPARE(run([&](QTextStream& out) { return OfficeTool::checkOffice(write(QStringLiteral("a.json"), "{}"), out); }), 2);
        QVERIFY(asked.isEmpty() && !m_output.contains(QStringLiteral("Result")));
    }
};

QTEST_GUILESS_MAIN(OfficeToolTest)
#include "OfficeToolTest.moc"
