// SPDX-License-Identifier: GPL-2.0-or-later
// Who controls the service. The rules of both systems are tested on either one;
// the callers, their logons and the user of the screen are made up here.
#include "ServiceUsers.h"
#include "TrustedDirectory.h"

#include <QFile>
#include <QProcess>
#include <QTemporaryDir>
#include <QTest>
#include <QTextStream>
#ifndef Q_OS_WIN
#include <bsm/audit.h>
#include <cerrno>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
const QString installer = QStringLiteral("S-1-5-21-1111111111-222222222-3333333333-1001");
const QString neighbour = QStringLiteral("S-1-5-21-1111111111-222222222-3333333333-1002");
const QString domain = QStringLiteral("S-1-5-21-444444444-555555555-666666666-21001");
const QString cloud = QStringLiteral("S-1-12-1-1234567890-1234567890-1234567890-1234567890");
enum Logon { Interactive = 2, Network, Batch, Service, NetworkCleartext = 8, NewCredentials, RemoteInteractive, CachedInteractive, CachedRemoteInteractive };
using Seat = ServiceUsers::Seat;
std::function<Seat()> sitting(Seat seat) { return [seat] { return seat; }; }
}

class ServiceUsersTest : public QObject {
    Q_OBJECT

private slots:
    void aMacAdmitsWhoeverHasTheScreen()
    {
        const auto everyone = ServiceUsers::everybody("501");
        const auto at = [](uint uid) { return [uid] { return uid; }; };
        const auto desktop = sitting(Seat::Desktop);
        QVERIFY(everyone.admitsUid(501, at(501), desktop));
        QVERIFY(everyone.admitsUid(502, at(502), desktop));
        // Switched away: also the installer.
        QVERIFY(!everyone.admitsUid(501, at(502), desktop));
        QVERIFY(!everyone.admitsUid(502, at(501), desktop));
        for (const uint uid : {501u, 502u}) QVERIFY(!everyone.admitsUid(uid, at(0), desktop)); // the login window
        // Accounts of the system are no people, even at the screen: the guest, the assistant of a new Mac.
        for (const uint uid : {1u, 201u, 248u, 499u}) QVERIFY(!everyone.admitsUid(uid, at(uid), desktop));
        QVERIFY(everyone.admitsUid(0, at(501), desktop)); // an administrator
    }

    // The name of the person at the screen is not enough: a login over SSH under
    // that name, or a job the system runs for it, is not that person's desktop.
    void aMacAdmitsThatPersonOnlyFromTheDesktop()
    {
        const auto everyone = ServiceUsers::everybody("501");
        const auto screen = [] { return 501u; };
        QVERIFY(everyone.admitsUid(501, screen, sitting(Seat::Desktop)));
        QVERIFY(!everyone.admitsUid(501, screen, sitting(Seat::Elsewhere)));
        // It has left before it could be asked about: what it sent is not carried out.
        QVERIFY(!everyone.admitsUid(501, screen, sitting(Seat::Gone)));
        // A system that does not answer the question: the account decides alone, as before.
        QVERIFY(everyone.admitsUid(501, screen, sitting(Seat::Untold)));
        // The system is not asked about an administrator, nor about somebody who is refused anyway.
        bool asked = false;
        const auto never = [&asked] { asked = true; return Seat::Elsewhere; };
        QVERIFY(everyone.admitsUid(0, screen, never));
        QVERIFY(!everyone.admitsUid(502, screen, never));
        QVERIFY(!everyone.admitsUid(499, [] { return 499u; }, never));
        QVERIFY(!asked);

        // What the system says about a session. 0x6030 is the desktop of a Mac,
        // 0 a job of the system, also one in the name of a person.
        QCOMPARE(ServiceUsers::seat(0x6030), Seat::Desktop);
        QCOMPARE(ServiceUsers::seat(0x0010), Seat::Desktop);
        QCOMPARE(ServiceUsers::seat(0), Seat::Elsewhere);
        QCOMPARE(ServiceUsers::seat(0x0001), Seat::Elsewhere); // of the system itself
        QCOMPARE(ServiceUsers::seat(0x1020), Seat::Elsewhere); // a terminal over the network
        QCOMPARE(ServiceUsers::seat(0x7030), Seat::Elsewhere); // a desktop made for a connection over the network
    }

    void aMacWithOneAccountIsAsItWas()
    {
        bool asked = false;
        const auto screen = [&asked] { asked = true; return 502u; };
        const auto seat = [&asked] { asked = true; return Seat::Elsewhere; };
        const ServiceUsers one(501u);
        QVERIFY(!one.everyone);
        QVERIFY(one.admitsUid(501, screen, seat));
        QVERIFY(!one.admitsUid(502, screen, seat));
        QVERIFY(one.admitsUid(0, screen, seat));
        QVERIFY(!asked); // neither the screen nor the session matters there
        const ServiceUsers nobody;
        QVERIFY(nobody.admitsUid(0, screen, seat));
        for (const uint uid : {1u, 501u, 502u}) QVERIFY(!nobody.admitsUid(uid, screen, seat));
    }

    void windowsAdmitsPeopleAtTheComputer_data()
    {
        QTest::addColumn<QString>("sid");
        QTest::addColumn<bool>("administrator");
        QTest::addColumn<int>("logon");
        QTest::addColumn<uint>("session");
        QTest::addColumn<bool>("one");      // with the account of the installation alone, as before 1.7
        QTest::addColumn<bool>("everyone");
        QTest::newRow("the window of the installer") << installer << false << int(Interactive) << 1u << true << true;
        QTest::newRow("its scheduled task") << installer << false << int(Batch) << 0u << true << true;
        QTest::newRow("over the network") << installer << false << int(Network) << 0u << false << false;
        QTest::newRow("with a password over the network") << installer << false << int(NetworkCleartext) << 0u << false << false;
        QTest::newRow("runas /netonly") << installer << false << int(NewCredentials) << 1u << false << false;
        QTest::newRow("another person") << neighbour << false << int(Interactive) << 2u << false << true;
        QTest::newRow("over remote desktop") << neighbour << false << int(RemoteInteractive) << 3u << false << true;
        QTest::newRow("of the domain, without the domain") << domain << false << int(CachedInteractive) << 1u << false << true;
        QTest::newRow("the same over remote desktop") << domain << false << int(CachedRemoteInteractive) << 1u << false << true;
        QTest::newRow("of Entra ID") << cloud << false << int(Interactive) << 1u << false << true;
        for (const auto logon : {Network, Batch, Service, NetworkCleartext, NewCredentials})
            QTest::addRow("another person, logon %d", int(logon)) << neighbour << false << int(logon) << 1u << false << false;
        QTest::newRow("a shell over the network that signs itself in") << neighbour << false << int(Interactive) << 0u << false << false;
        QTest::newRow("the guest") << QString(installer).replace("-1001", "-501") << false << int(Interactive) << 1u << false << false;
        QTest::newRow("the window manager") << "S-1-5-90-0-1" << false << int(Interactive) << 1u << false << false;
        QTest::newRow("the font driver") << "S-1-5-96-0-1" << false << int(Interactive) << 1u << false << false;
        QTest::newRow("a service") << "S-1-5-19" << false << int(Service) << 0u << false << false;
        QTest::newRow("an administrator") << neighbour << true << int(Interactive) << 0u << true << true;
        QTest::newRow("a task of an administrator") << neighbour << true << int(Batch) << 0u << true << true;
        QTest::newRow("a service of an administrator") << neighbour << true << int(Service) << 0u << true << true;
        QTest::newRow("an administrator over the network") << neighbour << true << int(Network) << 0u << false << false;
        QTest::newRow("the system") << "S-1-5-18" << true << 0 << 0u << true << true;
        QTest::newRow("no account") << "" << false << int(Interactive) << 1u << false << false;
    }

    void windowsAdmitsPeopleAtTheComputer()
    {
        QFETCH(QString, sid); QFETCH(bool, administrator); QFETCH(int, logon); QFETCH(uint, session);
        QTEST(ServiceUsers(installer).admitsToken(sid, administrator, logon, session), "one");
        QTEST(ServiceUsers::everybody(installer).admitsToken(sid, administrator, logon, session), "everyone");
        // Installed while nobody was signed in: the first person at the computer is one of everyone.
        const bool person = !administrator && sid == installer && logon == Interactive;
        if (person) QVERIFY(ServiceUsers::everybody().admitsToken(sid, administrator, logon, session));
        if (person) QVERIFY(!ServiceUsers().admitsToken(sid, administrator, logon, session));
    }

    void thePipeOpensToTheSamePeople()
    {
        // One account: letter for letter what it was before.
        QCOMPARE(ServiceUsers(installer).pipeAccess(), "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019f;;;" + installer + ")");
        // IU is whoever has signed in at the computer; the network, tasks and services are not in it.
        QCOMPARE(ServiceUsers::everybody(installer).pipeAccess(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019f;;;IU)(A;;0x12019f;;;" + installer + ")");
        QCOMPARE(ServiceUsers::everybody().pipeAccess(), QString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019f;;;IU)"));
        QCOMPARE(ServiceUsers().pipeAccess(), QString("D:P(A;;GA;;;SY)(A;;GA;;;BA)"));
        // Nothing but an account gets into the list.
        for (const auto text : {"WD", "S-1-1-0", "S-1-5-21-1-2-3-4)(A;;GA;;;WD", "S-1-5-18"})
            QCOMPARE(ServiceUsers(QString(text)).pipeAccess(), ServiceUsers().pipeAccess());
    }

    void theFileOfEveryVersionIsRead_data()
    {
        QTest::addColumn<int>("schema");
        QTest::addColumn<QByteArray>("json");
        QTest::addColumn<QString>("account");
        QTest::addColumn<bool>("everyone");
        const auto windows = [](const QString& sid, const QByteArray& more = {}) { return "{\"schema\":1,\"userSid\":\"" + sid.toLatin1() + "\"" + more + "}"; };
        // Up to 1.6 there was one account; an update opens the program to everyone.
        QTest::newRow("macOS 1.6") << 2 << QByteArray("{\"schema\":2,\"uid\":501}") << "501" << true;
        QTest::newRow("Windows 1.6") << 1 << windows(installer) << installer << true;
        QTest::newRow("Windows 1.6, installed by the system") << 1 << windows("S-1-5-18") << "" << true;
        QTest::newRow("everyone") << 2 << QByteArray("{\"schema\":2,\"uid\":501,\"users\":\"everyone\"}") << "501" << true;
        QTest::newRow("installer") << 2 << QByteArray("{\"schema\":2,\"uid\":501,\"users\":\"installer\"}") << "501" << false;
        QTest::newRow("Windows installer") << 1 << windows(installer, ",\"users\":\"installer\"") << installer << false;
        QTest::newRow("nobody was signed in") << 2 << QByteArray("{\"schema\":2,\"users\":\"everyone\"}") << "" << true;
        // What cannot be understood gives the control to fewer people, never to more.
        QTest::newRow("a word nobody knows") << 2 << QByteArray("{\"schema\":2,\"uid\":501,\"users\":\"Everyone\"}") << "501" << false;
        QTest::newRow("no word at all") << 2 << QByteArray("{\"schema\":2,\"uid\":501,\"users\":true}") << "501" << false;
        QTest::newRow("no person") << 2 << QByteArray("{\"schema\":2,\"uid\":0,\"users\":\"installer\"}") << "" << false;
        QTest::newRow("a uid in quotes") << 2 << QByteArray("{\"schema\":2,\"uid\":\"501\",\"users\":\"installer\"}") << "" << false;
    }

    void theFileOfEveryVersionIsRead()
    {
        QFETCH(int, schema); QFETCH(QByteArray, json);
        ServiceUsers users;
        QVERIFY(ServiceUsers::parse(json, users, nullptr, schema));
        QTEST(users.account, "account");
        QTEST(users.everyone, "everyone");
        ServiceUsers again;
        QVERIFY(ServiceUsers::parse(users.toJson({}, schema), again, nullptr, schema));
        QVERIFY(again == users);
    }

    void aDamagedFileIsNoFile()
    {
        for (const auto json : {"", "{", "[]", "{}", "{\"schema\":1,\"uid\":501}", "{\"schema\":3,\"uid\":501}"}) {
            auto users = ServiceUsers(501u);
            QVERIFY2(!ServiceUsers::parse(json, users, nullptr, 2), json);
            QVERIFY2(users == ServiceUsers(501u), json);
        }
    }

    void anInstallationKeepsWhatWasChosen()
    {
        QVERIFY(ServiceUsers::installed(std::nullopt, "501") == ServiceUsers::everybody("501"));
        QVERIFY(ServiceUsers::installed(std::nullopt, {}) == ServiceUsers::everybody());
        // An update by somebody else gives the program to nobody new.
        QVERIFY(ServiceUsers::installed(ServiceUsers(501u), "502") == ServiceUsers(501u));
        QVERIFY(ServiceUsers::installed(ServiceUsers::everybody("501"), "502") == ServiceUsers::everybody("501"));
        QVERIFY(ServiceUsers::installed(ServiceUsers::everybody(), "502") == ServiceUsers::everybody("502"));
        QVERIFY(ServiceUsers::installed(ServiceUsers(501u), {}) == ServiceUsers(501u));
    }

    void theCommandChangesTheFile()
    {
        QTemporaryDir directory;
        QVERIFY(trustedDirectory(directory.path()));
        const auto path = directory.filePath("service.json");
#ifdef Q_OS_WIN
        const QString first = installer, second = neighbour;
#else
        const QString first = "501", second = "502";
#endif
        QString said;
        bool changed = false;
        const auto run = [&](const QString& wish, const QString& person) {
            said.clear();
            QTextStream out(&said);
            return ServiceUsers::choose(wish, path, person, out, changed);
        };
        const auto now = [&] { ServiceUsers users; return ServiceUsers::read(path, users) ? users : ServiceUsers("nothing"); };

        QCOMPARE(run({}, first), 1); // asked before anything is installed
        QVERIFY(!QFile::exists(path));
        // Installed while nobody was signed in: there is no account to go back to.
        QCOMPARE(run("keep", {}), 0);
        QVERIFY(now() == ServiceUsers::everybody());
        const auto before = said;
        QCOMPARE(run("installer", {}), 1);
        QVERIFY2(said.contains("nobody is signed in now"), qPrintable(said));
        QVERIFY(!changed);
        QVERIFY(now() == ServiceUsers::everybody());

        QCOMPARE(run("installer", first), 0);
        QVERIFY(changed);
        QVERIFY(now() == ServiceUsers(first));
        QVERIFY2(said.contains("Only the account " + first), qPrintable(said));
        // Said twice it is no news: a running VPN is not ended for it.
        QCOMPARE(run("installer", second), 0);
        QVERIFY(!changed);
        // An update by another person changes nothing either.
        QCOMPARE(run("keep", second), 0);
        QVERIFY(now() == ServiceUsers(first));
        QCOMPARE(run({}, second), 0);
        QVERIFY2(said.contains("Only the account " + first), qPrintable(said));
        QCOMPARE(run("everyone", second), 0);
        QVERIFY(changed);
        QVERIFY(now() == ServiceUsers::everybody(first));
        QCOMPARE(said, before);

        // What a later version keeps there stays, and a damaged file is replaced.
        QJsonObject fields;
        ServiceUsers users;
        QVERIFY(ServiceUsers::read(path, users, &fields));
        fields.insert("later", 7);
        QString error;
        QVERIFY2(users.write(path, fields, error), qPrintable(error));
        QCOMPARE(run("installer", {}), 0);
        QVERIFY(ServiceUsers::read(path, users, &fields));
        QCOMPARE(fields.value("later").toInt(), 7);
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        file.write("{\"schema\":");
        file.close();
        QCOMPARE(run({}, first), 1);
        QCOMPARE(run("keep", second), 0);
        QVERIFY(now() == ServiceUsers::everybody(second));
    }

#ifndef Q_OS_WIN
    // Asked for real, once: the service and postinstall have to mean the same person.
    void theScreenBelongsToTheOwnerOfTheConsole()
    {
        struct stat console{};
        QCOMPARE(::stat("/dev/console", &console), 0);
        QCOMPARE(ServiceUsers::atScreen(), uint(console.st_uid));
        QCOMPARE(ServiceUsers::personHere(), console.st_uid >= 500 ? QString::number(console.st_uid) : QString());
    }

    // Asked for real: the other end of a connection of this test runs where the
    // test runs, and the system says the same when it is asked another way.
    void theSystemSaysWhereACallerRuns()
    {
        auditinfo_addr_t mine{};
        QCOMPARE(::getaudit_addr(&mine, sizeof mine), 0);
        const auto here = ServiceUsers::seat(quint32(mine.ai_flags));
        int ends[2];
        QCOMPARE(::socketpair(AF_UNIX, SOCK_STREAM, 0, ends), 0);
        quint32 bits = 0;
        const auto seatOf = [&bits](int socket) { return ServiceUsers::seatOf(socket, bits = 0); };
        QCOMPARE(seatOf(ends[0]), here);
        QCOMPARE(bits, quint32(mine.ai_flags));
        // What launchd counts to the desktop of a person, the window among it,
        // has to be listened to.
        QProcess launchctl;
        launchctl.start("/bin/launchctl", {"managername"});
        QVERIFY(launchctl.waitForFinished(20000));
        if (launchctl.readAllStandardOutput().trimmed() == "Aqua") QCOMPARE(here, Seat::Desktop);

        // A program that has spoken and ended, while another one keeps the
        // connection open: nobody is there to be asked about.
        const pid_t child = ::fork();
        if (child == 0) ::_exit(::write(ends[1], "x", 1) == 1 ? 0 : 1);
        int status = -1;
        QCOMPARE(::waitpid(child, &status, 0), child);
        QCOMPARE(status, 0);
        QCOMPARE(seatOf(ends[0]), Seat::Gone);
        QCOMPARE(bits, 0u);
        QCOMPARE(::write(ends[1], "x", 1), ssize_t(1));
        QCOMPARE(seatOf(ends[0]), here);

        // The caller has hung up. What it sent can still be read.
        QCOMPARE(::close(ends[1]), 0);
        QCOMPARE(seatOf(ends[0]), Seat::Gone);
        char sent[4];
        QCOMPARE(::read(ends[0], sent, sizeof sent), ssize_t(2));
        QCOMPARE(::close(ends[0]), 0);
        QCOMPARE(seatOf(-1), Seat::Gone);
    }

    // A caller can make the question fail: by leaving, or by letting a program
    // that has ended speak for it. Only a system without the question leaves it open.
    void onlyASystemWithoutTheQuestionLeavesItOpen()
    {
        for (const int error : {ENOSYS, ENOTSUP, EOPNOTSUPP, ENOPROTOOPT, EPERM}) QCOMPARE(ServiceUsers::seatAfter(error), Seat::Untold);
        for (const int error : {ENOTCONN, EINVAL, ESRCH, EBADF, ENOMEM, EINTR, 0, 9999}) QCOMPARE(ServiceUsers::seatAfter(error), Seat::Gone);
    }

    void onlyAFileOfTheAdministratorIsBelieved()
    {
        QTemporaryDir directory;
        const auto path = directory.filePath("service.json");
        QString error;
        QVERIFY2(ServiceUsers(501u).write(path, {}, error), qPrintable(error));
        struct stat info{};
        QCOMPARE(::lstat(qPrintable(path), &info), 0);
        QCOMPARE(info.st_mode & 0777, mode_t(0600));
        ServiceUsers users;
        QVERIFY(ServiceUsers::read(path, users));
        QCOMPARE(::chmod(qPrintable(path), 0620), 0);
        QVERIFY(!ServiceUsers::read(path, users));
        QCOMPARE(::chmod(qPrintable(path), 0600), 0);
        const auto link = directory.filePath("link.json");
        QCOMPARE(::symlink(qPrintable(path), qPrintable(link)), 0);
        QVERIFY(!ServiceUsers::read(link, users));
        // Written over a link, the link goes and not what it leads to.
        QVERIFY2(ServiceUsers::everybody("502").write(link, {}, error), qPrintable(error));
        QVERIFY(ServiceUsers::read(link, users) && users == ServiceUsers::everybody("502"));
        QVERIFY(ServiceUsers::read(path, users) && users == ServiceUsers(501u));
        // A directory others can write in holds no answer.
        QCOMPARE(::chmod(qPrintable(directory.path()), 0777), 0);
        QVERIFY(!users.write(path, {}, error));
        QCOMPARE(::chmod(qPrintable(directory.path()), 0700), 0);
        QCOMPARE(QDir(directory.path()).entryList(QDir::Files | QDir::System, QDir::Name), (QStringList{"link.json", "service.json"}));
    }
#endif
};

QTEST_GUILESS_MAIN(ServiceUsersTest)
#include "ServiceUsersTest.moc"
