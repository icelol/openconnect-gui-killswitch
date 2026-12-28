// SPDX-License-Identifier: GPL-2.0-or-later
// The part of the service that drives "block outside the office": what it
// asks, keeps and says. The connections, the servers and both clocks are made
// up; the files are real ones in a temporary directory.
#include "FakeOffice.h"
#include "OfficeWishes.h"
#include "TrustedDirectory.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QThread>

using namespace Office;

class OfficeModeTest : public QObject {
    Q_OBJECT

    struct Rig {
        Rig() { trustedDirectory(directory.path()); }
        QTemporaryDir directory;
        World world;
        std::unique_ptr<OfficeMode> mode;
        QStringList log;

        QString policyFile() const { return directory.filePath(QStringLiteral("office.json")); }
        QString state() const { return directory.filePath(QStringLiteral("state")); }
        void put(const QByteArray& text, const QString& path = {})
        {
            QFile file(path.isEmpty() ? policyFile() : path);
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(text);
        }
        // A new process of the service, on the same computer.
        void begin(const QString& boot = QStringLiteral("boot-1"))
        {
            mode.reset();
            QDir().mkpath(state());
            mode = std::make_unique<OfficeMode>(policyFile(), state(), world.environment(boot));
            mode->setLog([this](const QString& line) { log << line; });
            mode->load();
        }
        // Until every reading and every check that was begun is over.
        void settle()
        {
            for (int round = 0; round < 3; ++round) {
                mode->m_reader.waitForDone(); QCoreApplication::processEvents(); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
                mode->m_checkers.waitForDone(); QCoreApplication::processEvents(); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
            }
        }
        void go(const QList<Link>& links) { world.go(links); mode->lookAgain(); settle(); }
        void pass(qint64 seconds) { world.pass(seconds); mode->tick(); settle(); }
        QString place() const { return mode->place(); }
        QStringList events(const QString& kind) const
        {
            QStringList result;
            for (const auto& value : mode->journal(10000, 1024 * 1024)) {
                const auto entry = value.toObject();
                if (entry.value("event").toString() == kind)
                    result << entry.value(kind == "place" ? "place" : kind == "closed" ? "by" : kind == "opened" ? "reason" : "event").toString();
            }
            return result;
        }
    };

private slots:
    void initTestCase()
    {
        QTemporaryDir probe;
        if (!trustedDirectory(probe.path())) return QTest::qSkip("Files like those of the service need the rights of an administrator", __FILE__, __LINE__);
    }

    void withoutThePolicyFileNothingExists()
    {
        Rig rig; rig.begin(); rig.mode->start(); rig.go({officeLink()});
        QVERIFY(!rig.mode->available() && !rig.mode->active() && rig.mode->status().isEmpty());
        QCOMPARE(rig.world.readings, 0);
        QVERIFY(QDir(rig.state()).isEmpty()); // not a file left behind
        QString error;
        QVERIFY(!rig.mode->choose(true, {}, {}, error));
        QCOMPARE(error, QStringLiteral("The office is not set up on this computer"));
        QVERIFY(rig.mode->choose(false, {}, {}, error)); // "never" and "always" need no office
    }

    void theOptionIsOfferedAndNothingHappensUntilItIsChosen()
    {
        Rig rig; rig.put(policy()); rig.begin(); rig.mode->start(); rig.go({homeLink()});
        QVERIFY(rig.mode->available() && !rig.mode->chosen() && !rig.mode->active());
        QCOMPARE(rig.world.readings, 0);
        const auto status = rig.mode->status();
        QVERIFY(status.value("available").toBool() && status.value("mode").toString().isEmpty() && status.value("place").toString().isEmpty());
    }

    void chosenByThePersonItClosesFirstAndAsksThen()
    {
        Rig rig; rig.put(policy()); rig.world.go({officeLink()}); rig.begin(); rig.mode->start();
        QSignalSpy targets(rig.mode.get(), &OfficeMode::targetChanged);
        QString error;
        QVERIFY2(rig.mode->choose(true, Method::Exception, {}, error), qPrintable(error));
        // Nothing was read yet: closed, and the servers can be reached.
        QCOMPARE(targets.count(), 1);
        QVERIFY(rig.mode->active() && rig.mode->target().block && rig.mode->target().access.links.isEmpty());
        QCOMPARE(rig.mode->target().access.checks.size(), 1);
        QCOMPARE(rig.place(), QStringLiteral("checking"));
        rig.settle();
        QCOMPARE(rig.place(), QStringLiteral("office"));
        QCOMPARE(rig.mode->target().access.links.size(), 1);
        QVERIFY(rig.mode->status().value("lastOffice").toDouble() > 0);
        rig.go({homeLink()}); rig.pass(6);
        QCOMPARE(rig.place(), QStringLiteral("outside"));
        QVERIFY(rig.mode->target().access.links.isEmpty() && rig.mode->target().block);
        QVERIFY(!rig.mode->status().value("arrival").toString().isEmpty());
        QCOMPARE(rig.events(QStringLiteral("place")), (QStringList{QStringLiteral("office"), QStringLiteral("outside")}));
    }

    void theNetworkIsNamedOnce()
    {
        Rig rig; rig.put(policy()); rig.world.go({homeLink()}); rig.begin(); rig.mode->start();
        QString error; QVERIFY(rig.mode->choose(true, {}, {}, error)); rig.settle();
        const auto home = rig.mode->network();
        QCOMPARE(home.size(), 8);
        // The service asks every 3 seconds: the very same text, not an equal one that was made anew.
        rig.pass(10);
        QVERIFY(rig.mode->network().constData() == home.constData());
        rig.go({officeLink()});
        const auto office = rig.mode->network();
        QVERIFY(office.size() == 8 && office != home);
        auto neighbours = homeLink(); neighbours.hardware = officeLink().hardware;
        rig.go({neighbours});
        QVERIFY(rig.mode->network() != home && rig.mode->network() != office);
        rig.go({homeLink()});
        QCOMPARE(rig.mode->network(), home);
    }

    void methodWatchHasNothingLoadedInTheOffice()
    {
        Rig rig; rig.put(policy("\"method\":\"watch\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start();
        QString error; QVERIFY(rig.mode->choose(true, {}, {}, error));
        QVERIFY(rig.mode->target().block);
        rig.settle();
        QVERIFY(!rig.mode->target().block);
        QSignalSpy targets(rig.mode.get(), &OfficeMode::targetChanged);
        rig.go({homeLink()});
        QCOMPARE(targets.count(), 1); // closed with the first look at the new network, before anybody was asked
        QVERIFY(rig.mode->target().block);
        // Nothing to load together with a saved block either: it must close everything.
        QVERIFY(rig.mode->savedAccess().links.isEmpty());
    }

    void askedForByTheAdministratorItWaitsForTheFirstProof()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({homeLink()}); rig.begin();
        QSignalSpy targets(rig.mode.get(), &OfficeMode::targetChanged);
        rig.mode->start(); rig.settle(); rig.pass(6);
        // A file with a typing error must not cut a laptop off on its first day.
        QVERIFY(rig.mode->chosen() && rig.mode->waiting() && !rig.mode->active());
        QCOMPARE(targets.count(), 0);
        QVERIFY(rig.mode->status().value("waiting").toBool());
        rig.go({officeLink()});
        QVERIFY(rig.mode->active() && !rig.mode->waiting());
        QCOMPARE(targets.count(), 1);
        QCOMPARE(rig.mode->target().access.links.size(), 1);
        // From the next start on it is active at once, with the office in the saved block.
        rig.begin(QStringLiteral("boot-2"));
        QVERIFY(rig.mode->active());
        QCOMPARE(rig.mode->savedAccess().links.size(), 1);
        rig.world.serverKey.clear(); // every check server is down this morning
        rig.mode->start(); rig.settle();
        QCOMPARE(rig.place(), QStringLiteral("office"));
        QVERIFY(rig.mode->status().value("fromMemory").toBool());
    }

    void thePersonNeedNotWait()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({homeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QString error;
        QVERIFY(rig.mode->waiting());
        QVERIFY(rig.mode->choose(true, {}, {}, error));
        QVERIFY(rig.mode->active() && rig.mode->target().block);
    }

    void observingClosesNothingAndCounts()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\",\"observe\":true")); rig.world.go({officeLink()}); rig.begin();
        QSignalSpy targets(rig.mode.get(), &OfficeMode::targetChanged), wanted(rig.mode.get(), &OfficeMode::switchWanted);
        rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->observing() && !rig.mode->chosen() && !rig.mode->active());
        QCOMPARE(rig.place(), QStringLiteral("office"));
        for (int day = 0; day < 3; ++day) { rig.go({homeLink()}); rig.pass(6); rig.pass(3600); rig.go({officeLink()}); }
        QCOMPARE(rig.mode->status().value("wouldClose").toInt(), 3);
        QCOMPARE(targets.count(), 0); QCOMPARE(wanted.count(), 0);
        // The trial is over: the same laptop knows the office, so it begins at once.
        rig.put(policy("\"mode\":\"outside\"", 2)); rig.pass(61);
        QVERIFY(rig.mode->active() && !rig.mode->observing());
        QCOMPARE(targets.count(), 1);
    }

    void aLockedModeCannotBeLeftButCanBeOpened()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\",\"locked\":true")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        rig.go({homeLink()}); rig.pass(6);
        QString error;
        QVERIFY(!rig.mode->choose(false, {}, {}, error)); QCOMPARE(error, QStringLiteral("This setting is managed by the administrator"));
        QVERIFY(!rig.mode->choose({}, Method::Watch, {}, error)); QVERIFY(!rig.mode->choose({}, {}, true, error));
        QVERIFY(rig.mode->choose(true, Method::Exception, {}, error)); // nothing changes
        QVERIFY(rig.mode->openByHand(15, QStringLiteral("portal"), error));
        QCOMPARE(rig.place(), QStringLiteral("opened"));
        QCOMPARE(rig.mode->target().access.links.size(), 1);
        rig.pass(901);
        QCOMPARE(rig.place(), QStringLiteral("outside"));
        QCOMPARE(rig.events(QStringLiteral("opened")), QStringList{QStringLiteral("portal")});
        QCOMPARE(rig.events(QStringLiteral("closed")), QStringList{QStringLiteral("time")});
    }

    void aDamagedOrLostFileChangesNothing()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\",\"locked\":true")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->active());
        rig.put("{\"schema\":1,"); rig.pass(61);
        QVERIFY(rig.mode->active() && rig.mode->locked());
        QVERIFY(!rig.mode->status().value("policyError").toString().isEmpty());
        QVERIFY(QFile::remove(rig.policyFile())); rig.pass(61);
        QVERIFY(rig.mode->active());
        // Also in the next run of the service, which never saw the file.
        rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->active() && rig.mode->status().value("policyError").toString().contains("missing"));
        // Whoever removed it on purpose can leave the mode, and then it is gone.
        QString error;
        QVERIFY2(rig.mode->choose(false, {}, {}, error), qPrintable(error));
        rig.pass(61);
        QVERIFY(!rig.mode->available() && rig.mode->status().isEmpty());
    }

    // Deleted by mistake, and the person chose "never" meanwhile.
    void aLockedFileThatComesBackIsInForceAgain()
    {
        for (const bool stopped : {false, true}) {
            Rig rig; const auto locked = policy("\"mode\":\"outside\",\"locked\":true,\"method\":\"exception\"");
            rig.put(locked); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
            QVERIFY(QFile::remove(rig.policyFile())); rig.pass(61);
            QString error;
            QVERIFY(rig.mode->choose(false, Method::Watch, {}, error)); rig.pass(61);
            QVERIFY(!rig.mode->available());
            rig.put(locked);
            if (stopped) { rig.begin(); rig.mode->start(); rig.settle(); } else rig.pass(61);
            QVERIFY(rig.mode->locked()); // so nobody could turn it on by hand
            // The mode was left while the file was away, and what comes back is
            // damaged: a lock without the mode would keep everybody out of it.
            QVERIFY(QFile::remove(rig.policyFile())); rig.pass(61);
            QVERIFY2(rig.mode->choose(false, {}, {}, error), qPrintable(error));
            rig.put("{"); rig.pass(61);
            QVERIFY(!rig.mode->locked() && !rig.mode->on());
            QVERIFY2(rig.mode->choose(true, {}, {}, error), qPrintable(error));
            rig.put(locked); rig.pass(61);
            QVERIFY(rig.mode->locked() && rig.mode->active());
            // Damaged without having been away it stays in force.
            rig.put("{"); rig.pass(61);
            QVERIFY(rig.mode->locked() && rig.mode->active());
            QVERIFY(rig.mode->active());
            QCOMPARE(rig.mode->status().value("method").toString(), QStringLiteral("exception"));
        }
    }

    // The state remembers the file with its lock. A start of the service must
    // not bring the lock back where the person had left the mode without it.
    // A random walk of the service had found it, number 379.
    void aLockThatEndedDoesNotComeBackWithTheService()
    {
        Rig rig; const auto locked = policy("\"mode\":\"outside\",\"locked\":true");
        rig.put(locked); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->locked() && rig.mode->active());
        QVERIFY(QFile::remove(rig.policyFile())); rig.pass(61);
        QVERIFY(!rig.mode->locked() && rig.mode->on());
        rig.put("{"); rig.pass(61);
        QString error;
        QVERIFY2(rig.mode->choose(false, {}, {}, error), qPrintable(error));
        QVERIFY(!rig.mode->locked() && !rig.mode->on());
        rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(!rig.mode->locked() && !rig.mode->on());
        QVERIFY2(rig.mode->choose(true, {}, {}, error), qPrintable(error)); // so somebody can turn it on
        // The file as it was is in force again, lock and all.
        rig.put(locked); rig.pass(61);
        QVERIFY(rig.mode->locked() && rig.mode->active());
        // Where the mode was never left, a damaged file changes nothing at a start either.
        rig.put("{"); rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->locked() && rig.mode->active());
    }

    // Written by a Windows editor or by PowerShell, with a mark at the beginning.
    void aFileWithAByteOrderMarkIsTheSameFileAfterARestart()
    {
        Rig rig; rig.put("\xEF\xBB\xBF" + policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->active());
        QString error; QVERIFY(rig.mode->choose(false, {}, {}, error)); // it is not locked
        const auto told = rig.events(QStringLiteral("policy")).size();
        for (int start = 0; start < 2; ++start) {
            rig.begin(); rig.mode->start(); rig.settle();
            QVERIFY(rig.mode->available() && !rig.mode->chosen());
        }
        QCOMPARE(rig.events(QStringLiteral("policy")).size(), told);
    }

    void aNewFileWithAWrongKeyDoesNotCloseTheOffice()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->active());
        rig.put(policy("\"mode\":\"outside\"", 2, keyB)); rig.pass(61); rig.pass(1);
        QCOMPARE(rig.place(), QStringLiteral("office"));
        rig.go({}); rig.go({homeLink()}); rig.go({officeLink()}); // the next morning
        QCOMPARE(rig.place(), QStringLiteral("office"));
        QVERIFY(rig.mode->m_older.has_value());
        // The servers got the new key: from now on only the new file counts.
        rig.world.serverKey = keyB; rig.go({}); rig.go({officeLink()}); rig.pass(1);
        QCOMPARE(rig.place(), QStringLiteral("office"));
        QVERIFY(!rig.mode->m_older.has_value());
        rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(!rig.mode->m_older.has_value());
    }

    // The servers were asked for the file before when the new one was read.
    void anAnswerProvesOnlyTheFileItWasAskedFor()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        rig.world.holdChecks = true;
        rig.world.go({}); rig.mode->lookAgain(); rig.mode->m_reader.waitForDone(); QCoreApplication::processEvents();
        const int before = rig.world.checks;
        rig.world.go({officeLink()}); rig.mode->lookAgain(); rig.mode->m_reader.waitForDone(); QCoreApplication::processEvents();
        QTRY_COMPARE(rig.world.checks, before + 1);
        rig.put(policy("\"mode\":\"outside\"", 2, keyB)); rig.world.pass(61); rig.mode->readPolicy();
        QVERIFY(rig.mode->m_older.has_value());
        { QMutexLocker lock(&rig.world.mutex); rig.world.holdChecks = false; }
        rig.settle();
        QVERIFY(rig.mode->m_older.has_value());
        rig.go({}); rig.go({officeLink()}); // the next morning
        QCOMPARE(rig.place(), QStringLiteral("office"));
    }

    void anotherKeyInAKnownNetworkCloses()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        rig.go({}); rig.world.serverKey = keyB; rig.go({officeLink()});
        QCOMPARE(rig.place(), QStringLiteral("outside"));
        QCOMPARE(rig.mode->status().value("why").toString(), QStringLiteral("other-key"));
    }

    void theRecoveryCommandSuspendsTheModeForADay()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        rig.go({homeLink()}); rig.pass(6);
        rig.mode.reset();
        const auto note = rig.state() + "/office-suspended";
        rig.put(QByteArray::number(rig.world.now.wall + 86400) + "\n", note);
        QFile::setPermissions(note, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        rig.begin(QStringLiteral("boot-2")); // the person also restarted the computer
        QVERIFY(!rig.mode->target().block);
        QVERIFY(!QFile::exists(note));
        rig.mode->start(); rig.settle();
        QCOMPARE(rig.place(), QStringLiteral("opened"));
        QCOMPARE(rig.mode->status().value("openReason").toString(), QStringLiteral("support"));
        rig.mode->vpnConnected();
        QCOMPARE(rig.place(), QStringLiteral("opened")); // only the time or a click ends it
        rig.begin(QStringLiteral("boot-3")); rig.mode->start(); rig.settle();
        QVERIFY(!rig.mode->target().block);
        rig.pass(86401);
        QVERIFY(rig.mode->target().block);
        // A clock that was wrong when the note was written opens no longer than that.
        rig.mode.reset();
        rig.put(QByteArray::number(rig.world.now.wall + 30 * 86400) + "\n", note);
        QFile::setPermissions(note, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        rig.begin(QStringLiteral("boot-4")); rig.mode->start(); rig.settle();
        QCOMPARE(rig.place(), QStringLiteral("opened"));
        rig.pass(86401);
        QVERIFY(rig.mode->target().block);
        // The same by the OFF command, ended by choosing the mode again.
        rig.mode->suspend();
        QVERIFY(!rig.mode->target().block);
        QString error; QVERIFY(rig.mode->choose(true, {}, {}, error));
        QVERIFY(rig.mode->target().block);
    }

    void openingByHandHasItsConditions()
    {
        Rig rig; rig.put(policy()); rig.world.go({homeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QString error;
        QVERIFY(!rig.mode->openByHand(15, QStringLiteral("portal"), error));
        QCOMPARE(error, QStringLiteral("Opening by hand is available only in the mode \"outside the office\""));
        QVERIFY(rig.mode->choose(true, {}, {}, error)); rig.go({});
        QVERIFY(!rig.mode->openByHand(15, QStringLiteral("portal"), error));
        QCOMPARE(error, QStringLiteral("There is no network connection to open"));
        rig.go({homeLink()}); rig.pass(6);
        QVERIFY(rig.mode->openByHand(60, QStringLiteral("vpn"), error));
        rig.pass(20); rig.mode->vpnConnected();
        QCOMPARE(rig.place(), QStringLiteral("outside")); // the VPN is there, the way around it is closed again
        QCOMPARE(rig.events(QStringLiteral("closed")), QStringList{QStringLiteral("vpn")});
        QVERIFY(rig.mode->openByHand(60, QStringLiteral("other"), error));
        QVERIFY(rig.mode->closeByHand() && !rig.mode->closeByHand());
        QCOMPARE(rig.place(), QStringLiteral("outside"));
    }

    void aCheckForTheNetworkBeforeIsGivenUp()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        rig.world.holdChecks = true;
        rig.world.go({}); rig.mode->lookAgain(); rig.mode->m_reader.waitForDone(); QCoreApplication::processEvents();
        rig.world.go({homeLink()}); rig.mode->lookAgain(); rig.mode->m_reader.waitForDone(); QCoreApplication::processEvents();
        QTRY_COMPARE(rig.world.checks, 2); // the one at home hangs
        rig.world.go({officeLink()}); rig.mode->lookAgain(); rig.mode->m_reader.waitForDone(); QCoreApplication::processEvents();
        QTRY_COMPARE(rig.world.cancelled, 1);
        QTRY_COMPARE(rig.world.checks, 3);
        { QMutexLocker lock(&rig.world.mutex); rig.world.holdChecks = false; }
        rig.settle();
        QCOMPARE(rig.place(), QStringLiteral("office"));
        // And the end of the service does not wait for a check that hangs.
        rig.world.holdChecks = true; rig.go({}); rig.world.go({homeLink()}); rig.mode->lookAgain(); rig.mode->m_reader.waitForDone(); QCoreApplication::processEvents();
        QElapsedTimer time; time.start(); rig.mode.reset();
        QVERIFY2(time.elapsed() < 500, qPrintable(QString::number(time.elapsed())));
    }

    // The system does not answer the question about its connections.
    void aReadingThatHangsDoesNotKeepTheComputerBusy()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()});
        QDir().mkpath(rig.state());
        std::atomic<bool> hangs{false}; std::atomic<int> asked{0};
        auto environment = rig.world.environment();
        environment.links = [&, read = environment.links](const QString& tunnel, bool patient) { while (hangs) QThread::msleep(5); return read(tunnel, patient); };
        environment.now = [&, now = environment.now] { ++asked; return now(); };
        environment.watch = [](const std::function<void()>&, QString&) { return std::make_unique<QObject>(); }; // so the timers run
        rig.mode = std::make_unique<OfficeMode>(rig.policyFile(), rig.state(), environment);
        rig.mode->load(); rig.mode->start(); rig.settle();
        QCOMPARE(rig.place(), QStringLiteral("office"));
        hangs = true; rig.mode->lookAgain();
        rig.world.pass(15); rig.mode->tick();
        asked = 0; QTest::qWait(300);
        const int often = asked;
        hangs = false; rig.settle();
        QVERIFY2(often < 20, qPrintable(QString::number(often)));
    }
    void aQuickLookNeverWaitsForARouterThatDoesNotAnswer()
    {
        Rig rig; rig.put(policy());
        auto unknown = officeLink(); unknown.hardware.clear();
        rig.world.go({unknown});
        // Windows looks for a router that does not answer for three seconds.
        std::atomic<bool> letGo { false };
        std::atomic<int> looking { 0 };
        auto environment = rig.world.environment();
        environment.links = [&, links = environment.links](const QString& tunnel, bool patient) {
            const auto seen = links(tunnel, patient);
            if (patient) { ++looking; while (!letGo) QThread::msleep(1); }
            return seen;
        };
        QDir().mkpath(rig.state());
        rig.mode = std::make_unique<OfficeMode>(rig.policyFile(), rig.state(), environment);
        const auto done = qScopeGuard([&] { letGo = true; rig.mode.reset(); });
        rig.mode->load(); rig.mode->start();
        QString error; QVERIFY(rig.mode->choose(true, Method::Exception, {}, error));
        QTRY_COMPARE(looking.load(), 1);
        // The network goes on changing meanwhile: an address of IPv6, a route.
        for (int change = 0; change < 4; ++change) {
            const int before = rig.world.readings;
            rig.mode->lookAgain();
            QTRY_VERIFY_WITH_TIMEOUT(rig.world.readings > before, 1000);
            QTest::qWait(20);
        }
        rig.world.go({homeLink()});
        rig.mode->lookAgain();
        QTRY_COMPARE_WITH_TIMEOUT(rig.mode->m_present, QList<Link>{homeLink()}, 1000);
    }

    void networksAreToldApartWithoutNamingThem()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        rig.go({homeLink()}); rig.pass(6);
        QFile journal(rig.state() + "/office-journal.jsonl"); QVERIFY(journal.open(QIODevice::ReadOnly));
        const auto text = journal.readAll();
        QVERIFY(text.contains("\"network\":\""));
        for (const auto secret : {"192.168.1.", "00:00:5e:00:53", "10.20.0.1\"", "10.20.1.30"}) QVERIFY2(!text.contains(secret), secret);
#ifndef Q_OS_WIN
        for (const auto name : {"/office-journal.jsonl", "/office-state.json"})
            QCOMPARE(QFileInfo(rig.state() + name).permissions() & (QFile::ReadGroup | QFile::ReadOther | QFile::WriteGroup | QFile::WriteOther), QFile::Permissions());
#endif
        // The same computer in the next run: the same name for the same network.
        const auto name = rig.mode->networkName(homeLink());
        QVERIFY(name != rig.mode->networkName(officeLink()) && name.size() == 8);
        rig.begin(); QCOMPARE(rig.mode->networkName(homeLink()), name);
    }

    void theJournalDoesNotGrowForever()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.begin(); rig.mode->start(); rig.settle();
        const QString text(900, 'x');
        for (int entry = 0; entry < 3000; ++entry) rig.mode->firewallFailed(text); // 500 characters of it are kept
        const auto size = QFileInfo(rig.state() + "/office-journal.jsonl").size() + QFileInfo(rig.state() + "/office-journal.1.jsonl").size();
        QVERIFY2(size > 512 * 1024 && size < 1100 * 1024, qPrintable(QString::number(size)));
        QCOMPARE(rig.mode->journal(300, 1024 * 1024).size(), 300);
        const auto shown = rig.mode->journal().size(); // what fits into one message to the window
        QVERIFY2(shown > 80 && shown < 100, qPrintable(QString::number(shown)));
    }

    void aNameInTheWayDoesNotLetTheJournalGrowForEver()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.begin(); rig.mode->start(); rig.settle();
        const auto journal = rig.state() + "/office-journal.jsonl", before = rig.state() + "/office-journal.1.jsonl";
        QVERIFY(QDir().mkpath(before + "/something")); // on Windows: somebody who has the file open
        const QString text(900, 'x');
        qint64 largest = 0;
        for (int entry = 0; entry < 12000; ++entry) {
            rig.mode->firewallFailed(text);
            if (entry % 50 == 0) largest = qMax(largest, QFileInfo(journal).size());
        }
        QVERIFY2(largest > 2 * 512 * 1024 && largest <= 8 * 512 * 1024 + 50 * 600, qPrintable(QString::number(largest)));
        QVERIFY(QFileInfo(journal).size() <= 8 * 512 * 1024 + 600);
        // With the name free again it is as ever.
        QVERIFY(QDir(before).removeRecursively());
        rig.mode->firewallFailed(text);
        QVERIFY(QFileInfo(before).isFile() && QFileInfo(journal).size() < 1024);
    }

    void afterAwakeningTheServersAreAskedAgain()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        const int before = rig.world.checks;
        rig.pass(5); QCOMPARE(rig.world.checks, before); // the next planned round is minutes away
        rig.mode->m_expected = rig.world.now.running + 10000;
        rig.pass(3600);
        QVERIFY(rig.world.checks > before);
        QCOMPARE(rig.place(), QStringLiteral("office"));
    }

    void aPolicyThatTurnsTheModeOffSaysWhereTheSwitchHasToStand()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QSignalSpy wanted(rig.mode.get(), &OfficeMode::switchWanted), targets(rig.mode.get(), &OfficeMode::targetChanged);
        rig.put(policy("\"mode\":\"never\"", 2)); rig.pass(61);
        QVERIFY(!rig.mode->chosen());
        QCOMPARE(wanted.count(), 1); QCOMPARE(wanted.takeFirst().first().toBool(), false);
        rig.pass(61); QCOMPARE(wanted.count(), 0); // once for each file
        rig.put(policy("\"mode\":\"always\"", 3)); rig.pass(61);
        QCOMPARE(wanted.count(), 1); QCOMPARE(wanted.takeFirst().first().toBool(), true);
        // A default of "never" takes the block away from nobody who chose it.
        rig.put(policy("\"mode\":\"never\"", 4)); rig.pass(61);
        QCOMPARE(wanted.count(), 0);
    }

    // The settings say what a file will do before it is installed (OfficeWishes.h).
    // What they say is what the service does, for every mode and every file.
    void theSettingsKnowWhatAFileDoesToTheMode()
    {
        struct Before { const char* name; bool byFile, byPerson, switchOn, trial; };
        const Before befores[] = {{"never", false, false, false, false}, {"never, trial", false, false, false, true},
            {"always", false, false, true, false}, {"always, trial", false, false, true, true},
            {"outside", false, true, false, false}, {"outside over always", false, true, true, false},
            {"outside, waiting", true, false, false, false}, {"outside, waiting over always", true, false, true, false}};
        const char* files[] = {"", "\"observe\":true", "\"observe\":false", "\"mode\":\"never\"", "\"mode\":\"never\",\"observe\":true",
            "\"mode\":\"outside\"", "\"mode\":\"outside\",\"observe\":true", "\"mode\":\"outside\",\"locked\":true",
            "\"mode\":\"outside\",\"observe\":true,\"locked\":true", "\"mode\":\"always\"", "\"mode\":\"always\",\"observe\":true"};
        for (const auto& before : befores) for (const auto file : files) {
            const auto what = QStringLiteral("%1, then {%2}").arg(QLatin1String(before.name), QLatin1String(file)).toUtf8();
            Rig rig; rig.put(policy(before.byFile ? "\"mode\":\"outside\"" : "")); rig.world.go({homeLink()}); rig.begin();
            bool switchOn = before.switchOn;
            connect(rig.mode.get(), &OfficeMode::switchWanted, rig.mode.get(), [&switchOn](bool always) { switchOn = always; });
            rig.mode->start(); rig.settle();
            QString error;
            if (before.byPerson) QVERIFY2(rig.mode->choose(true, {}, {}, error), what.constData());
            if (before.trial) QVERIFY2(rig.mode->choose({}, {}, true, error), what.constData());
            // As the window reads the status (OfficeView::State).
            const auto mode = [&] { return rig.mode->chosen() ? QStringLiteral("outside") : switchOn ? QStringLiteral("always") : QStringLiteral("never"); };
            const ModeNow now{mode(), rig.mode->status().value("observe").toBool(), rig.mode->status().value("waiting").toBool()};
            QCOMPARE(now.waiting, before.byFile);
            const bool closing = rig.mode->chosen();

            const auto text = policy(file, 2);
            Policy next; QVERIFY2(Policy::parse(text, next, error), qPrintable(error));
            rig.put(text); rig.pass(61);
            QCOMPARE(rig.mode->status().value("policyVersion").toInt(), 2);
            const bool opened = closing && mode() == QLatin1String("never");

            const auto said = wishes(next, now);
            // Under a mode that waits nobody sees the older switch: then nothing is promised.
            if (!said.mode.isEmpty()) { QVERIFY2(said.mode == mode(), what.constData()); QVERIFY2(said.opens == opened, what.constData()); }
            else QVERIFY2(now.waiting && !rig.mode->chosen() && said.opens, what.constData());
            QVERIFY2(said.trial == rig.mode->status().value("observe").toBool(), what.constData());
            QVERIFY2(said.locked == rig.mode->status().value("locked").toBool(), what.constData());
            // A window that was not told the mode promises less and never says less than happens.
            const auto blind = wishes(next, ModeNow{});
            QVERIFY2(blind.mode.isEmpty() || blind.mode == mode(), what.constData());
            QVERIFY2(blind.opens || !opened, what.constData());
            const bool leaves = next.mode && *next.mode != QLatin1String("always") && (*next.mode != QLatin1String("outside") || next.observe.value_or(false));
            QVERIFY2(blind.opens == leaves, what.constData());
        }
    }

    // On a computer without an office the first file ends nothing: the mode
    // "outside" could not be chosen, and the older switch is not turned off.
    void theSettingsKnowThatTheFirstFileEndsNothing()
    {
        for (const bool always : {false, true}) for (const auto file : {"", "\"observe\":true", "\"mode\":\"never\"", "\"mode\":\"outside\"",
                 "\"mode\":\"outside\",\"observe\":true", "\"mode\":\"outside\",\"observe\":true,\"locked\":true", "\"mode\":\"always\""}) {
            Rig rig; rig.world.go({homeLink()}); rig.begin();
            bool switchOn = always;
            connect(rig.mode.get(), &OfficeMode::switchWanted, rig.mode.get(), [&switchOn](bool wanted) { switchOn = wanted; });
            rig.mode->start(); rig.settle();
            QVERIFY(rig.mode->status().isEmpty());
            QString error;
            QVERIFY(!rig.mode->choose(true, {}, {}, error));
            const auto text = policy(file);
            Policy next; QVERIFY2(Policy::parse(text, next, error), qPrintable(error));
            rig.put(text); rig.pass(61);
            QVERIFY(rig.mode->available());
            QVERIFY2(switchOn || !always, file);
            const auto said = wishes(next, ModeNow{QString(), false, false, true});
            QVERIFY2(!said.opens, file);
            QVERIFY2(said.mode.isEmpty() ? !rig.mode->chosen() && switchOn == always
                                         : said.mode == (rig.mode->chosen() ? QStringLiteral("outside") : QStringLiteral("always")), file);
            QVERIFY2(said.trial == rig.mode->status().value("observe").toBool(), file);
        }
    }

    // An installer stops the service, puts the new file in place and starts it.
    void aFileReplacedWhileTheServiceWasStoppedIsCarriedOutAtTheStart()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->active());
        rig.put(policy("\"mode\":\"never\"", 2)); rig.begin();
        QVERIFY(!rig.mode->chosen());
        {
            QSignalSpy wanted(rig.mode.get(), &OfficeMode::switchWanted);
            rig.mode->start(); rig.settle();
            QCOMPARE(wanted.count(), 1); QCOMPARE(wanted.first().first().toBool(), false);
        }
        rig.put(policy("\"mode\":\"always\"", 3)); rig.begin();
        {
            QSignalSpy wanted(rig.mode.get(), &OfficeMode::switchWanted);
            rig.mode->start(); rig.settle();
            QCOMPARE(wanted.count(), 1); QCOMPARE(wanted.first().first().toBool(), true);
            rig.mode->switchSettled(); // the block is there
        }
        rig.begin();
        QSignalSpy wanted(rig.mode.get(), &OfficeMode::switchWanted);
        rig.mode->start(); rig.settle();
        QCOMPARE(wanted.count(), 0); // once for each file, not once for each start
    }

    void methodWatchDoesNotCloseAnOpenOfficeWhenTheServiceStartsAgain()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\",\"method\":\"watch\"")); rig.world.go({officeLink()});
        rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->active() && !rig.mode->target().block);
        rig.begin();
        QVERIFY(!rig.mode->target().block); // before anything was read
        bool closed = false;
        connect(rig.mode.get(), &OfficeMode::targetChanged, rig.mode.get(), [&] { closed |= rig.mode->target().block; });
        rig.mode->start(); rig.settle();
        QCOMPARE(rig.place(), QStringLiteral("office"));
        QVERIFY(!closed);
        // Started again somewhere else it closes with the first look.
        rig.world.go({homeLink()}); rig.begin(); rig.mode->start(); rig.settle();
        QVERIFY(rig.mode->target().block);
        rig.begin();
        QVERIFY(rig.mode->target().block); // and stays closed from the start
    }

    // The installer puts the block back before the new service runs.
    void theInstallerFindsTheExceptionsAndChangesNothing()
    {
        Rig rig; rig.put(policy()); rig.world.go({officeLink()}); rig.begin(); rig.mode->start();
        QString error; QVERIFY(rig.mode->choose(true, {}, {}, error)); rig.settle();
        const auto contents = [&] {
            QByteArray all;
            for (const auto& name : QDir(rig.state()).entryList(QDir::Files, QDir::Name)) {
                QFile file(rig.state() + '/' + name); if (file.open(QIODevice::ReadOnly)) all += name.toUtf8() + file.readAll();
            }
            return all;
        };
        rig.mode.reset();
        const auto before = contents();
        const auto access = OfficeMode::savedAccess(rig.state(), rig.world.environment());
        QCOMPARE(access.links.size(), 1); QCOMPARE(access.links.first().networks, QStringList{QStringLiteral("10.20.0.0/16")});
        QCOMPARE(access.checks.size(), 1);
        QCOMPARE(contents(), before);
        // Nothing to let through: another method, another mode, no state at all.
        rig.begin(); rig.mode->start(); QVERIFY(rig.mode->choose({}, Method::Watch, {}, error)); rig.settle(); rig.mode.reset();
        QVERIFY(OfficeMode::savedAccess(rig.state(), rig.world.environment()) == Access{});
        rig.begin(); rig.mode->start(); QVERIFY(rig.mode->choose(false, Method::Exception, {}, error)); rig.settle(); rig.mode.reset();
        QVERIFY(OfficeMode::savedAccess(rig.state(), rig.world.environment()) == Access{});
        QVERIFY(OfficeMode::savedAccess(rig.directory.filePath(QStringLiteral("nowhere")), rig.world.environment()) == Access{});
    }

    void aStateThatCannotBeWrittenIsNotAChoice()
    {
        Rig rig; rig.put(policy()); rig.begin(); rig.mode->start();
        QVERIFY(QDir(rig.state()).removeRecursively());
        QString error;
        QVERIFY(!rig.mode->choose(true, Method::Watch, {}, error));
        QCOMPARE(error, QStringLiteral("The office settings could not be saved"));
        QVERIFY(!rig.mode->chosen() && !rig.mode->active());
        QCOMPARE(rig.mode->status().value("method").toString(), QStringLiteral("exception"));
    }
};

QTEST_GUILESS_MAIN(OfficeModeTest)
#include "OfficeModeTest.moc"
