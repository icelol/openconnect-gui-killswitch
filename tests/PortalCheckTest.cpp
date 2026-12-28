// SPDX-License-Identifier: GPL-2.0-or-later
// The question "does this network want a login first?": what an answer means,
// when it is asked, and the way over the wire with a server on the loopback
// interface. The pages of the systems themselves are never asked.
#include "PortalCheck.h"

#include <QElapsedTimer>
#include <QTcpServer>
#include <QTcpSocket>
#include <QtConcurrent>
#include <QtTest>
#ifndef Q_OS_WIN
#include <net/if.h>
#endif

using namespace Portal;
Q_DECLARE_METATYPE(Portal::Page)

namespace {

const QByteArray appleBody = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n";
const QByteArray windowsBody = "Microsoft Connect Test";

QByteArray page(const QByteArray& body, const QByteArray& headers = "Content-Type: text/html\r\n", const QByteArray& status = "HTTP/1.0 200 OK")
{
    return status + "\r\n" + headers + "\r\n" + body;
}

Office::Link loopback()
{
    Office::Link link;
    link.name = QStringLiteral("lo0"); link.id = 1; link.addresses << QStringLiteral("127.0.0.1/8");
#ifndef Q_OS_WIN
    link.index = ::if_nametoindex("lo0");
#else
    link.index = 1;
#endif
    return link;
}

// Takes one connection after another and answers each with the same bytes.
struct Server {
    QTcpServer server;
    QByteArray asked, answer;
    bool closes = true;
    int taken = 0;
    Server(const QByteArray& says, bool ends = true) : answer(says), closes(ends)
    {
        server.listen(QHostAddress(QHostAddress::LocalHost));
        QObject::connect(&server, &QTcpServer::newConnection, &server, [this] {
            auto socket = server.nextPendingConnection();
            ++taken;
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [this, socket] {
                asked += socket->readAll();
                if (!asked.endsWith("\r\n\r\n")) return;
                socket->write(answer);
                if (closes) socket->disconnectFromHost();
            });
        });
    }
    // The server lives in this thread, the question blocks another one.
    Reply askedOver(const Office::Link& link, const std::atomic<bool>* cancelled = nullptr, const Page& page = applePage())
    {
        auto reply = QtConcurrent::run([=, port = server.serverPort()] { return ask(link, {QStringLiteral("127.0.0.1")}, page, cancelled, port); });
        while (!reply.isFinished()) QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        return reply.result();
    }
};

} // namespace

class PortalCheckTest : public QObject {
    Q_OBJECT
private slots:
    void theQuestionSaysNothingAboutThisComputer()
    {
        QCOMPARE(question(applePage()), QByteArray("GET /hotspot-detect.html HTTP/1.0\r\nHost: captive.apple.com\r\nConnection: close\r\n\r\n"));
        QCOMPARE(question(windowsPage()), QByteArray("GET /connecttest.txt HTTP/1.0\r\nHost: www.msftconnecttest.com\r\nConnection: close\r\n\r\n"));
        QCOMPARE(address(applePage()), QString("http://captive.apple.com/hotspot-detect.html"));
        QCOMPARE(address(windowsPage()), QString("http://www.msftconnecttest.com/connecttest.txt"));
    }

    void whatAnAnswerMeans_data()
    {
        QTest::addColumn<Page>("asked");
        QTest::addColumn<QByteArray>("received");
        QTest::addColumn<int>("answer");
        QTest::addColumn<QString>("host");
        const auto row = [](const char* name, const QByteArray& received, Answer answer, const char* host = "", const Page& asked = applePage()) {
            QTest::newRow(name) << asked << received << int(answer) << QString::fromLatin1(host);
        };
        row("the page of Apple", page(appleBody, "Content-Length: 69\r\n"), Answer::Internet);
        row("the page of Microsoft", page(windowsBody, "Content-Length: 22\r\n"), Answer::Internet, "", windowsPage());
        row("the page without its length", page(appleBody), Answer::Internet);
        row("the page in pieces", page("45\r\n" + appleBody + "\r\n0\r\n\r\n", "Transfer-Encoding: chunked\r\n", "HTTP/1.1 200 OK"), Answer::Internet);
        row("the page, lines ended the short way", "HTTP/1.1 200 OK\nServer: x\n\n" + appleBody, Answer::Internet);
        row("the page of the other system", page(windowsBody), Answer::Login);
        row("a login page", page("<html><title>Welcome</title><form action=login></form></html>"), Answer::Login);
        row("a long page that begins with the word", page(appleBody + QByteArray(400, ' ') + "<form>"), Answer::Login);
        row("a page that sends on by itself", page("<html><meta http-equiv=refresh content='0;url=http://192.0.2.1/'></html>"), Answer::Login);
        row("a redirect", page({}, "Location: http://login.example.net/?mac=02:00:00:00:00:01\r\n", "HTTP/1.1 302 Found"), Answer::Login, "login.example.net");
        row("a redirect to an address", page({}, "location:https://192.0.2.1:8443/a\r\n", "HTTP/1.1 307 Temporary Redirect"), Answer::Login, "192.0.2.1");
        row("a redirect on the same host", page({}, "Location: /login\r\n", "HTTP/1.0 303 See Other"), Answer::Login);
        row("a redirect that is none", page({}, "Location: http://a b\r\nX: y\r\n", "HTTP/1.0 302 Found"), Answer::Login);
        row("a redirect without a place", page({}, {}, "HTTP/1.0 304 Not Modified"), Answer::Silent);
        row("the code that is made for it", page("sign in", {}, "HTTP/1.1 511 Network Authentication Required"), Answer::Login);
        row("an error of the server", page("<html>Service unavailable</html>", {}, "HTTP/1.1 503 Service Unavailable"), Answer::Silent);
        row("a page that is not there", page("<html>Not found</html>", {}, "HTTP/1.1 404 Not Found"), Answer::Silent);
        row("no contents", page({}), Answer::Silent);
        row("no contents by its own word", page({}, "Content-Length: 0\r\n"), Answer::Silent);
        row("cut off", page("<HTML><HEAD><TI", "Content-Length: 69\r\n"), Answer::Silent);
        row("headers without an end", "HTTP/1.1 302 Found\r\nLocation: http://login.exam", Answer::Silent);
        row("not HTTP", "SSH-2.0-dropbear\r\n\r\n", Answer::Silent);
        row("nothing", {}, Answer::Silent);
        row("headers without end", "HTTP/1.1 200 OK\r\nX: " + QByteArray(mostBytes, 'x'), Answer::Silent);
    }
    void whatAnAnswerMeans()
    {
        QFETCH(Page, asked); QFETCH(QByteArray, received); QFETCH(int, answer); QFETCH(QString, host);
        const auto reply = judge(received, true, asked);
        QVERIFY(reply);
        QCOMPARE(int(reply->answer), answer);
        QCOMPARE(reply->host, host);
        // Byte by byte: nothing is judged too early, and never another way.
        for (qsizetype size = 0; size <= received.size(); ++size) {
            const auto part = judge(received.left(size), false, asked);
            if (!part) continue;
            QCOMPARE(int(part->answer), answer);
            QCOMPARE(part->host, host);
        }
    }

    void nobodyWaitsForTheRestOfALongPage()
    {
        const auto longPage = page("<html>" + QByteArray(100000, 'x'));
        QVERIFY(judge(longPage.left(600), false, applePage()));
        QCOMPARE(int(judge(longPage.left(600), false, applePage())->answer), int(Answer::Login));
        QVERIFY(!judge(page("<html>"), false, applePage()));
        QVERIFY(!judge(page(appleBody.left(40), "Content-Length: 69\r\n"), false, applePage()));
    }

    void onlyWhatTheConnectionCanReachIsAsked()
    {
        auto link = loopback();
        const QStringList found{"2001:db8::1", "192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.3"};
        link.addresses = QStringList{"192.0.2.77/24"};
        QCOMPARE(reachable(link, found), (QStringList{"192.0.2.1", "192.0.2.2"}));
        link.addresses << "2001:db8::77/64";
        QCOMPARE(reachable(link, {"2001:db8::1", "192.0.2.1"}), (QStringList{"192.0.2.1", "2001:db8::1"}));
        link.addresses = QStringList{"2001:db8::77/64"};
        QCOMPARE(reachable(link, found), (QStringList{"2001:db8::1"}));
        link.addresses.clear();
        QCOMPARE(reachable(link, found), QStringList());
    }

    void overTheWire()
    {
        Server genuine(page(appleBody, "Content-Length: 69\r\n"));
        QCOMPARE(int(genuine.askedOver(loopback()).answer), int(Answer::Internet));
        QCOMPARE(genuine.asked, question(applePage()));
        QCOMPARE(genuine.taken, 1);
        Server login(page({}, "Location: http://login.example.net/\r\n", "HTTP/1.1 302 Found"));
        const auto reply = login.askedOver(loopback());
        QCOMPARE(int(reply.answer), int(Answer::Login));
        QCOMPARE(reply.host, QString("login.example.net"));
        QCOMPARE(login.taken, 1); // the redirect is not followed
        // Neither closes the connection: what was said is enough.
        Server open(page(appleBody, "Content-Length: 69\r\n"), false);
        QElapsedTimer clock; clock.start();
        QCOMPARE(int(open.askedOver(loopback()).answer), int(Answer::Internet));
        QVERIFY(clock.elapsed() < 2000);
    }

    void aFloodIsReadNoFurther()
    {
        Server flood("HTTP/1.1 200 OK\r\nX: " + QByteArray(4 * 1024 * 1024, 'x'), false);
        QElapsedTimer clock; clock.start();
        QCOMPARE(int(flood.askedOver(loopback()).answer), int(Answer::Silent));
        QVERIFY(clock.elapsed() < 3000);
    }

    void whoeverSaysNothingIsLeftInTime()
    {
        Server silent({}, false);
        QElapsedTimer clock; clock.start();
        QCOMPARE(int(silent.askedOver(loopback()).answer), int(Answer::Silent));
        QVERIFY2(clock.elapsed() >= 4500 && clock.elapsed() < 9000, qPrintable(QString::number(clock.elapsed())));
        // Something else has to be done with the firewall: at once.
        std::atomic<bool> cancelled{false};
        QTimer::singleShot(200, this, [&] { cancelled = true; });
        clock.restart();
        QCOMPARE(int(silent.askedOver(loopback(), &cancelled).answer), int(Answer::Silent));
        QVERIFY2(clock.elapsed() < 2000, qPrintable(QString::number(clock.elapsed())));
    }

    void nobodyIsThere()
    {
        QTcpServer closed;
        QVERIFY(closed.listen(QHostAddress(QHostAddress::LocalHost)));
        const auto port = closed.serverPort();
        closed.close();
        QElapsedTimer clock; clock.start();
        QCOMPARE(int(ask(loopback(), {"127.0.0.1"}, applePage(), nullptr, port).answer), int(Answer::Silent));
#ifdef Q_OS_WIN
        // It asks a closed port three times over before it says so: two seconds.
        QVERIFY2(clock.elapsed() < 3500, qPrintable(QString::number(clock.elapsed())));
#else
        QVERIFY2(clock.elapsed() < 1500, qPrintable(QString::number(clock.elapsed())));
#endif
        QCOMPARE(int(ask(loopback(), {}, applePage(), nullptr, port).answer), int(Answer::Silent));
    }

    void onlyOverTheConnectionThatWasAskedAbout()
    {
        Server genuine(page(appleBody, "Content-Length: 69\r\n"));
        auto elsewhere = loopback();
        elsewhere.addresses = QStringList{"192.0.2.77/24"}; // it has left that network
        QCOMPARE(int(genuine.askedOver(elsewhere).answer), int(Answer::Silent));
#ifndef Q_OS_WIN
        auto none = loopback();
        none.index = 0; // the system would choose one
        QCOMPARE(int(genuine.askedOver(none).answer), int(Answer::Silent));
#endif
        QCOMPARE(genuine.taken, 0);
    }

    // ---- when ----

    void closedItIsAskedForThreeMinutes()
    {
        Rounds rounds;
        QCOMPARE(rounds.next(), -1);
        rounds.follow({7, Rounds::Door::Closed}, 1000);
        QCOMPARE(rounds.next(), 1000); // at once
        qint64 now = 1000; int asked = 0;
        for (; rounds.next() >= 0; ++asked) {
            now = rounds.next();
            const auto number = rounds.ask(now);
            QCOMPARE(rounds.next(), -1); // one at a time
            rounds.answered(number, Answer::Silent);
        }
        QCOMPARE(asked, 10);
        QCOMPARE(now, 1000 + 180 * 1000);
        QCOMPARE(int(rounds.state()), int(Rounds::State::Unknown));
        // Nothing new: nothing happens. Another network: from the beginning.
        QVERIFY(!rounds.follow({7, Rounds::Door::Closed}, 500000));
        QCOMPARE(rounds.next(), -1);
        QVERIFY(rounds.follow({8, Rounds::Door::Closed}, 500000));
        QCOMPARE(rounds.next(), 500000);
    }

    void fromTheLoginPageToTheVpn()
    {
        Rounds rounds;
        rounds.follow({7, Rounds::Door::Closed}, 0);
        rounds.answered(rounds.ask(0), Answer::Login);
        QCOMPARE(stateName(rounds.state()), QString("login"));
        QCOMPARE(rounds.next(), 20000);
        // An attempt to connect, and nobody answers: it is still the same network.
        rounds.follow({7, Rounds::Door::None}, 5000);
        QCOMPARE(rounds.next(), -1);
        rounds.follow({7, Rounds::Door::Closed}, 9000);
        QCOMPARE(rounds.next(), 20000);
        rounds.answered(rounds.ask(20000), Answer::Silent);
        QCOMPARE(stateName(rounds.state()), QString("login"));
        // Opened: every five seconds until the internet is there.
        rounds.follow({7, Rounds::Door::Opened}, 30000);
        QCOMPARE(rounds.next(), 30000);
        rounds.answered(rounds.ask(30000), Answer::Login);
        QCOMPARE(rounds.next(), 35000);
        QCOMPARE(stateName(rounds.state()), QString("login"));
        rounds.answered(rounds.ask(35000), Answer::Internet);
        QCOMPARE(stateName(rounds.state()), QString("done"));
        QCOMPARE(rounds.next(), -1);
        // A VPN on its way does not take the word back; closed again, it is over.
        rounds.follow({7, Rounds::Door::None}, 40000);
        QCOMPARE(stateName(rounds.state()), QString("done"));
        rounds.follow({7, Rounds::Door::Closed}, 50000);
        QCOMPARE(stateName(rounds.state()), QString());
        QCOMPARE(rounds.next(), 50000);
        // Connected: nothing is known any more.
        rounds.answered(rounds.ask(50000), Answer::Login);
        rounds.follow({0, Rounds::Door::None}, 60000);
        QCOMPARE(stateName(rounds.state()), QString());
    }

    void aQuestionThatGivesWayIsAskedAgainAtOnce()
    {
        Rounds rounds;
        QVERIFY(!rounds.again(0));
        rounds.follow({7, Rounds::Door::Closed}, 0);
        const auto first = rounds.ask(0);
        QVERIFY(rounds.again(700));
        QVERIFY(!rounds.again(700)); // it is on its way no more
        QCOMPARE(rounds.next(), 700);
        // What comes of the first one is void, and it does not count.
        const auto second = rounds.ask(700);
        rounds.answered(first, Answer::Login);
        QCOMPARE(stateName(rounds.state()), QString());
        QCOMPARE(rounds.next(), -1);
        rounds.answered(second, Answer::Silent);
        for (int question = 1; question < Rounds::closedRounds; ++question) {
            QVERIFY(rounds.next() >= 0);
            rounds.answered(rounds.ask(rounds.next()), Answer::Silent);
        }
        QCOMPARE(rounds.next(), -1);
    }

    void onlyALoginThatWasWantedIsDone()
    {
        Rounds rounds;
        rounds.follow({7, Rounds::Door::Opened}, 0);
        rounds.answered(rounds.ask(0), Answer::Internet);
        QCOMPARE(stateName(rounds.state()), QString());
        QCOMPARE(rounds.next(), -1);
        // Signed in on another device while it was closed: nobody has to be told.
        rounds.follow({8, Rounds::Door::Closed}, 1000);
        rounds.answered(rounds.ask(1000), Answer::Login);
        rounds.answered(rounds.ask(21000), Answer::Internet);
        QCOMPARE(stateName(rounds.state()), QString());
    }

    void anAnswerOfTheNetworkBeforeCountsForNothing()
    {
        Rounds rounds;
        rounds.follow({7, Rounds::Door::Closed}, 0);
        const auto old = rounds.ask(0);
        rounds.follow({8, Rounds::Door::Closed}, 100);
        rounds.answered(old, Answer::Login);
        QCOMPARE(stateName(rounds.state()), QString());
        const auto cut = rounds.ask(100);
        // Cut off by an attempt to connect: asked again right after it, and it costs nothing.
        rounds.follow({8, Rounds::Door::None}, 200);
        rounds.answered(cut, Answer::Login);
        QCOMPARE(stateName(rounds.state()), QString());
        rounds.follow({8, Rounds::Door::Closed}, 300);
        int asked = 0;
        QCOMPARE(rounds.next(), 200);
        for (; rounds.next() >= 0; ++asked) rounds.answered(rounds.ask(rounds.next()), Answer::Silent);
        QCOMPARE(asked, 10);
    }

    void anOpeningIsNotWatchedForEver()
    {
        Rounds rounds;
        rounds.follow({7, Rounds::Door::Opened}, 0);
        int asked = 0; qint64 now = 0;
        for (; rounds.next() >= 0; ++asked) { now = rounds.next(); rounds.answered(rounds.ask(now), Answer::Login); }
        QCOMPARE(asked, 180);
        QVERIFY(now < 15 * 60 * 1000 && now > 14 * 60 * 1000);
        QCOMPARE(stateName(rounds.state()), QString("login"));
    }
};

QTEST_GUILESS_MAIN(PortalCheckTest)
#include "PortalCheckTest.moc"
