// SPDX-License-Identifier: GPL-2.0-or-later
#include "WindowsDnsBootstrap.h"
#include <QHostAddress>
#include <QNetworkDatagram>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QtEndian>
#include <QtTest>
#include <chrono>
#include <functional>
#include <future>
#include <utility>

namespace {
void word(QByteArray& bytes, quint16 value)
{
    char data[2];
    qToBigEndian(value, reinterpret_cast<uchar*>(data));
    bytes.append(data, 2);
}
QByteArray name(const QByteArray& value)
{
    QByteArray bytes;
    for (const auto& label : value.split('.')) {
        bytes += char(label.size());
        bytes += label;
    }
    return bytes + '\0';
}
QByteArray packet(quint16 type = 1, quint16 flags = 0x8180, quint16 answers = 1)
{
    QByteArray bytes;
    for (auto value : { quint16(0x1234), flags, quint16(1), answers, quint16(0), quint16(0) })
        word(bytes, value);
    bytes += name("vpn.example.net");
    word(bytes, type);
    word(bytes, 1);
    return bytes;
}
void record(QByteArray& bytes, const QByteArray& owner, quint16 type, const QByteArray& data)
{
    bytes += owner;
    word(bytes, type);
    word(bytes, 1);
    bytes += QByteArray(4, '\0');
    word(bytes, quint16(data.size()));
    bytes += data;
}
// A DNS server on the loopback interface. `reply` turns a question of this
// type into the answer; an empty one keeps the server silent.
struct FakeDns {
    QUdpSocket socket;
    std::function<QByteArray(QByteArray, quint16)> reply;
    QList<QByteArray> before; // sent ahead of the answer
    int asked = 0;
    bool listen(const QHostAddress& address, quint16 port, std::function<QByteArray(QByteArray, quint16)> answer)
    {
        reply = std::move(answer);
        QObject::connect(&socket, &QUdpSocket::readyRead, &socket, [this] {
            while (socket.hasPendingDatagrams()) {
                const auto request = socket.receiveDatagram();
                const auto data = request.data();
                if (data.size() < 16)
                    continue;
                ++asked;
                const auto type = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(data.constData() + data.size() - 4));
                const auto answer = reply(data, type);
                for (const auto& other : std::exchange(before, {}))
                    socket.writeDatagram(other, request.senderAddress(), request.senderPort());
                if (!answer.isEmpty())
                    socket.writeDatagram(answer, request.senderAddress(), request.senderPort());
            }
        });
        return socket.bind(address, port);
    }
};
QByteArray answered(QByteArray question, quint16 flags, const QByteArray& address = {})
{
    qToBigEndian(flags, reinterpret_cast<uchar*>(question.data() + 2));
    if (address.isEmpty())
        return question;
    question[7] = 1;
    record(question, QByteArray::fromHex("c00c"), address.size() == 4 ? 1 : 28, address);
    return question;
}
struct Found {
    QStringList addresses;
    QString error;
    qint64 ms = 0;
};
// The lookup blocks its thread; the fake servers live in this one.
Found lookUp(const QStringList& servers, quint16 port, int timeoutMs)
{
    auto task = std::async(std::launch::async, [&] {
        Found found;
        QElapsedTimer timer;
        timer.start();
        found.addresses = WindowsDnsBootstrap::lookupWithDeadline("vpn.example.net", servers, found.error, port, timeoutMs);
        found.ms = timer.elapsed();
        return found;
    });
    while (task.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready)
        QTest::qWait(1);
    return task.get();
}
QStringList parse(const QByteArray& bytes, quint16 type = 1)
{
    bool truncated = false;
    return WindowsDnsBootstrap::response(bytes, 0x1234, "VPN.Example.Net", type, truncated);
}
}

class WindowsDnsBootstrapTest : public QObject {
    Q_OBJECT
private slots:
    void compressedIpv4()
    {
        auto bytes = packet();
        record(bytes, QByteArray::fromHex("c00c"), 1, QByteArray::fromHex("c0000201"));
        QCOMPARE(parse(bytes), QStringList{ "192.0.2.1" });
    }
    void ipv6()
    {
        auto bytes = packet(28);
        record(bytes, QByteArray::fromHex("c00c"), 28, QByteArray::fromHex("20010db8000000000000000000000001"));
        QCOMPARE(parse(bytes, 28), QStringList{ "2001:db8::1" });
        QVERIFY(parse(bytes).isEmpty());
    }
    void texts()
    {
        auto bytes = packet(16, 0x8180, 4);
        record(bytes, QByteArray::fromHex("c00c"), 16, QByteArray("\x05" "first" "\x06" " floor", 13));
        record(bytes, QByteArray::fromHex("c00c"), 16, QByteArray(1, '\0'));
        record(bytes, QByteArray::fromHex("c00c"), 16, "\x03\xc3\xa9!");
        record(bytes, name("other.example.net"), 16, "\x04" "some");
        QCOMPARE(parse(bytes, 16), (QStringList{ "first floor", "", QString::fromUtf8("\xc3\xa9!") }));
        QVERIFY(parse(bytes).isEmpty());
        for (qsizetype i = 0; i < bytes.size(); ++i)
            QVERIFY(parse(bytes.left(i), 16).isEmpty());
        // A piece that would reach beyond its record.
        auto wrong = packet(16);
        record(wrong, QByteArray::fromHex("c00c"), 16, "\x06" "first");
        QVERIFY(parse(wrong + QByteArray(8, 'x'), 16).isEmpty());
    }
    void questions()
    {
        QCOMPARE(WindowsDnsBootstrap::question("VPN.Example.Net", 1, 0x1234).toHex(), packet(1, 0x0100, 0).toHex());
        QCOMPARE(WindowsDnsBootstrap::question("_office.example.net", 16, 7).mid(12), name("_office.example.net") + QByteArray::fromHex("00100001"));
        for (const auto& wrong : { QString(), QString("a..example.net"), QString(64, 'x') + ".example.net", QString("x.").repeated(130) + "net" })
            QVERIFY2(WindowsDnsBootstrap::question(wrong, 1, 7).isEmpty(), qPrintable(wrong));
    }
    void bindsIdQuestionAndClass()
    {
        auto bytes = packet();
        record(bytes, QByteArray::fromHex("c00c"), 1, QByteArray::fromHex("c0000201"));
        auto wrongId = bytes;
        wrongId[0] = 0;
        QVERIFY(parse(wrongId).isEmpty());
        auto wrongName = bytes;
        wrongName[13] = 'x';
        QVERIFY(parse(wrongName).isEmpty());
        auto wrongClass = bytes;
        wrongClass[12 + name("vpn.example.net").size() + 3] = 3;
        QVERIFY(parse(wrongClass).isEmpty());
        auto notResponse = bytes;
        notResponse[2] = 1;
        QVERIFY(parse(notResponse).isEmpty());
        auto serverError = bytes;
        serverError[3] = char(0x82);
        QVERIFY(parse(serverError).isEmpty());
    }
    void followsCnameButRejectsUnrelatedAnswer()
    {
        auto bytes = packet(1, 0x8180, 3);
        record(bytes, name("irrelevant.example.net"), 1, QByteArray::fromHex("c6336409"));
        record(bytes, QByteArray::fromHex("c00c"), 5, name("edge.example.net"));
        record(bytes, name("edge.example.net"), 1, QByteArray::fromHex("c0000202"));
        QCOMPARE(parse(bytes), QStringList{ "192.0.2.2" });
    }
    void rejectsCompressionLoopAndTruncation()
    {
        auto bytes = packet();
        const auto at = bytes.size();
        QByteArray loop;
        word(loop, quint16(0xc000 | at));
        record(bytes, loop, 1, QByteArray::fromHex("c0000201"));
        QVERIFY(parse(bytes).isEmpty());
        auto valid = packet();
        record(valid, QByteArray::fromHex("c00c"), 1, QByteArray::fromHex("c0000201"));
        for (int i = 0; i < valid.size(); ++i)
            QVERIFY(parse(valid.left(i)).isEmpty());
        QVERIFY(parse(QByteArray(8193, '\0')).isEmpty());
    }
    void refusesLoopbackMulticastAndBadCnameLength()
    {
        for (const auto& address : { "7f000001", "e0000001" }) {
            auto bytes = packet();
            record(bytes, QByteArray::fromHex("c00c"), 1, QByteArray::fromHex(address));
            QVERIFY(parse(bytes).isEmpty());
        }
        auto bytes = packet(1, 0x8180, 2);
        record(bytes, QByteArray::fromHex("c00c"), 5, name("edge.example.net") + 'x');
        record(bytes, name("edge.example.net"), 1, QByteArray::fromHex("c0000202"));
        QVERIFY(parse(bytes).isEmpty());
    }
    void validatesBeforeRequestingTcpFallback()
    {
        bool truncated = false;
        const auto bytes = packet(1, 0x8380, 0);
        QVERIFY(WindowsDnsBootstrap::response(bytes, 0x1234, "vpn.example.net", 1, truncated).isEmpty());
        QVERIFY(truncated);
        truncated = true;
        WindowsDnsBootstrap::response(bytes, 0x9999, "vpn.example.net", 1, truncated);
        QVERIFY(!truncated);
    }
    void repeatedTruncationCannotExtendLookupBudget()
    {
        // Loopback only, ephemeral port, no system resolver/firewall changes.
        // A configured resolver can replay valid TC packets and hold TCP open.
        // All waits and queued datagrams must share one total lookup deadline.
        QTcpServer tcpServer;
        QVERIFY(tcpServer.listen(QHostAddress::LocalHost, 0));
        QUdpSocket dns;
        const auto port = tcpServer.serverPort();
        QVERIFY(dns.bind(QHostAddress::LocalHost, port));
        int fallbackConnections = 0;
        connect(&tcpServer, &QTcpServer::newConnection, this, [&] {
            while (auto socket = tcpServer.nextPendingConnection()) {
                socket->setParent(&tcpServer); // Deliberately never respond.
                ++fallbackConnections;
            }
        });
        connect(&dns, &QUdpSocket::readyRead, this, [&] {
            while (dns.hasPendingDatagrams()) {
                const auto request = dns.receiveDatagram();
                auto response = request.data();
                if (response.size() < 12)
                    continue;
                response[2] = char(0x83); // Valid response, recursive, TC set.
                response[3] = char(0x80);
                for (int replay = 0; replay < 16; ++replay)
                    dns.writeDatagram(response, request.senderAddress(), request.senderPort());
            }
        });
        QElapsedTimer elapsed;
        elapsed.start();
        auto lookup = std::async(std::launch::async, [&] {
            QString error;
            const auto addresses = WindowsDnsBootstrap::lookupWithDeadline(
                "vpn.example.net", { "127.0.0.1" }, error, port, 200);
            return qMakePair(addresses, error);
        });
        QTRY_VERIFY_WITH_TIMEOUT(lookup.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready, 1200);
        const auto result = lookup.get();
        QVERIFY(result.first.isEmpty());
        QVERIFY(!result.second.isEmpty());
        QVERIFY(elapsed.elapsed() < 1000);
        QVERIFY(fallbackConnections > 0);
        QVERIFY(fallbackConnections <= 2); // At most one fallback per A/AAAA.
    }
    // A VPN server without an IPv6 address: "no such record" was taken for a
    // lost reply, and every "on" of the block waited out all 2.5 seconds.
    void aServerWithoutIpv6AddressIsNotWaitedFor()
    {
        FakeDns dns;
        QVERIFY(dns.listen(QHostAddress::LocalHost, 0, [](const QByteArray& question, quint16 type) {
            return type == 1 ? answered(question, 0x8180, QByteArray::fromHex("c0000201")) : answered(question, 0x8180);
        }));
        const auto found = lookUp({ "127.0.0.1" }, dns.socket.localPort(), 2500);
        QCOMPARE(found.addresses, QStringList{ "192.0.2.1" });
        QVERIFY(found.error.isEmpty());
        QVERIFY2(found.ms < 700, qPrintable(QString::number(found.ms)));
    }
    void silentServersDelayAnAddressOnlyForAMoment()
    {
        // The one that knows the name answers one question and loses the
        // other; the second server never says a word.
        FakeDns knows, silent;
        QVERIFY(knows.listen(QHostAddress::LocalHost, 0, [](const QByteArray& question, quint16 type) {
            return type == 1 ? answered(question, 0x8180, QByteArray::fromHex("c0000201")) : QByteArray();
        }));
        const auto port = knows.socket.localPort();
        if (!silent.listen(QHostAddress::LocalHostIPv6, port, [](const QByteArray&, quint16) { return QByteArray(); }))
            return QTest::qSkip("No IPv6 loopback here", __FILE__, __LINE__);
        const auto found = lookUp({ "::1", "127.0.0.1" }, port, 2500);
        QCOMPARE(found.addresses, QStringList{ "192.0.2.1" });
        QCOMPARE(silent.asked, 2); // both questions, at the same time as the other one
        QVERIFY2(found.ms >= 200 && found.ms < 1200, qPrintable(QString::number(found.ms)));
    }
    void aLateServerStillAddsTheOtherFamily()
    {
        // "No" to both questions from one server does not end the lookup while
        // another one, which knows the name, has not said all it knows.
        FakeDns knowsNothing, knows;
        QVERIFY(knows.listen(QHostAddress::LocalHost, 0, [](const QByteArray& question, quint16 type) {
            QTest::qWait(60);
            return answered(question, 0x8180, QByteArray::fromHex(type == 1 ? "c0000201" : "20010db8000000000000000000000001"));
        }));
        const auto port = knows.socket.localPort();
        if (!knowsNothing.listen(QHostAddress::LocalHostIPv6, port, [](const QByteArray& question, quint16) { return answered(question, 0x8183); }))
            return QTest::qSkip("No IPv6 loopback here", __FILE__, __LINE__);
        const auto found = lookUp({ "::1", "127.0.0.1" }, port, 2500);
        QCOMPARE(found.addresses, QStringList({ "192.0.2.1", "2001:db8::1" }));
    }
    void aNameNobodyKnowsEndsTheLookupAtOnce()
    {
        FakeDns dns;
        QVERIFY(dns.listen(QHostAddress::LocalHost, 0, [](const QByteArray& question, quint16) { return answered(question, 0x8183); }));
        const auto found = lookUp({ "127.0.0.1" }, dns.socket.localPort(), 2500);
        QVERIFY(found.addresses.isEmpty());
        QVERIFY(!found.error.isEmpty());
        QVERIFY2(found.ms < 700, qPrintable(QString::number(found.ms)));
    }
    void anErrorOfTheServerOrAForeignReplySettlesNothing()
    {
        // SERVFAIL, a reply to another question and one with another number are
        // no word about this name: the real answer that follows still counts.
        FakeDns dns;
        QVERIFY(dns.listen(QHostAddress::LocalHost, 0, [&dns](const QByteArray& question, quint16) {
            auto otherId = answered(question, 0x8180);
            otherId[0] = char(~otherId[0]);
            auto otherName = answered(question, 0x8180);
            otherName[13] = 'x';
            dns.before = { otherId, otherName, answered(question, 0x8182) };
            return answered(question, 0x8180, QByteArray::fromHex("c0000201"));
        }));
        const auto found = lookUp({ "127.0.0.1" }, dns.socket.localPort(), 600);
        QCOMPARE(found.addresses, QStringList{ "192.0.2.1" });

        FakeDns failing;
        QVERIFY(failing.listen(QHostAddress::LocalHost, 0, [](const QByteArray& question, quint16) { return answered(question, 0x8182); }));
        const auto none = lookUp({ "127.0.0.1" }, failing.socket.localPort(), 400);
        QVERIFY(none.addresses.isEmpty());
        QVERIFY2(none.ms >= 350, qPrintable(QString::number(none.ms))); // waited: another reply could still come
    }
    void validTcpFallbackStillResolves()
    {
        QTcpServer tcpServer;
        QVERIFY(tcpServer.listen(QHostAddress::LocalHost, 0));
        QUdpSocket dns;
        const auto port = tcpServer.serverPort();
        QVERIFY(dns.bind(QHostAddress::LocalHost, port));
        connect(&dns, &QUdpSocket::readyRead, this, [&] {
            while (dns.hasPendingDatagrams()) {
                const auto request = dns.receiveDatagram();
                auto response = request.data();
                if (response.size() < 12)
                    continue;
                response[2] = char(0x83);
                response[3] = char(0x80);
                dns.writeDatagram(response, request.senderAddress(), request.senderPort());
            }
        });
        connect(&tcpServer, &QTcpServer::newConnection, this, [&] {
            while (auto socket = tcpServer.nextPendingConnection()) {
                socket->setParent(&tcpServer);
                connect(socket, &QTcpSocket::readyRead, this, [socket] {
                    auto request = socket->property("request").toByteArray() + socket->readAll();
                    socket->setProperty("request", request);
                    if (request.size() < 2)
                        return;
                    const auto size = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(request.constData()));
                    if (request.size() < size + 2 || size < 16)
                        return;
                    auto answer = request.mid(2, size);
                    const auto type = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(answer.constData() + answer.size() - 4));
                    answer[2] = char(0x81);
                    answer[3] = char(0x80);
                    answer[7] = 1;
                    record(answer, QByteArray::fromHex("c00c"), type, QByteArray::fromHex(type == 1
                        ? "c0000201" : "20010db8000000000000000000000001"));
                    QByteArray frame;
                    word(frame, quint16(answer.size()));
                    socket->write(frame + answer);
                });
            }
        });
        auto lookup = std::async(std::launch::async, [&] {
            QString error;
            return WindowsDnsBootstrap::lookupWithDeadline("vpn.example.net", { "127.0.0.1" }, error, port, 2000);
        });
        QTRY_VERIFY_WITH_TIMEOUT(lookup.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready, 3000);
        const auto addresses = lookup.get();
        QVERIFY(addresses.contains("192.0.2.1"));
        QVERIFY(addresses.contains("2001:db8::1"));
        QCOMPARE(addresses.size(), 2);
    }
};
QTEST_GUILESS_MAIN(WindowsDnsBootstrapTest)
#include "WindowsDnsBootstrapTest.moc"
