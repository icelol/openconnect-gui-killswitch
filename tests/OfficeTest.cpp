// SPDX-License-Identifier: GPL-2.0-or-later
// The rules of "block outside the office" and the file an administrator writes
// for it. No network, no firewall and no clock: time is a number here.
#include "OfficeLogic.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QTest>

using namespace Office;

namespace {

const QString officeRouter = QStringLiteral("10.20.0.1"), officeHardware = QStringLiteral("00:00:5e:00:53:01");

Link link(const QString& name, quint64 id, const QString& address, const QString& router, const QString& hardware, bool primary = true)
{
    Link result;
    result.name = name; result.id = id; result.index = quint32(id);
    if (!address.isEmpty()) result.addresses << address;
    result.router = router; result.hardware = hardware; result.primary = primary;
    return result;
}
Link officeLink(const QString& address = QStringLiteral("10.20.1.30/23"), bool primary = true)
{
    return link(QStringLiteral("en0"), 1, address, officeRouter, officeHardware, primary);
}
Link homeLink() { return link(QStringLiteral("en0"), 1, QStringLiteral("192.168.1.7/24"), QStringLiteral("192.168.1.1"), QStringLiteral("00:00:5e:00:53:99")); }
Link phoneLink(bool primary) { return link(QStringLiteral("en7"), 7, QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"), primary); }
Link machines()
{
    auto result = link(QStringLiteral("bridge100"), 9, QStringLiteral("192.168.64.1/24"), {}, {}, false);
    result.kind = Link::Kind::Neighbour;
    return result;
}

// A logic with a clock that is moved by hand.
struct Bench {
    Logic logic;
    Moment now{1000, 1700000000};
    explicit Bench(Method method = Method::Exception, int rememberDays = 7, const QStringList& networks = {QStringLiteral("10.20.0.0/16")})
    {
        logic.setMethod(method);
        logic.setPolicy(networks, rememberDays, {{QStringLiteral("10.20.0.5"), 8443}});
        logic.load({}, QStringLiteral("boot-1"), now);
    }
    void pass(qint64 seconds) { now.running += seconds * 1000; now.wall += seconds; }
    Decision links(const QList<Link>& links) { logic.setLinks(links, now); return logic.decide(now); }
    // Lets every connection whose time has come be asked, with one and the same answer.
    int answer(Answer answer)
    {
        const auto questions = logic.questions(now);
        for (const auto& question : questions) logic.setAnswer(question.link.id, question.network, answer, now);
        return int(questions.size());
    }
    Decision decide() { return logic.decide(now); }
    // The office was recognised here today.
    void knowOffice() { links({officeLink()}); answer(Answer::Office); decide(); }
};

QByteArray policy(const QByteArray& extra = {})
{
    return "{\"schema\":1,\"version\":3,\"servers\":[\"10.20.0.5:8443\",\"[2001:db8::5]:8443\"],"
           "\"keys\":[\"sha256/" + QByteArray(32, 'a').toBase64() + "\",\"" + QByteArray(32, 'b').toHex() + "\"]" + extra + "}";
}

QByteArray names(const QByteArray& servers, const QByteArray& records)
{
    return "{\"schema\":1,\"version\":3,\"dns\":" + servers + ",\"records\":" + records + "}";
}

} // namespace

class OfficeTest : public QObject {
    Q_OBJECT
private slots:
    // --- the file ---------------------------------------------------------
    void aCompletePolicyIsRead()
    {
        Policy read; QString error;
        QVERIFY2(Policy::parse(policy(",\"networks\":[\"10.20.30.40/16\"],\"checkAddress\":false,\"rememberDays\":0,"
            "\"mode\":\"outside\",\"method\":\"watch\",\"observe\":true,\"locked\":true,\"portalCheck\":false,\"localNetwork\":false"), read, error), qPrintable(error));
        QCOMPARE(read.version, 3);
        QCOMPARE(read.servers.size(), 2);
        QCOMPARE(read.servers.at(1).address, QStringLiteral("2001:db8::5"));
        QCOMPARE(read.proofs.keys, (QList<QByteArray>{QByteArray(32, 'a'), QByteArray(32, 'b')}));
        QCOMPARE(read.networks, QStringList{QStringLiteral("10.20.0.0/16")});
        QVERIFY(!read.proofs.checkAddress && read.rememberDays == 0 && read.locked && read.observe.value() && read.method == Method::Watch);
        QVERIFY(!read.portalCheck && !read.localNetwork);
        QCOMPARE(read.mode.value(), QStringLiteral("outside"));
        QVERIFY(read.valid() && read.digest.size() == 32);
    }
    void whatIsLeftOutHasACarefulDefault()
    {
        Policy read; QString error;
        QVERIFY(Policy::parse(policy(), read, error));
        QVERIFY(read.proofs.checkAddress && read.rememberDays == 7 && !read.locked && !read.mode && !read.method && !read.observe);
        QVERIFY(read.portalCheck && read.localNetwork);
    }
    void theServerForTheLogIsRead()
    {
        Policy read; QString error;
        QVERIFY(Policy::parse(policy(), read, error));
        QVERIFY(!read.logs.wanted() && read.logs.url().isEmpty());
        QVERIFY2(Policy::parse(policy(",\"logs\":{\"url\":\"https://logs.example.com\"}"), read, error), qPrintable(error));
        QVERIFY(read.logs.wanted() && read.logs.keys.isEmpty() && read.logs.user);
        QCOMPARE(read.logs.host, QStringLiteral("logs.example.com"));
        QCOMPARE(read.logs.url(), QStringLiteral("https://logs.example.com/"));
        QCOMPARE(read.logs.port, quint16(443));
        QCOMPARE(read.logs.everyHours, 2);
        const QByteArray hex(64, 'c');
        QVERIFY2(Policy::parse(policy(",\"logs\":{\"url\":\"https://logs.example.com:8443/in/upload-1.0\",\"keys\":[\"" + hex + "\",\"sha256/"
            + QByteArray(32, 'a').toBase64() + "\",\"" + hex + "\"],\"everyHours\":6,\"user\":false}"), read, error), qPrintable(error));
        QCOMPARE(read.logs.keys, (QList<QByteArray>{QByteArray::fromHex(hex), QByteArray(32, 'a')}));
        QCOMPARE(read.logs.shown(), QStringLiteral("logs.example.com:8443"));
        QCOMPARE(read.logs.path, QStringLiteral("/in/upload-1.0"));
        QVERIFY(read.logs.everyHours == 6 && !read.logs.user);
        // By address, where the VPN names no name server.
        QVERIFY2(Policy::parse(policy(",\"logs\":{\"url\":\"https://10.20.0.9/\"}"), read, error), qPrintable(error));
        QCOMPARE(read.logs.host, QStringLiteral("10.20.0.9"));
        QVERIFY2(Policy::parse(policy(",\"logs\":{\"url\":\"https://[2001:db8::9]:8443/x\"}"), read, error), qPrintable(error));
        QCOMPARE(read.logs.host, QStringLiteral("2001:db8::9"));
        QCOMPARE(read.logs.url(), QStringLiteral("https://[2001:db8::9]:8443/x"));
    }
    void aFileThatStaysAsItIsIsNotTakenApartAgain()
    {
#ifdef Q_OS_WIN
        QSKIP("Windows believes only a file of the administrators", 0);
#endif
        // The service looks every minute, for weeks. With the Qt and OpenSSL of
        // the macOS package every SHA-256 leaves 9 KB behind.
        QTemporaryDir directory;
        const auto path = directory.filePath(QStringLiteral("office.json"));
        const auto write = [&](const QByteArray& text) { QFile file(path); return file.open(QIODevice::WriteOnly) && file.write(text) == text.size(); };
        QVERIFY(write(policy()));
        Policy read; QByteArray contents; QString error;
        QVERIFY2(Policy::read(path, read, contents, error), qPrintable(error));
        QCOMPARE(contents, policy());
        read.version = 99; // only a second parse() would take this away
        QVERIFY(Policy::read(path, read, contents, error));
        QCOMPARE(read.version, 99);
        QVERIFY(write(policy(",\"rememberDays\":1")));
        QVERIFY(Policy::read(path, read, contents, error));
        QVERIFY(read.version == 3 && read.rememberDays == 1);
        QCOMPARE(contents, policy(",\"rememberDays\":1"));
        // Nothing is believed only because it was there before.
        QVERIFY(write("{"));
        QVERIFY(!Policy::read(path, read, contents, error));
        QVERIFY(!Policy::read(path, read, contents, error));
        QVERIFY(QFile::remove(path));
        QVERIFY(!Policy::read(path, read, contents, error));
    }
    void aPolicyWithTheNameServersIsRead()
    {
        Policy read; QString error;
        QVERIFY2(Policy::parse(names("[\"10.20.0.2\",\"2001:db8::53\",\"10.20.0.2\"]", "[\" Intranet.Example.com. a 10.20.0.80 \","
            "\"v6.example.com AAAA 2001:DB8::80\",\"_office.example.com TXT the first floor\",\"quoted.example.com  txt  \\\"in quotes\\\"\"]"), read, error), qPrintable(error));
        QVERIFY(read.valid() && read.proofs.keys.isEmpty());
        QCOMPARE(read.servers.size(), 2);
        for (const auto& server : std::as_const(read.servers)) QVERIFY(server.dns && server.port == 53);
        QCOMPARE(read.servers.at(1).address, QStringLiteral("2001:db8::53"));
        QCOMPARE(read.proofs.records, (QList<Record>{{QStringLiteral("intranet.example.com"), false, QStringLiteral("10.20.0.80")},
            {QStringLiteral("v6.example.com"), false, QStringLiteral("2001:db8::80")}, {QStringLiteral("_office.example.com"), true, QStringLiteral("the first floor")},
            {QStringLiteral("quoted.example.com"), true, QStringLiteral("in quotes")}}));
        // Both kinds of check in one file.
        QVERIFY2(Policy::parse(policy(",\"dns\":[\"10.20.0.2\"],\"records\":[\"intranet.example.com A 10.20.0.80\"]"), read, error), qPrintable(error));
        QCOMPARE(read.servers.size(), 3);
        QCOMPARE(std::count_if(read.servers.begin(), read.servers.end(), [](const CheckServer& server) { return server.dns; }), 1);
        QCOMPARE(read.proofs.keys.size(), 2);
        QCOMPARE(read.proofs.records.size(), 1);
    }
    void aWrongPolicyIsRefusedAsAWhole_data()
    {
        QTest::addColumn<QByteArray>("json");
        const QByteArray key = "\"sha256/" + QByteArray(32, 'a').toBase64() + "\"";
        QTest::newRow("not json") << QByteArray("{");
        QTest::newRow("a list") << QByteArray("[]");
        QTest::newRow("unknown field") << policy(",\"obsreve\":true");
        QTest::newRow("another schema") << policy().replace("\"schema\":1", "\"schema\":2");
        QTest::newRow("no version") << policy().replace("\"version\":3,", "");
        const QByteArray server = "[\"10.20.0.2\"]", record = "[\"intranet.example.com A 10.20.0.80\"]";
        QTest::newRow("nothing to recognise it by") << QByteArray("{\"schema\":1,\"version\":1}");
        QTest::newRow("name servers without a record") << QByteArray("{\"schema\":1,\"version\":1,\"dns\":" + server + "}");
        QTest::newRow("a record without name servers") << QByteArray("{\"schema\":1,\"version\":1,\"records\":" + record + "}");
        QTest::newRow("keys and no name for them") << policy(",\"records\":" + record);
        QTest::newRow("an empty list of name servers") << names("[]", record);
        QTest::newRow("an empty list of records") << names(server, "[]");
        QTest::newRow("nine name servers") << names("[\"10.20.0.1\",\"10.20.0.2\",\"10.20.0.3\",\"10.20.0.4\",\"10.20.0.5\",\"10.20.0.6\",\"10.20.0.7\",\"10.20.0.8\",\"10.20.0.9\"]", record);
        QTest::newRow("a name server with a port") << names("[\"10.20.0.2:53\"]", record);
        QTest::newRow("a name server by name") << names("[\"dns.example.com\"]", record);
        QTest::newRow("this computer as a name server") << names("[\"127.0.0.1\"]", record);
        for (const auto wrong : {"intranet.example.com", "intranet.example.com 10.20.0.80", "intranet.example.com A", "intranet.example.com A 10.20", "intranet A 10.20.0.80",
                 "intranet.example.com A 2001:db8::80", "intranet.example.com AAAA 10.20.0.80", "intranet.example.com A 127.0.0.1", "intranet.example.com MX mail.example.com",
                 "intranet..example.com A 10.20.0.80", "-intranet.example.com A 10.20.0.80", "intranet.example.com A 10.20.0.80 10.20.0.81", "office.example.com TXT", "office.example.com TXT  "})
            QTest::addRow("the record %s", wrong) << names(server, "[\"" + QByteArray(wrong) + "\"]");
        QTest::newRow("a text that is too long") << names(server, "[\"office.example.com TXT " + QByteArray(256, 'x') + "\"]");
        QTest::newRow("no servers") << QByteArray("{\"schema\":1,\"version\":1,\"servers\":[],\"keys\":[" + key + "]}");
        QTest::newRow("a name for a server") << policy().replace("10.20.0.5:8443", "check.example.com:8443");
        QTest::newRow("no port") << policy().replace("10.20.0.5:8443", "10.20.0.5");
        QTest::newRow("a short address") << policy().replace("10.20.0.5:8443", "10.20:8443");
        QTest::newRow("this computer") << policy().replace("10.20.0.5:8443", "127.0.0.1:8443");
        QTest::newRow("IPv6 without brackets") << policy().replace("[2001:db8::5]:8443", "2001:db8::5:8443");
        QTest::newRow("a short key") << policy().replace(QByteArray(32, 'b').toHex(), "abcd");
        QTest::newRow("a key that is no number") << policy().replace(QByteArray(32, 'b').toHex(), QByteArray(64, 'z'));
        QTest::newRow("a network without a length") << policy(",\"networks\":[\"10.20.0.0\"]");
        QTest::newRow("a network with a silly length") << policy(",\"networks\":[\"10.20.0.0/33\"]");
        QTest::newRow("a flag in quotes") << policy(",\"observe\":\"true\"");
        QTest::newRow("a number for the login page") << policy(",\"portalCheck\":1");
        QTest::newRow("a flag as a number") << policy(",\"localNetwork\":0");
        QTest::newRow("days as a fraction") << policy(",\"rememberDays\":1.5");
        QTest::newRow("too many days") << policy(",\"rememberDays\":365");
        QTest::newRow("another mode") << policy(",\"mode\":\"sometimes\"");
        QTest::newRow("another method") << policy(",\"method\":\"b\"");
        QTest::newRow("locked without a mode") << policy(",\"locked\":true");
        QTest::newRow("locked with an older mode") << policy(",\"mode\":\"always\",\"locked\":true");
        const auto logs = [](const QByteArray& inside) { return policy(",\"logs\":" + inside); };
        QTest::newRow("a log server as a text") << logs("\"https://logs.example.com/upload\"");
        QTest::newRow("a log server without an address") << logs("{\"everyHours\":2}");
        QTest::newRow("a log server with an address that is no text") << logs("{\"url\":7}");
        QTest::newRow("a log server with an unknown field") << logs("{\"url\":\"https://logs.example.com/upload\",\"password\":\"x\"}");
        for (const auto wrong : {"", "logs.example.com/upload", "http://logs.example.com/upload", "https://logs/upload", "https://Logs.example.com/upload",
                 "HTTPS://logs.example.com/upload", "https://logs.example.com/upload?key=1", "https://logs.example.com/upload#x", "https://logs.example.com/up load",
                 "https://user@logs.example.com/upload", "https://user:word@logs.example.com/upload", "https://logs.example.com:0/upload",
                 "https://logs.example.com:65536/upload", "https://logs.example.com:08443/upload", "https://127.0.0.1/upload", "https://10.20/upload",
                 "https://10.20.0.9.1/upload", "https://[::1]/upload", "https://2001:db8::9/upload", "https://[2001:0db8::9]/upload", "https://[10.20.0.9]/upload",
                 "https://logs..example.com/upload", "https://-logs.example.com/upload", "https://logs_1.example.com/upload", "https:///upload",
                 "https://logs.example.com/upload\\n", "https://logs.example.com/\\u00e4"})
            QTest::addRow("the log server %s", wrong) << logs("{\"url\":\"" + QByteArray(wrong) + "\"}");
        const QByteArray url = "{\"url\":\"https://logs.example.com/upload\",";
        QTest::newRow("an empty list of log keys") << logs(url + "\"keys\":[]}");
        QTest::newRow("a short log key") << logs(url + "\"keys\":[\"abcd\"]}");
        QTest::newRow("a log key that is no text") << logs(url + "\"keys\":[7]}");
        QTest::newRow("nine log keys") << logs(url + "\"keys\":[" + QByteArray("\"" + QByteArray(64, 'c') + "\",").repeated(9).chopped(1) + "]}");
        QTest::newRow("log hours as a fraction") << logs(url + "\"everyHours\":1.5}");
        QTest::newRow("no log hours") << logs(url + "\"everyHours\":0}");
        QTest::newRow("too many log hours") << logs(url + "\"everyHours\":25}");
        QTest::newRow("log hours as a text") << logs(url + "\"everyHours\":\"2\"}");
        QTest::newRow("the login of the log as a text") << logs(url + "\"user\":\"yes\"}");
    }
    void aWrongPolicyIsRefusedAsAWhole()
    {
        QFETCH(QByteArray, json);
        Policy read; read.version = 77; QString error;
        QVERIFY(!Policy::parse(json, read, error));
        QVERIFY(!error.isEmpty());
        QCOMPARE(read.version, 77); // the caller's policy is not touched
    }
    void rangesAreNormalised()
    {
        QCOMPARE(normalisedRange(QStringLiteral("10.20.30.40/16")), QStringLiteral("10.20.0.0/16"));
        QCOMPARE(normalisedRange(QStringLiteral("10.20.30.40/32")), QStringLiteral("10.20.30.40/32"));
        QCOMPARE(normalisedRange(QStringLiteral("10.20.30.40/0")), QStringLiteral("0.0.0.0/0"));
        QCOMPARE(normalisedRange(QStringLiteral("2001:db8:1:2:3::4/64")), QStringLiteral("2001:db8:1:2::/64"));
        for (const auto wrong : {"", "10.20.0.0", "10.20.0.0/", "10.20.0.0/-1", "10.20.0.0/33", "10.20.0.0/016", "/16", "a/16", "::/129"})
            QVERIFY2(normalisedRange(QLatin1String(wrong)).isEmpty(), wrong);
        QVERIFY(rangeContains(QStringLiteral("10.20.0.0/16"), QStringLiteral("10.20.255.1")));
        QVERIFY(!rangeContains(QStringLiteral("10.20.0.0/16"), QStringLiteral("10.21.0.1")));
        QVERIFY(!rangeContains(QStringLiteral("10.20.0.0/16"), QStringLiteral("2001:db8::1")));
    }
    void rangesOfEveryHomeAreNoSignOfAnOffice()
    {
        for (const auto range : {"192.168.0.0/24", "192.168.77.0/24", "192.168.0.0/16", "10.0.0.0/8", "10.0.1.0/24", "172.20.10.0/28", "172.16.0.0/12", "0.0.0.0/0", "nonsense"})
            QVERIFY2(commonRange(QLatin1String(range)), range);
        for (const auto range : {"10.20.0.0/16", "172.28.40.0/23", "10.200.4.0/22", "2001:db8:1::/48"})
            QVERIFY2(!commonRange(QLatin1String(range)), range);
    }

    // --- a new network ------------------------------------------------------
    void anUnknownNetworkIsClosedUntilAServerAnswers()
    {
        Bench bench;
        auto decision = bench.links({officeLink()});
        QCOMPARE(decision.place, Place::Checking);
        QVERIFY(decision.block && decision.access.links.isEmpty());
        QCOMPARE(decision.access.checks.size(), 1); // the servers can be reached through the block
        QCOMPARE(bench.answer(Answer::Office), 1);
        decision = bench.decide();
        QCOMPARE(decision.place, Place::Office);
        QVERIFY(decision.block && !decision.fromMemory);
        QCOMPARE(decision.access.links.size(), 1);
        QCOMPARE(decision.access.links.first().networks, QStringList{QStringLiteral("10.20.0.0/16")});
        QCOMPARE(decision.access.links.first().subnets, QStringList{QStringLiteral("10.20.0.0/23")});
        QVERIFY(decision.access.links.first().lasting);
    }
    void silenceMeansOutsideAndIsSaidOnceTheRoundsAreOver()
    {
        Bench bench;
        bench.links({homeLink()});
        bench.answer(Answer::Silent);
        QCOMPARE(bench.decide().place, Place::Checking); // one lost packet is no verdict
        bench.pass(1);
        bench.answer(Answer::Silent);
        const auto decision = bench.decide();
        QCOMPARE(decision.place, Place::Outside);
        QCOMPARE(decision.why, Why::Silent);
        QVERIFY(decision.block && decision.access.links.isEmpty() && decision.arrival != 0);
        // The same stay is one arrival; the next network is another one.
        bench.pass(600);
        QCOMPARE(bench.decide().arrival, decision.arrival);
        bench.links({});
        bench.links({homeLink()});
        bench.pass(6);
        QVERIFY(bench.decide().arrival != decision.arrival);
    }
    void nobodyAnswersAndTheVerdictStillComesInTime()
    {
        Bench bench;
        bench.links({homeLink()});
        bench.logic.questions(bench.now); // asked, and never answered
        QVERIFY(bench.logic.nextMoment(bench.now) <= bench.now.running + 5000);
        bench.pass(5);
        QCOMPARE(bench.decide().place, Place::Outside);
        // A lost round does not end the rounds.
        QVERIFY(bench.logic.questions(bench.now).isEmpty());
        bench.pass(16);
        QCOMPARE(bench.logic.questions(bench.now).size(), 1);
    }
    void anotherKeyIsOutsideAtOnce()
    {
        Bench bench;
        bench.links({homeLink()});
        bench.answer(Answer::OtherKey);
        QCOMPARE(bench.decide().place, Place::Outside);
        QCOMPARE(bench.decide().why, Why::OtherKey);
        bench.links({});
        bench.links({homeLink()});
        bench.answer(Answer::OtherPath);
        QCOMPARE(bench.decide().why, Why::OtherPath);
    }
    void roundsGetRarerAndNeverStop()
    {
        Bench bench;
        bench.links({homeLink()});
        int rounds = 0;
        for (int second = 0; second < 3600; ++second) { rounds += bench.answer(Answer::Silent); bench.pass(1); }
        QVERIFY2(rounds > 20 && rounds < 40, qPrintable(QString::number(rounds)));
        // The person came to the office an hour ago and the servers are back now.
        for (int second = 0; second < 301 && bench.decide().place != Place::Office; ++second) { bench.answer(Answer::Office); bench.pass(1); }
        QCOMPARE(bench.decide().place, Place::Office);
    }
    void anAnswerForTheNetworkBeforeIsIgnored()
    {
        Bench bench;
        bench.links({officeLink()});
        const auto question = bench.logic.questions(bench.now).value(0);
        bench.links({homeLink()}); // the lid was closed in between
        bench.logic.setAnswer(question.link.id, question.network, Answer::Office, bench.now);
        QVERIFY(bench.decide().access.links.isEmpty());
    }

    // --- in the office ------------------------------------------------------
    void aShortSilenceDoesNotCloseTheOffice()
    {
        Bench bench;
        bench.knowOffice();
        for (int hour = 0; hour < 12; ++hour) {
            bench.pass(3600);
            // A name server that starts anew, or one that was set up wrong for a moment.
            for (int second = 0; second < 170; ++second) {
                bench.answer(hour % 2 ? Answer::Silent : Answer::OtherKey);
                QCOMPARE(bench.decide().place, Place::Office);
                bench.pass(1);
            }
            bench.pass(30); // the longest pause between two rounds
            QCOMPARE(bench.answer(Answer::Office), 1);
            QCOMPARE(bench.decide().place, Place::Office);
        }
        QVERIFY(bench.logic.proven(1));
    }
    void anOfficeThatStaysSilentIsNoneAnyMore()
    {
        // The router is the same one, and what is behind it is not the office now.
        Bench bench;
        bench.knowOffice();
        int seconds = 0;
        while (bench.decide().place == Place::Office && seconds < 3600) { bench.answer(Answer::Silent); bench.pass(1); ++seconds; }
        QVERIFY2(seconds >= 180 && seconds <= 245, qPrintable(QString::number(seconds)));
        const auto closed = bench.decide();
        QCOMPARE(closed.place, Place::Outside);
        QCOMPARE(closed.why, Why::Silent);
        QVERIFY(closed.block);
        QVERIFY(closed.access.links.isEmpty());
        QVERIFY(!bench.logic.proven(1));
        // Nor is it one the next time, before a server has answered.
        bench.links({});
        QCOMPARE(bench.links({officeLink()}).place, Place::Checking);
        // The servers are back: it is soon open again.
        for (seconds = 0; seconds < 61 && bench.decide().place != Place::Office; ++seconds) { bench.answer(Answer::Office); bench.pass(1); }
        QCOMPARE(bench.decide().place, Place::Office);
    }
    // The hardware address of the router is read again and again, and for a
    // moment it is not known. That begins no new count of the silence. Found by
    // the random days 390, 3799 and 5095.
    void theSilenceIsCountedWhileTheRouterIsLookedUpAgain()
    {
        const auto lookedUp = [](Bench& bench, const Link& link, int second, int every) {
            auto nameless = link; nameless.hardware.clear();
            if (second % every == every - 2) bench.links({nameless});
            if (second % every == every - 1) bench.links({link});
        };
        Bench bench;
        bench.knowOffice();
        int seconds = 0;
        for (; bench.decide().place == Place::Office && seconds < 3600; ++seconds) {
            bench.answer(Answer::Silent);
            lookedUp(bench, officeLink(), seconds, 20);
            bench.pass(1);
        }
        QVERIFY2(seconds >= 180 && seconds <= 245, qPrintable(QString::number(seconds)));
        QCOMPARE(bench.decide().place, Place::Outside);
        // One lost round, and then the computer sleeps for the night.
        Bench asleep;
        asleep.knowOffice();
        asleep.pass(60); QCOMPARE(asleep.answer(Answer::Silent), 1);
        lookedUp(asleep, officeLink(), 0, 2); lookedUp(asleep, officeLink(), 1, 2);
        QCOMPARE(asleep.decide().place, Place::Office);
        asleep.pass(9 * 3600);
        QCOMPARE(asleep.decide().place, Place::Outside);
        // Behind a phone three lost rounds are enough, as without the looking up.
        Bench shared;
        const auto phone = phoneLink(true);
        shared.links({phone}); shared.answer(Answer::Office);
        QCOMPARE(shared.decide().place, Place::Office);
        for (seconds = 0; shared.decide().place == Place::Office && seconds < 3600; ++seconds) {
            shared.answer(Answer::Silent);
            lookedUp(shared, phone, seconds, 4);
            shared.pass(1);
        }
        QVERIFY2(seconds <= 15, qPrintable(QString::number(seconds)));
    }
    // The servers fall silent while the router does not say who it is. Nothing
    // is forgotten then, the same numbers are in many homes; it is as soon as
    // the router is known to be that of the office. Found by the random days
    // 7785 and 8728.
    void aSilentOfficeIsForgottenOnceItsRouterIsKnown()
    {
        auto nameless = officeLink(); nameless.hardware.clear();
        const auto silence = [&](Bench& bench) {
            bench.knowOffice();
            bench.pass(60);
            bench.links({nameless});
            for (int second = 0; second < 300; ++second) { bench.answer(Answer::Silent); bench.pass(1); }
            QCOMPARE(bench.decide().place, Place::Outside);
        };
        Bench bench;
        silence(bench);
        QCOMPARE(bench.links({officeLink()}).place, Place::Outside);
        bench.links({});
        QCOMPARE(bench.links({officeLink()}).place, Place::Checking);
        // A server answers before that: nothing was wrong with the office.
        Bench answered;
        silence(answered);
        QVERIFY(answered.answer(Answer::Office) == 1 || (answered.pass(60), answered.answer(Answer::Office) == 1));
        answered.links({officeLink()});
        answered.links({});
        QVERIFY(answered.links({officeLink()}).fromMemory);
        // Another router with the same numbers shows up instead: the office is not forgotten for it.
        Bench elsewhere;
        silence(elsewhere);
        auto home = officeLink(); home.hardware = QStringLiteral("00:00:5e:00:53:66");
        QVERIFY(elsewhere.links({home}).access.links.isEmpty());
        elsewhere.links({});
        const auto back = elsewhere.links({officeLink()});
        QCOMPARE(back.place, Place::Office);
        QVERIFY(back.fromMemory);
    }
    void aPhoneThatLeavesTheOfficeNetworkClosesWithinSeconds()
    {
        // It shares the Wi-Fi of the office, then its mobile network. For the
        // computer nothing changes: the same name, router and address.
        Bench bench;
        const auto phone = phoneLink(true);
        bench.links({phone});
        bench.answer(Answer::Office);
        QCOMPARE(bench.decide().place, Place::Office);
        for (int minute = 0; minute < 30; ++minute) {
            for (int second = 0; second < 60; ++second) { bench.answer(Answer::Office); bench.pass(1); }
            // One lost round is the radio, not another network.
            bench.pass(10); bench.answer(Answer::Silent);
            QCOMPARE(bench.decide().place, Place::Office);
            bench.pass(1); bench.answer(Answer::Office);
        }
        int seconds = 0;
        while (bench.decide().place == Place::Office && seconds < 3600) { bench.answer(Answer::Silent); bench.pass(1); ++seconds; }
        QVERIFY2(seconds <= 15, qPrintable(QString::number(seconds)));
        QCOMPARE(bench.decide().place, Place::Outside);
        QVERIFY(bench.decide().access.links.isEmpty());
        // Back in the Wi-Fi of the office.
        for (seconds = 0; seconds < 31 && bench.decide().place != Place::Office; ++seconds) { bench.answer(Answer::Office); bench.pass(1); }
        QCOMPARE(bench.decide().place, Place::Office);
        // And it is nothing that is remembered, or stays open while it is away.
        QVERIFY(bench.links({}).access.links.isEmpty());
        QCOMPARE(bench.links({phone}).place, Place::Checking);
        // What an older version has remembered counts no more.
        auto state = bench.logic.save();
        state.insert("memory", QJsonArray{QJsonObject{{"router", phone.router}, {"hardware", phone.hardware}, {"provenAt", double(bench.now.wall)}}});
        Logic later;
        later.setPolicy({}, 7, {});
        later.load(state, {}, bench.now);
        later.setLinks({phone}, bench.now);
        QVERIFY(later.decide(bench.now).access.links.isEmpty());
    }
    void anAnswerThatNeverComesIsSilence()
    {
        Bench bench;
        bench.knowOffice();
        for (int second = 0; second < 400; ++second) { bench.logic.questions(bench.now); bench.decide(); bench.pass(1); }
        QCOMPARE(bench.decide().place, Place::Outside);
    }
    void anAddressThatIsNotTheCompanysIsWatchedClosely()
    {
        Logic logic;
        QVERIFY(!logic.changeable(officeRouter, officeHardware));
        QVERIFY(!logic.changeable(homeLink().router, homeLink().hardware));
        QVERIFY(logic.changeable(phoneLink(true).router, phoneLink(true).hardware));
        QVERIFY(logic.changeable(officeRouter, {}));
        logic.setPolicy({QStringLiteral("10.20.0.0/16")}, 7, {});
        QVERIFY(!logic.changeable(officeRouter, officeHardware));
        QVERIFY(logic.changeable(homeLink().router, homeLink().hardware)); // a travel router
        QVERIFY(!logic.changeable(QStringLiteral("fe80::1"), officeHardware));
    }
    void theOfficeIsOpenAtOnceTheNextMorning()
    {
        Bench bench;
        bench.knowOffice();
        bench.links({});
        bench.pass(14 * 3600);
        const auto decision = bench.links({officeLink(QStringLiteral("10.20.0.200/23"))}); // a new own address
        QCOMPARE(decision.place, Place::Office);
        QVERIFY(decision.fromMemory);
        // Silence does not close it, and the servers are asked again soon.
        bench.answer(Answer::Silent); bench.pass(5); bench.answer(Answer::Silent);
        QCOMPARE(bench.decide().place, Place::Office);
        bench.pass(30); bench.answer(Answer::Office);
        QVERIFY(!bench.decide().fromMemory);
    }
    void whatFailedWhileTheConnectionCameUpCostsNoPause()
    {
        // First there is a router without its hardware address, then with it,
        // and the way out works a moment after both.
        Bench bench;
        bench.knowOffice();
        bench.links({homeLink()});
        bench.pass(60);
        auto early = officeLink(); early.hardware.clear();
        bench.links({early});
        QCOMPARE(bench.answer(Answer::Silent), 1);
        QVERIFY(bench.links({officeLink()}).fromMemory);
        QCOMPARE(bench.answer(Answer::Silent), 1);
        bench.pass(5);
        QCOMPARE(bench.answer(Answer::Office), 1);
        QVERIFY(!bench.decide().fromMemory);
        // Nothing new about the connection: the pauses grow as always.
        bench.links({});
        bench.links({officeLink()});
        bench.answer(Answer::Silent); bench.pass(1); bench.answer(Answer::Silent); bench.pass(5); bench.answer(Answer::Silent); bench.pass(5);
        bench.links({officeLink()});
        QCOMPARE(bench.answer(Answer::Office), 0);
        bench.pass(25);
        QCOMPARE(bench.answer(Answer::Office), 1);
    }
    void aRouterThatIsTheSameInManyCompaniesIsNotRemembered()
    {
        for (const auto shared : {"00:00:5e:00:01:0a", "00:00:0c:07:ac:01", "00:00:0c:9f:f0:01"}) {
            Bench bench;
            auto pair = officeLink(); pair.hardware = QString::fromLatin1(shared);
            bench.links({pair});
            bench.answer(Answer::Office);
            QVERIFY(!bench.decide().fromMemory);
            // While it stays, a short silence closes nothing here either.
            bench.pass(3600);
            bench.answer(Answer::Silent);
            QCOMPARE(bench.decide().place, Place::Office);
            // Every arrival waits for an answer.
            bench.links({});
            QVERIFY(bench.decide().access.links.isEmpty());
            QCOMPARE(bench.links({pair}).place, Place::Checking);
            bench.answer(Answer::Office);
            QCOMPARE(bench.decide().place, Place::Office);
        }
    }
    void memoryEndsAfterTheChosenDays()
    {
        Bench bench;
        bench.knowOffice();
        bench.links({});
        bench.pass(qint64(8) * 86400);
        const auto decision = bench.links({officeLink()});
        QCOMPARE(decision.place, Place::Checking);
        QVERIFY(decision.access.links.isEmpty());
    }
    void whatIsRememberedHasAnEnd()
    {
        // office-state.json is written whole and read up to 512 KB. Of all
        // that is in it only the memory grows with the places a computer sees.
        Bench bench;
        for (int office = 0; office < 200; ++office) {
            bench.links({link(QStringLiteral("en0"), 1, QStringLiteral("10.20.%1.30/24").arg(office), QStringLiteral("10.20.%1.1").arg(office),
                QStringLiteral("00:00:5e:00:53:%1").arg(office, 2, 16, QLatin1Char('0')))});
            QCOMPARE(bench.answer(Answer::Office), 1);
            QCOMPARE(bench.decide().place, Place::Office);
            bench.pass(60);
        }
        auto state = bench.logic.save();
        const auto memory = state.value("memory").toArray();
        QCOMPARE(memory.size(), 64);
        QCOMPARE(memory.first().toObject().value("router").toString(), QString("10.20.199.1")); // the latest stay
        QVERIFY(QJsonDocument(state).toJson(QJsonDocument::Compact).size() < 32 * 1024);
        // A file that was made longer by hand is not believed beyond that either.
        QJsonArray longer;
        for (int entry = 0; entry < 1000; ++entry)
            longer.append(QJsonObject{{"router", QStringLiteral("10.20.%1.1").arg(entry % 250)},
                {"hardware", QStringLiteral("00:00:5e:00:%1:%2").arg(entry / 256, 2, 16, QLatin1Char('0')).arg(entry % 256, 2, 16, QLatin1Char('0'))},
                {"provenAt", double(bench.now.wall)}});
        state.insert("memory", longer);
        Bench other; other.now = bench.now;
        other.logic.load(state, QStringLiteral("boot-2"), other.now);
        QCOMPARE(other.logic.save().value("memory").toArray().size(), 64);
    }
    void aNetworkFromMemoryHasToAnswerWithinHalfAMinute()
    {
        Bench bench;
        bench.knowOffice();
        bench.links({}); bench.pass(3600);
        QVERIFY(bench.links({officeLink()}).fromMemory);
        int seconds = 0;
        while (bench.decide().place == Place::Office && seconds < 3600) { bench.answer(Answer::Silent); bench.pass(1); ++seconds; }
        QCOMPARE(seconds, 30);
        QCOMPARE(bench.decide().place, Place::Outside);
    }
    void aProofEveryMinuteIsNotSavedEveryMinute()
    {
        Bench bench;
        bench.knowOffice();
        const auto before = bench.logic.save();
        for (int minute = 0; minute < 55; ++minute) { bench.pass(60); QCOMPARE(bench.answer(Answer::Office), 1); }
        QCOMPARE(bench.logic.save(), before);
        bench.pass(360); bench.answer(Answer::Office);
        QVERIFY(bench.logic.save() != before);
    }
    void withoutMemoryEveryArrivalNeedsAnAnswer()
    {
        Bench bench(Method::Exception, 0);
        bench.knowOffice();
        QVERIFY(bench.links({}).access.links.isEmpty());
        QCOMPARE(bench.links({officeLink()}).place, Place::Checking);
        bench.answer(Answer::Office);
        QCOMPARE(bench.decide().place, Place::Office);
    }
    void theSameAddressesBehindAnotherRouterAreClosed()
    {
        Bench bench;
        bench.knowOffice();
        bench.links({});
        auto copy = officeLink();
        copy.hardware = QStringLiteral("00:00:5e:00:53:55");
        const auto decision = bench.links({copy});
        QCOMPARE(decision.place, Place::Checking);
        QVERIFY(decision.access.links.isEmpty());
    }
    void anotherKeyBehindAKnownRouterClosesAndIsNotForgotten()
    {
        Bench bench;
        bench.knowOffice();
        bench.links({});
        QCOMPARE(bench.links({officeLink()}).place, Place::Office);
        bench.answer(Answer::OtherKey);
        QCOMPARE(bench.decide().place, Place::Outside);
        bench.links({});
        QVERIFY(bench.decide().access.links.isEmpty());
        QCOMPARE(bench.links({officeLink()}).place, Place::Checking); // memory does not open it any more
    }
    void aLostConnectionKeepsItsExceptionAndNothingElseGetsIt()
    {
        Bench bench;
        bench.knowOffice();
        const auto before = bench.links({officeLink(), machines()});
        QCOMPARE(before.access.neighbours.size(), 1);
        // Sleep, a pulled cable: no rule changes, so nothing is felt on return.
        const auto away = bench.links({machines()});
        QCOMPARE(away.place, Place::Offline);
        QVERIFY(away.access == before.access && away.block);
        // Awake at home: the exception is taken away.
        const auto home = bench.links({homeLink(), machines()});
        QVERIFY(home.access.links.isEmpty() && home.access.neighbours.isEmpty());
    }
    // After a restart of the computer a connection can have another number, and
    // its name can belong to another one. The firewall of macOS knows only names.
    void anExceptionIsForWhoeverHasItsNameNow()
    {
        Bench bench; bench.knowOffice(); bench.links({});
        const auto state = bench.logic.save();
        auto dock = officeLink();
        dock.id = dock.index = 9;
        for (const bool office : {true, false}) {
            Bench later;
            later.logic.load(state, QStringLiteral("boot-2"), later.now);
            auto early = dock;
            early.hardware.clear(); // as it is in the first moment
            if (!office) early.router = QStringLiteral("10.20.0.2");
            const auto decision = later.links({early});
            QCOMPARE(decision.place, office ? Place::Office : Place::Checking);
            QCOMPARE(decision.access.links.size(), office ? 1 : 0); // and not two for one connection
            if (office) QCOMPARE(decision.access.links.first().id, quint64(9));
            QCOMPARE(later.logic.savedAccess().links.size(), office ? 1 : 0);
        }
    }
    void aConnectionWithoutARouterDoesNotGetTheExceptionOfTheOffice()
    {
        for (const quint64 number : {1, 5}) {
            Bench bench; bench.knowOffice();
            auto bare = officeLink(); // somebody hands out the addresses of the office, and nothing else
            bare.id = bare.index = quint32(number); bare.kind = Link::Kind::Neighbour; bare.router.clear(); bare.hardware.clear();
            QVERIFY(bench.links({bare}).access.links.isEmpty());
            QCOMPARE(bench.links({}).access.links.size(), 1);
            QCOMPARE(bench.links({officeLink()}).place, Place::Office);
        }
    }
    void onlyTheLatestDocksAreKept()
    {
        Bench bench;
        const auto dock = [](int number) { return link(QStringLiteral("en%1").arg(6 + number), quint64(100 - number), QStringLiteral("10.20.1.30/23"), officeRouter, officeHardware); };
        for (int number = 1; number <= 20; ++number) {
            bench.links({dock(number)}); bench.answer(Answer::Office);
            const auto decision = bench.decide();
            QCOMPARE(decision.place, Place::Office);
            QCOMPARE(decision.access.links.size(), std::min(number, Access::mostLinks));
            const auto& links = decision.access.links;
            QVERIFY(std::any_of(links.begin(), links.end(), [&](const Opening& one) { return one.id == quint64(100 - number); }));
            bench.links({}); bench.pass(3600);
        }
        QCOMPARE(bench.logic.save().value(QStringLiteral("offices")).toArray().size(), Access::mostLinks);
        for (const auto& kept : {bench.decide().access, bench.logic.savedAccess()}) {
            QCOMPARE(kept.links.size(), Access::mostLinks);
            for (const auto& one : kept.links) QVERIFY2(one.id <= 95, qPrintable(one.name)); // the first four are gone
        }
    }
    void aDockThatNobodyUsesLosesItsException()
    {
        Bench bench;
        const auto dock = link(QStringLiteral("en7"), 7, QStringLiteral("10.20.1.40/23"), officeRouter, officeHardware);
        bench.links({dock}); bench.answer(Answer::Office);
        for (int day = 0; day <= 9; ++day) { // the office itself is known better every day
            bench.links({officeLink()}); bench.answer(Answer::Office);
            QCOMPARE(bench.decide().access.links.size(), day <= 7 ? 2 : 1);
            bench.pass(86400);
        }
    }
    void aPulledCableChangesNoRule()
    {
        Bench bench;
        const auto dock = link(QStringLiteral("en7"), 7, QStringLiteral("10.20.1.40/23"), officeRouter, officeHardware);
        bench.links({officeLink(), dock}); bench.answer(Answer::Office);
        const auto both = bench.decide().access;
        QCOMPARE(both.links.size(), 2);
        for (const auto& present : {QList<Link>{officeLink()}, QList<Link>{dock}, QList<Link>{}, QList<Link>{dock, officeLink()}})
            QVERIFY(bench.links(present).access == both);
    }
    void neverMoreThanTheFirewallTakes()
    {
        Bench bench(Method::Exception, 7, {});
        auto many = officeLink();
        many.addresses.clear();
        for (int number = 1; number <= 20; ++number) many.addresses << QStringLiteral("10.20.%1.30/24").arg(number);
        QList<Link> links{many};
        for (quint64 number = 1; number <= 40; ++number) {
            auto one = machines();
            one.id = 100 + number; one.name += QString::number(number);
            links << one;
        }
        bench.links(links); bench.answer(Answer::Office);
        const auto access = bench.decide().access;
        QCOMPARE(access.links.first().networks.size(), Access::mostAddresses);
        QCOMPARE(access.links.first().subnets.size(), Access::mostAddresses);
        QCOMPARE(access.neighbours.size(), Access::mostNeighbours);
    }
    void aTypedInAddressDoesNotKeepItsException()
    {
        Bench bench;
        auto typed = officeLink();
        typed.automatic = false;
        bench.links({typed}); bench.answer(Answer::Office);
        const auto decision = bench.decide();
        QCOMPARE(decision.access.links.first().networks, QStringList{QStringLiteral("10.20.1.30")}); // exact, not the range
        QVERIFY(!decision.access.links.first().lasting);
        QVERIFY(bench.links({}).access.links.isEmpty());
    }
    void aRangeOfEveryHomeGivesOnlyTheExactAddress()
    {
        Bench bench(Method::Exception, 7, {QStringLiteral("192.168.0.0/16")});
        const auto home = homeLink(); // an office with the range of a home router
        bench.links({home}); bench.answer(Answer::Office);
        QCOMPARE(bench.decide().access.links.first().networks, QStringList{QStringLiteral("192.168.1.7")});
    }
    void ipv6IsOpenedByItsNetwork()
    {
        Bench bench;
        auto both = officeLink();
        both.addresses << QStringLiteral("2001:db8:1:2:aaaa::1/64") << QStringLiteral("2001:db8:1:2:bbbb::2/128");
        bench.links({both}); bench.answer(Answer::Office);
        QCOMPARE(bench.decide().access.links.first().networks, (QStringList{QStringLiteral("10.20.0.0/16"), QStringLiteral("2001:db8:1:2::/64")}));
    }
    void theHardwareAddressMayComeLater()
    {
        Bench bench;
        bench.knowOffice();
        bench.links({});
        auto early = officeLink();
        early.hardware.clear();
        QCOMPARE(bench.links({early}).place, Place::Office); // not closed for the blink of an eye
        QCOMPARE(bench.links({officeLink()}).place, Place::Office);
        // And if it never comes, the grace is over.
        bench.links({}); bench.links({early}); bench.pass(3);
        QVERIFY(bench.decide().access.links.isEmpty());
        // Or if it turns out to be another router.
        auto copy = officeLink();
        copy.hardware = QStringLiteral("00:00:5e:00:53:55");
        bench.links({}); bench.links({early});
        QVERIFY(bench.links({copy}).access.links.isEmpty());
    }
    void theSameNumbersWithoutAKnownRouterCountForSecondsOnly()
    {
        // Straight from the office into a network with the same numbers, and
        // the hardware address of the router there does not become known.
        Bench bench;
        bench.knowOffice();
        auto unknown = officeLink();
        unknown.hardware.clear();
        QCOMPARE(bench.links({unknown}).place, Place::Office); // or it is the office, and one reading went wrong
        bench.pass(1); bench.answer(Answer::Silent); bench.pass(13); bench.answer(Answer::Silent);
        QCOMPARE(bench.decide().place, Place::Office);
        QVERIFY(bench.logic.nextMoment(bench.now) <= bench.now.running + 1000); // not only when the servers are due
        bench.pass(1);
        QVERIFY(bench.decide().access.links.isEmpty());
        // It was the office after all: open at once with the known router.
        QCOMPARE(bench.links({officeLink()}).place, Place::Office);
        // And a server that answers ends the doubt as well.
        bench.links({unknown}); bench.answer(Answer::Office); bench.pass(3600);
        QCOMPARE(bench.decide().place, Place::Office);
    }
    // Without IPv4 the own IPv6 addresses tell whether it is the same network.
    void aNetworkWithIpv6OnlyIsOneNetwork()
    {
        Bench bench;
        // A modem has no router with a hardware address, now or later.
        auto modem = link(QStringLiteral("en0"), 1, QStringLiteral("2001:db8:7:7:aaaa::1/64"), QStringLiteral("fe80::1"), {});
        bench.links({modem}); bench.pass(6);
        const auto outside = bench.decide();
        QCOMPARE(outside.place, Place::Outside);
        modem.addresses.prepend(QStringLiteral("2001:db8:7:7:bbbb::2/64")); // a temporary one, every day
        bench.pass(10);
        QCOMPARE(bench.links({modem}).arrival, outside.arrival);
        QCOMPARE(bench.decide().network, outside.network); // or a VPN would be told to reconnect every time
        modem.addresses = QStringList{QStringLiteral("2001:db8:8:8:aaaa::1/64")};
        QVERIFY(bench.links({modem}).network != outside.network);
        // In the office one reading does not see the router's.
        auto office = link(QStringLiteral("en0"), 1, QStringLiteral("2001:db8:1:2:aaaa::1/64"), QStringLiteral("fe80::1"), officeHardware);
        bench.links({office}); bench.answer(Answer::Office);
        QCOMPARE(bench.decide().place, Place::Office);
        auto unknown = office; unknown.hardware.clear();
        QCOMPARE(bench.links({unknown}).place, Place::Office);
        QCOMPARE(bench.links({office}).place, Place::Office);
    }
    void aProofWithoutTheRouterDoesNotHoldForEveryRouter()
    {
        Bench bench;
        auto unknown = officeLink();
        unknown.hardware.clear();
        bench.links({unknown}); bench.answer(Answer::Office);
        QCOMPARE(bench.decide().place, Place::Office);
        // The router becomes known: nothing is felt, the servers are asked again.
        QCOMPARE(bench.links({officeLink()}).place, Place::Office);
        QCOMPARE(bench.logic.questions(bench.now).size(), 1);
        // Another one after that is another network, at once.
        auto copy = officeLink();
        copy.hardware = QStringLiteral("00:00:5e:00:53:55");
        QCOMPARE(bench.links({copy}).place, Place::Checking);
        QVERIFY(bench.decide().access.links.isEmpty());
    }
    void aProofFromTheFutureOpensNothing()
    {
        Bench bench;
        bench.knowOffice();
        bench.links({});
        bench.now.wall -= 3600; // the clock was corrected a little
        QCOMPARE(bench.links({officeLink()}).place, Place::Office);
        bench.links({});
        bench.now.wall -= qint64(2) * 86400; // it was set back to get more days, or the date was wrong before
        QCOMPARE(bench.links({officeLink()}).place, Place::Checking);
        QVERIFY(bench.decide().access.links.isEmpty());
    }
    void anotherFloorIsRecognisedByItsOwnRouter()
    {
        Bench bench;
        bench.knowOffice();
        const auto floor = link(QStringLiteral("en0"), 1, QStringLiteral("10.20.8.9/23"), QStringLiteral("10.20.8.1"), QStringLiteral("00:00:5e:00:53:02"));
        QCOMPARE(bench.links({floor}).place, Place::Checking);
        bench.answer(Answer::Office);
        QCOMPARE(bench.decide().place, Place::Office);
        QCOMPARE(bench.links({officeLink()}).place, Place::Office); // and back again
    }

    // --- two connections ----------------------------------------------------
    void aPhoneNextToTheOfficeStaysClosed()
    {
        Bench bench;
        bench.knowOffice();
        auto decision = bench.links({officeLink(), phoneLink(false)});
        QCOMPARE(decision.place, Place::Office);
        QCOMPARE(decision.closedLinks, QStringList{QStringLiteral("en7")});
        QCOMPARE(decision.access.links.size(), 1);
        // The computer prefers the phone: say so instead of "outside the office".
        decision = bench.links({officeLink(QStringLiteral("10.20.1.30/23"), false), phoneLink(true)});
        bench.pass(6);
        decision = bench.decide();
        QCOMPARE(decision.place, Place::Outside);
        QCOMPARE(decision.why, Why::OtherConnection);
        QCOMPARE(decision.access.links.size(), 1); // the office itself still works
    }
    void methodWatchLoadsNothingInTheOffice()
    {
        Bench bench(Method::Watch);
        QVERIFY(bench.decide().block); // nothing is known yet
        QVERIFY(bench.links({officeLink()}).block);
        bench.answer(Answer::Office);
        auto decision = bench.decide();
        QVERIFY(!decision.block && decision.place == Place::Office && decision.access.links.isEmpty());
        // A phone closes everything here, and the person is told which connection does it.
        decision = bench.links({officeLink(), phoneLink(false)});
        QVERIFY(decision.block);
        bench.pass(6);
        decision = bench.decide();
        QCOMPARE(decision.place, Place::Outside);
        QCOMPARE(decision.why, Why::SecondConnection);
        QCOMPARE(decision.link, QStringLiteral("en7"));
        QVERIFY(!bench.links({officeLink()}).block);
        QVERIFY(bench.links({homeLink()}).block);
    }
    // A dock that was never used before, in an office the computer is in by
    // Wi-Fi: its router is a known one, but in the first moment only by number.
    void aDockAtAnotherDeskIsNotFelt()
    {
        const auto wifi = officeLink(QStringLiteral("10.20.1.30/23"), false);
        const auto dock = [](const QString& hardware) { return link(QStringLiteral("en8"), 12, QStringLiteral("10.20.1.77/23"), officeRouter, hardware); };
        for (const auto method : {Method::Exception, Method::Watch}) {
            const auto open = [&](const Decision& decision) { return method == Method::Watch ? !decision.block : decision.access.links.size() == 2; };
            Bench bench(method);
            bench.knowOffice();
            auto decision = bench.links({wifi, dock({})});
            QVERIFY(open(decision)); QCOMPARE(decision.place, Place::Office);
            QVERIFY(open(bench.links({wifi, dock(officeHardware)})));
            // It turns out to be another router with the same number.
            bench.links({wifi}); bench.links({wifi, dock({})});
            QVERIFY(!open(bench.links({wifi, dock(QStringLiteral("00:00:5e:00:53:55"))})));
            // Nobody can tell which router it is: that is good for seconds only.
            bench.links({wifi}); bench.links({wifi, dock({})}); bench.pass(3);
            QVERIFY(!open(bench.decide()));
            // And only next to a connection that is in the office now.
            bench.links({});
            QVERIFY(bench.links({homeLink(), dock({})}).place != Place::Office);
            QVERIFY(!open(bench.decide()));
        }
    }
    void methodWatchForgivesAShortAbsence()
    {
        Bench bench(Method::Watch);
        bench.knowOffice();
        QVERIFY(!bench.links({}).block); // Wi-Fi is changing its access point
        bench.pass(120);
        QVERIFY(!bench.decide().block);
        QVERIFY(bench.logic.nextMoment(bench.now) <= bench.now.running + 600 * 1000);
        bench.pass(600); // on the way home
        QVERIFY(bench.decide().block);
        QVERIFY(!bench.links({officeLink()}).block);
    }

    // --- by hand ------------------------------------------------------------
    void openedByHandEndsWithItsTime()
    {
        Bench bench;
        QVERIFY(!bench.logic.openByHand(15, QStringLiteral("portal"), bench.now)); // no connection
        bench.links({homeLink(), machines()}); bench.pass(6);
        QVERIFY(bench.logic.openByHand(15, QStringLiteral("portal"), bench.now));
        auto decision = bench.decide();
        QCOMPARE(decision.place, Place::Opened);
        QCOMPARE(decision.openUntil, bench.now.wall + 900);
        QCOMPARE(decision.openReason, QStringLiteral("portal"));
        QCOMPARE(decision.access.links.first().networks, QStringList{QStringLiteral("192.168.1.7")});
        QVERIFY(!decision.access.links.first().lasting && decision.access.neighbours.size() == 1);
        bench.pass(899);
        QCOMPARE(bench.decide().place, Place::Opened);
        QVERIFY(bench.logic.nextMoment(bench.now) <= bench.now.running + 1000);
        bench.pass(1);
        QCOMPARE(bench.decide().place, Place::Outside);
    }
    void openedByHandCannotBeStretchedWithTheClock()
    {
        Bench bench;
        bench.links({homeLink()});
        bench.logic.openByHand(100000, QStringLiteral("client"), bench.now);
        QCOMPARE(bench.decide().openUntil, bench.now.wall + 8 * 3600); // eight hours at most
        bench.now.running += qint64(8) * 3600 * 1000; // the clock on the wall was stopped
        QVERIFY(bench.decide().access.links.isEmpty());
    }
    void openedByHandHoldsForItsNetworkOnly()
    {
        Bench bench;
        bench.links({homeLink()});
        bench.logic.openByHand(60, QStringLiteral("vpn"), bench.now);
        bench.links({}); bench.pass(300); // the lid was closed for five minutes
        QCOMPARE(bench.links({homeLink()}).place, Place::Opened);
        const auto phone = link(QStringLiteral("en0"), 1, QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"));
        QVERIFY(bench.links({phone}).access.links.isEmpty());
    }
    void openedByHandDoesNotGoToAnotherHomeWithTheSameNumbers()
    {
        Bench bench;
        auto home = homeLink();
        home.hardware.clear();
        bench.links({home});
        bench.logic.openByHand(60, QStringLiteral("other"), bench.now); // before the router is known
        QCOMPARE(bench.links({homeLink()}).place, Place::Opened); // the same stay, however long the lookup takes
        bench.links({}); bench.pass(60);
        QCOMPARE(bench.links({homeLink()}).place, Place::Opened); // and known again from then on
        auto neighbour = homeLink();
        neighbour.addresses = QStringList{QStringLiteral("192.168.1.31/24")};
        neighbour.hardware = QStringLiteral("00:00:5e:00:53:98");
        bench.links({});
        QVERIFY(bench.links({neighbour}).access.links.isEmpty());
        // A router that never becomes known gets the benefit of the doubt for a moment only.
        neighbour.hardware.clear();
        bench.links({}); bench.links({neighbour}); bench.pass(3);
        QVERIFY(bench.decide().access.links.isEmpty());
    }
    void aConnectedVpnEndsAnOpeningButNotTheOneForSupport()
    {
        Bench bench;
        bench.links({homeLink()});
        bench.logic.openByHand(60, QStringLiteral("vpn"), bench.now);
        QVERIFY(bench.logic.closeByHand(false));
        QVERIFY(bench.decide().access.links.isEmpty());
        bench.logic.openEverywhere(bench.now.wall + 86400, QStringLiteral("support"), bench.now);
        QVERIFY(!bench.logic.closeByHand(false));
        auto decision = bench.links({link(QStringLiteral("en3"), 3, QStringLiteral("10.9.8.7/24"), QStringLiteral("10.9.8.1"), {})});
        QCOMPARE(decision.place, Place::Opened);
        QVERIFY(!decision.block);
        bench.pass(86400);
        QVERIFY(bench.decide().block);
    }

    // --- a restart ------------------------------------------------------------
    void theStateSurvivesTheServiceButAnOpeningNotTheComputer()
    {
        Bench bench;
        bench.knowOffice();
        const auto state = QJsonDocument::fromJson(QJsonDocument(bench.logic.save()).toJson()).object();
        Bench again;
        again.now = bench.now;
        again.logic.load(state, QStringLiteral("boot-2"), again.now);
        // Loaded together with the saved block, before any connection is known.
        QCOMPARE(again.logic.savedAccess().links.size(), 1);
        QCOMPARE(again.logic.savedAccess().links.first().networks, QStringList{QStringLiteral("10.20.0.0/16")});
        QCOMPARE(again.links({officeLink()}).place, Place::Office);

        Bench home;
        home.links({homeLink()});
        home.logic.openByHand(60, QStringLiteral("vpn"), home.now);
        const auto opened = home.logic.save();
        Bench same; same.now = home.now; same.now.running = 5; // the running clock of a new process may differ
        same.logic.load(opened, QStringLiteral("boot-1"), same.now);
        QCOMPARE(same.links({homeLink()}).place, Place::Opened);
        Bench other; other.now = home.now;
        other.logic.load(opened, QStringLiteral("boot-2"), other.now);
        QVERIFY(other.links({homeLink()}).access.links.isEmpty());
    }
    void aStateFullOfNonsenseOpensNothing()
    {
        const auto state = QJsonDocument::fromJson("{\"memory\":[{\"router\":\"10.20.0.1\",\"hardware\":\"\",\"provenAt\":1700000000},7,\"x\"],"
            "\"offices\":[{\"name\":\"en0\",\"id\":\"1\",\"router\":\"10.20.0.1\",\"hardware\":\"00:00:5e:00:53:01\",\"networks\":[\"0.0.0.0/0\"]},"
            "{\"id\":\"x\"}],\"hand\":{\"until\":\"soon\",\"everywhere\":true}}").object();
        Bench bench;
        bench.logic.load(state, QStringLiteral("boot-1"), bench.now);
        QVERIFY(bench.logic.savedAccess().links.isEmpty()); // nothing was proven behind that router
        QVERIFY(bench.links({officeLink()}).access.links.isEmpty());
        QVERIFY(bench.decide().block);
    }
};

QTEST_APPLESS_MAIN(OfficeTest)
#include "OfficeTest.moc"
