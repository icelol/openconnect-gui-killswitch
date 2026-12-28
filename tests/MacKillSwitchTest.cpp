// SPDX-License-Identifier: GPL-2.0-or-later
#include "NetworkGuard.h"
#include "FakePf.h"
#include "MacDnsBootstrap.h"
#include "MacPfStates.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QTemporaryDir>
#include <QtTest>
#include <netdb.h>
#include <QtEndian>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <stdexcept>
#include <thread>
#include <unistd.h>

namespace {
NetworkGuard::Policy policy()
{
    NetworkGuard::Policy p;
    p.host = "vpn.example.test";
    p.addresses = {"203.0.113.10", "2001:db8::10"};
    p.port = 8443;
    p.udpPorts = {443, 8443};
    return p;
}

// What a test DNS server does before its mode applies: the first "errors"
// questions get the reply code "code" (2 SERVFAIL, 5 REFUSED; -1 = every
// question), the first "dropped" questions are lost, and every reply waits
// "delayMs"; the IPv4 and IPv6 answers wait "delayV4Ms"/"delayV6Ms" longer.
struct DnsTrouble { int errors = 0; int code = 2; int dropped = 0; int delayMs = 0; int delayV4Ms = 0; int delayV6Ms = 0; };

// A DNS server on 127.0.0.1 for the client under test. It answers from its
// own thread, because the client blocks its caller until it is done.
class DnsResponder {
public:
    enum Mode { Answer, Silent, WrongId, WrongSource, NoSuchName };
    using Trouble = DnsTrouble;
    explicit DnsResponder(Mode mode, QStringList v4 = {"203.0.113.80"}, QStringList v6 = {"2001:db8::80"}, Trouble trouble = {})
        : m_mode(mode), m_v4(std::move(v4)), m_v6(std::move(v6)), m_trouble(trouble)
    {
        m_fd = bound();
        m_other = bound();
        sockaddr_in name{}; socklen_t length = sizeof(name);
        ::getsockname(m_fd, reinterpret_cast<sockaddr*>(&name), &length);
        m_port = ntohs(name.sin_port);
        m_thread = std::thread([this] { run(); });
    }
    ~DnsResponder()
    {
        m_stop = true;
        m_thread.join();
        ::close(m_fd); ::close(m_other);
    }
    quint16 port() const { return m_port; }
    int questions() const { return m_questions; }
    MacDnsBootstrap::Endpoint endpoint() const { return {"127.0.0.1", m_port}; }

private:
    static int bound()
    {
        const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in name{};
        name.sin_family = AF_INET; name.sin_len = sizeof(name);
        name.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd, reinterpret_cast<sockaddr*>(&name), sizeof(name));
        return fd;
    }
    struct Due { qint64 at; QByteArray reply; sockaddr_in to; };
    void run()
    {
        QElapsedTimer clock; clock.start();
        QList<Due> due;
        while (!m_stop) {
            for (auto it = due.begin(); it != due.end();) {
                if (it->at > clock.elapsed()) { ++it; continue; }
                ::sendto(m_mode == WrongSource ? m_other : m_fd, it->reply.constData(), size_t(it->reply.size()), 0,
                    reinterpret_cast<sockaddr*>(&it->to), sizeof(it->to));
                it = due.erase(it);
            }
            pollfd watched{m_fd, POLLIN, 0};
            if (::poll(&watched, 1, 5) <= 0) continue;
            char buffer[512];
            sockaddr_in from{}; socklen_t length = sizeof(from);
            const auto size = ::recvfrom(m_fd, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&from), &length);
            if (size < 17) continue;
            const int number = ++m_questions;
            if (m_mode == Silent || number <= m_trouble.dropped) continue;
            QByteArray reply(buffer, qsizetype(size));
            const auto type = qFromBigEndian<quint16>(reply.constData() + reply.size() - 4);
            const bool failing = m_trouble.errors < 0 || number - m_trouble.dropped <= m_trouble.errors;
            reply[2] = char(reply[2] | 0x80);
            reply[3] = char(0x80 | (failing ? m_trouble.code : m_mode == NoSuchName ? 3 : 0));
            if (m_mode == WrongId) reply[1] = char(reply[1] + 1);
            int records = 0;
            if (m_mode != NoSuchName && !failing)
                for (const auto& text : type == 1 ? m_v4 : type == 28 ? m_v6 : QStringList{}) {
                    const QHostAddress address(text);
                    reply += QByteArray::fromHex(type == 1 ? "c00c000100010000001e0004" : "c00c001c00010000001e0010");
                    if (type == 1) {
                        char bytes[4]; qToBigEndian<quint32>(address.toIPv4Address(), bytes); reply.append(bytes, 4);
                    } else {
                        const auto bytes = address.toIPv6Address(); reply.append(reinterpret_cast<const char*>(bytes.c), 16);
                    }
                    ++records;
                }
            qToBigEndian<quint16>(quint16(records), reply.data() + 6);
            due << Due{clock.elapsed() + m_trouble.delayMs + (type == 1 ? m_trouble.delayV4Ms : type == 28 ? m_trouble.delayV6Ms : 0), reply, from};
        }
    }
    Mode m_mode;
    QStringList m_v4, m_v6;
    Trouble m_trouble;
    int m_fd = -1, m_other = -1;
    quint16 m_port = 0;
    std::atomic<bool> m_stop{false};
    std::atomic<int> m_questions{0};
    std::thread m_thread;
};

int openDescriptors()
{
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) count += ::fcntl(fd, F_GETFD) != -1;
    return count;
}

QStringList savedAddresses(const QString& bootPath, bool* enabled = nullptr)
{
    NetworkGuard::Policy saved; bool on = false; QString error;
    if (!NetworkGuard::readBootPolicy(bootPath, saved, on, error)) return {"unreadable: " + error};
    if (enabled) *enabled = on;
    return saved.addresses;
}
}

class MacKillSwitchTest : public QObject {
    Q_OBJECT
private slots:
    void blockWithoutProfileAndSwitchGatewaysWithoutFailOpen()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY2(guard.arm(QUrl(), error), qPrintable(error));
        QVERIFY(pf.installed.contains("ocgui_ks_block"));
        QVERIFY(!pf.installed.contains("ocgui_ks_gateway"));
        QVERIFY(guard.prepareConnection(QUrl("https://203.0.113.21:9443"), error));
        QVERIFY(pf.installed.contains("203.0.113.21"));
        QVERIFY(guard.prepareConnection(QUrl("https://203.0.113.22:8443"), error));
        QVERIFY(pf.installed.contains("203.0.113.22"));
        QVERIFY(!pf.installed.contains("203.0.113.21"));
        QCOMPARE(pf.calls.count("-E"), 1);
        QVERIFY(!pf.calls.contains("-d"));
        QVERIFY(!pf.calls.contains("-X 123456"));
        QVERIFY(guard.isArmed());
    }

    // Changed in 1.3.3 (D1): the bootstrap is used only by a block that is
    // already active. Enabling from OFF resolves before anything is blocked
    // (see enablingResolvesTheNameBeforeAnythingIsBlocked), and a lookup
    // without an answer is an error with a code, no longer a silent success.
    void rootOnlyDnsBootstrapIsRemovedOnSuccessFailureAndCancel()
    {
        for (int mode = 0; mode != 3; ++mode) {
            QTemporaryDir directory; FakePf pf; QString error, code;
            bool queriedWhileBlocked = false;
            NetworkGuard* active = nullptr;
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"),
                directory.filePath("boot.json"), {},
                [&](const QString& host, const QStringList& servers, QString&) {
                    queriedWhileBlocked = host == "vpn.example.test" && servers == QStringList{"192.0.2.53"}
                        && pf.installed.contains("ocgui_ks_dns") && pf.installed.contains("ocgui_ks_block")
                        && (pf.installed.contains("user = root") || pf.installed.contains("user = 0"));
                    if (mode == 2) active->requestEnabled(false);
                    return mode == 0 ? QStringList{"203.0.113.30"} : QStringList{};
                }, {"192.0.2.53"});
            active = &guard;
            QVERIFY2(guard.arm(QUrl(), error), qPrintable(error)); // the block exists, no server yet
            QCOMPARE(guard.arm(QUrl("https://vpn.example.test"), error, &code), mode != 1);
            QCOMPARE(code, mode == 1 ? QString("gateway-unresolved-blocked") : QString());
            QVERIFY(queriedWhileBlocked);
            QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
            QVERIFY(pf.installed.contains("ocgui_ks_block"));
            QVERIFY(guard.isArmed()); // an unanswered lookup never opens the network
            QCOMPARE(pf.installed.contains("203.0.113.30"), mode == 0);
            QFile state(directory.filePath("state.json")); QVERIFY(state.open(QIODevice::ReadOnly));
            QVERIFY(!state.readAll().contains("ocgui_ks_dns"));
            QVERIFY(!pf.calls.contains("-d"));
            QVERIFY(guard.disable(error));
        }
    }

    void dnsBootstrapRulesKeepOtherTrafficBlockedAndValidateAddresses()
    {
        QString error;
        const auto text = NetworkGuard::dnsBootstrapRules(policy(), {"192.0.2.53", "2001:db8::53"}, error);
        QVERIFY2(!text.isEmpty(), qPrintable(error));
        QCOMPARE(parse(text.toUtf8()).exitCode, 0);
        QCOMPARE(text.count("port 53 user 0"), 4);
        QVERIFY(text.endsWith("label \"ocgui_ks_block\"\n"));
        QVERIFY(NetworkGuard::dnsBootstrapRules(policy(), {"dns.invalid; pass quick all"}, error).isEmpty());
        QVERIFY(!NetworkGuard::rules(policy(), error).contains("ocgui_ks_dns"));
    }

    void ikeIsOpenForItsSessionAndNoLonger()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto boot = directory.filePath("boot.json");
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        const QUrl gateway("https://203.0.113.20");
        QVERIFY(guard.arm(gateway, error));
        const auto rule = [&](const char* address, int port) {
            const auto result = parse(QStringLiteral("pass out quick inet proto udp from any to %1 port %2 user 0 keep state (if-bound) label \"ocgui_ks_ike\"\n").arg(address).arg(port).toUtf8());
            return result.exitCode ? QStringLiteral("not a rule") : result.output.trimmed();
        };
        const auto closed = pf.installed;
        QVERIFY(!closed.contains("ocgui_ks_ike"));
        QFile saved(boot); QVERIFY(saved.open(QIODevice::ReadOnly)); const auto before = saved.readAll(); saved.close();
        QVERIFY2(guard.allowIke(error), qPrintable(error));
        for (const int port : {500, 4500}) QVERIFY2(pf.installed.contains(rule("203.0.113.20", port)), qPrintable(pf.installed));
        QCOMPARE(pf.installed.count("ocgui_ks_ike"), 2);
        QVERIFY(pf.installed.trimmed().endsWith("label \"ocgui_ks_block\""));
        // The next start knows nothing of it.
        QVERIFY(saved.open(QIODevice::ReadOnly)); QCOMPARE(saved.readAll(), before); saved.close();
        // Enabling again, or a second attempt, does not take it from the session.
        QVERIFY(guard.arm(gateway, error)); QCOMPARE(pf.installed.count("ocgui_ks_ike"), 2);
        // The session goes on over OpenConnect: only this is taken back.
        QVERIFY2(guard.allowIke(error, false), qPrintable(error)); QCOMPARE(pf.installed, closed);
        QVERIFY(guard.allowIke(error)); QCOMPARE(pf.installed.count("ocgui_ks_ike"), 2);
        QVERIFY(guard.lockTunnel(error));
        QCOMPARE(pf.installed, closed);
        // A block that is loaded while the session runs has it from the start.
        QVERIFY(guard.disable(error)); guard.requestEnabled(false);
        QVERIFY(guard.allowIke(error)); QVERIFY(!pf.installed.contains("ocgui_ks_ike"));
        guard.requestEnabled(true); QVERIFY2(guard.arm(gateway, error), qPrintable(error));
        QCOMPARE(pf.installed.count("ocgui_ks_ike"), 2);
        QVERIFY(guard.prepareConnection(gateway, error)); // the next Connect begins without it
        QVERIFY(guard.lockTunnel(error)); QVERIFY(!pf.installed.contains("ocgui_ks_ike"));

        auto p = policy(); p.ike = true; p.addresses = QStringList{"203.0.113.20", "2001:db8::20"};
        const auto text = NetworkGuard::rules(p, error);
        QCOMPARE(text.count("ocgui_ks_ike"), 2); // IPv4 only
        MacPfStates::State state; state.remote = QHostAddress("203.0.113.20"); state.family = 2;
        state.interfaceName = "en0"; state.direction = 2; state.protocol = 17; state.remotePort = 4500;
        QVERIFY(MacPfStates::permitted(state, p, true)); QVERIFY(!MacPfStates::permitted(state, p, false));
        state.remotePort = 501; QVERIFY(!MacPfStates::permitted(state, p, true));
        state.remotePort = 500; p.ike = false; QVERIFY(!MacPfStates::permitted(state, p, true));
    }

    void negotiatedGatewayAndPortArePinnedForOnlyTheCurrentSession()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), {}, {},
            [](const QString&, const QStringList&, QString&) { return QStringList{"203.0.113.40"}; },
            {"192.0.2.53"});
        QVERIFY(guard.arm(QUrl("https://203.0.113.20"), error));
        struct addrinfo hints{}; hints.ai_socktype = SOCK_STREAM;
        struct addrinfo* addresses = nullptr;
        QCOMPARE(guard.resolve("gateway.example.test", "9443", &hints, &addresses), 0);
        QVERIFY(addresses); freeaddrinfo(addresses);
        QVERIFY(pf.installed.contains("203.0.113.20"));
        QVERIFY(pf.installed.contains("203.0.113.40"));
        QVERIFY(pf.installed.contains("ocgui_ks_endpoint"));
        QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
        QVERIFY(guard.allowDtlsPort(443, error));
        const auto udp443 = parse("pass out quick inet proto udp from any to 203.0.113.40 port 443 user 0 keep state (if-bound) label \"ocgui_ks_endpoint\"\n");
        QCOMPARE(udp443.exitCode, 0);
        QVERIFY2(pf.installed.contains(udp443.output.trimmed()), qPrintable(pf.installed));
        NetworkGuard::Policy p = policy();
        p.sessionEndpoints << NetworkGuard::Endpoint{"gateway.example.test", {"203.0.113.40"}, 9443, {9443}};
        MacPfStates::State state; state.remote = QHostAddress("203.0.113.40");
        state.interfaceName = "en0"; state.direction = 2; state.protocol = 6; state.remotePort = 9443;
        QVERIFY(MacPfStates::permitted(state, p, true));
        QVERIFY(!MacPfStates::permitted(state, p, false));
        state.remotePort = 443; QVERIFY(!MacPfStates::permitted(state, p, true));
        QVERIFY(guard.lockTunnel(error));
        QVERIFY(!pf.installed.contains("203.0.113.40"));
        QVERIFY(pf.installed.contains("203.0.113.20"));
        QVERIFY(guard.isArmed());
    }

    void stalePfReferenceDoesNotPreventOffOrServiceRestart()
    {
        for (const auto& message : {QString("pfctl: DIOCSTOPREF: Invalid argument"),
                QString("pfctl: DIOCSTOPREF: No such file or directory"), QString("pfctl: pf not enabled"),
                QString("No ALTQ support in kernel\nALTQ related functions disabled\npfctl: pf: token invalid\n")}) {
            QTemporaryDir directory;
            FakePf pf;
            QString error;
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
            QVERIFY(guard.arm(QUrl("https://203.0.113.10"), error));
            pf.releaseFails = true; pf.releaseError = message;
            if (message.endsWith("pf not enabled")) pf.enabled = false;
            QVERIFY2(guard.disable(error), qPrintable(error));
            QVERIFY(!guard.isArmed()); QVERIFY(pf.installed.isEmpty());
            QVERIFY(!QFile::exists(directory.filePath("state.json")));
            QCOMPARE(pf.enabled, !message.endsWith("pf not enabled"));
            QVERIFY(guard.restore(error));
        }
    }
    void serviceRestartRecoversPersistedOffWithInvalidToken()
    {
        QTemporaryDir directory;
        FakePf pf;
        QString error;
        const auto state = directory.filePath("state.json");
        const auto boot = directory.filePath("boot.json");
        {
            NetworkGuard oldService(std::ref(pf), state, boot);
            QVERIFY(oldService.armPinned(policy(), error));
            pf.releaseFails = true;
            QVERIFY(!oldService.disable(error));
            QVERIFY(QFile::exists(state));
            bool enabled = true;
            auto cached = policy();
            QVERIFY(NetworkGuard::readBootPolicy(boot, cached, enabled, error));
            QVERIFY(!enabled);
        }
        pf.releaseError = "No ALTQ support in kernel\nALTQ related functions disabled\npfctl: pf: token invalid\n";
        NetworkGuard service(std::ref(pf), state, boot);
        QVERIFY2(service.restoreBootProtection(error), qPrintable(error));
        QVERIFY(!service.isArmed());
        QVERIFY(!QFile::exists(state));
        QVERIFY(pf.installed.isEmpty());
        QVERIFY(pf.enabled); // An absent own reference must not disable foreign references.
        const auto calls = pf.calls.count("-X 123456");
        QVERIFY(service.restoreBootProtection(error));
        QCOMPARE(pf.calls.count("-X 123456"), calls);
        QVERIFY(!pf.calls.contains("-d"));
    }
    void corruptRecoveryJournalCannotPreventExplicitOff()
    {
        for (const auto& damaged : {
                 QByteArray("{\"schema\":1,"),
                 QByteArray("{\"schema\":1,\"armed\":true,\"token\":\"invalid\"}"),
                 QByteArray("{\"schema\":1,\"armed\":true,\"token\":\"123456\",\"host\":\"\"}")}) {
            QTemporaryDir directory; FakePf pf; QString error;
            const auto state = directory.filePath("state.json");
            const auto boot = directory.filePath("boot.json");
            {
                NetworkGuard oldService(std::ref(pf), state, boot);
                QVERIFY(oldService.armPinned(policy(), error));
            }
            QFile file(state); QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            QCOMPARE(file.write(damaged), damaged.size()); file.close();
            NetworkGuard service(std::ref(pf), state, boot);
            QVERIFY(!service.restoreBootProtection(error));
            QVERIFY(!service.isArmed()); // Failed reads never commit partial fields.
            QVERIFY2(service.disable(error), qPrintable(error));
            QVERIFY(error.isEmpty());
            QVERIFY(pf.installed.isEmpty()); QVERIFY(!service.isArmed());
            QVERIFY(!QFile::exists(state));
            QVERIFY(!pf.calls.contains("-X 123456")); // Cannot trust a damaged token.
            QVERIFY(pf.enabled); // Unknown references and other clients remain intact.
            const auto backups = QDir(directory.path()).entryList({"state.json.corrupt.*"}, QDir::Files);
            QCOMPARE(backups.size(), 1);
            QFile backup(directory.filePath(backups.first())); QVERIFY(backup.open(QIODevice::ReadOnly));
            QCOMPARE(backup.readAll(), damaged);
            QCOMPARE(backup.permissions() & (QFile::ReadGroup | QFile::WriteGroup | QFile::ReadOther | QFile::WriteOther), QFile::Permissions{});
            NetworkGuard restarted(std::ref(pf), state, boot);
            QVERIFY2(restarted.restoreBootProtection(error), qPrintable(error));
            QVERIFY(!restarted.isArmed());
        }
    }
    void corruptBootPolicyIsPreservedAndReplacedByExplicitOff()
    {
        for (const bool retainJournal : {false, true}) {
            QTemporaryDir directory; FakePf pf; QString error;
            const auto state = directory.filePath("state.json");
            const auto boot = directory.filePath("boot.json");
            {
                NetworkGuard oldService(std::ref(pf), state, boot);
                QVERIFY(oldService.armPinned(policy(), error));
            }
            if (!retainJournal) QVERIFY(QFile::remove(state));
            const QByteArray damaged("{\"schema\":1,\"enabled\":true,");
            QFile file(boot); QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            QCOMPARE(file.write(damaged), damaged.size()); file.close();
            NetworkGuard service(std::ref(pf), state, boot);
            QVERIFY(!service.restoreBootProtection(error));
            QVERIFY2(service.disable(error), qPrintable(error));
            QVERIFY(error.isEmpty()); QVERIFY(pf.installed.isEmpty());
            QCOMPARE(pf.calls.contains("-X 123456"), retainJournal);
            QCOMPARE(pf.enabled, !retainJournal); // Only an intact journal owns its token.
            bool enabled = true; NetworkGuard::Policy restored;
            QVERIFY(NetworkGuard::readBootPolicy(boot, restored, enabled, error));
            QVERIFY(!enabled); QCOMPARE(restored.host, QString("unconfigured.invalid"));
            const auto backups = QDir(directory.path()).entryList({"boot.json.corrupt.*"}, QDir::Files);
            QCOMPARE(backups.size(), 1);
            QFile backup(directory.filePath(backups.first())); QVERIFY(backup.open(QIODevice::ReadOnly));
            QCOMPARE(backup.readAll(), damaged);
            NetworkGuard restarted(std::ref(pf), state, boot);
            QVERIFY(restarted.restoreBootProtection(error)); QVERIFY(!restarted.isArmed());
        }
    }
    void ofFilesDamagedAgainAndAgainThreeCopiesStay()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto state = directory.filePath("state.json");
        const auto boot = directory.filePath("boot.json");
        for (int time = 1; time <= 6; ++time) {
            {
                NetworkGuard oldService(std::ref(pf), state, boot);
                QVERIFY2(oldService.armPinned(policy(), error), qPrintable(error));
            }
            for (const auto& path : {state, boot}) {
                QFile file(path); QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
                file.write("{\"schema\":1,\"damaged\":" + QByteArray::number(time) + ',');
            }
            NetworkGuard service(std::ref(pf), state, boot);
            QVERIFY(!service.restoreBootProtection(error));
            QVERIFY2(service.disable(error), qPrintable(error));
            QTest::qSleep(20); // the copies are told apart by when they were set aside
        }
        for (const auto name : {"state.json", "boot.json"}) {
            QStringList kept;
            for (const auto& copy : QDir(directory.path()).entryInfoList({QLatin1String(name) + ".corrupt.*"}, QDir::Files)) {
                QFile file(copy.filePath()); QVERIFY(file.open(QIODevice::ReadOnly));
                kept << QString::fromLatin1(file.readAll());
            }
            kept.sort();
            QCOMPARE(kept, (QStringList{"{\"schema\":1,\"damaged\":4,", "{\"schema\":1,\"damaged\":5,", "{\"schema\":1,\"damaged\":6,"}));
        }
    }
    void exactStateDeletionRespectsOriginalDirectionAndPorts()
    {
        for (const auto family : {2, 30}) for (const auto direction : {1, 2}) {
            QByteArray wire(297, '\0');
            std::memcpy(wire.data() + 8, "en0", 4);
            wire[24] = '\x0a'; wire[27] = '\x02';
            wire[72] = '\xcb'; wire[75] = '\x0a';
            qToBigEndian<quint16>(49152, wire.data() + 40);
            qToBigEndian<quint16>(443, wire.data() + 88);
            wire[282] = family; wire[284] = 6; wire[285] = direction;
            MacPfStates::State state;
            QString error;
            QVERIFY(MacPfStates::decode(wire, state, error));
            const auto request = MacPfStates::killRequest(state, error);
            QCOMPARE(request.size(), 216);
            QCOMPARE(request.mid(136, 4), QByteArray("en0\0", 4));
            const int source = direction == 2 ? 24 : 72, destination = direction == 2 ? 72 : 24;
            QCOMPARE(request.mid(8, 16), wire.mid(source, 16));
            QCOMPARE(request.mid(72, 16), wire.mid(destination, 16));
            QCOMPARE(request.mid(24, 16), QByteArray(family == 2 ? 4 : 16, '\xff') + QByteArray(family == 2 ? 12 : 0, '\0'));
            QCOMPARE(request.mid(88, 16), request.mid(24, 16));
            QCOMPARE(request.mid(60, 2), wire.mid(source + 16, 2));
            QCOMPARE(request.mid(62, 2), wire.mid(source + 16, 2));
            QCOMPARE(request.mid(124, 2), wire.mid(destination + 16, 2));
            QCOMPARE(request[64], '\x02'); QCOMPARE(request[128], '\x02');
        }
    }

    void selectiveStatePolicyPreservesOnlyApprovedConnections()
    {
        auto p = policy();
        p.interfaceName = "utun42"; p.ipv4 = "10.23.0.2"; p.ipv6 = "2001:db8:1::2";
        MacPfStates::State state;
        state.interfaceName = "lo0"; state.local = QHostAddress("127.0.0.1"); state.remote = QHostAddress("127.0.0.1");
        QVERIFY(MacPfStates::permitted(state, p, false));
        state.interfaceName = "en0";
        QVERIFY(!MacPfStates::permitted(state, p, false));
        state.interfaceName = "utun42"; state.local = QHostAddress(p.ipv4); state.remote = QHostAddress("1.1.1.1");
        QVERIFY(MacPfStates::permitted(state, p, false));
        state.interfaceName = "utun43";
        QVERIFY(!MacPfStates::permitted(state, p, true));
        state.interfaceName = "all";
        QVERIFY(!MacPfStates::permitted(state, p, true));
        state.interfaceName = "en0"; state.local = QHostAddress("192.168.0.2"); state.remote = QHostAddress(p.addresses.first());
        state.direction = 2; state.protocol = 6; state.remotePort = p.port;
        QVERIFY(!MacPfStates::permitted(state, p, false)); // Old state cannot prove root ownership.
        QVERIFY(MacPfStates::permitted(state, p, true));
        state.remotePort = 80;
        QVERIFY(!MacPfStates::permitted(state, p, true));
        state.protocol = 17; state.remotePort = 443;
        QVERIFY(MacPfStates::permitted(state, p, true));
        state.direction = 1;
        QVERIFY(!MacPfStates::permitted(state, p, true));
    }

    void stateAbiDecoderHandlesBothFamiliesAndRejectsUnknownLayouts()
    {
        QByteArray wire(297, '\0');
        std::memcpy(wire.data() + 8, "en0", 4);
        qToBigEndian<quint32>(0xc0a80002, reinterpret_cast<uchar*>(wire.data() + 24));
        qToBigEndian<quint32>(0xcb00710a, reinterpret_cast<uchar*>(wire.data() + 72));
        qToBigEndian<quint16>(50000, reinterpret_cast<uchar*>(wire.data() + 40));
        qToBigEndian<quint16>(443, reinterpret_cast<uchar*>(wire.data() + 88));
        wire[282] = 2; wire[284] = 6; wire[285] = 2;
        QString error;
        MacPfStates::State state;
        QVERIFY(MacPfStates::decode(wire, state, error));
        QCOMPARE(state.local, QHostAddress("192.168.0.2")); QCOMPARE(state.remote, QHostAddress("203.0.113.10"));
        QCOMPARE(state.localPort, quint16(50000)); QCOMPARE(state.remotePort, quint16(443));
        const auto local = QHostAddress("2001:db8:1::2").toIPv6Address();
        const auto remote = QHostAddress("2001:db8::10").toIPv6Address();
        std::memcpy(wire.data() + 24, local.c, 16); std::memcpy(wire.data() + 72, remote.c, 16); wire[282] = 30;
        QVERIFY(MacPfStates::decode(wire, state, error));
        QCOMPARE(state.local, QHostAddress("2001:db8:1::2"));
        QVERIFY(!MacPfStates::decode(wire.left(296), state, error));
        wire[282] = 99;
        QVERIFY(!MacPfStates::decode(wire, state, error));
    }
    void freshInstallCanBeOffWithoutDnsOrCachedAddresses()
    {
        QTemporaryDir directory;
        NetworkGuard::Policy initial;
        initial.host = "not-resolved.invalid";
        QString error;
        const auto path = directory.filePath("boot.json");
        QVERIFY(NetworkGuard::writeBootPolicy(path, initial, false, error));
        NetworkGuard::Policy cached;
        bool enabled = true;
        QVERIFY(NetworkGuard::readBootPolicy(path, cached, enabled, error));
        QVERIFY(!enabled);
        QVERIFY(cached.addresses.isEmpty());
        QCOMPARE(cached.host, initial.host);
        QVERIFY(NetworkGuard::writeBootPolicy(path, initial, true, error));
        QVERIFY(NetworkGuard::readBootPolicy(path, cached, enabled, error));
        QVERIFY(enabled);
        const auto blocked = NetworkGuard::rules(cached, error);
        QVERIFY(blocked.contains("block drop quick all"));
        FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY2(guard.armPinned(cached, error), qPrintable(error));
        QVERIFY2(guard.verify(error), qPrintable(error));
        QVERIFY(guard.disable(error));
        QVERIFY(!blocked.contains("ocgui_ks_gateway"));
    }

    void atomicStorageCanReplaceExistingReadOnlyFile()
    {
        QTemporaryDir directory;
        const auto path = directory.filePath("boot.json");
        QString error;
        auto cached = policy();
        QVERIFY(NetworkGuard::writeBootPolicy(path, cached, false, error));
        QVERIFY(QFile::setPermissions(path, QFile::ReadOwner));
        QVERIFY2(NetworkGuard::writeBootPolicy(path, cached, true, error), qPrintable(error));
        bool enabled = false;
        QVERIFY(NetworkGuard::readBootPolicy(path, cached, enabled, error));
        QVERIFY(enabled);
        QCOMPARE(QFileInfo(path).permissions() & (QFile::ReadGroup | QFile::WriteGroup | QFile::ReadOther | QFile::WriteOther), QFile::Permissions{});
    }

    void disabledGuardDoesNotBreakInFlightConnectionOrRearm()
    {
        QTemporaryDir directory;
        FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error;
        QVERIFY(guard.armPinned(policy(), error));
        QVERIFY(guard.disable(error));
        const auto calls = pf.calls.size();
        QVERIFY(guard.prepareConnection(QUrl("https://vpn.example.test:8443"), error));
        QVERIFY(guard.arm(QUrl("https://vpn.example.test:8443"), error));
        QVERIFY(guard.allowDtlsPort(443, error));
        QVERIFY(guard.attachTunnel("utun42", "10.23.0.2", {}, error));
        QVERIFY(guard.lockTunnel(error));
        QCOMPARE(pf.calls.size(), calls);
        QVERIFY(pf.installed.isEmpty());
        QVERIFY(!guard.isArmed());
        struct addrinfo hints{};
        hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
        struct addrinfo* result = nullptr;
        QCOMPARE(guard.resolve("127.0.0.1", "443", &hints, &result), 0);
        QVERIFY(result);
        freeaddrinfo(result);
    }

    void connectUsesArmedEndpointWithoutDnsRouteGateOrAnotherArm()
    {
        QTemporaryDir directory;
        FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error;
        QVERIFY(guard.armPinned(policy(), error));
        QVERIFY(guard.prepareConnection(QUrl("https://vpn.example.test:8443"), error));
        QCOMPARE(pf.calls.count("-E"), 1);
        QCOMPARE(pf.calls.count(":prune-states"), 1);
        QVERIFY(guard.prepareConnection(QUrl("https://203.0.113.11:8443"), error));
        QVERIFY(pf.installed.contains("203.0.113.11"));
        QVERIFY(guard.isArmed());
    }

    void delayedBootWorkerRespectsMostRecentOff()
    {
        QTemporaryDir directory;
        FakePf pf;
        const auto bootPath = directory.filePath("boot.json");
        const auto statePath = directory.filePath("state.json");
        NetworkGuard gui(std::ref(pf), statePath, bootPath);
        NetworkGuard boot(std::ref(pf), statePath, bootPath);
        QString error;
        QVERIFY(gui.armPinned(policy(), error));
        QVERIFY(gui.disable(error));
        const auto acquisitions = pf.calls.count("-E");
        QVERIFY(boot.restoreBootProtection(error));
        QVERIFY(!boot.isArmed());
        QVERIFY(pf.installed.isEmpty());
        QCOMPARE(pf.calls.count("-E"), acquisitions);
    }

    void guiAdoptsGuardArmedAfterItStarted()
    {
        QTemporaryDir directory;
        FakePf pf;
        const auto path = directory.filePath("state.json");
        NetworkGuard gui(std::ref(pf), path);
        NetworkGuard boot(std::ref(pf), path);
        auto cached = policy();
        cached.host = "never-resolve.invalid";
        QString error;
        QVERIFY(boot.armPinned(cached, error));
        QVERIFY(gui.arm(QUrl("https://never-resolve.invalid:8443"), error));
        QVERIFY(gui.isArmed());
        QCOMPARE(pf.calls.count("-E"), 1);
        QCOMPARE(pf.calls.count(":prune-states"), 1);
        const auto before = pf.calls.count("-a " + NetworkGuard::anchor() + " -f -");
        NetworkGuard inspection(std::ref(pf), path);
        QVERIFY(inspection.verifySavedState(error));
        QCOMPARE(pf.calls.count("-a " + NetworkGuard::anchor() + " -f -"), before);
    }

    void ciscoHookCoexistsButQuickBypassIsRejected()
    {
        QTemporaryDir directory;
        FakePf pf;
        pf.root = "anchor \"cisco.anyconnect.vpn\" all\nanchor \"com.apple/*\" all\n";
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error;
        QVERIFY2(guard.arm(QUrl("https://203.0.113.10"), error), qPrintable(error));
        pf.ciscoRules = "pass out quick all";
        QVERIFY(!guard.verify(error));
        QVERIFY(error.contains("Cisco Secure Client"));
        pf.ciscoRules.clear();
        pf.ciscoChildren = "unexpected-child";
        QVERIFY(!guard.verify(error));
        pf.ciscoChildren.clear();
        QVERIFY(guard.verify(error));
        pf.root = "anchor \"cisco.anyconnect.vpn\" quick all\nanchor \"com.apple/*\" all\n";
        QVERIFY(!guard.verify(error));
    }

    void compatibleRulesAfterTheHookDoNotPreventSystemBlocking()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        pf.root = "pass out all flags S/SA keep state\nanchor \"com.apple/*\" all\npass quick all\nanchor \"other.firewall\" quick all\n";
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY2(guard.arm(QUrl("https://203.0.113.10"), error), qPrintable(error));
        QVERIFY(guard.isArmed()); QVERIFY(guard.verify(error));
        const auto unchanged = pf.root;
        QVERIFY(guard.disable(error)); QCOMPARE(pf.root, unchanged);
        pf.root.prepend("pass quick all\n");
        guard.requestEnabled(true);
        QVERIFY(!guard.arm(QUrl("https://203.0.113.10"), error));
        QVERIFY(!guard.isArmed()); QVERIFY(pf.installed.isEmpty());
        QVERIFY(guard.verify(error)); // Confirmed OFF even if enabling was rejected.
    }

    void offVerificationDetectsOrphanedRulesInsteadOfTrustingMemory()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY(guard.verify(error));
        pf.installed = "block drop quick all label \"ocgui_ks_block\"";
        QVERIFY(!guard.verify(error));
        QVERIFY(error.contains("not confirmed OFF"));
        QVERIFY(guard.disable(error)); QVERIFY(guard.verify(error));
    }

    void bootUsesPinnedAddressesAndRespectsExplicitDisable()
    {
        QTemporaryDir directory;
        FakePf pf;
        QString error;
        const auto boot = directory.filePath("boot.json");
        const auto state = directory.filePath("state.json");
        auto initial = policy();
        initial.host = "never-resolve.invalid";
        QVERIFY(NetworkGuard::writeBootPolicy(boot, initial, true, error));
        NetworkGuard::Policy cached;
        bool enabled = false;
        QVERIFY(NetworkGuard::readBootPolicy(boot, cached, enabled, error));
        QVERIFY(enabled);
        QCOMPARE(cached.addresses, initial.addresses);
        NetworkGuard guard(std::ref(pf), state, boot);
        QVERIFY2(guard.armPinned(cached, error), qPrintable(error));
        QVERIFY(guard.disable(error));
        QVERIFY(NetworkGuard::readBootPolicy(boot, cached, enabled, error));
        QVERIFY(!enabled);
        // Even with no runtime state, the explicit disable survives a restart.
        NetworkGuard stopped(std::ref(pf), state, boot);
        QVERIFY(stopped.restore(error));
        QVERIFY(!stopped.isArmed());
        QVERIFY(stopped.disable(error));
        stopped.requestEnabled(true);
        QVERIFY(stopped.armPinned(cached, error));
        QVERIFY(NetworkGuard::readBootPolicy(boot, cached, enabled, error));
        QVERIFY(enabled);
    }

    void pinnedResolverNeedsNoDnsAndRejectsUnknownHosts()
    {
        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo* result = nullptr;
        const QStringList addresses{"203.0.113.10", "2001:db8::10"};
        QCOMPARE(NetworkGuard::resolvePinned("never-resolve.invalid", addresses,
            "never-resolve.invalid", "8443", &hints, &result), 0);
        QVERIFY(result);
        QVERIFY(result->ai_next);
        freeaddrinfo(result);
        result = nullptr;
        QCOMPARE(NetworkGuard::resolvePinned("never-resolve.invalid", addresses,
            "other.invalid", "8443", &hints, &result), EAI_NONAME);
        QVERIFY(!result);
        QCOMPARE(NetworkGuard::resolvePinned("never-resolve.invalid", addresses,
            "203.0.113.11", "8443", &hints, &result), EAI_NONAME);
        QCOMPARE(NetworkGuard::resolvePinned("never-resolve.invalid", addresses,
            "203.0.113.10", "https", &hints, &result), EAI_SERVICE);
    }

    void kernelParserAcceptsIPv4IPv6AndSpecificTunnel()
    {
        auto p = policy();
        p.interfaceName = "utun42";
        p.ipv4 = "10.23.0.2";
        p.ipv6 = "2001:db8:1::2";
        QString error;
        const auto text = NetworkGuard::rules(p, error);
        QVERIFY2(!text.isEmpty(), qPrintable(error));
        const auto result = parse(text.toUtf8());
        QCOMPARE(result.exitCode, 0);
        QVERIFY2(result.output.contains("on utun42 inet6"), qPrintable(result.error));
        QVERIFY(result.output.contains("if-bound"));
        for (const auto& line : result.output.split('\n'))
            if (line.contains("ocgui_ks_gateway")) QVERIFY(line.contains("user = 0") || line.contains("user = root"));
        QVERIFY(result.output.trimmed().endsWith("block drop quick all label \"ocgui_ks_block\""));
        QVERIFY(!result.output.contains("port = 53"));
        QVERIFY(!result.output.contains("on utun+"));
    }

    void rejectRuleInjectionAndPhysicalInterface()
    {
        auto p = policy();
        QString error;
        p.addresses << "203.0.113.11\npass quick all";
        QVERIFY(NetworkGuard::rules(p, error).isEmpty());
        p = policy();
        p.interfaceName = "en0";
        p.ipv4 = "10.23.0.2";
        QVERIFY(NetworkGuard::rules(p, error).isEmpty());
        p.interfaceName = "utun1";
        p.ipv4 = "0.0.0.0/0";
        QVERIFY(NetworkGuard::rules(p, error).isEmpty());
    }

    void rejectFilterBypasses()
    {
        QString error;
        QVERIFY(NetworkGuard::validateEnvironment("anchor \"com.apple/*\" all", {}, "lo0 (skip)\nen0", error));
        QVERIFY(!NetworkGuard::validateEnvironment("pass quick all\nanchor \"com.apple/*\" all", {}, {}, error));
        QVERIFY(!NetworkGuard::validateEnvironment({}, {}, {}, error));
        QVERIFY(!NetworkGuard::validateEnvironment("anchor \"com.apple/*\" all", "00.bypass", {}, error));
        QVERIFY(!NetworkGuard::validateEnvironment("anchor \"com.apple/*\" all", {}, "en0 (skip)", error));
    }

    void retainRulesOnDestructionAndExplicitlyReleaseOnlyOwnReference()
    {
        QTemporaryDir directory;
        FakePf pf;
        QString error;
        {
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
            QVERIFY2(guard.arm(QUrl("https://203.0.113.10:443"), error), qPrintable(error));
            QVERIFY(guard.isArmed());
            const auto loadIndex = pf.calls.indexOf("-a " + NetworkGuard::anchor() + " -f -");
            QVERIFY(loadIndex >= 0);
            QVERIFY(pf.calls.indexOf(":prune-states") > loadIndex);
            QVERIFY(!guard.hasTunnel());
            QVERIFY(guard.verify(error));
        }
        QVERIFY(pf.installed.contains("ocgui_ks_block"));
        QVERIFY(pf.enabled);
        NetworkGuard recovered(std::ref(pf), directory.filePath("state.json"));
        QVERIFY2(recovered.restore(error), qPrintable(error));
        QVERIFY(!recovered.hasTunnel());
        QVERIFY(recovered.disable(error));
        QVERIFY(pf.installed.isEmpty());
        QVERIFY(!QFile::exists(directory.filePath("state.json")));
        QVERIFY(pf.calls.contains("-X 123456"));
        QVERIFY(!pf.calls.contains("-d"));
        QVERIFY(!pf.calls.contains("-F all"));
        QVERIFY(!pf.calls.contains("-f /etc/pf.conf"));
    }

    void failedStateFlushNeverClaimsProtection()
    {
        QTemporaryDir directory;
        FakePf pf;
        pf.flushFails = true;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error;
        QVERIFY(!guard.arm(QUrl("https://203.0.113.10"), error));
        QVERIFY(guard.isArmed());
        QVERIFY(pf.installed.contains("ocgui_ks_block"));
        QVERIFY(!guard.verify(error));
        QVERIFY(!guard.arm(QUrl("https://203.0.113.10"), error));
        QVERIFY(!pf.calls.contains("-X 123456"));
    }

    // Changed in 1.3.3 (D4(d)). This test used to require that an enable
    // whose rules PF refused stays "armed" in memory and in the journal, with
    // the PF reference held. The saved intent of such an enable is now OFF,
    // and an object that says ON while the next start reads OFF would remove
    // the switch without anybody's command. A first enable that loaded
    // nothing therefore leaves nothing: not armed, no journal, and the PF
    // reference this very call took is given back. What must not change: no
    // state is touched, and no VPN starts while ON is still asked for.
    void failedInstallLeavesNothingEnabledAndStillRejectsVpn()
    {
        QTemporaryDir directory;
        FakePf pf;
        pf.loadFails = true;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error, code;
        QVERIFY(!guard.arm(QUrl("https://203.0.113.10"), error));
        QVERIFY2(error.contains("Cannot install kill switch rules"), qPrintable(error));
        QVERIFY(!guard.isArmed());
        QVERIFY(pf.installed.isEmpty());
        QVERIFY2(guard.verify(error), qPrintable(error)); // confirmed OFF, not "uncertain"
        QVERIFY(!QFile::exists(directory.filePath("state.json")));
        QVERIFY(!pf.calls.contains(":prune-states"));
        QCOMPARE(pf.calls.count("-X 123456"), 1);
        QVERIFY(!pf.enabled); // PF is as it was before the attempt
        QVERIFY(guard.gatewayStatus().notice.isEmpty()); QVERIFY(guard.gatewayStatus().host.isEmpty());
        // ON is still requested here (the service lowers it): no VPN meanwhile.
        QVERIFY(!guard.prepareConnection(QUrl("https://203.0.113.10"), error, &code));
        QCOMPARE(code, QString("requested-not-active"));
        struct addrinfo hints{}; hints.ai_socktype = SOCK_STREAM; struct addrinfo* found = nullptr;
        QCOMPARE(guard.resolve("203.0.113.10", "443", &hints, &found), EAI_FAIL);
        // Once PF takes the rules the same command simply works.
        pf.loadFails = false;
        QVERIFY2(guard.arm(QUrl("https://203.0.113.10"), error), qPrintable(error));
        QVERIFY(guard.isArmed()); QVERIFY2(guard.verify(error), qPrintable(error));
    }

    // The exit code of pfctl is not the last word: it is killed at its time
    // limit, and the kernel may have the rules by then. What the anchor holds
    // decides between "enabled", "not enabled" and "unknown, so keep it".
    void failedInstallIsJudgedByWhatTheAnchorHolds()
    {
        const QUrl gateway("https://203.0.113.10");
        // pfctl timed out, the rules are there: this is a working ON.
        {
            QTemporaryDir directory; FakePf pf; QString error;
            const auto boot = directory.filePath("boot.json");
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
            pf.loadTimesOut = true;
            QVERIFY2(guard.arm(gateway, error), qPrintable(error));
            QVERIFY(guard.isArmed()); QVERIFY(pf.installed.contains("ocgui_ks_block"));
            QVERIFY(pf.calls.contains(":prune-states"));
            pf.loadTimesOut = false;
            QVERIFY2(guard.verify(error), qPrintable(error));
            bool enabled = false; savedAddresses(boot, &enabled); QVERIFY(enabled);
            QVERIFY(!pf.calls.contains("-X 123456"));
        }
        // Neither the load nor the read-back answered: nobody knows. The
        // journal and the saved ON stay (fail-closed) and the next call loads
        // the rules again; OFF remains possible throughout.
        {
            QTemporaryDir directory; FakePf pf; QString error;
            const auto boot = directory.filePath("boot.json");
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
            pf.loadFails = pf.anchorUnreadable = true;
            QVERIFY(!guard.arm(gateway, error));
            QVERIFY(guard.isArmed());
            QVERIFY(QFile::exists(directory.filePath("state.json")));
            QVERIFY(!pf.calls.contains("-X 123456"));
            bool enabled = false; savedAddresses(boot, &enabled); QVERIFY(enabled);
            pf.anchorUnreadable = false;
            QVERIFY(!guard.verify(error));
            pf.loadFails = false;
            QVERIFY2(guard.arm(gateway, error), qPrintable(error));
            QVERIFY2(guard.verify(error), qPrintable(error));
            QVERIFY(guard.disable(error)); QVERIFY(pf.installed.isEmpty());
        }
        // The reference could not be given back: it is kept in the journal,
        // and OFF (or the next start) releases it.
        {
            QTemporaryDir directory; FakePf pf; QString error;
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
            pf.loadFails = pf.releaseFails = true;
            QVERIFY(!guard.arm(gateway, error));
            QVERIFY(!guard.isArmed());
            QVERIFY(QFile::exists(directory.filePath("state.json")));
            pf.releaseFails = false;
            NetworkGuard restarted(std::ref(pf), directory.filePath("state.json"));
            QVERIFY2(restarted.disable(error), qPrintable(error));
            QVERIFY(!pf.enabled); QVERIFY(!QFile::exists(directory.filePath("state.json")));
        }
        // A block that is already active is never rolled back by a failed reload.
        {
            QTemporaryDir directory; FakePf pf; QString error;
            const auto boot = directory.filePath("boot.json");
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
            QVERIFY(guard.arm(gateway, error));
            pf.loadFails = true;
            QVERIFY(!guard.arm(QUrl("https://203.0.113.11"), error));
            QVERIFY(guard.isArmed()); QVERIFY(pf.installed.contains("ocgui_ks_block"));
            QVERIFY(!pf.calls.contains("-X 123456"));
            bool enabled = false; savedAddresses(boot, &enabled); QVERIFY(enabled);
        }
    }

    void removedOrDisabledPfIsDetected()
    {
        QTemporaryDir directory;
        FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error;
        QVERIFY(guard.arm(QUrl("https://203.0.113.10"), error));
        pf.enabled = false;
        QVERIFY(!guard.verify(error));
        pf.enabled = true;
        pf.installed.prepend("pass quick all\n");
        QVERIFY(!guard.verify(error));
    }

    void changingGatewayDoesNotDisarm()
    {
        QTemporaryDir directory;
        FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error;
        QVERIFY(guard.arm(QUrl("https://203.0.113.10"), error));
        QVERIFY(guard.arm(QUrl("https://203.0.113.11"), error));
        QVERIFY(pf.installed.contains("203.0.113.11"));
        QVERIFY(!pf.installed.contains("203.0.113.10"));
        QCOMPARE(pf.calls.count("-E"), 1);
        QVERIFY(guard.isArmed());
    }

    void failedRemovalDoesNotReleasePf()
    {
        QTemporaryDir directory;
        FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error;
        QVERIFY(guard.arm(QUrl("https://203.0.113.10"), error));
        pf.removeFails = true;
        QVERIFY(!guard.disable(error));
        QVERIFY(guard.isArmed());
        QVERIFY(!pf.calls.contains("-X 123456"));
    }

    void failedReferenceReleaseCanBeRetried()
    {
        QTemporaryDir directory;
        FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QString error;
        QVERIFY(guard.arm(QUrl("https://203.0.113.10"), error));
        pf.releaseFails = true;
        QVERIFY(!guard.disable(error));
        QVERIFY(!guard.isArmed());
        QVERIFY(pf.installed.isEmpty());
        QVERIFY(QFile::exists(directory.filePath("state.json")));
        pf.releaseFails = false;
        QVERIFY(guard.disable(error));
    }

    void unreachablePinnedGatewayIsResolvedAgainWithoutOpeningTheNetwork()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        QStringList answer{"203.0.113.30"};
        bool blockedDuringLookup = true;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"),
            directory.filePath("boot.json"), {},
            [&](const QString&, const QStringList&, QString&) {
                blockedDuringLookup = blockedDuringLookup && pf.installed.contains("ocgui_ks_block");
                return answer;
            }, {"192.0.2.53"});
        // 1.3.3: enabling from OFF asks the system resolver, before the block.
        guard.setSystemLookup([&](const QString&, QString&) { return answer; });
        const QUrl gateway("https://vpn.example.test");
        QVERIFY2(guard.arm(gateway, error), qPrintable(error));
        QVERIFY(pf.installed.contains("203.0.113.30"));
        // Connect itself never performs a lookup while the endpoint is pinned.
        const auto lookups = pf.calls.count(":prune-states");
        QVERIFY(guard.prepareConnection(gateway, error));
        // The same answer, an empty answer and an unrelated host change nothing.
        QVERIFY(!guard.refreshGatewayAddresses(gateway, error)); QVERIFY(error.isEmpty());
        answer.clear();
        QVERIFY(!guard.refreshGatewayAddresses(gateway, error)); QVERIFY(error.isEmpty());
        answer = QStringList{"203.0.113.31"};
        QVERIFY(!guard.refreshGatewayAddresses(QUrl("https://other.example.test"), error));
        QVERIFY(pf.installed.contains("203.0.113.30"));
        // The gateway moved: only its exception changes, the block stays.
        QVERIFY2(guard.refreshGatewayAddresses(gateway, error), qPrintable(error));
        QVERIFY(pf.installed.contains("203.0.113.31"));
        QVERIFY(!pf.installed.contains("203.0.113.30"));
        QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
        QVERIFY(pf.installed.contains("ocgui_ks_block"));
        QVERIFY(blockedDuringLookup);
        QVERIFY(pf.calls.count(":prune-states") > lookups);
        QVERIFY(guard.verify(error));
        NetworkGuard::Policy saved; bool enabled = false;
        QVERIFY(NetworkGuard::readBootPolicy(directory.filePath("boot.json"), saved, enabled, error));
        QVERIFY(enabled); QCOMPARE(saved.addresses, QStringList{"203.0.113.31"});
        // OFF is never undone and a literal address is never looked up.
        QVERIFY(guard.disable(error));
        answer = QStringList{"203.0.113.32"};
        QVERIFY(!guard.refreshGatewayAddresses(gateway, error));
        QVERIFY(pf.installed.isEmpty());
    }

    // ---- 1.3.3 ----

    // D1(a). A name that gives no address must not become a block that lets
    // nothing through: the switch stays off and the network stays open.
    void enablingWithAnUnresolvableNameLeavesTheNetworkOpen()
    {
        QTemporaryDir directory; FakePf pf; QString error, code;
        const auto boot = directory.filePath("boot.json");
        NetworkGuard::Policy off; off.host = "unconfigured.invalid";
        QVERIFY(NetworkGuard::writeBootPolicy(boot, off, false, error));
        bool bootstrapUsed = false;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot, {},
            [&](const QString&, const QStringList&, QString&) { bootstrapUsed = true; return QStringList{}; }, {"192.0.2.53"});
        guard.setSystemLookup([](const QString&, QString& detail) { detail = "3 DNS servers asked, none answered"; return QStringList{}; });
        QVERIFY(!guard.arm(QUrl("https://vpn.example.test"), error, &code));
        QCOMPARE(code, QString("gateway-unresolved-not-enabled"));
        QCOMPARE(error, QString("Kill switch was not enabled: the VPN gateway name could not be resolved. 3 DNS servers asked, none answered"));
        QVERIFY(!guard.isArmed());
        QVERIFY(pf.installed.isEmpty());
        QVERIFY(!bootstrapUsed);                // no firewall exception was ever opened
        QVERIFY(!pf.calls.contains("-E"));      // PF was not even enabled
        QVERIFY(!pf.calls.contains("-a " + NetworkGuard::anchor() + " -f -"));
        bool enabled = true;
        QCOMPARE(savedAddresses(boot, &enabled), QStringList{});
        QVERIFY(!enabled);                      // nothing comes back at the next boot
        QVERIFY(!QFile::exists(directory.filePath("state.json")));
        QVERIFY(guard.gatewayStatus().notice.isEmpty());
        QVERIFY2(guard.verify(error), qPrintable(error)); // confirmed OFF
    }

    void enablingResolvesTheNameBeforeAnythingIsBlocked()
    {
        QTemporaryDir directory; FakePf pf; QString error, code;
        const auto boot = directory.filePath("boot.json");
        bool openDuringLookup = false, bootstrapUsed = false;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot, {},
            [&](const QString&, const QStringList&, QString&) { bootstrapUsed = true; return QStringList{}; }, {"192.0.2.53"});
        guard.setSystemLookup([&](const QString& host, QString&) {
            openDuringLookup = host == "vpn.example.test" && pf.installed.isEmpty() && !pf.calls.contains("-E");
            return QStringList{"2001:db8::30", "203.0.113.30", "127.0.0.1", "0.0.0.0", "203.0.113.30"};
        });
        const QUrl gateway("https://vpn.example.test");
        QVERIFY2(guard.arm(gateway, error, &code), qPrintable(error));
        QVERIFY(code.isEmpty());
        QVERIFY(openDuringLookup);
        QVERIFY(!bootstrapUsed);
        QVERIFY(pf.installed.contains("203.0.113.30")); QVERIFY(pf.installed.contains("2001:db8::30"));
        QVERIFY(!pf.installed.contains("127.0.0.1"));
        // IPv4 first: most networks without IPv6 fail an IPv6 address at once.
        QCOMPARE(guard.gatewayCandidate(gateway).address, QString("203.0.113.30"));
        QCOMPARE(savedAddresses(boot), (QStringList{"203.0.113.30", "2001:db8::30"}));
        const auto status = guard.gatewayStatus();
        QCOMPARE(status.host, QString("vpn.example.test")); QCOMPARE(status.pinned, 2);
        QVERIFY(status.notice.isEmpty());
    }

    // D1(b). An active block is never opened to find the gateway; when the
    // name gives nothing the user is told so, and every Connect asks again.
    void armedBlockWithAnUnresolvedNameSaysSoAndRecoversOnALaterConnect()
    {
        QTemporaryDir directory; FakePf pf; QString error, code;
        QStringList answer;
        int lookups = 0;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"), {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return answer; }, {"192.0.2.53", "192.0.2.54"});
        QVERIFY2(guard.arm(QUrl(), error), qPrintable(error));
        QCOMPARE(guard.gatewayStatus().notice, QString("no-gateway")); // D1(d)
        QVERIFY(guard.gatewayStatus().host.isEmpty());
        const QUrl gateway("https://vpn.example.test");
        for (int attempt = 1; attempt <= 2; ++attempt) {
            QVERIFY(!guard.prepareConnection(gateway, error, &code));
            QCOMPARE(code, QString("gateway-unresolved-blocked"));
            QVERIFY2(error.startsWith("The VPN gateway name could not be resolved while the kill switch is on. "), qPrintable(error));
            QCOMPARE(lookups, attempt); // each Connect retries
            const auto status = guard.gatewayStatus();
            QCOMPARE(status.notice, QString("gateway-unresolved"));
            QCOMPARE(status.noticeDetail, QString("2 DNS servers asked, no address returned"));
            QCOMPARE(status.host, QString("vpn.example.test")); QCOMPARE(status.pinned, 0);
            QVERIFY(guard.isArmed());
            QVERIFY(pf.installed.contains("ocgui_ks_block"));
            QVERIFY(!pf.installed.contains("ocgui_ks_dns")); QVERIFY(!pf.installed.contains("ocgui_ks_gateway"));
            QVERIFY2(guard.verify(error), qPrintable(error)); // the block itself is intact
        }
        // The library is never left to find out by itself.
        struct addrinfo hints{}; hints.ai_socktype = SOCK_STREAM; struct addrinfo* found = nullptr;
        QCOMPARE(guard.resolve("vpn.example.test", "443", &hints, &found), EAI_NONAME);
        answer = QStringList{"203.0.113.40"};
        QVERIFY2(guard.prepareConnection(gateway, error, &code), qPrintable(error));
        QVERIFY(code.isEmpty());
        QVERIFY(guard.gatewayStatus().notice.isEmpty()); QCOMPARE(guard.gatewayStatus().pinned, 1);
        QVERIFY(pf.installed.contains("203.0.113.40"));
        const auto before = lookups;
        QVERIFY(guard.prepareConnection(gateway, error)); QCOMPARE(lookups, before); // pinned: no DNS
    }

    void bootRestoredBlockWithoutAddressesIsReportedNotHidden()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto boot = directory.filePath("boot.json");
        NetworkGuard::Policy saved; saved.host = "vpn.example.test";
        QVERIFY(NetworkGuard::writeBootPolicy(boot, saved, true, error));
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        QVERIFY2(guard.restoreBootProtection(error), qPrintable(error));
        QVERIFY(guard.isArmed()); // fail-closed, exactly as before
        QCOMPARE(guard.gatewayStatus().notice, QString("gateway-unresolved"));
        QVERIFY(!guard.gatewayStatus().noticeDetail.isEmpty());
        QVERIFY(guard.disable(error));
        QVERIFY(guard.gatewayStatus().notice.isEmpty());
    }

    // Final review of 1.3.3 (C1). pfctl can be killed at its time limit after
    // the kernel took the rules. For the temporary DNS rules that used to
    // leave the root-only DNS exception loaded, and the next enable only read
    // the anchor back ("verification") without loading anything.
    void temporaryDnsRulesDoNotOutliveALoadThatTimedOutAndEnableReloadsAnAnchorThatDiffers()
    {
        QTemporaryDir directory; FakePf pf; QString error, code;
        const auto boot = directory.filePath("boot.json");
        NetworkGuard::Policy saved; saved.host = "vpn.example.test";
        QVERIFY(NetworkGuard::writeBootPolicy(boot, saved, true, error));
        int lookups = 0;
        QStringList answer;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot, {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return answer; }, {"192.0.2.53"});
        QVERIFY2(guard.restoreBootProtection(error), qPrintable(error)); // ON without an address, as 1.3.2 left it
        const auto base = pf.installed;
        QVERIFY(base.contains("ocgui_ks_block")); QVERIFY(!base.contains("ocgui_ks_dns"));
        const QUrl gateway("https://vpn.example.test");

        pf.loadTimesOut = true;
        QVERIFY(!guard.arm(gateway, error, &code));
        QCOMPARE(error, QString("Cannot install temporary DNS bootstrap rules"));
        QCOMPARE(lookups, 0);            // nothing was asked through an exception that is not confirmed
        QCOMPARE(pf.installed, base);    // and the exception is not left behind
        QVERIFY(guard.isArmed());
        pf.loadTimesOut = false;
        QVERIFY2(guard.verify(error), qPrintable(error));

        // Whatever left other rules in the anchor: enable loads the block
        // again, as 1.3.2 did, and only then asks for the name.
        pf.installed = parse(NetworkGuard::dnsBootstrapRules(saved, {"192.0.2.53"}, error).toUtf8()).output.trimmed();
        QVERIFY(pf.installed.contains("ocgui_ks_dns"));
        QVERIFY(!guard.verify(error));
        QVERIFY(!guard.arm(gateway, error, &code));
        QCOMPARE(code, QString("gateway-unresolved-blocked")); // the name, not the firewall
        QCOMPARE(lookups, 1);
        QCOMPARE(pf.installed, base);
        QVERIFY2(guard.verify(error), qPrintable(error));
        pf.installed = parse(NetworkGuard::dnsBootstrapRules(saved, {"192.0.2.53"}, error).toUtf8()).output.trimmed();
        answer = QStringList{"203.0.113.40"};
        QVERIFY2(guard.prepareConnection(gateway, error, &code), qPrintable(error));
        QVERIFY(pf.installed.contains("203.0.113.40")); QVERIFY(!pf.installed.contains("ocgui_ks_dns"));

        // The lookup of a Connect whose addresses did not answer ends the same way.
        answer = QStringList{"203.0.113.41"};
        const auto pinned = pf.installed;
        pf.loadTimesOut = true;
        QVERIFY(!guard.refreshGatewayAddresses(gateway, error));
        QCOMPARE(error, QString("Cannot install temporary DNS bootstrap rules"));
        QCOMPARE(pf.installed, pinned);
        pf.loadTimesOut = false;
        QVERIFY2(guard.verify(error), qPrintable(error));
        QCOMPARE(savedAddresses(boot), QStringList{"203.0.113.40"});
    }

    // Final review of 1.3.3 (C5). The block pins server A. Connect (or
    // enable) names server B, whose name gives no address under the block.
    // Up to 1.3.2 that replaced A's policy by an empty one for B, also in
    // boot.json, before asking: one click, and nothing could be reached.
    void unresolvedOtherGatewayLeavesThePresentPinAlone()
    {
        const QUrl first("https://vpn.example.test"), second("https://second.example.test");
        const QStringList pin{"203.0.113.10", "203.0.113.11"};
        const QString dns = "192.0.2.53";
        // mode: 0 empty answer on Connect, 1 the resolver throws, 2 empty answer on enable
        for (int mode = 0; mode != 3; ++mode) {
            QTemporaryDir directory; FakePf pf; QString error, code;
            const auto boot = directory.filePath("boot.json");
            QStringList loads;       // what the anchor held after every load
            QStringList duringLookup;
            int lookups = 0;
            QStringList answer;
            NetworkGuard guard([&](const QStringList& args, const QByteArray& input) {
                    const auto result = pf(args, input);
                    if (args == QStringList{"-a", NetworkGuard::anchor(), "-f", "-"}) loads << pf.installed;
                    return result;
                }, directory.filePath("state.json"), boot, {},
                [&](const QString& host, const QStringList&, QString&) {
                    ++lookups;
                    duringLookup << host << pf.installed;
                    if (mode == 1) throw std::runtime_error("resolver");
                    return answer;
                }, {dns});
            guard.setSystemLookup([&](const QString&, QString&) { return pin; });
            QVERIFY2(guard.arm(first, error), qPrintable(error));
            QCOMPARE(lookups, 0);
            const auto rulesBefore = pf.installed;
            QFile journal(directory.filePath("state.json")); QVERIFY(journal.open(QIODevice::ReadOnly));
            const auto journalBefore = journal.readAll(); journal.close();
            QFile bootFile(boot); QVERIFY(bootFile.open(QIODevice::ReadOnly));
            const auto bootBefore = bootFile.readAll(); bootFile.close();
            const auto prunesBefore = pf.calls.count(":prune-states");
            loads.clear();

            QVERIFY(mode == 2 ? !guard.arm(second, error, &code) : !guard.prepareConnection(second, error, &code));
            QCOMPARE(code, QString("gateway-unresolved-blocked"));
            QVERIFY2(error.startsWith("The VPN gateway name could not be resolved while the kill switch is on. second.example.test: "), qPrintable(error));
            QVERIFY2(error.endsWith("The kill switch still pins vpn.example.test."), qPrintable(error));
            // The name was asked once, through the root-only exception, on
            // top of the rules of the first server.
            QCOMPARE(lookups, 1);
            QCOMPARE(duringLookup.at(0), QString("second.example.test"));
            QVERIFY(duringLookup.at(1).contains("ocgui_ks_dns")); QVERIFY(duringLookup.at(1).contains(dns));
            QVERIFY(duringLookup.at(1).contains("203.0.113.10")); QVERIFY(duringLookup.at(1).contains("203.0.113.11"));
            QVERIFY(duringLookup.at(1).contains("ocgui_ks_block"));
            // Nothing of the first server was touched...
            QCOMPARE(pf.installed, rulesBefore);
            QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
            QCOMPARE(loads.size(), 2); // the exception, then the same rules as before
            QCOMPARE(loads.last(), rulesBefore);
            QVERIFY(pf.calls.count(":prune-states") > prunesBefore); // states of the DNS exception are gone
            QVERIFY(guard.isArmed());
            QVERIFY2(guard.verify(error), qPrintable(error));
            QCOMPARE(guard.gatewayCandidate(first).addresses, pin);
            QCOMPARE(guard.gatewayCandidate(second).total, 0);
            bool enabled = false;
            QCOMPARE(savedAddresses(boot, &enabled), pin); QVERIFY(enabled);
            QVERIFY(bootFile.open(QIODevice::ReadOnly)); QCOMPARE(bootFile.readAll(), bootBefore); bootFile.close();
            QVERIFY(journal.open(QIODevice::ReadOnly)); QCOMPARE(journal.readAll(), journalBefore); journal.close();
            // ...and the status has nothing to complain about: its pin works.
            const auto status = guard.gatewayStatus();
            QCOMPARE(status.host, QString("vpn.example.test")); QCOMPARE(status.pinned, 2);
            QCOMPARE(status.notice, QString());
            // Back to the first server: no DNS at all, exactly as before.
            QVERIFY2(guard.prepareConnection(first, error, &code), qPrintable(error));
            QCOMPARE(lookups, 1);
            struct addrinfo hints{}; hints.ai_socktype = SOCK_STREAM; struct addrinfo* found = nullptr;
            QCOMPARE(guard.resolve("vpn.example.test", "443", &hints, &found), 0);
            QVERIFY(found); QCOMPARE(QHostAddress(found->ai_addr).toString(), QString("203.0.113.10")); freeaddrinfo(found);
            // The service after a restart or a reboot reads the same pin.
            NetworkGuard next(std::ref(pf), directory.filePath("state.json"), boot);
            QVERIFY2(next.restoreBootProtection(error), qPrintable(error));
            QCOMPARE(next.gatewayCandidate(first).addresses, pin);
        }
    }

    // ...and when the name of the other server does give an address, the
    // change is what it always was: the first server's exception is gone
    // before anything can go to the second one, and states are cleaned.
    void resolvedOtherGatewayReplacesThePinAsAWhole()
    {
        const QUrl first("https://vpn.example.test"), second("https://second.example.test");
        QTemporaryDir directory; FakePf pf; QString error, code;
        const auto boot = directory.filePath("boot.json");
        QStringList loads;
        QList<NetworkGuard::Policy> pruned;
        int lookups = 0;
        NetworkGuard guard([&](const QStringList& args, const QByteArray& input) {
                const auto result = pf(args, input);
                if (args == QStringList{"-a", NetworkGuard::anchor(), "-f", "-"}) loads << pf.installed;
                return result;
            }, directory.filePath("state.json"), boot,
            [&](const NetworkGuard::Policy& policy, bool, QString&) { pruned << policy; return true; },
            [&](const QString&, const QStringList&, QString&) { ++lookups; return QStringList{"2001:db8::77", "203.0.113.77"}; }, {"192.0.2.53"});
        guard.setSystemLookup([&](const QString&, QString&) { return QStringList{"203.0.113.10", "203.0.113.11"}; });
        QVERIFY2(guard.arm(first, error), qPrintable(error));
        loads.clear(); pruned.clear();
        QVERIFY2(guard.prepareConnection(second, error, &code), qPrintable(error));
        QVERIFY(code.isEmpty()); QCOMPARE(lookups, 1);
        QVERIFY(pf.installed.contains("203.0.113.77")); QVERIFY(pf.installed.contains("2001:db8::77"));
        QVERIFY(!pf.installed.contains("203.0.113.10")); QVERIFY(!pf.installed.contains("203.0.113.11"));
        QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
        // At no moment were both servers let through, and never without the block.
        QCOMPARE(loads.size(), 3); // the DNS exception, the old rules again, the new rules
        for (const auto& loaded : loads) {
            QVERIFY(loaded.contains("ocgui_ks_block"));
            QVERIFY2(!(loaded.contains("203.0.113.10") && loaded.contains("203.0.113.77")), qPrintable(loaded));
        }
        QVERIFY(loads.at(0).contains("ocgui_ks_dns")); QVERIFY(loads.at(0).contains("203.0.113.10"));
        QVERIFY(!loads.at(1).contains("ocgui_ks_dns")); QVERIFY(!loads.at(2).contains("ocgui_ks_dns"));
        // States: those of the DNS exception first, then everything the new
        // policy does not allow, the first server's connections included.
        QCOMPARE(pruned.size(), 2);
        QCOMPARE(pruned.first().host, QString("vpn.example.test"));
        QCOMPARE(pruned.last().host, QString("second.example.test"));
        QCOMPARE(pruned.last().addresses, (QStringList{"203.0.113.77", "2001:db8::77"}));
        QVERIFY2(guard.verify(error), qPrintable(error));
        QCOMPARE(guard.gatewayCandidate(second).address, QString("203.0.113.77")); // IPv4 first
        QCOMPARE(guard.gatewayCandidate(first).total, 0);
        bool enabled = false;
        QCOMPARE(savedAddresses(boot, &enabled), (QStringList{"203.0.113.77", "2001:db8::77"})); QVERIFY(enabled);
        const auto status = guard.gatewayStatus();
        QCOMPARE(status.host, QString("second.example.test")); QCOMPARE(status.pinned, 2); QCOMPARE(status.notice, QString());

        // A literal address and a server whose address a session has just
        // used need no question at all: they replace the pin at once.
        loads.clear();
        QVERIFY2(guard.prepareConnection(QUrl("https://203.0.113.99"), error, &code), qPrintable(error));
        QCOMPARE(lookups, 1); QCOMPARE(loads.size(), 1);
        QVERIFY(pf.installed.contains("203.0.113.99")); QVERIFY(!pf.installed.contains("203.0.113.77"));
        guard.noteSessionPeer("third.example.test", 443, "203.0.113.60");
        loads.clear();
        QVERIFY2(guard.prepareConnection(QUrl("https://third.example.test"), error, &code), qPrintable(error));
        QCOMPARE(lookups, 1); QCOMPARE(loads.size(), 1);
        QVERIFY(pf.installed.contains("203.0.113.60")); QVERIFY(!pf.installed.contains("203.0.113.99"));
    }

    void offDuringTheLookupOfAnotherGatewayWins()
    {
        const QUrl first("https://vpn.example.test"), second("https://second.example.test");
        QTemporaryDir directory; FakePf pf; QString error, code, offError;
        const auto boot = directory.filePath("boot.json");
        QStringList loads;
        NetworkGuard* active = nullptr;
        std::thread off;
        bool offResult = false;
        NetworkGuard guard([&](const QStringList& args, const QByteArray& input) {
                const auto result = pf(args, input);
                if (args == QStringList{"-a", NetworkGuard::anchor(), "-f", "-"}) loads << pf.installed;
                return result;
            }, directory.filePath("state.json"), boot, {},
            [&](const QString&, const QStringList&, QString&) {
                // The user presses OFF while DNS is being asked. disable()
                // records the intent at once and then waits for this call.
                off = std::thread([&] { offResult = active->disable(offError); });
                while (active->isRequested()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
                return QStringList{"203.0.113.77"};
            }, {"192.0.2.53"});
        active = &guard;
        guard.setSystemLookup([&](const QString&, QString&) { return QStringList{"203.0.113.10"}; });
        QVERIFY2(guard.arm(first, error), qPrintable(error));
        loads.clear();
        const bool prepared = guard.prepareConnection(second, error, &code);
        const bool pressed = off.joinable();
        if (pressed) off.join();
        QVERIFY(pressed);
        // Not an error: the session that follows is an ordinary one.
        QVERIFY2(prepared, qPrintable(error));
        QVERIFY2(offResult, qPrintable(offError));
        QVERIFY(!guard.isArmed()); QVERIFY(!guard.isRequested());
        QVERIFY(pf.installed.isEmpty());
        // The answer that came after OFF was never let through.
        for (const auto& loaded : loads) QVERIFY2(!loaded.contains("203.0.113.77"), qPrintable(loaded));
        QVERIFY(!loads.isEmpty()); QVERIFY(loads.first().contains("ocgui_ks_dns"));
        for (const auto& loaded : loads.mid(1)) QVERIFY(!loaded.contains("ocgui_ks_dns"));
        bool enabled = true;
        QCOMPARE(savedAddresses(boot, &enabled), QStringList{"203.0.113.10"}); QVERIFY(!enabled);
        QVERIFY2(guard.verify(error), qPrintable(error)); // confirmed OFF
    }

    // States that an earlier call could not clean are not protection. The
    // retry that every Connect and enable owes them is made with the present
    // policy, before the name of the other server is asked.
    void uncleanedStatesAreRetriedBeforeAnotherGatewayIsLookedUp()
    {
        const QUrl first("https://vpn.example.test"), second("https://second.example.test");
        QTemporaryDir directory; FakePf pf; QString error, code;
        const auto boot = directory.filePath("boot.json");
        int lookups = 0;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot, {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return QStringList{}; }, {"192.0.2.53"});
        guard.setSystemLookup([&](const QString&, QString&) { return QStringList{"203.0.113.10"}; });
        QVERIFY2(guard.arm(first, error), qPrintable(error));
        pf.flushFails = true;
        QVERIFY(!guard.lockTunnel(error));
        QVERIFY(!guard.verify(error));
        QVERIFY(!guard.prepareConnection(second, error, &code));
        QVERIFY2(error.contains("Cannot remove disallowed PF states"), qPrintable(error));
        QVERIFY(code.isEmpty());
        QCOMPARE(lookups, 0); // nothing is asked through a block that is not confirmed
        QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
        QCOMPARE(guard.gatewayCandidate(first).addresses, QStringList{"203.0.113.10"});
        QCOMPARE(savedAddresses(boot), QStringList{"203.0.113.10"});
        pf.flushFails = false;
        QVERIFY(!guard.prepareConnection(second, error, &code));
        QCOMPARE(code, QString("gateway-unresolved-blocked"));
        QCOMPARE(lookups, 1);
        QVERIFY2(guard.verify(error), qPrintable(error));
        QCOMPARE(guard.gatewayCandidate(first).addresses, QStringList{"203.0.113.10"});
        QCOMPARE(savedAddresses(boot), QStringList{"203.0.113.10"});
        QVERIFY(pf.installed.contains("203.0.113.10")); QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
    }

    // D1(c). The session that is running tells where it is connected. Asking
    // DNS again could name another address and cut that session off. Its
    // connection, however, was made before the block: nothing proves that a
    // state to that address belongs to this service and not to a browser
    // talking to the same server, so it is not kept. The service makes the
    // session reconnect (see ServiceContractTest), and that goes to this peer.
    void enablingDuringALiveSessionPinsItsPeerWithoutDnsAndTrustsNothingOlderThanTheBlock()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        struct Pruned { NetworkGuard::Policy policy; bool trusted; };
        QList<Pruned> pruned;
        int systemLookups = 0, bootstrapLookups = 0;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"),
            [&](const NetworkGuard::Policy& policy, bool trusted, QString&) { pruned << Pruned{policy, trusted}; return true; },
            [&](const QString&, const QStringList&, QString&) { ++bootstrapLookups; return QStringList{}; }, {"192.0.2.53"});
        guard.setSystemLookup([&](const QString&, QString&) { ++systemLookups; return QStringList{"203.0.113.99"}; });
        const QUrl gateway("https://vpn.example.test");
        guard.requestEnabled(false); // an ordinary session on the open network
        QVERIFY(guard.prepareConnection(gateway, error));
        guard.noteSessionPeer("vpn.example.test", 443, "203.0.113.50");
        QVERIFY(guard.allowDtlsPort(443, error));
        guard.requestEnabled(true);  // the user turns the switch on while connected
        QVERIFY2(guard.arm(gateway, error), qPrintable(error));
        QCOMPARE(systemLookups, 0); QCOMPARE(bootstrapLookups, 0);
        QVERIFY(!pf.calls.join('\n').contains("ocgui_ks_dns"));
        QVERIFY(pf.installed.contains("203.0.113.50"));
        QVERIFY(!pf.installed.contains("203.0.113.99"));
        QCOMPARE(guard.gatewayCandidate(gateway).address, QString("203.0.113.50"));
        // Whatever existed before the block goes, also towards the gateway.
        QCOMPARE(pruned.size(), 1);
        QVERIFY(!pruned.first().trusted);
        MacPfStates::State old; old.interfaceName = "en0"; old.direction = 2; old.protocol = 6;
        old.local = QHostAddress("192.168.0.2"); old.remote = QHostAddress("203.0.113.50"); old.remotePort = 443;
        QVERIFY(!MacPfStates::permitted(old, pruned.first().policy, pruned.first().trusted));
        // The reconnect is a new connection of this service to the same peer.
        struct addrinfo hints{}; hints.ai_socktype = SOCK_STREAM; struct addrinfo* found = nullptr;
        QCOMPARE(guard.resolve("vpn.example.test", "443", &hints, &found), 0);
        QVERIFY(found); QCOMPARE(QHostAddress(found->ai_addr).toString(), QString("203.0.113.50"));
        QVERIFY(!found->ai_next); freeaddrinfo(found);
        // What that connection creates under the verified root-only rules is
        // kept by the later changes of the same session.
        QVERIFY(guard.allowDtlsPort(8443, error));
        QCOMPARE(pruned.size(), 2);
        QVERIFY(pruned.last().trusted);
        QVERIFY(MacPfStates::permitted(old, pruned.last().policy, pruned.last().trusted));
        auto browser = old; browser.remote = QHostAddress("198.51.100.7");
        QVERIFY(!MacPfStates::permitted(browser, pruned.last().policy, pruned.last().trusted));
        // After that session nothing made before the block is trusted either.
        QVERIFY(guard.lockTunnel(error));
        QVERIFY(guard.disable(error));
        guard.requestEnabled(true);
        pruned.clear();
        QVERIFY2(guard.arm(gateway, error), qPrintable(error));
        QCOMPARE(systemLookups, 1);
        QVERIFY(!pruned.isEmpty()); QVERIFY(!pruned.first().trusted);
        // Asked again on the open network, DNS is believed: what it no longer
        // publishes is not pinned from memory.
        QCOMPARE(guard.gatewayCandidate(gateway).addresses, (QStringList{"203.0.113.99"}));
    }

    // D2. One address per attempt; failures and successes reorder the list,
    // and the order survives a restart of the service and a reboot.
    void failedAndWorkingAddressesAreReorderedAndTheOrderIsSaved()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto state = directory.filePath("state.json"), boot = directory.filePath("boot.json");
        auto pinned = policy();
        pinned.addresses = {"203.0.113.10", "203.0.113.11", "2001:db8::10"};
        const QUrl gateway("https://vpn.example.test:8443");
        {
            NetworkGuard guard(std::ref(pf), state, boot);
            QVERIFY2(guard.armPinned(pinned, error), qPrintable(error));
            auto candidate = guard.gatewayCandidate(gateway);
            QCOMPARE(candidate.address, QString("203.0.113.10")); QCOMPARE(candidate.total, 3);
            // The library is handed exactly this one address.
            struct addrinfo hints{}; hints.ai_socktype = SOCK_STREAM; struct addrinfo* found = nullptr;
            QCOMPARE(guard.resolve("vpn.example.test", "8443", &hints, &found), 0);
            QVERIFY(found); QVERIFY(!found->ai_next);
            QCOMPARE(QHostAddress(found->ai_addr).toString(), QString("203.0.113.10"));
            freeaddrinfo(found); found = nullptr;
            const auto loads = pf.calls.count("-a " + NetworkGuard::anchor() + " -f -");
            QVERIFY(guard.demoteGatewayAddress(gateway, "203.0.113.10", error)); QVERIFY(error.isEmpty());
            QCOMPARE(guard.gatewayCandidate(gateway).address, QString("203.0.113.11"));
            QCOMPARE(savedAddresses(boot), (QStringList{"203.0.113.11", "2001:db8::10", "203.0.113.10"}));
            QCOMPARE(guard.resolve("vpn.example.test", "8443", &hints, &found), 0);
            QCOMPARE(QHostAddress(found->ai_addr).toString(), QString("203.0.113.11"));
            QVERIFY(!found->ai_next); freeaddrinfo(found); found = nullptr;
            // Reordering is bookkeeping: every address stays allowed and the
            // loaded rules are neither reloaded nor reported as changed.
            QCOMPARE(pf.calls.count("-a " + NetworkGuard::anchor() + " -f -"), loads);
            QVERIFY2(guard.verify(error), qPrintable(error));
            QVERIFY(pf.installed.contains("203.0.113.10"));
            // ...and loading them again (end of a session) gives the same rules.
            const auto rulesBefore = pf.installed;
            QVERIFY2(guard.lockTunnel(error), qPrintable(error));
            QCOMPARE(pf.installed, rulesBefore);
            QVERIFY2(guard.verify(error), qPrintable(error));
            // Nothing to do for an unknown address, another gateway or the last one.
            QVERIFY(!guard.demoteGatewayAddress(gateway, "203.0.113.10", error));
            QVERIFY(!guard.demoteGatewayAddress(gateway, "198.51.100.1", error));
            QVERIFY(!guard.demoteGatewayAddress(QUrl("https://other.example.test:8443"), "203.0.113.11", error));
        }
        NetworkGuard restarted(std::ref(pf), state, boot);
        QVERIFY2(restarted.restoreBootProtection(error), qPrintable(error));
        QCOMPARE(restarted.gatewayCandidate(gateway).addresses, (QStringList{"203.0.113.11", "2001:db8::10", "203.0.113.10"}));
        QVERIFY(restarted.promoteGatewayAddress(gateway, "2001:db8::10", error));
        QCOMPARE(savedAddresses(boot), (QStringList{"2001:db8::10", "203.0.113.11", "203.0.113.10"}));
        QVERIFY(!restarted.promoteGatewayAddress(gateway, "2001:db8::10", error)); // already first
        // The address a whole login went through becomes the first one.
        restarted.noteSessionPeer("vpn.example.test", 8443, "203.0.113.10");
        QCOMPARE(savedAddresses(boot), (QStringList{"203.0.113.10", "2001:db8::10", "203.0.113.11"}));
        QFile journal(state); QVERIFY(journal.open(QIODevice::ReadOnly));
        const auto saved = QJsonDocument::fromJson(journal.readAll()).object().value("addresses").toVariant().toStringList();
        QCOMPARE(saved, (QStringList{"203.0.113.10", "2001:db8::10", "203.0.113.11"}));
        QVERIFY2(restarted.verify(error), qPrintable(error));
    }

    void freshLookupNeverShrinksOrReshufflesAWorkingPin()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        QStringList answer;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"), {},
            [&](const QString&, const QStringList&, QString&) { return answer; }, {"192.0.2.53"});
        auto pinned = policy(); pinned.addresses = {"203.0.113.10", "203.0.113.11"};
        const QUrl gateway("https://vpn.example.test:8443");
        QVERIFY(guard.armPinned(pinned, error));
        QVERIFY(guard.demoteGatewayAddress(gateway, "203.0.113.10", error));
        const QStringList learned{"203.0.113.11", "203.0.113.10"};
        for (const auto& fresh : {QStringList{}, QStringList{"203.0.113.10"}, QStringList{"203.0.113.10", "203.0.113.11"}}) {
            answer = fresh;
            QVERIFY(!guard.refreshGatewayAddresses(gateway, error)); QVERIFY(error.isEmpty());
            QCOMPARE(guard.gatewayCandidate(gateway).addresses, learned);
        }
        // A new address goes first; one that is no longer published is dropped.
        answer = QStringList{"203.0.113.10", "203.0.113.12", "169.254.1.1"};
        QVERIFY2(guard.refreshGatewayAddresses(gateway, error), qPrintable(error));
        QCOMPARE(guard.gatewayCandidate(gateway).addresses, (QStringList{"203.0.113.12", "203.0.113.10"}));
        QVERIFY(!pf.installed.contains("203.0.113.11")); QVERIFY(!pf.installed.contains("169.254.1.1"));
        QVERIFY(pf.installed.contains("ocgui_ks_block")); QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
    }

    // D4(a). Rules whose states could not be cleaned were a dead end: every
    // later call only verified, failed, and nothing short of OFF/ON helped.
    void failedStateCleanupIsRetriedByTheNextConnectOrEnable()
    {
        for (const bool viaConnect : {false, true}) {
            QTemporaryDir directory; FakePf pf; QString error, code;
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
            const QUrl gateway("https://203.0.113.10");
            pf.flushFails = true;
            QVERIFY(!guard.arm(gateway, error, &code));
            QVERIFY(error.contains("Cannot remove disallowed PF states"));
            QVERIFY(code.isEmpty());
            QVERIFY(guard.isArmed()); QVERIFY(!guard.verify(error));
            pf.flushFails = false;
            const auto cleanups = pf.calls.count(":prune-states");
            QVERIFY2(viaConnect ? guard.prepareConnection(gateway, error) : guard.arm(gateway, error), qPrintable(error));
            QCOMPARE(pf.calls.count(":prune-states"), cleanups + 1);
            QVERIFY2(guard.verify(error), qPrintable(error));
            QCOMPARE(pf.calls.count("-E"), 1); // the same PF reference, no OFF in between
        }
    }

    void unreadableStateIsReportedAsVerificationOnly()
    {
        QTemporaryDir directory; FakePf pf; QString error, code;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        const QUrl gateway("https://203.0.113.10");
        QVERIFY(guard.arm(gateway, error));
        pf.infoFails = true; // one pfctl call does not answer
        QVERIFY(!guard.arm(gateway, error, &code));
        QCOMPARE(code, QString("verification"));
        pf.infoFails = false;
        QVERIFY2(guard.arm(gateway, error, &code), qPrintable(error));
        QVERIFY(code.isEmpty());
    }

    // D4(c). ON is saved, the block is not there: Connect may not quietly use
    // the open network, and may not fail with a meaningless resolver error.
    void connectAppliesASavedOnThatIsNotActiveOrSaysWhy()
    {
        QTemporaryDir directory; FakePf pf; QString error, code;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        const QUrl gateway("https://203.0.113.10");
        QVERIFY(guard.isRequested()); QVERIFY(!guard.isArmed());
        const auto systemRules = pf.root;
        pf.root.clear(); // PF has no ruleset yet, as early at boot
        QVERIFY(!guard.prepareConnection(gateway, error, &code));
        QCOMPARE(code, QString("requested-not-active"));
        QVERIFY2(error.startsWith("Kill switch is requested but is not active: "), qPrintable(error));
        QVERIFY(error.contains("com.apple/*"));
        QVERIFY(!guard.isArmed()); QVERIFY(pf.installed.isEmpty());
        pf.root = systemRules;
        QVERIFY2(guard.prepareConnection(gateway, error, &code), qPrintable(error));
        QVERIFY(guard.isArmed()); QVERIFY(pf.installed.contains("203.0.113.10"));
        // The user's OFF is respected as before: an ordinary session.
        QVERIFY(guard.disable(error));
        QVERIFY(guard.prepareConnection(gateway, error, &code)); QVERIFY(!guard.isArmed());
    }

    // D4(d). The saved intent used to be written as ON before PF accepted
    // anything, so a failed enable came back at the next boot or update.
    void failedEnableDoesNotStaySavedAsOn()
    {
        for (int step = 0; step != 4; ++step) {
            QTemporaryDir directory; FakePf pf; QString error;
            const auto boot = directory.filePath("boot.json");
            NetworkGuard::Policy before; before.host = "old.example.test"; before.addresses = {"203.0.113.77"};
            const bool savedOn = step == 3;
            QVERIFY(NetworkGuard::writeBootPolicy(boot, before, savedOn, error));
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
            pf.enableFails = step == 0 || step == 3;
            pf.loadFails = step == 1;
            pf.flushFails = step == 2;
            if (step == 3) QVERIFY(!guard.restoreBootProtection(error));
            else QVERIFY(!guard.arm(QUrl("https://203.0.113.10"), error));
            NetworkGuard::Policy saved; bool enabled = false;
            QVERIFY(NetworkGuard::readBootPolicy(boot, saved, enabled, error));
            if (step == 2) {
                // The block IS loaded (only old states remain): that is ON.
                QVERIFY(enabled); QCOMPARE(saved.host, QString("203.0.113.10"));
                QVERIFY(pf.installed.contains("ocgui_ks_block"));
                QVERIFY(guard.isArmed());
            } else {
                QCOMPARE(enabled, savedOn); // exactly what was saved before
                QCOMPARE(saved.host, QString("old.example.test"));
                QCOMPARE(saved.addresses, QStringList{"203.0.113.77"});
                QVERIFY(pf.installed.isEmpty());
                // The object, the journal and PF say the same as the file.
                QVERIFY(!guard.isArmed());
                QVERIFY(!QFile::exists(directory.filePath("state.json")));
                QVERIFY(!pf.enabled);
                QVERIFY(guard.gatewayStatus().host.isEmpty());
            }
            if (step > 1) continue;
            // ...so the next start of the service changes nothing.
            pf.enableFails = pf.loadFails = false;
            NetworkGuard restarted(std::ref(pf), directory.filePath("state.json"), boot);
            QVERIFY2(restarted.restoreBootProtection(error), qPrintable(error));
            QVERIFY(!restarted.isArmed()); QVERIFY(!restarted.isRequested()); QVERIFY(pf.installed.isEmpty());
        }
    }

    // D1(a)/D4(d). "Saved ON" that is not active (PF was not ready when the
    // service started) plus an "enable" from the user that fails: the user is
    // shown OFF, so OFF is what the next start must find. A Connect that
    // fails for the same reason is nobody's command and keeps the saved ON.
    void explicitEnableThatFailsIsSavedAsOffButAFailedConnectKeepsTheSavedOn()
    {
        for (const bool pinned : {false, true}) {
            QTemporaryDir directory; FakePf pf; QString error, code;
            const auto state = directory.filePath("state.json"), boot = directory.filePath("boot.json");
            NetworkGuard::Policy saved; saved.host = "vpn.example.test";
            if (pinned) saved.addresses = QStringList{"203.0.113.10"};
            QVERIFY(NetworkGuard::writeBootPolicy(boot, saved, true, error));
            NetworkGuard guard(std::ref(pf), state, boot);
            guard.setSystemLookup([](const QString&, QString& detail) { detail = "2 DNS servers asked, none answered"; return QStringList{}; });
            const QUrl gateway("https://vpn.example.test");
            const auto systemRules = pf.root;
            pf.root.clear(); // no PF ruleset yet, as early at boot
            QVERIFY(!guard.restoreBootProtection(error));
            QVERIFY(guard.isRequested()); QVERIFY(!guard.isArmed());
            bool enabled = false;
            QVERIFY(!guard.prepareConnection(gateway, error, &code));
            QCOMPARE(code, QString("requested-not-active"));
            QCOMPARE(savedAddresses(boot, &enabled), saved.addresses); QVERIFY(enabled);
            // The user's own command. With an address it fails on PF, without
            // one on the name; either way nothing is enabled.
            if (!pinned) pf.root = systemRules;
            QVERIFY(!guard.arm(gateway, error, &code));
            QCOMPARE(code, pinned ? QString() : QString("gateway-unresolved-not-enabled"));
            QVERIFY(!guard.isArmed()); QVERIFY(pf.installed.isEmpty());
            enabled = true;
            QCOMPARE(savedAddresses(boot, &enabled), saved.addresses); // what is known about the server stays
            QVERIFY(!enabled);
            NetworkGuard::Policy after; QVERIFY(NetworkGuard::readBootPolicy(boot, after, enabled, error));
            QCOMPARE(after.host, QString("vpn.example.test"));
            pf.root = systemRules;
            NetworkGuard restarted(std::ref(pf), state, boot);
            QVERIFY2(restarted.restoreBootProtection(error), qPrintable(error));
            QVERIFY(!restarted.isArmed()); QVERIFY(!restarted.isRequested()); QVERIFY(pf.installed.isEmpty());
        }
    }

    // D7. An update restores what protects the user and nothing else.
    void installerLeavesASavedOnWithoutGatewayAddressOff()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto state = directory.filePath("state.json"), boot = directory.filePath("boot.json");
        NetworkGuard::Policy saved; saved.host = "vpn.example.test";
        QVERIFY(NetworkGuard::writeBootPolicy(boot, saved, true, error));
        bool leftOff = false;
        {
            NetworkGuard installer(std::ref(pf), state, boot);
            QVERIFY2(installer.restoreBootProtectionForInstaller(error, leftOff), qPrintable(error));
            QVERIFY(leftOff);
            QVERIFY(!installer.isArmed()); QVERIFY(pf.installed.isEmpty());
            QVERIFY(!pf.calls.contains("-E"));
            QVERIFY2(installer.verify(error), qPrintable(error));
        }
        bool enabled = true; NetworkGuard::Policy after;
        QVERIFY(NetworkGuard::readBootPolicy(boot, after, enabled, error));
        QVERIFY(!enabled); QCOMPARE(after.host, QString("vpn.example.test"));
        // The service that starts next reads OFF and blocks nothing.
        NetworkGuard service(std::ref(pf), state, boot);
        QVERIFY(service.restoreBootProtection(error));
        QVERIFY(!service.isArmed()); QVERIFY(!service.isRequested()); QVERIFY(pf.installed.isEmpty());
    }

    void installerRestoresPinnedOrLoadedProtectionExactlyAsBoot()
    {
        // Saved ON with addresses: restored, fail-closed.
        {
            QTemporaryDir directory; FakePf pf; QString error; bool leftOff = true;
            const auto boot = directory.filePath("boot.json");
            QVERIFY(NetworkGuard::writeBootPolicy(boot, policy(), true, error));
            NetworkGuard installer(std::ref(pf), directory.filePath("state.json"), boot);
            QVERIFY2(installer.restoreBootProtectionForInstaller(error, leftOff), qPrintable(error));
            QVERIFY(!leftOff); QVERIFY(installer.isArmed());
            QVERIFY(pf.installed.contains("203.0.113.10")); QVERIFY(pf.installed.contains("ocgui_ks_block"));
        }
        // No address, but the block is loaded right now: it stays, an update
        // never opens a network the user had blocked.
        {
            QTemporaryDir directory; FakePf pf; QString error; bool leftOff = true;
            const auto state = directory.filePath("state.json"), boot = directory.filePath("boot.json");
            {
                NetworkGuard running(std::ref(pf), state, boot);
                QVERIFY(running.arm(QUrl(), error));
            }
            QVERIFY(pf.installed.contains("ocgui_ks_block"));
            NetworkGuard installer(std::ref(pf), state, boot);
            QVERIFY2(installer.restoreBootProtectionForInstaller(error, leftOff), qPrintable(error));
            QVERIFY(!leftOff); QVERIFY(installer.isArmed());
            QVERIFY(pf.installed.contains("ocgui_ks_block"));
            bool enabled = false; savedAddresses(boot, &enabled); QVERIFY(enabled);
        }
        // Saved OFF stays OFF and is not reported as "left off".
        {
            QTemporaryDir directory; FakePf pf; QString error; bool leftOff = true;
            const auto boot = directory.filePath("boot.json");
            QVERIFY(NetworkGuard::writeBootPolicy(boot, policy(), false, error));
            NetworkGuard installer(std::ref(pf), directory.filePath("state.json"), boot);
            QVERIFY(installer.restoreBootProtectionForInstaller(error, leftOff));
            QVERIFY(!leftOff); QVERIFY(!installer.isArmed()); QVERIFY(pf.installed.isEmpty());
        }
    }

    // D3. The DNS client.
    void dnsClientAsksForBothFamiliesAndReturnsIPv4First()
    {
        DnsResponder server(DnsResponder::Answer, {"203.0.113.80", "203.0.113.81"}, {"2001:db8::80"});
        const int before = openDescriptors();
        const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {server.endpoint()});
        QCOMPARE(result.addresses, (QStringList{"203.0.113.80", "203.0.113.81", "2001:db8::80"}));
        QCOMPARE(result.serversAsked, 1); QCOMPARE(result.serversAnswered, 1);
        QVERIFY(result.error.isEmpty());
        QVERIFY2(result.elapsedMs < 1000, qPrintable(QString::number(result.elapsedMs)));
        QCOMPARE(openDescriptors(), before); // every socket is closed again
        QCOMPARE(MacDnsBootstrap::describe(result), QString("1 DNS server asked, 1 answered"));
    }

    void dnsClientGivesUpOnSilenceWithinItsLimitAndRepeatsTheQuestion()
    {
        DnsResponder server(DnsResponder::Silent);
        const int before = openDescriptors();
        QElapsedTimer timer; timer.start();
        const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {server.endpoint()}, 1700);
        QVERIFY2(timer.elapsed() >= 1600 && timer.elapsed() < 2300, qPrintable(QString::number(timer.elapsed())));
        QVERIFY(result.addresses.isEmpty()); QVERIFY(!result.error.isEmpty());
        QCOMPARE(result.serversAsked, 1); QCOMPARE(result.serversAnswered, 0);
        QCOMPARE(MacDnsBootstrap::describe(result), QString("1 DNS server asked, none answered"));
        QCOMPARE(openDescriptors(), before);
        QTest::qWait(50);
        QCOMPARE(server.questions(), 6); // A and AAAA at 0, 0.7 and 1.5 s
        // Nothing keeps asking after the call returned.
        QTest::qWait(900);
        QCOMPARE(server.questions(), 6);
    }

    void dnsClientDefaultLimitIsAboutThreeSeconds()
    {
        DnsResponder server(DnsResponder::Silent);
        QElapsedTimer timer; timer.start();
        QString error;
        QVERIFY(MacDnsBootstrap::queryEndpoints("vpn.example.test", {server.endpoint()}).addresses.isEmpty());
        QVERIFY2(timer.elapsed() >= 2900 && timer.elapsed() < 3600, qPrintable(QString::number(timer.elapsed())));
    }

    void dnsClientIgnoresRepliesWithAnotherIdOrFromAnotherSource()
    {
        for (const auto mode : {DnsResponder::WrongId, DnsResponder::WrongSource}) {
            DnsResponder server(mode);
            const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {server.endpoint()}, 900);
            QVERIFY(result.addresses.isEmpty());
            QCOMPARE(result.serversAnswered, 0);
            QVERIFY(server.questions() >= 2);
        }
    }

    void dnsClientIsNotHeldUpByThreeDeadServersAheadOfAGoodOne()
    {
        DnsResponder dead1(DnsResponder::Silent), dead2(DnsResponder::Silent), dead3(DnsResponder::Silent);
        DnsResponder good(DnsResponder::Answer);
        const int before = openDescriptors();
        QElapsedTimer timer; timer.start();
        const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test",
            {dead1.endpoint(), dead2.endpoint(), dead3.endpoint(), good.endpoint()});
        QVERIFY2(timer.elapsed() < 600, qPrintable(QString::number(timer.elapsed())));
        QCOMPARE(result.addresses, (QStringList{"203.0.113.80", "2001:db8::80"}));
        QCOMPARE(result.serversAsked, 4); QCOMPARE(result.serversAnswered, 1);
        QCOMPARE(openDescriptors(), before);
        // Asked again at once, as the service does on a second Connect: no
        // exhausted pool, no leftover lookups in the way.
        for (int again = 0; again != 5; ++again)
            QCOMPARE(MacDnsBootstrap::queryEndpoints("vpn.example.test",
                {dead1.endpoint(), dead2.endpoint(), dead3.endpoint(), good.endpoint()}).addresses.size(), 2);
        QVERIFY2(timer.elapsed() < 3000, qPrintable(QString::number(timer.elapsed())));
    }

    void dnsClientRejectsAddressesNoGatewayCanHave()
    {
        DnsResponder server(DnsResponder::Answer,
            {"127.0.0.1", "0.0.0.0", "224.0.0.5", "169.254.1.1", "255.255.255.255", "203.0.113.82"},
            {"::", "::1", "ff02::1", "fe80::1", "2001:db8::82"});
        const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {server.endpoint()});
        QCOMPARE(result.addresses, (QStringList{"203.0.113.82", "2001:db8::82"}));
    }

    void dnsClientStopsEarlyOnACompleteNegativeAnswer()
    {
        DnsResponder unknown(DnsResponder::NoSuchName), dead(DnsResponder::Silent);
        QElapsedTimer timer; timer.start();
        const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {unknown.endpoint(), dead.endpoint()});
        QVERIFY2(timer.elapsed() < 1500, qPrintable(QString::number(timer.elapsed())));
        QVERIFY(result.addresses.isEmpty());
        QCOMPARE(result.serversAsked, 2); QCOMPARE(result.serversAnswered, 1);
        QCOMPARE(MacDnsBootstrap::describe(result), QString("2 DNS servers asked, 1 answered without an address for this name"));
        // A later server that knows the name still wins over an earlier "no".
        DnsResponder good(DnsResponder::Answer);
        QCOMPARE(MacDnsBootstrap::queryEndpoints("vpn.example.test", {unknown.endpoint(), good.endpoint()}).addresses.size(), 2);
    }

    // Final review of 1.3.3 (C2). Two resolvers, one of which does not know
    // the name: its complete "no" used to end the lookup as soon as the other
    // one had given a single address, and the second address family was lost
    // (on an IPv4-only network a pin of IPv6 addresses alone connects nowhere).
    void dnsClientKeepsBothFamiliesWhenAnotherServerSaysNoInBetween()
    {
        for (const bool v4Late : {false, true}) {
            // One family at once, the other 80 ms later; the "no" comes in between.
            DnsResponder good(DnsResponder::Answer, {"203.0.113.80"}, {"2001:db8::80"},
                {0, 2, 0, 0, v4Late ? 80 : 0, v4Late ? 0 : 80});
            DnsResponder unknown(DnsResponder::NoSuchName, {}, {}, {0, 2, 0, 30});
            for (const bool unknownFirst : {true, false}) {
                QElapsedTimer timer; timer.start();
                const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test",
                    unknownFirst ? QList<MacDnsBootstrap::Endpoint>{unknown.endpoint(), good.endpoint()}
                                 : QList<MacDnsBootstrap::Endpoint>{good.endpoint(), unknown.endpoint()});
                QCOMPARE(result.addresses, (QStringList{"203.0.113.80", "2001:db8::80"}));
                // ...and the server that knows the name still ends it early.
                QVERIFY2(timer.elapsed() < 600, qPrintable(QString::number(timer.elapsed())));
            }
        }
    }

    // A server that cannot answer right now (SERVFAIL just after wake,
    // REFUSED) has not said "there is no such name": the question is asked
    // again, as it is to a server that stays silent.
    void dnsClientAsksAgainAfterAServerFailure()
    {
        for (const int code : {2, 5}) {
            DnsResponder server(DnsResponder::Answer, {"203.0.113.80"}, {"2001:db8::80"}, {2, code, 0, 0});
            QElapsedTimer timer; timer.start();
            const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {server.endpoint()});
            QCOMPARE(result.addresses, (QStringList{"203.0.113.80", "2001:db8::80"}));
            QVERIFY2(timer.elapsed() >= 600 && timer.elapsed() < 1400, qPrintable(QString::number(timer.elapsed())));
            QCOMPARE(result.serversAnswered, 1); QCOMPARE(result.serversFailed, 0);
            QCOMPARE(server.questions(), 4); // both questions twice
        }
    }

    void dnsClientReportsAServerThatOnlyFailsAndDoesNotWaitForIt()
    {
        DnsResponder broken(DnsResponder::Answer, {"203.0.113.80"}, {}, {-1, 2, 0, 0});
        const int before = openDescriptors();
        QElapsedTimer timer; timer.start();
        auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {broken.endpoint()});
        // Asked three times; after the last error there is nothing to wait for.
        QVERIFY2(timer.elapsed() >= 1400 && timer.elapsed() < 2300, qPrintable(QString::number(timer.elapsed())));
        QVERIFY(result.addresses.isEmpty());
        QCOMPARE(result.serversAsked, 1); QCOMPARE(result.serversAnswered, 0); QCOMPARE(result.serversFailed, 1);
        QCOMPARE(MacDnsBootstrap::describe(result), QString("1 DNS server asked, 1 answered with an error"));
        QCOMPARE(broken.questions(), 6);
        QCOMPARE(openDescriptors(), before);
        // An error is not a negative answer: it does not cut the others short.
        DnsResponder slow(DnsResponder::Answer, {"203.0.113.81"}, {"2001:db8::81"}, {0, 2, 0, 900});
        result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {broken.endpoint(), slow.endpoint()});
        QCOMPARE(result.addresses, (QStringList{"203.0.113.81", "2001:db8::81"}));
        DnsResponder unknown(DnsResponder::NoSuchName), dead(DnsResponder::Silent);
        result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {unknown.endpoint(), broken.endpoint(), dead.endpoint()});
        QCOMPARE(MacDnsBootstrap::describe(result),
            QString("3 DNS servers asked, 1 answered without an address for this name, 1 answered with an error"));
    }

    // One fast "no such name" (a home router asked about a company name)
    // used to end the lookup after 0.6 s, before the questions were repeated.
    void dnsClientNegativeAnswerDoesNotOutrunTheRepeatedQuestion()
    {
        DnsResponder unknown(DnsResponder::NoSuchName);
        {
            // The first datagrams to the server that knows the name were lost.
            DnsResponder lossy(DnsResponder::Answer, {"203.0.113.80"}, {"2001:db8::80"}, {0, 2, 2, 0});
            QElapsedTimer timer; timer.start();
            const auto result = MacDnsBootstrap::queryEndpoints("vpn.example.test", {unknown.endpoint(), lossy.endpoint()});
            QCOMPARE(result.addresses, (QStringList{"203.0.113.80", "2001:db8::80"}));
            QVERIFY2(timer.elapsed() < 1400, qPrintable(QString::number(timer.elapsed())));
            QCOMPARE(result.serversAnswered, 2);
        }
        // ...or it is simply slower than the one that says no.
        DnsResponder slow(DnsResponder::Answer, {"203.0.113.80"}, {"2001:db8::80"}, {0, 2, 0, 900});
        QCOMPARE(MacDnsBootstrap::queryEndpoints("vpn.example.test", {unknown.endpoint(), slow.endpoint()}).addresses.size(), 2);
    }

    // The resolver used before the block exists (dns_sd). "localhost" is
    // answered inside this machine, so the test needs no network: the answer
    // arrives, loopback is not an address a gateway can have, and the request
    // is cancelled and its socket closed when the call returns.
    void systemResolverAnswersWithinItsLimitAndLeavesNothingBehind()
    {
        const int before = openDescriptors();
        QElapsedTimer timer; timer.start();
        const auto local = MacDnsBootstrap::systemLookup("localhost", 2000);
        QVERIFY2(timer.elapsed() < 2600, qPrintable(QString::number(timer.elapsed())));
        QVERIFY(local.addresses.isEmpty());
        QVERIFY(!local.error.isEmpty());
        QCOMPARE(local.serversAsked, 1);
        QCOMPARE(openDescriptors(), before);
        // A name that cannot be put into a question is refused at once.
        timer.restart();
        const auto invalid = MacDnsBootstrap::systemLookup(QString(), 2000);
        QVERIFY(invalid.addresses.isEmpty()); QCOMPARE(invalid.serversAsked, 0);
        QVERIFY2(timer.elapsed() < 500, qPrintable(QString::number(timer.elapsed())));
        QCOMPARE(openDescriptors(), before);
    }

    void dnsClientHandlesUnusableInput()
    {
        const int before = openDescriptors();
        QElapsedTimer timer; timer.start();
        QVERIFY(MacDnsBootstrap::queryEndpoints("vpn.example.test", {}).addresses.isEmpty());
        QVERIFY(MacDnsBootstrap::queryEndpoints("vpn.example.test", {{"not-an-address", 53}, {"fe80::1%no-such-if0", 53}}).serversAsked == 0);
        QVERIFY(!MacDnsBootstrap::queryEndpoints(QString(70, 'a') + ".test", {{"127.0.0.1", 9}}).error.isEmpty());
        QString error;
        QVERIFY(MacDnsBootstrap::lookup("vpn.example.test", {}, error).isEmpty()); QVERIFY(!error.isEmpty());
        QVERIFY2(timer.elapsed() < 500, qPrintable(QString::number(timer.elapsed())));
        QCOMPARE(openDescriptors(), before);
    }

    void systemDnsServersKeepTheScopeOfLinkLocalAddresses()
    {
        const QString output = "resolver #1\n  nameserver[0] : fe80::1%en0\n  nameserver[1] : 192.0.2.53\n"
            "  nameserver[2] : 2001:db8::53\nresolver #2\n  nameserver[0] : 192.0.2.53\n  nameserver[1] : fe80::2\n"
            "  nameserver[2] : ff02::fb\n  nameserver[3] : not-an-address\n";
        QCOMPARE(MacDnsBootstrap::parseServers(output), (QStringList{"fe80::1%en0", "192.0.2.53", "2001:db8::53"}));
        // The firewall rule needs the address, the socket needs the interface.
        QString error;
        const auto rules = NetworkGuard::dnsBootstrapRules(policy(), {"fe80::1%en0"}, error);
        QVERIFY2(rules.contains("to fe80::1 port 53"), qPrintable(error + rules));
        QCOMPARE(parse(rules.toUtf8()).exitCode, 0);
        QCOMPARE(MacDnsBootstrap::ordered({"2001:db8::1", "203.0.113.2", "2001:db8::1", "203.0.113.1"}),
            (QStringList{"203.0.113.2", "203.0.113.1", "2001:db8::1"}));
    }
};

QTEST_GUILESS_MAIN(MacKillSwitchTest)
#include "MacKillSwitchTest.moc"
