// SPDX-License-Identifier: GPL-2.0-or-later
#include "PortalCheck.h"

#include <QElapsedTimer>
#include <QEventLoop>
#include <QHostAddress>
#include <QNetworkProxy>
#include <QTcpSocket>
#include <QTimer>
#include <QUrl>
#include <algorithm>
#ifdef Q_OS_MACOS
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace Portal {
namespace {

constexpr int connectLimitMs = 1500;
constexpr int limitMs = 5000;
// "cancelled" and the limits are looked at this often.
constexpr int sliceMs = 40;
// The genuine pages have 69 and 22 bytes.
constexpr int mostGenuine = 256;

// The value of a header, without the spaces around it.
std::optional<QByteArray> header(const QList<QByteArray>& lines, const QByteArray& name)
{
    for (const auto& line : lines.mid(1)) {
        const auto colon = line.indexOf(':');
        if (colon > 0 && line.left(colon).trimmed().toLower() == name) return line.mid(colon + 1).trimmed();
    }
    return {};
}

// Only a login page stands in between when the socket goes over the connection
// the question is about. Windows sends from an own address only over the
// adapter that has it; macOS has to be told.
bool holdTo(QTcpSocket& socket, const Office::Link& link, bool version6)
{
#ifdef Q_OS_MACOS
    const unsigned int index = link.index;
    return index && ::setsockopt(int(socket.socketDescriptor()), version6 ? IPPROTO_IPV6 : IPPROTO_IP,
        version6 ? IPV6_BOUND_IF : IP_BOUND_IF, &index, sizeof(index)) == 0;
#else
    Q_UNUSED(socket); Q_UNUSED(version6);
    return link.index != 0;
#endif
}

QHostAddress ownAddress(const Office::Link& link, QAbstractSocket::NetworkLayerProtocol protocol)
{
    for (const auto& entry : link.addresses)
        if (const QHostAddress own(entry.section(QLatin1Char('/'), 0, 0)); own.protocol() == protocol) return own;
    return {};
}

} // namespace

Page applePage()
{
    return {QStringLiteral("captive.apple.com"), QStringLiteral("/hotspot-detect.html"), "<title>success</title>"};
}

Page windowsPage()
{
    return {QStringLiteral("www.msftconnecttest.com"), QStringLiteral("/connecttest.txt"), "microsoft connect test"};
}

Page systemPage()
{
#ifdef Q_OS_WIN
    return windowsPage();
#else
    return applePage();
#endif
}

QString address(const Page& page) { return QStringLiteral("http://") + page.host + page.path; }

QByteArray question(const Page& page)
{
    // 1.0: the answer comes in one piece and ends with the connection. No
    // cookies, no language, and no name of a program either.
    return "GET " + page.path.toLatin1() + " HTTP/1.0\r\nHost: " + page.host.toLatin1() + "\r\nConnection: close\r\n\r\n";
}

std::optional<Reply> judge(const QByteArray& received, bool ended, const Page& page)
{
    const bool full = received.size() >= mostBytes;
    if (received.size() >= 5 && !received.startsWith("HTTP/")) return Reply{};
    auto end = received.indexOf("\r\n\r\n"), body = end + 4;
    if (const auto other = received.indexOf("\n\n"); other >= 0 && (end < 0 || other < end)) { end = other; body = end + 2; }
    if (end < 0) return ended || full ? std::optional(Reply{}) : std::nullopt;

    const auto lines = received.left(end).split('\n');
    const int code = lines.first().trimmed().split(' ').value(1).toInt();
    if (code == 511) return Reply{Answer::Login, {}}; // "Network Authentication Required"
    if (code >= 300 && code < 400) {
        const auto location = header(lines, "location");
        if (!location) return Reply{};
        return Reply{Answer::Login, QUrl(QString::fromLatin1(location->left(2048))).host(QUrl::FullyEncoded).left(253)};
    }
    // An error is no login page: the way to the genuine one may be broken.
    if (code != 200) return Reply{};
    const auto content = received.mid(body);
    if (content.size() > mostGenuine) return Reply{Answer::Login, {}};
    bool number = false;
    const auto length = header(lines, "content-length").value_or(QByteArray()).toLongLong(&number);
    if (!ended && !(number && content.size() >= length)) return {};
    if (content.toLower().contains(page.mark)) return Reply{Answer::Internet, {}};
    // Cut off, or a proxy on the way that has nothing to say.
    if (content.trimmed().isEmpty() || (number && content.size() < length)) return Reply{};
    return Reply{Answer::Login, {}};
}

QStringList reachable(const Office::Link& link, const QStringList& addresses)
{
    QStringList result;
    for (const auto protocol : {QAbstractSocket::IPv4Protocol, QAbstractSocket::IPv6Protocol}) {
        if (ownAddress(link, protocol).isNull()) continue;
        for (const auto& text : addresses)
            if (QHostAddress(text).protocol() == protocol && !result.contains(text)) result << text;
    }
    return result.mid(0, mostAddresses);
}

Reply ask(const Office::Link& link, const QStringList& addresses, const Page& page, const std::atomic<bool>* cancelled, quint16 port)
{
    QElapsedTimer clock;
    clock.start();
    for (const auto& address : reachable(link, addresses)) {
        const QHostAddress target(address);
        const auto own = ownAddress(link, target.protocol());
        const auto connectBy = std::min<qint64>(clock.elapsed() + connectLimitMs, limitMs);
        QTcpSocket socket;
        socket.setProxy(QNetworkProxy::NoProxy);
        socket.setReadBufferSize(mostBytes);
        if (!socket.bind(own) || !holdTo(socket, link, target.protocol() == QAbstractSocket::IPv6Protocol)) continue;

        QEventLoop loop;
        QByteArray received;
        std::optional<Reply> reply;
        bool over = false;
        const auto finish = [&] { over = true; loop.quit(); };
        const auto read = [&](bool ended) {
            if (over) return;
            received += socket.read(mostBytes - received.size());
            reply = judge(received, ended, page);
            if (reply || ended) finish();
        };
        QObject::connect(&socket, &QTcpSocket::connected, &loop, [&] {
            // Another program that takes over connections, or another address by now.
            if (socket.localAddress() == own) socket.write(question(page)); else finish();
        });
        QObject::connect(&socket, &QTcpSocket::readyRead, &loop, [&] { read(false); });
        // Also the ordinary end; what has arrived with it is still to be read.
        QObject::connect(&socket, &QTcpSocket::errorOccurred, &loop, [&] { read(true); });
        QTimer look;
        QObject::connect(&look, &QTimer::timeout, &loop, [&] {
            const auto now = clock.elapsed();
            if ((cancelled && *cancelled) || now >= limitMs
                || (now >= connectBy && socket.state() != QAbstractSocket::ConnectedState)) finish();
        });
        look.start(sliceMs);
        socket.connectToHost(target, port);
        if (!over) loop.exec();
        socket.disconnect(&loop); // the end of the socket is no news any more
        socket.abort();
        if (cancelled && *cancelled) return {};
        // Whoever has answered has said it; the other address is for a dead one.
        if (reply && reply->answer != Answer::Silent) return *reply;
        if (clock.elapsed() >= limitMs) break;
    }
    return {};
}

bool Rounds::follow(const Here& here, qint64 now)
{
    if (here == m_here) return false;
    const auto before = m_here;
    m_here = here;
    if (!again(now)) ++m_number;
    if (here.network != before.network) { m_state = State::Unknown; m_plan = Door::None; m_left = 0; }
    if (here.door == Door::None || here.door == m_plan) return true;
    m_plan = here.door;
    m_left = here.door == Door::Closed ? closedRounds : openRounds;
    m_next = now;
    // Closed again without a VPN: a login may be wanted once more.
    if (here.door == Door::Closed && m_state == State::Done) m_state = State::Unknown;
    return true;
}

bool Rounds::again(qint64 now)
{
    if (!m_asking) return false;
    ++m_number;
    m_asking = false;
    ++m_left;
    m_next = now;
    return true;
}

quint32 Rounds::ask(qint64 now)
{
    m_asking = true;
    --m_left;
    m_next = now + (m_here.door == Door::Opened ? openPauseMs : closedPauseMs);
    return m_number;
}

void Rounds::answered(quint32 number, Answer answer)
{
    if (number != m_number || !m_asking) return;
    m_asking = false;
    if (answer == Answer::Login) m_state = State::Login;
    if (answer != Answer::Internet) return;
    // Only a login that was wanted can be done: some networks let these pages through.
    m_state = m_state == State::Login && m_here.door == Door::Opened ? State::Done : State::Unknown;
    m_left = 0;
}

QString stateName(Rounds::State state)
{
    return state == Rounds::State::Login ? QStringLiteral("login") : state == Rounds::State::Done ? QStringLiteral("done") : QString();
}

} // namespace Portal
