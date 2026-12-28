// SPDX-License-Identifier: GPL-2.0-or-later
#include "LocalNetworks.h"
#include "Digest.h"
#include "ServiceFile.h"

#include <QFutureWatcher>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QtConcurrent>
#include <utility>

using Office::Link;

namespace {

// The net below the news, and the only way where they do not work.
constexpr int lookEveryMs = 10 * 1000, lookWithoutNewsMs = 2 * 1000;
constexpr qint64 pageOpenMs = 2 * 60 * 1000;

const QString notSaved = QStringLiteral("The list of allowed networks could not be saved");
const QString moved = QStringLiteral("The network is another one now: nothing was changed");
constexpr int mostCompany = 32; // as many as the administrator's file may name

// Not known counts as every address there is.
bool meets(const std::optional<QList<Office::Range>>& ranges, const QString& subnet)
{
    const auto own = Office::range(subnet);
    return !ranges || !own || std::any_of(ranges->cbegin(), ranges->cend(), [&](const Office::Range& one) { return one.meets(*own); });
}

} // namespace

LocalNetworks::LocalNetworks(const QString& file, OfficeMode::Environment environment, QObject* parent)
    : QObject(parent), m_file(file), m_environment(std::move(environment)),
      m_salt(QByteArray::number(QRandomGenerator::system()->generate64(), 16) + QByteArray::number(QRandomGenerator::system()->generate64(), 16))
{
    m_reader.setMaxThreadCount(2);
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, &LocalNetworks::tick);
}

LocalNetworks::~LocalNetworks()
{
    m_news.reset();
    m_reader.waitForDone();
}

// --- What is kept ------------------------------------------------------------

void LocalNetworks::load()
{
    static const QRegularExpression hardware(QRegularExpression::anchoredPattern(QStringLiteral("([0-9a-f]{2}:){5}[0-9a-f]{2}")));
    m_networks.clear();
    const auto text = ServiceFile::read(m_file, 64 * 1024);
    const auto state = text ? QJsonDocument::fromJson(*text).object() : QJsonObject();
    if (state.value("schema").toInt() != 1) return;
    for (const auto& value : state.value("networks").toArray()) {
        const auto entry = value.toObject();
        const Network network{entry.value("router").toString(), entry.value("hardware").toString(), entry.value("subnet").toString()};
        // Written as networkOf() does. One without its range would be good
        // for any range: the person is asked again.
        const auto subnet = QHostAddress::parseSubnet(network.subnet);
        const bool whole = Office::range(network.subnet) && subnet.first.toString() + QLatin1Char('/') + QString::number(subnet.second) == network.subnet
            && QHostAddress(network.router).isInSubnet(subnet);
        const bool twice = std::any_of(m_networks.cbegin(), m_networks.cend(), [&](const Network& other) { return other.sameRouter(network); });
        if (m_networks.size() < most && !twice && whole && hardware.match(network.hardware).hasMatch()) m_networks << network;
    }
}

bool LocalNetworks::save(QString& error) const
{
    if (m_networks.isEmpty()) {
        // Nothing is left behind on a computer that does not use this.
        if (!QFile::exists(m_file) || QFile::remove(m_file)) return true;
    } else {
        QJsonArray networks;
        for (const auto& network : m_networks)
            networks.append(QJsonObject{{"router", network.router}, {"hardware", network.hardware}, {"subnet", network.subnet}});
        if (ServiceFile::write(m_file, QJsonDocument(QJsonObject{{"schema", 1}, {"networks", networks}}).toJson(QJsonDocument::Compact))) return true;
    }
    error = notSaved;
    log(QStringLiteral("Local network: the list could not be written"));
    return false;
}

// --- Commands ------------------------------------------------------------------

void LocalNetworks::look()
{
    m_lookUntil = m_environment.now().running + pageOpenMs;
    if (!m_seen) watch();
}

bool LocalNetworks::allowHere(bool allowed, const QString& shown, QString& error)
{
    error.clear();
    const auto link = here();
    // The computer has moved since the box was ticked: that was said of the network before.
    const bool other = m_allowed && m_seen && link && shown != name(*link);
    const auto why = !m_allowed ? QStringLiteral("policy") : !m_seen ? QStringLiteral("looking")
        : !link ? QStringLiteral("offline") : allowed && !other ? obstacle(*link) : QString();
    if (other || !why.isEmpty()) {
        look(); // whoever asks once more gets another answer than "looking"
        error = other ? moved : QStringLiteral("This network cannot be allowed: %1").arg(why);
        return false;
    }
    if (allowed == known(*link)) return true;
    const auto network = networkOf(*link);
    if (allowed) {
        // The same router with another range of addresses: the permission is for the new one.
        const auto before = m_networks;
        m_networks.removeIf([&](const Network& old) { return old.sameRouter(network); });
        m_networks << network;
        if (!save(error)) { m_networks = before; return false; }
    } else {
        // Closed in any case; that it could not be written down is said.
        m_networks.removeAll(network);
        save(error);
    }
    log(QStringLiteral("Local network: the present one is %1, %2 in the list").arg(QLatin1String(allowed ? "allowed" : "forgotten")).arg(m_networks.size()));
    evaluate();
    return error.isEmpty();
}

bool LocalNetworks::forget(QString& error)
{
    error.clear();
    m_networks.clear();
    save(error);
    log(QStringLiteral("Local network: the list was emptied"));
    evaluate();
    if (!wanted()) watch();
    return error.isEmpty();
}

void LocalNetworks::setAllowed(bool allowed)
{
    if (m_allowed == allowed) return;
    m_allowed = allowed;
    if (!allowed) log(QStringLiteral("Local network: not allowed by the administrator"));
    watch();
}

void LocalNetworks::setCompany(const QStringList& networks)
{
    const auto company = Office::ranges(networks, mostCompany);
    if (m_company == company) return;
    m_company = company;
    if (m_started) evaluate();
}

void LocalNetworks::setTunnel(const QString& name, const QStringList& networks)
{
    const auto leads = name.isEmpty() ? Ranges(QList<Office::Range>()) : Office::vpnRanges(networks);
    const bool same = m_tunnel == name;
    if (same && m_vpn == leads) return;
    m_tunnel = name; m_vpn = leads;
    if (!leads) log(QStringLiteral("Local network: the networks of the VPN cannot be read, the devices stay closed while it is up"));
    // At once, with the connections as they were seen last: a look takes its time.
    if (m_started) evaluate();
    if (!same) lookAgain();
}

// --- Watching --------------------------------------------------------------------

void LocalNetworks::start()
{
    m_started = true;
    watch();
}

void LocalNetworks::watch()
{
    if (!m_started) return;
    if (!wanted()) {
        m_news.reset();
        m_timer.stop();
        // Begun again later it must not go on with what was seen today.
        m_links.clear(); m_seen = false; m_newest = m_readings;
        evaluate();
        return;
    }
    if (!m_news && m_environment.watch) {
        QString error;
        m_news = m_environment.watch([this] { lookAgain(); }, error);
        if (!m_news) log(QStringLiteral("Local network: no news about the network, looking every %1 s: %2").arg(lookWithoutNewsMs / 1000).arg(error));
    }
    evaluate();
    lookAgain();
    schedule();
}

void LocalNetworks::read(bool patient)
{
    if (!m_started || !wanted()) return;
    if (auto& running = patient ? m_searching : m_reading; running) { (patient ? m_searchAgain : m_readAgain) = true; return; }
    else running = true;
    const auto number = ++m_readings;
    auto watcher = new QFutureWatcher<QList<Link>>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, number, patient] {
        const auto links = watcher->result();
        watcher->deleteLater();
        (patient ? m_searching : m_reading) = false;
        // A patient reading may be overtaken by a quick one that saw more.
        if (wanted() && number > m_newest) {
            m_newest = number;
            m_links = links; m_seen = true;
            bool unknown = false;
            for (const auto& link : links) unknown |= link.kind == Link::Kind::Uplink && link.hardware.isEmpty();
            if (const auto link = here(); patient && link && link->hardware.isEmpty()) m_nameless = *link;
            evaluate();
            if (unknown && !patient) read(true);
        }
        if (std::exchange(patient ? m_searchAgain : m_readAgain, false)) read(patient);
    });
    watcher->setFuture(QtConcurrent::run(&m_reader, [links = m_environment.links, tunnel = m_tunnel, patient] { return links(tunnel, patient); }));
}

void LocalNetworks::tick()
{
    if (m_lookUntil && m_environment.now().running >= m_lookUntil) m_lookUntil = 0;
    if (!wanted()) { watch(); return; }
    lookAgain();
    schedule();
}

void LocalNetworks::schedule()
{
    if (m_environment.watch) m_timer.start(m_news ? lookEveryMs : lookWithoutNewsMs);
}

// --- Deciding -------------------------------------------------------------------------

// The connection that carries ordinary traffic: "this network" of the person.
const Link* LocalNetworks::here() const
{
    for (const auto& link : m_links) if (link.kind == Link::Kind::Uplink && link.primary) return &link;
    return nullptr;
}

LocalNetworks::Network LocalNetworks::networkOf(const Link& link)
{
    QString why;
    const auto found = Office::localNetwork(link, why);
    return {link.router, link.hardware, found ? found->subnet : QString()};
}

// Enough to tell this network from the one before, and no address in it.
QString LocalNetworks::name(const Link& link) const
{
    const auto network = networkOf(link);
    if (m_name.isEmpty() || !(network == m_named)) {
        m_named = network;
        m_name = QString::fromLatin1(Digest::sha256(m_salt + (network.router + QLatin1Char('|') + network.hardware + QLatin1Char('|') + network.subnet).toUtf8()).toHex().left(8));
    }
    return m_name;
}

QString LocalNetworks::obstacle(const Link& link, std::optional<Office::LocalNetwork>* network) const
{
    QString why;
    const auto found = Office::localNetwork(link, why);
    if (!found) return why;
    if (link.hardware.isEmpty()) return link == m_nameless ? QStringLiteral("no-router") : QStringLiteral("looking");
    // The same one in many companies and hotels: it would be allowed there, too.
    if (Office::Logic::sharedHardware(link.hardware)) return QStringLiteral("shared-router");
    // A phone or a computer that shares its connection has made this address up:
    // another one the next time, or the same one in somebody else's network. The
    // office is not remembered behind it either.
    if (Office::Logic::madeUp(link.hardware)) return QStringLiteral("made-up-router");
    // What a program sends to a server of the company would reach a device here instead.
    if (meets(m_company, found->subnet)) return QStringLiteral("company");
    const auto here = networkOf(link);
    const bool room = m_networks.size() < most || std::any_of(m_networks.cbegin(), m_networks.cend(), [&](const Network& old) { return old.sameRouter(here); });
    if (!room) return QStringLiteral("full");
    // The same for what the VPN leads to, as long as it is up. A VPN that only
    // takes everything names no address as its own, and the devices stay open.
    if (!m_tunnel.isEmpty() && meets(m_vpn, found->subnet)) return QStringLiteral("vpn");
    if (network) *network = found;
    return {};
}

void LocalNetworks::evaluate()
{
    // Without a permission nothing is watched, and there are no connections here.
    QList<Office::LocalNetwork> open;
    QStringList kept;
    for (const auto& link : std::as_const(m_links)) {
        if (link.kind != Link::Kind::Uplink || !known(link)) continue;
        std::optional<Office::LocalNetwork> network;
        const auto why = obstacle(link, &network);
        if (why.isEmpty() && open.size() < Office::Access::mostLocals) open << *network;
        if (why == QLatin1String("company") || why == QLatin1String("vpn")) kept << why + QStringLiteral(" on ") + link.name;
    }
    if (kept != m_kept) {
        m_kept = kept;
        if (!kept.isEmpty()) log(QStringLiteral("Local network: allowed, but the addresses are those of the company, closed: %1").arg(kept.join(QStringLiteral(", "))));
    }
    if (open != m_open) {
        m_open = open;
        QStringList shown;
        for (const auto& network : open) shown << network.subnet + QStringLiteral(" on ") + network.name;
        log(QStringLiteral("Local network: devices %1").arg(shown.isEmpty() ? QStringLiteral("closed") : QStringLiteral("allowed in ") + shown.join(QStringLiteral(", "))));
        emit changed();
    }
    const auto now = status();
    if (now != m_shown) { m_shown = now; emit statusChanged(); }
}

QJsonObject LocalNetworks::status() const
{
    const auto link = here();
    const auto why = !m_allowed ? QStringLiteral("policy") : !m_started || !wanted() ? QString()
        : !m_seen ? QStringLiteral("looking") : link ? obstacle(*link) : QStringLiteral("offline");
    const bool possible = m_allowed && m_seen && link && why.isEmpty();
    return {{"available", m_allowed}, {"why", why}, {"here", possible && known(*link)}, {"canAdd", possible && !known(*link)},
        {"networks", int(m_networks.size())}, {"network", m_seen && link ? name(*link) : QString()}, {"link", m_seen && link ? link->name : QString()}};
}
