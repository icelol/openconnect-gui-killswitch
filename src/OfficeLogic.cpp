// SPDX-License-Identifier: GPL-2.0-or-later
#include "OfficeLogic.h"

#include <QHostAddress>
#include <QJsonArray>

#include <algorithm>

namespace Office {
namespace {

// Nothing is said about a new network before this, or before two rounds failed.
constexpr qint64 quietMs = 5000;
// A router whose hardware address is not known yet, right after the connection came up.
constexpr qint64 hardwareGraceMs = 2000;
// The same numbers behind a router that shows another sign than before, or none:
// time for a second look and for the servers to say that it is the same network.
constexpr qint64 doubtMs = 15000;
// Method Watch: a longer absence of every connection closes. Lunch with the lid
// closed is felt in no way; the way home ends with a closed network.
constexpr qint64 watchAbsenceMs = 10 * 60 * 1000;
constexpr qint64 provenRoundMs = 60 * 1000;
// So long may every server be silent before the network is no office any more.
constexpr qint64 silenceMs = 3 * 60 * 1000;
// Open from memory only: time for a cable or a Wi-Fi that is still coming up.
constexpr qint64 memoryMs = 30 * 1000;
// Behind a router whose network may change without a sign.
constexpr qint64 changeableRoundMs = 10 * 1000;
constexpr int changeableMisses = 3;
// The longest pause outside behind a phone: it may be back in the office at any time.
constexpr qint64 phoneRoundMs = 15 * 1000;
// A proof every minute is no reason to write the state every minute.
constexpr qint64 sameProof = 60 * 60;
// A check has its own time limit; an answer that never comes must not stop the rounds.
constexpr qint64 lostRoundMs = 20 * 1000;
constexpr int memoryLimit = 64;

qint64 pause(int failures, bool open)
{
    // Between the end of a failed round and the next one.
    static constexpr int closedPauses[] = {500, 1000, 5000, 10000, 20000, 30000};
    static constexpr int openPauses[] = {1000, 5000, 15000, 30000};
    const int index = std::max(0, failures - 1);
    if (open) return openPauses[std::min(index, int(std::size(openPauses)) - 1)];
    if (index < int(std::size(closedPauses))) return closedPauses[index];
    return index < 16 ? 60 * 1000 : 5 * 60 * 1000;
}

QString addressOf(const QString& withPrefix) { return withPrefix.section(QLatin1Char('/'), 0, 0); }
bool version4(const QString& address) { return !address.contains(QLatin1Char(':')); }
QString firstVersion4(const Link& link)
{
    for (const auto& address : link.addresses) if (version4(address)) return addressOf(address);
    return {};
}

} // namespace

QString placeName(Place place)
{
    switch (place) {
    case Place::Offline: return QStringLiteral("offline");
    case Place::Checking: return QStringLiteral("checking");
    case Place::Office: return QStringLiteral("office");
    case Place::Outside: return QStringLiteral("outside");
    case Place::Opened: return QStringLiteral("opened");
    }
    return {};
}

QString whyName(Why why)
{
    switch (why) {
    case Why::None: return {};
    case Why::Silent: return QStringLiteral("silent");
    case Why::OtherKey: return QStringLiteral("other-key");
    case Why::OtherPath: return QStringLiteral("other-path");
    case Why::OtherConnection: return QStringLiteral("other-connection");
    case Why::SecondConnection: return QStringLiteral("second-connection");
    }
    return {};
}

// Two routers that stand in for each other share a hardware address, and it is
// only the number of their group: VRRP and CARP, HSRP, GLBP, FGCP.
// Behind the same router address it is the same one in many companies.
bool Logic::sharedHardware(const QString& hardware)
{
    for (const auto prefix : {"00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:00:0c:9f:f", "00:05:73:a0:0", "00:07:b4:", "00:09:0f:09:"})
        if (hardware.startsWith(QLatin1String(prefix), Qt::CaseInsensitive)) return true;
    return false;
}

bool Logic::madeUp(const QString& hardware)
{
    bool known = false;
    const int first = hardware.left(2).toInt(&known, 16);
    return known && (first & 2);
}

bool Logic::changeable(const QString& router, const QString& hardware) const
{
    if (hardware.isEmpty() || madeUp(hardware)) return true;
    const QHostAddress address(router);
    if (m_networks.isEmpty() || address.protocol() != QAbstractSocket::IPv4Protocol) return false;
    return std::none_of(m_networks.begin(), m_networks.end(), [&](const QString& range) { return rangeContains(range, router); });
}

void Logic::setPolicy(const QStringList& networks, int rememberDays, const QList<CheckServer>& checks)
{
    m_networks = networks;
    m_rememberDays = rememberDays;
    m_checks = checks;
}

bool Logic::sameNetwork(const Presence& before, const Link& now)
{
    if (before.link.router != now.router) return false;
    if (!before.seen.isEmpty() && !now.hardware.isEmpty()) return before.seen == now.hardware;
    // The hardware address is looked up apart from the rest and may be missing
    // for a moment. The own address then has to be the same one.
    const auto own = firstVersion4(now);
    if (!own.isEmpty() || !firstVersion4(before.link).isEmpty()) return firstVersion4(before.link) == own;
    // With IPv6 there are several, and some of them change every day.
    return std::any_of(now.addresses.begin(), now.addresses.end(), [&](const QString& address) { return before.link.addresses.contains(address); });
}

Logic::Network Logic::networkOf(const Presence& presence, const Moment& now)
{
    const bool held = presence.link.hardware.isEmpty() && now.running < presence.holdsUntil;
    return {presence.link.router, held ? presence.sign : presence.link.hardware};
}

qint64 Logic::provenAt(const Network& network) const
{
    // Without the hardware address the router is only a common number.
    if (network.hardware.isEmpty() || network.router.isEmpty() || changeable(network.router, network.hardware)) return 0;
    for (const auto& entry : m_memory) if (entry.network == network) return entry.provenAt;
    return 0;
}

bool Logic::fresh(qint64 provenAt, qint64 wall) const
{
    // Dated in the future: the clock was wrong then or is wrong now.
    const auto age = wall - provenAt;
    return provenAt && m_rememberDays > 0 && age >= -86400 && age <= qint64(m_rememberDays) * 86400;
}

bool Logic::office(const Presence& presence, const Moment& now) const
{
    if (presence.proven && (!presence.holdsUntil || now.running < presence.holdsUntil)) return true;
    if (presence.rejected) return false;
    if (remembered(networkOf(presence, now), now.wall)) return true;
    // The connection came back where an exception still fits it, and only the
    // hardware address of its router is missing yet.
    if (presence.link.hardware.isEmpty() && now.running - presence.since < hardwareGraceMs) {
        const auto parked = m_parked.constFind(presence.link.id);
        if (parked != m_parked.constEnd() && parked->network.router == presence.link.router
            && remembered(parked->network, now.wall)) {
            const auto own = firstVersion4(presence.link);
            for (const auto& range : parked->opening.networks)
                if (range == own || rangeContains(range, own)) return true;
        }
        // A dock at another desk: the computer is in the office with another
        // connection, and this one has the number of a router known from there.
        const bool here = std::any_of(m_uplinks.begin(), m_uplinks.end(), [&](const Presence& other) {
            return !other.link.hardware.isEmpty() && (other.proven || (!other.rejected && remembered(networkOf(other.link), now.wall)));
        });
        if (here)
            for (const auto& entry : m_memory)
                if (entry.network.router == presence.link.router && fresh(entry.provenAt, now.wall)) return true;
    }
    return false;
}

bool Logic::byHand(const Presence& presence, const Moment& now) const
{
    if (!m_hand.active) return false;
    if (m_hand.everywhere || m_hand.stays.contains(presence.serial)) return true;
    const auto here = networkOf(presence.link);
    const bool early = here.hardware.isEmpty() && now.running - presence.since < hardwareGraceMs;
    for (const auto& opened : m_hand.networks)
        if (opened.router == here.router && (early || (!here.hardware.isEmpty() && opened.hardware == here.hardware))) return true;
    return false;
}

void Logic::endHandInTime(const Moment& now)
{
    // Either clock may end it: the wall clock can be set back, the other one
    // starts anew with the computer.
    if (m_hand.active && (now.running >= m_hand.untilRunning || now.wall >= m_hand.untilWall)) m_hand = {};
}

void Logic::miss(Presence& presence, qint64 since)
{
    if (!presence.failures++) presence.silentSince = since;
}

qint64 Logic::silenceEnds(const Presence& presence, const Moment& now) const
{
    if (presence.proven) return presence.failures ? presence.silentSince + silenceMs : 0;
    return !presence.rejected && remembered(networkOf(presence, now), now.wall) ? presence.since + memoryMs : 0;
}

// Unless another connection has its answers from there.
void Logic::forget(const Network& network, quint64 link)
{
    if (std::none_of(m_uplinks.begin(), m_uplinks.end(), [&](const Presence& other) {
            return other.proven && other.link.id != link && networkOf(other.link) == network; }))
        m_memory.removeIf([&](const Remembered& entry) { return entry.network == network; });
}

void Logic::endSilence(const Moment& now)
{
    for (auto& presence : m_uplinks) {
        const auto ends = silenceEnds(presence, now);
        const bool lost = presence.proven && presence.failures >= changeableMisses && changeable(presence.link.router, presence.sign);
        if (!lost && (!ends || now.running < ends)) continue;
        for (const auto& here : {networkOf(presence, now), networkOf(presence.link)}) forget(here, presence.link.id);
        m_parked.remove(presence.link.id);
        presence.proven = false;
        presence.rejected = true; // until a server answers
        // Which router this was about is not known at this moment: the same numbers
        // are in many homes. It is forgotten when it says that it is that one.
        presence.unnamed = presence.link.hardware.isEmpty();
        presence.holdsUntil = 0;
        // The rounds go on as in a network that has just been found closed.
        presence.failures = 2;
        presence.nextRound = std::min(presence.nextRound, now.running + pause(presence.failures, false));
    }
}

Opening Logic::openingFor(const Link& link, bool lasting) const
{
    Opening opening;
    opening.name = link.name;
    opening.id = link.id;
    // An address that was typed in stays the same in every network, so its
    // exception must not outlive the service.
    opening.lasting = lasting && link.automatic;
    for (const auto& entry : link.addresses) {
        const auto own = addressOf(entry);
        if (!version4(own)) {
            // Temporary addresses change several times a day within one network.
            const auto network = normalisedRange(own + QStringLiteral("/64"));
            if (!network.isEmpty() && !opening.networks.contains(network)) opening.networks << network;
            continue;
        }
        const auto subnet = normalisedRange(entry);
        if (!subnet.isEmpty() && !opening.subnets.contains(subnet)) opening.subnets << subnet;
        QString range;
        if (opening.lasting)
            for (const auto& candidate : m_networks)
                if (rangeContains(candidate, own) && !commonRange(candidate)) { range = candidate; break; }
        if (range.isEmpty()) range = own;
        if (!opening.networks.contains(range)) opening.networks << range;
    }
    opening.networks = opening.networks.mid(0, Access::mostAddresses);
    opening.subnets = opening.subnets.mid(0, Access::mostAddresses);
    return opening;
}

void Logic::park(const Presence& presence, const Moment& now)
{
    const auto network = networkOf(presence, now);
    if (!presence.link.automatic || !remembered(network, now.wall)) return;
    m_parked.insert(presence.link.id, {openingFor(presence.link, true), network, provenAt(network)});
    while (m_parked.size() > Access::mostLinks) m_parked.remove(latestParked().last().opening.id);
}

QList<Logic::Parked> Logic::latestParked() const
{
    auto result = m_parked.values();
    std::sort(result.begin(), result.end(), [](const Parked& a, const Parked& b) {
        return a.provenAt != b.provenAt ? a.provenAt > b.provenAt : a.opening.id < b.opening.id;
    });
    return result;
}

// The firewall of macOS knows a connection by its name only. After a restart
// of the computer the same one can have another number, or its name belongs to
// another one: whatever is kept for this name is about the connection that has
// it now, and is judged like that.
void Logic::followNames()
{
    for (const auto& presence : std::as_const(m_uplinks)) {
        const auto& link = presence.link;
        for (auto& parked : latestParked()) {
            if (parked.opening.name != link.name || parked.opening.id == link.id) continue;
            m_parked.remove(parked.opening.id);
            parked.opening.id = link.id;
            if (!m_parked.contains(link.id)) m_parked.insert(link.id, parked);
        }
    }
}

void Logic::setLinks(const QList<Link>& links, const Moment& now)
{
    m_neighbours.clear();
    QHash<quint64, Presence> next;
    QList<quint64> named;
    for (const auto& link : links) {
        if (link.kind != Link::Kind::Uplink) { m_neighbours << link; continue; }
        const auto known = m_uplinks.constFind(link.id);
        if (known != m_uplinks.constEnd() && sameNetwork(*known, link)) {
            auto presence = *known;
            // A new own address or a hardware address that is known now: the
            // network is the same one, the servers are asked again behind it.
            // What failed before says nothing about them: the connection was
            // still coming up, and the pauses begin from the first one. Not so
            // in a proven network: there the silence is counted from its first
            // lost round, however often the router is looked up meanwhile.
            if (presence.link.addresses != link.addresses || presence.link.hardware != link.hardware) {
                presence.nextRound = now.running;
                if (!presence.proven) presence.failures = 0;
            }
            presence.link = link;
            if (!link.hardware.isEmpty()) presence.seen = link.hardware;
            if (!presence.proven && !link.hardware.isEmpty()) presence.sign = link.hardware;
            // Doubt ends with the known sign or with a proof, not with "unknown" once more.
            if (presence.sign != link.hardware) { if (!presence.holdsUntil) presence.holdsUntil = now.running + doubtMs; }
            else if (!link.hardware.isEmpty()) presence.holdsUntil = 0;
            if (m_hand.stays.contains(presence.serial) && !m_hand.networks.contains(networkOf(link))) m_hand.networks << networkOf(link);
            if (presence.unnamed && !link.hardware.isEmpty()) { presence.unnamed = false; named << link.id; }
            next.insert(link.id, presence);
            continue;
        }
        Presence presence;
        presence.link = link;
        presence.seen = presence.sign = link.hardware;
        presence.serial = ++m_serial;
        presence.since = now.running;
        presence.nextRound = now.running;
        next.insert(link.id, presence);
    }
    for (const auto& before : std::as_const(m_uplinks))
        if (!next.contains(before.link.id) && office(before, now)) park(before, now);
    m_uplinks = next;
    // No server answered here for too long, and only now the router says who it
    // is: what was remembered of it is over as well.
    for (const auto id : std::as_const(named)) forget(networkOf(m_uplinks[id].link), id);
    followNames();
    for (const auto& presence : std::as_const(m_uplinks)) {
        const auto parked = m_parked.constFind(presence.link.id);
        // Another network on the same connection: the old exception is over.
        if (parked != m_parked.constEnd() && !office(presence, now)) m_parked.erase(parked);
    }
    if (m_uplinks.isEmpty() && !m_offline) m_offlineSince = now.running;
    m_offline = m_uplinks.isEmpty();
}

QList<Logic::Question> Logic::questions(const Moment& now)
{
    QList<Question> result;
    if (m_checks.isEmpty()) return result;
    for (auto& presence : m_uplinks) {
        if (presence.asking && now.running - presence.askedAt < lostRoundMs) continue;
        if (!presence.asking && presence.nextRound > now.running) continue;
        if (presence.asking) miss(presence, presence.askedAt); // no answer at all is silence, too
        presence.asking = true;
        presence.askedAt = now.running;
        result << Question{presence.link, presence.serial};
    }
    return result;
}

bool Logic::setAnswer(quint64 link, quint32 network, Answer answer, const Moment& now)
{
    const auto found = m_uplinks.find(link);
    // The computer went to another network while the servers were asked.
    if (found == m_uplinks.end() || found->serial != network) return false;
    auto& presence = *found;
    presence.asking = false;
    presence.last = answer;
    const auto here = networkOf(presence.link);
    const auto forget = [&] {
        m_memory.removeIf([&](const Remembered& entry) { return entry.network == here; });
    };
    if (answer == Answer::Office) {
        presence.proven = true;
        presence.unnamed = false;
        presence.seen = presence.sign = here.hardware;
        presence.holdsUntil = 0;
        presence.rejected = false;
        presence.failures = 0;
        const bool shaky = changeable(here.router, here.hardware);
        presence.nextRound = now.running + (shaky ? changeableRoundMs : provenRoundMs);
        const auto age = now.wall - provenAt(here);
        if (!shaky && !sharedHardware(here.hardware) && (age < 0 || age >= sameProof)) {
            forget();
            m_memory.prepend({here, now.wall});
            while (m_memory.size() > memoryLimit) m_memory.removeLast();
        }
        return true;
    }
    miss(presence, now.running);
    // A network that has just proved itself is not closed because of a server
    // that was set up wrong meanwhile; the next arrival needs a proof again.
    if (answer != Answer::Silent && !presence.proven) {
        presence.rejected = true;
        forget();
        m_parked.remove(link);
    }
    const bool shaky = presence.proven && changeable(here.router, presence.sign);
    const auto rest = shaky ? 1000 : pause(presence.failures, office(presence, now));
    presence.nextRound = now.running + (madeUp(here.hardware) ? std::min(rest, phoneRoundMs) : rest);
    return true;
}

void Logic::askAgain(const Moment& now, bool afresh)
{
    for (auto& presence : m_uplinks) {
        presence.nextRound = now.running;
        if (afresh && !presence.proven) presence.failures = std::min(presence.failures, 1);
    }
}

bool Logic::openByHand(int minutes, const QString& reason, const Moment& now)
{
    if (m_uplinks.isEmpty()) return false;
    const auto length = std::clamp(minutes, 1, longestOpeningMinutes);
    Hand hand;
    hand.active = true;
    for (const auto& presence : std::as_const(m_uplinks)) {
        hand.stays << presence.serial;
        hand.networks << networkOf(presence.link);
    }
    hand.untilRunning = now.running + qint64(length) * 60000;
    hand.untilWall = now.wall + qint64(length) * 60;
    hand.reason = reason;
    m_hand = hand;
    return true;
}

void Logic::openEverywhere(qint64 untilWall, const QString& reason, const Moment& now)
{
    const auto left = std::clamp<qint64>(untilWall - now.wall, 0, 24 * 3600);
    Hand hand;
    hand.active = left > 0;
    hand.everywhere = true;
    hand.untilWall = now.wall + left;
    hand.untilRunning = now.running + left * 1000;
    hand.reason = reason;
    m_hand = hand;
}

bool Logic::closeByHand(bool everywhereToo)
{
    if (!m_hand.active || (m_hand.everywhere && !everywhereToo)) return false;
    m_hand = {};
    return true;
}

Decision Logic::decide(const Moment& now)
{
    endHandInTime(now);
    endSilence(now);
    Decision decision;
    decision.access.checks = m_checks;

    QList<const Presence*> uplinks;
    for (const auto& presence : std::as_const(m_uplinks)) uplinks << &presence;
    // A hash has no order; the rules and the log should not change from run to run.
    std::sort(uplinks.begin(), uplinks.end(), [](const Presence* a, const Presence* b) { return a->link.id < b->link.id; });
    const Presence* primary = nullptr;
    for (const auto presence : uplinks)
        if (!primary || (presence->link.primary && !primary->link.primary)) primary = presence;

    bool anyOpen = false, allOpen = !uplinks.isEmpty(), anyOffice = false;
    for (const auto presence : uplinks) {
        const bool isOffice = office(*presence, now);
        const bool hand = !isOffice && byHand(*presence, now);
        anyOffice |= isOffice;
        if (isOffice || hand) {
            anyOpen = true;
            if (decision.access.links.size() < Access::mostLinks) decision.access.links << openingFor(presence->link, isOffice && !changeable(presence->link.router, presence->sign));
        } else {
            allOpen = false;
            decision.closedLinks << presence->link.name;
        }
    }
    // Kept is what is away. A connection that is here without a router is not in
    // the office, whatever addresses somebody has handed out to it.
    const auto away = [this](const Opening& opening) {
        return !m_uplinks.contains(opening.id) && std::none_of(m_neighbours.begin(), m_neighbours.end(),
            [&](const Link& link) { return link.id == opening.id || link.name == opening.name; });
    };
    for (const auto& parked : latestParked())
        if (away(parked.opening) && fresh(parked.provenAt, now.wall) && remembered(parked.network, now.wall)
            && decision.access.links.size() < Access::mostLinks) decision.access.links << parked.opening;
    // In one order, whichever of them are here: a pulled cable changes no rule.
    std::sort(decision.access.links.begin(), decision.access.links.end(),
        [](const Opening& a, const Opening& b) { return a.id < b.id; });
    // Without any connection nothing can leave through the neighbours either:
    // they stay as they were, so a short loss of Wi-Fi changes no rule.
    if (anyOpen) m_openNeighbours = m_neighbours.mid(0, Access::mostNeighbours);
    else if (!uplinks.isEmpty()) m_openNeighbours.clear();
    decision.access.neighbours = m_openNeighbours;

    if (m_method == Method::Watch) {
        if (!uplinks.isEmpty()) m_watchOpen = allOpen;
        else if (m_watchOpen && now.running - m_offlineSince > watchAbsenceMs) m_watchOpen = false;
        decision.block = !m_watchOpen;
        // All or nothing: the block of this method knows no exceptions.
        decision.access.links.clear();
        decision.access.neighbours.clear();
    }

    if (m_hand.active && m_hand.everywhere) {
        decision.block = false;
        decision.access.links.clear();
        decision.access.neighbours.clear();
        decision.place = Place::Opened;
        decision.openUntil = m_hand.untilWall;
        decision.openReason = m_hand.reason;
        if (primary) { decision.link = primary->link.name; decision.network = primary->serial; }
        return decision;
    }
    if (!primary) return decision; // Offline

    decision.link = primary->link.name;
    decision.network = primary->serial;
    const Presence* about = primary;
    const bool primaryOffice = office(*primary, now), primaryHand = !primaryOffice && byHand(*primary, now);
    if (m_method == Method::Watch && !allOpen && (primaryOffice || primaryHand)) {
        // The way out is fine, but another connection next to it is not.
        for (const auto presence : uplinks)
            if (!office(*presence, now) && !byHand(*presence, now)) { about = presence; break; }
        decision.link = about->link.name;
    } else if (primaryOffice) {
        decision.place = Place::Office;
        decision.fromMemory = !primary->proven;
        return decision;
    } else if (primaryHand) {
        decision.place = Place::Opened;
        decision.openUntil = m_hand.untilWall;
        decision.openReason = m_hand.reason;
        return decision;
    }
    if (!about->rejected && about->failures < 2 && now.running - about->since < quietMs) {
        decision.place = Place::Checking;
        return decision;
    }
    decision.place = Place::Outside;
    decision.arrival = about->serial;
    if (about != primary) decision.why = Why::SecondConnection;
    else if (anyOffice) decision.why = Why::OtherConnection;
    else if (about->last == Answer::OtherKey) decision.why = Why::OtherKey;
    else if (about->last == Answer::OtherPath) decision.why = Why::OtherPath;
    else decision.why = Why::Silent;
    return decision;
}

qint64 Logic::nextMoment(const Moment& now) const
{
    qint64 next = now.running + 60 * 60 * 1000;
    const auto consider = [&](qint64 moment) { next = std::min(next, std::max(moment, now.running + 1)); };
    for (const auto& presence : m_uplinks) {
        consider(presence.asking ? presence.askedAt + lostRoundMs : presence.nextRound);
        if (now.running - presence.since < quietMs) consider(presence.since + quietMs);
        if (presence.link.hardware.isEmpty() && now.running - presence.since < hardwareGraceMs)
            consider(presence.since + hardwareGraceMs);
        if (presence.holdsUntil > now.running) consider(presence.holdsUntil);
        if (const auto ends = silenceEnds(presence, now)) consider(ends);
    }
    if (m_hand.active) {
        consider(m_hand.untilRunning);
        consider(now.running + (m_hand.untilWall - now.wall) * 1000);
    }
    if (m_method == Method::Watch && m_offline && m_watchOpen) consider(m_offlineSince + watchAbsenceMs + 1);
    return next;
}

bool Logic::proven(quint64 link) const
{
    const auto found = m_uplinks.constFind(link);
    return found != m_uplinks.constEnd() && found->proven;
}

Access Logic::savedAccess() const
{
    Access access;
    access.checks = m_checks;
    for (const auto& parked : latestParked().mid(0, Access::mostLinks)) access.links << parked.opening;
    std::sort(access.links.begin(), access.links.end(), [](const Opening& a, const Opening& b) { return a.id < b.id; });
    return access;
}

QJsonObject Logic::save() const
{
    QJsonArray memory;
    for (const auto& entry : m_memory)
        memory.append(QJsonObject{{"router", entry.network.router}, {"hardware", entry.network.hardware},
            {"provenAt", double(entry.provenAt)}});
    // Every office connection that is open now is saved like one that is away:
    // after a start of the service it is not known yet whether it came back.
    auto offices = m_parked;
    for (const auto& presence : m_uplinks)
        if (presence.link.automatic && !presence.rejected && m_rememberDays > 0) {
            const auto here = networkOf(presence.link);
            if (const auto proof = provenAt(here)) offices.insert(presence.link.id, {openingFor(presence.link, true), here, proof});
        }
    QJsonArray links;
    QList<quint64> ids = offices.keys();
    std::sort(ids.begin(), ids.end());
    for (const auto id : ids) {
        const auto& office = offices[id];
        links.append(QJsonObject{{"name", office.opening.name}, {"id", QString::number(id)},
            {"router", office.network.router}, {"hardware", office.network.hardware}, {"provenAt", double(office.provenAt)},
            {"networks", QJsonArray::fromStringList(office.opening.networks)},
            {"subnets", QJsonArray::fromStringList(office.opening.subnets)}});
    }
    QJsonObject state{{"memory", memory}, {"offices", links}, {"watchOpen", m_watchOpen}};
    if (m_hand.active) {
        QJsonArray networks;
        for (const auto& network : m_hand.networks)
            networks.append(QJsonObject{{"router", network.router}, {"hardware", network.hardware}});
        state.insert("hand", QJsonObject{{"until", double(m_hand.untilWall)}, {"reason", m_hand.reason},
            {"everywhere", m_hand.everywhere}, {"boot", m_boot}, {"networks", networks}});
    }
    return state;
}

void Logic::load(const QJsonObject& state, const QString& boot, const Moment& now)
{
    m_boot = boot;
    m_memory.clear();
    m_parked.clear();
    m_hand = {};
    // The service was started again, by an update for example. Closing before
    // the first look at the connections would cut everything in the office.
    m_watchOpen = state.value("watchOpen").toBool();
    m_offlineSince = now.running;
    for (const auto& value : state.value("memory").toArray()) {
        const auto entry = value.toObject();
        const Remembered remembered{{entry.value("router").toString(), entry.value("hardware").toString()},
            qint64(entry.value("provenAt").toDouble())};
        if (!remembered.network.router.isEmpty() && !remembered.network.hardware.isEmpty() && m_memory.size() < memoryLimit)
            m_memory << remembered;
    }
    for (const auto& value : state.value("offices").toArray()) {
        const auto entry = value.toObject();
        Parked parked;
        parked.network = {entry.value("router").toString(), entry.value("hardware").toString()};
        parked.provenAt = qint64(entry.value("provenAt").toDouble());
        parked.opening.name = entry.value("name").toString();
        parked.opening.id = entry.value("id").toString().toULongLong();
        // Only what could have been written here: an exact address or a range.
        for (const auto& network : entry.value("networks").toArray()) {
            const auto text = network.toString();
            QHostAddress address;
            if (text == normalisedRange(text) || (address.setAddress(text) && address.toString() == text)) parked.opening.networks << text;
        }
        for (const auto& subnet : entry.value("subnets").toArray())
            if (subnet.toString() == normalisedRange(subnet.toString())) parked.opening.subnets << subnet.toString();
        if (parked.opening.id && !parked.opening.networks.isEmpty() && fresh(parked.provenAt, now.wall) && remembered(parked.network, now.wall))
            m_parked.insert(parked.opening.id, parked);
    }
    const auto hand = state.value("hand").toObject();
    const auto until = qint64(hand.value("until").toDouble());
    const bool everywhere = hand.value("everywhere").toBool();
    // An opening by hand does not survive a restart of the computer; one made
    // for support does, or a restart would lock the person out again.
    if (until > now.wall && (everywhere || (!boot.isEmpty() && hand.value("boot").toString() == boot))) {
        m_hand.active = true;
        m_hand.everywhere = everywhere;
        m_hand.untilWall = std::min(until, now.wall + 24 * 3600);
        m_hand.untilRunning = now.running + (m_hand.untilWall - now.wall) * 1000;
        m_hand.reason = hand.value("reason").toString();
        for (const auto& value : hand.value("networks").toArray()) {
            const auto network = value.toObject();
            m_hand.networks << Network{network.value("router").toString(), network.value("hardware").toString()};
        }
    }
}

} // namespace Office
