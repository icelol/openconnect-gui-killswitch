// SPDX-License-Identifier: GPL-2.0-or-later
// Random days of a laptop: networks come and go, servers fail, the computer
// sleeps and restarts, the person opens and closes. After every step the rules
// of OfficeLogic.h have to hold. What is really an office is known here only,
// not to the logic.
#include "OfficeLogic.h"

#include <QRandomGenerator>
#include <QTest>

using namespace Office;

namespace {

constexpr qint64 day = 86400;

struct Network { const char* address; const char* router; const char* hardware; bool office; Answer otherwise; };
// Many networks share their numbers; what differs then is only the hardware.
const Network networks[] = {
    {"10.20.1.30/23", "10.20.0.1", "00:00:5e:00:53:01", true, Answer::Silent},
    {"10.20.9.30/23", "10.20.8.1", "00:00:5e:00:53:02", true, Answer::Silent},
    {"10.20.1.30/23", "10.20.0.1", "00:00:5e:00:53:66", false, Answer::Silent}, // the numbers of the office elsewhere
    {"192.168.1.7/24", "192.168.1.1", "00:00:5e:00:53:98", false, Answer::Silent},
    {"192.168.1.7/24", "192.168.1.1", "00:00:5e:00:53:99", false, Answer::OtherKey},
    {"192.168.1.20/24", "192.168.1.1", "00:00:5e:00:53:97", false, Answer::OtherPath},
    {"172.20.10.4/28", "172.20.10.1", "02:00:00:00:00:77", false, Answer::Silent}, // a phone: shares the office at times
};
constexpr int networkCount = int(std::size(networks)), phone = networkCount - 1;
constexpr qint64 longSilence = 180000, unansweredArrival = 30000, sameProof = 3600;

struct Adapter {
    QString name;
    quint64 id = 0;
    int network = -1;
    bool hardware = false; // the router's hardware address is known
    int stay = 0;          // goes on for as long as nobody could tell that the network is another one
    qint64 since = 0;      // of what can be seen of it now
    int seen = -1;         // the network whose hardware address was seen last in this stay
    bool crossed = false;  // from one network into another without any sign of it
};
struct Proof { int network = -1; bool hardware = false; };
bool sameNumbers(int a, int b)
{
    return a >= 0 && b >= 0 && !qstrcmp(networks[a].address, networks[b].address) && !qstrcmp(networks[a].router, networks[b].router);
}

class Walk {
public:
    // "names": so many of them for all the docks somebody uses.
    Walk(quint32 seed, Method method, int rememberDays, int names) : m_random(seed), m_method(method), m_days(rememberDays), m_names(names)
    {
        m_adapters[0].name = QStringLiteral("en0"); m_adapters[0].id = 1;
        m_adapters[1].name = QStringLiteral("en7"); m_adapters[1].id = 7;
        m_logic.setMethod(method);
        m_logic.setPolicy({QStringLiteral("10.20.0.0/16")}, rememberDays, {{QStringLiteral("10.20.0.5"), 8443}});
        m_logic.load({}, boot(), m_now);
    }

    QString run(int steps)
    {
        for (int step = 0; step < steps; ++step) {
            const auto what = event();
            const auto problem = check();
            m_history << what;
            if (!problem.isEmpty()) return QStringLiteral("step %1: %2\n  %3").arg(step).arg(problem, m_history.mid(std::max<qsizetype>(0, m_history.size() - qEnvironmentVariableIntValue("OFFICE_WALK_HISTORY") - 14)).join("\n  "));
        }
        return {};
    }

private:
    int roll(int sides) { return int(m_random.bounded(sides)); }
    bool isOffice(int network) const { return networks[network].office || (network == phone && m_phoneShares); }
    // A stay begins; in a service that has just been started every one does.
    int newStay() { m_began.insert(++m_stays, m_now.running); return m_stays; }
    bool passed(const QHash<int, qint64>& since, int stay, qint64 length) const { return since.contains(stay) && m_now.running - since.value(stay) >= length; }
    QString boot() const { return QStringLiteral("boot-%1").arg(m_boot); }
    void pass(qint64 ms) { m_now.running += ms; m_wallMs += ms; m_now.wall = m_wallMs / 1000; }

    void show()
    {
        QList<Link> links;
        for (int index = 0; index < 2; ++index) {
            const auto& adapter = m_adapters[index];
            if (adapter.network < 0) continue;
            const auto& network = networks[adapter.network];
            Link link;
            link.name = adapter.name; link.id = adapter.id; link.index = quint32(link.id);
            link.addresses << QString::fromLatin1(network.address);
            link.router = QString::fromLatin1(network.router);
            if (adapter.hardware) link.hardware = QString::fromLatin1(network.hardware);
            link.primary = links.isEmpty();
            links << link;
        }
        m_logic.setLinks(links, m_now);
    }

    void move(Adapter& adapter, int network, bool hardware)
    {
        const auto before = adapter;
        adapter.network = network; adapter.hardware = hardware;
        if (before.network == network && before.hardware == hardware) return;
        adapter.since = m_now.running;
        if (!sameNumbers(before.network, network) || (hardware && before.seen >= 0 && before.seen != network)) {
            adapter.stay = newStay(); adapter.seen = -1; adapter.crossed = false;
        } else {
            adapter.crossed |= before.network != network;
            if (hardware && m_handStays.contains(adapter.stay)) m_handNetworks << network;
        }
        if (hardware) adapter.seen = network;
        // A check that was under way when the network changed gets no answer.
        const auto id = adapter.id;
        if (before.network != network) m_pending.removeIf([id](const Logic::Question& question) { return question.link.id == id; });
    }

    // Every dock is a connection of its own. The names are given out again.
    void plugIn()
    {
        auto& dock = m_adapters[1];
        move(dock, -1, false);
        show();
        dock.id = ++m_ids;
        dock.name = QStringLiteral("en%1").arg(7 + roll(m_names));
    }

    QString event()
    {
        const auto kind = roll(22);
        if (kind == 21) { // it leaves the Wi-Fi of the office, or comes back; no sign of it here
            m_phoneShares = !m_phoneShares;
            return QStringLiteral("the phone shares %1").arg(m_phoneShares ? "the office" : "its mobile network");
        }
        if (kind == 20) { // somebody sets the clock, or it is set by the network
            static constexpr qint64 jumps[] = {-20 * 365 * day, -3 * day, -3600, 30, 3600, 3 * day};
            const auto jump = roll(3) ? 0 : jumps[roll(int(std::size(jumps)))];
            if (m_now.wall + jump < 1000000000) return QStringLiteral("nothing");
            m_wallMs += jump * 1000; m_now.wall = m_wallMs / 1000;
            return QStringLiteral("the clock jumps %1 s").arg(jump);
        }
        if (kind < 5) { // another network, or none
            const int index = roll(m_names > 3 ? 2 : 4) ? 0 : 1;
            auto& adapter = m_adapters[index];
            if (index && !roll(m_names > 3 ? 1 : 3)) plugIn();
            const int network = roll(3) ? roll(networkCount) : -1;
            move(adapter, network, network >= 0 && roll(4));
            show();
            return QStringLiteral("%1 (%2): network %3, hardware %4").arg(adapter.name).arg(adapter.id).arg(adapter.network).arg(adapter.hardware);
        }
        if (kind < 7) { // the router's hardware address is known now
            for (auto& adapter : m_adapters) move(adapter, adapter.network, adapter.network >= 0);
            show();
            return QStringLiteral("hardware known");
        }
        if (kind < 12) { // the servers are asked; the answers come now or later
            for (const auto& question : m_logic.questions(m_now)) {
                m_pending << question;
                const auto& adapter = m_adapters[question.link.id != 1];
                if (adapter.id == question.link.id && !m_asked.contains(adapter.stay)) m_asked.insert(adapter.stay, m_now.running);
            }
            const auto late = roll(4) == 0;
            if (!late) for (; !m_pending.isEmpty(); m_pending.removeFirst()) answer(m_pending.first());
            return late ? QStringLiteral("asked, no answer yet") : QStringLiteral("asked and answered, servers %1").arg(m_servers);
        }
        if (kind == 12) { m_servers = roll(3); return QStringLiteral("servers %1").arg(m_servers); }
        if (kind < 16) {
            static constexpr qint64 lengths[] = {50, 700, 3000, 20000, 240000, 3600000, 9 * 3600000, day * 1000, 5 * day * 1000};
            const auto length = lengths[roll(int(std::size(lengths)))] + roll(100);
            pass(length);
            return QStringLiteral("%1 s later").arg(double(length) / 1000);
        }
        if (kind == 16) {
            const int minutes = 1 + roll(480);
            if (m_logic.openByHand(minutes, QStringLiteral("other"), m_now)) {
                m_hand = true; m_everywhere = false; m_handStays.clear(); m_handNetworks.clear();
                m_handUntil = m_now.running + minutes * 60000ll; m_handWall = m_now.wall + minutes * 60ll;
                for (const auto& adapter : m_adapters) if (adapter.network >= 0) {
                    m_handStays << adapter.stay;
                    m_handNetworks.insert(adapter.network);
                }
            }
            return QStringLiteral("opened by hand for %1 min").arg(minutes);
        }
        if (kind == 17) {
            const bool vpn = roll(2);
            m_logic.closeByHand(!vpn);
            if (!vpn || !m_everywhere) m_hand = false;
            return vpn ? QStringLiteral("the VPN connects") : QStringLiteral("closed by hand");
        }
        if (kind == 18 && !roll(4)) {
            m_logic.openEverywhere(m_now.wall + 3 * day, QStringLiteral("support"), m_now);
            m_hand = m_everywhere = true;
            m_handUntil = m_now.running + day * 1000; m_handWall = m_now.wall + day; // never longer than a day
            return QStringLiteral("opened for support");
        }
        // The service starts again, perhaps with the computer.
        const auto state = m_logic.save();
        const bool computer = !roll(3);
        if (computer) {
            ++m_boot; m_now.running = 5000;
            m_adapters[1].id = ++m_ids; // the built-in ones keep their numbers
            if (!m_everywhere) m_hand = false;
        }
        if (m_hand && m_now.wall >= m_handWall) m_hand = false;
        m_handWall = std::min(m_handWall, m_now.wall + day);
        m_handUntil = m_now.running + (m_handWall - m_now.wall) * 1000;
        Logic next;
        next.setMethod(m_method);
        next.setPolicy({QStringLiteral("10.20.0.0/16")}, m_days, {{QStringLiteral("10.20.0.5"), 8443}});
        next.load(state, boot(), m_now);
        m_logic = next;
        m_pending.clear();
        for (auto& adapter : m_adapters) {
            adapter.stay = newStay(); adapter.since = m_now.running;
            adapter.seen = adapter.hardware ? adapter.network : -1; adapter.crossed = false;
        }
        show();
        return computer ? QStringLiteral("the computer restarts") : QStringLiteral("the service restarts");
    }

    void answer(const Logic::Question& question)
    {
        // The truth of the network the question was asked in, whatever the adapter does now.
        int asked = -1;
        for (int index = 0; index < networkCount; ++index)
            if (question.link.router == QLatin1String(networks[index].router)
                && (question.link.hardware.isEmpty() || question.link.hardware == QLatin1String(networks[index].hardware))) { asked = index; break; }
        auto& adapter = m_adapters[question.link.id != 1];
        if (question.link.id != adapter.id) return; // another dock by now
        if (question.link.hardware.isEmpty()) asked = adapter.network;
        if (asked < 0) return;
        const auto& network = networks[asked];
        const auto result = !isOffice(asked) ? network.otherwise
            : m_servers == 0 ? Answer::Office : m_servers == 1 ? Answer::Silent : Answer::OtherKey;
        const bool taken = m_logic.setAnswer(question.link.id, question.network, result, m_now);
        if (taken && result == Answer::Office && adapter.network == asked) {
            m_proofs.insert(adapter.stay, {asked, adapter.hardware});
            m_refused.remove(adapter.stay);
            m_asked.remove(adapter.stay); m_missed.remove(adapter.stay); m_misses.remove(adapter.stay); m_expired.remove(adapter.stay);
            if (!adapter.hardware) adapter.seen = -1;
            if (adapter.hardware && asked != phone) { m_provenAt[asked] = m_now.wall; m_proofTimes << m_now.wall; m_forgotten.remove(asked); }
        } else if (taken && result == Answer::OtherKey && !m_proofs.contains(adapter.stay)) {
            // An office whose servers have another key now: the next arrival needs a proof.
            m_refused << adapter.stay;
            if (adapter.hardware) m_provenAt.remove(adapter.network);
        }
        if (taken && result != Answer::Office) {
            ++m_misses[adapter.stay];
            if (!m_missed.contains(adapter.stay)) m_missed.insert(adapter.stay, m_now.running);
        }
    }

    bool rememberedOffice(int network) const
    {
        const auto age = m_now.wall - m_provenAt.value(network);
        // The time of a proof is written down once an hour, so it may be that much older there.
        return m_days > 0 && m_provenAt.contains(network) && age <= m_days * day && age >= -day - sameProof;
    }
    bool surelyRemembered(int network) const
    {
        const auto age = m_now.wall - m_provenAt.value(network);
        return rememberedOffice(network) && age >= -day && age <= m_days * day - sameProof;
    }
    bool handAllows(const Adapter& adapter) const
    {
        if (!m_hand || m_now.running >= m_handUntil) return false;
        if (m_everywhere || m_handStays.contains(adapter.stay) || m_handNetworks.contains(adapter.network)) return true;
        for (const auto network : m_handNetworks) if (arriving(adapter, network)) return true;
        return false;
    }
    // Nobody can tell the two apart yet: the same router address, and the
    // hardware address was not there in time.
    bool arriving(const Adapter& adapter, int network) const
    {
        return !adapter.hardware && m_now.running - adapter.since < 2000
            && !qstrcmp(networks[adapter.network].router, networks[network].router);
    }
    bool mayBeOpen(const Adapter& adapter) const
    {
        if (handAllows(adapter)) return true;
        // No server has answered for minutes, or behind a phone three times: whatever was known before.
        if (passed(m_missed, adapter.stay, longSilence)) return false;
        if (adapter.network == phone && adapter.hardware && !adapter.crossed && m_misses.value(adapter.stay) >= 3) return false;
        if (networks[adapter.network].office && rememberedOffice(adapter.network) && !passed(m_began, adapter.stay, unansweredArrival)) return true;
        for (int network = 0; network < networkCount; ++network)
            if (rememberedOffice(network) && arriving(adapter, network)) return true;
        const auto proof = m_proofs.value(adapter.stay);
        if (proof.network == adapter.network && proof.network >= 0) return true;
        // Another network with the same numbers. Either nothing at all tells it
        // from the office, or it may stay open for some seconds.
        return (proof.network >= 0 && !proof.hardware && !adapter.hardware)
            || ((proof.network >= 0 || m_openStays.contains(adapter.stay)) && m_now.running - adapter.since < 15000);
    }

    // And where it must never be felt.
    bool mustBeOpen(const Adapter& adapter) const
    {
        const bool hand = m_hand && m_now.running < m_handUntil;
        if (hand && m_everywhere) return true;
        if (adapter.crossed) return false;
        if (hand && m_handStays.contains(adapter.stay)) return true;
        if (!isOffice(adapter.network) || !adapter.hardware) return false;
        const auto proof = m_proofs.value(adapter.stay);
        if (proof.network == adapter.network && proof.hardware)
            return adapter.network == phone ? !m_asked.contains(adapter.stay) : !passed(m_asked, adapter.stay, longSilence);
        return surelyRemembered(adapter.network)
            && !m_refused.contains(adapter.stay) && !m_forgotten.contains(adapter.network) && !passed(m_began, adapter.stay, unansweredArrival);
    }
    // A network that stayed silent for too long may be forgotten; it has to be
    // when no other connection has its answers from there.
    void forgetSilent()
    {
        for (int index = 0; index < 2; ++index) {
            const auto& adapter = m_adapters[index];
            const auto& other = m_adapters[1 - index];
            // Once in a stay: another connection may have its answers from there later.
            if (adapter.network < 0 || m_expired.contains(adapter.stay)) continue;
            const bool proven = m_proofs.contains(adapter.stay);
            // A proof from before the router was known counts like one behind a phone:
            // a few lost rounds end it, and what was remembered of this router may go with it.
            if (proven && !m_proofs.value(adapter.stay).hardware && adapter.hardware && m_asked.contains(adapter.stay)) m_forgotten << adapter.network;
            if (!passed(proven ? m_asked : m_began, adapter.stay, proven ? longSilence : unansweredArrival)) continue;
            m_forgotten << adapter.network;
            // One that was refused before has nothing left to lose, nor has a
            // memory that is too old; it counts again if the clock is set back.
            if (!proven && (m_refused.contains(adapter.stay) || !rememberedOffice(adapter.network))) continue;
            // At the edges of the time it is not certain that the logic remembers it at
            // this moment: then it has forgotten it now, or it will when it does.
            if (!proven && !surelyRemembered(adapter.network)) continue;
            if (adapter.hardware) m_expired << adapter.stay;
            if (adapter.hardware && !adapter.crossed && (!proven || passed(m_missed, adapter.stay, longSilence))
                && !(other.network == adapter.network && m_proofs.contains(other.stay))) m_provenAt.remove(adapter.network);
        }
    }

    QString check()
    {
        const auto decision = m_logic.decide(m_now);
        forgetSilent();
        if (m_now.wall >= m_handWall || m_now.running >= m_handUntil) m_hand = false;
        const bool support = m_hand && m_everywhere && m_now.running < m_handUntil;
        bool all = true, any = false;
        for (int index = 0; index < 2; ++index) {
            const auto& adapter = m_adapters[index];
            if (adapter.network < 0) continue;
            // One firewall knows a connection by its number, the other one by its name.
            bool open = !decision.block, other = open;
            for (const auto& link : decision.access.links) {
                open |= link.id == adapter.id && link.name == adapter.name;
                other |= link.id == adapter.id || link.name == adapter.name;
            }
            if (other && !mayBeOpen(adapter))
                return QStringLiteral("adapter %1 is open in network %2").arg(index).arg(adapter.network);
            // Method Watch shows it only when every connection is open: there a stay
            // counts that the logic may hold for the office behind a block that is loaded.
            if (open || (m_method == Method::Watch && mayBeOpen(adapter))) m_openStays << adapter.stay;
            const bool must = mustBeOpen(adapter);
            if (must && !open && m_method == Method::Exception)
                return QStringLiteral("adapter %1 is closed in network %2").arg(index).arg(adapter.network);
            all &= must; any = true;
        }
        if (any && all && m_method == Method::Watch && decision.block) return QStringLiteral("the block is loaded in the office");
        if (decision.access.links.size() > Access::mostLinks) return QStringLiteral("more exceptions than the firewall takes");
        QSet<QString> names;
        for (const auto& link : decision.access.links) {
            if (link.networks.isEmpty()) return QStringLiteral("an exception for no address");
            if (names.contains(link.name)) return QStringLiteral("two exceptions for ") + link.name;
            names << link.name;
            const auto& adapter = m_adapters[link.id != 1];
            if (adapter.network >= 0 && adapter.id == link.id) continue;
            // Kept for a connection that is away: only addresses of the office.
            for (const auto& range : link.networks)
                if (range != QLatin1String("10.20.0.0/16")) return QStringLiteral("an exception is kept for ") + range;
        }
        if (support && decision.block) return QStringLiteral("closed although it was opened for support");
        // Nothing changes by itself before the moment that was announced.
        const auto next = m_logic.nextMoment(m_now);
        if (next <= m_now.running) return QStringLiteral("the next moment is not ahead");
        const auto early = (next - m_now.running - 1) / 1000 * 1000; // both clocks move by whole seconds here
        for (const auto part : {early / 2, early}) {
            auto probe = m_logic;
            Moment then{m_now.running + part, m_now.wall + part / 1000};
            if (memoryEndsBefore(then.wall)) continue; // that takes days and no timer
            const auto later = probe.decide(then);
            if (later.block != decision.block || later.access != decision.access || later.place != decision.place)
                return QStringLiteral("%1 s later it is another decision (%2 -> %3) without a timer for it").arg(part / 1000)
                    .arg(placeName(decision.place), placeName(later.place));
        }
        return {};
    }
    bool memoryEndsBefore(qint64 wall) const
    {
        for (const auto proven : m_proofTimes) // a dock that is away keeps the time of its own last proof
            if ((m_now.wall - proven <= m_days * day && wall - proven > m_days * day) || (m_now.wall - proven < -day && wall - proven >= -day)) return true;
        return false;
    }

    QRandomGenerator m_random;
    const Method m_method;
    const int m_days, m_names;
    quint64 m_ids = 100;
    Logic m_logic;
    Moment m_now{5000, 1700000000};
    qint64 m_wallMs = 1700000000000;
    int m_boot = 1, m_stays = 0, m_servers = 0;
    Adapter m_adapters[2];
    QList<Logic::Question> m_pending;
    QSet<int> m_openStays, m_refused, m_handStays, m_handNetworks;
    QHash<int, Proof> m_proofs; // by stay
    QHash<int, qint64> m_provenAt;
    QSet<qint64> m_proofTimes;
    bool m_phoneShares = false;
    // By stay, running clock: its beginning, the first question and the first
    // wrong answer since the last proof; and how many wrong answers.
    QHash<int, qint64> m_began, m_asked, m_missed;
    QHash<int, int> m_misses;
    QSet<int> m_expired;
    QSet<int> m_forgotten; // networks whose memory is not certain any more
    bool m_hand = false, m_everywhere = false;
    qint64 m_handUntil = 0, m_handWall = 0;
    QStringList m_history;
};

} // namespace

class OfficeWalkTest : public QObject {
    Q_OBJECT
private slots:
    void theRulesHoldOnEveryDay_data()
    {
        QTest::addColumn<int>("method");
        QTest::addColumn<int>("days");
        QTest::addColumn<int>("names");
        QTest::newRow("exception") << int(Method::Exception) << 7 << 3;
        QTest::newRow("exception without memory") << int(Method::Exception) << 0 << 3;
        QTest::newRow("watch") << int(Method::Watch) << 7 << 3;
        QTest::newRow("another dock every time") << int(Method::Exception) << 7 << 90;
    }
    void theRulesHoldOnEveryDay()
    {
        QFETCH(int, method); QFETCH(int, days); QFETCH(int, names);
        const auto first = qEnvironmentVariableIntValue("OFFICE_WALK_SEED"); // another part of the walks, or one of them again
        for (int seed = 1; seed <= 150; ++seed) {
            const auto problem = Walk(quint32(first + seed), Method(method), days, names).run(300);
            QVERIFY2(problem.isEmpty(), qPrintable(QStringLiteral("seed %1, %2").arg(first + seed).arg(problem)));
        }
    }
    // Days from other parts of the walks that went wrong once.
    void daysThatWentWrongOnce_data()
    {
        QTest::addColumn<int>("seed"); QTest::addColumn<int>("method"); QTest::addColumn<int>("days"); QTest::addColumn<int>("names");
        // A lost round in a proven network was forgotten when the router was looked up again.
        QTest::newRow("390") << 390 << int(Method::Exception) << 7 << 90;
        QTest::newRow("3799") << 3799 << int(Method::Exception) << 7 << 3;
        QTest::newRow("3799, watch") << 3799 << int(Method::Watch) << 7 << 3;
        QTest::newRow("5095") << 5095 << int(Method::Exception) << 0 << 3;
        // An office that fell silent while its router did not say who it is stayed remembered.
        QTest::newRow("7785") << 7785 << int(Method::Exception) << 7 << 3;
        QTest::newRow("8728") << 8728 << int(Method::Exception) << 7 << 90;
        // Where the walk itself asked for too much: the edge of the memory, a proof
        // without the router, and a block of method Watch that hides an open office.
        QTest::newRow("5884") << 5884 << int(Method::Exception) << 7 << 90;
        QTest::newRow("6991") << 6991 << int(Method::Exception) << 7 << 90;
        QTest::newRow("14322") << 14322 << int(Method::Watch) << 7 << 3;
    }
    void daysThatWentWrongOnce()
    {
        QFETCH(int, seed); QFETCH(int, method); QFETCH(int, days); QFETCH(int, names);
        const auto problem = Walk(quint32(seed), Method(method), days, names).run(300);
        QVERIFY2(problem.isEmpty(), qPrintable(problem));
    }
};

QTEST_APPLESS_MAIN(OfficeWalkTest)
#include "OfficeWalkTest.moc"
