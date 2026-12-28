// SPDX-License-Identifier: GPL-2.0-or-later
// The mode "block outside the office" inside the service: watches the
// connections, has the servers asked, keeps what must survive a restart and
// says what the firewall should hold. It never touches the firewall itself;
// NetworkService does that when targetChanged() comes.
//
// Lives in the main thread of the service. Reading the connections and asking
// the servers happen in worker threads.
#pragma once

#include "OfficeLogic.h"
#include "PortalCheck.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QThreadPool>
#include <QTimer>
#include <atomic>
#include <functional>
#include <memory>

class OfficeMode : public QObject {
    Q_OBJECT
public:
    // Everything that depends on the computer; tests bring their own. The
    // real one is in OfficeSystem.cpp.
    struct Environment {
        // Both run in worker threads. "patient": wait for the hardware address
        // of a router that is not known yet.
        std::function<QList<Office::Link>(const QString& ownTunnel, bool patient)> links;
        std::function<Office::CheckResult(const Office::Link&, const QList<Office::CheckServer>&,
            const Office::Proofs&, const std::atomic<bool>* cancelled)> check;
        std::function<Office::Moment()> now;
        QString boot; // another text after every restart of the computer
        // Calls "changed" in the thread of the caller after a change of the
        // connections, for as long as the returned object lives. Null: no news
        // will come, "error" says why. Not set (tests): nothing happens by
        // itself, neither news nor timers.
        std::function<std::unique_ptr<QObject>(const std::function<void()>& changed, QString& error)> watch;
        // For PortalWatch. Not set (tests): nobody looks for a login page.
        Portal::Environment portal;
        static Environment system();
    };

    // "directory" holds the state, the journal and the note of a recovery;
    // only the service and administrators can write there.
    OfficeMode(const QString& policyFile, const QString& directory,
        Environment environment = Environment::system(), QObject* parent = nullptr);
    ~OfficeMode() override;

    using Log = std::function<void(const QString&)>;
    void setLog(Log log) { m_log = std::move(log); }

    // Reads the policy and the state. Called once, before a saved block is
    // restored: savedAccess() has to be loaded together with it.
    void load();
    // Begins to watch the network, if there is a reason to.
    void start();

    // There is a usable office.json: the mode can be chosen.
    bool available() const { return m_policy.valid(); }
    // The mode "outside the office" is chosen: by the person, or by the
    // administrator (then it may still be waiting for the first proof).
    bool chosen() const { return available() && m_outside; }
    // The administrator turned the mode on and the office was never recognised
    // on this computer: a wrong file must not cut everybody off, so nothing is
    // closed until that has worked once.
    bool waiting() const { return chosen() && m_byPolicy && !m_confirmed; }
    // The firewall has to follow target().
    bool active() const { return chosen() && !waiting(); }
    // Only writes down where the mode would have closed. The older switch
    // (never / always) stays in force and is not touched.
    bool observing() const { return available() && m_observe && !m_outside; }
    bool locked() const { return available() && m_policy.locked && !m_fileMissing; }
    // The printers at home may be allowed (LocalNetworks); without a file, too.
    bool localNetworkAllowed() const { return !available() || m_policy.localNetwork; }
    // The ranges the file calls the company's: no device at home is opened there.
    QStringList companyNetworks() const { return m_policy.networks; }

    // What the firewall should hold; meaningful while active().
    struct Target {
        bool block = true;
        Office::Access access;
        bool operator==(const Target& other) const { return block == other.block && access == other.access; }
        bool operator!=(const Target& other) const { return !(*this == other); }
    };
    Target target() const { return m_target; }
    // The exceptions that belong to a saved block, before anything is known.
    Office::Access savedAccess() const;
    // What a block of the older switch has to let through while that switch is
    // still in force and the office is looked for all the same (waiting,
    // observing): the servers to be asked, and nothing else.
    Office::Access questions() const;
    // The same for a process that only puts the saved block back, like the
    // step of the installer: reads the state in "directory", changes nothing.
    static Office::Access savedAccess(const QString& directory, Environment environment = Environment::system());
    // "" unless the mode is chosen or observed; see Office::placeName().
    QString place() const;
    // For PortalWatch.
    const Office::Decision& decision() const { return m_decision; }
    const Environment& environment() const { return m_environment; }
    bool portalCheck() const { return m_policy.portalCheck; }
    // For LogShipper. A file that was taken away sends nothing any more, also
    // while the rest of it stays in force.
    Office::LogServer logServer() const { return available() && !m_fileMissing ? m_policy.logs : Office::LogServer(); }

    // Commands of the person. An error is a text for the reply.
    // What is absent stays as it is; outside = false leaves the mode.
    bool choose(std::optional<bool> outside, std::optional<Office::Method> method,
        std::optional<bool> observe, QString& error);
    bool openByHand(int minutes, const QString& reason, QString& error);
    bool closeByHand();
    // OFF by the recovery command or by a client that does not know the mode:
    // everything is open for a day, then the mode comes back by itself. The way
    // out of a wrong decision must not also be the way to lose the fuse for good.
    void suspend();

    // A server of the office has answered in this very stay. Without that the
    // network is only taken for the office because it was one before.
    bool confirmed() const;
    // The same, also while everything is opened for a day.
    bool proven() const;
    // Outside only because of another connection: the office is there as well.
    bool officeBeside() const;
    // Tells the networks of the connection that carries ordinary traffic apart
    // and names none of them; empty if that cannot be told.
    QString network() const;
    // Milliseconds; only the difference means something.
    qint64 running() const { return now().running; }
    // The connection that carries ordinary traffic; without a name: there is none.
    Office::Link wayOut() const;
    // Our own tunnel while there is one; it is no connection to be judged.
    void setTunnel(const QString& name);
    void vpnConnected();
    // The VPN does not get through any more: perhaps the network behind the
    // router is another one now, and perhaps it is that of the office.
    void vpnLost();
    // The same network by name may be another one: a phone that shares its connection.
    bool changeable() const;
    // The gateway to be reached from outside, kept across restarts.
    void setGateway(const QString& gateway);
    QString gateway() const { return m_gateway; }

    // "Always" from switchWanted() is in force, or the person has decided
    // otherwise meanwhile. Until then it is wanted again every minute.
    void switchSettled();

    // The part "office" of the service status; empty when there is nothing to say.
    QJsonObject status() const;
    // The newest entries, oldest first. No more of them than fit into a message
    // to the window, which hangs up on one of 64 KB: an entry can be long.
    QJsonArray journal(int limit = 300, qsizetype bytes = 48 * 1024) const;
    // The firewall could not be changed as wanted: written down for support.
    void firewallFailed(const QString& error);

public slots:
    void lookAgain();

signals:
    // active() or target() changed.
    void targetChanged();
    // questions() changed, and nothing else that is in the firewall.
    void questionsChanged();
    // The administrator's file took the computer out of the mode: the older
    // switch has to stand like this now.
    void switchWanted(bool always);
    // The connection that carries ordinary traffic is in another network now,
    // or in the same one again.
    void networkChanged();
    void statusChanged();

private:
    friend class OfficeModeTest;
    friend class OfficeServiceTest;
    struct Servers { QList<Office::CheckServer> servers; Office::Proofs proofs; };
    struct Answered { Office::CheckResult result; bool older = false; };

    bool on() const { return chosen() || observing(); }
    void readState();
    void readPolicy();
    void takePolicy(const Office::Policy& policy, const QByteArray& contents);
    void takeServers();
    void applyWishes();
    bool asWished() const;
    void wantSwitch(bool always);
    void watch();
    void read(bool patient);
    void ask();
    // "asked": the policy whose servers were asked, as m_policyText.
    void answered(const Office::Logic::Question& question, const Answered& answer, const QByteArray& asked);
    void evaluate();
    void writePlace();
    void tick();
    void schedule();
    bool save();
    void write(QJsonObject entry) const;
    QString networkName(const Office::Link& link) const;
    void log(const QString& text) const { if (m_log) m_log(text); }
    Office::Moment now() const { return m_environment.now(); }
    QString file(const char* name) const { return m_directory + QLatin1Char('/') + QLatin1String(name); }

    const QString m_policyFile, m_directory;
    const Environment m_environment;
    Log m_log;

    Office::Policy m_policy;     // the last usable one
    QByteArray m_policyText;     // its file
    QString m_policyError;
    bool m_fileMissing = false;
    qint64 m_policyRead = 0;     // running clock
    QByteArray m_wishes;         // digest of the policy whose mode was already applied
    bool m_alwaysDue = false;    // its "always" was not carried out yet, see switchSettled()
    QByteArray m_provenText;     // the policy that recognised the office last
    std::optional<Servers> m_older; // from m_provenText, while the present one has not proved itself

    bool m_outside = false, m_observe = false, m_byPolicy = false, m_confirmed = false;
    QString m_gateway;
    qint64 m_lastOffice = 0;
    int m_wouldClose = 0;
    QString m_answer;            // the last one the service log was told about
    QByteArray m_salt;           // for networkName()
    mutable QByteArray m_named;  // the network it was asked about last, every 3 s the same one,
    mutable QString m_name;      // and what it answered

    Office::Logic m_logic;
    Office::Decision m_decision;
    Office::Decision m_written;  // as last told to the journal
    bool m_openedNow = false;    // an opening by hand whose end the journal has not seen yet
    Target m_target;
    Office::Access m_questions;  // as last told
    bool m_wasActive = false;
    quint32 m_network = 0;       // as last told by networkChanged()
    QList<Office::Link> m_present;
    bool m_seen = false;         // the connections were read at least once
    QJsonObject m_saved, m_shown;
    qint64 m_checkingSince = 0, m_outsideSince = 0; // running clock, 0: not now
    QString m_run;               // tells arrivals of this process from those of an earlier one

    std::unique_ptr<QObject> m_news;
    bool m_started = false;
    std::optional<bool> m_switchWanted; // from load(), told by start()
    QTimer m_timer;
    qint64 m_expected = 0, m_lastRead = 0;
    QThreadPool m_reader, m_checkers;
    bool m_reading = false, m_readAgain = false;     // a quick look
    bool m_searching = false, m_searchAgain = false; // a patient one
    quint64 m_readings = 0, m_newest = 0; // begun, and the last one that was taken over
    QHash<quint64, std::shared_ptr<std::atomic<bool>>> m_cancel; // per connection
    QString m_tunnel;
};
