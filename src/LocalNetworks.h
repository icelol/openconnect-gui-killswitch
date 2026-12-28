// SPDX-License-Identifier: GPL-2.0-or-later
// "Allow printers and other devices on this network" inside the service: keeps
// the networks a person has allowed, looks where the computer is now and says
// what the block may let through there (LocalNetwork.h). It never touches the
// firewall itself; NetworkService does that when changed() comes.
//
// It works without the mode "outside the office" and next to it, so it looks at
// the connections by itself. It does that only while a network is remembered or
// somebody has the page of the settings open.
//
// A network is known again by its router, address and hardware address, and by
// the range of its addresses. While one of them is not known the devices stay
// closed. So they do where the addresses are those of the company: the ranges
// the administrator's file names, and while our tunnel is up those the VPN
// leads to. What is meant for a server there must not reach a device at home.
#pragma once

#include "LocalNetwork.h"
#include "OfficeMode.h"

#include <QJsonObject>
#include <QObject>
#include <QThreadPool>
#include <QTimer>

#include <functional>
#include <memory>

class LocalNetworks : public QObject {
    Q_OBJECT
public:
    static constexpr int most = 32;

    // Of the environment only the connections, the news about them and the clock.
    explicit LocalNetworks(const QString& file, OfficeMode::Environment environment = OfficeMode::Environment::system(),
        QObject* parent = nullptr);
    ~LocalNetworks() override;

    using Log = std::function<void(const QString&)>;
    void setLog(Log log) { m_log = std::move(log); }

    void load();
    void start();

    // "localNetwork": false in the file of the administrator: nothing is open
    // and nothing is offered. What was allowed before is kept for the case
    // that the file changes again.
    void setAllowed(bool allowed);
    // "networks" of that file.
    void setCompany(const QStringList& networks);
    // Our own tunnel; it is no connection to be judged. "networks": what the
    // VPN server routes into it, as it names them; none: everything.
    void setTunnel(const QString& name, const QStringList& networks = {});

    // Commands of the person. An error is a text for the reply.
    void look(); // the page is open: for two minutes it has to know this network
    // "shown": "network" of the status the person has seen. In another network
    // than that one nothing is changed.
    bool allowHere(bool allowed, const QString& shown, QString& error);
    bool forget(QString& error);

    // For Office::Access::locals.
    QList<Office::LocalNetwork> open() const { return m_open; }

    // The part "local" of the service status. "why" says what keeps this
    // network from being allowed: "policy", "looking", "offline", "no-router",
    // "shared-router", "made-up-router", "not-private", "too-wide", "company",
    // "full"; or what keeps its devices closed for now: "vpn". Empty while
    // nobody asks. "network" tells this network from others and holds none of
    // its addresses, "link" is the connection it is behind.
    QJsonObject status() const;

public slots:
    void lookAgain() { read(false); }

signals:
    void changed(); // open()
    void statusChanged();

private:
    friend class LocalNetworksTest;
    friend class OfficeServiceTest;
    struct Network {
        QString router, hardware, subnet;
        bool sameRouter(const Network& other) const { return router == other.router && hardware == other.hardware; }
        bool operator==(const Network& other) const { return sameRouter(other) && subnet == other.subnet; }
    };
    using Ranges = std::optional<QList<Office::Range>>;

    bool wanted() const { return m_allowed && (!m_networks.isEmpty() || m_lookUntil); }
    const Office::Link* here() const;
    static Network networkOf(const Office::Link& link);
    bool known(const Office::Link& link) const { return m_networks.contains(networkOf(link)); }
    QString name(const Office::Link& link) const;
    // Empty: the devices next to this connection can be let through.
    QString obstacle(const Office::Link& link, std::optional<Office::LocalNetwork>* network = nullptr) const;
    void watch();
    void read(bool patient);
    void evaluate();
    void tick();
    void schedule();
    bool save(QString& error) const;
    void log(const QString& text) const { if (m_log) m_log(text); }

    const QString m_file;
    const OfficeMode::Environment m_environment;
    Log m_log;

    QList<Network> m_networks;
    bool m_allowed = true, m_started = false;
    qint64 m_lookUntil = 0; // running clock, 0: nobody looks
    QString m_tunnel;
    Ranges m_company = QList<Office::Range>(), m_vpn = QList<Office::Range>(); // no value: not known, and closed
    const QByteArray m_salt; // for name(); another one in every run
    mutable Network m_named; // the network it was asked about last, at every look the same one,
    mutable QString m_name;  // and what it answered
    QStringList m_kept; // closed although allowed, as last written to the log

    QList<Office::Link> m_links;
    bool m_seen = false;
    Office::Link m_nameless; // its router was looked for and did not say who it is
    QList<Office::LocalNetwork> m_open;
    QJsonObject m_shown;

    std::unique_ptr<QObject> m_news;
    QTimer m_timer;
    QThreadPool m_reader;
    // As in OfficeMode: a quick look never waits for a patient one.
    bool m_reading = false, m_readAgain = false, m_searching = false, m_searchAgain = false;
    quint64 m_readings = 0, m_newest = 0;
};
