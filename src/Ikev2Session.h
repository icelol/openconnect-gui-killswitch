// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QElapsedTimer>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QProcess>
#include <QStringList>
#include <QTimer>
#include "ServerDoor.h"
class NetworkGuard;
class QEventLoop;
class VpnCallbacks;

// One IKEv2 session of the network service. The work is done by a program of
// its own, ocgui-ikev2 (src/ikev2): it speaks with the gateway, carries the
// traffic and sets up the tunnel. This class starts it, asks the person for
// what it needs, tells the firewall about the tunnel and reports through the
// same VpnCallbacks as OpenConnect does.
//
// It lives in the thread of the session. Only the three requests below may be
// made from another one.
class Ikev2Session : public QObject {
    Q_OBJECT
public:
    struct Request {
        QString host;          // what the person wants to reach; the certificate must be issued for it
        quint16 port = 443;    // of the gateway as the firewall knows it, not of IKE
        QStringList addresses; // the ones to try, the preferred one first
        QString identity;      // what the gateway calls itself, if not "host"
        QString username;
        QString password;      // empty: asked for when the gateway has proved who it is
        int mtu = 0;           // 0: ours
        bool mayGoOn = false;  // the server can be reached in another way too
        QByteArray tlsPriority; // how it is greeted there, for GnuTLS
        QString tlsName;        // and by which name, if not "host"
    };
    enum class End {
        Cancelled, // by the person, or nobody answered the question for the password
        NoLogin,   // before the gateway said anything about the password: another way may be tried
        Refused,   // the user name or the password was not accepted
        Dropped,   // it was connected
        // It was connected and does not come back, or no data comes through
        // ("no-data"). As long as holds() is true
        // the tunnel is still there and IKEv2 goes on trying behind it: goOn()
        // waits for it again, stop() gives it up.
        Shut,
    };
    struct Result {
        End end = End::Cancelled;
        QString code;     // of the engine, see text()
        QString detail;   // whose certificate it was, for one
        QString password; // what the person typed: not judged yet, or good (Shut)
        Result() = default;
        Result(const Result&) = delete; // one buffer, so that it can be wiped
        Result(Result&&) = default;
        Result& operator=(Result&&) = default;
        ~Result() { password.fill(QChar(0)); }
    };

    Ikev2Session(NetworkGuard* guard, VpnCallbacks* callbacks, QObject* parent = nullptr);
    ~Ikev2Session() override;
    // Runs until the session is over, or shut.
    Result run(const Request& request);
    // After Shut, while holds(). "again": the other way may be proposed again.
    bool holds() const;
    // Nobody reads what the engine says while the other way is tried: has it
    // brought the connection back?
    bool isBack();
    Result goOn(bool again);
    void stop();
    // For whoever goes to the same server past the tunnel meanwhile: its
    // address, and what makes a socket leave through the interface that leads
    // there now.
    QString gateway() const { return m_gateway; }
    bool goPast(qintptr socket) const;

    void requestStop();
    void requestReconnect();
    void requestStats();

    // This installation can do IKEv2.
    static bool available();
    // What a code means, in English like every error of the service.
    static QString text(const QString& code, const QString& detail = {});
    // Takes back what a killed engine left in the system. At the start of the
    // service and after a crash; does not wait for it.
    // "afterOneThatHangs": without asking whether another one is at work.
    static void cleanUp(bool afterOneThatHangs = false);
    // For tests: another program and another file of trusted authorities.
    static void useForTests(const QString& program, const QString& authorities, const QStringList& more = {}, int patienceMs = 0, int firstWordMs = 0);

private:
    void send(const QString& line);
    void readEvents();
    void readLog();
    void handle(const QJsonObject& event);
    void connected(const QJsonObject& event);
    void askPassword();
    void finish(End end, const QString& code);
    End endWith(const QString& code) const;
    void makeEngine();
    void leaveEngine();
    Result wait();
    void lost();
    void stalled(int refused = 0);
    void found();
    void look(bool on);
    void ended();
    void knock(const QJsonObject& way);
    void doorIsOpen(bool open);

    NetworkGuard* m_guard;
    VpnCallbacks* m_callbacks;
    QProcess* m_engine = nullptr;
    QEventLoop* m_loop = nullptr;
    Request m_request;
    Result m_result;
    QByteArray m_log;
    bool m_up = false, m_ended = false, m_stopping = false, m_loginSent = false, m_spoke = false, m_cleaned = false;
    int m_networks = 0; // 0: all traffic
    QString m_gateway, m_interface, m_address; // of the server; of the tunnel
    // After a loss, see look().
    bool m_lost = false, m_stalled = false, m_shut = false, m_gatewaySpeaks = false, m_again = true; // m_again: the other way may be proposed
    bool m_noWay = false; // said once: with the tunnel there the system does not reach the server
    bool m_local = false; // no data because this computer itself did not send it
    QTimer m_look, m_silence;
    QElapsedTimer m_since, m_open; // of the loss; since when the other door has been open without a break
    QPointer<ServerDoor> m_door;
    quint32 m_way = 0; // the interface that leads to the server past the tunnel
    int m_tries = 0;   // how often the other way was tried in vain
};
