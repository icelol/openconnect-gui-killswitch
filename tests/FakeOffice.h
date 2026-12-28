// SPDX-License-Identifier: GPL-2.0-or-later
// A computer with an office and a home that exist only in memory: the
// connections, the check server and both clocks are set by the test.
#pragma once
#include "OfficeMode.h"

#include <QMutex>
#include <QWaitCondition>

namespace {
using namespace Office;

inline Link link(const QString& address, const QString& router, const QString& hardware, const QString& name = QStringLiteral("en0"), quint64 id = 1, bool primary = true)
{
    Link result;
    result.name = name; result.id = id; result.index = quint32(id);
    result.addresses << address; result.router = router; result.hardware = hardware; result.primary = primary;
    return result;
}
inline Link officeLink() { return link(QStringLiteral("10.20.1.30/23"), QStringLiteral("10.20.0.1"), QStringLiteral("00:00:5e:00:53:01")); }
inline Link homeLink() { return link(QStringLiteral("192.168.1.7/24"), QStringLiteral("192.168.1.1"), QStringLiteral("00:00:5e:00:53:99")); }

const QByteArray keyA(32, 'a'), keyB(32, 'b');

// office.json
inline QByteArray policy(const QByteArray& extra = {}, int version = 1, const QByteArray& key = keyA)
{
    return "{\"schema\":1,\"version\":" + QByteArray::number(version) + ",\"servers\":[\"10.20.0.5:8443\"],\"networks\":[\"10.20.0.0/16\"],"
           "\"keys\":[\"" + key.toHex() + "\"]" + (extra.isEmpty() ? QByteArray() : "," + extra) + "}";
}

// A computer that exists only here.
struct World {
    QMutex mutex;
    QWaitCondition wake;
    QList<Link> links;
    QString serverHardware = officeLink().hardware; // of the router in front of the check server
    QString sharedHardware; // of a phone that shares the network of the office at the moment
    QByteArray serverKey = keyA; // what the check server in the office answers with; empty: silent
    Moment now{1000000, 1700000000};
    int readings = 0, checks = 0, cancelled = 0;
    bool holdChecks = false; // a check waits until it is cancelled or let go

    OfficeMode::Environment environment(const QString& boot = QStringLiteral("boot-1"))
    {
        OfficeMode::Environment environment;
        environment.links = [this](const QString&, bool) { QMutexLocker lock(&mutex); ++readings; return links; };
        environment.check = [this](const Link& over, const QList<CheckServer>& servers, const Proofs& proofs, const std::atomic<bool>* stop) {
            QMutexLocker lock(&mutex);
            ++checks;
            while (holdChecks && !*stop) wake.wait(&mutex, 10);
            if (*stop) { ++cancelled; return CheckResult{Answer::Silent, servers.value(0), 0, QStringLiteral("cancelled")}; }
            const bool shared = !sharedHardware.isEmpty() && over.hardware == sharedHardware;
            if (over.router != officeLink().router || (over.hardware != serverHardware && !shared) || serverKey.isEmpty())
                return CheckResult{Answer::Silent, servers.value(0), 5, QStringLiteral("no answer")};
            return CheckResult{proofs.keys.contains(serverKey) ? Answer::Office : Answer::OtherKey, servers.value(0), 5, {}};
        };
        environment.now = [this] { QMutexLocker lock(&mutex); return now; };
        environment.boot = boot;
        return environment;
    }
    void pass(qint64 seconds) { QMutexLocker lock(&mutex); now.running += seconds * 1000; now.wall += seconds; }
    void go(const QList<Link>& to) { QMutexLocker lock(&mutex); links = to; }
};

} // namespace
