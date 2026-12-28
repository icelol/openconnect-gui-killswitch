// SPDX-License-Identifier: GPL-2.0-or-later
// What the mode "outside the office" takes from the computer it runs on: the
// connections, the check over them, two clocks and a mark of this start.
#include "OfficeMode.h"

#include "NetworkLinks.h"
#include "OfficeCheck.h"
#ifdef Q_OS_WIN
#include "WindowsDnsBootstrap.h"
#else
#include "MacDnsBootstrap.h"
#endif

#include <QDateTime>
#include <QSysInfo>
#include <QUuid>

#ifdef Q_OS_WIN
#include <windows.h>
#else
#include <time.h>
#endif

using Office::Moment;

namespace {

Moment systemMoment()
{
    Moment moment;
    moment.wall = QDateTime::currentSecsSinceEpoch();
#ifdef Q_OS_WIN
    moment.running = qint64(GetTickCount64()); // counts the time asleep, too
#else
    moment.running = qint64(::clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000); // likewise
#endif
    return moment;
}

QString bootMark()
{
#ifdef Q_OS_WIN
    // Windows has no number for "this start of the computer". A volatile key of
    // the registry is gone with the next one.
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\OpenConnect-GUI-KillSwitch-Boot", 0, nullptr,
            REG_OPTION_VOLATILE, KEY_READ | KEY_WRITE, nullptr, &key, nullptr) != ERROR_SUCCESS) return {};
    wchar_t mark[64]{};
    DWORD size = sizeof(mark) - sizeof(wchar_t), type = 0;
    QString result;
    if (RegQueryValueExW(key, L"Mark", nullptr, &type, reinterpret_cast<BYTE*>(mark), &size) == ERROR_SUCCESS && type == REG_SZ)
        result = QString::fromWCharArray(mark);
    if (result.isEmpty()) {
        const auto fresh = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdWString();
        if (RegSetValueExW(key, L"Mark", 0, REG_SZ, reinterpret_cast<const BYTE*>(fresh.c_str()),
                DWORD((fresh.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS) result = QString::fromStdWString(fresh);
    }
    RegCloseKey(key);
    return result;
#else
    return QString::fromLatin1(QSysInfo::bootUniqueId());
#endif
}

} // namespace

OfficeMode::Environment OfficeMode::Environment::system()
{
    Environment environment;
    environment.links = &NetworkLinks::read;
    environment.check = [](const Office::Link& link, const QList<Office::CheckServer>& servers,
                            const Office::Proofs& proofs, const std::atomic<bool>* cancelled) {
        return Office::checkAll(link, servers, proofs, cancelled);
    };
    environment.now = systemMoment;
    environment.boot = bootMark();
    environment.watch = [](const std::function<void()>& changed, QString& error) -> std::unique_ptr<QObject> {
        auto links = std::make_unique<NetworkLinks>();
        QObject::connect(links.get(), &NetworkLinks::changed, links.get(), changed);
        if (!links->start(error)) return {};
        return links;
    };
    environment.portal.ask = [](const Office::Link& link, const QStringList& addresses, const std::atomic<bool>* cancelled) {
        return Portal::ask(link, addresses, Portal::systemPage(), cancelled);
    };
    // Not from the memory of the system: before the login it was told lies.
    environment.portal.names = [](const QString& host) {
#ifdef Q_OS_WIN
        QString ignored;
        return WindowsDnsBootstrap::lookup(host, WindowsDnsBootstrap::systemServers(), ignored);
#else
        return MacDnsBootstrap::query(host, MacDnsBootstrap::systemServers(), 2000).addresses;
#endif
    };
    return environment;
}
