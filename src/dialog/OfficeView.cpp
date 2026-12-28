// SPDX-License-Identifier: GPL-2.0-or-later
#include "OfficeView.h"

#include "Lang.h"
#include "OfficeDraft.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QLocale>

#ifdef Q_OS_MACOS
#include <SystemConfiguration/SystemConfiguration.h>
#endif

using Lang::t;

namespace OfficeView {

namespace {

Place placeOf(const QString& name)
{
    if (name == QLatin1String("office")) return Place::Office;
    if (name == QLatin1String("outside")) return Place::Outside;
    if (name == QLatin1String("opened")) return Place::Opened;
    if (name == QLatin1String("offline")) return Place::Offline;
    // Also what a newer service may add: not known is not "open".
    return Place::Checking;
}

// The office network is there as well: "this is not the office" would be wrong.
bool officeIsThere(const QString& why)
{
    return why == QLatin1String("other-connection") || why == QLatin1String("second-connection")
        || why == QLatin1String("not-opened") || why == QLatin1String("hand-not-opened");
}

// 1 час, 2 часа, 5 часов.
QString russianCount(int count, const char* one, const char* few, const char* many)
{
    const int tens = count % 100, units = count % 10;
    const char* form = tens >= 11 && tens <= 14 ? many : units == 1 ? one : units >= 2 && units <= 4 ? few : many;
    return QString::number(count) + QLatin1Char(' ') + QString::fromUtf8(form);
}

QString whyText(const QString& why)
{
    // Also a name server that knows no such record, or another one: that is
    // what an administrator who tries the mode has to look for.
    if (why == QLatin1String("silent")) return t("no server of the office gave the right answer", "офисные серверы не дали верного ответа");
    if (why == QLatin1String("other-key")) return t("the answer came with another key", "ответ пришёл с чужим ключом");
    if (why == QLatin1String("other-path")) return t("the answer came by another way", "ответ пришёл другим путём");
    if (why == QLatin1String("other-connection"))
        return t("the internet goes through another connection", "интернет идёт через другое подключение");
    if (why == QLatin1String("second-connection"))
        return t("another connection is up next to the office network", "рядом с офисной сетью есть другое подключение");
    return why;
}

QString reasonText(const QString& reason)
{
    if (reason == QLatin1String("portal")) return t("signing in to Wi-Fi", "вход в Wi-Fi");
    if (reason == QLatin1String("vpn")) return t("the VPN does not connect", "VPN не подключается");
    if (reason == QLatin1String("client")) return t("the office of another company", "чужой офис");
    return t("another reason", "другая причина");
}

QString endText(const QString& by)
{
    if (by == QLatin1String("time")) return t("its time was up", "вышло время");
    if (by == QLatin1String("vpn")) return t("the VPN connected", "подключился VPN");
    if (by == QLatin1String("hand")) return t("closed by hand", "закрыто вручную");
    if (by == QLatin1String("network")) return t("the network changed", "сменилась сеть");
    if (by == QLatin1String("mode")) return t("a mode was chosen", "выбран режим");
    return by;
}

} // namespace

State State::of(const QJsonObject& status)
{
    State state;
    state.answered = !status.isEmpty();
    const auto office = status.value("office").toObject();
    state.available = office.value("available").toBool();
    if (!state.available) return state;
    state.mode = office.value("mode").toString();
    if (state.mode != QLatin1String("outside") && state.mode != QLatin1String("always") && state.mode != QLatin1String("never"))
        state.mode = status.value("firewall").toObject().value("requested").toBool() ? QStringLiteral("always") : QStringLiteral("never");
    state.method = office.value("method").toString();
    state.observe = office.value("observe").toBool();
    state.locked = office.value("locked").toBool();
    state.waiting = office.value("waiting").toBool();
    state.lastOffice = qint64(office.value("lastOffice").toDouble());
    state.wouldClose = office.value("wouldClose").toInt();
    state.policyVersion = office.value("policyVersion").toInt();
    state.policyError = office.value("policyError").toString();
    if (state.mode != QLatin1String("outside") || state.waiting) return state;
    state.place = placeOf(office.value("place").toString());
    state.why = office.value("why").toString();
    state.link = office.value("link").toString();
    state.arrival = office.value("arrival").toString();
    state.openReason = office.value("openReason").toString();
    state.portal = office.value("portal").toString();
    state.until = qint64(office.value("until").toDouble());
    state.checkingMs = qint64(office.value("checkingMs").toDouble());
    // What should be open here could not be opened: for whoever sits there it
    // is as closed as any other network.
    const auto firewall = status.value("firewall").toObject();
    state.blocking = firewall.value("armed").toBool();
    // Rules that could not be taken away are there only if the service has seen
    // them since: a full disk stops it after they are gone. And they close this
    // connection only if the office is not open in them.
    const bool leftOver = firewall.value("errorAction").toString() == QLatin1String("disable") && firewall.value("verified").toBool()
        && (state.openReason == QLatin1String("support") ? office.value("closedLinks").toArray().contains(state.link)
                                                         : state.method == QLatin1String("watch"));
    const bool closed = state.blocking && (officeNotOpened(firewall.value("error").toString()) || leftOver);
    if (closed && (state.place == Place::Office || state.place == Place::Opened)) {
        state.why = state.place == Place::Office ? QStringLiteral("not-opened") : QStringLiteral("hand-not-opened");
        state.place = Place::Outside;
    }
    return state;
}

QString moment(qint64 seconds)
{
    const auto time = QDateTime::fromSecsSinceEpoch(seconds);
    const auto clock = time.toString(QStringLiteral("HH:mm"));
    if (time.date() == QDate::currentDate()) return clock;
    return Lang::russian() ? clock + time.toString(QStringLiteral(" dd.MM"))
                           : clock + QStringLiteral(", ") + QLocale::c().toString(time.date(), QStringLiteral("d MMM"));
}

QString duration(int minutes)
{
    if (minutes >= 60 && minutes % 60 == 0) {
        const int hours = minutes / 60;
        return Lang::russian() ? russianCount(hours, "час", "часа", "часов")
                               : QString::number(hours) + QLatin1String(hours == 1 ? " hour" : " hours");
    }
    return Lang::russian() ? russianCount(minutes, "минуту", "минуты", "минут")
                           : QString::number(minutes) + QLatin1String(minutes == 1 ? " minute" : " minutes");
}

QString modeName(const QString& mode)
{
    if (mode == QLatin1String("outside")) return t("Outside the office", "Вне офиса");
    if (mode == QLatin1String("always")) return t("Always", "Всегда");
    return t("Never", "Никогда");
}

QString modeHelp(const QString& mode)
{
    if (mode == QLatin1String("outside"))
        return t("On the office network the internet is open. On any other one it works only through the VPN.",
            "В офисной сети интернет открыт. В любой другой — только через VPN.");
    if (mode == QLatin1String("always"))
        return t("The internet works only through the VPN, in the office too.",
            "Интернет работает только через VPN, в офисе тоже.");
    return t("The internet works without VPN too.", "Интернет работает и без VPN.");
}

QString title(Place place)
{
    switch (place) {
    case Place::Office: return t("Office network", "Офисная сеть");
    case Place::Outside: return t("Network is blocked", "Сеть заблокирована");
    case Place::Opened: return t("Internet is open without VPN", "Интернет открыт без VPN");
    case Place::Offline: return t("No network", "Нет сети");
    case Place::Checking: return t("Checking the network…", "Проверяем сеть…");
    case Place::None: break;
    }
    return {};
}

QString subtitle(const State& state)
{
    switch (state.place) {
    case Place::Office:
        return t("The internet is open, no VPN needed.", "Интернет открыт, VPN не нужен.");
    case Place::Outside: {
        const auto name = connectionName(state.link);
        if (state.why == QLatin1String("other-connection"))
            return name.isEmpty()
                ? t("The computer goes online through another connection, not through the office network. Turn that connection off or connect to the VPN.",
                    "Компьютер выходит в интернет не через офисную сеть, а через другое подключение. Отключите его или подключитесь к VPN.")
                : t("The computer goes online through “%1”, not through the office network. Turn that connection off or connect to the VPN.",
                    "Компьютер выходит в интернет не через офисную сеть, а через «%1». Отключите это подключение или подключитесь к VPN.").arg(name);
        if (state.why == QLatin1String("second-connection"))
            return name.isEmpty()
                ? t("Another connection is up next to the office network, so everything is closed. Turn that connection off or connect to the VPN.",
                    "Вместе с офисной сетью работает другое подключение, поэтому закрыто всё. Отключите его или подключитесь к VPN.")
                : t("“%1” is connected next to the office network, so everything is closed. Turn that connection off or connect to the VPN.",
                    "Вместе с офисной сетью подключено «%1», поэтому закрыто всё. Отключите это подключение или подключитесь к VPN.").arg(name);
        if (state.why == QLatin1String("not-opened"))
            return t("This is the office network, but it could not be opened. Connect to the VPN to go online.",
                "Это офисная сеть, но открыть её не удалось. Подключитесь к VPN, и интернет откроется.");
        if (state.why == QLatin1String("hand-not-opened"))
            return t("The internet could not be opened. Connect to the VPN or turn the block off.",
                "Открыть интернет не удалось. Подключитесь к VPN или снимите блокировку.");
        if (state.wantsLogin())
            return t("This is not the office network. Sign in to the Wi-Fi first, then connect to the VPN.",
                "Это не офисная сеть. Сначала войдите в Wi-Fi, потом подключитесь к VPN.");
        return t("This is not the office network. Connect to the VPN to go online.",
            "Это не офисная сеть. Подключитесь к VPN, и интернет откроется.");
    }
    case Place::Opened:
        // Opened for support: another network does not end it, the time does.
        if (!state.openedByHand())
            return t("The block is off until %1. Then it comes back by itself.",
                "Блокировка снята до %1. Потом включится сама.").arg(moment(state.until));
        return t("Until %1. It closes earlier if the network changes or the VPN connects.",
            "До %1. Закроется раньше, если сменится сеть или подключится VPN.").arg(moment(state.until));
    case Place::Offline:
        return t("Connect to Wi-Fi or a cable.", "Подключитесь к Wi-Fi или кабелю.");
    case Place::Checking:
        // Without the rules, because they could not be loaded, it is not.
        return state.blocking ? t("The internet is closed meanwhile. This usually takes a few seconds.",
                                  "До ответа интернет закрыт. Обычно это несколько секунд.")
                              : t("This usually takes a few seconds.", "Обычно это несколько секунд.");
    case Place::None:
        break;
    }
    return {};
}

QString line(const State& state, bool connected)
{
    if (!state.available) return {};
    QString text;
    if (state.waiting && state.mode == QLatin1String("outside"))
        text = t("Starts by itself once this laptop is on the office network for the first time.",
            "Включится сам, когда ноутбук первый раз окажется в офисной сети.");
    else switch (state.place) {
    case Place::None:
        text = modeHelp(state.mode);
        break;
    case Place::Office:
        text = t("This is the office network, the internet is open.", "Вы в офисной сети, интернет открыт.");
        break;
    case Place::Outside:
        if (officeIsThere(state.why))
            text = connected ? t("The internet goes through the VPN.", "Интернет идёт через VPN.")
                             : t("Without VPN the internet is closed.", "Без VPN интернет закрыт.");
        else
            text = connected ? t("This is not the office network: the internet goes through the VPN.",
                                 "Это не офисная сеть: интернет идёт через VPN.")
                             : t("This is not the office network: without VPN the internet is closed.",
                                 "Это не офисная сеть: без VPN интернет закрыт.");
        break;
    case Place::Opened:
        text = state.openedByHand()
            ? t("Opened by hand until %1 or until the network changes.", "Открыт вручную до %1 или до смены сети.")
                  .arg(moment(state.until))
            : t("The block is off until %1.", "Блокировка снята до %1.").arg(moment(state.until));
        break;
    case Place::Offline:
        text = t("No network.", "Нет сети.");
        break;
    case Place::Checking:
        text = t("Checking whether this is the office network…", "Проверяем, офисная ли это сеть…");
        break;
    }
    if (state.locked)
        text += QLatin1Char(' ') + t("The mode is set by the administrator.", "Режим задан администратором.");
    return text;
}

QString connectionName(const QString& link)
{
#ifdef Q_OS_MACOS
    // Asked again only for another connection: the window comes here with every status.
    static QString known, name;
    if (link == known) return name;
    known = name = link;
    if (const CFArrayRef all = link.isEmpty() ? nullptr : SCNetworkInterfaceCopyAll()) {
        for (CFIndex index = 0; index < CFArrayGetCount(all); ++index) {
            const auto candidate = static_cast<SCNetworkInterfaceRef>(CFArrayGetValueAtIndex(all, index));
            const auto device = SCNetworkInterfaceGetBSDName(candidate);
            if (!device || QString::fromCFString(device) != link) continue;
            if (const auto shown = SCNetworkInterfaceGetLocalizedDisplayName(candidate)) name = QString::fromCFString(shown);
            break;
        }
        CFRelease(all);
    }
    return name;
#else
    return link; // Windows: the service sends the name of the connection itself
#endif
}

bool officeNotOpened(const QString& error)
{
    return error.startsWith(QLatin1String("The office exceptions could not be applied"))
        || error.startsWith(QLatin1String("An office exception is not valid"));
}

QString policyProblem(const QString& error)
{
    return error.startsWith(QLatin1String("office.json is missing"))
        ? t("The file with the office settings is missing", "Файла с настройками офиса нет")
        : t("The file with the office settings was refused: %1", "Файл с настройками офиса не принят: %1").arg(Office::policyErrorInWords(error));
}

QString journalText(const QJsonObject& entry, const QJsonObject& before)
{
    const auto event = entry.value("event").toString();
    if (event == QLatin1String("start")) return t("The service started", "Служба запущена");
    if (event == QLatin1String("place")) {
        const auto place = entry.value("place").toString();
        if (place == QLatin1String("opened"))
            // Said by the entry of the opening itself, unless that one is no longer in the list.
            return before.value("event").toString() == QLatin1String("opened")
                ? QString() : t("The internet is open by hand", "Интернет открыт вручную");
        if (place == QLatin1String("offline")) return title(Place::Offline);
        if (place == QLatin1String("office"))
            return entry.value("fromMemory").toBool()
                ? t("Office network, known from an earlier time: the internet is open", "Офисная сеть, знакомая с прошлого раза: интернет открыт")
                : t("Office network: the internet is open", "Офисная сеть: интернет открыт");
        if (place == QLatin1String("outside")) {
            const auto what = entry.value("observe").toBool()
                ? t("Not the office network: the internet would be closed", "Не офисная сеть: интернет был бы закрыт")
                : t("Not the office network: the internet is closed", "Не офисная сеть: интернет закрыт");
            const auto why = whyText(entry.value("why").toString());
            return why.isEmpty() ? what : what + QStringLiteral(" (%1)").arg(why);
        }
    }
    if (event == QLatin1String("opened")) {
        const auto length = duration(entry.value("minutes").toInt());
        const auto reason = entry.value("reason").toString();
        return reason == QLatin1String("support")
            ? t("The block was turned off for %1", "Блокировка снята на %1").arg(length)
            : t("Opened by hand for %1: %2", "Открыт вручную на %1: %2").arg(length, reasonText(reason));
    }
    if (event == QLatin1String("closed"))
        return t("The opening by hand ended: %1", "Открытие вручную закончилось: %1").arg(endText(entry.value("by").toString()));
    if (event == QLatin1String("mode")) {
        const auto mode = entry.value("mode").toString();
        QString text;
        if (mode == QLatin1String("outside"))
            text = t("Mode “%1”", "Режим «%1»").arg(modeName(mode)) + (entry.value("method").toString() == QLatin1String("watch")
                ? t(", closes on leaving the office", ", закрывает при уходе из офиса")
                : t(", the office is the exception", ", офис — исключение"));
        else if (entry.value("observe").toBool())
            text = t("Trial record is on", "Включена пробная запись");
        else if (mode == QLatin1String("never") || mode == QLatin1String("always"))
            text = t("Mode “%1”", "Режим «%1»").arg(modeName(mode));
        else
            text = t("Mode “%1” is off", "Режим «%1» выключен").arg(modeName(QStringLiteral("outside")));
        return text + (entry.value("by").toString() == QLatin1String("administrator")
            ? t(" (set by the administrator)", " (задано администратором)")
            : t(" (chosen on this computer)", " (выбрано на этом компьютере)"));
    }
    if (event == QLatin1String("policy")) {
        const auto error = entry.value("error").toString();
        return error.isEmpty()
            ? t("Office settings read, version %1", "Прочитаны настройки офиса, версия %1").arg(entry.value("version").toInt())
            : policyProblem(error);
    }
    if (event == QLatin1String("proof"))
        return t("Office confirmed by the server %1 in %2 ms", "Офис подтвердил сервер %1 за %2 мс")
            .arg(entry.value("server").toString()).arg(entry.value("ms").toInt());
    if (event == QLatin1String("vpn"))
        return t("VPN connected %1 s after the arrival in this network", "VPN подключён через %1 с после входа в эту сеть")
            .arg(qint64(entry.value("seconds").toDouble()));
    if (event == QLatin1String("error"))
        return t("Failure: %1", "Сбой: %1").arg(entry.value("text").toString());
    // Something a newer service writes: better raw than missing.
    return QString::fromUtf8(QJsonDocument(entry).toJson(QJsonDocument::Compact));
}

} // namespace OfficeView
