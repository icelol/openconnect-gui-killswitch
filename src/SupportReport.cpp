// SPDX-License-Identifier: GPL-2.0-or-later
#include "SupportReport.h"

#include "Lang.h"
#include "ZipWriter.h"
#include "dialog/OfficeView.h"

#include <QBuffer>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QProcessEnvironment>
#include <QStringDecoder>
#include <QSysInfo>
#include <algorithm>
#include <vector>
#ifdef Q_OS_WIN
#include <windows.h>
#include <shlobj.h>
#else
#include <SystemConfiguration/SystemConfiguration.h>
#include <grp.h>
#include <pwd.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>
#endif

using Lang::t;

namespace SupportReport {

namespace {

const QString user = QStringLiteral("<user>"), computer = QStringLiteral("<computer>"), removed = QStringLiteral("<removed>");
constexpr auto unicode = QRegularExpression::CaseInsensitiveOption | QRegularExpression::UseUnicodePropertiesOption;

// A name on its own, not a part of a longer word.
QString alone(const QStringList& names)
{
    if (names.isEmpty()) return QStringLiteral("(?!)"); // matches nothing
    QStringList escaped;
    for (const auto& name : names) escaped << QRegularExpression::escape(name);
    return QStringLiteral("(?<![\\p{L}\\p{N}_])(?:%1)(?![\\p{L}\\p{N}_])").arg(escaped.join(QLatin1Char('|')));
}

// Longer ones first: "a.ivanov" before "ivanov".
QStringList ordered(QStringList names)
{
    QStringList all;
    for (const auto& name : names)
        for (const auto form : {QString::NormalizationForm_C, QString::NormalizationForm_D}) all << name.normalized(form);
    all.removeDuplicates();
    std::stable_sort(all.begin(), all.end(), [](const QString& a, const QString& b) { return a.size() > b.size(); });
    return all;
}

// 3 д 4 ч 12 мин
QString length(qint64 seconds)
{
    const auto minutes = seconds / 60;
    QStringList parts;
    if (minutes >= 24 * 60) parts << t("%1 d", "%1 д").arg(minutes / (24 * 60));
    if (minutes >= 60) parts << t("%1 h", "%1 ч").arg(minutes / 60 % 24);
    parts << t("%1 min", "%1 мин").arg(minutes % 60);
    return parts.join(QLatin1Char(' '));
}


QString blockText(const QJsonObject& firewall)
{
    QStringList text{firewall.value("armed").toBool() ? t("on", "включена")
        : firewall.value("requested").toBool() ? t("wanted, but not on", "запрошена, но не включена") : t("off", "выключена")};
    if (firewall.value("busy").toBool()) text << t("is being changed", "меняется");
    text << (firewall.value("verified").toBool() ? t("confirmed", "состояние подтверждено") : t("not confirmed", "состояние не подтверждено"));
    if (firewall.value("recoveryRequired").toBool()) text << t("needs a recovery", "требует восстановления");
    if (const auto host = firewall.value("gatewayHost").toString(); !host.isEmpty())
        text << t("open for %1 (addresses: %2)", "пропускает %1 (адресов: %2)").arg(host).arg(firewall.value("gatewayPinned").toInt());
    if (const auto notice = firewall.value("notice").toString(); !notice.isEmpty()) text << notice;
    return text.join(QStringLiteral(", "));
}

// "logs" of the status: where the service sends its log, and how the last time went.
QString logsText(const QJsonObject& logs)
{
    const auto last = qint64(logs.value("last").toDouble());
    const auto code = logs.value("error").toString();
    auto text = t("sent to %1 through the VPN; last time: %2", "отправляется на %1 через VPN; последний раз: %2")
        .arg(logs.value("server").toString(), last > 0 ? OfficeView::moment(last) : t("never", "ни разу"));
    if (code.isEmpty()) return text;
    static const struct { const char* code; const char* english; const char* russian; } reasons[] = {
        {"no-address", "the VPN gives this computer no address the server can be reached from", "VPN не дал компьютеру адреса, с которого виден сервер"},
        {"no-name-server", "the VPN names no name server, and office.json has a name", "VPN не назвал DNS-сервер, а в office.json стоит имя"},
        {"name", "the name servers of the VPN do not know the server", "DNS-серверы VPN не знают этого сервера"},
        {"connect", "no connection to the server through the VPN", "нет соединения с сервером через VPN"},
        {"tls", "no secure connection to the server", "защищённое соединение с сервером не установилось"},
        {"certificate", "the certificate of the server is not accepted", "сертификат сервера не принят"},
        {"key", "the key of the server is none of office.json", "ключ сервера не совпал ни с одним из office.json"},
        {"timeout", "no answer in 30 seconds", "нет ответа за 30 секунд"},
        {"answer", "what came back is no answer of a web server", "в ответ пришло не то, что отвечает веб-сервер"},
    };
    auto why = code.startsWith(QLatin1String("http-")) ? t("the server answered %1", "сервер ответил %1").arg(code.mid(5)) : code;
    for (const auto& reason : reasons) if (code == QLatin1String(reason.code)) why = t(reason.english, reason.russian);
    return text + t("; the last attempt failed: %1", "; последняя попытка не удалась: %1").arg(why);
}

QString vpnText(const QJsonObject& vpn)
{
    const auto state = vpn.value("state").toString(), phase = vpn.value("phase").toString();
    QString text = state == QLatin1String("connected") ? t("connected", "подключён")
        : state == QLatin1String("connecting") ? t("connecting", "подключается")
        : state == QLatin1String("disconnecting") ? t("disconnecting", "отключается")
        : state == QLatin1String("disconnected") ? t("not connected", "не подключён") : state;
    if (state == QLatin1String("connecting") && !phase.isEmpty()) text += QStringLiteral(" (%1)").arg(phase);
    if (state == QLatin1String("connected"))
        text += QLatin1Char(' ') + t("for %1", "%1").arg(length(vpn.value("phaseElapsedMs").toString().toLongLong() / 1000));
    if (vpn.value("other").toBool()) text += t(", from another account", ", из другой учётной записи");
    if (vpn.value("lost").toBool()) text += t(", waits for the server", ", ждёт сервер");
    const auto way = vpn.value("way").toObject();
    const auto name = [](const QString& type) { return type == QLatin1String("ikev2") ? QStringLiteral("IKEv2") : QStringLiteral("OpenConnect"); };
    if (const auto type = way.value("type").toString(); !type.isEmpty()) {
        text += QStringLiteral(", ") + name(type);
        if (way.value("automatic").toBool()) text += t(" (chosen automatically)", " (выбран автоматически)");
    }
    if (const auto why = way.value("instead").toString(); !why.isEmpty()) text += t(", not IKEv2: %1", ", не IKEv2: %1").arg(why);
    if (const auto next = way.value("trying").toString(); !next.isEmpty()) text += t(", tries %1", ", пробует %1").arg(name(next));
    return text;
}

} // namespace

// ---- names and secrets ----

Names Names::ofThisComputer()
{
    Names names;
    names.accounts << QDir(QDir::homePath()).dirName();
#ifdef Q_OS_WIN
    names.accounts << qEnvironmentVariable("USERNAME"); // an account that was renamed keeps its folder
#else
    if (const auto account = ::getpwuid(::getuid())) names.accounts << QString::fromUtf8(account->pw_name);
#endif
    names.computers << QSysInfo::machineHostName();
#ifndef Q_OS_WIN
    // A Mac has two more: the one it shows to people, "Ivan's MacBook Pro", and
    // the one it has for the devices next to it.
    for (const auto name : {SCDynamicStoreCopyComputerName(nullptr, nullptr), SCDynamicStoreCopyLocalHostName(nullptr)}) {
        if (!name) continue;
        names.computers << QString::fromCFString(name);
        CFRelease(name);
    }
#endif
    return names;
}

Cleaner::Cleaner(const Names& names)
{
    QStringList users, computers;
    for (const auto& entry : names.vpnUsers + names.accounts) {
        const auto name = entry.trimmed();
        // Also without the domain, "OFFICE\ivanov" and "ivanov@example.com":
        // each half of it may stand alone, or with the backslash doubled.
        for (const auto& form : {name, name.section(QLatin1Char('\\'), -1), name.section(QLatin1Char('@'), 0, 0),
                 name.section(QLatin1Char('\\'), -1).section(QLatin1Char('@'), 0, 0)})
            // A single letter would take the text apart and tells nothing.
            if (form.size() >= 2) users << form;
    }
    // "Mac" is the name every new Mac has; it stands for nobody.
    for (const auto& name : names.computers)
        for (const auto& form : {name, name.section(QLatin1Char('.'), 0, 0)})
            if (form.size() >= 4 && form.compare(QLatin1String("localhost"), Qt::CaseInsensitive)) computers << form;
    users = ordered(users);
    const auto account = alone(users);
    // In one pass, so that nothing is replaced in what was put in already.
    // The folder of an account, whoever's it is: with a drive letter it may
    // have spaces, and then ends at the next separator.
    m_names = QRegularExpression(QStringLiteral(
        "(?<folder>[\\\\/]Users[\\\\/]+)(?!(?:Shared|Public|Default|All Users|Default User)(?:[\\\\/\\s\"']|$))"
        "(?:(?<=[A-Za-z]:\\\\Users\\\\|[A-Za-z]:/Users/|[A-Za-z]:\\\\\\\\Users\\\\\\\\)[^\\\\/:*?\"<>|\\r\\n]+(?=[\\\\/])|%1|[^\\\\/:*?\"<>|\\s',;)\\]]+)"
        "|(?<sid>S-1-(?:5-21|12-1)(?:-\\d{1,10}){4})"
        "|(?<computer>%2)|%1").arg(account, alone(ordered(computers))), unicode);
}

QString Cleaner::text(const QString& original) const
{
    static const QRegularExpression
        block(QStringLiteral("-----BEGIN ([A-Z0-9 ]+)-----.*?(?:-----END \\1-----|\\z)"), QRegularExpression::DotMatchesEverythingOption),
        // "did not keep the VPN password: -25300" is what the system store said about it.
        secret(QStringLiteral("(?<![\\p{L}\\p{N}_])(?<!keep the VPN )(?<!the saved VPN )(password|passwd|passphrase|passcode|secret|cookie|set-cookie|authorization|token|samlresponse|пароль)"
            "([\"']?\\s*[:=]\\s*)(?!<removed>)\\S[^\\r\\n]*"), unicode),
        bearer(QStringLiteral("\\bbearer\\s+[^\\s\"']+"), unicode),
        named(QStringLiteral("(?<![\\p{L}\\p{N}_])(user ?name|user|пользователь)([\"']?\\s*[:=]\\s*[\"']?)[^\\s\"',;]+"), unicode),
        certificate(QStringLiteral("(client certificate(?: key)?\\s+)('[^'\\r\\n]*'|\"[^\"\\r\\n]*\")"), unicode),
        credentials(QStringLiteral("(\\b[a-z][a-z0-9+.-]*://)[^\\s/@\"']+@"), unicode),
        query(QStringLiteral("(\\bhttps?://[^\\s?#\"'<>]+)[?#](?!<removed>)[^\\s\"'<>]*"), unicode);
    auto text = original;
    text.replace(block, removed);
    text.replace(credentials, QStringLiteral("\\1") + user + QLatin1Char('@'));
    text.replace(query, QStringLiteral("\\1?") + removed);
    text.replace(secret, QStringLiteral("\\1\\2") + removed);
    text.replace(bearer, QStringLiteral("Bearer ") + removed);
    text.replace(certificate, QStringLiteral("\\1") + removed);
    text.replace(named, QStringLiteral("\\1\\2") + user);

    QString result;
    qsizetype done = 0;
    for (auto matches = m_names.globalMatchView(text); matches.hasNext();) {
        const auto match = matches.next();
        result += QStringView(text).mid(done, match.capturedStart() - done);
        const auto begin = match.capturedStart(), end = match.capturedEnd();
        // What was put in above stays as it is, whatever the names are.
        if (begin > 0 && end < text.size() && text.at(begin - 1) == QLatin1Char('<') && text.at(end) == QLatin1Char('>'))
            result += match.capturedView();
        else if (match.hasCaptured(u"computer")) result += computer;
        else result += match.capturedView(u"folder").toString() + user;
        done = match.capturedEnd();
    }
    return result + QStringView(text).mid(done);
}

QJsonValue Cleaner::json(const QJsonValue& value) const
{
    if (value.isString()) return text(value.toString());
    if (value.isArray()) {
        QJsonArray result;
        for (const auto& item : value.toArray()) result << json(item);
        return result;
    }
    if (!value.isObject()) return value;
    static const QRegularExpression hidden(QStringLiteral("\\A(password|passwd|secret|cookie|authorization|token|answer|username)\\z"), unicode);
    QJsonObject result;
    const auto object = value.toObject();
    for (auto it = object.begin(); it != object.end(); ++it)
        result.insert(it.key(), hidden.match(it.key()).hasMatch() ? QJsonValue(removed) : json(it.value()));
    return result;
}

void Memory::failure(const QString& text)
{
    const auto line = text.simplified();
    if (line.isEmpty()) return;
    m_failures << QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")) + QStringLiteral("  ") + line.left(1000);
    if (m_failures.size() > 10) m_failures.removeFirst();
}

void Memory::vpnUser(const QString& name)
{
    if (name.trimmed().isEmpty() || m_users.contains(name)) return;
    m_users << name;
    if (m_users.size() > 32) m_users.removeFirst();
}

// ---- the summary ----

QString summary(const Facts& facts)
{
    const auto office = OfficeView::State::of(facts.status);
    const auto service = facts.status.value("service").toObject(), firewall = facts.status.value("firewall").toObject();
    QList<QPair<QString, QString>> rows{
        {t("Program", "Программа"), facts.program + t(", running for %1", ", работает %1").arg(length(facts.programUptime))},
        {t("Made", "Собран"), facts.made.toOffsetFromUtc(facts.made.offsetFromUtc()).toString(Qt::ISODate)},
        {t("System", "Система"), facts.system + t(", running for %1", ", работает %1").arg(length(facts.systemUptime))},
        {t("Account", "Учётная запись"), facts.administrator ? t("administrator", "администратор") : t("no administrator rights", "без прав администратора")}};
    if (!facts.server.isEmpty()) rows << qMakePair(t("Chosen server", "Выбранный сервер"), facts.server);
    if (!facts.serviceSilent.isEmpty()) {
        rows << qMakePair(t("Service", "Служба"), t("DOES NOT ANSWER: %1. The report was made without its state.",
            "НЕ ОТВЕЧАЕТ: %1. Отчёт собран без её состояния.").arg(facts.serviceSilent));
    } else {
        rows << qMakePair(t("Service", "Служба"), t("answers, version %1, running for %2", "отвечает, версия %1, работает %2")
            .arg(service.value("version").toString(), length(service.value("uptimeMs").toString().toLongLong() / 1000)));
        const bool armed = firewall.value("requested").toBool();
        const auto mode = office.available ? office.mode : armed ? QStringLiteral("always") : QStringLiteral("never");
        QStringList more{mode};
        if (office.available) {
            if (!office.method.isEmpty()) more << office.method;
            if (office.observe) more << QStringLiteral("observe");
            if (office.waiting) more << QStringLiteral("waiting");
            if (office.locked) more << QStringLiteral("locked");
        }
        rows << qMakePair(t("Block without VPN", "Блокировать без VPN"), OfficeView::modeName(mode) + QStringLiteral(" (%1)").arg(more.join(QStringLiteral(", "))));
        if (office.available) {
            const auto raw = facts.status.value("office").toObject();
            const auto place = raw.value("place").toString();
            QStringList about;
            for (const auto key : {"place", "why", "link", "openReason", "portal"})
                if (const auto value = raw.value(QLatin1String(key)).toString(); !value.isEmpty()) about << QLatin1String(key) + QLatin1Char('=') + value;
            rows << qMakePair(t("Place", "Место"), place.isEmpty() ? t("not looked for", "не определяется")
                : OfficeView::title(office.place) + QStringLiteral(" (%1)").arg(about.join(QStringLiteral(", "))));
            rows << qMakePair(t("Office file", "Файл офиса"), t("version %1, office last recognised: %2", "версия %1, офис узнан последний раз: %2")
                .arg(office.policyVersion).arg(office.lastOffice > 0 ? OfficeView::moment(office.lastOffice) : t("never", "ни разу"))
                + (office.policyError.isEmpty() ? QString() : t("; refused: %1", "; отклонён: %1").arg(office.policyError)));
        }
        rows << qMakePair(t("Block", "Блокировка"), blockText(firewall));
        rows << qMakePair(QStringLiteral("VPN"), vpnText(facts.status.value("vpn").toObject()));
        // Only where office.json names a server for it.
        if (const auto logs = facts.status.value("logs").toObject(); !logs.isEmpty())
            rows << qMakePair(t("Log for the company", "Журнал для компании"), logsText(logs));
        // An older service does not know it.
        if (const auto local = facts.status.value("local").toObject(); !local.isEmpty()) {
            const auto why = local.value("why").toString();
            rows << qMakePair(t("Devices at home", "Устройства дома"), t("networks allowed: %1", "разрешено сетей: %1").arg(local.value("networks").toInt())
                + (local.value("here").toBool() ? t(", this one too", ", эта тоже") : QString())
                + (why.isEmpty() ? QString() : QStringLiteral(" (why=%1)").arg(why)));
        }
    }
    qsizetype wide = 0;
    for (const auto& row : std::as_const(rows)) wide = qMax(wide, row.first.size());
    QStringList lines{t("OpenConnect: report for support", "OpenConnect: отчёт для поддержки"), QString()};
    for (const auto& row : std::as_const(rows)) lines << (row.first + QLatin1Char(':')).leftJustified(wide + 3) + row.second;

    lines << QString() << t("Last failures:", "Последние ошибки:");
    auto failures = facts.failures;
    if (const auto error = firewall.value("error").toString(); !error.isEmpty())
        failures << t("now, from the service", "сейчас, от службы") + QStringLiteral("  ") + error.simplified()
            + (firewall.value("errorCode").toString().isEmpty() ? QString() : QStringLiteral(" [%1]").arg(firewall.value("errorCode").toString()));
    if (failures.isEmpty()) failures << t("none since the program was started", "с запуска программы не было");
    for (const auto& failure : std::as_const(failures)) lines << QStringLiteral("  ") + failure;
    if (!facts.missing.isEmpty()) {
        lines << QString() << t("Not in this report:", "Нет в отчёте:");
        for (const auto& missing : facts.missing) lines << QStringLiteral("  ") + missing;
    }
    lines << QString() << t("Passwords, keys and certificates are never in a report. <user> and <computer> stand for names; "
                            "addresses of servers and networks are shown as they are.",
        "Паролей, ключей и сертификатов в отчёте не бывает. <user> и <computer> стоят вместо имён; адреса серверов и сетей показаны как есть.");
    return lines.join(QLatin1Char('\n')) + QLatin1Char('\n');
}

QString systemName()
{
    return QSysInfo::prettyProductName() + QStringLiteral(" (%1 %2), %3")
        .arg(QSysInfo::kernelType(), QSysInfo::kernelVersion(), QSysInfo::currentCpuArchitecture());
}

#ifdef Q_OS_WIN
qint64 systemUptime() { return qint64(GetTickCount64() / 1000); }

bool accountIsAdministrator()
{
    if (IsUserAnAdmin()) return true;
    // An administrator works with half of the rights until Windows has asked.
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION_TYPE type = TokenElevationTypeDefault;
    DWORD size = sizeof(type);
    const bool known = GetTokenInformation(token, TokenElevationType, &type, size, &size);
    CloseHandle(token);
    return known && type == TokenElevationTypeLimited;
}
#else
qint64 systemUptime()
{
    timeval booted{};
    size_t size = sizeof(booted);
    int name[] = {CTL_KERN, KERN_BOOTTIME};
    if (::sysctl(name, 2, &booted, &size, nullptr, 0) != 0 || !booted.tv_sec) return 0;
    return qMax<qint64>(0, QDateTime::currentSecsSinceEpoch() - booted.tv_sec);
}

bool accountIsAdministrator()
{
    const auto account = ::getpwuid(::getuid());
    const auto admin = ::getgrnam("admin");
    if (!account || !admin) return false;
    const int wanted = int(admin->gr_gid);
    int groups[256], count = 256;
    ::getgrouplist(account->pw_name, int(account->pw_gid), groups, &count);
    return std::find(groups, groups + qBound(0, count, 256), wanted) != groups + qBound(0, count, 256);
}
#endif

QString journal(const QJsonArray& entries)
{
    QString text;
    QJsonObject before;
    for (const auto& value : entries) {
        const auto entry = value.toObject();
        // Also the entries the window leaves out, and all that is known.
        auto said = OfficeView::journalText(entry, before);
        before = entry;
        auto rest = entry;
        rest.remove("t");
        const auto raw = QString::fromUtf8(QJsonDocument(rest).toJson(QJsonDocument::Compact));
        text += QDateTime::fromSecsSinceEpoch(qint64(entry.value("t").toDouble())).toString(Qt::ISODate) + QStringLiteral("  ")
            + (said.isEmpty() || said.startsWith(QLatin1Char('{')) ? QString() : said + QStringLiteral("  ")) + raw + QLatin1Char('\n');
    }
    return text;
}

// ---- files and programs of the system ----

bool fileEnd(const QString& path, qsizetype limit, QByteArray& data, QString& error)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) { error = file.errorString(); return false; }
    const bool cut = file.size() > limit;
    if (cut && !file.seek(file.size() - limit)) { error = file.errorString(); return false; }
    data = file.read(limit);
    if (cut) data.remove(0, data.indexOf('\n') + 1);
    return true;
}

QString decoded(const QByteArray& data)
{
    auto toUtf16 = QStringDecoder(QStringDecoder::Utf8);
    QString text = toUtf16(data);
#ifdef Q_OS_WIN
    // The installer writes the code page of the system, its tools that of the console.
    if (toUtf16.hasError()) text = QString::fromLocal8Bit(data);
#endif
    return text.remove(QLatin1Char('\r'));
}

QString installLines(QIODevice& log, qsizetype limit)
{
    // Grows for years: a part of it at the end is enough.
    constexpr qint64 most = 64 * 1024 * 1024;
    if (log.size() > most) { log.seek(log.size() - most); log.readLine(); }
    // The time, the name the Mac had then, the process.
    static const QRegularExpression process(QStringLiteral("^\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\S*\\s+(\\S+)(?:\\s+([^\\[\\s]+\\[\\d+\\]):)?"));
    QByteArray result;
    QString script; // the process that runs a script of ours now, "package_script_service[123]"
    while (!log.atEnd()) {
        auto line = log.readLine(64 * 1024);
        if (line.isEmpty()) break;
        const bool ours = line.toLower().contains("openconnect");
        const bool begins = line.contains("Executing script \"");
        const bool said = !script.isEmpty() && (line.contains(": ./preinstall: ") || line.contains(": ./postinstall: "));
        if (!ours && !begins && !said) continue;
        // Byte for letter: a place in this text is the same place in the line.
        const auto match = process.match(QString::fromLatin1(line.left(512)));
        if (begins) {
            if (ours) script = match.captured(2);
            else if (match.captured(2) == script) script.clear();
        }
        if (!ours && !(said && match.captured(2) == script)) continue;
        // An earlier name of the Mac is known to nobody any more, and may still
        // be that of its person: whatever stands there goes.
        if (match.hasMatch()) line.replace(match.capturedStart(1), match.capturedLength(1), computer.toLatin1());
        result += line;
        if (!line.endsWith('\n')) result += '\n';
        if (result.size() > 2 * limit) result = result.last(limit);
    }
    if (result.size() > limit) {
        result = result.last(limit);
        result.remove(0, result.indexOf('\n') + 1);
    }
    return QString::fromUtf8(result);
}

QList<Command> networkCommands()
{
#ifdef Q_OS_WIN
    wchar_t folder[MAX_PATH]{};
    if (!GetSystemDirectoryW(folder, MAX_PATH)) return {};
    const auto system = QString::fromWCharArray(folder) + QLatin1Char('\\');
    return {{"ipconfig /all", system + "ipconfig.exe", {"/all"}},
        {"route print", system + "route.exe", {"print"}},
        {"netsh interface ipv4 show interfaces", system + "netsh.exe", {"interface", "ipv4", "show", "interfaces"}},
        {"netsh interface ipv6 show interfaces", system + "netsh.exe", {"interface", "ipv6", "show", "interfaces"}}};
#else
    return {{"scutil --nwi", "/usr/sbin/scutil", {"--nwi"}},
        {"networksetup -listnetworkserviceorder", "/usr/sbin/networksetup", {"-listnetworkserviceorder"}},
        {"ifconfig -a", "/sbin/ifconfig", {"-a"}},
        {"netstat -rn", "/usr/sbin/netstat", {"-rn"}},
        {"scutil --dns", "/usr/sbin/scutil", {"--dns"}}};
#endif
}

QString run(const QList<Command>& commands, int timeoutMs, const std::shared_ptr<std::atomic<bool>>& cancelled)
{
    constexpr qsizetype most = 256 * 1024; // of one program
    QElapsedTimer clock;
    clock.start();
    std::vector<std::unique_ptr<QProcess>> processes;
    for (const auto& command : commands) {
        processes.push_back(std::make_unique<QProcess>());
        auto& process = *processes.back();
        process.setProcessChannelMode(QProcess::MergedChannels);
        process.setStandardInputFile(QProcess::nullDevice());
#ifndef Q_OS_WIN
        auto environment = QProcessEnvironment::systemEnvironment();
        environment.insert("LC_ALL", "C");
        process.setProcessEnvironment(environment);
#endif
        process.start(command.program, command.arguments, QIODevice::ReadOnly);
    }
    QString text;
    for (qsizetype index = 0; index < commands.size(); ++index) {
        auto& process = *processes.at(size_t(index));
        const auto stopped = [&] { return clock.elapsed() >= timeoutMs || (cancelled && cancelled->load()); };
        // Once in any case: only this tells whether it was started at all.
        while (process.state() != QProcess::NotRunning && !process.waitForFinished(100) && !stopped()) { }
        QString note;
        if (process.error() == QProcess::FailedToStart) note = t("(could not be started: %1)", "(не запустилась: %1)").arg(process.errorString());
        else if (process.state() != QProcess::NotRunning) {
            note = t("(did not end in time)", "(не успела закончить)");
            process.kill();
            process.waitForFinished(1000);
        } else if (process.exitStatus() != QProcess::NormalExit || process.exitCode()) note = QStringLiteral("(exit %1)").arg(process.exitCode());
        auto output = process.readAllStandardOutput();
        if (output.size() > most) output = output.first(most) + "\n(...)\n";
#ifdef Q_OS_WIN
        // The code page of the console, 866 on a Russian Windows.
        QString shown(int(output.size()), Qt::Uninitialized);
        shown.resize(output.isEmpty() ? 0 : MultiByteToWideChar(CP_OEMCP, 0, output.constData(), int(output.size()),
            reinterpret_cast<wchar_t*>(shown.data()), int(shown.size())));
        shown.remove(QLatin1Char('\r'));
#else
        auto shown = QString::fromUtf8(output);
#endif
        text += QStringLiteral("=== %1 ===\n").arg(commands.at(index).title) + shown;
        if (!text.endsWith(QLatin1Char('\n'))) text += QLatin1Char('\n');
        if (!note.isEmpty()) text += note + QLatin1Char('\n');
        text += QLatin1Char('\n');
    }
    return text;
}

// ---- the file ----

QString fileName(const QDateTime& made)
{
    return QStringLiteral("OpenConnect-report-%1.zip").arg(made.toString(QStringLiteral("yyyy-MM-dd_HH-mm-ss")));
}

QByteArray archive(const QList<Part>& parts, const QDateTime& made, QString& error)
{
    QByteArray data;
    QBuffer out(&data);
    out.open(QIODevice::WriteOnly);
    ZipWriter zip(&out, made);
    for (const auto& part : parts)
        if (!zip.add(part.name, part.data)) break;
    if (!zip.finish()) { error = zip.error(); return {}; }
    return data;
}

} // namespace SupportReport
