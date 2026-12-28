// SPDX-License-Identifier: GPL-2.0-or-later
#include "OfficeNetwork.h"

#include "../Lang.h"
#include "OfficeView.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QRegularExpression>
#include <algorithm>

using Lang::t;
using Office::Answer;

namespace OfficeNetwork {
namespace {

std::optional<Backend>& chosenBackend()
{
    static std::optional<Backend> chosen;
    return chosen;
}

#if defined(OCGUI_SYSTEM_SERVERS)
// The tests: whatever is installed on that computer stays out of them.
Backend systemBackend()
{
    const auto none = [] { return std::optional<QByteArray>(); };
    return {none, none, [](const Office::Policy&, const std::atomic<bool>*) { return QList<OfficeTool::Asked>(); },
        [](const QStringList&, quintptr, const std::atomic<bool>*) { return AdministratorCommand::Result(); }};
}
#else
Backend systemBackend()
{
    const auto file = Office::Policy::systemFile();
    return {[file] { return readFile(file); }, [file] { return readFile(OfficeTool::broughtFile(file)); }, &OfficeTool::ask,
        [](const QStringList& arguments, quintptr window, const std::atomic<bool>* cancelled) {
            return AdministratorCommand::run(arguments, t("OpenConnect wants to change the settings of the office network.",
                "OpenConnect хочет изменить настройки офисной сети."), window, cancelled);
        }};
}
#endif

// Nothing of this computer is shown, asked or changed.
Backend previewBackend()
{
    const auto file = [](int version, const char* records) {
        return QByteArray("{\"schema\":1,\"version\":" + QByteArray::number(version) + ",\"dns\":[\"10.20.0.2\",\"10.30.0.2\"],\"records\":["
            + records + "],\"networks\":[\"10.20.0.0/16\",\"10.30.0.0/16\"],\"mode\":\"outside\",\"method\":\"exception\"}");
    };
    return {[file] { return file(3, "\"office-check.example.com TXT the first floor\",\"intranet.example.com A 10.20.0.80\""); },
        [file] { return file(2, "\"intranet.example.com A 10.20.0.80\""); },
        [](const Office::Policy& policy, const std::atomic<bool>*) {
            Office::Link link;
            link.name = QStringLiteral("en0");
            link.addresses = QStringList{QStringLiteral("10.20.1.30/23")};
            OfficeTool::Asked asked{link, {}};
            for (const auto& server : policy.servers) {
                const bool office = asked.answers.isEmpty();
                asked.answers << Office::CheckResult{office ? Answer::Office : Answer::Silent, server, office ? 12 : 1000, {}, office};
            }
            return QList<OfficeTool::Asked>{asked};
        },
        [](const QStringList&, quintptr, const std::atomic<bool>*) { return AdministratorCommand::Result{}; }};
}

QString listed(const QStringList& entries)
{
    constexpr int shown = 3;
    auto text = QStringList(entries.mid(0, shown)).join(QStringLiteral(", "));
    if (entries.size() > shown) text += t(" and %1 more", " и ещё %1").arg(entries.size() - shown);
    return text;
}

QString serverName(const Office::CheckServer& server)
{
    if (server.dns) return server.address;
    return (server.address.contains(QLatin1Char(':')) ? QStringLiteral("[%1]:%2") : QStringLiteral("%1:%2")).arg(server.address).arg(server.port);
}

// The details of OfficeCheck.cpp about a record, which an administrator has to
// look for; any other stays as the log has it.
QString detailInWords(const QString& detail)
{
    if (!Lang::russian()) return detail;
    auto said = detail.split(QStringLiteral("; "));
    static const QRegularExpression address(QStringLiteral("^(\\S+) is (.+)$")), number(QStringLiteral(": error (\\d+) of the name server$"));
    for (auto& part : said) {
        part.replace(QLatin1String(": no such name"), QStringLiteral(": такого имени нет"));
        part.replace(QLatin1String(": no such record"), QStringLiteral(": такой записи нет"));
        part.replace(QLatin1String(": the name server refuses to answer"), QStringLiteral(": сервер отказался отвечать"));
        part.replace(QLatin1String(" has another text"), QStringLiteral(": текст другой"));
        part.replace(number, QStringLiteral(": ошибка сервера \\1"));
        part.replace(address, QStringLiteral("\\1: адрес другой, \\2"));
    }
    return said.join(QStringLiteral("; "));
}

// The mode the file itself sets, in half a sentence for each thing; nothing
// where it sets none. With "observe" the mode "outside" is the trial before
// it, and whoever reads that the file sets the mode believes the computer is closed.
QStringList modeOfFile(const Office::Policy& policy)
{
    const bool trial = policy.observe.value_or(false);
    if (trial && policy.mode == QStringLiteral("outside"))
        return {t("This file only starts the trial record: by itself it closes nothing", "Файл включает только пробную запись: сам он ничего не закрывает")};
    QStringList lines;
    if (policy.mode) lines << t("The mode “%1” comes from this file", "Режим «%1» задан этим файлом").arg(OfficeView::modeName(*policy.mode));
    if (trial) lines << t("The trial record comes from this file", "Пробная запись включена этим файлом");
    return lines;
}

// What the file takes away from the person at the computer.
QStringList switchedOff(bool portalCheck, bool localNetwork)
{
    QStringList lines;
    if (!portalCheck) lines << t("The program does not look for the sign-in page of a Wi-Fi network", "Страницу входа в Wi-Fi программа не ищет");
    if (!localNetwork) lines << t("Printers and other devices at home cannot be allowed", "Принтеры и другие устройства дома разрешить нельзя");
    return lines;
}

// Where the log of the service goes: a person has to be able to read that.
QString logsInWords(const QString& server, int everyHours, bool user)
{
    return t("The log of the service is sent to %1 through the VPN, every %2 h", "Журнал службы отправляется на %1 через VPN, раз в %2 ч").arg(server).arg(everyHours)
        + (user ? t(", with the VPN login", ", вместе с логином VPN") : t(", without the VPN login", ", без логина VPN"));
}

QString answerInWords(const Office::CheckResult& result)
{
    switch (result.answer) {
    case Answer::Office: return t("this is the office, %1 ms", "это офис, %1 мс").arg(result.elapsedMs);
    case Answer::OtherKey: return t("another key", "ответил чужой ключ");
    case Answer::OtherPath: return t("the answer came by another way", "ответ пришёл другим путём");
    case Answer::Silent: break;
    }
    if (!result.reached) return t("no answer", "нет ответа");
    const auto detail = detailInWords(result.detail);
    return t("answered, but not as expected", "ответил, но не то, что ждали") + (detail.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(detail));
}

} // namespace

Backend backend()
{
    if (chosenBackend()) return *chosenBackend();
    return QCoreApplication::instance()->property("previewMode").toBool() ? previewBackend() : systemBackend();
}

void setBackendForTests(const std::optional<Backend>& backend) { chosenBackend() = backend; }

std::optional<QByteArray> readFile(const QString& path)
{
    constexpr qint64 largest = 64 * 1024; // the service reads no more
    const QFileInfo info(path);
    if (!info.exists() && !info.isSymLink()) return {};
    QFile file(path);
    if (!info.isFile() || !file.open(QIODevice::ReadOnly)) return QByteArray();
    auto contents = file.read(largest + 1);
    if (contents.size() > largest) return QByteArray();
    if (contents.startsWith("\xEF\xBB\xBF")) contents.remove(0, 3);
    return contents;
}

QStringList summary(const std::optional<QByteArray>& installed, const std::optional<QByteArray>& brought)
{
    if (!installed)
        // What can be chosen then: the file made here turns no mode on.
        return {t("Not set up: the program does not know the office network. Once it is set up, the mode “%1” can be chosen: the internet is open in the office and closed without VPN everywhere else.",
            "Не настроена: программа не знает, какая сеть офисная. После настройки можно выбрать режим «%1»: в офисе интернет открыт, а в других местах закрыт без VPN.")
                .arg(OfficeView::modeName(QStringLiteral("outside")))};
    Office::Policy policy; QString error;
    if (!Office::Policy::parse(*installed, policy, error)) return {OfficeView::policyProblem(error) + QLatin1Char('.')};
    const auto draft = Office::Draft::of(*installed);
    QStringList lines, records;
    for (const auto& record : draft.records) records << record.text();
    if (!draft.names.isEmpty()) lines << t("Name servers: %1", "DNS-серверы: %1").arg(listed(draft.names));
    if (!records.isEmpty()) lines << t("Records: %1", "Записи: %1").arg(listed(records));
    if (const auto servers = std::count_if(policy.servers.begin(), policy.servers.end(), [](const auto& server) { return !server.dns; }); servers > 0)
        lines << t("Check servers with a key: %1", "Серверы проверки с ключом: %1").arg(servers);
    if (!policy.networks.isEmpty()) lines << t("Company networks: %1", "Сети компании: %1").arg(listed(policy.networks));
    if (!policy.mode) lines << t("The mode is chosen by the person at the computer", "Режим выбирает человек за компьютером");
    lines << modeOfFile(policy);
    lines << switchedOff(policy.portalCheck, policy.localNetwork);
    if (policy.logs.wanted()) lines << logsInWords(policy.logs.shown(), policy.logs.everyHours, policy.logs.user);
    if (brought && !Office::Draft::of(*brought).sameAs(draft))
        lines << t("Changed on this computer: the installer brought another file", "Изменено на этом компьютере: установщик принёс другой файл");
    return lines;
}

QStringList restInWords(const Office::Draft& draft)
{
    const auto& rest = draft.rest();
    QStringList lines;
    if (const auto servers = rest.value(QLatin1String("servers")).toArray().size(); servers > 0)
        lines << t("Check servers with a key: %1.", "Серверы проверки с ключом: %1.").arg(servers);
    // Taken apart by the rules of the service: what it would not do is not promised here.
    Office::Policy policy; QString error;
    const bool valid = Office::Policy::parse(draft.file(1), policy, error);
    if (valid) for (const auto& line : modeOfFile(policy)) lines << line + QLatin1Char('.');
    for (const auto& line : switchedOff(rest.value(QLatin1String("portalCheck")).toBool(true), rest.value(QLatin1String("localNetwork")).toBool(true)))
        lines << line + QLatin1Char('.');
    if (valid && policy.logs.wanted())
        lines << logsInWords(policy.logs.shown(), policy.logs.everyHours, policy.logs.user) + QLatin1Char('.');
    return lines;
}

QString answersInWords(const Office::Policy& policy, const QList<OfficeTool::Asked>& answers)
{
    QStringList lines, offices;
    bool asked = false, reached = false;
    for (const auto& [link, results] : answers) {
        if (results.isEmpty()) continue; // a VPN, or a connection without a router
        asked = true;
        const auto name = OfficeView::connectionName(link.name);
        lines << QStringLiteral("%1, %2").arg(name, link.addresses.value(0).section(QLatin1Char('/'), 0, 0));
        for (qsizetype index = 0; index < results.size() && index < policy.servers.size(); ++index) {
            const auto& result = results.at(index);
            lines << QStringLiteral("    %1 — %2").arg(serverName(policy.servers.at(index)), answerInWords(result));
            reached |= result.reached;
            if (result.answer == Answer::Office && !offices.contains(name)) offices << name;
        }
    }
    if (!asked) return t("There is no network connection: nobody can be asked.", "Нет подключения к сети: спросить некого.");
    // First what matters: the answers may be more than their place shows.
    QStringList said{offices.isEmpty() ? t("This is not the office network.", "Это не офисная сеть.")
                                       : t("This is the office network: %1.", "Это офисная сеть: %1.").arg(offices.join(QStringLiteral(", ")))};
    if (!reached) said << t("While the internet is closed, only the service of the program reaches these servers.",
        "Пока интернет закрыт, до этих серверов доходит только служба программы.");
    return (said + lines).join(QLatin1Char('\n'));
}

std::optional<Office::Wishes> wishesOf(const QByteArray& file, const Office::ModeNow& now)
{
    Office::Policy policy; QString ignored;
    if (!Office::Policy::parse(file, policy, ignored)) return {};
    return Office::wishes(policy, now);
}

QStringList modeInWords(const Office::Wishes& after, const Office::ModeNow& now)
{
    using OfficeView::modeName;
    const auto outside = QStringLiteral("outside");
    QStringList said;
    if (after.mode.isEmpty())
        // The older switch decides afterwards, and the window does not know how it stands.
        said << (now.mode == outside ? t("The mode “%1” goes off.", "Режим «%1» выключится.").arg(modeName(outside))
            : after.opens ? t("The mode “%1” goes off, if it is chosen.", "Режим «%1» выключится, если он выбран.").arg(modeName(outside))
            : t("The mode does not change.", "Режим не изменится."));
    else if (after.mode == now.mode) said << t("The mode stays “%1”.", "Режим останется «%1».").arg(modeName(after.mode));
    else if (now.mode.isEmpty()) said << t("The mode becomes “%1”.", "Режим станет «%1».").arg(modeName(after.mode));
    else said << t("The mode becomes “%1” instead of “%2”", "Режим станет «%1» вместо «%2»").arg(modeName(after.mode), modeName(now.mode))
            + (after.opens ? t(", and the internet without VPN is open in every network.", ", и интернет без VPN будет открыт в любой сети.") : QStringLiteral("."));
    // Under "always" everything is closed whatever the trial writes down.
    if (after.trial) said << (after.mode == QLatin1String("never")
        ? t("The trial record will be on: it closes nothing.", "Пробная запись будет включена: она ничего не закрывает.")
        : t("The trial record will be on.", "Пробная запись будет включена."));
    if (after.locked) said << t("The settings are locked: they cannot be changed here afterwards.", "Запрет на изменения: поменять настройки здесь будет нельзя.");
    return said;
}

QStringList savingInWords(const QByteArray& file, const Office::ModeNow& now)
{
    Office::Policy policy; QString ignored;
    if (!Office::Policy::parse(file, policy, ignored)) return {};
    if (!policy.mode && !policy.observe.value_or(false) && !policy.locked) return {};
    // The first of them begins with the mode, in both languages.
    auto said = modeInWords(Office::wishes(policy, now), now).join(QLatin1Char(' '));
    said[0] = said.at(0).toLower();
    return {t("After saving ", "После сохранения ") + said};
}

QString broughtInWords(const QByteArray& brought, const Office::ModeNow& now)
{
    Office::Policy policy; QString ignored;
    if (!Office::Policy::parse(brought, policy, ignored)) return {};
    auto said = t("The installer's file, version %1.", "Файл из установщика, версия %1.").arg(policy.version)
        + QLatin1Char(' ') + modeInWords(Office::wishes(policy, now), now).join(QLatin1Char(' '));
    // That this file has the log of the service sent somewhere is read before
    // the rights are asked for, not on the page afterwards.
    if (policy.logs.wanted()) said += QLatin1Char(' ') + logsInWords(policy.logs.shown(), policy.logs.everyHours, policy.logs.user) + QLatin1Char('.');
    return said;
}

QString newsInWords(const QByteArray& file, const Office::ModeNow& now, bool putBack)
{
    QStringList said{putBack ? t("The installer's file is back. The service reads it within a minute.", "Файл из установщика возвращён. Служба прочтёт его в течение минуты.")
                             : t("Saved. The service reads the file within a minute.", "Сохранено. Служба прочтёт файл в течение минуты.")};
    const auto after = wishesOf(file, now);
    if (!after) return said.first();
    if (putBack || after->mode != now.mode || after->trial != now.trial || after->locked) said << modeInWords(*after, now);
    // The file made here turns no mode on: nothing closes until somebody
    // chooses it, and the page has just said that the office is set up.
    if (!putBack && !after->locked && after->mode != QLatin1String("outside") && after->mode != QLatin1String("always"))
        said << t("To have the internet closed outside the office, choose the mode “%1” in the main window.",
            "Чтобы интернет закрывался вне офиса, выберите в главном окне режим «%1».").arg(OfficeView::modeName(QStringLiteral("outside")));
    return said.join(QLatin1Char(' '));
}

} // namespace OfficeNetwork
