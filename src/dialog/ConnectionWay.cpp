// SPDX-License-Identifier: GPL-2.0-or-later
#include "ConnectionWay.h"

#include "Lang.h"
#include "common.h"

#include <QRegularExpression>

using Lang::t;

namespace ConnectionWay {

namespace {

// The reason is the end of "IKEv2 was not used: …", the problem a message of
// its own with what can be done about it.
struct Text { const char* code; const char* reasonEn; const char* reasonRu; const char* problemEn; const char* problemRu; };
const Text texts[] = {
    {"silent", "the server did not answer on UDP ports 500 and 4500", "сервер не ответил по UDP-портам 500 и 4500",
        "The VPN server does not answer over IKEv2. This network may close UDP ports 500 and 4500, or the server has no IKEv2. "
        "With the connection type “Automatic” OpenConnect takes over in such a case.",
        "VPN-сервер не отвечает по IKEv2. Возможно, эта сеть закрывает UDP-порты 500 и 4500 или на сервере нет IKEv2. "
        "При типе подключения «Автоматически» в таком случае подключит OpenConnect."},
    {"timeout", "the connection took too long", "подключение заняло слишком много времени",
        "The IKEv2 connection took too long. Try again or choose the connection type “Automatic”.",
        "Подключение по IKEv2 заняло слишком много времени. Повторите или выберите тип подключения «Автоматически»."},
    {"no-common-encryption", "the server offers no suitable encryption", "у сервера нет подходящего шифрования",
        "The server and the application have no IKEv2 encryption in common: the server probably offers only outdated algorithms. "
        "Tell the administrator.",
        "У сервера и приложения нет общего шифрования для IKEv2: вероятно, сервер предлагает только устаревшие алгоритмы. "
        "Сообщите администратору."},
    {"gateway-not-trusted", "the certificate of the server was not issued by a trusted authority",
        "сертификат сервера выдан не доверенным центром",
        "The connection was refused: the IKEv2 certificate of the server was not issued by a trusted authority. The password was not sent.",
        "Подключение отклонено: сертификат сервера для IKEv2 выдан не доверенным центром. Пароль не отправлялся."},
    {"gateway-other-name", "the certificate of the server is for another name", "сертификат сервера выдан на другое имя",
        "The connection was refused: the IKEv2 certificate of the server was issued for another name. The password was not sent. "
        "If the administrator gave you that name, enter it in the server settings, page “Encryption”.",
        "Подключение отклонено: сертификат сервера для IKEv2 выдан на другое имя. Пароль не отправлялся. "
        "Если это имя вам дал администратор, впишите его в настройках сервера на странице «Шифрование»."},
    {"gateway-refused", "the server refused it before the login", "сервер отказал ещё до входа",
        "The server refused the IKEv2 connection before the login. Tell the administrator.",
        "Сервер отказал в подключении по IKEv2 ещё до входа. Сообщите администратору."},
    {"no-networks", "the server gave no networks for it", "сервер не выдал для него ни одной сети",
        "The login was accepted, but the server gave no networks for the IKEv2 connection. Tell the administrator.",
        "Вход выполнен, но сервер не выдал для IKEv2 ни одной сети. Сообщите администратору."},
    {"no-address", "the server gave no usable address", "сервер не выдал подходящего адреса",
        "The login was accepted, but the server gave no usable address for the IKEv2 connection. Tell the administrator.",
        "Вход выполнен, но сервер не выдал для IKEv2 подходящего адреса. Сообщите администратору."},
    {"bad-networks", "the server sent a network parameter that is not allowed", "сервер прислал недопустимый сетевой параметр",
        "The VPN server sent a network parameter that is not allowed; the IKEv2 connection was refused.",
        "VPN-сервер прислал недопустимый сетевой параметр; подключение по IKEv2 отклонено."},
    {"network-settings", "the tunnel could not be set up on this computer", "на этом компьютере не удалось настроить туннель",
        "The IKEv2 tunnel could not be set up on this computer. Details are in “Help → Diagnostics”.",
        "Не удалось настроить туннель IKEv2 на этом компьютере. Подробности — в «Справка → Диагностика»."},
    {"no-data", "the server let us in, but no data came through the tunnel",
        "сервер впустил, но данные через туннель не пришли",
        "The VPN server lets you in over IKEv2, but no data comes through the tunnel: this network or the server drops it. Choose the connection type “Automatic” or OpenConnect.",
        "VPN-сервер впускает по IKEv2, но данные через туннель не приходят: их не пропускает эта сеть или сервер. Выберите тип подключения «Автоматически» или OpenConnect."},
    {"no-data-before", "no data of it came through in this network the last time", "в прошлый раз в этой сети его данные не прошли",
        "No data came through over IKEv2 in this network the last time.", "В прошлый раз данные по IKEv2 в этой сети не прошли."},
    {"lost", "the connection broke off and did not come back", "связь по нему оборвалась и не восстановилась",
        "The IKEv2 connection broke off and did not come back.", "Связь по IKEv2 оборвалась и не восстановилась."},
    {"not-connected", "the server ended the attempt without saying why", "сервер прервал подключение без объяснения",
        "The VPN server ended the IKEv2 connection without saying why. Details are in “Help → Diagnostics”.",
        "VPN-сервер прервал подключение по IKEv2 без объяснения. Подробности — в «Справка → Диагностика»."},
    {"closed-by-gateway", "the server closed the connection", "сервер закрыл соединение",
        "The VPN server closed the IKEv2 connection.", "VPN-сервер закрыл соединение IKEv2."},
    {"no-ipv4", "the server has no IPv4 address", "у сервера нет адреса IPv4",
        "IKEv2 works over IPv4 only, and the server has no IPv4 address.",
        "IKEv2 работает только по IPv4, а у сервера нет такого адреса."},
    {"firewall", "the block could not let it through", "блокировка не смогла его пропустить",
        "The block could not let the IKEv2 connection through, so it was not started. Details are in “Help → Diagnostics”.",
        "Блокировка не смогла пропустить подключение по IKEv2, поэтому оно не начато. Подробности — в «Справка → Диагностика»."},
    {"not-installed", "this installation has no IKEv2", "в этой установке нет IKEv2",
        "This installation has no IKEv2. Install the application again or choose another connection type.",
        "В этой установке нет IKEv2. Переустановите приложение или выберите другой тип подключения."},
};

const Text* find(const QString& code)
{
    for (const auto& text : texts)
        if (code == QLatin1String(text.code)) return &text;
    return nullptr;
}

// "name: <subject> / <issuer>" of the service.
QString certificate(const QString& detail)
{
    const auto names = detail.section(QStringLiteral(": "), 1);
    const auto subject = names.section(QStringLiteral(" / "), 0, 0).trimmed(), issuer = names.section(QStringLiteral(" / "), 1).trimmed();
    return subject.isEmpty() || issuer.isEmpty() ? QString()
        : t("Certificate: %1. Issued by: %2.", "Сертификат: %1. Кем выдан: %2.").arg(subject, issuer);
}

} // namespace

State State::of(const QJsonObject& vpnStatus)
{
    const auto way = vpnStatus.value(QLatin1String("way")).toObject();
    return {way.value(QLatin1String("type")).toString(), way.value(QLatin1String("automatic")).toBool(),
        way.value(QLatin1String("instead")).toString(), way.value(QLatin1String("detail")).toString(),
        way.value(QLatin1String("trying")).toString()};
}

QStringList choices() { return {QStringLiteral("auto"), QStringLiteral("ikev2"), QStringLiteral("anyconnect")}; }
bool usesIkev2(const QString& protocol) { return protocol == QLatin1String("auto") || protocol == QLatin1String("ikev2"); }
bool usesOpenConnect(const QString& protocol) { return protocol != QLatin1String("ikev2"); }

QString name(const QString& protocol)
{
    if (protocol == QLatin1String("auto")) return t("Automatic", "Автоматически");
    if (protocol == QLatin1String("ikev2")) return QStringLiteral("IKEv2");
    if (protocol == QLatin1String("anyconnect")) return QStringLiteral("OpenConnect");
    QString known = protocol;
    oc_vpn_proto* protocols = nullptr;
    if (openconnect_get_supported_protocols(&protocols) >= 0) {
        for (auto entry = protocols; entry->name; ++entry)
            if (protocol == QString::fromUtf8(entry->name)) known = QString::fromUtf8(entry->pretty_name);
        openconnect_free_supported_protocols(protocols);
    }
    return known;
}

QString nameInside(const QString& protocol)
{
    return protocol == QLatin1String("auto") ? t("automatic", "автоматически") : name(protocol);
}

QString help(const QString& protocol)
{
    if (protocol == QLatin1String("auto"))
        return t("IKEv2 first; when it does not get through, OpenConnect takes over by itself.",
            "Сначала IKEv2; если он не проходит, само подключает OpenConnect.");
    if (protocol == QLatin1String("ikev2"))
        return t("IKEv2 (IPsec) only. It needs UDP ports 500 and 4500 to be open.", "Только IKEv2 (IPsec). Нужны открытые UDP-порты 500 и 4500.");
    if (protocol == QLatin1String("anyconnect"))
        return t("OpenConnect (Cisco AnyConnect) only. It works wherever ordinary web pages open.",
            "Только OpenConnect (Cisco AnyConnect). Работает везде, где открываются обычные сайты.");
    return t("For other equipment, through the OpenConnect library.", "Для другого оборудования, через библиотеку OpenConnect.");
}

QString line(const State& way)
{
    if (way.type.isEmpty()) return {};
    const auto taken = name(way.type == QLatin1String("ikev2") ? way.type : QStringLiteral("anyconnect"));
    return way.automatic ? t("%1, chosen automatically", "%1, выбран автоматически").arg(taken) : taken;
}

QString details(const State& way)
{
    if (way.instead.isEmpty()) return line(way);
    const auto why = line(way) + t(". IKEv2 was not used: %1.", ". IKEv2 не использован: %1.").arg(reason(way.instead));
    // Whose certificate it is: the first thing an administrator needs to know.
    const auto whose = way.instead.startsWith(QLatin1String("gateway-")) ? certificate(way.detail) : QString();
    return whose.isEmpty() ? why : why + QLatin1Char(' ') + whose;
}

QString reason(const QString& code)
{
    const auto text = find(code);
    return text ? t(text->reasonEn, text->reasonRu)
                : t("its part of the application failed (%1)", "сбой в модуле приложения (%1)").arg(code);
}

QString problem(const QString& code, const QString& detail)
{
    const auto text = find(code);
    const auto said = text ? t(text->problemEn, text->problemRu)
        : t("The IKEv2 connection failed (%1). Details are in “Help → Diagnostics”.",
            "Подключение по IKEv2 не удалось (%1). Подробности — в «Справка → Диагностика».").arg(code);
    const auto more = code.startsWith(QLatin1String("gateway-")) ? certificate(detail) : QString();
    return more.isEmpty() ? said : said + QLatin1Char('\n') + more;
}

QString cipher(const QString& proposal)
{
    static const QRegularExpression gcm(QStringLiteral("AES_GCM_16_(\\d{3})")), cbc(QStringLiteral("AES_CBC_(\\d{3})/HMAC_SHA(?:2_)?(\\d+)_"));
    if (const auto match = gcm.match(proposal); match.hasMatch()) return QStringLiteral("IPsec · AES-%1-GCM").arg(match.captured(1));
    if (const auto match = cbc.match(proposal); match.hasMatch())
        return QStringLiteral("IPsec · AES-%1-CBC · SHA-%2").arg(match.captured(1), match.captured(2));
    return proposal.contains(QLatin1String("CHACHA20_POLY1305")) ? QStringLiteral("IPsec · ChaCha20-Poly1305") : proposal;
}

} // namespace ConnectionWay
