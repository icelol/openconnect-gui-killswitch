/*
 * One table for every per-server OpenConnect setting the application offers.
 *
 * The same table drives four things, so they cannot drift apart:
 *   - the settings window (title, plain-language explanation, control, limits);
 *   - storage of the values in the profile;
 *   - the request the interface sends to the privileged network service;
 *   - the service's own validation of that request.
 *
 * The service runs as root/SYSTEM and treats the request as untrusted input:
 * a key that is not in this table, a wrong type, a number outside the limits or
 * text with characters outside the allowed set rejects the whole connection.
 * No option here names a file or a program, because the service must never
 * open a path or run a command chosen by an unprivileged process.
 */
#pragma once

#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <QVariant>

namespace VpnOptions {

enum class Kind { Bool, Int, Choice, Text };

struct Option {
    const char* key;     // name in the profile and in the service request
    const char* cli;     // the matching option of the openconnect command; null: a setting of IKEv2 alone
    const char* section; // "connection", "network", "identity", "security"
    Kind kind;
    int min;             // Int: smallest accepted value other than `off`
    int max;
    int off;             // Int: value that means "leave to OpenConnect/server"
    const char* choices; // Choice: space-separated values; the first is the default
    const char* pattern; // Text: characters allowed (a regular-expression class body)
    int maxLength;       // Text
    const char* unitEn;
    const char* unitRu;
    const char* titleEn;
    const char* titleRu;
    const char* helpEn;
    const char* helpRu;
    bool caution;        // weakens protection or is for experts: shown with a warning mark
};

inline const QList<Option>& all()
{
    static const QList<Option> options = {
        // ---- Connection -------------------------------------------------
        {"tcpKeepalive", "--tcp-keepalive", "connection", Kind::Int, 10, 3600, 0, nullptr, nullptr, 0,
            "s", "с",
            "Keep the connection alive (TCP keepalive)",
            "Поддерживать соединение (TCP keepalive)",
            "Sends a tiny empty packet when the connection has been idle this long, so firewalls and "
            "home routers do not drop a quiet VPN. 0 turns it off.",
            "Отправляет крошечный пустой пакет, когда соединение простаивает столько секунд, — чтобы "
            "файрволы и домашние роутеры не рвали «молчащий» VPN. 0 — выключено.",
            false},
        {"forceDpd", "--force-dpd", "connection", Kind::Int, 5, 600, 0, nullptr, nullptr, 0,
            "s", "с",
            "Check that the server is alive every",
            "Проверять, жив ли сервер, каждые",
            "How often to ask the server \"are you there?\". A shorter interval notices a broken link "
            "sooner but uses slightly more traffic. 0 uses the interval the server suggests.",
            "Как часто спрашивать сервер «ты на связи?». Чем меньше интервал, тем быстрее заметен обрыв, "
            "но чуть больше служебного трафика. 0 — интервал, который предлагает сам сервер.",
            false},
        {"noHttpKeepalive", "--no-http-keepalive", "connection", Kind::Bool, 0, 0, 0, nullptr, nullptr, 0,
            nullptr, nullptr,
            "Open a new connection for every sign-in step",
            "Новое соединение на каждый шаг входа",
            "Works around old servers that hang when several sign-in requests share one connection. "
            "Sign-in becomes a little slower. Leave off unless sign-in freezes.",
            "Обход для старых серверов, которые зависают, когда несколько запросов входа идут по одному "
            "соединению. Вход становится чуть медленнее. Включайте, только если вход зависает.",
            false},

        // ---- Network ----------------------------------------------------
        {"mtu", "--mtu", "network", Kind::Int, 576, 1500, 0, nullptr, nullptr, 0,
            "bytes", "байт",
            "Largest packet inside the tunnel (MTU)",
            "Наибольший пакет внутри туннеля (MTU)",
            "Lower it (for example to 1300) if sites open partly or large downloads stall over VPN. "
            "0 lets the server choose.",
            "Уменьшите (например, до 1300), если через VPN сайты открываются частично или большие "
            "загрузки замирают. 0 — выбирает сервер.",
            false},
        {"baseMtu", "--base-mtu", "network", Kind::Int, 576, 1500, 0, nullptr, nullptr, 0,
            "bytes", "байт",
            "Largest packet on your own network (base MTU)",
            "Наибольший пакет в вашей сети (базовый MTU)",
            "Tells OpenConnect the packet size your internet link can carry, when it cannot work it out "
            "itself — typical for mobile and PPPoE links. 0 detects it automatically.",
            "Сообщает OpenConnect, какой размер пакета пропускает ваш интернет-канал, если он не может "
            "определить это сам — бывает на мобильной связи и PPPoE. 0 — определять автоматически.",
            false},
        {"disableIpv6", "--disable-ipv6", "network", Kind::Bool, 0, 0, 0, nullptr, nullptr, 0,
            nullptr, nullptr,
            "Do not ask for IPv6 inside the tunnel",
            "Не запрашивать IPv6 внутри туннеля",
            "The VPN will carry IPv4 only. Turn on if IPv6 sites misbehave while connected.",
            "Через VPN пойдёт только IPv4. Включите, если при подключении сбоят сайты, работающие по IPv6.",
            false},
        {"compression", "--compression", "network", Kind::Choice, 0, 0, 0, "stateless none all", nullptr, 0,
            nullptr, nullptr,
            "Traffic compression",
            "Сжатие трафика",
            "\"stateless\" is the safe default. \"none\" turns compression off. \"all\" also allows the old "
            "stateful method, which is weaker against traffic analysis — use it only if the server needs it.",
            "«stateless» — безопасный вариант по умолчанию. «none» — без сжатия. «all» разрешает ещё и "
            "старый способ с состоянием: он слабее против анализа трафика, включайте только если этого "
            "требует сервер.",
            false},
        {"passTos", "--passtos", "network", Kind::Bool, 0, 0, 0, nullptr, nullptr, 0,
            nullptr, nullptr,
            "Keep traffic priority marks (ToS/DSCP)",
            "Сохранять метки приоритета трафика (ToS/DSCP)",
            "Copies the priority mark of each packet to the outside of the tunnel, so routers can still "
            "put calls ahead of downloads. It also lets an observer tell call traffic from other traffic.",
            "Копирует метку приоритета каждого пакета наружу туннеля, чтобы роутеры по-прежнему пропускали "
            "звонки вперёд загрузок. Заодно наблюдатель сможет отличить звонки от остального трафика.",
            false},
        {"queueLen", "--queue-len", "network", Kind::Int, 1, 1024, 0, nullptr, nullptr, 0,
            "packets", "пакетов",
            "Packet queue length",
            "Длина очереди пакетов",
            "How many packets may wait to be sent. A longer queue helps fast links, a shorter one lowers "
            "delay for calls. 0 keeps OpenConnect's default.",
            "Сколько пакетов может ждать отправки. Длинная очередь помогает на быстрых каналах, короткая "
            "уменьшает задержку в звонках. 0 — значение OpenConnect по умолчанию.",
            false},
        {"dtlsLocalPort", "--dtls-local-port", "network", Kind::Int, 1024, 65535, 0, nullptr, nullptr, 0,
            nullptr, nullptr,
            "Local UDP port for the fast channel",
            "Локальный UDP-порт для быстрого канала",
            "Fixes the outgoing UDP port, for networks whose firewall only lets a known port out. "
            "0 lets the system pick a free port.",
            "Закрепляет исходящий UDP-порт — для сетей, где файрвол выпускает наружу только известный "
            "порт. 0 — система сама выберет свободный.",
            false},

        // ---- What this computer tells the server ------------------------
        {"reportedOs", "--os", "identity", Kind::Choice, 0, 0, 0, "auto linux linux-64 win mac-intel android apple-ios",
            nullptr, 0, nullptr, nullptr,
            "Operating system reported to the server",
            "Операционная система, которую видит сервер",
            "Some servers offer different settings or refuse sign-in depending on the system. \"auto\" "
            "reports the real one.",
            "Некоторые серверы выдают разные настройки или отказывают во входе в зависимости от системы. "
            "«auto» — сообщать настоящую.",
            false},
        {"useragent", "--useragent", "identity", Kind::Text, 0, 0, 0, nullptr, "A-Za-z0-9 ._/()+,;:-", 128,
            nullptr, nullptr,
            "Client name reported to the server (User-Agent)",
            "Название клиента для сервера (User-Agent)",
            "Fill in only if the server accepts specific clients, for example \"AnyConnect Windows 4.10\". "
            "Empty uses the default name.",
            "Заполняйте, только если сервер пускает определённые клиенты, например «AnyConnect Windows "
            "4.10». Пусто — имя по умолчанию.",
            false},
        {"versionString", "--version-string", "identity", Kind::Text, 0, 0, 0, nullptr, "A-Za-z0-9 ._-", 64,
            nullptr, nullptr,
            "Client version reported to the server",
            "Версия клиента для сервера",
            "For servers that refuse \"outdated\" clients. Empty uses the real OpenConnect version.",
            "Для серверов, которые отказывают «устаревшим» клиентам. Пусто — настоящая версия OpenConnect.",
            false},
        {"localHostname", "--local-hostname", "identity", Kind::Text, 0, 0, 0, nullptr, "A-Za-z0-9.-", 63,
            nullptr, nullptr,
            "Computer name reported to the server",
            "Имя компьютера для сервера",
            "The server may log it or check it against a list of allowed computers. Empty reports this "
            "computer's own name.",
            "Сервер может записывать его в журнал или сверять со списком разрешённых компьютеров. "
            "Пусто — имя этого компьютера.",
            false},
        {"sni", "--sni", "identity", Kind::Text, 0, 0, 0, nullptr, "A-Za-z0-9.-", 253,
            nullptr, nullptr,
            "Server name sent when the secure connection starts (SNI)",
            "Имя сервера в начале защищённого соединения (SNI)",
            "Only for unusual setups where the server expects a name other than the one in its address. "
            "The certificate is still checked against the address. Empty sends the address itself.",
            "Только для нестандартных схем, где сервер ждёт имя, отличное от адреса. Сертификат всё равно "
            "проверяется по адресу. Пусто — отправлять сам адрес.",
            true},

        // ---- Encryption -------------------------------------------------
        {"pfs", "--pfs", "security", Kind::Bool, 0, 0, 0, nullptr, nullptr, 0,
            nullptr, nullptr,
            "Require forward secrecy",
            "Требовать прямую секретность (PFS)",
            "Only accepts encryption where a stolen server key cannot decrypt recordings of past sessions. "
            "Very old servers may refuse to connect.",
            "Разрешает только шифрование, при котором украденный ключ сервера не поможет расшифровать "
            "записи прошлых сеансов. Очень старые серверы могут не подключиться.",
            false},
        {"allowInsecureCrypto", "--allow-insecure-crypto", "security", Kind::Bool, 0, 0, 0, nullptr, nullptr, 0,
            nullptr, nullptr,
            "Allow outdated encryption (3DES, RC4, SHA-1)",
            "Разрешить устаревшее шифрование (3DES, RC4, SHA-1)",
            "For ancient servers that support nothing better. These algorithms are broken: an attacker on "
            "the network may be able to read the traffic. Use only as a last resort.",
            "Для древних серверов, которые не умеют ничего лучше. Эти алгоритмы взломаны: злоумышленник в "
            "сети может прочитать трафик. Только как крайняя мера.",
            true},
        {"gnutlsPriority", "--gnutls-priority", "security", Kind::Text, 0, 0, 0, nullptr, "A-Za-z0-9:+!%@._=-", 512,
            nullptr, nullptr,
            "Own list of allowed encryption (GnuTLS priority)",
            "Свой список разрешённого шифрования (GnuTLS priority)",
            "For experts. Replaces the built-in list entirely, so the switches \"TLS 1.2 only\", "
            "\"forward secrecy\" and \"outdated encryption\" stop having any effect. A wrong value prevents "
            "connecting or weakens protection.",
            "Для специалистов. Полностью заменяет встроенный список, поэтому переключатели «только TLS "
            "1.2», «прямая секретность» и «устаревшее шифрование» перестают действовать. Ошибка в строке "
            "не даст подключиться или ослабит защиту.",
            true},
        {"dtlsCiphers", "--dtls-ciphers", "security", Kind::Text, 0, 0, 0, nullptr, "A-Za-z0-9:+!@._-", 512,
            nullptr, nullptr,
            "Encryption offered for the fast channel (DTLS)",
            "Шифрование для быстрого канала (DTLS)",
            "For experts. A colon-separated list in the server's notation. Empty offers everything "
            "OpenConnect supports.",
            "Для специалистов. Список через двоеточие в обозначениях сервера. Пусто — предлагать всё, "
            "что поддерживает OpenConnect.",
            true},
        {"dtls12Ciphers", "--dtls12-ciphers", "security", Kind::Text, 0, 0, 0, nullptr, "A-Za-z0-9:+!@._-", 512,
            nullptr, nullptr,
            "Encryption offered for the fast channel (DTLS 1.2)",
            "Шифрование для быстрого канала (DTLS 1.2)",
            "For experts. The same list for servers that use the newer DTLS 1.2. Empty offers everything "
            "OpenConnect supports.",
            "Для специалистов. Такой же список для серверов с более новым DTLS 1.2. Пусто — предлагать "
            "всё, что поддерживает OpenConnect.",
            true},

        // ---- IKEv2 --------------------------------------------------------
        // Nothing the openconnect command knows: for src/ikev2.
        {"ikev2Name", nullptr, "security", Kind::Text, 0, 0, 0, nullptr, "A-Za-z0-9._-", 253,
            nullptr, nullptr,
            "Name of the server in its IKEv2 certificate",
            "Имя сервера в сертификате IKEv2",
            "Normally empty: the certificate is issued for the address of the server. Fill it in only if the "
            "administrator gave you another name for IKEv2.",
            "Обычно пусто: сертификат выдан на адрес сервера. Заполните, только если администратор дал для "
            "IKEv2 другое имя.",
            false},
    };
    return options;
}

inline const Option* find(const QString& key)
{
    for (const auto& option : all())
        if (key == QLatin1String(option.key)) return &option;
    return nullptr;
}

inline QStringList choices(const Option& option)
{
    return QString::fromLatin1(option.choices).split(QLatin1Char(' '), Qt::SkipEmptyParts);
}

// Which of the two kinds of VPN a setting is for.
inline bool forIkev2(const Option& option) { return !option.cli || qstrcmp(option.key, "mtu") == 0; }
inline bool forOpenConnect(const Option& option) { return option.cli; }

inline QVariant defaultValue(const Option& option)
{
    switch (option.kind) {
    case Kind::Bool: return false;
    case Kind::Int: return option.off;
    case Kind::Choice: return choices(option).value(0);
    case Kind::Text: return QString();
    }
    return {};
}

// Strict check of one value as it arrives from the interface or from disk.
inline bool valid(const Option& option, const QJsonValue& value)
{
    switch (option.kind) {
    case Kind::Bool:
        return value.isBool();
    case Kind::Int: {
        if (!value.isDouble()) return false;
        const double number = value.toDouble();
        const int whole = value.toInt(option.off - 1);
        if (number != double(whole)) return false; // fractions and out-of-range numbers
        return whole == option.off || (whole >= option.min && whole <= option.max);
    }
    case Kind::Choice:
        return value.isString() && choices(option).contains(value.toString());
    case Kind::Text: {
        if (!value.isString()) return false;
        const auto text = value.toString();
        if (text.size() > option.maxLength) return false;
        static const auto anchored = [](const char* body) {
            return QRegularExpression(QStringLiteral("\\A[") + QString::fromLatin1(body) + QStringLiteral("]*\\z"));
        };
        return anchored(option.pattern).match(text).hasMatch();
    }
    }
    return false;
}

// The service's gate: every key known, every value valid.
inline bool validate(const QJsonObject& options, QString& error)
{
    for (auto it = options.begin(); it != options.end(); ++it) {
        const auto* option = find(it.key());
        if (!option) { error = QStringLiteral("Unsupported VPN option: ") + it.key().left(64); return false; }
        if (!valid(*option, it.value())) {
            error = QStringLiteral("Invalid value for VPN option: ") + QLatin1String(option->key);
            return false;
        }
    }
    return true;
}

// Settings files return everything as text; give a stored value its real type.
inline QVariant typed(const Option& option, const QVariant& value)
{
    switch (option.kind) {
    case Kind::Bool: return value.toBool();
    case Kind::Int: return value.toInt();
    case Kind::Choice:
    case Kind::Text: return value.toString();
    }
    return {};
}

// Values worth sending: valid and different from "leave it alone".
inline QJsonObject changed(const QVariantMap& values)
{
    QJsonObject result;
    for (const auto& option : all()) {
        const auto it = values.find(QLatin1String(option.key));
        if (it == values.end()) continue;
        const auto stored = typed(option, *it);
        const auto value = QJsonValue::fromVariant(stored);
        if (!valid(option, value) || stored == defaultValue(option)) continue;
        result.insert(QLatin1String(option.key), value);
    }
    return result;
}

} // namespace VpnOptions
