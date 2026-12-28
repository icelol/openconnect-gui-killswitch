// SPDX-License-Identifier: GPL-2.0-or-later
#include "OfficePolicy.h"

#include "Digest.h"

#include <QCoreApplication>
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#ifdef Q_OS_WIN
#include "WindowsSystemService.h"
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace Office {
namespace {

constexpr int maxFile = 64 * 1024;

bool literalAddress(const QString& text, QHostAddress& address)
{
    // QHostAddress also takes "10.1" and "0x0a.0.0.1"; a policy says what it means.
    return address.setAddress(text) && address.scopeId().isEmpty()
        && address.toString().compare(text, Qt::CaseInsensitive) == 0 && !address.isNull();
}

// The address of one computer somewhere else.
bool otherComputer(const QString& text, QHostAddress& address)
{
    return literalAddress(text, address) && !address.isLoopback() && !address.isMulticast() && !address.isLinkLocal()
        && !address.isBroadcast() && address != QHostAddress(QHostAddress::AnyIPv4) && address != QHostAddress(QHostAddress::AnyIPv6);
}

// "intranet.example.com A 10.20.0.80", "office.example.com TXT any text"
bool parseRecord(const QString& text, Record& record)
{
    static const QRegularExpression form(QStringLiteral("^\\s*(\\S+)\\s+(A|AAAA|TXT)\\s+(.*\\S)\\s*$"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression known(QStringLiteral("^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"));
    const auto parts = form.match(text);
    if (!parts.hasMatch()) return false;
    record.name = parts.captured(1).toLower();
    if (record.name.endsWith(QLatin1Char('.'))) record.name.chop(1);
    if (record.name.size() > 253 || !known.match(record.name).hasMatch()) return false;
    record.value = parts.captured(3);
    const auto type = parts.captured(2).toUpper();
    record.text = type == QLatin1String("TXT");
    if (record.text) {
        // As in the file of a name server.
        if (record.value.size() > 2 && record.value.startsWith(QLatin1Char('"')) && record.value.endsWith(QLatin1Char('"')))
            record.value = record.value.mid(1, record.value.size() - 2);
        return record.value.toUtf8().size() <= 255;
    }
    QHostAddress address;
    if (!otherComputer(record.value, address) || (address.protocol() == QAbstractSocket::IPv4Protocol) != (type == QLatin1String("A"))) return false;
    record.value = address.toString();
    return true;
}

// "10.20.0.5:8443" or "[2001:db8::5]:8443"
bool parseServer(const QString& text, CheckServer& server)
{
    const auto colon = text.lastIndexOf(QLatin1Char(':'));
    if (colon <= 0) return false;
    auto host = text.left(colon);
    if (host.startsWith(QLatin1Char('[')) && host.endsWith(QLatin1Char(']'))) host = host.mid(1, host.size() - 2);
    else if (host.contains(QLatin1Char(':'))) return false; // IPv6 without brackets: where does the port begin?
    bool number = false;
    const auto digits = text.mid(colon + 1);
    const auto port = digits.toInt(&number);
    QHostAddress address;
    if (!number || port < 1 || port > 65535 || QString::number(port) != digits || !otherComputer(host, address)) return false;
    server.address = address.toString();
    server.port = quint16(port);
    return true;
}

// "sha256/<base64>" as printed by the script that makes the keys, or 64 hex digits.
QByteArray parseKey(const QString& text)
{
    auto value = text.trimmed();
    if (value.startsWith(QLatin1String("sha256/"))) {
        value.remove(0, 7);
        const auto decoded = QByteArray::fromBase64Encoding(value.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && decoded.decoded.size() == 32 ? decoded.decoded : QByteArray();
    }
    if (value.size() != 64) return {};
    for (const auto character : value)
        if (!((character >= QLatin1Char('0') && character <= QLatin1Char('9'))
                || (character.toLower() >= QLatin1Char('a') && character.toLower() <= QLatin1Char('f')))) return {};
    return QByteArray::fromHex(value.toLatin1());
}

// "https://logs.example.com/upload", "https://10.20.0.9:8443/", "https://[2001:db8::9]/upload". As it is
// written, that is where the log goes: no login in it, no question mark, and
// nothing that is spelled in two ways.
bool parseLogUrl(const QString& text, LogServer& server)
{
    // "\\z": a "$" would also stand before a line end.
    static const QRegularExpression form(QStringLiteral("\\Ahttps://(?:\\[([0-9a-f:]+)\\]|([a-z0-9.-]+))(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?\\z"));
    static const QRegularExpression name(QStringLiteral("\\A([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\z")),
        digits(QStringLiteral("\\A[0-9.]+\\z"));
    const auto parts = form.match(text);
    if (text.size() > 1024 || !parts.hasMatch()) return false;
    QHostAddress address;
    const auto host = parts.captured(2);
    if (host.isEmpty() || digits.match(host).hasMatch()) {
        if (!otherComputer(host.isEmpty() ? parts.captured(1) : host, address)
            || (address.protocol() == QAbstractSocket::IPv6Protocol) != host.isEmpty()) return false;
        server.host = address.toString();
    } else {
        if (host.size() > 253 || !name.match(host).hasMatch()) return false;
        server.host = host;
    }
    const auto port = parts.captured(3).isEmpty() ? 443 : parts.captured(3).toInt();
    if (port > 65535) return false;
    server.port = quint16(port);
    server.path = parts.captured(4).isEmpty() ? QStringLiteral("/") : parts.captured(4);
    return true;
}

bool list(const QJsonObject& object, const char* key, int least, int most, QStringList& values, QString& error)
{
    const auto value = object.value(QLatin1String(key));
    if (value.isUndefined() && least == 0) return true;
    const auto array = value.toArray();
    if (!value.isArray() || array.size() < least || array.size() > most) {
        error = QStringLiteral("\"%1\" must be a list of %2 to %3 texts").arg(QLatin1String(key)).arg(least).arg(most);
        return false;
    }
    for (const auto& entry : array) {
        if (!entry.isString()) { error = QStringLiteral("\"%1\" must hold only texts").arg(QLatin1String(key)); return false; }
        values << entry.toString();
    }
    return true;
}

bool flag(const QJsonObject& object, const char* key, std::optional<bool>& target, QString& error)
{
    const auto value = object.value(QLatin1String(key));
    if (value.isUndefined()) return true;
    if (!value.isBool()) { error = QStringLiteral("\"%1\" must be true or false").arg(QLatin1String(key)); return false; }
    target = value.toBool();
    return true;
}

bool number(const QJsonObject& object, const char* key, int least, int most, int fallback, bool required, int& target, QString& error)
{
    const auto value = object.value(QLatin1String(key));
    if (value.isUndefined() && !required) { target = fallback; return true; }
    const double exact = value.toDouble(-1);
    if (!value.isDouble() || exact != double(int(exact)) || int(exact) < least || int(exact) > most) {
        error = QStringLiteral("\"%1\" must be a whole number from %2 to %3").arg(QLatin1String(key)).arg(least).arg(most);
        return false;
    }
    target = int(exact);
    return true;
}

// "logs": {"url": "https://logs.example.com/upload", "keys": [...], "everyHours": 2, "user": true}
bool parseLogs(const QJsonValue& value, LogServer& server, QString& error)
{
    const auto object = value.toObject();
    const auto url = object.value(QLatin1String("url"));
    if (!value.isObject() || !url.isString()) { error = QStringLiteral("\"logs\" must be an object with a text \"url\""); return false; }
    for (auto entry = object.begin(); entry != object.end(); ++entry)
        if (entry.key() != QLatin1String("url") && entry.key() != QLatin1String("keys") && entry.key() != QLatin1String("everyHours")
            && entry.key() != QLatin1String("user")) { error = QStringLiteral("\"logs\" has an unknown field \"%1\"").arg(entry.key()); return false; }
    if (!parseLogUrl(url.toString(), server)) {
        error = QStringLiteral("\"%1\" is not the address of a log server: https, a full name or an address and a path are expected, like https://logs.example.com/upload").arg(url.toString());
        return false;
    }
    QStringList keys;
    std::optional<bool> user;
    if ((object.contains(QLatin1String("keys")) && !list(object, "keys", 1, 8, keys, error))
        || !number(object, "everyHours", 1, 24, 2, false, server.everyHours, error) || !flag(object, "user", user, error)) return false;
    for (const auto& text : std::as_const(keys)) {
        const auto key = parseKey(text);
        if (key.isEmpty()) { error = QStringLiteral("a key is not a SHA-256 value (sha256/... or 64 hexadecimal digits)"); return false; }
        if (!server.keys.contains(key)) server.keys << key;
    }
    server.user = user.value_or(true);
    return true;
}

} // namespace

QString LogServer::shown() const
{
    const auto name = host.contains(QLatin1Char(':')) ? QLatin1Char('[') + host + QLatin1Char(']') : host;
    return port == 443 ? name : name + QLatin1Char(':') + QString::number(port);
}

QString methodName(Method method)
{
    return method == Method::Exception ? QStringLiteral("exception") : QStringLiteral("watch");
}

std::optional<Method> methodFromName(const QString& name)
{
    if (name == QLatin1String("exception")) return Method::Exception;
    if (name == QLatin1String("watch")) return Method::Watch;
    return {};
}

QString normalisedRange(const QString& text)
{
    const auto slash = text.indexOf(QLatin1Char('/'));
    if (slash <= 0) return {};
    QHostAddress address;
    bool number = false;
    const auto digits = text.mid(slash + 1);
    const int length = digits.toInt(&number);
    if (!number || QString::number(length) != digits || !literalAddress(text.left(slash), address)) return {};
    if (address.protocol() == QAbstractSocket::IPv4Protocol) {
        if (length < 0 || length > 32) return {};
        const quint32 mask = length ? ~quint32(0) << (32 - length) : 0;
        return QHostAddress(address.toIPv4Address() & mask).toString() + QLatin1Char('/') + QString::number(length);
    }
    if (length < 0 || length > 128) return {};
    auto bytes = address.toIPv6Address();
    for (int bit = length; bit < 128; ++bit) bytes[bit / 8] &= quint8(~(0x80 >> (bit % 8)));
    return QHostAddress(bytes).toString() + QLatin1Char('/') + QString::number(length);
}

bool rangeContains(const QString& range, const QString& address)
{
    const auto slash = range.indexOf(QLatin1Char('/'));
    if (slash <= 0) return false;
    QHostAddress network, own;
    if (!network.setAddress(range.left(slash)) || !own.setAddress(address.section(QLatin1Char('/'), 0, 0))
        || network.protocol() != own.protocol()) return false;
    return own.isInSubnet(network, range.mid(slash + 1).toInt());
}

bool commonRange(const QString& range)
{
    static const char* const common[] = {
        "192.168.0.0/16",  // nearly every home router
        "10.0.0.0/22",     // Apple, Comcast and many hotels hand out 10.0.0.x to 10.0.3.x
        "10.1.0.0/23", "10.1.1.0/24", "10.10.0.0/23", "10.10.10.0/24",
        "172.16.0.0/22",   // hotel and conference gateways
        "172.17.0.0/16", "172.18.0.0/16", // Docker
        "172.20.10.0/28",  // iPhone hotspot
        "192.0.0.0/24", "100.64.0.0/10", "169.254.0.0/16",
    };
    const auto wanted = normalisedRange(range);
    if (wanted.isEmpty()) return true;
    if (wanted.contains(QLatin1Char(':'))) {
        // Locally chosen IPv6 ranges are random by design; the well-known and
        // the default ones are not a sign of any particular place.
        return rangeContains(QStringLiteral("fe80::/10"), wanted) || wanted == QLatin1String("::/0")
            || wanted.section(QLatin1Char('/'), 1, 1).toInt() < 32;
    }
    if (wanted.section(QLatin1Char('/'), 1, 1).toInt() < 12) return true; // "10.0.0.0/8" is no particular place either
    for (const auto entry : common) {
        const QString known = QLatin1String(entry);
        if (rangeContains(known, wanted) || rangeContains(wanted, known)) return true;
    }
    return false;
}

QString Policy::systemFile()
{
#ifdef Q_OS_MACOS
    return QStringLiteral("/Library/Application Support/OpenConnect-GUI-KillSwitch/office.json");
#else
    // Next to the program, like the list of servers: only administrators can write there.
    return QCoreApplication::applicationDirPath() + QStringLiteral("/office.json");
#endif
}

bool Policy::parse(const QByteArray& json, Policy& policy, QString& error)
{
    error.clear();
    QJsonParseError parse;
    const auto document = QJsonDocument::fromJson(json, &parse);
    if (parse.error != QJsonParseError::NoError || !document.isObject()) {
        error = QStringLiteral("office.json is not valid JSON: %1").arg(parse.errorString());
        return false;
    }
    const auto object = document.object();
    static const QStringList known{QStringLiteral("schema"), QStringLiteral("version"), QStringLiteral("dns"),
        QStringLiteral("records"), QStringLiteral("servers"),
        QStringLiteral("keys"), QStringLiteral("networks"), QStringLiteral("checkAddress"), QStringLiteral("rememberDays"),
        QStringLiteral("mode"), QStringLiteral("method"), QStringLiteral("observe"), QStringLiteral("locked"),
        QStringLiteral("portalCheck"), QStringLiteral("localNetwork"), QStringLiteral("logs")};
    for (auto entry = object.begin(); entry != object.end(); ++entry)
        if (!known.contains(entry.key())) { error = QStringLiteral("office.json has an unknown field \"%1\"").arg(entry.key()); return false; }

    Policy next;
    int schema = 0;
    if (!number(object, "schema", 1, 1, 0, true, schema, error) || !number(object, "version", 1, 1000000000, 0, true, next.version, error)
        || !number(object, "rememberDays", 0, 30, 7, false, next.rememberDays, error)) return false;

    // Two kinds of check, each with its two fields. A field that is there has something in it.
    QStringList dns, records, servers, keys, networks;
    const auto pair = [&](const char* first, QStringList& firsts, const char* second, QStringList& seconds) {
        const bool one = object.contains(QLatin1String(first)), other = object.contains(QLatin1String(second));
        if (one != other) error = QStringLiteral("\"%1\" and \"%2\" belong together, one of them is missing").arg(QLatin1String(first), QLatin1String(second));
        return one == other && (!one || (list(object, first, 1, 8, firsts, error) && list(object, second, 1, 8, seconds, error)));
    };
    if (!pair("dns", dns, "records", records) || !pair("servers", servers, "keys", keys)
        || !list(object, "networks", 0, 32, networks, error)) return false;
    if (dns.isEmpty() && servers.isEmpty()) {
        error = QStringLiteral("office.json does not say how to recognise the office: \"dns\" and \"records\" are missing");
        return false;
    }
    for (const auto& text : dns) {
        QHostAddress address;
        if (!otherComputer(text, address)) {
            error = QStringLiteral("\"%1\" is not a name server: an address without a port is expected, like 10.20.0.2").arg(text);
            return false;
        }
        const CheckServer server{address.toString(), 53, true};
        if (!next.servers.contains(server)) next.servers << server;
    }
    for (const auto& text : records) {
        Record record;
        if (!parseRecord(text, record)) {
            error = QStringLiteral("\"%1\" is not a DNS record: a name, its type and its value are expected, like intranet.example.com A 10.20.0.80").arg(text);
            return false;
        }
        if (!next.proofs.records.contains(record)) next.proofs.records << record;
    }
    for (const auto& text : servers) {
        CheckServer server;
        if (!parseServer(text, server)) {
            error = QStringLiteral("\"%1\" is not a check server: an address and a port are expected, like 10.20.0.5:8443").arg(text);
            return false;
        }
        if (!next.servers.contains(server)) next.servers << server;
    }
    for (const auto& text : keys) {
        const auto key = parseKey(text);
        if (key.isEmpty()) { error = QStringLiteral("a key is not a SHA-256 value (sha256/... or 64 hexadecimal digits)"); return false; }
        if (!next.proofs.keys.contains(key)) next.proofs.keys << key;
    }
    for (const auto& text : networks) {
        const auto range = normalisedRange(text);
        if (range.isEmpty()) { error = QStringLiteral("\"%1\" is not an address range like 10.20.0.0/16").arg(text); return false; }
        if (!next.networks.contains(range)) next.networks << range;
    }

    std::optional<bool> address, locked, portal, localNetwork;
    if (!flag(object, "checkAddress", address, error) || !flag(object, "observe", next.observe, error)
        || !flag(object, "locked", locked, error) || !flag(object, "portalCheck", portal, error)
        || !flag(object, "localNetwork", localNetwork, error)) return false;
    next.proofs.checkAddress = address.value_or(true);
    next.locked = locked.value_or(false);
    next.portalCheck = portal.value_or(true);
    next.localNetwork = localNetwork.value_or(true);

    if (object.contains(QLatin1String("mode"))) {
        const auto mode = object.value(QLatin1String("mode")).toString();
        if (mode != QLatin1String("never") && mode != QLatin1String("outside") && mode != QLatin1String("always")) {
            error = QStringLiteral("\"mode\" must be never, outside or always");
            return false;
        }
        next.mode = mode;
    }
    if (object.contains(QLatin1String("method"))) {
        next.method = methodFromName(object.value(QLatin1String("method")).toString());
        if (!next.method) { error = QStringLiteral("\"method\" must be exception or watch"); return false; }
    }
    if (object.contains(QLatin1String("logs")) && !parseLogs(object.value(QLatin1String("logs")), next.logs, error)) return false;
    // The older switch stays in the hands of the person.
    if (next.locked && next.mode != QStringLiteral("outside")) { error = QStringLiteral("\"locked\" needs \"mode\": \"outside\""); return false; }
    next.digest = Digest::sha256(json);
    policy = next;
    return true;
}

bool Policy::read(const QString& path, Policy& policy, QByteArray& contents, QString& error)
{
    error.clear();
#ifdef Q_OS_WIN
    if (!WindowsSystemService::trustedFile(path)) { error = QStringLiteral("office.json can be changed by ordinary users; it is ignored"); return false; }
#else
    struct stat info{};
    const auto native = QFile::encodeName(path);
    if (::lstat(native.constData(), &info) != 0) { error = QStringLiteral("office.json cannot be read"); return false; }
    if (!S_ISREG(info.st_mode) || info.st_uid != ::geteuid() || (info.st_mode & 0022)) {
        error = QStringLiteral("office.json must be an ordinary file that only an administrator can change; it is ignored");
        return false;
    }
#endif
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > maxFile) { error = QStringLiteral("office.json cannot be read"); return false; }
    auto text = file.readAll();
    // Editors of Windows put a mark in front. The service keeps the file as a
    // text, where the mark is lost: after every start it would be a new file.
    if (text.startsWith("\xEF\xBB\xBF")) text.remove(0, 3);
    if (policy.valid() && text == contents) return true;
    if (!parse(text, policy, error)) return false;
    contents = text;
    return true;
}

} // namespace Office
