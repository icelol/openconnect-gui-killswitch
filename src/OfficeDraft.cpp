// SPDX-License-Identifier: GPL-2.0-or-later
#include "OfficeDraft.h"

#include "Lang.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>

using Lang::t;

namespace Office {
namespace {

// The order of docs/office.example.json: people read this file, too.
const QStringList& fieldOrder()
{
    static const QStringList order{QStringLiteral("schema"), QStringLiteral("version"), QStringLiteral("dns"), QStringLiteral("records"),
        QStringLiteral("servers"), QStringLiteral("keys"), QStringLiteral("networks"), QStringLiteral("checkAddress"),
        QStringLiteral("rememberDays"), QStringLiteral("mode"), QStringLiteral("method"), QStringLiteral("observe"), QStringLiteral("locked"),
        QStringLiteral("portalCheck"), QStringLiteral("localNetwork"), QStringLiteral("logs")};
    return order;
}

QByteArray text(const QJsonValue& value)
{
    // QJsonDocument writes only arrays and objects.
    return QJsonDocument(QJsonArray{value}).toJson(QJsonDocument::Compact).chopped(1).sliced(1);
}

QStringList texts(const QJsonValue& value)
{
    QStringList list;
    for (const auto& entry : value.toArray()) if (entry.isString()) list << entry.toString();
    return list;
}

// What Policy says of a file that has this one entry and is right otherwise.
QString judged(const char* field, const QString& entry)
{
    QJsonObject file{{"schema", 1}, {"version", 1}, {"dns", QJsonArray{"192.0.2.53"}}, {"records", QJsonArray{"office.example.com TXT a"}}};
    file.insert(QLatin1String(field), QJsonArray{entry});
    Policy ignored; QString error;
    Policy::parse(QJsonDocument(file).toJson(), ignored, error);
    return error;
}

struct Saying { const char* english; const char* russian; };

// Every text of Policy; OfficeDraftTest reads the sources to find a missing one.
constexpr Saying sayings[] = {
    {"office.json is not valid JSON: %1", "office.json — не JSON: %1"},
    {"office.json has an unknown field \"%1\"", "в office.json незнакомое поле «%1»"},
    {"\"%1\" must be a whole number from %2 to %3", "«%1»: нужно целое число от %2 до %3"},
    {"\"%1\" and \"%2\" belong together, one of them is missing", "«%1» и «%2» нужны вместе, одного из них нет"},
    {"\"%1\" must be a list of %2 to %3 texts", "«%1»: нужно от %2 до %3 строк"},
    {"\"%1\" must hold only texts", "«%1»: нужны только строки"},
    {"office.json does not say how to recognise the office: \"dns\" and \"records\" are missing",
        "не сказано, как узнать офис: нужны DNS-серверы и записи"},
    {"\"%1\" is not a name server: an address without a port is expected, like 10.20.0.2",
        "«%1» — не DNS-сервер: нужен адрес без порта, например 10.20.0.2"},
    {"\"%1\" is not a DNS record: a name, its type and its value are expected, like intranet.example.com A 10.20.0.80",
        "«%1» — не запись DNS: нужны полное имя, вид и значение, например intranet.example.com A 10.20.0.80"},
    {"\"%1\" is not a check server: an address and a port are expected, like 10.20.0.5:8443",
        "«%1» — не сервер проверки: нужны адрес и порт, например 10.20.0.5:8443"},
    {"a key is not a SHA-256 value (sha256/... or 64 hexadecimal digits)",
        "ключ — не значение SHA-256 (sha256/… или 64 шестнадцатеричные цифры)"},
    {"\"%1\" is not an address range like 10.20.0.0/16", "«%1» — не диапазон адресов, например 10.20.0.0/16"},
    {"\"%1\" must be true or false", "«%1»: нужно true или false"},
    {"\"mode\" must be never, outside or always", "«mode»: нужно never, outside или always"},
    {"\"method\" must be exception or watch", "«method»: нужно exception или watch"},
    {"\"locked\" needs \"mode\": \"outside\"", "«locked» бывает только вместе с «mode»: «outside»"},
    {"\"logs\" must be an object with a text \"url\"", "«logs»: нужен объект с адресом в «url»"},
    {"\"logs\" has an unknown field \"%1\"", "в «logs» незнакомое поле «%1»"},
    {"\"%1\" is not the address of a log server: https, a full name or an address and a path are expected, like https://logs.example.com/upload",
        "«%1» — не адрес сервера журналов: нужны https, полное имя или адрес и путь, например https://logs.example.com/upload"},
    {"office.json can be changed by ordinary users; it is ignored",
        "office.json может изменить не только администратор, поэтому файл не читается"},
    {"office.json must be an ordinary file that only an administrator can change; it is ignored",
        "office.json должен быть обычным файлом, который меняет только администратор"},
    {"office.json cannot be read", "office.json не читается"},
};

} // namespace

QString policyErrorInWords(const QString& error)
{
    if (!Lang::russian()) return error;
    for (const auto& saying : sayings) {
        // "%1" of the pattern stands for anything, the rest for itself.
        auto pattern = QRegularExpression::escape(QString::fromUtf8(saying.english));
        static const QRegularExpression place(QStringLiteral("\\\\%[123]"));
        pattern.replace(place, QStringLiteral("(.*)"));
        const auto match = QRegularExpression(QRegularExpression::anchoredPattern(pattern), QRegularExpression::DotMatchesEverythingOption).match(error);
        if (!match.hasMatch()) continue;
        // One pass: what a person typed may hold "%2" itself.
        const auto words = QString::fromUtf8(saying.russian);
        QString said;
        for (int at = 0; at < words.size(); ++at) {
            const int number = words.at(at) == QLatin1Char('%') && at + 1 < words.size() ? words.at(at + 1).digitValue() : -1;
            if (number > 0) { said += match.captured(number); ++at; } else said += words.at(at);
        }
        return said;
    }
    return error;
}

Draft::Line Draft::Line::of(const QString& text)
{
    // The form Policy accepts. Something else is shown where it can be corrected.
    static const QRegularExpression form(QStringLiteral("^\\s*(\\S+)\\s+(A|AAAA|TXT)\\s+(.*\\S)\\s*$"), QRegularExpression::CaseInsensitiveOption);
    const auto parts = form.match(text);
    if (!parts.hasMatch()) return {text.trimmed(), QStringLiteral("A"), {}};
    return {parts.captured(1), parts.captured(2).toUpper(), parts.captured(3)};
}

Draft Draft::of(const QByteArray& file)
{
    Draft draft;
    draft.m_rest = QJsonDocument::fromJson(file).object();
    draft.names = texts(draft.m_rest.take(QLatin1String("dns")));
    for (const auto& record : texts(draft.m_rest.take(QLatin1String("records")))) draft.records << Line::of(record);
    draft.networks = texts(draft.m_rest.value(QLatin1String("networks")));
    draft.rememberDays = qBound(0, draft.m_rest.value(QLatin1String("rememberDays")).toInt(7), 30);
    draft.method = draft.m_rest.value(QLatin1String("method")).toString();
    if (!methodFromName(draft.method)) draft.method.clear();
    return draft;
}

QByteArray Draft::file(int version) const
{
    auto object = m_rest;
    object.insert(QLatin1String("schema"), 1);
    object.insert(QLatin1String("version"), version);
    const auto list = [&object](const char* field, const QStringList& entries) {
        object.remove(QLatin1String(field));
        if (!entries.isEmpty()) object.insert(QLatin1String(field), QJsonArray::fromStringList(entries));
    };
    list("dns", names);
    QStringList lines;
    for (const auto& record : records) if (!record.empty()) lines << record.text();
    list("records", lines);
    list("networks", networks);
    if (rememberDays != 7 || object.contains(QLatin1String("rememberDays"))) object.insert(QLatin1String("rememberDays"), rememberDays);
    object.remove(QLatin1String("method"));
    if (!method.isEmpty()) object.insert(QLatin1String("method"), method);

    auto fields = fieldOrder();
    for (const auto& field : object.keys()) if (!fields.contains(field)) fields << field;
    QByteArrayList written;
    for (const auto& field : std::as_const(fields))
        if (object.contains(field)) written << "  " + text(field) + ": " + text(object.value(field));
    return "{\n" + written.join(",\n") + "\n}\n";
}

QList<Draft::Remark> Draft::problems() const
{
    QList<Remark> found;
    const auto say = [&found](Field field, int index, const QString& error) {
        if (!error.isEmpty()) found << Remark{field, index, policyErrorInWords(error)};
    };
    for (const auto& name : names) say(Field::Names, -1, judged("dns", name));
    for (int index = 0; index < records.size(); ++index) {
        const auto& record = records.at(index);
        if (record.empty()) continue;
        auto error = judged("records", record.text());
        // "a.example.com TXT" typed into the field of the name would be read
        // as a record of another kind than the one that is chosen.
        if (const auto read = Line::of(record.text()); error.isEmpty()
            && (read.name != record.name.trimmed() || read.type != record.type || read.value != record.value.trimmed()))
            error = judged("records", record.name.trimmed());
        say(Field::Records, index, error);
    }
    for (const auto& network : networks) say(Field::Networks, -1, judged("networks", network));
    if (!found.isEmpty()) return found;

    // Every entry is right; is the file as a whole?
    const auto whole = file(1);
    Policy ignored; QString error;
    if (Policy::parse(whole, ignored, error)) return found;
    if (error.startsWith(QLatin1String("\"dns\" and \"records\"")))
        found << (names.isEmpty()
                ? Remark{Field::Names, -1, t("a record needs a name server that knows it", "к записям нужен DNS-сервер, который их знает")}
                : Remark{Field::Records, -1, t("the name servers have to be asked for a record", "нужна запись, о которой спрашивать серверы")});
    else say(error.contains(QLatin1String("\"dns\"")) ? Field::Names : error.contains(QLatin1String("\"records\"")) ? Field::Records
            : error.contains(QLatin1String("\"networks\"")) ? Field::Networks : Field::File, -1, error);
    return found;
}

QList<Draft::Remark> Draft::remarks() const
{
    QList<Remark> found;
    for (const auto& name : names)
        if (publicAddress(name)) found << Remark{Field::Names, -1,
            t("%1 is an address of the internet. If it answers everywhere, every network is taken for the office.",
                "%1 — адрес из интернета. Если он отвечает везде, любая сеть сойдёт за офис.").arg(name)};
    for (int index = 0; index < records.size(); ++index) {
        const auto& record = records.at(index);
        if (record.type != QLatin1String("TXT") && publicAddress(record.value.trimmed())) found << Remark{Field::Records, index,
            t("This address is in the internet, so the record is probably known there as well: it does not tell the office from a hotel.",
                "Это адрес из интернета, такую запись, скорее всего, знают и снаружи: по ней офис не отличить от гостиницы.")};
    }
    for (const auto& network : networks)
        if (commonRange(network)) found << Remark{Field::Networks, -1,
            t("%1 is in use in many homes and hotels: there only the exact address of the computer is opened, not the range.",
                "%1 часто встречается дома и в гостиницах: откроется только точный адрес компьютера, а не весь диапазон.").arg(network)};
    return found;
}

int nextVersion(const QByteArray& installed)
{
    const auto version = QJsonDocument::fromJson(installed).object().value(QLatin1String("version")).toDouble();
    return version >= 1 && version < 1000000000 ? int(version) + 1 : version == 1000000000 ? 1000000000 : 1;
}

} // namespace Office
