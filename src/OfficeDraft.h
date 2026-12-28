// SPDX-License-Identifier: GPL-2.0-or-later
// An office.json while a person changes it in the settings: the fields the
// window shows, and everything else of the file as it was. What is right is
// decided by Policy::parse() alone; here its answer finds the field it is about
// and gets its Russian words. No widget and no file.
#pragma once

#include "OfficePolicy.h"

#include <QHostAddress>
#include <QJsonObject>

namespace Office {

// An address that somebody at home can reach as well, or is told by any name
// server. With IPv6 the address does not tell: inside they look the same.
inline bool publicAddress(const QString& address)
{
    const QHostAddress own(address);
    return own.protocol() == QAbstractSocket::IPv4Protocol && !own.isPrivateUse() && !own.isInSubnet(QHostAddress(QStringLiteral("100.64.0.0")), 10);
}

// What Policy says of a file, in the language of the window.
QString policyErrorInWords(const QString& error);

class Draft {
public:
    static constexpr int mostRecords = 8;
    // As typed; the value of a TXT record may stand in quotes.
    struct Line {
        QString name, type, value;
        bool empty() const { return name.trimmed().isEmpty() && value.trimmed().isEmpty(); }
        QString text() const { return QStringLiteral("%1 %2 %3").arg(name.trimmed(), type, value.trimmed()); }
        static Line of(const QString& text); // "intranet.example.com A 10.20.0.80"
        bool operator==(const Line& other) const { return name == other.name && type == other.type && value == other.value; }
    };
    enum class Field { Names, Records, Networks, File };
    struct Remark {
        Field field;
        int index; // of the record; -1: the field as a whole
        QString text;
    };

    QStringList names;    // the name servers
    QList<Line> records;
    QStringList networks;
    int rememberDays = 7;
    QString method;       // "exception", "watch"; empty: left to the person

    // Whatever can be shown of it. A file that is no JSON gives an empty draft.
    static Draft of(const QByteArray& file);
    // The file with these fields; a field it did not have stays away as long as
    // it would say nothing new.
    QByteArray file(int version) const;
    bool sameAs(const Draft& other) const { return file(1) == other.file(1); }

    // Why the file would be refused. Empty: it would not be.
    QList<Remark> problems() const;
    // What is allowed and still worth a second look.
    QList<Remark> remarks() const;

    // Fields the window does not show.
    const QJsonObject& rest() const { return m_rest; }

private:
    QJsonObject m_rest;
};

// The number for a file that takes the place of this one; 1 without a file.
int nextVersion(const QByteArray& installed);

} // namespace Office
