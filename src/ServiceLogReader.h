// SPDX-License-Identifier: GPL-2.0-or-later
// The log of the service for whoever sits at the computer: on Windows only an
// administrator can read the file. The command "service-log" gives the end of
// it in parts. Which files are read is fixed here and nowhere else.
#pragma once

#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QStringList>

class ServiceLogReader : public QObject {
public:
    static constexpr qsizetype whole = 1024 * 1024; // of the text, both files together
    static constexpr qsizetype part = 48 * 1024;    // of one answer, as it goes over the wire

    // The files of this system; the one that is being written comes last.
    static QStringList systemFiles();
    // "owner": whose files these are, root; on Windows it is always the administrators.
    explicit ServiceLogReader(const QStringList& files = systemFiles(), uint owner = 0, QObject* parent = nullptr);

    // {"from": n} -> {"text", "next", "end"}. From 0 the files are read anew,
    // and that text stays as it is for this client until it has all of it.
    QJsonObject answer(QObject* client, const QJsonObject& params, QString& error);

    // The end of the files as one text. A file that is no plain file of the
    // administrator, or has a second name, is not opened: the text says so.
    QByteArray collect() const;

private:
    friend class ServiceContractTest;
    friend class SupportReportTest;
    QStringList m_files;
    uint m_owner;
    QHash<QObject*, QByteArray> m_reading;
};
