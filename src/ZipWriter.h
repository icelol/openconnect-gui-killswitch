// SPDX-License-Identifier: GPL-2.0-or-later
// Writes a ZIP archive: a few files made in memory, with UTF-8 names. Every
// file is packed with the zlib that is part of Qt, or stored when that saves
// nothing. No folders, no ZIP64: a report for support is a few megabytes.
#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QIODevice>
#include <QString>
#include <QStringList>

class ZipWriter {
public:
    // "out" is open for writing and stays the caller's. "time" is what the
    // archive says about every file.
    explicit ZipWriter(QIODevice* out, const QDateTime& time = QDateTime::currentDateTime());

    // False, and nothing more is written, after the first failure: see error().
    bool add(const QString& name, const QByteArray& data);
    // Without it the file is no archive.
    bool finish();
    QString error() const { return m_error; }

    static quint32 crc32(const QByteArray& data);

private:
    bool write(const QByteArray& data);
    bool fail(const QString& error);
    QIODevice* m_out;
    QByteArray m_directory;
    QStringList m_names;
    QString m_error;
    quint32 m_offset = 0;
    quint16 m_date = 0, m_time = 0;
    bool m_finished = false;
};
