// SPDX-License-Identifier: GPL-2.0-or-later
#include "ZipWriter.h"

#include <array>

namespace {
constexpr quint16 version = 20;          // 2.0: deflate
constexpr quint16 madeOnUnix = 3 << 8;   // the attributes below are those of Unix; Windows ignores them
constexpr quint32 ordinaryFile = 0100644u << 16;
constexpr quint16 namesInUtf8 = 1 << 11;
constexpr quint16 stored = 0, deflated = 8;

void put16(QByteArray& to, quint16 value)
{
    to += char(value & 0xff);
    to += char(value >> 8);
}

void put32(QByteArray& to, quint32 value)
{
    put16(to, quint16(value & 0xffff));
    put16(to, quint16(value >> 16));
}

// qCompress() gives the length in 4 bytes and then a zlib stream: a header of
// 2 bytes, the deflate data a ZIP archive wants, and a checksum of 4 bytes.
QByteArray deflate(const QByteArray& data)
{
    const auto packed = qCompress(data);
    return packed.size() > 10 ? packed.mid(6, packed.size() - 10) : QByteArray();
}
}

ZipWriter::ZipWriter(QIODevice* out, const QDateTime& time) : m_out(out)
{
    // The years of a ZIP archive begin with 1980.
    const auto date = time.isValid() && time.date().year() >= 1980 && time.date().year() < 2108
        ? time : QDateTime(QDate(1980, 1, 1), QTime(0, 0));
    m_date = quint16((date.date().year() - 1980) << 9 | date.date().month() << 5 | date.date().day());
    m_time = quint16(date.time().hour() << 11 | date.time().minute() << 5 | date.time().second() / 2);
}

quint32 ZipWriter::crc32(const QByteArray& data)
{
    static const auto table = [] {
        std::array<quint32, 256> made{};
        for (quint32 index = 0; index < 256; ++index) {
            quint32 value = index;
            for (int bit = 0; bit < 8; ++bit) value = value & 1 ? 0xedb88320u ^ (value >> 1) : value >> 1;
            made[index] = value;
        }
        return made;
    }();
    quint32 crc = 0xffffffffu;
    for (const char byte : data) crc = table[(crc ^ uchar(byte)) & 0xff] ^ (crc >> 8);
    return crc ^ 0xffffffffu;
}

bool ZipWriter::fail(const QString& error)
{
    if (m_error.isEmpty()) m_error = error;
    return false;
}

bool ZipWriter::write(const QByteArray& data)
{
    if (!m_error.isEmpty()) return false;
    if (quint64(m_offset) + quint64(data.size()) > 0x7fffffffu) return fail(QStringLiteral("The archive is too large"));
    if (m_out->write(data) != data.size()) return fail(m_out->errorString());
    m_offset += quint32(data.size());
    return true;
}

bool ZipWriter::add(const QString& name, const QByteArray& data)
{
    const auto bytes = name.toUtf8();
    // A name is a name: nothing that could lead out of the folder it is unpacked into.
    if (m_finished || bytes.isEmpty() || bytes.size() > 255 || name == QLatin1String(".") || name == QLatin1String("..")
        || name.contains(QLatin1Char('/')) || name.contains(QLatin1Char('\\')) || name.contains(QLatin1Char(':'))
        || m_names.contains(name, Qt::CaseInsensitive) || m_names.size() >= 1000)
        return fail(QStringLiteral("The archive cannot take a file with this name: %1").arg(name));
    m_names << name;
    auto content = deflate(data);
    const bool pack = !content.isEmpty() && content.size() < data.size();
    if (!pack) content = data;

    // The same in both places where a file is described.
    QByteArray common;
    put16(common, namesInUtf8);
    put16(common, pack ? deflated : stored);
    put16(common, m_time);
    put16(common, m_date);
    put32(common, crc32(data));
    put32(common, quint32(content.size()));
    put32(common, quint32(data.size()));
    put16(common, quint16(bytes.size()));
    put16(common, 0); // no extra field

    QByteArray entry("PK\1\2", 4);
    put16(entry, madeOnUnix | version);
    put16(entry, version);
    entry += common;
    put16(entry, 0); // no comment
    put16(entry, 0); // the first disk
    put16(entry, 0);
    put32(entry, ordinaryFile);
    put32(entry, m_offset);
    entry += bytes;

    QByteArray header("PK\3\4", 4);
    put16(header, version);
    header += common;
    header += bytes;
    if (!write(header) || !write(content)) return false;
    m_directory += entry;
    return true;
}

bool ZipWriter::finish()
{
    if (m_finished) return fail(QStringLiteral("The archive is finished already"));
    m_finished = true;
    const auto begin = m_offset;
    QByteArray end("PK\5\6", 4);
    put16(end, 0);
    put16(end, 0);
    put16(end, quint16(m_names.size()));
    put16(end, quint16(m_names.size()));
    put32(end, quint32(m_directory.size()));
    put32(end, begin);
    put16(end, 0);
    return write(m_directory) && write(end);
}
