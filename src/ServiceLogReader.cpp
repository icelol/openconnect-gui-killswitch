// SPDX-License-Identifier: GPL-2.0-or-later
#include "ServiceLogReader.h"
#include "ServiceLog.h"

#include <QDir>
#include <QFileInfo>
#include <QScopeGuard>
#ifdef Q_OS_WIN
#include "WindowsSystemService.h"
#include <windows.h>
#else
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {
// What the older file gets when the newer one alone would fill everything.
constexpr qsizetype leastOfOlder = 128 * 1024;

enum class Found { Missing, Refused, Read };

#ifdef Q_OS_WIN
Found readEnd(const QString& path, uint, QByteArray& data, bool& cut, QString& why)
{
    const auto native = QDir::toNativeSeparators(path).toStdWString();
    if (GetFileAttributesW(native.c_str()) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND)
        return Found::Missing;
    if (!WindowsSystemService::trustedFile(path)) { why = "not a file of the administrator"; return Found::Refused; }
    // The service itself keeps the newer one open for writing.
    const HANDLE file = CreateFileW(native.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) { why = QStringLiteral("error %1").arg(GetLastError()); return Found::Refused; }
    const auto close = qScopeGuard([file] { CloseHandle(file); });
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info) || info.nNumberOfLinks != 1
        || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
        why = "not a plain file"; return Found::Refused;
    }
    const qint64 size = qint64(info.nFileSizeHigh) << 32 | info.nFileSizeLow;
    LARGE_INTEGER begin;
    begin.QuadPart = qMax<qint64>(0, size - ServiceLogReader::whole);
    cut = begin.QuadPart > 0;
    if (!SetFilePointerEx(file, begin, nullptr, FILE_BEGIN)) { why = "cannot be read"; return Found::Refused; }
    data.resize(ServiceLogReader::whole);
    qsizetype have = 0;
    DWORD got = 0;
    while (have < data.size() && ReadFile(file, data.data() + have, DWORD(data.size() - have), &got, nullptr) && got) have += got;
    data.resize(have);
    return Found::Read;
}
#else
Found readEnd(const QString& path, uint owner, QByteArray& data, bool& cut, QString& why)
{
    // Neither a link nor something that waits for a writer is opened.
    const int file = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (file < 0) {
        if (errno == ENOENT) return Found::Missing;
        why = errno == ELOOP ? QStringLiteral("a link") : QString::fromLocal8Bit(std::strerror(errno));
        return Found::Refused;
    }
    const auto close = qScopeGuard([file] { ::close(file); });
    struct stat info{};
    if (::fstat(file, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1) { why = "not a plain file"; return Found::Refused; }
    if (info.st_uid != owner || (info.st_mode & 0022)) { why = "not a file of the administrator"; return Found::Refused; }
    const off_t begin = qMax<off_t>(0, info.st_size - ServiceLogReader::whole);
    cut = begin > 0;
    if (::lseek(file, begin, SEEK_SET) != begin) { why = "cannot be read"; return Found::Refused; }
    data.resize(ServiceLogReader::whole);
    qsizetype have = 0;
    while (have < data.size()) {
        const auto got = ::read(file, data.data() + have, size_t(data.size() - have));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        have += got;
    }
    data.resize(have);
    return Found::Read;
}
#endif

// Text that can go into an answer as it is: whole characters, and of the
// control characters only the line feed and the tab.
QByteArray readable(const QByteArray& data)
{
    auto text = QString::fromUtf8(data);
    text.remove(QLatin1Char('\r'));
    for (auto& letter : text)
        if ((letter.unicode() < 0x20 && letter != QLatin1Char('\n') && letter != QLatin1Char('\t')) || letter.unicode() == 0x7f)
            letter = QLatin1Char(' ');
    return text.toUtf8();
}

// The last whole lines of it.
QByteArray lastLines(const QByteArray& text, qsizetype limit, bool cut)
{
    if (text.size() <= limit && !cut) return text;
    const auto end = text.last(qMin(limit, text.size()));
    const auto line = end.indexOf('\n');
    return line < 0 ? QByteArray() : end.mid(line + 1);
}

bool insideLetter(const QByteArray& text, qsizetype at)
{
    return at < text.size() && (uchar(text.at(at)) & 0xc0) == 0x80;
}
}

QStringList ServiceLogReader::systemFiles()
{
#ifdef Q_OS_WIN
    const auto log = QDir(WindowsSystemService::directory()).filePath("service.log");
    return {ServiceLog::previous(log), log};
#else
    // The property list of the service names them. What other programs print,
    // the network script above all, goes to the first one. The second exists
    // once the service has begun a new file.
    const QString log = "/var/log/openconnect-network-service-error.log";
    return {"/var/log/openconnect-network-service.log", ServiceLog::previous(log), log};
#endif
}

ServiceLogReader::ServiceLogReader(const QStringList& files, uint owner, QObject* parent) : QObject(parent), m_files(files), m_owner(owner) { }

QByteArray ServiceLogReader::collect() const
{
    QList<QByteArray> texts;
    QList<bool> cuts;
    // The service begins a new file while it runs (ServiceLog). Between two of
    // these readings that would lose the megabyte that matters most.
    ServiceLog::undisturbed([&] {
        for (const auto& path : m_files) {
            QByteArray data; // stays empty for a file that is not there
            QString why;
            bool cut = false;
            if (readEnd(path, m_owner, data, cut, why) == Found::Refused) data = "(not read: " + why.toUtf8() + ")\n";
            texts << data;
            cuts << cut;
        }
    });
    for (auto& text : texts) text = readable(text);
    // The newest text counts most, so it is measured first. Each of those
    // before it keeps a part of its own, whatever the ones after it need.
    constexpr qsizetype heading = 256;
    QByteArray result;
    for (qsizetype index = texts.size() - 1; index >= 0; --index) {
        qsizetype older = 0;
        for (qsizetype before = 0; before < index; ++before)
            if (!texts.at(before).isEmpty()) older += qMin(leastOfOlder, texts.at(before).size()) + heading;
        const auto room = whole - result.size() - heading - older;
        if (texts.at(index).isEmpty() || room <= 0) continue;
        const bool cut = cuts.at(index) || texts.at(index).size() > room;
        auto text = lastLines(texts.at(index), room, cut);
        if (!text.isEmpty() && !text.endsWith('\n')) text += '\n';
        const auto name = QFileInfo(m_files.at(index)).fileName().left(100).toUtf8();
        result.prepend("=== " + name + (cut ? " (the end of it)" : "") + " ===\n" + text);
    }
    return result.last(qMin(result.size(), whole));
}

QJsonObject ServiceLogReader::answer(QObject* client, const QJsonObject& params, QString& error)
{
    const auto value = params.value("from");
    const auto number = value.toDouble(-1);
    if (params.size() != 1 || !value.isDouble() || number < 0 || number > double(whole) || number != double(qsizetype(number))) {
        error = "Unsupported service-log parameter";
        return {};
    }
    const auto from = qsizetype(number);
    if (from == 0) {
        if (!m_reading.contains(client))
            connect(client, &QObject::destroyed, this, [this, client] { m_reading.remove(client); });
        m_reading.insert(client, collect());
    }
    const auto known = m_reading.constFind(client);
    if (known == m_reading.constEnd() || from > known->size() || insideLetter(*known, from)) {
        error = "Read the service log from its beginning";
        return {};
    }
    const QByteArray& text = *known;
    // A quote, a backslash, a tab and a line feed take two bytes in the message.
    qsizetype end = from, line = from;
    for (qsizetype taken = 0; end < text.size(); ++end) {
        const char letter = text.at(end);
        taken += letter == '"' || letter == '\\' || letter == '\n' || letter == '\t' ? 2 : 1;
        if (taken > part) break;
        if (letter == '\n') line = end + 1;
    }
    if (end < text.size()) {
        if (line > from + part / 2) end = line; // a longer line than that is cut
        else while (insideLetter(text, end)) --end;
    }
    const bool last = end >= text.size();
    const QJsonObject result{{"text", QString::fromUtf8(text.constData() + from, end - from)}, {"next", double(end)}, {"end", last}};
    if (last) {
        m_reading.remove(client);
        disconnect(client, &QObject::destroyed, this, nullptr);
    }
    return result;
}
