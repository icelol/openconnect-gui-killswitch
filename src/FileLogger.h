#pragma once

#include "spdlog/sinks/rotating_file_sink.h"

#include <QObject>
#include <QStandardPaths>

#include "logger.h"

class FileLogger : public QObject {
    Q_OBJECT
public:
    explicit FileLogger(QObject* parent = nullptr,
        const QString& logPath = {},
        const size_t logSize = 1024 * 1024,
        const size_t logCount = 2);
    ~FileLogger();
    bool available() const { return bool(m_logger); }
    // The log of this person: where it lies, and the file that is written now
    // with the one before it, the older first.
    static QString systemDirectory();
    static QStringList newestFiles(const QString& directory = systemDirectory());
    FileLogger(const FileLogger&) = delete;
    FileLogger& operator=(const FileLogger&) = delete;
    FileLogger(FileLogger&&) = delete;
    FileLogger& operator=(FileLogger&&) = delete;

signals:

public slots:

private slots:
    void addLogMessage(const Logger::Message& message);

private:
    QString m_logPath;
    size_t m_logSize;
    size_t m_logCount;

    std::shared_ptr<spdlog::logger> m_logger;
};
