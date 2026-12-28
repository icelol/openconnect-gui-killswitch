// SPDX-License-Identifier: GPL-2.0-or-later
// "Make a report": says what will be in it, collects it, puts one ZIP file on
// the desktop and shows it there. Nothing is sent anywhere.
#pragma once

#include "ReportMaker.h"

#include <QDialog>
#include <functional>

class QLabel;
class QProgressBar;
class QPushButton;

class ReportDialog : public QDialog {
    Q_OBJECT
public:
    ReportDialog(NetworkClient* client, const ReportMaker::Window& window, QWidget* parent = nullptr);

    // The place the file goes to, the way a folder is opened with it, and the
    // question for another place: tests bring their own.
    ReportMaker::Places places;
    QString folder;
    std::function<void(const QString& file)> reveal;
    std::function<QString(const QString& name)> askWhere;

    QLabel* text;
    QLabel* note;
    QProgressBar* progress;
    QPushButton* saveButton;
    QPushButton* closeButton;

private:
    void begin();
    void collected();
    bool write(const QString& path, const QByteArray& data, QString& error);
    void say(const QString& what, const QString& more, bool failed);

    NetworkClient* m_client;
    const ReportMaker::Window m_window;
    ReportMaker* m_maker = nullptr;
    QString m_file;
};
