// SPDX-License-Identifier: GPL-2.0-or-later
// The window that changes office.json: the name servers and the records by
// which the office is recognised, the company's own networks. It checks what is
// typed, asks the servers on request, and has the program itself install the
// file with the rights of an administrator.
#pragma once

#include "OfficeNetwork.h"

#include <QDialog>
#include <QList>

#include <memory>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QScrollArea;
class QSpinBox;
class QVBoxLayout;

class OfficeNetworkDialog : public QDialog {
    Q_OBJECT
public:
    // "locked": the service holds a file that must not be changed here, also
    // when the one on the disk does not say so any more.
    // "now": the mode in force, where the page was told. With it the window
    // says what a file does to this computer, and asks before a mode that
    // closes ends; without it, it asks wherever that may be so.
    OfficeNetworkDialog(const Office::ModeNow& now, bool locked, QWidget* parent = nullptr);
    explicit OfficeNetworkDialog(bool locked, QWidget* parent = nullptr) : OfficeNetworkDialog(Office::ModeNow(), locked, parent) {}
    ~OfficeNetworkDialog() override;

    // The fields as they are now.
    Office::Draft draft() const;
    // What "Save" would install.
    QByteArray contents() const;
    // After it was accepted: what is in place now, and what follows for the mode.
    QString news() const { return m_news; }

public slots:
    // Takes a ready file into the window; nothing is installed yet.
    void takeFile(const QString& path);
    void checkNow();
    void save();
    void putBack();
    // Not while the system is asking for the rights: the answer belongs here.
    void reject() override;

protected:
    void resizeEvent(QResizeEvent* event) override;

private:
    struct Row {
        QWidget* box;
        QLineEdit* name;
        QComboBox* type;
        QLineEdit* value;
        QPushButton* remove;
        QLabel* note;
    };
    void addRow(const Office::Draft::Line& line);
    void fill(const Office::Draft& draft);
    void edited();
    void judge(bool strict);
    void setBusy(bool busy);
    void setMessage(const QString& text, const char* role);
    void setAnswers(const QString& text);
    void orderFields();
    // Before a mode that closes ends: "yes" goes on, everything else leaves it as it is.
    void askFirst(const QString& name, const QString& what, const QString& yes, const Office::Wishes& after, const std::function<void()>& goOn);
    void saveNow(const QByteArray& wanted);
    void putBackNow();
    // "inPlace": the file this window wanted is the installed one. "exchanged":
    // the file the command was to take is no longer the one the window described.
    void run(const QStringList& arguments, const QByteArray& file, bool putBack, const std::function<bool()>& inPlace, const std::function<bool()>& exchanged);

    const OfficeNetwork::Backend m_backend;
    const Office::ModeNow m_now;
    const std::optional<QByteArray> m_installed, m_brought;
    const std::shared_ptr<std::atomic<bool>> m_cancelled;
    bool m_locked;
    bool m_busy = false, m_filling = false;
    bool m_judged = false; // "Save" or "Check" was tried: errors follow the typing from then on
    QByteArray m_chosen;   // a ready file as it was chosen
    QString m_news;
    Office::Draft m_base;  // where the fields that are not shown come from

    QScrollArea* m_page;
    QPlainTextEdit* m_names;
    QLabel* m_namesNote;
    QVBoxLayout* m_rowColumn;
    QList<Row> m_rows;
    QPushButton* m_add;
    QLabel* m_recordsNote;
    QPlainTextEdit* m_networks;
    QLabel* m_networksNote;
    QSpinBox* m_days;
    QComboBox* m_method;
    QLabel* m_rest;
    QPushButton* m_check;
    QScrollArea* m_answersPlace;
    QLabel* m_answers;
    QLabel* m_message;
    QLabel* m_broughtNote;
    QLabel* m_saving;
    QPushButton *m_file, *m_back, *m_save, *m_cancel;
};
