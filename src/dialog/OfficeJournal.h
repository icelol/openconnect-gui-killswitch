// SPDX-License-Identifier: GPL-2.0-or-later
// What the mode "outside the office" did on this computer: when, what, and on
// which connection, the newest first. For support, so everything can be copied.
#pragma once

#include "Appearance.h"
#include "Lang.h"
#include "OfficeView.h"

#include <QClipboard>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QGuiApplication>
#include <QHash>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QLocale>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

class OfficeJournal : public QDialog {
public:
    // `heading` begins the copied text: the program and its version.
    explicit OfficeJournal(const QString& heading, QWidget* parent = nullptr) : QDialog(parent), m_heading(heading)
    {
        using Lang::t;
        setObjectName("officeJournalDialog");
        setWindowTitle(t("Journal of blocking outside the office", "Журнал блокировки вне офиса"));
        // A line that is wrapped keeps its distance to the next one.
        setStyleSheet(Appearance::styleSheet() + QStringLiteral("QTableView::item { padding: 2px 3px; }"));
        auto column = new QVBoxLayout(this);
        table = new QTableWidget(0, 3, this);
        table->setObjectName("officeJournalTable");
        table->setHorizontalHeaderLabels({t("Time", "Время"), t("What happened", "Что произошло"), t("Connection", "Подключение")});
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setShowGrid(false);
        table->setWordWrap(true);
        table->setTabKeyNavigation(false);
        table->verticalHeader()->hide();
        auto header = table->horizontalHeader();
        header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        header->setHighlightSections(false);
        header->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        header->setSectionResizeMode(1, QHeaderView::Stretch);
        header->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        // Another width wraps the lines differently. Queued: all columns have
        // their new width then.
        connect(header, &QHeaderView::sectionResized, table, &QTableWidget::resizeRowsToContents, Qt::QueuedConnection);
        column->addWidget(table, 1);
        // Stands where the table would be while there is nothing to show in it.
        note = new QLabel(t("Reading the journal…", "Журнал загружается…"), this);
        note->setObjectName("officeJournalNote");
        note->setProperty("role", "muted");
        note->setAlignment(Qt::AlignCenter);
        note->setWordWrap(true);
        column->addWidget(note, 1);
        table->hide();

        auto buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        buttons->button(QDialogButtonBox::Close)->setText(t("Close", "Закрыть"));
        copy = buttons->addButton(t("Copy", "Скопировать"), QDialogButtonBox::ActionRole);
        copy->setObjectName("officeJournalCopy");
        copy->setEnabled(false);
        connect(copy, &QPushButton::clicked, this, [this] { QGuiApplication::clipboard()->setText(m_text); });
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        column->addWidget(buttons);
        resize(680, 420);
    }

    // As the service sends them: the oldest first.
    void setEntries(const QJsonArray& entries)
    {
        QStringList lines{m_heading};
        table->setRowCount(0);
        QJsonObject before;
        QHash<QString, QString> names; // the system is asked once for each, not three hundred times
        for (const auto& value : entries) {
            const auto entry = value.toObject();
            const auto text = OfficeView::journalText(entry, before);
            before = entry;
            if (text.isEmpty()) continue;
            const auto time = QDateTime::fromSecsSinceEpoch(qint64(entry.value("t").toDouble()));
            const auto link = entry.value("link").toString();
            if (!names.contains(link)) names.insert(link, OfficeView::connectionName(link));
            const auto name = names.value(link);
            table->insertRow(0);
            const QString cells[] = {Lang::russian() ? time.toString(QStringLiteral("dd.MM HH:mm:ss"))
                                                     : QLocale::c().toString(time, QStringLiteral("d MMM HH:mm:ss")), text, name};
            for (int cell = 0; cell < 3; ++cell) {
                auto item = new QTableWidgetItem(cells[cell]);
                item->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
                table->setItem(0, cell, item);
            }
            // For support also the name the system uses, and the mark that
            // tells one network from another without naming it.
            const auto network = entry.value("network").toString();
            lines << QStringList{time.toString(Qt::ISODate), text, link == name ? name : name + QStringLiteral(" (%1)").arg(link),
                network}.join(QLatin1Char('\t')).trimmed();
        }
        m_text = lines.join(QLatin1Char('\n'));
        const bool any = table->rowCount() > 0;
        note->setText(Lang::t("Nothing has been written down yet.", "Записей пока нет."));
        note->setVisible(!any);
        table->setVisible(any);
        QMetaObject::invokeMethod(table, &QTableWidget::resizeRowsToContents, Qt::QueuedConnection);
        copy->setEnabled(any);
    }

    void setError(const QString& text)
    {
        note->setText(text);
        note->show();
        table->hide();
    }

    QTableWidget* table;
    QLabel* note;
    QPushButton* copy;

private:
    const QString m_heading;
    QString m_text;
};
