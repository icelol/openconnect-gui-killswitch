// SPDX-License-Identifier: GPL-2.0-or-later
// The page "Block outside the office" of the application settings: how it
// closes, the trial that closes nothing, and what this computer knows of the
// office. The mode itself is chosen in the main window. Where the office is not
// set up the page has only the way to set it up.
#pragma once

#include "Lang.h"
#include "OfficeNetworkDialog.h"
#include "OfficeView.h"
#include "SettingRow.h"

#include <QButtonGroup>
#include <QCheckBox>
#include <QJsonObject>
#include <QPushButton>
#include <QVBoxLayout>

class OfficeSettings : public QWidget {
public:
    explicit OfficeSettings(const OfficeView::State& state, QWidget* parent = nullptr)
        : QWidget(parent), m_before(state), m_file(OfficeNetwork::backend().installed()),
          // A service without an office, and no file it may read in a moment: there
          // is no mode a file could end. Without an answer nobody said the mode.
          m_now{state.mode, state.observe, state.waiting, state.answered && !state.available && !m_file}
    {
        using Lang::t;
        auto column = new QVBoxLayout(this);
        column->setSpacing(2);
        if (!state.available) {
            addNetwork(column);
            column->addStretch(1);
            return;
        }
        const bool outside = state.mode == QLatin1String("outside");

        column->addWidget(SettingRow::sectionTitle(t("How it closes", "Как закрывать"), this));
        column->addSpacing(4);
        auto ways = new QButtonGroup(this);
        QString exceptionHelp = t("Outside the office the system itself keeps the internet closed, even if the service has stopped.",
            "Вне офиса закрывает сама система, даже если служба остановлена.");
#ifdef Q_OS_MACOS
        exceptionHelp += QLatin1Char(' ') + t("iCloud Private Relay does not work then.", "Частный узел iCloud при этом не работает.");
#endif
        exception = SettingRow::option(t("Always closed, the office is the exception", "Закрыто всегда, офис — исключение"),
            exceptionHelp, column, this);
        exception->setObjectName("officeMethod_exception");
        column->addSpacing(8);
        watch = SettingRow::option(t("Close on leaving the office", "Закрывать при уходе из офиса"),
            t("There are no rules in the office. A second connection, a phone for example, closes the office network as well.",
                "В офисе правил нет. Второе подключение, например телефон, закрывает и офисную сеть."),
            column, this);
        watch->setObjectName("officeMethod_watch");
        ways->addButton(exception);
        ways->addButton(watch);
        (state.method == QLatin1String("watch") ? watch : exception)->setChecked(true);
        column->addSpacing(4);

        observe = new QCheckBox(this);
        observe->setObjectName("officeObserveBox");
        observe->setChecked(state.observe && !outside);
        QString observeHelp = t("The application only writes down where it would have closed the internet, and closes nothing.",
            "Программа только записывает, где закрыла бы интернет, и ничего не закрывает.");
        if (outside) observeHelp += QLatin1Char(' ') + t("Not possible while the mode “Outside the office” is chosen.",
            "Недоступна, пока выбран режим «Вне офиса».");
        else if (state.wouldClose > 0) observeHelp += QLatin1Char(' ') + t("Written down so far: %1.", "Записано случаев: %1.").arg(state.wouldClose);
        column->addWidget(SettingRow::create(t("Trial record", "Пробная запись"), observeHelp, observe, false, false, this));

        journal = new QPushButton(t("Show…", "Показать…"), this);
        journal->setObjectName("officeJournalButton");
        journal->setAutoDefault(false);
        column->addWidget(SettingRow::create(t("Journal", "Журнал"),
            t("When and why the internet was closed and opened on this computer.",
                "Когда и почему интернет закрывался и открывался на этом компьютере."), journal, false, false, this));

        if (state.locked) {
            // Says why nothing above can be changed.
            for (auto button : {exception, watch}) button->setEnabled(false);
            auto why = new QLabel(t("These settings are managed by the administrator.", "Эти настройки задаёт администратор."), this);
            why->setObjectName("officeLockedNote");
            why->setProperty("role", "caution");
            why->setWordWrap(true);
            column->addWidget(why);
        }
        observe->setEnabled(!state.locked && !outside);

        addNetwork(column);
        QStringList known{t("Office settings: version %1.", "Настройки офиса: версия %1.").arg(state.policyVersion),
            state.lastOffice > 0
                ? t("Office last recognised: %1.", "Последний раз офис узнан: %1.").arg(OfficeView::moment(state.lastOffice))
                : t("The office has not been recognised on this computer yet.", "На этом компьютере офис ещё ни разу не узнан.")};
        auto info = new QLabel(known.join(QLatin1Char(' ')), this);
        info->setObjectName("officeInfo");
        info->setProperty("role", "hint");
        info->setWordWrap(true);
        column->addWidget(info);
        if (!state.policyError.isEmpty()) {
            auto refused = new QLabel(OfficeView::policyProblem(state.policyError) + QStringLiteral(". ")
                + t("The settings read before stay in force.", "Действуют прежние настройки."), this);
            refused->setObjectName("officePolicyError");
            refused->setTextFormat(Qt::PlainText);
            refused->setProperty("role", "caution");
            refused->setWordWrap(true);
            column->addWidget(refused);
        }
        column->addStretch(1);
    }

    // What the person has changed, as the command "office" takes it; empty
    // when nothing was.
    QJsonObject changes() const
    {
        QJsonObject wanted;
        if (!m_before.available) return wanted;
        const auto method = watch->isChecked() ? QStringLiteral("watch") : QStringLiteral("exception");
        if (watch->isEnabled() && method != (m_before.method == QLatin1String("watch") ? QStringLiteral("watch") : QStringLiteral("exception")))
            wanted.insert("method", method);
        if (observe->isEnabled() && observe->isChecked() != m_before.observe) wanted.insert("observe", observe->isChecked());
        return wanted;
    }

    // Null where the office is not set up.
    QRadioButton* exception = nullptr;
    QRadioButton* watch = nullptr;
    QCheckBox* observe = nullptr;
    QPushButton* journal = nullptr;
    QPushButton* change = nullptr;

private:
    // The office network as its file has it, and the window that changes it.
    void addNetwork(QVBoxLayout* column)
    {
        using Lang::t;
        column->addWidget(SettingRow::sectionTitle(t("Office network", "Офисная сеть"), this));
        change = new QPushButton(this);
        change->setObjectName("officeNetworkButton");
        change->setAutoDefault(false);
        auto line = new QHBoxLayout;
        line->setSpacing(12);
        auto said = new QLabel(this);
        said->setObjectName("officeNetworkSummary");
        said->setTextFormat(Qt::PlainText); // records are what somebody has typed
        said->setProperty("role", "hint");
        said->setWordWrap(true);
        line->addWidget(said, 1);
        line->addWidget(change, 0, Qt::AlignTop);
        column->addLayout(line);
        auto news = new QLabel(this);
        news->setObjectName("officeNetworkNews");
        news->setProperty("role", "muted");
        news->setWordWrap(true);
        news->hide();
        column->addWidget(news);
        const auto show = [this, said] {
            const auto backend = OfficeNetwork::backend();
            const auto installed = backend.installed();
            follow(installed);
            said->setText(!installed && m_before.available
                ? t("The file is gone; the service goes by what it has read last.", "Файла нет; служба действует по тому, что прочла последним.")
                : OfficeNetwork::summary(installed, backend.brought()).join(QLatin1Char('\n')));
            const bool locked = m_before.locked || Office::Draft::of(installed.value_or(QByteArray())).rest().value(QLatin1String("locked")).toBool();
            change->setText(locked ? t("Show…", "Показать…") : installed ? t("Change…", "Изменить…") : t("Set up…", "Настроить…"));
        };
        show();
        connect(change, &QPushButton::clicked, this, [this, show, news] {
            show(); // a file may have come by another way
            auto window = new OfficeNetworkDialog(m_now, m_before.locked, this);
            window->setAttribute(Qt::WA_DeleteOnClose);
            window->setModal(true);
            connect(window, &QDialog::accepted, this, [show, news, window] {
                show();
                news->setText(window->news());
                news->show();
            });
            window->show();
        });
    }

    // The service reads a new file while this page stays open. A mode that
    // comes by a file waits for its first proof.
    void follow(const std::optional<QByteArray>& installed)
    {
        if (installed == m_file) return;
        const auto after = OfficeNetwork::wishesOf(installed.value_or(QByteArray()), m_now);
        if (!after) return; // gone or refused: what was read last stays in force, also when it comes back
        m_file = installed;
        const auto outside = QStringLiteral("outside");
        m_now.waiting = after->mode == outside && (m_now.mode != outside || m_now.waiting);
        m_now.mode = after->mode;
        m_now.trial = after->trial;
    }

    const OfficeView::State m_before;
    std::optional<QByteArray> m_file; // the last one m_now goes by
    Office::ModeNow m_now;            // the mode in force, with what the files since then do to it
};
