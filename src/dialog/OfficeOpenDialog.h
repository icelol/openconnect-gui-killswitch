// SPDX-License-Identifier: GPL-2.0-or-later
// The question behind "Open without VPN…": what for, and with that for how
// long. Every opening ends by itself, and the window says when.
//
// It only asks. The main window sends the command, and the window stays until
// the service has carried it out: an error is read where the button was.
#pragma once

#include "Appearance.h"
#include "Lang.h"
#include "SettingRow.h"

#include <QButtonGroup>
#include <QDialog>
#include <QDialogButtonBox>
#include <QPushButton>

class OfficeOpenDialog : public QDialog {
    Q_OBJECT
public:
    // What the service writes down, and how long it opens.
    struct Reason { const char* name; int minutes; };
    static constexpr Reason reasons[] = {{"portal", 15}, {"vpn", 60}, {"client", 480}, {"other", 60}};

    explicit OfficeOpenDialog(QWidget* parent = nullptr) : QDialog(parent)
    {
        using Lang::t;
        setObjectName("officeOpenDialog");
        setWindowTitle(t("Open the internet without VPN", "Открыть интернет без VPN"));
        setWindowModality(Qt::NonModal);
        setStyleSheet(Appearance::styleSheet());
        auto column = new QVBoxLayout(this);
        column->setSpacing(2);

        const QString titles[] = {
            t("To sign in to the Wi-Fi of a hotel, airport or train", "Войти в Wi-Fi гостиницы, аэропорта, поезда"),
            t("The VPN does not connect", "VPN не подключается"),
            t("I am at another company, the VPN does not work there", "Я в чужом офисе, VPN там не работает"),
            t("Something else", "Другое")};
        const QString lengths[] = {t("15 minutes", "15 минут"), t("1 hour", "1 час"),
            t("until the network changes, 8 hours at most", "до смены сети, не дольше 8 часов"), t("1 hour", "1 час")};
        group = new QButtonGroup(this);
        for (int index = 0; index < 4; ++index) {
            auto option = SettingRow::option(titles[index], lengths[index], column, this);
            option->setObjectName(QStringLiteral("openReason_") + QLatin1String(reasons[index].name));
            group->addButton(option, index);
            column->addSpacing(8);
        }

        auto note = new QLabel(t("Closes by itself: when the time is up, the network changes, the computer restarts or the VPN connects.",
            "Закроется сам: когда выйдет время, сменится сеть, перезагрузится компьютер или подключится VPN."), this);
        note->setObjectName("openNote");
        note->setProperty("role", "muted");
        note->setWordWrap(true);
        column->addWidget(note);

        error = new QLabel(this);
        error->setObjectName("openError");
        error->setTextFormat(Qt::PlainText);
        error->setProperty("role", "error");
        error->setWordWrap(true);
        error->setContentsMargins(0, 8, 0, 0);
        error->hide();
        column->addWidget(error);

        auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
        open = buttons->button(QDialogButtonBox::Ok);
        open->setObjectName("openButton");
        open->setText(t("Open", "Открыть"));
        open->setEnabled(false); // nothing is chosen beforehand: the journal should hold the real reason
        buttons->button(QDialogButtonBox::Cancel)->setText(t("Cancel", "Отмена"));
        column->addSpacing(12);
        column->addWidget(buttons);
        connect(group, &QButtonGroup::idToggled, this, [this] { open->setEnabled(group->checkedId() >= 0); });
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, this, [this] {
            const int index = group->checkedId();
            if (index < 0) return;
            setWaiting(true);
            emit openWanted(QString::fromLatin1(reasons[index].name), reasons[index].minutes);
        });

        setFixedWidth(400);
        fitHeight();
        group->button(0)->setFocus();
    }

    // An opening that is made longer keeps its reason unless another is chosen.
    void choose(const QString& reason)
    {
        for (int index = 0; index < 4; ++index)
            if (reason == QLatin1String(reasons[index].name)) group->button(index)->setChecked(true);
    }

    // The command was not carried out: the text of the service, and another try.
    void setError(const QString& text)
    {
        setWaiting(false);
        error->setText(text);
        error->setVisible(!text.isEmpty());
        fitHeight();
    }

    QButtonGroup* group;
    QLabel* error;
    QPushButton* open;

signals:
    void openWanted(const QString& reason, int minutes);

private:
    void setWaiting(bool waiting)
    {
        for (auto button : group->buttons()) button->setEnabled(!waiting);
        open->setEnabled(!waiting && group->checkedId() >= 0);
    }
    // As in SecretPrompt: a size hint does not count wrapped lines.
    void fitHeight()
    {
        layout()->activate();
        const int height = layout()->hasHeightForWidth() ? layout()->totalHeightForWidth(width())
                                                         : layout()->totalSizeHint().height();
        if (height > 0) setFixedHeight(height);
    }
};
