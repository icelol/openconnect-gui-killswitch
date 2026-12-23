// SPDX-License-Identifier: GPL-2.0-or-later
// The question for a password (or another secret) of the VPN sign-in: what
// the plain input window showed, and under the field an offer to remember the
// password, with one line saying what that means. The offer is there only
// when the main window says it may be made; it is never ticked beforehand.
//
// The window keeps no logic of the sign-in. It hands the typed text out once
// and empties its field.
#pragma once

#include "Appearance.h"
#include "Lang.h"
#include "SavedPassword.h"

#include <QCheckBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

class SecretPrompt : public QDialog {
public:
    // `text` comes from the VPN server and is shown as plain text. `note` is a
    // line of the application itself, shown above it.
    SecretPrompt(const QString& title, const QString& text, bool offerRemember, const QString& note = {},
        QWidget* parent = nullptr)
        : QDialog(parent)
    {
        setObjectName("secretPrompt");
        setWindowTitle(title);
        setWindowModality(Qt::NonModal);
        setStyleSheet(Appearance::styleSheet());
        auto column = new QVBoxLayout(this);
        column->setSpacing(8);

        if (!note.isEmpty()) {
            noteLabel = new QLabel(note, this);
            noteLabel->setObjectName("secretNote");
            noteLabel->setTextFormat(Qt::PlainText);
            noteLabel->setProperty("role", "error");
            noteLabel->setWordWrap(true);
            column->addWidget(noteLabel);
        }

        label = new QLabel(text, this);
        label->setObjectName("secretLabel");
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        column->addWidget(label);

        edit = new QLineEdit(this);
        edit->setObjectName("secretEdit");
        edit->setEchoMode(QLineEdit::Password);
        edit->setMaxLength(4096);
        // The field is named for a screen reader. The line above is not made
        // its "buddy": a label with one reads "&" in its text as the mark of
        // a shortcut and drops it, and this text is the server's own.
        edit->setAccessibleName(text);
        column->addWidget(edit);

        if (offerRemember) {
            remember = new QCheckBox(Lang::t("Remember the password", "Запомнить пароль"), this);
            remember->setObjectName("secretRemember");
            remember->setChecked(false);
            hint = new QLabel(SavedPassword::explanation(), this);
            hint->setObjectName("secretRememberHint");
            hint->setProperty("role", "hint");
            hint->setWordWrap(true);
            remember->setAccessibleDescription(hint->text());
            column->addSpacing(2);
            column->addWidget(remember);
            column->addWidget(hint);
        }

        buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
        buttons->setObjectName("secretButtons");
        buttons->button(QDialogButtonBox::Ok)->setText(Lang::t("OK", "OK"));
        buttons->button(QDialogButtonBox::Cancel)->setText(Lang::t("Cancel", "Отмена"));
        connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        column->addSpacing(4);
        column->addWidget(buttons);

        // As wide as the plain input window was, and as tall as its lines
        // need at that width: a size hint does not count wrapped lines.
        setFixedWidth(380);
        fitHeight();
        edit->setFocus();
    }

    bool rememberChecked() const { return remember && remember->isChecked(); }

    // The typed text in a buffer of the caller's own; the field is emptied, so
    // the caller's copy is the one that is left to wipe.
    QString takeSecret()
    {
        QString typed = edit->text();
        QString own(typed.constData(), typed.size());
        edit->setText({});         // the field lets go of its buffer...
        typed.fill(QChar(0));      // ...which is then ours alone to wipe
        return own;
    }

    void fitHeight()
    {
        layout()->activate();
        const int height = layout()->hasHeightForWidth() ? layout()->totalHeightForWidth(width())
                                                         : layout()->totalSizeHint().height();
        if (height > 0) setFixedHeight(height);
    }

    QLabel* noteLabel = nullptr;
    QLabel* label = nullptr;
    QLineEdit* edit = nullptr;
    QCheckBox* remember = nullptr; // null when the offer is not made
    QLabel* hint = nullptr;
    QDialogButtonBox* buttons = nullptr;
};
