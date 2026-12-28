// SPDX-License-Identifier: GPL-2.0-or-later
// One setting as the user sees it: a title, the control, and under them a
// sentence in plain language saying what the setting does. Used by the
// application settings and by the per-server settings, so every option is
// explained in the same place and in the same way.
#pragma once

#include <QBoxLayout>
#include <QFrame>
#include <QLabel>
#include <QRadioButton>
#include <QString>
#include <QStyle>
#include <QStyleOptionButton>
#include <QVBoxLayout>
#include <QWidget>

namespace SettingRow {

// `control` sits to the right of the title unless `wide` puts it on its own line.
inline QWidget* create(const QString& title, const QString& help, QWidget* control,
    bool wide = false, bool caution = false, QWidget* parent = nullptr)
{
    auto row = new QWidget(parent);
    auto column = new QVBoxLayout(row);
    column->setContentsMargins(0, 6, 0, 6);
    column->setSpacing(3);

    auto titleLabel = new QLabel(title, row);
    titleLabel->setWordWrap(true);
    titleLabel->setBuddy(control);
    control->setAccessibleName(title);
    control->setAccessibleDescription(help);
    control->setToolTip(help);

    if (wide) {
        column->addWidget(titleLabel);
        column->addWidget(control);
    } else {
        auto line = new QHBoxLayout;
        line->setSpacing(12);
        line->addWidget(titleLabel, 1);
        line->addWidget(control, 0, Qt::AlignRight | Qt::AlignVCenter);
        column->addLayout(line);
    }

    auto helpLabel = new QLabel(help, row);
    helpLabel->setObjectName(QStringLiteral("settingHelp"));
    helpLabel->setWordWrap(true);
    helpLabel->setProperty("role", caution ? "caution" : "hint");
    column->addWidget(helpLabel);
    return row;
}

// One of several: a radio button, and under its words (not under its circle)
// the sentence that explains it.
inline QRadioButton* option(const QString& title, const QString& help, QBoxLayout* column, QWidget* parent)
{
    auto button = new QRadioButton(title, parent);
    button->setAccessibleDescription(help);
    auto helpLabel = new QLabel(help, parent);
    helpLabel->setObjectName(QStringLiteral("settingHelp"));
    helpLabel->setWordWrap(true);
    helpLabel->setProperty("role", "hint");
    QStyleOptionButton look;
    look.initFrom(button);
    look.rect = QRect(QPoint(), button->sizeHint());
    helpLabel->setContentsMargins(button->style()->subElementRect(QStyle::SE_RadioButtonContents, &look, button).left(), 0, 0, 0);
    column->addWidget(button);
    column->addWidget(helpLabel);
    return button;
}

inline QLabel* sectionTitle(const QString& text, QWidget* parent = nullptr)
{
    auto label = new QLabel(text, parent);
    label->setProperty("role", "heading");
    label->setContentsMargins(0, 10, 0, 0);
    return label;
}

inline QFrame* separator(QWidget* parent = nullptr)
{
    auto line = new QFrame(parent);
    line->setFrameShape(QFrame::HLine);
    line->setFrameShadow(QFrame::Sunken);
    return line;
}

} // namespace SettingRow
