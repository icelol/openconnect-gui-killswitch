// SPDX-License-Identifier: GPL-2.0-or-later
// One setting as the user sees it: a title, the control, and under them a
// sentence in plain language saying what the setting does. Used by the
// application settings and by the per-server settings, so every option is
// explained in the same place and in the same way.
#pragma once

#include <QBoxLayout>
#include <QFrame>
#include <QLabel>
#include <QString>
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
