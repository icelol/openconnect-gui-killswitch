// SPDX-License-Identifier: GPL-2.0-or-later
// The small panel that opens from the tray / menu-bar icon. It has no logic of
// its own: the main window fills it in and receives its clicks, so the two can
// never disagree about the state of the VPN or of the kill switch.
#pragma once

#include "Appearance.h"
#include "KillSwitchToggle.h"

#include <QComboBox>
#include <QCursor>
#include <QDateTime>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPushButton>
#include <QScreen>
#include <QVBoxLayout>

class TrayPanel : public QWidget {
    Q_OBJECT
public:
    explicit TrayPanel(QWidget* parent = nullptr)
        : QWidget(parent, Qt::Popup | Qt::FramelessWindowHint)
    {
        setObjectName("trayPanel");
        setAttribute(Qt::WA_TranslucentBackground);
        setStyleSheet(Appearance::styleSheet());
        auto outer = new QVBoxLayout(this);
        outer->setContentsMargins(0, 0, 0, 0);
        auto frame = new QFrame(this);
        frame->setProperty("role", "panel");
        outer->addWidget(frame);

        auto layout = new QVBoxLayout(frame);
        layout->setContentsMargins(14, 14, 14, 12);
        layout->setSpacing(10);

        auto header = new QHBoxLayout;
        header->setSpacing(10);
        badge = new QLabel(frame);
        badge->setFixedSize(32, 32);
        title = new QLabel(frame);
        title->setObjectName("panelTitle");
        title->setProperty("role", "heading");
        subtitle = new QLabel(frame);
        subtitle->setObjectName("panelSubtitle");
        subtitle->setProperty("role", "hint");
        auto texts = new QVBoxLayout;
        texts->setSpacing(1);
        texts->addWidget(title);
        texts->addWidget(subtitle);
        header->addWidget(badge);
        header->addLayout(texts, 1);
        layout->addLayout(header);

        servers = new QComboBox(frame);
        servers->setObjectName("panelServers");
        layout->addWidget(servers);

        action = new QPushButton(frame);
        action->setObjectName("panelAction");
        action->setProperty("primary", true);
        action->setMinimumHeight(34);
        layout->addWidget(action);

        error = new QLabel(frame);
        error->setObjectName("panelError");
        error->setProperty("role", "error");
        error->setWordWrap(true);
        error->hide();
        layout->addWidget(error);

        auto protection = new QHBoxLayout;
        killSwitchLabel = new QLabel(frame);
        killSwitchLabel->setWordWrap(true);
        killSwitch = new KillSwitchToggle(frame);
        killSwitch->setObjectName("panelKillSwitch");
        killSwitch->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
        protection->addWidget(killSwitchLabel, 1);
        protection->addWidget(killSwitch);
        layout->addLayout(protection);

        details = new QLabel(frame);
        details->setObjectName("panelDetails");
        details->setProperty("role", "hint");
        details->setWordWrap(true);
        layout->addWidget(details);

        auto footer = new QHBoxLayout;
        openWindow = new QPushButton(frame);
        openWindow->setObjectName("panelOpenWindow");
        openWindow->setFlat(true);
        quit = new QPushButton(frame);
        quit->setObjectName("panelQuit");
        quit->setFlat(true);
        footer->addWidget(openWindow);
        footer->addStretch(1);
        footer->addWidget(quit);
        layout->addLayout(footer);

        setFixedWidth(300);
    }

    // Below a menu-bar icon, above a taskbar one; always fully on the screen.
    void showNear(const QRect& icon)
    {
        adjustSize();
        const QPoint anchor = icon.isValid() ? icon.center() : QCursor::pos();
        QScreen* screen = QGuiApplication::screenAt(anchor);
        if (!screen) screen = QGuiApplication::primaryScreen();
        const QRect area = screen ? screen->availableGeometry() : QRect(anchor, QSize(1, 1));
        int x = anchor.x() - width() / 2;
        x = qMax(area.left() + 8, qMin(x, area.right() - width() - 8));
        const int gap = 6;
        int y;
        if (anchor.y() < area.center().y())
            y = qMax(icon.isValid() ? icon.bottom() : anchor.y(), area.top()) + gap;
        else
            y = qMin(icon.isValid() ? icon.top() : anchor.y(), area.bottom()) - height() - gap;
        move(x, y);
        show();
        raise();
        activateWindow();
    }

    QLabel* badge;
    QLabel* title;
    QLabel* subtitle;
    QLabel* error;
    QLabel* killSwitchLabel;
    QLabel* details;
    QComboBox* servers;
    QPushButton* action;
    KillSwitchToggle* killSwitch;
    QPushButton* openWindow;
    QPushButton* quit;

    // A click on the tray icon first closes the open panel (a click outside a
    // popup) and then reports the click; this tells the two apart.
    qint64 hiddenAt = 0;

signals:
    void shown();

protected:
    void hideEvent(QHideEvent* event) override
    {
        hiddenAt = QDateTime::currentMSecsSinceEpoch();
        QWidget::hideEvent(event);
    }
    void showEvent(QShowEvent* event) override
    {
        QWidget::showEvent(event);
        emit shown();
    }
    void keyPressEvent(QKeyEvent* event) override
    {
        if (event->key() == Qt::Key_Escape) hide();
        else QWidget::keyPressEvent(event);
    }
};
