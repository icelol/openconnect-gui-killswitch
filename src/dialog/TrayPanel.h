// SPDX-License-Identifier: GPL-2.0-or-later
// The small panel that opens from the tray / menu-bar icon. It has no logic of
// its own: the main window fills it in and receives its clicks, so the two can
// never disagree about the state of the VPN or of the kill switch.
#pragma once

#include "Appearance.h"
#include "KillSwitchToggle.h"
#include "OfficeChoice.h"
#include "PowerButton.h"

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
#include <QStyleOptionComboBox>
#include <QStylePainter>
#include <QTextLayout>
#include <QVBoxLayout>

// The server selector of the panel. A name longer than the field ends in an
// ellipsis instead of being cut in the middle of a letter.
class ElidedComboBox : public QComboBox {
public:
    using QComboBox::QComboBox;
protected:
    void paintEvent(QPaintEvent*) override
    {
        QStylePainter painter(this);
        QStyleOptionComboBox option;
        initStyleOption(&option);
        const QRect field = style()->subControlRect(QStyle::CC_ComboBox, &option, QStyle::SC_ComboBoxEditField, this);
        option.currentText = fontMetrics().elidedText(option.currentText, Qt::ElideRight, qMax(20, field.width() - 6));
        painter.drawComplexControl(QStyle::CC_ComboBox, option);
        painter.drawControl(QStyle::CE_ComboBoxLabel, option);
    }
};

class TrayPanel : public QWidget {
    Q_OBJECT
public:
    explicit TrayPanel(QWidget* parent = nullptr)
        : QWidget(parent, Qt::Popup | Qt::FramelessWindowHint)
    {
        setObjectName("trayPanel");
        setAttribute(Qt::WA_TranslucentBackground);
        // The panel is placed by its own arithmetic (showNear). Next to the
        // notch of a MacBook the layout would otherwise be pushed down inside a
        // window that stays the same size, and its lower part would be cut off.
        setAttribute(Qt::WA_ContentsMarginsRespectsSafeArea, false);
        setStyleSheet(Appearance::styleSheet());
        auto outer = new QVBoxLayout(this);
        outer->setContentsMargins(0, 0, 0, 0);
        auto frame = new QFrame(this);
        frame->setProperty("role", "panel");
        outer->addWidget(frame);

        auto layout = new QVBoxLayout(frame);
        layout->setContentsMargins(14, 12, 14, 10);
        layout->setSpacing(10);

        // The way to the main window comes first: an ordinary push button of
        // the system, the default one of the panel, so Return opens the window.
        openWindow = new QPushButton(frame);
        openWindow->setObjectName("panelOpenWindow");
        openWindow->setAutoDefault(true);
        openWindow->setDefault(true);
        openWindow->setFocusPolicy(Qt::StrongFocus);
        openWindow->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        layout->addWidget(openWindow);

        // The same round button as in the main window, smaller.
        auto header = new QHBoxLayout;
        header->setSpacing(10);
        action = new PowerButton(frame);
        action->setObjectName("panelAction");
        action->setDiameter(52);
        title = new QLabel(frame);
        title->setObjectName("panelTitle");
        title->setProperty("role", "heading");
        subtitle = new QLabel(frame);
        subtitle->setObjectName("panelSubtitle");
        subtitle->setProperty("role", "hint");
        subtitle->setWordWrap(true);
        auto texts = new QVBoxLayout;
        texts->setSpacing(1);
        texts->addStretch(1);
        texts->addWidget(title);
        texts->addWidget(subtitle);
        texts->addStretch(1);
        header->addWidget(action);
        header->addLayout(texts, 1);
        layout->addLayout(header);

        servers = new ElidedComboBox(frame);
        servers->setObjectName("panelServers");
        servers->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        servers->setMinimumContentsLength(12);
        layout->addWidget(servers);

        // An error looks here as it does in the window: a card. The panel is
        // small, so a long message is cut after a few lines; the window has
        // all of it.
        errorCard = new QFrame(frame);
        errorCard->setObjectName("panelErrorCard");
        auto errorLayout = new QVBoxLayout(errorCard);
        errorLayout->setContentsMargins(10, 8, 10, 8);
        error = new QLabel(errorCard);
        error->setObjectName("panelError");
        error->setProperty("role", "error");
        error->setWordWrap(true);
        errorLayout->addWidget(error);
        errorCard->hide();
        layout->addWidget(errorCard);

        auto protection = new QHBoxLayout;
        killSwitchLabel = new QLabel(frame);
        killSwitchLabel->setWordWrap(true);
        killSwitch = new KillSwitchToggle(frame);
        killSwitch->setObjectName("panelKillSwitch");
        killSwitch->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
        protection->addWidget(killSwitchLabel, 1);
        protection->addWidget(killSwitch);
        // Where the office is set up, three positions take the place of the
        // switch, on a line of their own; a mode the administrator has set is
        // only named.
        modeText = new QLabel(frame);
        modeText->setObjectName("panelOfficeModeText");
        modeText->setProperty("role", "hint");
        modeText->hide();
        protection->addWidget(modeText);
        layout->addLayout(protection);
        choice = new OfficeChoice(frame);
        choice->setObjectName("panelOfficeChoice");
        choice->hide();
        layout->addWidget(choice);

        details = new QLabel(frame);
        details->setObjectName("panelDetails");
        details->setProperty("role", "hint");
        details->setWordWrap(true);
        layout->addWidget(details);

        // The question asked before the network is closed with no way to the VPN yet.
        confirm = new QFrame(frame);
        confirm->setObjectName("panelConfirm");
        auto confirmLayout = new QVBoxLayout(confirm);
        confirmLayout->setContentsMargins(10, 8, 10, 8);
        confirmLayout->setSpacing(8);
        confirmText = new QLabel(confirm);
        confirmText->setObjectName("panelConfirmText");
        confirmText->setWordWrap(true);
        confirmLayout->addWidget(confirmText);
        auto confirmButtons = new QHBoxLayout;
        confirmCancel = new QPushButton(confirm);
        confirmCancel->setObjectName("panelConfirmCancel");
        confirmCancel->setProperty("role", "quiet");
        confirmOn = new QPushButton(confirm);
        confirmOn->setObjectName("panelConfirmOn");
        confirmOn->setProperty("primary", true);
        // The layout keeps its distance from what is drawn: the native style
        // reserves a margin around a push button that a styled one does not use.
        for (auto button : {confirmCancel, confirmOn}) button->setAttribute(Qt::WA_LayoutUsesWidgetRect);
        confirmButtons->addStretch(1);
        confirmButtons->addWidget(confirmCancel);
        confirmButtons->addWidget(confirmOn);
        confirmLayout->addLayout(confirmButtons);
        confirm->hide();
        layout->addWidget(confirm);

        // The way out, on screen for as long as the network is blocked.
        blockOff = new QPushButton(frame);
        blockOff->setObjectName("panelBlockOff");
        blockOff->setProperty("role", "danger");
        blockOff->setCursor(Qt::PointingHandCursor);
        blockOff->setAttribute(Qt::WA_LayoutUsesWidgetRect);
        blockOff->hide();
        layout->addWidget(blockOff);

        auto rule = new QFrame(frame);
        rule->setObjectName("panelRule");
        rule->setFixedHeight(1);
        layout->addSpacing(4);
        layout->addWidget(rule);

        // Quitting does not open the network: say so before the user quits.
        quitNote = new QLabel(frame);
        quitNote->setObjectName("panelQuitNote");
        quitNote->setProperty("role", "caution");
        quitNote->setWordWrap(true);
        quitNote->hide();
        layout->addWidget(quitNote);

        auto footer = new QHBoxLayout;
        quit = new QPushButton(frame);
        quit->setObjectName("panelQuit");
        quit->setFlat(true);
        quit->setAutoDefault(false);
        footer->addStretch(1);
        footer->addWidget(quit);
        layout->addLayout(footer);

        setFixedWidth(320);
    }

    // As tall as its lines need at the fixed width; a plain size hint does not
    // count the lines of wrapped text.
    // An open panel that sits above its icon (a taskbar at the bottom of the
    // screen) grows upwards, and no panel is left hanging over the edge.
    void fitHeight()
    {
        layout()->activate();
        const int height = layout()->hasHeightForWidth() ? layout()->totalHeightForWidth(width())
                                                         : layout()->totalSizeHint().height();
        if (height <= 0 || height == this->height()) return;
        const int bottom = y() + this->height();
        setFixedHeight(height);
        if (!isVisible() || !m_area.isValid()) return;
        int top = m_above ? bottom - height : y();
        top = qMax(m_area.top(), qMin(top, m_area.bottom() + 1 - height));
        if (top != y()) move(x(), top);
    }

    // The message, cut to the few lines the panel has room for.
    void setError(const QString& text)
    {
        const int width = this->width() - 2 * (14 + 10 + 1);
        error->setText(clamped(text, error->font(), width, 4));
        error->setToolTip(text);
        errorCard->setVisible(!text.isEmpty());
    }
    static QString clamped(const QString& text, const QFont& font, int width, int lines)
    {
        QString flowing = text;
        flowing.replace(QLatin1Char('\n'), QChar::LineSeparator);
        QTextLayout layout(flowing, font);
        QTextOption option;
        option.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
        layout.setTextOption(option);
        layout.beginLayout();
        QString result = text;
        for (int count = 1;; ++count) {
            QTextLine line = layout.createLine();
            if (!line.isValid()) break;
            line.setLineWidth(width);
            if (count == lines && line.textStart() + line.textLength() < text.size()) {
                // The last line that fits gives up its end to an ellipsis.
                // A line break in what is left begins another message: the
                // line ends there, it does not run on into that message.
                QString rest = text.mid(line.textStart());
                if (const int next = rest.indexOf(QLatin1Char('\n')); next >= 0) {
                    rest.truncate(next);
                    if (rest.endsWith(QLatin1Char('.'))) rest.chop(1); // not a full stop and an ellipsis in a row
                    rest += QChar(0x2026);
                }
                result = text.left(line.textStart())
                    + QFontMetricsF(font).elidedText(rest, Qt::ElideRight, width - 4);
                break;
            }
        }
        layout.endLayout();
        return result;
    }

    // Below a menu-bar icon, above a taskbar one; always fully on the screen.
    void showNear(const QRect& icon)
    {
        fitHeight();
        const QPoint anchor = icon.isValid() ? icon.center() : QCursor::pos();
        QScreen* screen = QGuiApplication::screenAt(anchor);
        if (!screen) screen = QGuiApplication::primaryScreen();
        const QRect area = screen ? screen->availableGeometry() : QRect(anchor, QSize(1, 1));
        m_area = screen ? area : QRect();
        int x = anchor.x() - width() / 2;
        x = qMax(area.left() + 8, qMin(x, area.right() - width() - 8));
        const int gap = 6;
        int y;
        m_above = anchor.y() >= area.center().y();
        if (!m_above)
            y = qMax(icon.isValid() ? icon.bottom() : anchor.y(), area.top()) + gap;
        else
            y = qMin(icon.isValid() ? icon.top() : anchor.y(), area.bottom()) - height() - gap;
        y = qMax(area.top(), y);
        move(x, y);
        show();
        raise();
        activateWindow();
    }

    PowerButton* action;
    QLabel* title;
    QLabel* subtitle;
    QLabel* error;
    QLabel* killSwitchLabel;
    QLabel* modeText;
    QLabel* details;
    QLabel* confirmText;
    QLabel* quitNote;
    QFrame* confirm;
    QFrame* errorCard;
    QComboBox* servers;
    KillSwitchToggle* killSwitch;
    OfficeChoice* choice;
    QPushButton* confirmOn;
    QPushButton* confirmCancel;
    QPushButton* blockOff;
    QPushButton* openWindow;
    QPushButton* quit;

    // A click on the tray icon first closes the open panel (a click outside a
    // popup) and then reports the click; this tells the two apart.
    qint64 hiddenAt = 0;

signals:
    void shown();
    void hidden();

protected:
    void hideEvent(QHideEvent* event) override
    {
        hiddenAt = QDateTime::currentMSecsSinceEpoch();
        QWidget::hideEvent(event);
        emit hidden();
    }
    void showEvent(QShowEvent* event) override
    {
        QWidget::showEvent(event);
        // The keyboard starts on the most used action of the panel.
        openWindow->setFocus(Qt::PopupFocusReason);
        emit shown();
    }
    void keyPressEvent(QKeyEvent* event) override
    {
        if (event->key() == Qt::Key_Escape) { hide(); return; }
        if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) {
            // As in a dialog: Return presses the push button the keyboard is
            // on, and anywhere else the default one. A switch is not flipped
            // by Return.
            auto focused = qobject_cast<QPushButton*>(focusWidget());
            if (!focused || !focused->isEnabled() || !focused->isVisible()) focused = openWindow;
            if (focused->isEnabled()) focused->click();
            return;
        }
        QWidget::keyPressEvent(event);
    }

private:
    QRect m_area;         // the part of the screen the panel may use
    bool m_above = false; // it was opened above its icon
};
