// SPDX-License-Identifier: GPL-2.0-or-later
// The list of saved servers in the sidebar. Every row carries a dot for the
// state of its connection, a small lock on the server the kill switch
// currently protects, and a "⋯" mark that opens the actions for that server.
// The list keeps no data of its own: it shows the model of the server
// selector and reports what the user asks for.
#pragma once

#include "Appearance.h"
#include "Motion.h"

#include <QContextMenuEvent>
#include <QHelpEvent>
#include <QKeyEvent>
#include <QListView>
#include <QMouseEvent>
#include <QStyledItemDelegate>
#include <QToolTip>
#include <QVariantAnimation>

class ServerListView : public QListView {
    Q_OBJECT
public:
    enum class Dot { Idle, Connecting, Connected };
    // The host name of the server's gateway, kept next to its display name.
    enum { HostRole = Qt::UserRole + 1 };

    explicit ServerListView(QWidget* parent = nullptr) : QListView(parent)
    {
        setItemDelegate(new Delegate(this));
        setEditTriggers(QAbstractItemView::NoEditTriggers);
        setSelectionMode(QAbstractItemView::SingleSelection);
        setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
        setFrameShape(QFrame::NoFrame);
        setUniformItemSizes(true);
        setMouseTracking(true);
        viewport()->setAttribute(Qt::WA_Hover);
        viewport()->setAutoFillBackground(false);
        setAttribute(Qt::WA_MacShowFocusRect, false);

        // The dot of a server that is being connected breathes slowly. A few
        // steps a second are enough for that.
        m_pulse.setStartValue(0);
        m_pulse.setEndValue(pulseSteps);
        m_pulse.setDuration(1600);
        m_pulse.setLoopCount(-1);
        connect(&m_pulse, &QVariantAnimation::valueChanged, this, [this] {
            if (model() && m_activeRow >= 0) update(model()->index(m_activeRow, 0));
        });
    }

    // The row the VPN session belongs to and what that session is doing.
    void setActive(int row, Dot dot)
    {
        if (row == m_activeRow && dot == m_dot) return;
        m_activeRow = row; m_dot = dot;
        syncPulse();
        viewport()->update();
    }
    int activeRow() const { return m_activeRow; }
    Dot activeDot() const { return m_dot; }

    // The gateway host the kill switch lets through; its row gets the lock.
    void setProtectedHost(const QString& host)
    {
        if (host == m_protectedHost) return;
        m_protectedHost = host;
        viewport()->update();
    }
    QString protectedHost() const { return m_protectedHost; }
    bool isProtected(const QModelIndex& index) const
    {
        return !m_protectedHost.isEmpty()
            && index.data(HostRole).toString().compare(m_protectedHost, Qt::CaseInsensitive) == 0;
    }

    // While a session is running the choice of server cannot change.
    void setLocked(bool locked)
    {
        if (locked == m_locked) return;
        m_locked = locked;
        viewport()->update();
    }
    bool isLocked() const { return m_locked; }

    // What the pointer is told: about a row, about its lock, about its "⋯".
    void setTips(const QString& row, const QString& lock, const QString& menu)
    {
        m_rowTip = row; m_lockTip = lock; m_menuTip = menu;
    }

    void setMotion(bool on)
    {
        if (m_motion == on) return;
        m_motion = on;
        syncPulse();
    }
    bool animating() const { return m_pulse.state() == QAbstractAnimation::Running; }

    // Where the "⋯" of a row is, in viewport coordinates.
    QRect menuRect(const QModelIndex& index) const
    {
        const QRect row = visualRect(index);
        return QRect(row.right() - 32, row.top(), 28, row.height());
    }

signals:
    // Double click or Return: connect to this server.
    void serverActivated(const QModelIndex& index);
    // "⋯", right click or the menu key. The index is invalid on empty space.
    void menuRequested(const QModelIndex& index, const QPoint& globalPosition);

protected:
    bool viewportEvent(QEvent* event) override
    {
        if (event->type() == QEvent::ToolTip) {
            const auto help = static_cast<QHelpEvent*>(event);
            const QModelIndex index = indexAt(help->pos());
            QString text;
            if (index.isValid() && menuRect(index).contains(help->pos())) {
                text = m_menuTip;
            } else if (index.isValid()) {
                // The full name: a long one is cut short in the row.
                text = index.data(Qt::DisplayRole).toString();
                if (isProtected(index) && !m_lockTip.isEmpty()) text += QLatin1Char('\n') + m_lockTip;
                if (!m_rowTip.isEmpty()) text += QLatin1Char('\n') + m_rowTip;
            }
            if (text.isEmpty()) QToolTip::hideText(); else QToolTip::showText(help->globalPos(), text, this);
            return true;
        }
        return QListView::viewportEvent(event);
    }
    void mousePressEvent(QMouseEvent* event) override
    {
        const QModelIndex index = indexAt(event->pos());
        m_pressedMenu = event->button() == Qt::LeftButton && index.isValid() && menuRect(index).contains(event->pos());
        // Another server cannot be chosen under a running session.
        if (m_locked && index.isValid() && index.row() != currentIndex().row()) { event->accept(); return; }
        QListView::mousePressEvent(event);
    }
    void mouseReleaseEvent(QMouseEvent* event) override
    {
        const QModelIndex index = indexAt(event->pos());
        const bool menu = m_pressedMenu && index.isValid() && menuRect(index).contains(event->pos());
        m_pressedMenu = false;
        QListView::mouseReleaseEvent(event);
        if (menu) emit menuRequested(index, viewport()->mapToGlobal(menuRect(index).bottomLeft()));
    }
    void mouseDoubleClickEvent(QMouseEvent* event) override
    {
        const QModelIndex index = indexAt(event->pos());
        if (!index.isValid() || menuRect(index).contains(event->pos())) return;
        if (event->button() == Qt::LeftButton) emit serverActivated(index);
    }
    void mouseMoveEvent(QMouseEvent* event) override
    {
        const QPoint before = m_pointer;
        m_pointer = event->pos();
        for (const QPoint& position : {before, m_pointer})
            if (const QModelIndex index = indexAt(position); index.isValid()) update(index);
        QListView::mouseMoveEvent(event);
    }
    void leaveEvent(QEvent* event) override
    {
        m_pointer = QPoint(-1, -1);
        viewport()->update();
        QListView::leaveEvent(event);
    }
    void contextMenuEvent(QContextMenuEvent* event) override
    {
        QModelIndex index = indexAt(event->pos());
        QPoint position = event->globalPos();
        if (event->reason() == QContextMenuEvent::Keyboard) {
            index = currentIndex();
            position = viewport()->mapToGlobal(index.isValid() ? visualRect(index).bottomLeft() + QPoint(24, 0) : QPoint(8, 8));
        }
        emit menuRequested(index, position);
    }
    void keyPressEvent(QKeyEvent* event) override
    {
        // The menu key is missing on many keyboards; Shift+F10 is its usual
        // stand-in, and Control+Return is the one of a Mac.
        const bool enter = event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter;
        const bool withControl = event->modifiers() & (Qt::ControlModifier | Qt::MetaModifier);
        if (event->key() == Qt::Key_Menu || (event->key() == Qt::Key_F10 && (event->modifiers() & Qt::ShiftModifier))
            || (enter && withControl)) {
            const QModelIndex index = currentIndex();
            emit menuRequested(index, viewport()->mapToGlobal(
                index.isValid() ? visualRect(index).bottomLeft() + QPoint(24, 0) : QPoint(8, 8)));
            return;
        }
        if (enter && currentIndex().isValid()) {
            emit serverActivated(currentIndex());
            return;
        }
        if (m_locked && (event->key() == Qt::Key_Up || event->key() == Qt::Key_Down || event->key() == Qt::Key_Home
                || event->key() == Qt::Key_End || event->key() == Qt::Key_PageUp || event->key() == Qt::Key_PageDown
                || !event->text().isEmpty())) {
            event->ignore();
            return;
        }
        QListView::keyPressEvent(event);
    }
    void showEvent(QShowEvent* event) override { QListView::showEvent(event); syncPulse(); }
    void hideEvent(QHideEvent* event) override { QListView::hideEvent(event); m_pulse.stop(); }

private:
    static constexpr int pulseSteps = 16;

    class Delegate : public QStyledItemDelegate {
    public:
        explicit Delegate(ServerListView* view) : QStyledItemDelegate(view), m_view(view) { }
        QSize sizeHint(const QStyleOptionViewItem&, const QModelIndex&) const override { return QSize(120, 36); }
        void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
        {
            using namespace Appearance;
            painter->save();
            painter->setRenderHint(QPainter::Antialiasing);
            const QRectF row = option.rect;
            const bool selected = index == m_view->currentIndex();
            const bool hovered = row.contains(m_view->m_pointer);
            const bool active = index.row() == m_view->m_activeRow;
            const bool dimmed = m_view->m_locked && !selected;
            const QRectF plate = row.adjusted(6, 2, -6, -2);
            const bool dark = qApp && isDark(qApp->palette());
            if (selected || hovered) {
                painter->setPen(selected && m_view->hasFocus() ? QPen(withAlpha(accent(), 0.85), 1.2) : QPen(Qt::NoPen));
                painter->setBrush(selected ? sidebarSelection(dark) : sidebarHover(dark));
                painter->drawRoundedRect(plate, 7, 7);
            }

            // The state of the connection to this server.
            const QPointF dot(row.left() + 22, row.center().y() + 0.5);
            painter->setPen(Qt::NoPen);
            if (active && m_view->m_dot == Dot::Connected) {
                painter->setBrush(withAlpha(green(true), 0.25));
                painter->drawEllipse(dot, 7, 7);
                painter->setBrush(green(true));
                painter->drawEllipse(dot, 4, 4);
            } else if (active && m_view->m_dot == Dot::Connecting) {
                const qreal breath = m_view->pulse();
                painter->setBrush(withAlpha(amber(true), 0.10 + 0.22 * breath));
                painter->drawEllipse(dot, 7, 7);
                painter->setBrush(withAlpha(amber(true), 0.55 + 0.45 * breath));
                painter->drawEllipse(dot, 4, 4);
            } else {
                painter->setBrush(sidebarIdle());
                painter->drawEllipse(dot, 3.5, 3.5);
            }

            qreal right = plate.right() - 8;
            // "⋯": the actions for this server.
            if (selected || hovered) {
                const QRectF zone = m_view->menuRect(index);
                const bool over = zone.contains(m_view->m_pointer);
                painter->setBrush(over ? sidebarText() : sidebarMuted());
                for (int point = -1; point <= 1; ++point)
                    painter->drawEllipse(QPointF(zone.center().x() + point * 5.0, row.center().y() + 0.5), 1.35, 1.35);
                right = zone.left() - 2;
            }
            // The kill switch lets traffic through to this server only.
            if (m_view->isProtected(index)) {
                drawLock(*painter, QPointF(right - 6, row.center().y() - 0.5), 4.6, sidebarMuted());
                right -= 16;
            }

            QFont text = option.font;
            text.setPixelSize(13);
            if (selected) text.setWeight(QFont::Medium);
            painter->setFont(text);
            painter->setPen(dimmed ? withAlpha(sidebarText(), 0.45) : sidebarText());
            const QRectF name(row.left() + 36, row.top(), right - row.left() - 38, row.height());
            painter->drawText(name, Qt::AlignVCenter | Qt::AlignLeft,
                QFontMetricsF(text).elidedText(index.data(Qt::DisplayRole).toString(), Qt::ElideRight, name.width()));
            painter->restore();
        }
    private:
        ServerListView* m_view;
    };

    // 0..1..0 over one loop; steady when nothing may move.
    qreal pulse() const
    {
        if (Motion::frozen()) return 0.5 - 0.5 * std::cos(2 * 3.14159265358979 * Motion::frozenProgress());
        if (m_pulse.state() != QAbstractAnimation::Running) return 1.0;
        return 0.5 - 0.5 * std::cos(2 * 3.14159265358979 * m_pulse.currentValue().toInt() / pulseSteps);
    }
    void syncPulse()
    {
        const bool run = m_dot == Dot::Connecting && m_activeRow >= 0 && m_motion && Motion::enabled() && isVisible();
        if (run && m_pulse.state() != QAbstractAnimation::Running) m_pulse.start();
        else if (!run) m_pulse.stop();
    }

    int m_activeRow = -1;
    Dot m_dot = Dot::Idle;
    QString m_protectedHost, m_rowTip, m_lockTip, m_menuTip;
    bool m_locked = false, m_motion = false, m_pressedMenu = false;
    QPoint m_pointer{-1, -1};
    QVariantAnimation m_pulse;
};
