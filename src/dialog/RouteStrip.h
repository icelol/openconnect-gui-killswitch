// SPDX-License-Identifier: GPL-2.0-or-later
// A strip that answers "where does my traffic go right now?": this computer,
// the VPN and the internet, joined by a line. The line is direct and gray when
// there is no VPN, green through the VPN when connected, cut by a red lock when
// the kill switch has closed the network, and grows towards the VPN while a
// connection is being made.
#pragma once

#include "Appearance.h"
#include "Motion.h"

#include <QHelpEvent>
#include <QToolTip>
#include <QVariantAnimation>
#include <QWidget>

class RouteStrip : public QWidget {
    Q_OBJECT
public:
    enum class Mode { Direct, Connecting, Protected, Blocked, Unknown };
    enum Zone { NoZone, LocalNode, FirstSegment, VpnNode, SecondSegment, InternetNode };

    explicit RouteStrip(QWidget* parent = nullptr) : QWidget(parent)
    {
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        // A few dots drifting along the line while traffic flows through the
        // VPN. One loop moves every dot to the place of the next one.
        m_flow.setStartValue(0);
        m_flow.setEndValue(flowSteps);
        m_flow.setDuration(2400);
        m_flow.setLoopCount(-1);
        connect(&m_flow, &QVariantAnimation::valueChanged, this, [this] { update(); });

        m_grow.setDuration(Motion::Long);
        m_grow.setEasingCurve(QEasingCurve::OutCubic);
        m_grow.setStartValue(0.0);
        m_grow.setEndValue(0.0);
        connect(&m_grow, &QVariantAnimation::valueChanged, this, [this] { update(); });
    }

    Mode mode() const { return m_mode; }
    void setMode(Mode mode)
    {
        if (mode == m_mode) return;
        m_mode = mode;
        if (mode != Mode::Connecting) { m_grow.stop(); m_progress = 0; }
        syncFlow();
        update();
    }

    // While connecting: how much of the way to the VPN is done (0..1).
    void setProgress(qreal progress)
    {
        progress = qBound<qreal>(0, progress, 1);
        if (qFuzzyCompare(progress + 1, m_progress + 1)) return;
        const qreal from = shownProgress();
        m_progress = progress;
        m_grow.stop();
        if (m_motion && Motion::enabled() && isVisible() && m_mode == Mode::Connecting) {
            m_grow.setStartValue(from);
            m_grow.setEndValue(progress);
            m_grow.start();
        }
        update();
    }
    qreal progress() const { return m_progress; }

    // Captions under the three nodes; the middle one says what the VPN is doing.
    void setLabels(const QString& local, const QString& vpn, const QString& internet)
    {
        if (local == m_local && vpn == m_vpn && internet == m_internet) return;
        m_local = local; m_vpn = vpn; m_internet = internet;
        update();
    }
    // One sentence for each part of the strip, shown when the pointer rests on it.
    void setHelp(Zone zone, const QString& text) { m_help[zone] = text; }
    QString help(Zone zone) const { return m_help[zone]; }
    QString vpnLabel() const { return m_vpn; }

    void setMotion(bool on)
    {
        if (m_motion == on) return;
        m_motion = on;
        if (!on) m_grow.stop();
        syncFlow();
        update();
    }
    bool animating() const
    {
        return m_flow.state() == QAbstractAnimation::Running || m_grow.state() == QAbstractAnimation::Running;
    }

    QSize sizeHint() const override { return QSize(320, stripHeight); }
    QSize minimumSizeHint() const override { return QSize(240, stripHeight); }

    Zone zoneAt(const QPoint& position) const
    {
        const Layout g = layout();
        const qreal x = position.x();
        if (x <= g.local + nodeRadius + 26) return LocalNode;
        if (x >= g.internet - nodeRadius - 26) return InternetNode;
        if (qAbs(x - g.vpn) <= nodeRadius + 26) return VpnNode;
        return x < g.vpn ? FirstSegment : SecondSegment;
    }

protected:
    bool event(QEvent* event) override
    {
        if (event->type() == QEvent::ToolTip) {
            const auto help = static_cast<QHelpEvent*>(event);
            const QString text = m_help[zoneAt(help->pos())];
            if (text.isEmpty()) QToolTip::hideText(); else QToolTip::showText(help->globalPos(), text, this);
            return true;
        }
        return QWidget::event(event);
    }

    void paintEvent(QPaintEvent*) override
    {
        using namespace Appearance;
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const bool dark = isDark(palette());
        const Layout g = layout();
        const QColor text = palette().color(QPalette::WindowText);
        const QColor faint = withAlpha(text, dark ? 0.26 : 0.22);
        const QColor quiet = gray(dark);
        const qreal y = nodeY;

        QColor localColor = quiet, vpnColor = faint, internetColor = quiet;
        const qreal left = g.local + nodeRadius + gap, right = g.internet - nodeRadius - gap;
        const qreal beforeVpn = g.vpn - nodeRadius - gap, afterVpn = g.vpn + nodeRadius + gap;
        const auto line = [&](qreal from, qreal to, const QColor& color, qreal width, Qt::PenStyle style = Qt::SolidLine) {
            if (to - from < 0.5) return;
            QPen pen(color, width, style, Qt::RoundCap);
            if (style == Qt::CustomDashLine) pen.setDashPattern({0.1, 3.2});
            painter.setPen(pen);
            painter.drawLine(QPointF(from, y), QPointF(to, y));
        };

        switch (m_mode) {
        case Mode::Direct:
            // Straight past the VPN, which stands aside as an empty outline.
            line(left, right, withAlpha(quiet, 0.75), 1.6);
            localColor = internetColor = quiet;
            break;
        case Mode::Protected: {
            const QColor on = green(dark);
            line(left, beforeVpn, withAlpha(on, 0.45), 2);
            line(afterVpn, right, withAlpha(on, 0.45), 2);
            localColor = vpnColor = internetColor = on;
            const qreal phase = Motion::frozen() ? Motion::frozenProgress()
                : m_flow.state() == QAbstractAnimation::Running ? qreal(m_flow.currentValue().toInt()) / flowSteps : 0.5;
            painter.setPen(Qt::NoPen);
            for (int dot = 0; dot < dots; ++dot) {
                const qreal position = (dot + phase) / dots; // 0..1 along the whole way
                const qreal x = left + (right - left) * position;
                if (qAbs(x - g.vpn) < nodeRadius + gap + 2) continue; // passing through the VPN node
                // Dots appear at this computer and fade out at the internet.
                const qreal edge = qMin(position, 1 - position);
                painter.setBrush(withAlpha(on, qMin<qreal>(1, edge * 8)));
                painter.drawEllipse(QPointF(x, y), 2.3, 2.3);
            }
            break;
        }
        case Mode::Connecting: {
            const QColor busy = amber(dark);
            const qreal reached = left + (beforeVpn - left) * shownProgress();
            line(left, beforeVpn, faint, 1.6, Qt::CustomDashLine);
            line(afterVpn, right, faint, 1.6, Qt::CustomDashLine);
            line(left, reached, busy, 2);
            painter.setPen(Qt::NoPen);
            painter.setBrush(busy);
            painter.drawEllipse(QPointF(reached, y), 2.6, 2.6);
            localColor = busy;
            vpnColor = shownProgress() >= 0.999 ? busy : withAlpha(busy, 0.55);
            internetColor = faint;
            break;
        }
        case Mode::Blocked: {
            const QColor stop = red(dark);
            const qreal cut = left + (beforeVpn - left) * 0.42;
            line(left, cut - 9, stop, 2);
            line(cut + 13, beforeVpn, faint, 1.6, Qt::CustomDashLine);
            line(afterVpn, right, faint, 1.6, Qt::CustomDashLine);
            painter.setPen(Qt::NoPen);
            painter.setBrush(stop);
            painter.drawEllipse(QPointF(cut, y), 8.5, 8.5);
            drawLock(painter, QPointF(cut, y - 0.3), 4.6, QColor(Qt::white));
            localColor = withAlpha(text, 0.7);
            vpnColor = internetColor = faint;
            break;
        }
        case Mode::Unknown:
            line(left, beforeVpn, faint, 1.6, Qt::CustomDashLine);
            line(afterVpn, right, faint, 1.6, Qt::CustomDashLine);
            localColor = quiet;
            vpnColor = internetColor = faint;
            break;
        }

        node(painter, g.local, localColor, 0, false);
        node(painter, g.vpn, vpnColor, 1, m_mode == Mode::Direct || m_mode == Mode::Unknown);
        node(painter, g.internet, internetColor, 2, false);

        QFont captionFont = font();
        captionFont.setPixelSize(11);
        painter.setFont(captionFont);
        const QColor caption = secondaryText(dark);
        const int top = nodeY + nodeRadius + 3, height = stripHeight - top;
        painter.setPen(m_mode == Mode::Protected || m_mode == Mode::Blocked ? withAlpha(text, 0.8) : caption);
        painter.drawText(QRectF(0, top, width() / 3.0, height), Qt::AlignLeft | Qt::AlignTop, m_local);
        painter.setPen(m_mode == Mode::Protected ? greenText(dark) : m_mode == Mode::Connecting ? amberText(dark) : caption);
        const QFontMetricsF metrics(captionFont);
        painter.drawText(QRectF(width() / 6.0, top, width() * 2 / 3.0, height), Qt::AlignHCenter | Qt::AlignTop,
            metrics.elidedText(m_vpn, Qt::ElideRight, width() * 2 / 3.0));
        painter.setPen(m_mode == Mode::Protected ? withAlpha(text, 0.8) : caption);
        painter.drawText(QRectF(width() * 2 / 3.0, top, width() / 3.0, height), Qt::AlignRight | Qt::AlignTop, m_internet);
    }

    void showEvent(QShowEvent* event) override { QWidget::showEvent(event); syncFlow(); }
    void hideEvent(QHideEvent* event) override { QWidget::hideEvent(event); m_flow.stop(); m_grow.stop(); }

private:
    static constexpr int stripHeight = 40;
    static constexpr int nodeRadius = 10;
    static constexpr int nodeY = 12;
    static constexpr int gap = 5;
    static constexpr int dots = 4;
    static constexpr int flowSteps = 60;

    struct Layout { qreal local, vpn, internet; };
    Layout layout() const
    {
        return {nodeRadius + 1.0, width() / 2.0, width() - nodeRadius - 1.0};
    }
    qreal shownProgress() const
    {
        return m_grow.state() == QAbstractAnimation::Running ? m_grow.currentValue().toReal() : m_progress;
    }
    void syncFlow()
    {
        const bool run = m_mode == Mode::Protected && m_motion && Motion::enabled() && isVisible();
        if (run && m_flow.state() != QAbstractAnimation::Running) m_flow.start();
        else if (!run) m_flow.stop();
    }
    void node(QPainter& painter, qreal x, const QColor& color, int kind, bool hollow) const
    {
        const QPointF centre(x, nodeY);
        QPen outline(color, 1.4);
        if (hollow) { outline.setStyle(Qt::CustomDashLine); outline.setDashPattern({2.2, 2.0}); }
        painter.setPen(outline);
        // A hollow node hides the line behind it: the traffic passes it by.
        painter.setBrush(hollow ? palette().color(QPalette::Window)
                                : Appearance::withAlpha(color, 0.12 * color.alphaF()));
        painter.drawEllipse(centre, nodeRadius - 0.7, nodeRadius - 0.7);
        if (kind == 0) Appearance::drawComputer(painter, centre, nodeRadius * 0.82, color);
        else if (kind == 1) Appearance::drawShield(painter, centre + QPointF(0, -0.2), nodeRadius * 1.1, color);
        else Appearance::drawGlobe(painter, centre, nodeRadius * 0.95, color);
    }

    Mode m_mode = Mode::Direct;
    qreal m_progress = 0;
    bool m_motion = false;
    QString m_local, m_vpn, m_internet;
    QString m_help[6];
    QVariantAnimation m_flow, m_grow;
};
