// SPDX-License-Identifier: GPL-2.0-or-later
// The round button that connects, cancels and disconnects. It is an ordinary
// QPushButton for the keyboard, for assistive technology and for the code
// around it (its text says what pressing does); only the drawing differs: a
// ring whose colour and movement show what the VPN is doing.
#pragma once

#include "Appearance.h"
#include "Motion.h"

#include <QKeyEvent>
#include <QMouseEvent>
#include <QPushButton>
#include <QVariantAnimation>

class PowerButton : public QPushButton {
    Q_OBJECT
public:
    enum class State { Off, Connecting, Connected, Disconnecting, Blocked, Unknown };

    explicit PowerButton(QWidget* parent = nullptr) : QPushButton(parent)
    {
        setCursor(Qt::PointingHandCursor);
        setFocusPolicy(Qt::StrongFocus);
        setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
        setAttribute(Qt::WA_Hover);

        // The amber arc going round while connecting. Whole steps only, so the
        // button is repainted about 25 times a second, not on every tick.
        m_sweep.setStartValue(0);
        m_sweep.setEndValue(sweepSteps);
        m_sweep.setDuration(1400);
        m_sweep.setLoopCount(-1);
        connect(&m_sweep, &QVariantAnimation::valueChanged, this, [this] { update(); });

        m_transition.setStartValue(0.0);
        m_transition.setEndValue(1.0);
        m_transition.setDuration(Motion::Long);
        m_transition.setEasingCurve(QEasingCurve::OutCubic);
        connect(&m_transition, &QVariantAnimation::valueChanged, this, [this] { update(); });

        m_flash.setStartValue(1.0);
        m_flash.setEndValue(0.0);
        m_flash.setDuration(Motion::Long);
        m_flash.setEasingCurve(QEasingCurve::OutCubic);
        connect(&m_flash, &QVariantAnimation::valueChanged, this, [this] { update(); });

        m_hover.setDuration(Motion::Short);
        m_hover.setEasingCurve(QEasingCurve::OutCubic);
        m_hover.setStartValue(0.0);
        m_hover.setEndValue(0.0);
        connect(&m_hover, &QVariantAnimation::valueChanged, this, [this] { update(); });
    }

    void setDiameter(int diameter)
    {
        m_diameter = qMax(24, diameter);
        updateGeometry();
        update();
    }
    int diameter() const { return m_diameter; }

    State state() const { return m_state; }
    void setState(State state)
    {
        if (state == m_state) return;
        m_previous = m_state;
        m_state = state;
        m_transition.stop();
        if (m_motion && Motion::enabled() && isVisible()) m_transition.start();
        syncSweep();
        update();
    }

    // One short red flash: an attempt has just failed.
    void flashError()
    {
        m_flash.stop();
        if (m_motion && Motion::enabled() && isVisible()) m_flash.start();
        update();
    }

    // The window decides when anything may move (it is on screen, the
    // application is in use, animations are not switched off).
    void setMotion(bool on)
    {
        if (m_motion == on) return;
        m_motion = on;
        if (!on) { m_transition.stop(); m_flash.stop(); m_hover.stop(); }
        syncSweep();
        update();
    }
    bool animating() const
    {
        return m_sweep.state() == QAbstractAnimation::Running || m_transition.state() == QAbstractAnimation::Running
            || m_flash.state() == QAbstractAnimation::Running || m_hover.state() == QAbstractAnimation::Running;
    }

    QSize sizeHint() const override { return QSize(m_diameter + 2 * margin, m_diameter + 2 * margin); }
    QSize minimumSizeHint() const override { return sizeHint(); }

    // Only the disc is the button; the corners of its square are not.
    bool hitButton(const QPoint& position) const override
    {
        const QPointF offset = QPointF(position) - QRectF(rect()).center();
        return offset.x() * offset.x() + offset.y() * offset.y() <= (m_diameter / 2.0) * (m_diameter / 2.0);
    }

protected:

    void keyPressEvent(QKeyEvent* event) override
    {
        // Return activates it as Space does, wherever the window is used.
        if ((event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) && !event->isAutoRepeat()) {
            m_keyboardFocus = true;
            click();
            return;
        }
        if (event->key() == Qt::Key_Space) m_keyboardFocus = true;
        QPushButton::keyPressEvent(event);
    }

    bool event(QEvent* event) override
    {
        if (event->type() == QEvent::HoverEnter || event->type() == QEvent::HoverLeave) {
            const qreal target = event->type() == QEvent::HoverEnter && isEnabled() ? 1.0 : 0.0;
            const qreal from = hover();
            m_hover.stop();
            m_hover.setStartValue(from);
            m_hover.setEndValue(target);
            if (m_motion && Motion::enabled() && isVisible() && !qFuzzyCompare(from + 1, target + 1)) m_hover.start();
            update();
        }
        return QPushButton::event(event);
    }

    void paintEvent(QPaintEvent*) override
    {
        using namespace Appearance;
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const bool dark = isDark(palette());
        const qreal t = transition();
        painter.translate(QRectF(rect()).center());
        if (isDown()) painter.scale(0.97, 0.97);

        const qreal outer = m_diameter / 2.0;
        const qreal ringWidth = qMax<qreal>(2.5, m_diameter * 0.042);
        const qreal ringRadius = outer - ringWidth / 2 - 1;
        const qreal discRadius = ringRadius - ringWidth / 2 - qMax<qreal>(3, m_diameter * 0.055);
        const QRectF ringRect(-ringRadius, -ringRadius, 2 * ringRadius, 2 * ringRadius);
        const QColor now = stateColor(m_state, dark), before = stateColor(m_previous, dark);
        const QColor ink = mix(before, now, t);

        // The disc: a calm surface, lighter under the pointer, tinted by the state.
        QColor disc = dark ? mix(QColor("#2b2e34"), QColor("#383c44"), hover())
                           : mix(QColor("#f4f5f7"), QColor("#ffffff"), hover());
        if (!isEnabled()) disc = dark ? QColor("#2a2c31") : QColor("#ececee");
        painter.setPen(QPen(dark ? QColor(255, 255, 255, 22) : QColor(0, 0, 0, 24), 1));
        painter.setBrush(disc);
        painter.drawEllipse(QPointF(0, 0), discRadius, discRadius);
        if (tinted(m_state) || tinted(m_previous)) {
            const qreal strength = (tinted(m_state) ? t : 0) + (tinted(m_previous) ? 1 - t : 0);
            painter.setPen(Qt::NoPen);
            painter.setBrush(withAlpha(ink, 0.10 * qMin<qreal>(1, strength)));
            painter.drawEllipse(QPointF(0, 0), discRadius, discRadius);
        }

        // The ring: a neutral track, and on it what the state has to say.
        const QColor track = dark ? QColor(255, 255, 255, 34) : QColor(0, 0, 0, 30);
        painter.setBrush(Qt::NoBrush);
        if (m_state == State::Unknown) {
            QPen dashed(withAlpha(gray(dark), 0.8), ringWidth * 0.7, Qt::CustomDashLine, Qt::FlatCap);
            dashed.setDashPattern({2.2, 2.2});
            painter.setPen(dashed);
            painter.drawEllipse(ringRect);
        } else {
            painter.setPen(QPen(m_state == State::Off ? withAlpha(gray(dark), 0.55 + 0.25 * hover()) : track, ringWidth));
            painter.drawEllipse(ringRect);
        }
        const auto arc = [&](const QColor& color, qreal startDegrees, qreal spanDegrees) {
            if (spanDegrees <= 0.5) return;
            painter.setPen(QPen(color, ringWidth, Qt::SolidLine, spanDegrees >= 359.5 ? Qt::FlatCap : Qt::RoundCap));
            // Qt counts anticlockwise from three o'clock; the ring is drawn clockwise from the top.
            painter.drawArc(ringRect, int((90 - startDegrees) * 16), int(-spanDegrees * 16));
        };
        switch (m_state) {
        case State::Connecting:
            arc(withAlpha(now, 0.30), sweepAngle() - 40, 140);
            arc(now, sweepAngle(), 100);
            break;
        case State::Connected:
            arc(now, 0, 360 * t); // drawn once, then calm
            break;
        case State::Disconnecting:
            arc(before == gray(dark) ? amber(dark) : before, 0, 360 * (1 - t)); // unwinds
            break;
        case State::Blocked:
            arc(withAlpha(now, t), 0, 360);
            break;
        case State::Off:
        case State::Unknown:
            break;
        }
        if (const qreal flash = flashValue(); flash > 0.01) {
            painter.setPen(QPen(withAlpha(red(dark), 0.85 * flash), ringWidth + 2));
            painter.drawEllipse(ringRect);
        }

        // The glyph says what the button is now: power, stop (cancel) or a lock.
        const qreal glyph = m_diameter * 0.15;
        QColor glyphColor = m_state == State::Off || m_state == State::Unknown || m_state == State::Disconnecting
            ? mix(before, withAlpha(palette().color(QPalette::WindowText), 0.62 + 0.25 * hover()), t) : ink;
        if (!isEnabled()) glyphColor = withAlpha(palette().color(QPalette::WindowText), 0.28);
        if (m_state == State::Blocked) drawLock(painter, QPointF(0, -glyph * 0.12), glyph * 1.05, glyphColor);
        else if (m_state == State::Connecting) drawStop(painter, QPointF(0, 0), glyph * 0.85, glyphColor);
        else drawPower(painter, QPointF(0, glyph * 0.08), glyph, glyphColor, qMax<qreal>(1.8, m_diameter * 0.034));

        // The focus ring is for the keyboard: a click must not leave a ring behind.
        if (hasFocus() && m_keyboardFocus) {
            painter.setPen(QPen(withAlpha(palette().color(QPalette::Highlight), 0.9), 2));
            painter.setBrush(Qt::NoBrush);
            painter.drawEllipse(QPointF(0, 0), outer + 3, outer + 3);
        }
    }

    void focusInEvent(QFocusEvent* event) override
    {
        // Coming back to the window keeps what was shown before it was left.
        if (event->reason() != Qt::ActiveWindowFocusReason && event->reason() != Qt::PopupFocusReason)
            m_keyboardFocus = event->reason() == Qt::TabFocusReason || event->reason() == Qt::BacktabFocusReason
                || event->reason() == Qt::ShortcutFocusReason;
        QPushButton::focusInEvent(event);
    }
    void mousePressEvent(QMouseEvent* event) override
    {
        m_keyboardFocus = false;
        m_pressedAt = event->timestamp();
        QPushButton::mousePressEvent(event);
    }
    // The second press of a double click is not a second command. The first
    // one has already acted, and by now the button means the opposite: a
    // double click on "connect" would connect and cancel at once. That holds
    // for a moment only. The double-click interval of the system can be
    // seconds long (a setting for accessibility), and a second click meant as
    // such, Cancel right after Connect, must not be lost for that long.
    void mouseDoubleClickEvent(QMouseEvent* event) override
    {
        if (event->timestamp() - m_pressedAt < quint64(doubleClickGuardMs)) { event->accept(); return; }
        mousePressEvent(event);
    }
    void showEvent(QShowEvent* event) override { QPushButton::showEvent(event); syncSweep(); }
    void hideEvent(QHideEvent* event) override
    {
        QPushButton::hideEvent(event);
        m_sweep.stop(); m_transition.stop(); m_flash.stop(); m_hover.stop();
    }

private:
    static constexpr int sweepSteps = 36;
    static constexpr int margin = 6; // room for the focus ring
    static constexpr int doubleClickGuardMs = 400; // after the first press; see mouseDoubleClickEvent()

    static bool tinted(State state)
    {
        return state == State::Connected || state == State::Blocked || state == State::Connecting;
    }
    static QColor stateColor(State state, bool dark)
    {
        switch (state) {
        case State::Connecting: return Appearance::amber(dark);
        case State::Connected: return Appearance::green(dark);
        case State::Blocked: return Appearance::red(dark);
        case State::Off: case State::Disconnecting: case State::Unknown: break;
        }
        return Appearance::gray(dark);
    }
    qreal transition() const
    {
        return m_transition.state() == QAbstractAnimation::Running ? m_transition.currentValue().toReal() : 1.0;
    }
    qreal flashValue() const
    {
        return m_flash.state() == QAbstractAnimation::Running ? m_flash.currentValue().toReal() : 0.0;
    }
    qreal hover() const
    {
        if (m_hover.state() == QAbstractAnimation::Running) return m_hover.currentValue().toReal();
        return isEnabled() && underMouse() ? 1.0 : 0.0;
    }
    qreal sweepAngle() const
    {
        if (Motion::frozen()) return 360 * Motion::frozenProgress();
        if (m_sweep.state() == QAbstractAnimation::Running) return 360.0 * m_sweep.currentValue().toInt() / sweepSteps;
        return 0; // not moving: the arc rests at the top
    }
    void syncSweep()
    {
        const bool run = m_state == State::Connecting && m_motion && Motion::enabled() && isVisible();
        if (run && m_sweep.state() != QAbstractAnimation::Running) m_sweep.start();
        else if (!run) m_sweep.stop();
    }

    int m_diameter = 130;
    State m_state = State::Off, m_previous = State::Off;
    bool m_motion = false;
    bool m_keyboardFocus = false;
    quint64 m_pressedAt = 0; // the time stamp of the last press
    QVariantAnimation m_sweep, m_transition, m_flash, m_hover;
};
