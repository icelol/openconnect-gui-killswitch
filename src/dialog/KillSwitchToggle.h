// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include "Appearance.h"
#include "Motion.h"
#include <QCheckBox>
#include <QPainter>
#include <QStyleOptionButton>
#include <QVariantAnimation>

// One accessible two-position switch; keyboard/checked semantics stay native.
// The knob slides to its new place; the state itself changes at once.
class KillSwitchToggle : public QCheckBox {
    Q_OBJECT
public:
    explicit KillSwitchToggle(QWidget* parent = nullptr) : QCheckBox(parent) {
        setCursor(Qt::PointingHandCursor);
        setMinimumHeight(34);
        m_slide.setDuration(Motion::Short);
        m_slide.setEasingCurve(QEasingCurve::OutCubic);
        m_slide.setStartValue(0.0);
        m_slide.setEndValue(0.0);
        connect(&m_slide, &QVariantAnimation::valueChanged, this, [this] { update(); });
    }
    QSize sizeHint() const override {
        return QSize(58 + fontMetrics().horizontalAdvance(text()), qMax(34, fontMetrics().height() + 8));
    }
    bool animating() const { return m_slide.state() == QAbstractAnimation::Running; }
protected:
    bool hitButton(const QPoint& position) const override { return rect().contains(position); }
    // Called for every change of the state, including those made in code.
    void checkStateSet() override {
        QCheckBox::checkStateSet();
        const qreal target = isChecked() ? 1.0 : 0.0;
        const qreal from = m_slide.state() == QAbstractAnimation::Running ? m_slide.currentValue().toReal() : m_shown;
        m_slide.stop();
        if (Motion::enabled() && isVisible() && !window()->isMinimized() && !qFuzzyCompare(from + 1, target + 1)) {
            m_slide.setStartValue(from);
            m_slide.setEndValue(target);
            m_slide.start();
        }
        m_shown = target;
        update();
    }
    void nextCheckState() override {
        QCheckBox::nextCheckState();
        checkStateSet();
    }
    void hideEvent(QHideEvent* event) override { QCheckBox::hideEvent(event); m_slide.stop(); }
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const bool dark = Appearance::isDark(palette());
        const qreal place = position();
        const QRectF track(2, (height() - 24) / 2.0, 44, 24);
        painter.setPen(Qt::NoPen);
        const QColor off = dark ? QColor("#6b7079") : QColor("#8a8f98");
        painter.setBrush(isEnabled() ? Appearance::mix(off, Appearance::green(false), place)
                                     : (dark ? QColor("#55585e") : QColor("#b5b7bb")));
        painter.drawRoundedRect(track, 12, 12);
        painter.setBrush(isEnabled() ? QColor(Qt::white) : QColor(dark ? "#9a9da3" : "#eeeeee"));
        painter.drawEllipse(QRectF(track.left() + 3 + 20 * place, track.top() + 3, 18, 18));
        painter.setPen(palette().color(isEnabled() ? QPalette::Active : QPalette::Disabled, QPalette::WindowText));
        painter.drawText(QRect(56, 0, width() - 56, height()), Qt::AlignVCenter | Qt::AlignLeft, text());
        if (hasFocus()) {
            painter.setPen(QPen(palette().color(QPalette::Highlight), 1, Qt::DotLine));
            painter.setBrush(Qt::NoBrush);
            painter.drawRoundedRect(rect().adjusted(0, 0, -1, -1), 4, 4);
        }
    }
private:
    qreal position() const {
        return m_slide.state() == QAbstractAnimation::Running ? m_slide.currentValue().toReal() : (isChecked() ? 1.0 : 0.0);
    }
    qreal m_shown = 0;
    QVariantAnimation m_slide;
};
