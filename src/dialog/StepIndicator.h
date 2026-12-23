// SPDX-License-Identifier: GPL-2.0-or-later
// The steps of making a connection, in the order they happen. Finished steps
// carry a tick, the current one is highlighted, the rest wait. It shows what
// the service reports; it does not guess or move by itself.
#pragma once

#include "Appearance.h"

#include <QStringList>
#include <QWidget>

class StepIndicator : public QWidget {
    Q_OBJECT
public:
    explicit StepIndicator(QWidget* parent = nullptr) : QWidget(parent)
    {
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    }

    void setSteps(const QStringList& steps)
    {
        if (steps == m_steps) return;
        m_steps = steps;
        describe();
        updateGeometry();
        update();
    }
    QStringList steps() const { return m_steps; }

    // The step being worked on, from 0; every step before it is finished.
    void setCurrent(int current)
    {
        current = qBound(0, current, qMax(0, int(m_steps.size()) - 1));
        if (current == m_current) return;
        m_current = current;
        describe();
        update();
    }
    int current() const { return m_current; }

    QSize sizeHint() const override { return QSize(qMin(naturalWidth(true), 460), 22); }
    QSize minimumSizeHint() const override { return QSize(120, 22); }

protected:
    void paintEvent(QPaintEvent*) override
    {
        using namespace Appearance;
        if (m_steps.isEmpty()) return;
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const bool dark = isDark(palette());
        // Too narrow for every caption: keep the current one, the rest become marks.
        const bool all = naturalWidth(true) <= width();
        qreal x = (width() - naturalWidth(all)) / 2.0;
        const qreal y = height() / 2.0;
        const QColor text = palette().color(QPalette::WindowText), muted = secondaryText(dark);
        for (int step = 0; step < m_steps.size(); ++step) {
            const bool done = step < m_current, now = step == m_current;
            if (step > 0) {
                painter.setPen(QPen(done || now ? withAlpha(green(dark), 0.7) : faded(muted, 0.8), 1.2, Qt::SolidLine, Qt::RoundCap));
                painter.drawLine(QPointF(x + 4, y), QPointF(x + link - 4, y));
                x += link;
            }
            const QPointF centre(x + mark / 2.0, y);
            if (done) {
                painter.setPen(Qt::NoPen);
                painter.setBrush(withAlpha(green(dark), 0.18));
                painter.drawEllipse(centre, mark / 2.0, mark / 2.0);
                drawCheck(painter, centre, mark / 2.0 - 1.5, green(dark), 1.5);
            } else if (now) {
                painter.setPen(QPen(amber(dark), 1.5));
                painter.setBrush(withAlpha(amber(dark), 0.18));
                painter.drawEllipse(centre, mark / 2.0 - 0.75, mark / 2.0 - 0.75);
                painter.setPen(Qt::NoPen);
                painter.setBrush(amber(dark));
                painter.drawEllipse(centre, 2.4, 2.4);
            } else {
                painter.setPen(QPen(muted, 1.2));
                painter.setBrush(Qt::NoBrush);
                painter.drawEllipse(centre, mark / 2.0 - 0.75, mark / 2.0 - 0.75);
            }
            x += mark;
            if (all || now) {
                QFont caption = captionFont(now);
                painter.setFont(caption);
                painter.setPen(now ? text : muted);
                const qreal width = QFontMetricsF(caption).horizontalAdvance(m_steps.at(step));
                painter.drawText(QRectF(x + space, 0, width + 2, height()), Qt::AlignVCenter | Qt::AlignLeft, m_steps.at(step));
                x += space + width;
            }
        }
    }

private:
    static constexpr int mark = 14;  // the round mark of a step
    static constexpr int space = 5;  // between a mark and its caption
    // The line between two steps. Short enough for the four Russian captions
    // to fit the narrowest window.
    static constexpr int link = 16;

    QFont captionFont(bool current) const
    {
        QFont caption = font();
        caption.setPixelSize(12);
        if (current) caption.setWeight(QFont::DemiBold);
        return caption;
    }
    int naturalWidth(bool allCaptions) const
    {
        qreal total = 0;
        for (int step = 0; step < m_steps.size(); ++step) {
            total += mark + (step > 0 ? link : 0);
            if (allCaptions || step == m_current)
                total += space + QFontMetricsF(captionFont(step == m_current)).horizontalAdvance(m_steps.at(step));
        }
        return int(total + 2);
    }
    void describe()
    {
        if (m_steps.isEmpty()) return;
        const QString text = QStringLiteral("%1/%2: %3").arg(m_current + 1).arg(m_steps.size())
            .arg(m_steps.value(m_current));
        setAccessibleName(text);
        setAccessibleDescription(m_steps.join(QStringLiteral(" → ")));
    }

    QStringList m_steps;
    int m_current = 0;
};
