// SPDX-License-Identifier: GPL-2.0-or-later
// "Never · Outside the office · Always": the place of the switch where the
// office is set up. It looks and moves like the switch. Every position is a
// radio button, so the keyboard and a screen reader find what they expect.
//
// A click asks for a position and moves nothing: the main window shows the one
// the service has confirmed, or was just asked for.
#pragma once
#include "Appearance.h"
#include "Motion.h"
#include "OfficeView.h"

#include <QKeyEvent>
#include <QPainter>
#include <QRadioButton>
#include <QVariantAnimation>
#include <QWidget>

class OfficeChoice : public QWidget {
    Q_OBJECT
public:
    explicit OfficeChoice(QWidget* parent = nullptr) : QWidget(parent) {
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        for (int index = 0; index < Count; ++index) {
            auto segment = m_segments[index] = new Segment(this, index);
            segment->setObjectName(QStringLiteral("officeMode_") + modes().at(index));
            connect(segment, &QAbstractButton::clicked, this, [this, index] { emit chosen(modes().at(index)); });
        }
        m_slide.setDuration(Motion::Short);
        m_slide.setEasingCurve(QEasingCurve::OutCubic);
        connect(&m_slide, &QVariantAnimation::valueChanged, this, [this] { repaintAll(); });
        setTexts({});
        focusFollowsMode();
    }

    static const QStringList& modes() {
        static const QStringList all{QStringLiteral("never"), QStringLiteral("outside"), QStringLiteral("always")};
        return all;
    }

    // The positions in the chosen language; `caption` names the group for a screen reader.
    void setTexts(const QString& caption) {
        setAccessibleName(caption);
        for (int index = 0; index < Count; ++index) {
            m_segments[index]->setText(OfficeView::modeName(modes().at(index)));
            m_segments[index]->setToolTip(OfficeView::modeHelp(modes().at(index)));
            m_segments[index]->setAccessibleDescription(m_segments[index]->toolTip());
        }
        updateGeometry();
        place();
    }

    QString mode() const { return modes().at(m_index); }
    void setMode(const QString& mode) {
        const int index = qMax(0, int(modes().indexOf(mode)));
        if (index == m_index) return;
        const qreal from = position();
        m_index = index;
        m_slide.stop();
        if (Motion::enabled() && isVisible() && !window()->isMinimized()) {
            m_slide.setStartValue(from);
            m_slide.setEndValue(qreal(index));
            m_slide.start();
        }
        focusFollowsMode();
        repaintAll();
    }
    bool animating() const { return m_slide.state() == QAbstractAnimation::Running; }

    QSize sizeHint() const override {
        int width = 2 * Inset;
        for (int index = 0; index < Count; ++index) width += wanted(index);
        return QSize(width, qMax(30, fontMetrics().height() + 12));
    }
    QSize minimumSizeHint() const override { return QSize(3 * 40, sizeHint().height()); }

signals:
    void chosen(const QString& mode);

protected:
    void resizeEvent(QResizeEvent* event) override { QWidget::resizeEvent(event); place(); }
    void hideEvent(QHideEvent* event) override { QWidget::hideEvent(event); m_slide.stop(); }
    void changeEvent(QEvent* event) override {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange) { updateGeometry(); place(); }
        else if (event->type() == QEvent::EnabledChange) repaintAll();
    }
    // The groove and the thumb. The positions draw their words over it.
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(Qt::NoPen);
        const bool dark = Appearance::isDark(palette());
        painter.setBrush(Appearance::withAlpha(palette().color(QPalette::WindowText), dark ? 0.12 : 0.08));
        painter.drawRoundedRect(QRectF(rect()), 8, 8);
        // White words on it: both colours are dark enough to read them.
        const QColor off(dark ? "#6b7079" : "#666b73");
        painter.setBrush(isEnabled() ? Appearance::mix(off, Appearance::greenText(false), position())
                                     : (dark ? QColor("#55585e") : QColor("#b5b7bb")));
        painter.drawRoundedRect(thumb(), 6, 6);
    }

private:
    static constexpr int Count = 3, Inset = 2;

    class Segment : public QRadioButton {
    public:
        Segment(OfficeChoice* choice, int index) : QRadioButton(choice), m_choice(choice), m_index(index), m_policy(focusPolicy()) {
            setAutoExclusive(false); // which one is chosen is not decided by the click
            setCursor(Qt::PointingHandCursor);
            setAttribute(Qt::WA_Hover);
        }
        void setTabStop(bool on) { setFocusPolicy(on ? m_policy : Qt::FocusPolicy(m_policy & ~Qt::TabFocus)); }
    protected:
        bool hitButton(const QPoint& position) const override { return rect().contains(position); }
        void nextCheckState() override {}
        void keyPressEvent(QKeyEvent* event) override {
            switch (event->key()) {
            // The arrows only walk: a position that closes the internet is chosen on purpose.
            case Qt::Key_Left: case Qt::Key_Up: m_choice->walk(m_index - 1); return;
            case Qt::Key_Right: case Qt::Key_Down: m_choice->walk(m_index + 1); return;
            case Qt::Key_Return: case Qt::Key_Enter: click(); return;
            default: QRadioButton::keyPressEvent(event);
            }
        }
        void paintEvent(QPaintEvent*) override {
            QPainter painter(this);
            painter.setRenderHint(QPainter::Antialiasing);
            const auto group = isEnabled() ? QPalette::Active : QPalette::Disabled;
            const QColor quiet = palette().color(group, QPalette::WindowText);
            const qreal covered = m_choice->covered(m_index);
            if (isEnabled() && underMouse() && covered < 0.5) {
                painter.setPen(Qt::NoPen);
                painter.setBrush(Appearance::withAlpha(quiet, 0.07));
                painter.drawRoundedRect(QRectF(rect()), 6, 6);
            }
            const QColor chosen = isEnabled() || !Appearance::isDark(palette()) ? QColor(Qt::white) : QColor("#c4c6ca");
            QFont words = font();
            if (covered > 0.5) words.setWeight(QFont::DemiBold);
            painter.setFont(words);
            painter.setPen(Appearance::mix(quiet, chosen, covered));
            painter.drawText(rect(), Qt::AlignCenter,
                QFontMetrics(words).elidedText(text(), Qt::ElideRight, width() - 4));
            if (hasFocus()) {
                painter.setPen(QPen(covered > 0.5 ? QColor(Qt::white) : palette().color(QPalette::Highlight), 1, Qt::DotLine));
                painter.setBrush(Qt::NoBrush);
                painter.drawRoundedRect(rect().adjusted(2, 2, -3, -3), 4, 4);
            }
        }
    private:
        OfficeChoice* m_choice;
        const int m_index;
        const Qt::FocusPolicy m_policy;
    };

    // The words with their distance to the edges, in the heavier face of the chosen one.
    int wanted(int index) const {
        QFont words = font();
        words.setWeight(QFont::DemiBold);
        return QFontMetrics(words).horizontalAdvance(m_segments[index]->text()) + 2 * 10;
    }
    // What is left over is shared out equally, so a long name does not make the
    // short ones look lost; in a narrow place all give way alike.
    void place() {
        const int room = width() - 2 * Inset;
        int sum = 0;
        for (int index = 0; index < Count; ++index) sum += wanted(index);
        if (room <= 0 || sum <= 0) return;
        qreal left = Inset;
        for (int index = 0; index < Count; ++index) {
            const qreal width = room >= sum ? wanted(index) + (room - sum) / qreal(Count) : wanted(index) * room / qreal(sum);
            m_segments[index]->setGeometry(QRect(QPoint(qRound(left), Inset), QPoint(qRound(left + width) - 1, height() - Inset - 1)));
            left += width;
        }
        repaintAll();
    }
    void repaintAll() {
        update();
        for (auto segment : m_segments) segment->update();
    }
    qreal position() const { return animating() ? m_slide.currentValue().toReal() : qreal(m_index); }
    QRectF thumb() const {
        const qreal place = qBound<qreal>(0, position(), Count - 1);
        const int before = int(place), after = qMin(before + 1, Count - 1);
        const QRectF from = m_segments[before]->geometry(), to = m_segments[after]->geometry();
        const qreal part = place - before;
        return QRectF(from.left() + (to.left() - from.left()) * part, from.top(),
            from.width() + (to.width() - from.width()) * part, from.height());
    }
    // How much of a position lies under the thumb, 0..1.
    qreal covered(int index) const {
        const QRectF own = m_segments[index]->geometry();
        return own.width() > 0 ? qBound<qreal>(0, own.intersected(thumb()).width() / own.width(), 1) : 0;
    }
    void walk(int index) {
        if (index >= 0 && index < Count) m_segments[index]->setFocus(Qt::TabFocusReason);
    }
    // Tab stops at the chosen position, the arrows reach the others.
    void focusFollowsMode() {
        for (int index = 0; index < Count; ++index) {
            m_segments[index]->setChecked(index == m_index);
            m_segments[index]->setTabStop(index == m_index);
        }
    }

    Segment* m_segments[Count] = {};
    int m_index = 0;
    QVariantAnimation m_slide;
};
