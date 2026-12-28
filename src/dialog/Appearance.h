// SPDX-License-Identifier: GPL-2.0-or-later
// Shared look of the main window and the tray panel: one small palette, the
// few glyphs the custom widgets draw, and one stylesheet. The right-hand pane
// takes its colours from the system palette, so light and dark appearance
// follow the system; the sidebar is dark in both.
#pragma once

#include <QColor>
#include <QGuiApplication>
#include <QIcon>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPixmap>
#include <QString>

#include <cmath>

namespace Appearance {

inline bool isDark(const QPalette& palette)
{
    return palette.color(QPalette::Window).lightness() < 128;
}

// The whole palette of states: gray (nothing), amber (working), green
// (protected), red (blocked or failed). Brighter on a dark background so the
// contrast stays the same.
inline QColor gray(bool dark = false) { return QColor(dark ? "#9aa0aa" : "#8a8f98"); }
inline QColor amber(bool dark = false) { return QColor(dark ? "#f0a92b" : "#d98e04"); }
inline QColor green(bool dark = false) { return QColor(dark ? "#35c27e" : "#1f9d60"); }
inline QColor red(bool dark = false) { return QColor(dark ? "#ff6b5e" : "#d0453a"); }
inline QColor accent() { return QColor("#1f6feb"); }

// Coloured text needs more weight than a coloured ring to stay readable on a
// light background; on a dark one the ring colours already are light enough.
inline QColor amberText(bool dark = false) { return dark ? amber(true) : QColor("#a06400"); }
inline QColor greenText(bool dark = false) { return dark ? green(true) : QColor("#157a49"); }
inline QColor redText(bool dark = false) { return dark ? red(true) : QColor("#b3261e"); }
// Captions, hints and everything else that is said in a lower voice. The
// placeholder colour of the system palette is too faint for 11 px text.
inline QColor secondaryText(bool dark = false) { return QColor(dark ? "#a0a4ab" : "#666b73"); }

// The sidebar is dark in light and in dark appearance; in dark appearance it
// is darker still, so that it stays apart from the pane next to it.
inline QColor sidebarBackground(bool dark = false) { return QColor(dark ? "#15171c" : "#1d2026"); }
inline QColor sidebarBorder(bool dark = false) { return QColor(dark ? "#30353f" : "#2b3039"); }
inline QColor sidebarHover(bool dark = false) { return QColor(dark ? "#20242b" : "#272b33"); }
inline QColor sidebarSelection(bool dark = false) { return QColor(dark ? "#2a303b" : "#323844"); }
inline QColor sidebarText() { return QColor("#e8eaee"); }
inline QColor sidebarMuted() { return QColor("#8d95a3"); }
inline QColor sidebarIdle() { return QColor("#7a8290"); }

inline QColor mix(const QColor& from, const QColor& to, qreal position)
{
    const qreal t = qBound<qreal>(0, position, 1);
    return QColor::fromRgbF(from.redF() + (to.redF() - from.redF()) * t,
        from.greenF() + (to.greenF() - from.greenF()) * t,
        from.blueF() + (to.blueF() - from.blueF()) * t,
        from.alphaF() + (to.alphaF() - from.alphaF()) * t);
}

inline QColor withAlpha(QColor color, qreal alpha)
{
    color.setAlphaF(qBound<qreal>(0, alpha, 1));
    return color;
}

// Fainter by this factor; a colour that is already translucent stays so.
inline QColor faded(QColor color, qreal factor)
{
    color.setAlphaF(qBound<qreal>(0, color.alphaF() * factor, 1));
    return color;
}

// ---- Glyphs. Each is drawn around `centre` and fits a circle of `radius`. ----

inline void drawPower(QPainter& painter, const QPointF& centre, qreal radius, const QColor& color, qreal width)
{
    painter.save();
    painter.setPen(QPen(color, width, Qt::SolidLine, Qt::RoundCap));
    painter.setBrush(Qt::NoBrush);
    const QRectF circle(centre.x() - radius, centre.y() - radius, 2 * radius, 2 * radius);
    painter.drawArc(circle, 130 * 16, 280 * 16); // open at the top
    painter.drawLine(QPointF(centre.x(), centre.y() - radius * 1.12), QPointF(centre.x(), centre.y() - radius * 0.12));
    painter.restore();
}

inline void drawLock(QPainter& painter, const QPointF& centre, qreal radius, const QColor& color)
{
    painter.save();
    const qreal bodyWidth = radius * 1.5, bodyHeight = radius * 1.1;
    const QRectF body(centre.x() - bodyWidth / 2, centre.y() - radius * 0.15, bodyWidth, bodyHeight);
    const qreal shackle = radius * 0.5, stroke = qMax<qreal>(1.2, radius * 0.24);
    QPainterPath arc;
    arc.moveTo(centre.x() - shackle, body.top() + 1);
    arc.lineTo(centre.x() - shackle, body.top() - radius * 0.3);
    arc.arcTo(QRectF(centre.x() - shackle, body.top() - radius * 0.3 - shackle, 2 * shackle, 2 * shackle), 180, -180);
    arc.lineTo(centre.x() + shackle, body.top() + 1);
    painter.setPen(QPen(color, stroke, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    painter.setBrush(Qt::NoBrush);
    painter.drawPath(arc);
    painter.setPen(Qt::NoPen);
    painter.setBrush(color);
    painter.drawRoundedRect(body, radius * 0.22, radius * 0.22);
    painter.restore();
}

inline void drawStop(QPainter& painter, const QPointF& centre, qreal radius, const QColor& color)
{
    painter.save();
    painter.setPen(Qt::NoPen);
    painter.setBrush(color);
    const qreal side = radius * 1.5;
    painter.drawRoundedRect(QRectF(centre.x() - side / 2, centre.y() - side / 2, side, side), side * 0.2, side * 0.2);
    painter.restore();
}

inline void drawCheck(QPainter& painter, const QPointF& centre, qreal radius, const QColor& color, qreal width)
{
    painter.save();
    painter.setPen(QPen(color, width, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    painter.setBrush(Qt::NoBrush);
    QPainterPath check;
    check.moveTo(centre.x() - radius * 0.55, centre.y() + radius * 0.05);
    check.lineTo(centre.x() - radius * 0.12, centre.y() + radius * 0.45);
    check.lineTo(centre.x() + radius * 0.6, centre.y() - radius * 0.4);
    painter.drawPath(check);
    painter.restore();
}

// The three ends of the route: this computer, the VPN, the internet.
inline void drawComputer(QPainter& painter, const QPointF& centre, qreal radius, const QColor& color)
{
    painter.save();
    painter.setPen(QPen(color, 1.3, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    painter.setBrush(Qt::NoBrush);
    const qreal width = radius * 1.25, height = radius * 0.8;
    painter.drawRoundedRect(QRectF(centre.x() - width / 2, centre.y() - height / 2 - radius * 0.12, width, height), 1.2, 1.2);
    painter.drawLine(QPointF(centre.x() - width * 0.68, centre.y() + height / 2 + radius * 0.12),
        QPointF(centre.x() + width * 0.68, centre.y() + height / 2 + radius * 0.12));
    painter.restore();
}

inline void drawShield(QPainter& painter, const QPointF& centre, qreal radius, const QColor& color)
{
    painter.save();
    const qreal unit = radius / 12.0;
    QPainterPath shield;
    shield.moveTo(0, -7.5);
    shield.lineTo(6, -5);
    shield.lineTo(6, -0.5);
    shield.cubicTo(6, 3.5, 3.5, 6.5, 0, 8);
    shield.cubicTo(-3.5, 6.5, -6, 3.5, -6, -0.5);
    shield.lineTo(-6, -5);
    shield.closeSubpath();
    painter.translate(centre);
    painter.scale(unit, unit);
    painter.setPen(QPen(color, 1.3 / unit, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    painter.setBrush(Qt::NoBrush);
    painter.drawPath(shield);
    painter.restore();
}

inline void drawGlobe(QPainter& painter, const QPointF& centre, qreal radius, const QColor& color)
{
    painter.save();
    painter.setPen(QPen(color, 1.2, Qt::SolidLine, Qt::RoundCap));
    painter.setBrush(Qt::NoBrush);
    const qreal r = radius * 0.62;
    painter.drawEllipse(centre, r, r);
    painter.drawEllipse(centre, r * 0.42, r);
    painter.drawLine(QPointF(centre.x() - r, centre.y()), QPointF(centre.x() + r, centre.y()));
    painter.restore();
}

inline QPixmap glyphCanvas(int side)
{
    const qreal ratio = qApp ? qApp->devicePixelRatio() : 1.0;
    QPixmap pixmap(QSize(side, side) * ratio);
    pixmap.setDevicePixelRatio(ratio);
    pixmap.fill(Qt::transparent);
    return pixmap;
}

// A gear: the button that opens the application settings.
inline QIcon settingsIcon(const QColor& color, int side = 20)
{
    QPixmap pixmap = glyphCanvas(side);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.translate(side / 2.0, side / 2.0);
    const qreal outer = side * 0.44, root = side * 0.33, hole = side * 0.15;
    const int teeth = 8;
    const qreal pi = 3.14159265358979;
    QPainterPath gear;
    for (int tooth = 0; tooth < teeth; ++tooth) {
        const qreal step = 2 * pi / teeth, start = tooth * step;
        // Each tooth: up the flank, across the top, down the flank, along the root.
        const qreal angles[4] = {start - step * 0.17, start - step * 0.10, start + step * 0.10, start + step * 0.17};
        const qreal radii[4] = {root, outer, outer, root};
        for (int point = 0; point < 4; ++point) {
            const QPointF position(radii[point] * std::cos(angles[point]), radii[point] * std::sin(angles[point]));
            if (tooth == 0 && point == 0) gear.moveTo(position); else gear.lineTo(position);
        }
    }
    gear.closeSubpath();
    gear.addEllipse(QPointF(0, 0), hole, hole);
    gear.setFillRule(Qt::OddEvenFill);
    painter.setPen(Qt::NoPen);
    painter.setBrush(color);
    painter.drawPath(gear);
    return QIcon(pixmap);
}

// A plus: "add a server".
inline QIcon plusIcon(const QColor& color, int side = 20)
{
    QPixmap pixmap = glyphCanvas(side);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(color, 1.8, Qt::SolidLine, Qt::RoundCap));
    const qreal middle = side / 2.0, arm = side * 0.28;
    painter.drawLine(QPointF(middle - arm, middle), QPointF(middle + arm, middle));
    painter.drawLine(QPointF(middle, middle - arm), QPointF(middle, middle + arm));
    return QIcon(pixmap);
}

// A cross: closes a small panel.
inline QIcon crossIcon(const QColor& color, int side = 12)
{
    QPixmap pixmap = glyphCanvas(side);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(color, 1.5, Qt::SolidLine, Qt::RoundCap));
    const qreal first = side * 0.2, last = side * 0.8;
    painter.drawLine(QPointF(first, first), QPointF(last, last));
    painter.drawLine(QPointF(first, last), QPointF(last, first));
    return QIcon(pixmap);
}

// The mark of a line that opens: pointing right when closed, down when open.
// Both are drawn in the same box, so the caption next to it does not move.
inline QIcon chevronIcon(const QColor& color, bool open, int side = 12)
{
    QPixmap pixmap = glyphCanvas(side);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(color, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    painter.translate(side / 2.0, side / 2.0);
    if (open) painter.rotate(90);
    const qreal reach = side * 0.2;
    QPainterPath mark;
    mark.moveTo(-reach * 0.6, -reach * 1.4);
    mark.lineTo(reach * 0.8, 0);
    mark.lineTo(-reach * 0.6, reach * 1.4);
    painter.drawPath(mark);
    return QIcon(pixmap);
}

// The icon next to the clock with a small lock in its corner: the network is
// blocked. The lock sits in a cleared circle, so it reads on a template
// (monochrome) image of macOS as well as on a coloured one.
inline QPixmap withLockBadge(const QPixmap& base, const QColor& color)
{
    QPixmap pixmap = base;
    pixmap.setDevicePixelRatio(1);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    const qreal side = qMin(pixmap.width(), pixmap.height());
    const QPointF centre(pixmap.width() - side * 0.25, pixmap.height() - side * 0.27);
    painter.setCompositionMode(QPainter::CompositionMode_Clear);
    painter.setPen(Qt::NoPen);
    painter.setBrush(Qt::black);
    painter.drawEllipse(centre, side * 0.31, side * 0.31);
    painter.setCompositionMode(QPainter::CompositionMode_SourceOver);
    drawLock(painter, centre + QPointF(0, side * 0.02), side * 0.2, color);
    painter.end();
    pixmap.setDevicePixelRatio(base.devicePixelRatio());
    return pixmap;
}

// Applies to the widgets that carry these names or properties, in the main
// window and in the tray panel alike. The few fixed colours that must differ
// between light and dark appearance are chosen here, so the sheet is applied
// again when the appearance changes.
inline QString styleSheet(bool dark = qApp && isDark(qApp->palette()))
{
    const QString danger = redText(dark).name(), warm = amberText(dark).name(), quiet = secondaryText(dark).name();
    const QString side = sidebarBackground(dark).name(), sideLine = sidebarBorder(dark).name(),
        sideHover = sidebarHover(dark).name(), sidePressed = sidebarSelection(dark).name();
    return QStringLiteral(
        "QPushButton[primary=\"true\"] { background: #1f6feb; color: white; border: none;"
        " border-radius: 8px; padding: 6px 16px; font-weight: 600; }"
        "QPushButton[primary=\"true\"]:hover { background: #1a5fd0; }"
        "QPushButton[primary=\"true\"]:pressed { background: #1552b8; }"
        "QPushButton[primary=\"true\"]:disabled { background: palette(mid); color: palette(window); }"
        "QPushButton[role=\"quiet\"] { background: transparent; color: palette(window-text);"
        " border: 1px solid palette(mid); border-radius: 8px; padding: 6px 16px; }"
        "QPushButton[role=\"quiet\"]:hover { background: palette(midlight); }"
        "QPushButton[role=\"danger\"] { background: transparent; color: %1; border: 1px solid %1;"
        " border-radius: 8px; padding: 5px 16px; font-weight: 600; }"
        "QPushButton[role=\"danger\"]:hover { background: %2; }"
        "QPushButton[role=\"danger\"]:pressed { background: %3; }"
        "QPushButton[role=\"danger\"]:disabled { color: palette(mid); border-color: palette(mid); }"
        "QLabel[role=\"title\"] { font-size: 20px; font-weight: 500; }"
        "QLabel[role=\"heading\"] { font-weight: 600; }"
        "QLabel[role=\"muted\"] { color: %8; }"
        "QLabel[role=\"hint\"] { color: %8; font-size: 11px; }"
        "QLabel[role=\"error\"] { color: %1; }"
        "QLabel[role=\"caution\"] { color: %4; font-size: 11px; }"
        "QLabel[role=\"command\"] { font-size: 11px; }"
        // An error looks the same wherever it is shown: the VPN error, the
        // error of the kill switch, and both in the tray panel.
        "QFrame#errorCard, QFrame#panelErrorCard, QFrame#killSwitchStatusFrame[problem=\"true\"] {"
        " background: %2; border: 1px solid %5; border-radius: 8px; }"
        "QFrame#killSwitchStatusFrame[problem=\"false\"] { background: transparent; border: none; }"
        "QFrame#noticeCard, QFrame#portalCard { background: %6; border: 1px solid %7; border-radius: 8px; }"
        "QFrame#confirmCard, QFrame#panelConfirm { background: %6; border: 1px solid %7; border-radius: 8px; }"
        "QToolButton[role=\"disclosure\"] { border: none; color: %8; padding: 2px 0; }"
        "QToolButton#connectionTypeButton { padding: 0; }" // one more line of the text above it
        "QLineEdit#quickAddressEdit { border: 1px solid #66808080; border-radius: 8px; padding: 6px 10px;"
        " background: palette(base); }"
        "QLineEdit#quickAddressEdit:focus { border-color: #1f6feb; }"
        "QPushButton[role=\"link\"] { border: none; color: palette(link); padding: 2px 6px; }"
        "QPushButton[role=\"link\"]:hover { text-decoration: underline; }"
        "QFrame[role=\"panel\"] { background: palette(window); border: 1px solid palette(mid); border-radius: 12px; }"
        "QScrollArea#contentScroll { background: transparent; border: none; }"
        // The sidebar: a dark surface in both appearances.
        "QFrame#sidebar { background: %9; border: none; border-right: 1px solid %10; }"
        "QFrame#sidebar QLabel#serversCaptionLabel { color: #8d95a3; font-size: 11px; font-weight: 600; }"
        "QFrame#sidebar QLabel#serversEmptyLabel { color: #8d95a3; font-size: 12px; }"
        "QFrame#sidebar QListView { background: transparent; border: none; outline: none; }"
        "QFrame#sidebar QPushButton#addServerButton, QFrame#sidebar QToolButton#settingsButton {"
        " background: transparent; color: #e8eaee; border: none; border-radius: 6px; padding: 6px 8px; text-align: left;"
        " font-size: 13px; }"
        "QFrame#sidebar QPushButton#addServerButton:hover, QFrame#sidebar QToolButton#settingsButton:hover { background: %11; }"
        "QFrame#sidebar QPushButton#addServerButton:pressed, QFrame#sidebar QToolButton#settingsButton:pressed { background: %12; }"
        "QFrame#sidebar QPushButton#addServerButton:focus, QFrame#sidebar QToolButton#settingsButton:focus { background: %11; }"
        "QFrame#sidebarRule { background: %10; border: none; }"
        "QFrame#panelRule { background: palette(mid); border: none; }")
        .arg(danger, withAlpha(red(dark), 0.12).name(QColor::HexArgb), withAlpha(red(dark), 0.22).name(QColor::HexArgb),
            warm, withAlpha(red(dark), 0.40).name(QColor::HexArgb),
            withAlpha(amber(dark), 0.12).name(QColor::HexArgb), withAlpha(amber(dark), 0.40).name(QColor::HexArgb),
            quiet, side)
        .arg(sideLine, sideHover, sidePressed);
}

} // namespace Appearance
