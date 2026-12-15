// SPDX-License-Identifier: GPL-2.0-or-later
// Shared look of the main window and the tray panel: one status badge and one
// small stylesheet, both drawn from the system palette so light and dark
// appearance follow the system without extra code.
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

enum class Status { Off, Busy, BusyDim, On, Blocked };

inline QColor statusColor(Status status)
{
    switch (status) {
    case Status::On: return QColor("#1a9c5b");
    case Status::Busy: return QColor("#d98e04");
    case Status::BusyDim: return QColor("#e8c06a");
    case Status::Blocked: return QColor("#c0392b");
    case Status::Off: break;
    }
    return QColor("#8a8f98");
}

// A round badge with a shield: a check mark when connected, a bar when the
// network is blocked, an empty shield otherwise.
inline QPixmap statusPixmap(Status status, int side = 44)
{
    const qreal ratio = qApp ? qApp->devicePixelRatio() : 1.0;
    QPixmap pixmap(QSize(side, side) * ratio);
    pixmap.setDevicePixelRatio(ratio);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    const QColor color = statusColor(status);
    QColor fill = color;
    fill.setAlpha(38);
    painter.setPen(Qt::NoPen);
    painter.setBrush(fill);
    painter.drawEllipse(QRectF(0, 0, side, side));

    const qreal unit = side / 44.0;
    painter.translate(side / 2.0, side / 2.0);
    painter.scale(unit, unit);
    QPainterPath shield;
    shield.moveTo(0, -12);
    shield.lineTo(9, -8.5);
    shield.lineTo(9, -1);
    shield.cubicTo(9, 5.5, 5, 10, 0, 12.5);
    shield.cubicTo(-5, 10, -9, 5.5, -9, -1);
    shield.lineTo(-9, -8.5);
    shield.closeSubpath();
    QPen outline(color, 2.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    painter.setPen(outline);
    painter.setBrush(Qt::NoBrush);
    painter.drawPath(shield);
    if (status == Status::On) {
        QPainterPath check;
        check.moveTo(-4, 0.5);
        check.lineTo(-1, 3.5);
        check.lineTo(4.5, -3);
        painter.drawPath(check);
    } else if (status == Status::Blocked) {
        painter.drawLine(QPointF(-4, 0), QPointF(4, 0));
    }
    return pixmap;
}

// A gear: the button that opens the application settings.
inline QIcon settingsIcon(const QColor& color, int side = 20)
{
    const qreal ratio = qApp ? qApp->devicePixelRatio() : 1.0;
    QPixmap pixmap(QSize(side, side) * ratio);
    pixmap.setDevicePixelRatio(ratio);
    pixmap.fill(Qt::transparent);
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

// Applies to the widgets that carry these names or properties, in the main
// window and in the tray panel alike.
inline QString styleSheet()
{
    return QStringLiteral(
        "QPushButton[primary=\"true\"] { background: #1f6feb; color: white; border: none;"
        " border-radius: 8px; padding: 8px 16px; font-weight: 600; }"
        "QPushButton[primary=\"true\"]:hover { background: #1a5fd0; }"
        "QPushButton[primary=\"true\"]:pressed { background: #1552b8; }"
        "QPushButton[primary=\"true\"]:disabled { background: palette(mid); color: palette(window); }"
        "QLabel[role=\"title\"] { font-size: 17px; font-weight: 600; }"
        "QLabel[role=\"heading\"] { font-weight: 600; }"
        "QLabel[role=\"muted\"] { color: palette(placeholder-text); }"
        "QLabel[role=\"hint\"] { color: palette(placeholder-text); font-size: 11px; }"
        "QLabel[role=\"error\"] { color: #c0392b; }"
        "QLabel[role=\"caution\"] { color: #b7791f; font-size: 11px; }"
        "QToolButton[role=\"disclosure\"] { border: none; color: palette(placeholder-text); padding: 2px 0; }"
        "QToolButton#serverListControl { border: 1px solid palette(mid); border-radius: 6px; padding: 3px 9px; }"
        "QToolButton#serverListControl:hover { background: palette(midlight); }"
        "QToolButton#serverListControl::menu-indicator { image: none; }"
        "QToolButton#settingsButton { border: none; border-radius: 6px; padding: 5px; }"
        "QToolButton#settingsButton:hover { background: palette(midlight); }"
        "QPushButton[role=\"link\"] { border: none; color: palette(link); padding: 2px 6px; }"
        "QPushButton[role=\"link\"]:hover { text-decoration: underline; }"
        "QFrame[role=\"panel\"] { background: palette(window); border: 1px solid palette(mid); border-radius: 12px; }");
}

} // namespace Appearance
