// SPDX-License-Identifier: GPL-2.0-or-later
#include "OutsidePanel.h"

#include "Appearance.h"
#include "Lang.h"
#include "PortalCard.h"

#include <QAccessible>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QPainter>
#include <QPushButton>
#include <QScreen>
#include <QToolButton>
#include <QVBoxLayout>

#if defined(Q_OS_MACOS)
#include <objc/message.h>
#include <objc/runtime.h>
#elif defined(Q_OS_WIN)
#include <windows.h>
#include <shellapi.h>
#endif

using Lang::t;

namespace {
int s_screenTaken = -1;
}

// The lock of the blocked state, in the colour of what is being said.
class OutsidePanel::Mark : public QWidget {
public:
    explicit Mark(QWidget* parent) : QWidget(parent) { setFixedSize(34, 34); }
    void setKind(Kind kind) { m_kind = kind; update(); }
protected:
    void paintEvent(QPaintEvent*) override
    {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const bool dark = Appearance::isDark(palette());
        const QColor color = m_kind == Kind::Closed || m_kind == Kind::Login ? Appearance::red(dark)
            : m_kind == Kind::Ending ? Appearance::amber(dark) : Appearance::green(dark);
        const QRectF circle = QRectF(rect()).adjusted(1, 1, -1, -1);
        painter.setPen(QPen(color, 1.6));
        painter.setBrush(Appearance::withAlpha(color, 0.12));
        painter.drawEllipse(circle);
        Appearance::drawLock(painter, circle.center(), 7.5, color);
    }
private:
    Kind m_kind = Kind::Closed;
};

OutsidePanel::OutsidePanel(QWidget* parent)
    // A tool window: in no task switcher and on no task bar. It never gets the
    // keyboard focus. (On macOS a click on it still activates the application.)
    : QWidget(parent, Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint | Qt::WindowDoesNotAcceptFocus)
{
    setObjectName("outsidePanel");
    setAttribute(Qt::WA_ShowWithoutActivating);
    // macOS hides the tool windows of a program that is not in front, and this
    // one is needed exactly then.
    setAttribute(Qt::WA_MacAlwaysShowToolWindow);
    setAttribute(Qt::WA_TranslucentBackground);
    setAttribute(Qt::WA_ContentsMarginsRespectsSafeArea, false); // see TrayPanel

    auto outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    auto frame = m_frame = new QFrame(this);
    frame->setProperty("role", "panel");
    outer->addWidget(frame);
    auto layout = new QVBoxLayout(frame);
    layout->setContentsMargins(14, 12, 12, 12);
    layout->setSpacing(12);

    auto header = new QHBoxLayout;
    header->setSpacing(10);
    m_mark = new Mark(frame);
    header->addWidget(m_mark, 0, Qt::AlignTop);
    title = new QLabel(frame);
    title->setObjectName("outsideTitle");
    title->setProperty("role", "heading");
    title->setWordWrap(true);
    text = new QLabel(frame);
    text->setObjectName("outsideText");
    text->setProperty("role", "muted");
    text->setTextFormat(Qt::PlainText); // the name of a connection may be in it
    text->setWordWrap(true);
    auto words = new QVBoxLayout;
    words->setSpacing(3);
    words->addStretch(1); // one short line stands in the middle of the mark
    words->addWidget(title);
    words->addWidget(text);
    words->addStretch(1);
    header->addLayout(words, 1);
    closeButton = new QToolButton(frame);
    closeButton->setObjectName("outsideClose");
    closeButton->setAutoRaise(true);
    closeButton->setFocusPolicy(Qt::NoFocus);
    closeButton->setCursor(Qt::PointingHandCursor);
    closeButton->setIconSize(QSize(12, 12));
    closeButton->setFixedSize(20, 20);
    header->addWidget(closeButton, 0, Qt::AlignTop);
    layout->addLayout(header);

    auto buttons = new QHBoxLayout;
    buttons->setSpacing(8);
    secondary = new QPushButton(frame);
    secondary->setObjectName("outsideOpen");
    secondary->setProperty("role", "quiet");
    primary = new QPushButton(frame);
    primary->setObjectName("outsideConnect");
    primary->setProperty("primary", true);
    buttons->addStretch(1);
    for (auto button : {secondary, primary}) {
        button->setAttribute(Qt::WA_LayoutUsesWidgetRect); // see TrayPanel
        button->setFocusPolicy(Qt::NoFocus);
        button->setCursor(Qt::PointingHandCursor);
        buttons->addWidget(button);
    }
    layout->addLayout(buttons);
    setFixedWidth(340);

    const auto leave = [this] { hide(); emit closedByPerson(); };
    connect(closeButton, &QToolButton::clicked, this, leave);
    connect(primary, &QPushButton::clicked, this, [this, leave] {
        leave();
        if (m_kind == Kind::Login) emit loginWanted();
        else if (m_kind != Kind::Intro) emit connectWanted();
    });
    connect(secondary, &QPushButton::clicked, this, [this, leave] {
        leave();
        emit openWanted();
    });

    // A monitor is plugged in or pulled, the task bar moves: the panel follows.
    for (auto screen : QGuiApplication::screens()) watch(screen);
    connect(qGuiApp, &QGuiApplication::screenAdded, this, [this](QScreen* screen) { watch(screen); place(); });
    connect(qGuiApp, &QGuiApplication::screenRemoved, this, &OutsidePanel::place, Qt::QueuedConnection);
    connect(qGuiApp, &QGuiApplication::primaryScreenChanged, this, &OutsidePanel::place, Qt::QueuedConnection);
    applyStyle();
    setContent(Kind::Closed);
}

void OutsidePanel::watch(QScreen* screen)
{
    connect(screen, &QScreen::availableGeometryChanged, this, &OutsidePanel::place, Qt::QueuedConnection);
}

void OutsidePanel::setContent(Kind kind, const QString& detail, int minutes)
{
    m_kind = kind;
    QString said;
    switch (kind) {
    case Kind::Closed:
        title->setText(detail.isEmpty()
            ? t("This is not the office network: without VPN the internet is closed",
                "Это не офисная сеть: без VPN интернет закрыт")
            : t("Without VPN the internet is closed", "Без VPN интернет закрыт"));
        said = detail;
        primary->setText(t("Connect", "Подключиться"));
        secondary->setText(t("Open without VPN…", "Открыть без VPN…"));
        break;
    case Kind::Ending:
        title->setText(minutes > 1 ? t("The internet closes in 2 minutes", "Через 2 минуты интернет закроется")
                                   : t("The internet closes in a minute", "Через минуту интернет закроется"));
        said = t("Connect to the VPN or extend the time.", "Подключитесь к VPN или продлите.");
        primary->setText(t("Connect", "Подключиться"));
        secondary->setText(t("Extend", "Продлить"));
        break;
    case Kind::Intro:
        title->setText(t("The block now turns on by itself", "Теперь блокировка включается сама"));
        said = t("Nothing changes on the office network. On another network the internet closes until you connect to the VPN.",
            "В офисной сети ничего не меняется. В другой сети интернет закроется, пока вы не подключитесь к VPN.");
        primary->setText(t("Got it", "Понятно"));
        break;
    case Kind::Login:
        title->setText(PortalWords::login());
        said = t("Until then the VPN cannot connect.", "До этого VPN не подключится.");
        primary->setText(PortalWords::loginButton());
        break;
    case Kind::Done:
        title->setText(PortalWords::done());
        said = detail;
        primary->setText(PortalWords::connect());
        break;
    }
    text->setText(said);
    text->setVisible(!said.isEmpty());
    secondary->setVisible(kind == Kind::Closed || kind == Kind::Ending);
    closeButton->setToolTip(t("Close", "Закрыть"));
    closeButton->setAccessibleName(closeButton->toolTip());
    // Said again only when it has changed: this comes with every status.
    if (accessibleName() != title->text()) setAccessibleName(title->text());
    if (accessibleDescription() != said) setAccessibleDescription(said);
    m_mark->setKind(kind);
    fitHeight();
    place();
}

void OutsidePanel::fitHeight()
{
    // From the inside out: the window learns only now what the words need.
    m_frame->layout()->activate();
    layout()->activate();
    const int height = layout()->hasHeightForWidth() ? layout()->totalHeightForWidth(width())
                                                     : layout()->totalSizeHint().height();
    if (height > 0 && height != this->height()) setFixedHeight(height);
}

void OutsidePanel::applyStyle()
{
    const bool dark = Appearance::isDark(qApp->palette());
    setStyleSheet(Appearance::styleSheet(dark));
    closeButton->setIcon(Appearance::crossIcon(Appearance::secondaryText(dark)));
}

void OutsidePanel::appear()
{
    fitHeight();
    move(spot()); // before it is shown: it does not jump
    show();
    raise();
    // Nobody who listens instead of looking would learn of it otherwise: the
    // focus stays where it is.
    QAccessibleEvent alert(this, QAccessible::Alert);
    QAccessible::updateAccessibility(&alert);
}

void OutsidePanel::place()
{
    if (isVisible()) move(spot());
}

QPoint OutsidePanel::spot() const
{
    QList<Area> areas;
    for (const auto screen : QGuiApplication::screens()) {
        const Area area{screen->geometry(), screen->availableGeometry()};
        if (screen == QGuiApplication::primaryScreen()) areas.prepend(area);
        else areas.append(area);
    }
#ifdef Q_OS_MACOS
    const bool top = true; // the menu bar
#else
    const bool top = false;
#endif
    return placeFor(icon ? icon() : QRect(), size(), areas, top);
}

QPoint OutsidePanel::placeFor(const QRect& icon, const QSize& size, const QList<Area>& screens, bool cornerAtTop)
{
    constexpr int gap = 6, side = 8;
    if (screens.isEmpty()) return {};
    // Icons live in the strip that a task bar or the menu bar keeps for
    // itself, or right at an edge when such a bar hides. A place anywhere else
    // is not one: the icon is in a closed drawer, or the place was reported
    // for another scaling than its screen has.
    const Area* home = nullptr;
    const QPoint centre = icon.center();
    if (icon.isValid())
        for (const auto& screen : screens) {
            if (!screen.full.contains(centre)) continue;
            const int edge = qMin(qMin(centre.x() - screen.full.left(), screen.full.right() - centre.x()),
                qMin(centre.y() - screen.full.top(), screen.full.bottom() - centre.y()));
            if (!screen.free.contains(centre) || edge < 48) home = &screen;
        }
    const QRect area = (home ? *home : screens.first()).free;
    const int right = area.right() + 1, bottom = area.bottom() + 1;
    int x = right - size.width() - side;
    int y = cornerAtTop ? area.top() + side : bottom - size.height() - side;
    if (home) {
        x = centre.x() - size.width() / 2;
        y = centre.y() < area.center().y() ? qMax(icon.bottom() + 1, area.top()) + gap
                                           : qMin(icon.top(), bottom) - size.height() - gap;
    }
    // Whole on the screen, whatever was reported; on a very small one the
    // beginning is what stays visible.
    x = qMax(area.left() + side, qMin(x, right - size.width() - side));
    y = qMax(area.top(), qMin(y, bottom - size.height()));
    return {x, y};
}

void OutsidePanel::overrideScreenTaken(int taken) { s_screenTaken = taken; }

bool OutsidePanel::screenTaken()
{
    if (s_screenTaken >= 0) return s_screenTaken == 1;
#if defined(Q_OS_MACOS)
    // -[NSApplication currentSystemPresentationOptions]: what the program in
    // front has asked for, through the Objective-C runtime as in Motion.cpp.
    if (QGuiApplication::platformName() != QLatin1String("cocoa")) return false;
    Class applicationClass = objc_getClass("NSApplication");
    const SEL options = sel_registerName("currentSystemPresentationOptions");
    if (!applicationClass || !class_respondsToSelector(applicationClass, options)) return false;
    const id application = reinterpret_cast<id (*)(Class, SEL)>(objc_msgSend)(applicationClass, sel_registerName("sharedApplication"));
    if (!application) return false;
    constexpr unsigned long hiddenMenuBar = 1ul << 3, fullScreen = 1ul << 10;
    return reinterpret_cast<unsigned long (*)(id, SEL)>(objc_msgSend)(application, options) & (hiddenMenuBar | fullScreen);
#elif defined(Q_OS_WIN)
    QUERY_USER_NOTIFICATION_STATE state;
    if (FAILED(SHQueryUserNotificationState(&state))) return false;
    if (state == QUNS_BUSY || state == QUNS_RUNNING_D3D_FULL_SCREEN || state == QUNS_PRESENTATION_MODE) return true;
    // 7, QUNS_APP: a program of the Store is in front, in a window or not.
    if (int(state) != 7) return false;
    const HWND front = GetForegroundWindow();
    MONITORINFO monitor{};
    monitor.cbSize = sizeof(monitor);
    RECT window{};
    return front && GetWindowRect(front, &window) && GetMonitorInfoW(MonitorFromWindow(front, MONITOR_DEFAULTTONEAREST), &monitor)
        && window.left <= monitor.rcMonitor.left && window.top <= monitor.rcMonitor.top
        && window.right >= monitor.rcMonitor.right && window.bottom >= monitor.rcMonitor.bottom;
#else
    return false;
#endif
}
