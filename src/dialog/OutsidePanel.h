// SPDX-License-Identifier: GPL-2.0-or-later
// The small panel that says why the internet has stopped: this is not the
// office network. It comes up by itself next to the icon near the clock, so it
// has to be polite: it never takes the keyboard, is not in the task switcher,
// and does not come while another program fills the screen.
//
// Like the panel of the icon it has no logic of its own: the main window knows
// when it is needed and receives its clicks.
#pragma once

#include <QList>
#include <QPoint>
#include <QRect>
#include <QWidget>

#include <functional>

class QLabel;
class QPushButton;
class QScreen;
class QToolButton;

class OutsidePanel : public QWidget {
    Q_OBJECT
public:
    enum class Kind {
        Closed, // another network: the internet is closed without VPN
        Ending, // what was opened by hand closes in a moment
        Intro,  // the mode has begun to work, said once
        Login,  // closed, and the network wants a login first
        Done,   // signed in there: now the VPN
    };

    explicit OutsidePanel(QWidget* parent = nullptr);

    // The words in the chosen language. `detail` replaces the line under the
    // title of Closed and Done; `minutes` are those left for Ending.
    void setContent(Kind kind, const QString& detail = {}, int minutes = 2);
    Kind kind() const { return m_kind; }

    // On the screen, next to the icon, without touching the keyboard focus.
    void appear();
    // The stylesheet and the drawn marks for a light or a dark appearance.
    void applyStyle();
    // Where the icon near the clock is; an empty answer: not known.
    std::function<QRect()> icon;

    // Another program fills the screen: a film, a presentation, a game.
    static bool screenTaken();
    // Tests must not depend on the machine that runs them: -1 asks the system.
    static void overrideScreenTaken(int taken);

    // The screen as the arithmetic needs it: all of it, and what the task bar
    // or the menu bar leaves.
    struct Area { QRect full, free; };
    // Next to the icon, or in the corner of the first screen when the place of
    // the icon makes no sense; always whole on that screen.
    static QPoint placeFor(const QRect& icon, const QSize& size, const QList<Area>& screens, bool cornerAtTop);

    QLabel* title;
    QLabel* text;
    QPushButton* primary;   // "Connect", for Intro "Got it", for Login "Open for 15 minutes and sign in"
    QPushButton* secondary; // "Open without VPN…", for Ending "Extend"; only for these two
    QToolButton* closeButton;

signals:
    void closedByPerson(); // by any of its buttons; then what the button is for
    void connectWanted();
    void openWanted();
    void loginWanted();

private:
    class Mark;
    void fitHeight();
    QPoint spot() const;
    void place();
    void watch(QScreen* screen);

    QWidget* m_frame;
    Mark* m_mark;
    Kind m_kind = Kind::Closed;
};
