// SPDX-License-Identifier: GPL-2.0-or-later
// The card of the main window about a network that wants a login first: what
// is to be done now, and the button for it. The small panel outside the office
// says the same with the same words (OutsidePanel).
#pragma once

#include "Lang.h"
#include "OfficeView.h"

#include <QFrame>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

namespace PortalWords {
using Lang::t;
// Its hyphen is one that no line ends with: the panel is narrow.
inline QString login() { return t("This network asks you to sign in to Wi\u2011Fi first", "Эта сеть просит сначала войти в Wi\u2011Fi"); }
inline QString loginButton() { return t("Open for 15 minutes and sign in", "Открыть на 15 минут и войти"); }
inline QString done() { return t("Signed in, now connect the VPN", "Вход выполнен, подключите VPN"); }
inline QString connect() { return t("Connect", "Подключиться"); }
constexpr int minutes = 15; // of loginButton()
}

class PortalCard : public QFrame {
    Q_OBJECT
public:
    enum class Kind {
        None,
        Login, // closed, and the network wants a login
        Page,  // open for it, not done yet
        Done,  // signed in: now the VPN
    };

    explicit PortalCard(QWidget* parent = nullptr) : QFrame(parent)
    {
        setObjectName("portalCard");
        auto column = new QVBoxLayout(this);
        column->setSpacing(8);
        column->setContentsMargins(12, 10, 12, 10);
        text = new QLabel(this);
        text->setObjectName("portalText");
        text->setWordWrap(true);
        column->addWidget(text);
        button = new QPushButton(this);
        button->setObjectName("portalButton");
        button->setProperty("primary", true);
        button->setCursor(Qt::PointingHandCursor);
        button->setAttribute(Qt::WA_LayoutUsesWidgetRect); // see MainWindow
        column->addWidget(button, 0, Qt::AlignLeft);
        connect(button, &QPushButton::clicked, this, [this] {
            if (m_kind == Kind::Login) emit loginWanted();
            else if (m_kind == Kind::Page) emit pageWanted();
            else if (m_kind == Kind::Done) emit connectWanted();
        });
        hide();
    }

    // "connected": a VPN is up; "connecting": one is on its way.
    static Kind kindFor(const OfficeView::State& state, bool connected, bool connecting)
    {
        if (connected) return Kind::None;
        if (state.wantsLogin()) return Kind::Login;
        if (connecting) return Kind::None;
        return state.signedIn() ? Kind::Done : state.signingIn() ? Kind::Page : Kind::None;
    }

    // Comes with every status. True: the window needs another height.
    bool setKind(Kind kind)
    {
        const auto before = text->text();
        switch (kind) {
        case Kind::None: break;
        case Kind::Login:
            text->setText(PortalWords::login() + QLatin1Char('.'));
            button->setText(PortalWords::loginButton());
            break;
        case Kind::Page:
            text->setText(Lang::t("Sign in to the network on the page in the browser.", "Войдите в сеть на странице в браузере."));
            button->setText(Lang::t("Open the sign-in page", "Открыть страницу входа"));
            break;
        case Kind::Done:
            text->setText(PortalWords::done() + QLatin1Char('.'));
            button->setText(PortalWords::connect());
            break;
        }
        const bool other = (m_kind == Kind::None) != (kind == Kind::None) || before != text->text();
        m_kind = kind;
        setVisible(kind != Kind::None);
        return other;
    }
    Kind kind() const { return m_kind; }

    QLabel* text;
    QPushButton* button;

signals:
    void loginWanted();
    void pageWanted();
    void connectWanted();

private:
    Kind m_kind = Kind::None;
};
