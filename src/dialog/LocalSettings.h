// SPDX-License-Identifier: GPL-2.0-or-later
// The page "Local network" of the application settings: printers and other
// devices of the network the computer is in now, while the block is on. The
// service decides whether this network can be allowed; the page says why not.
#pragma once

#include "Lang.h"
#include "OfficeView.h"
#include "SettingRow.h"

#include <QCheckBox>
#include <QJsonObject>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

#include <functional>

class LocalSettings : public QWidget {
public:
    // Not with a service that does not know it, nor against the administrator.
    static bool offered(const QJsonObject& status)
    {
        return status.value("local").toObject().value("available").toBool();
    }

    explicit LocalSettings(const QJsonObject& status, QWidget* parent = nullptr) : QWidget(parent)
    {
        using Lang::t;
        auto column = new QVBoxLayout(this);
        column->setSpacing(2);

        box = new QCheckBox(this);
        box->setObjectName("localNetworkBox");
        column->addWidget(SettingRow::create(t("Allow printers and other devices on this network", "Разрешить принтеры и другие устройства в этой сети"),
            t("While the block is on, this computer reaches printers, televisions and shared folders next to it, with the VPN and without. "
              "The internet stays closed without VPN, and nobody can connect to this computer. The router and what is attached to it stay closed too. "
              "Holds for this network only and is remembered for it.",
              "Пока включена блокировка, этот компьютер видит принтеры, телевизоры и общие папки рядом, с VPN и без него. "
              "Интернет без VPN остаётся закрыт, подключиться к этому компьютеру нельзя. Роутер и то, что включено в него по USB, тоже закрыты. "
              "Действует только в этой сети и запоминается для неё."),
            box, false, false, this));

        where = new QLabel(this);
        where->setObjectName("localNetworkWhere");
        where->setTextFormat(Qt::PlainText);
        where->setWordWrap(true);
        where->setProperty("role", "hint");
        column->addWidget(where);

        note = new QLabel(this);
        note->setObjectName("localNetworkNote");
        note->setTextFormat(Qt::PlainText);
        note->setWordWrap(true);
        note->setProperty("role", "hint");
        column->addWidget(note);

        forget = new QPushButton(t("Forget all", "Забыть все"), this);
        forget->setObjectName("localNetworkForgetButton");
        forget->setAutoDefault(false);
        auto row = SettingRow::create(t("Allowed networks", "Разрешённые сети"), {}, forget, false, false, this);
        count = row->findChild<QLabel*>("settingHelp");
        count->setObjectName("localNetworkCount");
        column->addWidget(row);
        column->addStretch(1);

        connect(forget, &QPushButton::clicked, this, [this] { if (ask) ask({{"forget", true}}); });
        connect(box, &QCheckBox::clicked, this, [this] { m_moved = false; say(); });
        // The service looks at the network only as long as somebody asks.
        m_look.setInterval(45 * 1000);
        connect(&m_look, &QTimer::timeout, this, [this] { if (ask) ask({{"look", true}}); });
        follow(status);
    }

    // The status of the service, as often as it comes while the page is there.
    void follow(const QJsonObject& status)
    {
        using Lang::t;
        const auto local = status.value("local").toObject();
        const bool here = local.value("here").toBool(), possible = here || local.value("canAdd").toBool();
        // What was ticked and not saved yet stays, unless the network is another
        // one now: the service tells them apart by "network", and takes a tick
        // only for the one it was made in.
        const auto network = local.value("network").toString();
        const bool another = network != m_network;
        if (another && box->isEnabled() && box->isChecked() != m_here) m_moved = true;
        if (!possible || another || here != m_here || box->isChecked() == m_here) box->setChecked(here);
        m_here = here;
        m_network = network;
        box->setEnabled(possible);

        const auto link = OfficeView::connectionName(local.value("link").toString());
        where->setText(link.isEmpty() ? QString() : t("Now this is the network of the connection “%1”.", "Сейчас это сеть подключения «%1».").arg(link));
        where->setVisible(!link.isEmpty());

        m_why = local.value("why").toString();
        const auto place = OfficeView::State::of(status).place;
        m_open = possible && (!status.value("firewall").toObject().value("armed").toBool()
            || place == OfficeView::Place::Office || place == OfficeView::Place::Opened);
        say();

        const int networks = local.value("networks").toInt();
        count->setText(networks > 0 ? t("Allowed: %1.", "Разрешено: %1.").arg(networks)
                                    : t("None yet.", "Пока нет."));
        forget->setEnabled(networks > 0);
    }

    // What the person has changed, as the command "local-network" takes it;
    // empty when nothing was.
    QJsonObject changes() const
    {
        return box->isEnabled() && box->isChecked() != m_here ? QJsonObject{{"here", box->isChecked()}, {"network", m_network}} : QJsonObject();
    }

    std::function<void(const QJsonObject&)> ask; // sends the command

    QCheckBox* box;
    QPushButton* forget;
    QLabel* where;
    QLabel* note;
    QLabel* count;

protected:
    void showEvent(QShowEvent* event) override
    {
        QWidget::showEvent(event);
        if (ask) ask({{"look", true}});
        m_look.start();
    }
    void hideEvent(QHideEvent* event) override
    {
        m_look.stop();
        QWidget::hideEvent(event);
    }

private:
    // Under the box: why it cannot be ticked, or what has happened to the tick.
    void say()
    {
        using Lang::t;
        const auto text = !m_why.isEmpty() ? reason(m_why)
            : m_moved ? t("The network has changed: the tick was for the one before.", "Сеть сменилась: флажок был для прежней.")
            : m_open ? t("The internet is open now, so these devices can be reached anyway.", "Сейчас интернет открыт, эти устройства доступны и так.")
            : QString();
        note->setText(text);
        note->setVisible(!text.isEmpty());
    }

    static QString reason(const QString& why)
    {
        using Lang::t;
        if (why == QLatin1String("offline")) return t("There is no network now.", "Сейчас нет сети.");
        if (why == QLatin1String("no-router"))
            return t("This network cannot be allowed: its router did not say who it is, so the network cannot be told from others.",
                "Эту сеть разрешить нельзя: её роутер не назвал себя, и её не отличить от других.");
        if (why == QLatin1String("shared-router"))
            return t("This network cannot be allowed: its router has an address that routers of other networks have too.",
                "Эту сеть разрешить нельзя: у её роутера такой же адрес, как у роутеров в других сетях.");
        if (why == QLatin1String("made-up-router"))
            return t("This network cannot be allowed: its router made up its own address, as a phone that shares its connection does, so the network cannot be told from others.",
                "Эту сеть разрешить нельзя: её роутер сам придумал себе адрес, как телефон, который раздаёт интернет, и её не отличить от других.");
        if (why == QLatin1String("not-private"))
            return t("This network cannot be allowed: its devices have addresses of the internet.",
                "Эту сеть разрешить нельзя: у устройств в ней адреса из интернета.");
        if (why == QLatin1String("too-wide"))
            return t("This network cannot be allowed: it is too large for a home network.",
                "Эту сеть разрешить нельзя: для домашней она слишком большая.");
        if (why == QLatin1String("company"))
            return t("This network cannot be allowed: its addresses are the same as in the company network.",
                "Эту сеть разрешить нельзя: адреса в ней такие же, как в сети компании.");
        if (why == QLatin1String("vpn"))
            return t("While the VPN is connected the devices here stay closed: it leads to the same addresses.",
                "Пока подключён VPN, устройства здесь закрыты: он ведёт к таким же адресам.");
        if (why == QLatin1String("full"))
            return t("There is no room for another network. Forget the allowed ones first.",
                "Больше сетей не запомнить. Сначала забудьте разрешённые.");
        if (why == QLatin1String("policy")) return t("Switched off by the administrator.", "Отключено администратором.");
        return t("Looking at the network…", "Смотрим, что это за сеть…");
    }

    bool m_here = false, m_moved = false, m_open = false;
    QString m_network, m_why;
    QTimer m_look;
};
