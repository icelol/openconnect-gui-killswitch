// SPDX-License-Identifier: GPL-2.0-or-later
// The VPN of somebody else at the same computer. All of it goes through that VPN,
// so this window shows it and can end it. But it is not a connection of this
// window: none of its servers is connected, a loss is not made good from here,
// and quitting leaves the VPN alone.
#pragma once

#include "Lang.h"
#include <QJsonObject>

namespace OtherAccount {

inline bool holds(const QJsonObject& vpn)
{
    return vpn.value(QLatin1String("other")).toBool() && vpn.value(QLatin1String("state")) != QLatin1String("disconnected");
}

// Under the title of the window, in the panel and next to the clock.
inline QString text(bool connected)
{
    return connected ? Lang::t("VPN connected from another account", "VPN подключён из другой учётной записи")
                     : Lang::t("VPN is being connected from another account", "VPN подключается из другой учётной записи");
}

inline QString endedTitle() { return Lang::t("VPN disconnected", "VPN отключён"); }
inline QString endedText() { return Lang::t("It was ended from another account of this computer.", "Его отключили из другой учётной записи этого компьютера."); }

} // namespace OtherAccount
