// SPDX-License-Identifier: GPL-2.0-or-later
// Windows: how the installer asks a running interface to leave.
//
// The interface creates an event named with this prefix and its own process
// number (WindowsSystemService::interfaceQuitEvent). The installer's helper
// (nsis/close-interface.cpp) signals it; the interface then exits at once,
// without a question, without a Disconnect and without touching the block.
// Only SYSTEM and administrators may signal the event.
//
// No Qt here: the helper is built without the Qt runtime.
#pragma once

#define OCGUI_INTERFACE_QUIT_EVENT_PREFIX L"Global\\OpenConnectKillSwitch-interface-quit-"
