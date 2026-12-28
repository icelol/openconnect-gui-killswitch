// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

// Tells macOS not to reopen this application by itself at the next sign-in.
// Apple asks this of applications that are started some other way, as ours is
// by its LaunchAgent (NSApplication.h, disableRelaunchOnLogin). Called once,
// after the application object exists. It lasts as long as this process.
void leaveSignInToTheLoginItem();
