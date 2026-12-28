// SPDX-License-Identifier: GPL-2.0-or-later
#include "MacRelaunch.h"
#import <AppKit/AppKit.h>

void leaveSignInToTheLoginItem()
{
    [NSApp disableRelaunchOnLogin];
}
