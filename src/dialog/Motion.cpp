// SPDX-License-Identifier: GPL-2.0-or-later
#include "Motion.h"

#include <QtCore/qsystemdetection.h>

#if defined(Q_OS_MACOS)
#include <objc/message.h>
#include <objc/runtime.h>
#elif defined(Q_OS_WIN)
#include <windows.h>
#endif

namespace {

bool s_preference = true;
bool s_frozen = false;
qreal s_progress = 0;
int s_override = -1;
int s_system = -1; // not asked yet

bool askSystem()
{
#if defined(Q_OS_MACOS)
    // -[NSWorkspace accessibilityDisplayShouldReduceMotion], called through the
    // Objective-C runtime: the preference file behind it is not readable by an
    // ordinary application, and one call does not justify an Objective-C++
    // source in a C++ project.
    Class workspaceClass = objc_getClass("NSWorkspace");
    if (!workspaceClass) return false;
    const SEL shared = sel_registerName("sharedWorkspace");
    const SEL reduce = sel_registerName("accessibilityDisplayShouldReduceMotion");
    const id workspace = reinterpret_cast<id (*)(Class, SEL)>(objc_msgSend)(workspaceClass, shared);
    if (!workspace || !class_respondsToSelector(workspaceClass, reduce)) return false;
    return reinterpret_cast<BOOL (*)(id, SEL)>(objc_msgSend)(workspace, reduce);
#elif defined(Q_OS_WIN)
    // "Show animations in Windows" switched off.
    BOOL animations = TRUE;
    if (!SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &animations, 0)) return false;
    return !animations;
#else
    return false;
#endif
}

} // namespace

namespace Motion {

void setPreference(bool on) { s_preference = on; }
bool preference() { return s_preference; }

bool systemReducesMotion()
{
    if (s_override >= 0) return s_override == 1;
    if (s_system < 0) s_system = askSystem() ? 1 : 0;
    return s_system == 1;
}

void refresh() { s_system = askSystem() ? 1 : 0; }
void overrideSystem(int reduce) { s_override = reduce < 0 ? -1 : (reduce ? 1 : 0); }

void freeze(qreal progress)
{
    s_frozen = true;
    s_progress = qBound<qreal>(0, progress, 1);
}
void thaw() { s_frozen = false; }
bool frozen() { return s_frozen; }
qreal frozenProgress() { return s_progress; }

bool enabled() { return s_preference && !s_frozen && !systemReducesMotion(); }

} // namespace Motion
