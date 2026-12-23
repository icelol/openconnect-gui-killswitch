// SPDX-License-Identifier: GPL-2.0-or-later
// One answer to "may anything move right now?". Every animated widget asks
// here, so the application setting, the system "reduce motion" setting and the
// frozen frames of the preview mode are honoured in one place.
#pragma once

#include <QtGlobal>

namespace Motion {

// Lengths of the transitions, in milliseconds.
constexpr int Short = 150;
constexpr int Medium = 250;
constexpr int Long = 350;

// The "Animations" setting of the application.
void setPreference(bool on);
bool preference();

// What the operating system says; asked again by refresh(), not on every frame.
bool systemReducesMotion();
void refresh();
// Tests must not depend on the settings of the machine that runs them:
// -1 follows the system, 0 and 1 replace its answer.
void overrideSystem(int reduce);

// Preview mode: nothing runs, and whatever would move is drawn at this
// position (0..1) so that a screenshot is the same every time.
void freeze(qreal progress);
void thaw();
bool frozen();
qreal frozenProgress();

// True when animations may run at all.
bool enabled();

} // namespace Motion
