// SPDX-License-Identifier: GPL-2.0-or-later
// What a new office.json does to the mode of a computer once its service has
// read the file. The settings say it before the file is installed, and ask
// where a mode that closes would end. The service alone carries it out
// (OfficeMode::applyWishes); OfficeModeTest holds the two together.
#pragma once

#include "OfficePolicy.h"

namespace Office {

// The mode in force, as the status of the service names it.
struct ModeNow {
    QString mode;         // "outside", "always", "never"; empty: nobody said
    bool trial = false;
    bool waiting = false; // "outside" by a file, before the first proof: the older switch still decides
    bool noOffice = false; // none is set up: "outside" cannot be chosen, the older switch decides
};

struct Wishes {
    QString mode;         // in force afterwards; empty: the older switch stays, and nobody said how it stands
    bool trial = false;
    bool locked = false;
    bool opens = false;   // "outside" is, or may be, chosen here, and afterwards nothing closes in its place
};

inline Wishes wishes(const Policy& file, const ModeNow& now)
{
    const bool unknown = now.mode.isEmpty() && !now.noOffice, wasOutside = now.mode == QLatin1String("outside");
    const bool observe = file.observe.value_or(now.trial);
    Wishes after;
    after.locked = file.locked;
    // A file without a mode leaves the mode to whoever chose it.
    after.mode = now.mode;
    if (file.mode) {
        // With "observe" it is the trial before the mode, not the mode.
        if (*file.mode == QLatin1String("outside") && !file.observe.value_or(false)) after.mode = *file.mode;
        else if (*file.mode == QLatin1String("always")) after.mode = *file.mode;
        // A mode that closes is left: the older switch goes off with it.
        else if (wasOutside && !now.waiting) after.mode = QStringLiteral("never");
        // The older switch stays; under "outside" nobody sees how it stands.
        else if (wasOutside) after.mode.clear();
        after.opens = (wasOutside || unknown) && after.mode != QLatin1String("outside") && after.mode != QLatin1String("always");
    }
    after.trial = observe && after.mode != QLatin1String("outside");
    return after;
}

} // namespace Office
