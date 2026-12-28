// SPDX-License-Identifier: GPL-2.0-or-later
// Loads the block that the mode "outside the office" wants, with the office as
// the exception in it. The same steps on macOS and on Windows.
#pragma once

#include "NetworkGuard.h"

namespace Office {

struct Loading {
    QString error;      // empty: the block is there, with the office open in it
    QString neighbours; // not empty: why the devices of a network at home, or the networks next to the office, stay closed
};

// In doubt closed, but no more than that. What cannot be loaded is left out,
// first a printer at home, then the neighbours, then the office too: it is no
// reason to keep an exception of the network before, nor to have no block at all.
inline Loading load(NetworkGuard& guard, const Access& access, const QUrl& gateway)
{
    const auto refused = QStringLiteral("The office exceptions could not be applied: ");
    auto office = access;
    office.locals.clear();
    auto alone = office;
    alone.neighbours.clear();
    Access closed;
    closed.checks = access.checks;
    const QList<Access> steps{access, office, alone, closed, {}};
    QString first, problem;
    qsizetype step = 0;
    for (; step < steps.size(); ++step) {
        if (step && steps[step] == steps[step - 1]) continue;
        problem.clear();
        if (guard.setAccess(steps[step], problem)) {
            if (guard.blockNow(gateway, problem)) break;
            // A block that is there with these exceptions has done its part:
            // what else is wrong with it is said and does not close the office.
            // Windows loads the block also without the exceptions it refuses.
            if (guard.isArmed() && !problem.startsWith(refused)) break;
        }
        if (first.isEmpty()) first = problem;
    }
    if (step == 0 || step == steps.size()) return {problem, {}};
    if (step <= 2) return {problem, first};
    return {first.startsWith(refused) ? first : refused + first, {}};
}

} // namespace Office
