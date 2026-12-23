// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <QString>

QString bootProtectionPath();
int runBootProtection(int argc, char** argv);

class NetworkGuard;
class QTextStream;
// The last step of "--boot-guard" on a prepared guard: restores what is saved
// and prints the line that ends up in the boot or install log. "installer"
// is the package's restore step, see NetworkGuard::restoreBootProtectionForInstaller.
int restoreSavedProtection(NetworkGuard& guard, bool installer, const QString& host, QTextStream& out, QTextStream& err);
