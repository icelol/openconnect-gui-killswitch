// SPDX-License-Identifier: GPL-2.0-or-later
// One command of this program with the rights of an administrator. The system
// asks for them in a window of its own: UAC on Windows, the dialog for the
// password on macOS. The interface itself never gets these rights and never
// sees the password.
#pragma once

#include <QString>
#include <QStringList>

#include <atomic>

namespace AdministratorCommand {

struct Result {
    enum Kind {
        Done,      // the command said yes
        Refused,   // it ran and said no; "output" tells why where the system hands it over (macOS)
        Cancelled, // the person did not give the rights
        Failed,    // nobody could be asked, or the command did not run
    };
    Kind kind = Failed;
    QString output; // of the command, in English
};

// Waits until the person has decided and the command has ended: from a worker
// thread. "why" is the sentence of the macOS dialog, "window" the one the
// question of Windows belongs to. "cancelled": nobody waits for it any more.
Result run(const QStringList& arguments, const QString& why, quintptr window, const std::atomic<bool>* cancelled = nullptr);

// The parts that need no rights, for the tests.
// How Windows programs take a command line apart (CommandLineToArgvW).
QString windowsCommandLine(const QStringList& arguments);
// The arguments of osascript. All that changes is handed over as arguments of
// the script, never as a piece of it: nothing in a path can become a command.
QStringList osascriptArguments(const QString& why, const QStringList& command, bool withRights = true);
Result osascriptResult(int exitCode, const QByteArray& output, const QByteArray& error);

} // namespace AdministratorCommand
