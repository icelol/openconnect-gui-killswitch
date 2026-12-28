// SPDX-License-Identifier: GPL-2.0-or-later
// "The office network" in the settings: where its file is, who is asked, who
// may change it, and the words for all of that. The window reads the file by
// itself, everybody may; it never writes it.
#pragma once

#include "../AdministratorCommand.h"
#include "../OfficeDraft.h"
#include "../OfficeTool.h"
#include "../OfficeWishes.h"

#include <functional>
#include <optional>

namespace OfficeNetwork {

// What the window needs of the computer; the tests and the preview bring their own.
struct Backend {
    // The file in force, and the one the installer brought. Nothing: there is none.
    std::function<std::optional<QByteArray>()> installed, brought;
    // Both from a worker thread.
    std::function<QList<OfficeTool::Asked>(const Office::Policy&, const std::atomic<bool>*)> ask;
    std::function<AdministratorCommand::Result(const QStringList&, quintptr window, const std::atomic<bool>*)> command;
};
Backend backend();
void setBackendForTests(const std::optional<Backend>& backend);

// A file somebody chose or the installed one: at most 64 KB, without the mark
// Windows editors put in front. Nothing if there is no such file; empty if it
// cannot be read.
std::optional<QByteArray> readFile(const QString& path);

// What the installed file says, a line for each thing.
QStringList summary(const std::optional<QByteArray>& installed, const std::optional<QByteArray>& brought);
// What the fields of the window leave out: the check servers, the mode, what is
// switched off, where the log goes. What saving does is said by savingInWords().
QStringList restInWords(const Office::Draft& draft);
// What follows from the answers, and who answered what.
QString answersInWords(const Office::Policy& policy, const QList<OfficeTool::Asked>& answers);

// What a file does to the mode of this computer once the service has read it.
// "now": the mode in force, as far as the page was told. Nothing: the file
// cannot be used, and no command will install it.
std::optional<Office::Wishes> wishesOf(const QByteArray& file, const Office::ModeNow& now);
// The same in sentences: the mode, the trial, the lock.
QStringList modeInWords(const Office::Wishes& after, const Office::ModeNow& now);
// Next to "Save". Nothing where the file leaves the mode to whoever chose it.
QStringList savingInWords(const QByteArray& file, const Office::ModeNow& now);
// Next to the button that puts the installer's file back: the fields show
// another file. Empty for a file that cannot be used.
QString broughtInWords(const QByteArray& brought, const Office::ModeNow& now);
// The line of the page after the window has put a file in place.
QString newsInWords(const QByteArray& file, const Office::ModeNow& now, bool putBack);

} // namespace OfficeNetwork
