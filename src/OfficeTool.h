// SPDX-License-Identifier: GPL-2.0-or-later
// office.json on the command line, for administrators and for the installers:
//
//   --office-policy-check FILE    is it right, and what does it say?
//   --office-policy-install FILE  makes it the office.json of this computer
//     ... --from-installer        and keeps a copy next to it, office.default.json
//     ... --sha256 HEX            only if the file is the one with this SHA-256
//   --office-policy-reset         puts that copy back
//     ... --sha256 HEX            only if the copy is the one with this SHA-256
//   --office-check [FILE]         asks every server over every connection
//
// The answers are English, one fact per line, all of them on the standard
// output: the installers keep it in their logs, and on Windows a pipe of the
// shell shows nothing else. docs/office-mode.md explains them.
#pragma once

#include "OfficeTypes.h"

#include <QFileInfo>
#include <QStringList>
#include <atomic>

namespace Office { struct Policy; }
class QTextStream;

// Runs the command. The exit code: 0 - yes (the file is right; it is installed,
// or did not have to be; this is the office), 1 - no, 2 - the question could
// not be asked: a wrong command line, or --office-check without a usable file.
int runOfficeTool(int argc, char** argv);

// The commands without the process around them.
namespace OfficeTool {

// A command line taken apart. Nothing of it is looked at yet.
struct Request {
    enum class Kind { None, CheckPolicy, Install, Reset, CheckOffice };
    Kind kind = Kind::None; // None: no command of these, or one with something it does not know
    QString file;
    bool fromInstaller = false;
    QByteArray digest;      // the SHA-256 the file has to have; empty: whatever is there
};
inline Request request(const QStringList& arguments)
{
    using Kind = Request::Kind;
    Request wanted;
    const auto command = arguments.value(0);
    const bool install = command == QLatin1String("--office-policy-install"), reset = command == QLatin1String("--office-policy-reset");
    const bool office = command == QLatin1String("--office-check");
    if ((office && arguments.size() <= 2) || (command == QLatin1String("--office-policy-check") && arguments.size() == 2)) {
        wanted.kind = office ? Kind::CheckOffice : Kind::CheckPolicy;
        wanted.file = arguments.value(1);
        return wanted;
    }
    if ((!install && !reset) || (install && arguments.size() < 2)) return wanted;
    if (install) wanted.file = arguments.at(1);
    for (qsizetype next = install ? 2 : 1; next < arguments.size(); ++next) {
        const auto& option = arguments.at(next);
        if (install && option == QLatin1String("--from-installer") && !wanted.fromInstaller) { wanted.fromInstaller = true; continue; }
        if (option != QLatin1String("--sha256") || !wanted.digest.isEmpty() || ++next == arguments.size()) return {};
        // fromHex() skips what is no digit: only the very text it would write itself.
        const auto text = arguments.at(next).toLatin1().toLower();
        wanted.digest = QByteArray::fromHex(text);
        if (wanted.digest.size() != 32 || wanted.digest.toHex() != text) return {};
    }
    wanted.kind = install ? Kind::Install : Kind::Reset;
    return wanted;
}

int checkPolicy(const QString& file, QTextStream& out);
// "target" is replaced only by a file with a greater version, or if it is
// missing or cannot be used.
// "fromInstaller": the file is also kept as broughtFile(), whatever is
// installed and may stay.
// "digest": the SHA-256 of the file somebody was asked about. The settings wait
// for the administrator with the file in a folder of the account, where any
// program of that account can put another one meanwhile.
int installPolicy(const QString& file, const QString& target, QTextStream& out, bool fromInstaller = false, const QByteArray& digest = {});
// Puts broughtFile() back in place of "target", also over a greater version.
// "digest": of the copy as the settings described it.
int resetPolicy(const QString& target, QTextStream& out, const QByteArray& digest = {});
// The file the installer brought, next to the installed one.
inline QString broughtFile(const QString& target) { return QFileInfo(target).absolutePath() + QStringLiteral("/office.default.json"); }
int checkOffice(const QString& file, QTextStream& out);

// One connection, and what every server of the policy answered over it, in the
// order of the policy; nothing for a connection that is not asked. All are
// asked at once. Blocks for some seconds: the window does it in a thread.
struct Asked {
    Office::Link link;
    QList<Office::CheckResult> answers;
};
QList<Asked> ask(const Office::Policy& policy, const std::atomic<bool>* cancelled = nullptr);

} // namespace OfficeTool
