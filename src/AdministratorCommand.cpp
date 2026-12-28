// SPDX-License-Identifier: GPL-2.0-or-later
#include "AdministratorCommand.h"

#include <QCoreApplication>
#include <QDir>
#ifdef Q_OS_WIN
// clang-format off
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
// clang-format on
#else
#include <QFile>
#include <QProcess>
#include <sys/stat.h>
#endif

namespace AdministratorCommand {
namespace {

constexpr auto exitMark = "OPENCONNECT_EXIT=";
constexpr int sliceMs = 100; // "cancelled" is looked at this often

#ifndef Q_OS_WIN
// The copy that only root can change. The one in /Applications belongs to every
// administrator account, also to a program that runs in it.
QString protectedProgram()
{
    const auto path = QStringLiteral("/Library/PrivilegedHelperTools/OpenConnect-KillSwitch/Runtime.app/Contents/MacOS/OpenConnect-GUI-KillSwitch");
    struct stat info{};
    return ::lstat(QFile::encodeName(path).constData(), &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == 0 && !(info.st_mode & 0022)
        ? path : QString();
}
#endif

} // namespace

QString windowsCommandLine(const QStringList& arguments)
{
    QStringList quoted;
    for (const auto& argument : arguments) {
        QString text(QLatin1Char('"'));
        int slashes = 0;
        for (const auto character : argument) {
            if (character == QLatin1Char('\\')) { ++slashes; continue; }
            // Backslashes are doubled only where a quotation mark follows them.
            text += QString(character == QLatin1Char('"') ? 2 * slashes + 1 : slashes, QLatin1Char('\\')) + character;
            slashes = 0;
        }
        quoted << text + QString(2 * slashes, QLatin1Char('\\')) + QLatin1Char('"');
    }
    return quoted.join(QLatin1Char(' '));
}

QStringList osascriptArguments(const QString& why, const QStringList& command, bool withRights)
{
    // The answer of the command comes back whatever it was. Without the line at
    // the end a "no" would be an error of the script, like a closed dialog.
    const QStringList script{
        QStringLiteral("on run argv"),
        QStringLiteral("set theCommand to \"\""),
        QStringLiteral("repeat with thePart in (items 2 thru -1 of argv)"),
        QStringLiteral("set theCommand to theCommand & quoted form of (contents of thePart) & \" \""),
        QStringLiteral("end repeat"),
        QStringLiteral("set theCommand to theCommand & \"2>&1; printf '%1%d' \\\"$?\\\"\"").arg(QLatin1String(exitMark)),
        withRights ? QStringLiteral("do shell script theCommand with prompt (item 1 of argv) with administrator privileges")
                   : QStringLiteral("do shell script theCommand"),
        QStringLiteral("end run")};
    QStringList arguments;
    for (const auto& line : script) arguments << QStringLiteral("-e") << line;
    return arguments << why << command;
}

Result osascriptResult(int exitCode, const QByteArray& output, const QByteArray& error)
{
    if (exitCode != 0) return {error.contains("(-128)") ? Result::Cancelled : Result::Failed, {}}; // userCanceledErr
    // AppleScript ends lines the old way of the Mac.
    auto said = QString::fromUtf8(output).replace(QLatin1Char('\r'), QLatin1Char('\n'));
    const auto mark = said.lastIndexOf(QLatin1String(exitMark));
    bool number = false;
    const int code = mark < 0 ? -1 : said.mid(mark + qstrlen(exitMark)).trimmed().toInt(&number);
    if (!number) return {};
    // 126 and 127 are said by the shell: there was no program to start.
    return {code == 0 ? Result::Done : code >= 126 ? Result::Failed : Result::Refused, said.left(mark).trimmed()};
}

#ifdef Q_OS_WIN
Result run(const QStringList& arguments, const QString&, quintptr window, const std::atomic<bool>* cancelled)
{
    const auto program = QDir::toNativeSeparators(QCoreApplication::applicationFilePath()).toStdWString();
    const auto parameters = windowsCommandLine(arguments).toStdWString();
    // The shell may hand the question to an extension that needs COM.
    const bool initialized = SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE));
    SHELLEXECUTEINFOW wanted{};
    wanted.cbSize = sizeof(wanted);
    wanted.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    wanted.hwnd = reinterpret_cast<HWND>(window); // puts the question in front of this window
    wanted.lpVerb = L"runas";
    wanted.lpFile = program.c_str();
    wanted.lpParameters = parameters.c_str();
    wanted.nShow = SW_HIDE;
    Result result;
    if (!ShellExecuteExW(&wanted)) {
        if (GetLastError() == ERROR_CANCELLED) result.kind = Result::Cancelled;
    } else if (wanted.hProcess) {
        DWORD state = WAIT_TIMEOUT, code = 0;
        while (state == WAIT_TIMEOUT && !(cancelled && *cancelled)) state = WaitForSingleObject(wanted.hProcess, sliceMs);
        if (state == WAIT_OBJECT_0 && GetExitCodeProcess(wanted.hProcess, &code))
            result.kind = code == 0 ? Result::Done : Result::Refused;
        CloseHandle(wanted.hProcess);
    }
    if (initialized) CoUninitialize();
    return result;
}
#else
Result run(const QStringList& arguments, const QString& why, quintptr, const std::atomic<bool>* cancelled)
{
    const auto program = protectedProgram();
    if (program.isEmpty()) return {};
    QProcess script;
    script.start(QStringLiteral("/usr/bin/osascript"), osascriptArguments(why, QStringList{program} + arguments));
    if (!script.waitForStarted()) return {};
    script.closeWriteChannel();
    while (!script.waitForFinished(sliceMs)) {
        if (script.state() == QProcess::NotRunning) break;
        if (!cancelled || !*cancelled) continue;
        script.kill(); // the dialog goes with it
        script.waitForFinished(1000);
        return {Result::Cancelled, {}};
    }
    if (script.exitStatus() != QProcess::NormalExit) return {};
    return osascriptResult(script.exitCode(), script.readAllStandardOutput(), script.readAllStandardError());
}
#endif

} // namespace AdministratorCommand
