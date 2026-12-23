// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <QJsonObject>
#include <QString>
#include <QtGlobal>
#include <functional>

namespace WindowsSystemService {
QString directory();
QString allowedUser();
bool isSystem();
bool protectDirectory(QString& error);
bool protectFile(const QString& path, QString& error);
bool prepareEnvironment(QString& error);
bool trustedFile(const QString& path);
bool trustedClient(qintptr pipe);
// Narrows the control pipe from "everyone, full control" to SYSTEM,
// Administrators and the designated desktop account.
bool restrictControlPipe(const QString& name, QString& error);
bool trustedServer(qintptr pipe);
int dispatch(const std::function<int()>& run);
bool stopping();
int install();
int stop();
int checkInterfaceClosed();
// The event through which the installer asks this running interface to leave
// (see WindowsInterfaceQuit.h). Null when it could not be created; the
// installer then ends the process instead. The handle lives as long as the
// process and is returned as a plain pointer to keep <windows.h> out of callers.
void* interfaceQuitEvent();
int uninstall();
int recover();
void hardenLibrarySearch();
}
