// SPDX-License-Identifier: GPL-2.0-or-later
// The guard of the service in a small program of its own, for
// windows_office_guard.py: it loads real filters and runs ONLY on a disposable
// runner, as SYSTEM and with the saved state of the service, which is stopped
// meanwhile. It is neither installed nor packaged.
//
//   windows-guard-live <file>
//
// Writes a loopback port and its process ID into <file> and takes commands from
// the first client, one JSON object per line. It ends with that client.
#include "NetworkGuard.h"
#include "WindowsSystemService.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QTcpServer>
#include <QTcpSocket>

#include <chrono>
#include <memory>
#include <thread>

#include <windows.h>

namespace {

QStringList texts(const QJsonObject& object, const char* name)
{
    QStringList result;
    for (const auto& entry : object.value(QLatin1String(name)).toArray()) result << entry.toString();
    return result;
}

Office::Access exceptions(const QJsonObject& command)
{
    Office::Access access;
    for (const auto& entry : command.value("links").toArray()) {
        const auto link = entry.toObject();
        Office::Opening opening;
        opening.id = link.value("id").toString().toULongLong(); // too long for a JSON number
        opening.networks = texts(link, "networks");
        opening.subnets = texts(link, "subnets");
        opening.lasting = link.value("lasting").toBool(true);
        access.links << opening;
    }
    for (const auto& entry : command.value("neighbours").toArray()) {
        const auto link = entry.toObject();
        Office::Link neighbour;
        neighbour.id = link.value("id").toString().toULongLong();
        neighbour.kind = link.value("tunnel").toBool() ? Office::Link::Kind::Tunnel : Office::Link::Kind::Neighbour;
        neighbour.addresses = texts(link, "addresses");
        access.neighbours << neighbour;
    }
    for (const auto& entry : command.value("checks").toArray())
        access.checks << Office::CheckServer{ entry.toString(), 443 };
    return access;
}

// One connection that goes on while the filters change, as the one to the VPN
// server does: only this program may have it.
struct Call {
    std::unique_ptr<QTcpSocket> socket;
    QByteArray heard;
};

bool perform(NetworkGuard& guard, Call& call, const QJsonObject& command, QString& error)
{
    const auto what = command.value("do").toString();
    const QUrl gateway(command.value("gateway").toString());
    // As the service begins: the exceptions of the last run, then its block.
    if (what == "start") return guard.setAccess(exceptions(command), error) && guard.restoreBootProtection(error) && guard.lockTunnel(error);
    if (what == "access") return guard.setAccess(exceptions(command), error);
    if (what == "block") return guard.blockNow(gateway, error);
    if (what == "remember") return guard.rememberGateway(gateway, error);
    if (what == "off") return guard.disable(error);
    if (what == "tunnel") return guard.attachTunnel(command.value("name").toString(), command.value("ipv4").toString(), command.value("ipv6").toString(), error);
    if (what == "session-over") return guard.lockTunnel(error);
    if (what == "verify") return guard.verify(error);
    if (what == "reach") {
        QTcpSocket socket;
        socket.connectToHost(command.value("address").toString(), 443);
        const bool reached = socket.waitForConnected(3000);
        if (!reached) error = socket.errorString();
        return reached;
    }
    if (what == "call") {
        call.socket = std::make_unique<QTcpSocket>();
        call.socket->connectToHost(command.value("address").toString(), quint16(command.value("port").toInt()));
        const bool made = call.socket->waitForConnected(5000);
        if (!made) error = call.socket->errorString();
        return made;
    }
    if (what == "say" || what == "hear") {
        if (what == "say") {
            call.socket->write(QByteArray::fromHex(command.value("text").toString().toLatin1()));
            call.socket->waitForBytesWritten(3000);
        } else {
            if (!call.socket->bytesAvailable()) call.socket->waitForReadyRead(command.value("ms").toInt());
            call.heard = call.socket->readAll();
        }
        const bool alive = call.socket->state() == QAbstractSocket::ConnectedState;
        if (!alive) error = call.socket->errorString();
        return alive;
    }
    if (what == "hang-up") {
        call.socket->abort();
        return true;
    }
    error = "unknown command";
    return false;
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    // Whatever happens, the dynamic permits of this process do not stay: the
    // recovery could not remove them while it runs.
    std::thread([] { std::this_thread::sleep_for(std::chrono::minutes(5)); TerminateProcess(GetCurrentProcess(), 9); }).detach();
    QTcpServer server;
    QSaveFile file(app.arguments().value(1));
    if (!server.listen(QHostAddress::LocalHost) || !file.open(QIODevice::WriteOnly)) return 2;
    file.write(QByteArray::number(server.serverPort()) + ' ' + QByteArray::number(app.applicationPid()));
    if (!file.commit() || !server.waitForNewConnection(30000)) return 3;
    const auto client = server.nextPendingConnection();

    NetworkGuard guard({}, QDir(WindowsSystemService::directory()).filePath("state.json"));
    QStringList log;
    Call call;
    guard.setLog([&log](const QString& line) { log << line; });
    while (client->canReadLine() || client->waitForReadyRead(60000)) {
        if (!client->canReadLine()) continue;
        const auto command = QJsonDocument::fromJson(client->readLine()).object();
        QString error;
        QElapsedTimer took;
        took.start();
        call.heard.clear();
        const bool ok = perform(guard, call, command, error);
        const auto elapsed = took.nsecsElapsed() / 1000000.0;
        const QJsonObject reply{ { "ok", ok }, { "error", error }, { "ms", elapsed }, { "armed", guard.isArmed() },
            { "requested", guard.isRequested() }, { "notice", guard.gatewayStatus().notice }, { "pinned", guard.gatewayStatus().pinned },
            { "filters", guard.diagnostics() }, { "heard", QString::fromLatin1(call.heard.toHex()) }, { "log", QJsonArray::fromStringList(log) } };
        log.clear();
        client->write(QJsonDocument(reply).toJson(QJsonDocument::Compact) + '\n');
        client->waitForBytesWritten(5000);
    }
    return 0;
}
