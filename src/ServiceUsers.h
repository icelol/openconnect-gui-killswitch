// SPDX-License-Identifier: GPL-2.0-or-later
// Who controls the service: every person who is signed in at this computer, or
// only the account it was installed from. The administrator chooses, and
// service.json keeps it (--service-users, ServiceUsers.cpp).
//
// The system says who is calling: getpeereid(), the user of the screen and the
// login session of the caller on macOS, the token of the caller on Windows. What
// follows from that is decided here, apart from both systems, so that one test
// covers them.
#pragma once

#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QString>
#include <functional>
#include <optional>

class QTextStream;

class ServiceUsers {
public:
    // Accounts are text: a UID in figures, or a SID.
    QString account;       // it was installed from; empty when nobody was signed in then
    bool everyone = false;

    ServiceUsers() = default; // administrators only
    ServiceUsers(uint uid) : account(QString::number(uid)) { }
    ServiceUsers(const QString& sid) : account(sid) { }
    static ServiceUsers everybody(const QString& installer = {}) { ServiceUsers users(installer); users.everyone = true; return users; }
    bool operator==(const ServiceUsers& other) const { return everyone == other.everyone && account == other.account; }

    // The accounts of people. Below 500 macOS has its own ones, also the guest
    // and the assistant of a new Mac, which has the screen for a while.
    static constexpr uint firstPerson = 500;
    // Local and domain accounts, and those of Entra ID. Windows signs in accounts
    // of its own at the computer as well (the window manager, the font driver).
    static bool person(const QString& sid)
    {
        static const QRegularExpression people(QStringLiteral("\\AS-1-(5-21|12-1)(-[0-9]{1,10}){4}\\z"));
        return people.match(sid).hasMatch() && !sid.endsWith(QLatin1String("-501")); // the guest
    }

    // macOS. Where a caller runs, as the system keeps it for its login sessions:
    // at the desktop of a person, or in a session without one (a login over SSH, a
    // job the system started). Gone: it cannot be asked about, as a rule because it
    // has left. Untold: this system does not answer the question at all.
    enum class Seat { Elsewhere, Desktop, Gone, Untold };
    // The bits of a session: 0x10 it has the graphics, 0x1000 it was made for a
    // connection over the network.
    static Seat seat(quint32 bits) { return (bits & 0x0010) && !(bits & 0x1000) ? Seat::Desktop : Seat::Elsewhere; }

    // macOS. `atScreen` and `seat` are asked only when they matter.
    bool admitsUid(uint uid, const std::function<uint()>& atScreen, const std::function<Seat()>& seat) const
    {
        if (uid == 0) return true;
        if (!everyone) return QString::number(uid) == account;
        if (uid < firstPerson || atScreen() != uid) return false;
        // Without an answer of the system the account decides alone, as it did
        // before sessions were looked at: a program nobody controls is worse.
        const auto where = seat();
        return where == Seat::Desktop || where == Seat::Untold;
    }

    // Windows. The kinds of a logon in the numbers of SECURITY_LOGON_TYPE;
    // `session`: which desktop the caller runs at, 0 is that of the services.
    bool admitsToken(const QString& sid, bool administrator, int logon, uint session) const
    {
        enum { Interactive = 2, Batch = 4, Service = 5, RemoteInteractive = 10, CachedInteractive = 11, CachedRemoteInteractive = 12 };
        // The system account has no kind of logon at all (0), whoever uses it: a
        // scheduled task, a system that manages computers. It exists on this
        // computer only; over the network a computer comes with an account of its own.
        if (sid == QLatin1String(systemSid)) return true;
        // Never a logon over the network, and none with the passwords of others.
        const bool here = logon == Interactive || logon == RemoteInteractive || logon == CachedInteractive || logon == CachedRemoteInteractive;
        if (administrator) return here || logon == Batch || logon == Service;
        // A scheduled task of the account has the authority of its window.
        if (!account.isEmpty() && sid == account) return here || logon == Batch;
        // A program that came over the network can make itself such a logon with a
        // password it knows, but it stays in the session of the services.
        return everyone && here && session != 0 && person(sid);
    }

    // The access list of the control pipe. 0x12019f is FILE_GENERIC_READ |
    // FILE_GENERIC_WRITE: what a client asking for read and write access is checked
    // against. No right to change the access list, to take ownership or to delete.
    // (Generic write on a pipe includes creating instances; the interface therefore
    // also verifies which process serves the pipe before it talks to it.)
    QString pipeAccess() const
    {
        auto list = QStringLiteral("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        if (everyone) list += QLatin1String("(A;;0x12019f;;;IU)");
        if (person(account)) list += QStringLiteral("(A;;0x12019f;;;%1)").arg(account);
        return list;
    }

    // service.json, whose schema is 1 on Windows and 2 on macOS. False: it is no
    // such file. What it does not say is the default; what cannot be understood in
    // it gives the control to fewer people.
#ifdef Q_OS_WIN
    static constexpr int schema = 1;
#else
    static constexpr int schema = 2;
#endif
    static bool parse(const QByteArray& json, ServiceUsers& users, QJsonObject* fields = nullptr, int schema = ServiceUsers::schema)
    {
        const auto object = QJsonDocument::fromJson(json).object();
        if (object.value(QLatin1String("schema")).toInt() != schema) return false;
        users = {};
        if (schema == 1) {
            // Installed by the system account, it named that one.
            if (const auto sid = object.value(QLatin1String("userSid")).toString(); person(sid)) users.account = sid;
        } else if (const auto uid = object.value(QLatin1String("uid")).toInt(); uid >= int(firstPerson)) {
            users.account = QString::number(uid);
        }
        users.everyone = !object.contains(QLatin1String("users")) || object.value(QLatin1String("users")) == QLatin1String("everyone");
        if (fields) *fields = object;
        return true;
    }
    // `fields`: what stood in the file before; what is not ours stays in it.
    QByteArray toJson(QJsonObject fields = {}, int schema = ServiceUsers::schema) const
    {
        fields.insert(QLatin1String("schema"), schema);
        fields.insert(QLatin1String("users"), everyone ? QStringLiteral("everyone") : QStringLiteral("installer"));
        fields.remove(QLatin1String("uid")); fields.remove(QLatin1String("userSid"));
        if (schema == 1 && !account.isEmpty()) fields.insert(QLatin1String("userSid"), account);
        if (schema == 2 && !account.isEmpty()) fields.insert(QLatin1String("uid"), account.toInt());
        return QJsonDocument(fields).toJson();
    }

    // After an installation or an update: a choice that was made stays, and so does
    // the account. `person` sits at the computer now; empty: nobody does.
    static ServiceUsers installed(const std::optional<ServiceUsers>& before, const QString& person)
    {
        auto users = before.value_or(everybody());
        if (users.account.isEmpty()) users.account = person;
        return users;
    }

    static constexpr char systemSid[] = "S-1-5-18";

    // What asks the system: ServiceUsers.cpp for macOS, WindowsSystemService.cpp.
    static QString file(); // service.json of this computer
    // Believes only a file that nobody but administrators can write.
    static bool read(const QString& path, ServiceUsers& users, QJsonObject* fields = nullptr);
    bool write(const QString& path, const QJsonObject& fields, QString& error) const;
    static QString personHere(); // whose desktop the installer runs at; empty: nobody's
#ifndef Q_OS_WIN
    static uint atScreen();      // whose desktop is on the screen; 0: nobody's
    static Seat seatOf(int socket, quint32& bits); // of the program at the other end; `bits`: of its session, for the log
    static Seat seatAfter(int error); // the question failed, errno says how
#endif

    // The command --service-users without the process around it. `wish`: empty
    // (only say how it is), "everyone", "installer", or "keep", with which the
    // installers write the file. `changed`: a running service has to know.
    static int choose(const QString& wish, const QString& path, const QString& person, QTextStream& out, bool& changed);
};

int runServiceUsersTool(int argc, char** argv);
