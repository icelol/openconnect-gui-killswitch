/*
 * Copyright (C) 2014 Red Hat
 *
 * This file is part of openconnect-gui.
 *
 * openconnect-gui is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#pragma once

#include <QString>
#include <QUrl>
#include "common.h"
#include <functional>

class MainWindow;
class StoredServer;
class NetworkGuard;
class VpnCallbacks;

class VpnInfo {
public:
    VpnInfo(QString name, StoredServer* ss, MainWindow* m);
    VpnInfo(QString name, StoredServer* ss, VpnCallbacks* callbacks);
    ~VpnInfo();

    void setUrl(const QUrl& url);
    int connect();
    void mainloop();
    void get_info(QString& dns, QString& ip, QString& ip6);
    void get_cipher_info(QString& cstp, QString& dtls);
    SOCKET get_cmd_fd() const;
    void reset_vpn();
    bool get_minimize() const;
    bool is_username_form_option(struct oc_auth_form* form, struct oc_form_opt* opt);
    bool is_password_form_option(struct oc_auth_form* form, struct oc_form_opt* opt);

    QString last_err;
    QUrl mUrl;
    MainWindow* m;
    StoredServer* ss;
    struct openconnect_info* vpninfo;
    unsigned int authgroup_set;
    unsigned int password_set;
    unsigned int form_attempt;
    unsigned int form_pass_attempt;

    void logVpncScriptOutput();
    QByteArray generateUniqueInterfaceName();
    NetworkGuard* killSwitch = nullptr;
    bool killSwitchFailed = false;
    bool attachKillSwitchTunnel();
    VpnCallbacks* callbacks = nullptr;
    bool requestInput(const QString& title, const QString& label, const QStringList& choices,
        bool secret, const QString& banner, const QString& message, QString& answer);
    void notifyError(const QString& error);
    void notifyFirewallError(const QString& error);
    void notifyStats(const struct oc_stats* stats, const QString& dtls);
    void notifyConnected(QString& dns, QString& ip, QString& ip6, QString& cstp, QString& dtls);
    void recordProgress(int level, const QString& message);
    bool authFormSeen = false;
    // Set once the login request went out: a failure before that is local
    // (settings, firewall) and repeating it with another address is useless.
    bool loginAttempted = false;
    // While another tunnel stands that leads nowhere: the address of the server,
    // for the names are asked for in that tunnel too, and what makes a socket
    // leave beside it.
    QString pastAddress;
    std::function<bool(qintptr socket)> goPast;
    // Contract code of the last kill switch failure, when there is one.
    QString last_err_code;
    // Tells the kill switch which address this session is connected to.
    void noteKillSwitchPeer();

private:
    friend class KillSwitchUiTest;
    // Applies the per-server settings of VpnOptions.h; false with last_err set.
    bool applyOptions();
    // OpenConnect keeps these pointers for the whole session.
    QByteArray m_dtlsCiphers;
    QByteArray m_dtls12Ciphers;

    void initialize(QString name, StoredServer* ss, MainWindow* m, VpnCallbacks* callbacks);
    SOCKET cmd_fd;
    QString m_lastProgressError;
    // Status of the latest HTTP answer the library reported, 0 before the first.
    int m_lastHttpStatus = 0;
};
