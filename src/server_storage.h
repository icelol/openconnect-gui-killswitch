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

#include "keypair.h"

#include <QJsonObject>
#include <QVariantMap>

class StoredServer {
public:
    StoredServer();
    ~StoredServer();

    int load(QString& name);
    // Service profiles must not collect or rewrite unsupported legacy secrets.
    int save(bool serviceProfile = false);

    const QString& get_username() const;
    void set_username(const QString& username);

    const QString& get_password() const;
    void set_password(const QString& password);

    const QString& get_groupname() const;
    void set_groupname(const QString& groupname);

    const QString& get_server_gateway() const;
    void set_server_gateway(const QString& server_gateway);

    const QString& get_label() const;
    void set_label(const QString& label);

    bool get_disable_udp() const;
    void set_disable_udp(bool v);
    bool get_tls12_only() const;
    void set_tls12_only(bool v);
    bool get_legacy_auth() const;
    void set_legacy_auth(bool v);

    QString get_cert_file();
    QString get_key_file();
    QString get_key_url() const;
    QString get_ca_cert_file();

    void clear_cert();
    void clear_key();
    void clear_ca();
    void clear_password();
    void clear_groupname();
    void clear_server_pin();

    QString get_client_cert_pin();
    int set_client_cert(const QString& filename);

    QString get_ca_cert_pin();
    int set_ca_cert(const QString& filename);

    bool get_batch_mode() const;
    void set_batch_mode(const bool mode);

    bool get_minimize() const;
    void set_minimize(const bool t);

    bool get_proxy() const;
    void set_proxy(const bool t);

    int get_reconnect_timeout() const;
    void set_reconnect_timeout(const int timeout);

    int get_dtls_reconnect_timeout() const;
    void set_dtls_reconnect_timeout(const int timeout);

    QString get_token_str();
    void set_token_str(const QString& str);

    int get_token_type();
    void set_token_type(const int type);

    const QString&  get_protocol_name() const;
    void set_protocol_name(const QString name);

    bool server_pin_algo_is_legacy(void);
    unsigned get_server_pin(QByteArray& hash) const;
    void get_server_pin(QString& hash) const;
    void set_server_pin(const unsigned algo, const QByteArray& hash);

    bool client_is_complete() const;

    void set_window(QWidget* w);

    int set_client_key(const QString& filename);

    QString m_last_err;

    const QString& get_interface_name() const;
    void set_interface_name(const QString& interface_name);

    const QString& get_vpnc_script_filename() const;
    void set_vpnc_script_filename(const QString& vpnc_script_filename);

    int get_log_level();
    void set_log_level(const int log_level);

    // Per-server OpenConnect settings described in VpnOptions.h.
    QVariant option(const QString& key) const;
    void set_option(const QString& key, const QVariant& value);
    // Only the values that differ from "leave it to OpenConnect".
    QJsonObject service_options() const;
    void set_service_options(const QJsonObject& options);

    // The type of the connection by itself. Empty for a server that is not
    // saved; the change writes that one value and nothing else.
    static QString protocol_of(const QString& label);
    static bool change_protocol(const QString& label, const QString& protocol);
    // The user name of the last successful sign-in, kept so that it is not
    // asked for again. Writes that one value of an existing profile and
    // nothing else; a profile that does not exist is not created.
    static bool remember_username(const QString& label, const QString& username);
    // Those of all saved servers.
    static QStringList usernames();
    // A mark that the password of this server is remembered in the system
    // store of passwords (SecretStore.h). The password itself is never here.
    static bool password_remembered(const QString& label);
    static void set_password_remembered(const QString& label, bool remembered);
    // The gateway as the store of passwords knows it: its host and its port.
    // False when the text is not an address.
    static bool gateway_endpoint(const QString& gateway, QString* host, int* port);

private:
    bool m_batch_mode;
    bool m_minimize_on_connect;
    bool m_proxy;
    bool m_disable_udp;
    bool m_tls12_only;
    bool m_legacy_auth;
    int m_reconnect_timeout;
    int m_dtls_attempt_period;
    QString m_username;
    QString m_password;
    QString m_groupname;
    QString m_server_gateway;
    QString m_token_string;
    QString m_label;
    int m_token_type;
    QString m_protocol_name;
    QByteArray m_server_pin;
    unsigned m_server_pin_algo;
    Cert m_ca_cert;
    KeyPair m_client;
    QString m_interface_name;
    QString m_vpnc_script_filename;
    int m_log_level;
    QVariantMap m_options;
};
