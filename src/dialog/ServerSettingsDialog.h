// SPDX-License-Identifier: GPL-2.0-or-later
// Settings of one VPN server. Every setting has a plain-language explanation
// under it; the OpenConnect ones are generated from the table in VpnOptions.h,
// which is also what the privileged service checks them against.
//
// The window has no field for a file, a script, a saved password or a token:
// the service accepts none of them, so nothing here can collect a secret that
// would then sit unused in the profile.
#pragma once

#include "server_storage.h"

#include <QDialog>
#include <QHash>

class QCheckBox;
class QComboBox;
class QLineEdit;
class QSpinBox;
class QTabWidget;
class QVBoxLayout;

class ServerSettingsDialog : public QDialog {
    Q_OBJECT
public:
    // An empty name creates a new server.
    explicit ServerSettingsDialog(const QString& server, QWidget* parent = nullptr);

    QString profileName() const;

public slots:
    // Validates, stores and closes the window; public so tests can drive it.
    void save();

private:
    QVBoxLayout* addPage(QTabWidget* tabs, const QString& title);
    void addOptions(QVBoxLayout* page, const char* section);

    StoredServer m_profile;
    QString m_originalName;
    QLineEdit* m_name;
    QLineEdit* m_gateway;
    QLineEdit* m_username;
    QLineEdit* m_group;
    QComboBox* m_protocol;
    QCheckBox* m_minimize;
    QCheckBox* m_disableUdp;
    QCheckBox* m_tls12;
    QCheckBox* m_legacyAuth;
    QSpinBox* m_reconnect;
    QSpinBox* m_dtlsPeriod;
    QHash<QString, QWidget*> m_optionControls;
};
