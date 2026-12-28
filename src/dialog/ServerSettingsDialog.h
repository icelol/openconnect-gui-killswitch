// SPDX-License-Identifier: GPL-2.0-or-later
// Settings of one VPN server. Every setting has a plain-language explanation
// under it; the OpenConnect ones are generated from the table in VpnOptions.h,
// which is also what the privileged service checks them against.
//
// The window has no field for a file, a script, a password or a token: the
// service accepts none of them, so nothing here can collect a secret that
// would then sit unused in the profile. A password the user asked to remember
// is kept by the system store (SecretStore.h), not by the profile; this window
// only says whether there is one and lets the user forget it.
#pragma once

#include "server_storage.h"

#include <QDialog>
#include <QHash>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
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
    void showRowsOfType();
    void refreshSavedPassword();
    void showSavedPassword();
    void forgetSavedPassword();
    // Do the fields differ from the saved server in what a remembered
    // password belongs to: the name, the address or the login?
    bool identityEdited(const QString& savedLogin) const;

    StoredServer m_profile;
    QString m_originalName;
    QLineEdit* m_name;
    QLineEdit* m_gateway;
    QLineEdit* m_username;
    QLineEdit* m_group;
    QLabel* m_savedPassword = nullptr;      // null when this computer has no store
    QPushButton* m_forgetPassword = nullptr;
    bool m_passwordStored = false;          // as refreshSavedPassword() found it
    QString m_savedLogin;                   // the login the saved server has
    QComboBox* m_protocol;
    QCheckBox* m_minimize;
    QCheckBox* m_disableUdp;
    QCheckBox* m_tls12;
    QCheckBox* m_legacyAuth;
    QSpinBox* m_reconnect;
    QSpinBox* m_dtlsPeriod;
    QHash<QString, QWidget*> m_optionControls;
    // What has a meaning for one of the two kinds of VPN only.
    QList<QWidget*> m_openConnectRows, m_ikev2Rows;
    QList<int> m_openConnectPages;
};
