// SPDX-License-Identifier: GPL-2.0-or-later
#include "ServerSettingsDialog.h"

#include "Appearance.h"
#include "Lang.h"
#include "NewProfileDialog.h"
#include "SavedPassword.h"
#include "SettingRow.h"
#include "VpnOptions.h"
#include "ConnectionWay.h"
#include "VpnProtocolModel.h"

#include <OcSettings.h>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpressionValidator>
#include <QScrollArea>
#include <QSpinBox>
#include <QTabWidget>
#include <QVBoxLayout>

using Lang::t;

namespace {
const char* const profilePrefix = "server:";

// Most of these the server sets by itself at every connection.
QLabel* autoNote(QWidget* parent)
{
    auto note = new QLabel(t(
        "The server assigns most of these itself each time you connect. \"auto\" keeps the server's value; "
        "set your own only to override it. What the server assigned is shown in the main window, under "
        "\"Connection details\" → \"From the server\".",
        "Большинство этих значений сервер назначает сам при каждом подключении. «авто» оставляет значение "
        "сервера; своё задавайте, только чтобы его переопределить. Что назначил сервер, видно в главном окне: "
        "«Сведения о соединении» → «От сервера»."), parent);
    note->setWordWrap(true);
    note->setProperty("role", "muted");
    return note;
}

QSpinBox* seconds(int minimum, int maximum, QWidget* parent)
{
    auto box = new QSpinBox(parent);
    box->setRange(minimum, maximum);
    box->setSuffix(t(" s", " с"));
    box->setMinimumWidth(96);
    return box;
}
}

ServerSettingsDialog::ServerSettingsDialog(const QString& server, QWidget* parent)
    : QDialog(parent)
    , m_originalName(server)
{
    setObjectName("serverSettingsDialog");
    setWindowTitle(server.isEmpty() ? t("New server", "Новый сервер")
                                    : t("Server settings — %1", "Настройки сервера — %1").arg(server));
    setStyleSheet(Appearance::styleSheet());
    resize(560, 600);

    if (!server.isEmpty()) {
        QString name = server;
        if (m_profile.load(name) < 0)
            QMessageBox::information(this, windowTitle(), m_profile.m_last_err.isEmpty()
                ? t("Some of the saved settings could not be read.", "Часть сохранённых настроек не удалось прочитать.")
                : m_profile.m_last_err);
    }

    auto layout = new QVBoxLayout(this);
    auto tabs = new QTabWidget(this);
    tabs->setObjectName("serverSettingsTabs");
    layout->addWidget(tabs, 1);

    // ---- Basics --------------------------------------------------------
    auto basics = addPage(tabs, t("Basics", "Основное"));
    m_name = new QLineEdit(this);
    m_name->setObjectName("nameEdit");
    m_name->setText(m_profile.get_label().isEmpty() ? server : m_profile.get_label());
    basics->addWidget(SettingRow::create(t("Name", "Название"),
        t("How the server appears in the list. Any name that is convenient for you.",
          "Как сервер называется в списке. Любое удобное вам название."), m_name, true));

    m_gateway = new QLineEdit(this);
    m_gateway->setObjectName("gatewayEdit");
    m_gateway->setPlaceholderText(QStringLiteral("vpn.example.com"));
    m_gateway->setText(server.isEmpty() ? QString() : m_profile.get_server_gateway());
    basics->addWidget(SettingRow::create(t("Address", "Адрес"),
        t("The address of the VPN server from your administrator. A port and a group can be added like this: vpn.example.com:8443/group.",
          "Адрес VPN-сервера, который дал администратор. Порт и группу можно указать так: vpn.example.com:8443/group."),
        m_gateway, true));
    if (server.isEmpty())
        connect(m_gateway, &QLineEdit::textChanged, this, [this](const QString& text) { m_name->setPlaceholderText(NewProfileDialog::suggestedName(text)); });

    m_protocol = new QComboBox(this);
    m_protocol->setObjectName("protocolComboBox");
    auto model = new VpnProtocolModel(this);
    m_protocol->setModel(model);
    m_protocol->setCurrentIndex(model->findIndex(server.isEmpty() ? QStringLiteral("auto") : m_profile.get_protocol_name()));
    basics->addWidget(SettingRow::create(t("Connection type", "Тип подключения"),
        t("Automatic: IKEv2 first, and when it does not get through, OpenConnect. Choose another type only if the administrator named it.",
          "Автоматически: сначала IKEv2, а если он не проходит — OpenConnect. Другой тип выбирайте, только если его назвал администратор."),
        m_protocol, true));

    m_username = new QLineEdit(this);
    m_username->setObjectName("usernameEdit");
    m_username->setMaxLength(1024);
    m_username->setText(m_profile.get_username());
    basics->addWidget(SettingRow::create(t("Login", "Логин"),
        t("Sent at sign-in so you do not type it every time. It is remembered by itself after the first successful sign-in.",
          "Подставляется при входе, чтобы не вводить каждый раз. Запоминается само после первого успешного входа."),
        m_username, true));

    // A remembered password: whether there is one, and the way to forget it.
    if (SecretStore::available()) {
        m_forgetPassword = new QPushButton(t("Forget the password", "Забыть пароль"), this);
        m_forgetPassword->setObjectName("forgetPasswordButton");
        m_forgetPassword->setAutoDefault(false);
        connect(m_forgetPassword, &QPushButton::clicked, this, &ServerSettingsDialog::forgetSavedPassword);
        auto row = SettingRow::create(t("Saved password", "Сохранённый пароль"), SavedPassword::explanation(),
            m_forgetPassword);
        row->setObjectName("savedPasswordRow");
        m_savedPassword = new QLabel(row);
        m_savedPassword->setObjectName("savedPasswordState");
        m_savedPassword->setWordWrap(true);
        // Between the title and the explanation.
        static_cast<QVBoxLayout*>(row->layout())->insertWidget(1, m_savedPassword);
        basics->addWidget(row);
        refreshSavedPassword();
        // "Save" forgets the password when one of these is changed: the row
        // says so while the person types, not after the fact.
        for (auto edit : {m_name, m_gateway, m_username})
            connect(edit, &QLineEdit::textChanged, this, &ServerSettingsDialog::showSavedPassword);
    }

    m_group = new QLineEdit(this);
    m_group->setObjectName("groupnameEdit");
    m_group->setMaxLength(1024);
    m_group->setText(m_profile.get_groupname());
    m_openConnectRows << SettingRow::create(t("Group", "Группа"),
        t("If the server offers a choice of group at sign-in, this one is chosen for you. Leave empty if it does not ask.",
          "Если сервер при входе предлагает выбрать группу, будет выбрана эта. Оставьте пустым, если сервер не спрашивает."),
        m_group, true);
    basics->addWidget(m_openConnectRows.last());

    m_minimize = new QCheckBox(this);
    m_minimize->setObjectName("minimizeBox");
    m_minimize->setChecked(m_profile.get_minimize());
    basics->addWidget(SettingRow::create(t("Hide the window after connecting", "Скрывать окно после подключения"),
        t("The window goes away and the icon next to the clock stays.",
          "Окно убирается, остаётся значок возле часов."), m_minimize));
    basics->addStretch(1);

    // ---- Connection ----------------------------------------------------
    auto connection = addPage(tabs, t("Connection", "Соединение"));
    m_openConnectPages << tabs->count() - 1;
    connection->addWidget(autoNote(this));
    m_reconnect = seconds(1, 3600, this);
    m_reconnect->setObjectName("reconnectTimeoutSpinBox");
    m_reconnect->setValue(m_profile.get_reconnect_timeout());
    connection->addWidget(SettingRow::create(t("Keep trying to reconnect for", "Пытаться восстановить связь"),
        t("After the link drops, the application reconnects by itself for this long before it gives up. (openconnect: --reconnect-timeout)",
          "После обрыва приложение само пытается переподключиться столько времени, прежде чем сдаться. (openconnect: --reconnect-timeout)"),
        m_reconnect));

    m_disableUdp = new QCheckBox(this);
    m_disableUdp->setObjectName("disableUdpBox");
    m_disableUdp->setChecked(m_profile.get_disable_udp());
    connection->addWidget(SettingRow::create(t("Reliable channel only, no UDP", "Только надёжный канал, без UDP"),
        t("A VPN uses a reliable channel (TCP) and a fast one (UDP). Without the fast one it is slower, but it works on networks that block UDP — hotels, public Wi-Fi. (openconnect: --no-dtls)",
          "VPN использует надёжный канал (TCP) и быстрый (UDP). Без быстрого медленнее, зато работает в сетях, где UDP закрыт, — гостиницы, общественный Wi-Fi. (openconnect: --no-dtls)"),
        m_disableUdp));

    m_dtlsPeriod = seconds(1, 120, this);
    m_dtlsPeriod->setObjectName("dtlsAttemptPeriodSpinBox");
    m_dtlsPeriod->setValue(m_profile.get_dtls_reconnect_timeout());
    connection->addWidget(SettingRow::create(t("Retry the fast channel every", "Повторять попытку быстрого канала каждые"),
        t("When the fast (UDP) channel is not available, the application tries to bring it up again at this interval.",
          "Если быстрый канал (UDP) недоступен, приложение пробует включить его снова с таким интервалом."),
        m_dtlsPeriod));
    addOptions(connection, "connection");
    connection->addStretch(1);

    // ---- Network -------------------------------------------------------
    auto network = addPage(tabs, t("Network", "Сеть"));
    network->addWidget(autoNote(this));
    addOptions(network, "network");
    network->addStretch(1);

    // ---- Encryption ----------------------------------------------------
    auto security = addPage(tabs, t("Encryption", "Шифрование"));
    m_tls12 = new QCheckBox(this);
    m_tls12->setObjectName("tls12OnlyBox");
    m_tls12->setChecked(m_profile.get_tls12_only());
    m_openConnectRows << SettingRow::create(t("Compatibility: TLS 1.2 only", "Совместимость: только TLS 1.2"),
        t("For servers that hang on the newer TLS 1.3. The server certificate and name are still checked; the outdated TLS 1.0 and 1.1 stay off.",
          "Для серверов, которые зависают на новом TLS 1.3. Сертификат и имя сервера по-прежнему проверяются; устаревшие TLS 1.0 и 1.1 остаются выключенными."),
        m_tls12);
    security->addWidget(m_openConnectRows.last());

    m_legacyAuth = new QCheckBox(this);
    m_legacyAuth->setObjectName("legacyAuthBox");
    m_legacyAuth->setChecked(m_profile.get_legacy_auth());
    m_openConnectRows << SettingRow::create(t("Old Cisco sign-in (no XML POST)", "Старый способ входа Cisco (без XML POST)"),
        t("For servers that do not answer the modern sign-in request. The ordinary login and password form is used; all checks stay on. (openconnect: --no-xmlpost)",
          "Для серверов, которые не отвечают на современный запрос входа. Используется обычная форма логина и пароля; все проверки остаются. (openconnect: --no-xmlpost)"),
        m_legacyAuth);
    security->addWidget(m_openConnectRows.last());
    addOptions(security, "security");
    security->addStretch(1);

    // ---- What the server is told --------------------------------------
    auto identity = addPage(tabs, t("Client data", "Данные о клиенте"));
    m_openConnectPages << tabs->count() - 1;
    auto identityNote = new QLabel(t(
        "What this computer tells the server about itself. Change these only when the server requires it.",
        "Что этот компьютер сообщает серверу о себе. Меняйте, только если этого требует сервер."), this);
    identityNote->setWordWrap(true);
    identityNote->setProperty("role", "muted");
    identity->addWidget(identityNote);
    addOptions(identity, "identity");
    identity->addStretch(1);

    // ---- Not available -------------------------------------------------
    auto unavailable = addPage(tabs, t("Not available", "Недоступно"));
    m_openConnectPages << tabs->count() - 1;
    auto reason = new QLabel(t(
        "The connection is made by a background service with administrator rights, and the internet is blocked outside the VPN. "
        "For that reason some settings of the original OpenConnect are not offered here:",
        "Соединение устанавливает фоновая служба с правами администратора, а интернет вне VPN заблокирован. "
        "Поэтому часть настроек оригинального OpenConnect здесь не предлагается:"), this);
    reason->setWordWrap(true);
    unavailable->addWidget(reason);
    const struct { const char* titleEn; const char* titleRu; const char* whyEn; const char* whyRu; } missing[] = {
        {"Own network script, host-scan wrapper (--script, --csd-wrapper)",
         "Свой сетевой скрипт, обёртка проверки компьютера (--script, --csd-wrapper)",
         "They would run with administrator rights, so any program on this computer could use them to take it over.",
         "Они выполнялись бы с правами администратора, и любая программа на компьютере могла бы через них захватить систему."},
        {"Certificate or key from a file, own root certificate (--certificate, --sslkey, --cafile)",
         "Сертификат или ключ из файла, свой корневой сертификат (--certificate, --sslkey, --cafile)",
         "The service does not open files chosen by a user. Sign-in is by login and password; servers are checked against the built-in list of trusted authorities.",
         "Служба не открывает файлы, выбранные пользователем. Вход — по логину и паролю; серверы проверяются по встроенному списку доверенных центров."},
        {"Password in the settings and one-time-code generator (--passwd-on-stdin, --token-mode)",
         "Пароль в настройках и генератор одноразовых кодов (--passwd-on-stdin, --token-mode)",
         "The settings hold no secrets. A password can be remembered only in the password store of the system, "
         "if this computer has one: tick \"Remember the password\" at sign-in. A one-time code is typed every time.",
         "В настройках нет секретов. Пароль можно запомнить только в системном хранилище паролей, если оно есть "
         "на этом компьютере: отметьте «Запомнить пароль» при входе. Одноразовый код вводится каждый раз."},
        {"Proxy (--proxy)", "Прокси (--proxy)",
         "The block lets the computer talk only to the VPN server's own address, so a connection through a proxy cannot pass.",
         "Блокировка разрешает компьютеру соединяться только с адресом самого VPN-сервера, поэтому соединение через прокси не пройдёт."},
        {"Sign-in in a browser, SSO/SAML (--external-browser)", "Вход через браузер, SSO/SAML (--external-browser)",
         "With the block on, the browser cannot reach the sign-in page before the VPN is up.",
         "При включённой блокировке браузер не может открыть страницу входа, пока VPN не подключён."},
        {"Name of the network interface (--interface)", "Имя сетевого интерфейса (--interface)",
         "The blocking rules are tied to the interface the service creates itself.",
         "Правила блокировки привязаны к интерфейсу, который служба создаёт сама."},
    };
    for (const auto& item : missing) {
        auto title = new QLabel(t(item.titleEn, item.titleRu), this);
        title->setWordWrap(true);
        title->setContentsMargins(0, 8, 0, 0);
        auto why = new QLabel(t(item.whyEn, item.whyRu), this);
        why->setWordWrap(true);
        why->setProperty("role", "hint");
        unavailable->addWidget(title);
        unavailable->addWidget(why);
    }
    unavailable->addStretch(1);

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, this);
    buttons->setObjectName("buttonBox");
    buttons->button(QDialogButtonBox::Save)->setText(t("Save", "Сохранить"));
    buttons->button(QDialogButtonBox::Cancel)->setText(t("Cancel", "Отмена"));
    connect(buttons, &QDialogButtonBox::accepted, this, &ServerSettingsDialog::save);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);

    connect(m_protocol, &QComboBox::currentIndexChanged, this, &ServerSettingsDialog::showRowsOfType);
    showRowsOfType();
}

// A setting that does nothing for the chosen type of connection is not shown,
// nor is a page without a setting. What was stored for it stays stored.
void ServerSettingsDialog::showRowsOfType()
{
    const auto type = m_protocol->currentData(ROLE_PROTOCOL_NAME).toString();
    const bool openConnect = ConnectionWay::usesOpenConnect(type);
    for (auto row : std::as_const(m_openConnectRows)) row->setVisible(openConnect);
    for (auto row : std::as_const(m_ikev2Rows)) row->setVisible(ConnectionWay::usesIkev2(type));
    auto tabs = findChild<QTabWidget*>(QStringLiteral("serverSettingsTabs"));
    for (const int page : std::as_const(m_openConnectPages)) tabs->setTabVisible(page, openConnect);
}

QVBoxLayout* ServerSettingsDialog::addPage(QTabWidget* tabs, const QString& title)
{
    auto scroll = new QScrollArea(tabs);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto page = new QWidget(scroll);
    auto layout = new QVBoxLayout(page);
    layout->setContentsMargins(14, 10, 14, 10);
    layout->setSpacing(4);
    scroll->setWidget(page);
    tabs->addTab(scroll, title);
    return layout;
}

// One row per table entry of the section, with the control its kind needs.
void ServerSettingsDialog::addOptions(QVBoxLayout* page, const char* section)
{
    for (const auto& option : VpnOptions::all()) {
        if (qstrcmp(option.section, section) != 0) continue;
        const auto key = QString::fromLatin1(option.key);
        const auto value = m_profile.option(key);
        QWidget* control = nullptr;
        bool wide = false;
        switch (option.kind) {
        case VpnOptions::Kind::Bool: {
            auto box = new QCheckBox(this);
            box->setChecked(value.toBool());
            control = box;
            break;
        }
        case VpnOptions::Kind::Int: {
            auto box = new QSpinBox(this);
            box->setRange(option.off, option.max);
            // For most settings the lowest position leaves the choice to the
            // server or to OpenConnect; for keepalive it simply turns it off.
            box->setSpecialValueText(key == QLatin1String("tcpKeepalive") ? t("off", "выкл") : t("auto", "авто"));
            if (option.unitEn) box->setSuffix(QStringLiteral(" ") + t(option.unitEn, option.unitRu));
            box->setMinimumWidth(110);
            box->setValue(value.toInt());
            // Between "auto" and the smallest real value nothing is valid.
            const int off = option.off, minimum = option.min;
            connect(box, &QSpinBox::editingFinished, box, [box, off, minimum] {
                if (box->value() != off && box->value() < minimum) box->setValue(minimum);
            });
            control = box;
            break;
        }
        case VpnOptions::Kind::Choice: {
            auto box = new QComboBox(this);
            box->addItems(VpnOptions::choices(option));
            box->setCurrentText(value.toString());
            control = box;
            break;
        }
        case VpnOptions::Kind::Text: {
            auto edit = new QLineEdit(this);
            edit->setMaxLength(option.maxLength);
            edit->setValidator(new QRegularExpressionValidator(
                QRegularExpression(QStringLiteral("[") + QString::fromLatin1(option.pattern) + QStringLiteral("]*")), edit));
            edit->setText(value.toString());
            control = edit;
            wide = true;
            break;
        }
        }
        control->setObjectName(QStringLiteral("option_") + key);
        m_optionControls.insert(key, control);
        auto help = t(option.helpEn, option.helpRu);
        if (option.cli) help += QStringLiteral(" (openconnect: ") + QString::fromLatin1(option.cli) + QStringLiteral(")");
        auto row = SettingRow::create(t(option.titleEn, option.titleRu), help, control, wide, option.caution, this);
        if (!VpnOptions::forIkev2(option)) m_openConnectRows << row;
        if (!VpnOptions::forOpenConnect(option)) m_ikev2Rows << row;
        page->addWidget(row);
    }
}

QString ServerSettingsDialog::profileName() const
{
    return m_profile.get_label();
}

// What is stored belongs to the server as it was saved, not to what is being
// typed in this window.
void ServerSettingsDialog::refreshSavedPassword()
{
    if (!m_savedPassword) return;
    const auto entry = SavedPassword::ofProfile(m_originalName);
    m_passwordStored = SavedPassword::stored(entry);
    m_savedLogin = entry.username;
    showSavedPassword();
}

bool ServerSettingsDialog::identityEdited(const QString& savedLogin) const
{
    return m_name->text().trimmed() != m_originalName
        || m_gateway->text().trimmed() != m_profile.get_server_gateway().trimmed()
        || m_username->text() != savedLogin;
}

// The row, from what refreshSavedPassword() found and what the fields say now.
// The store is not asked again for every letter typed.
void ServerSettingsDialog::showSavedPassword()
{
    if (!m_savedPassword) return;
    if (!m_passwordStored)
        m_savedPassword->setText(t("Not saved. To save it, tick “Remember the password” when you sign in.",
            "Не сохранён. Чтобы сохранить, отметьте «Запомнить пароль» при входе."));
    else if (identityEdited(m_savedLogin))
        m_savedPassword->setText(t("Saved for the login “%1”. It will be forgotten when you save: the name, the address or the login was changed.",
            "Сохранён для логина «%1». При сохранении будет забыт: изменены название, адрес или логин.").arg(m_savedLogin));
    else
        m_savedPassword->setText(t("Saved for the login “%1”.", "Сохранён для логина «%1».").arg(m_savedLogin));
    m_forgetPassword->setEnabled(m_passwordStored);
}

// At once, not with "Save": forgetting is not something to undo by "Cancel".
void ServerSettingsDialog::forgetSavedPassword()
{
    SavedPassword::forget(SavedPassword::ofProfile(m_originalName));
    refreshSavedPassword();
}

void ServerSettingsDialog::save()
{
    const auto gateway = m_gateway->text().trimmed();
    auto name = m_name->text().trimmed();
    // A new server without a name is called like its address.
    if (name.isEmpty() && m_originalName.isEmpty()) name = NewProfileDialog::suggestedName(gateway);
    if (gateway.isEmpty()) {
        QMessageBox::information(this, windowTitle(),
            t("Enter the server address, for example vpn.example.com.", "Введите адрес сервера, например vpn.example.com."));
        return;
    }
    if (name.isEmpty()) {
        QMessageBox::information(this, windowTitle(),
            t("Enter a name for this server, for example \"Office\".", "Введите название сервера, например «Офис»."));
        return;
    }
    if (name != m_originalName) {
        OcSettings settings;
        if (settings.contains(QLatin1String(profilePrefix) + name + QStringLiteral("/server"))) {
            QMessageBox::information(this, windowTitle(),
                t("A server with this name already exists.", "Сервер с таким названием уже есть."));
            return;
        }
    }

    // A remembered password belongs to the server as it was: its name, its
    // address and its login. When any of them changes, the password is
    // forgotten rather than carried over to what may be another server.
    if (!m_originalName.isEmpty()) {
        const auto entry = SavedPassword::ofProfile(m_originalName);
        if (identityEdited(entry.username)) {
            SavedPassword::forget(entry);
            StoredServer::set_password_remembered(m_originalName, false); // also when the old address cannot be read
        }
    }

    // A renamed server keeps everything stored under the old name, including
    // values this window does not show.
    if (!m_originalName.isEmpty() && name != m_originalName) {
        OcSettings settings;
        const auto from = QLatin1String(profilePrefix) + m_originalName + QLatin1Char('/');
        const auto to = QLatin1String(profilePrefix) + name + QLatin1Char('/');
        for (const auto& key : settings.allKeys()) {
            if (!key.startsWith(from)) continue;
            settings.setValue(to + key.mid(from.size()), settings.value(key));
            settings.remove(key);
        }
    }

    m_profile.set_label(name);
    m_profile.set_server_gateway(gateway);
    m_profile.set_username(m_username->text());
    m_profile.set_groupname(m_group->text());
    m_profile.set_protocol_name(m_protocol->currentData(ROLE_PROTOCOL_NAME).toString());
    m_profile.set_minimize(m_minimize->isChecked());
    m_profile.set_disable_udp(m_disableUdp->isChecked());
    m_profile.set_tls12_only(m_tls12->isChecked());
    m_profile.set_legacy_auth(m_legacyAuth->isChecked());
    m_profile.set_reconnect_timeout(m_reconnect->value());
    m_profile.set_dtls_reconnect_timeout(m_dtlsPeriod->value());

    for (const auto& option : VpnOptions::all()) {
        const auto key = QString::fromLatin1(option.key);
        QWidget* control = m_optionControls.value(key);
        if (!control) continue;
        QVariant value;
        switch (option.kind) {
        case VpnOptions::Kind::Bool: value = static_cast<QCheckBox*>(control)->isChecked(); break;
        case VpnOptions::Kind::Int: {
            int number = static_cast<QSpinBox*>(control)->value();
            if (number != option.off && number < option.min) number = option.min;
            value = number;
            break;
        }
        case VpnOptions::Kind::Choice: value = static_cast<QComboBox*>(control)->currentText(); break;
        case VpnOptions::Kind::Text: value = static_cast<QLineEdit*>(control)->text().trimmed(); break;
        }
        m_profile.set_option(key, value);
    }

    // "Service profile": passwords, tokens, files and scripts of an older
    // profile are neither written nor removed.
    m_profile.save(true);
    accept();
}
