/*
 * Copyright (C) 2014, 2015 Red Hat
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

#include "mainwindow.h"
#include "NewProfileDialog.h"
#include "config.h"
#include "ServerSettingsDialog.h"
#include "logdialog.h"
#include "openconnect-gui.h"
#include "server_storage.h"
#include "timestamp.h"
#include "ui_mainwindow.h"
#include "vpninfo.h"
#include "logger.h"
#include "NetworkGuard.h"
#include "MacBootGuard.h"
#include "NetworkClient.h"
#include "MyInputDialog.h"
#include "Appearance.h"
#include "Lang.h"
#include "DefaultServers.h"
#include "LocalSettings.h"
#include "OfficeJournal.h"
#include "OfficeOpenDialog.h"
#include "OfficeSettings.h"
#include "OtherAccount.h"
#include "OutsidePanel.h"
#include "PortalCard.h"
#include "PortalCheck.h"
#include "ReportDialog.h"
#include "SettingRow.h"
#include "TrayPanel.h"
#include "Motion.h"
#include "PowerButton.h"
#include "RouteStrip.h"
#include "ServerListView.h"
#include "StepIndicator.h"
#include "SavedPassword.h"
#include "SecretPrompt.h"
#include "SecretStore.h"
#include <QActionGroup>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QListWidget>
#include <QTabWidget>
#include <QJsonArray>
#include <QPointer>
#include <QHostAddress>
#include <QRegularExpression>
#include <QFontDatabase>
#include <QInputDialog>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QStyle>
#include <QStyleHints>
#include <QWindow>

extern "C" {
#include <gnutls/gnutls.h>
}
#include <spdlog/spdlog.h>

#include <QCloseEvent>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QEventTransition>
#include <QFileSelector>
#include <QFutureWatcher>
#include <QLineEdit>
#include <QMessageBox>
#include <OcSettings.h>
#include <QSignalTransition>
#include <QStateMachine>
#include <QUrl>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>
#include <QtNetwork/QNetworkProxy>
#include <QtNetwork/QNetworkProxyFactory>
#include <QtNetwork/QNetworkProxyQuery>
#include <QNetworkRequest>
#include <QScopedValueRollback>
#include <QNetworkReply>
#include <QNetworkAccessManager>
#include <QProgressDialog>
#include <QSignalBlocker>
#include <QPlainTextEdit>
#include <QDialogButtonBox>
#include <QJsonDocument>

#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <utility>

#ifdef _WIN32
#define pipe_write(x, y, z) send(x, y, z, 0)
#else
#define pipe_write(x, y, z) write(x, y, z)
#endif

static int app_loglevel_tab(int mode)
{
    // keep in sync with the order of the QAction items in src/dialog/mainwindow.ui
    switch (mode) {
    case PRG_ERR:
        return 0;
    case PRG_INFO:
        return 1;
    case PRG_DEBUG:
        return 2;
    case PRG_TRACE:
        return 3;
    default:
        return -1;
    }
}

static int app_loglevel_rtab[] = {
    // keep in sync with the order of the QAction items in src/dialog/mainwindow.ui
    PRG_ERR,   // [0]
    PRG_INFO,  // [1]
    PRG_DEBUG, // [2]
    PRG_TRACE  // [3]
};

// The client of the service words its own failures (no service, no answer) in
// Russian; the English interface gets them in English.
static QString clientErrorText(const QString& error)
{
    static const struct { const char* russian; const char* english; } known[] = {
        {"Не подтверждена подлинность", "The identity of the system service could not be confirmed."},
        {"Связь со службой потеряна", "The connection to the system service was lost. The state of protection is not confirmed."},
        {"Системная служба недоступна. Установите", "The system service is not available. Install the application update."},
        {"Служба не ответила", "The service has not answered for 6 seconds. The last known state is kept; reconnecting."},
        {"Системная служба недоступна; сетевые", "The system service is not available; the network settings were not changed."},
        {"Потеряна связь с системной службой", "The connection to the system service was lost."},
        {"Слишком много ожидающих", "Too many commands are waiting for the service."},
        {"На этом компьютере программой управляют", "On this computer the program is controlled from another account. The administrator has set it so."},
    };
    for (const auto& item : known)
        if (error.startsWith(QString::fromUtf8(item.russian))) return QString::fromLatin1(item.english);
    return error;
}

// The service reports errors in English. Known ones are shown in the chosen
// language; anything else is shown as received. `tail` keeps what follows the
// known beginning (a path, the answer of pfctl) after the translated sentence.
QString MainWindow::serviceErrorText(const QString& error)
{
    // The situations the service names with a code have a text of their own in both languages.
    if (const auto coded = codeText(codeOfMessage(error), error); !coded.isEmpty()) return coded;
    if (!Lang::russian()) return clientErrorText(error);
    static const struct { const char* prefix; const char* russian; bool tail; } known[] = {
        // --- the VPN session ---
        {"Custom PF root rules", "Другие правила PF выполняются раньше блокировки OpenConnect. Подробности — в «Справка → Диагностика».", false},
        {"A PF rule before", "Другие правила PF выполняются раньше блокировки OpenConnect. Подробности — в «Справка → Диагностика».", false},
        {"VPN server did not complete authentication", "Сервер VPN не завершил авторизацию за 90 секунд. Принятие пароля не подтверждено.", false},
        {"VPN connection timed out", "Сервер VPN не ответил на этапе соединения. Проверьте адрес сервера и настройки шифрования.", false},
        {"VPN tunnel setup timed out", "Авторизация завершилась, но создание VPN-туннеля заняло слишком много времени.", false},
        {"VPN authentication did not complete", "Вход в VPN не завершён.", false},
        {"Could not reach the VPN login form", "Не удалось открыть страницу входа VPN-сервера (ошибка сети или TLS).", false},
        {"Error establishing the CSTP channel", "Не удалось установить VPN-соединение с сервером.", false},
        {"The VPN server sent an invalid network parameter", "Сервер VPN прислал недопустимый сетевой параметр; соединение отклонено.", false},
        {"Cannot inspect VPN tunnel parameters", "Не удалось прочитать сетевые параметры, которые прислал VPN-сервер.", false},
        {"Cannot create the VPN interface", "Не удалось создать сетевой интерфейс VPN. Подробности — в «Справка → Диагностика».", false},
        {"VPN server certificate validation failed", "Сертификат VPN-сервера не прошёл проверку.", false},
        {"Kill switch supports direct OpenConnect connections", "Блокировка работает только с прямым соединением, без прокси.", false},
        {"OpenConnect rejected one of the server settings", "OpenConnect не принял одну из настроек сервера. Проверьте «Настройки сервера».", false},
        {"Install a build whose OpenConnect library", "Библиотека OpenConnect в этой сборке не поддерживает настройки сервера. Обновите приложение.", false},
        {"This OpenConnect TLS backend cannot apply TLS 1.2", "Эта сборка не умеет включать совместимость с TLS 1.2.", false},
        {"Install a build with TLS 1.2", "Эта сборка не умеет включать совместимость с TLS 1.2.", false},
        {"Error disabling DTLS", "Не удалось отключить быстрый канал (DTLS).", false},
        {"Error setting up DTLS", "Не удалось настроить быстрый канал (DTLS).", false},
        {"Unsupported VPN option", "Служба не поддерживает одну из настроек сервера. Обновите приложение.", false},
        {"Unsupported VPN parameter", "Служба не принимает этот параметр VPN: скрипты, файлы и сохранённые пароли не поддерживаются.", false},
        {"Invalid value for VPN option", "Служба отклонила значение одной из настроек сервера. Проверьте «Настройки сервера».", false},
        {"Enter a valid HTTPS VPN gateway", "Укажите адрес VPN-сервера без логина, пароля и параметров, например vpn.example.com.", false},
        {"VPN session is already running", "VPN-соединение уже устанавливается или установлено.", false},
        {"Select a supported OpenConnect protocol", "Выберите поддерживаемый тип VPN; прокси не поддерживается.", false},
        {"Cannot identify the VPN tunnel", "Не удалось определить VPN-туннель для блокировки.", false},
        {"Disconnect the current VPN before choosing another gateway", "Сначала отключите текущий VPN, затем выберите другой сервер.", false},
        {"No matching authentication challenge", "Этот запрос на вход уже неактуален.", false},
        {"Diagnostics are already running", "Диагностика уже выполняется.", false},
        {"Unsupported firewall parameter", "Служба не поняла команду блокировки. Обновите приложение.", false},
        {"Unsupported service command", "Служба не знает такой команды. Обновите приложение.", false},
        {"enabled must be boolean", "Служба не поняла команду блокировки. Обновите приложение.", false},
        {"params must be an object", "Служба не поняла команду. Обновите приложение.", false},
        // --- the kill switch on macOS (PF) ---
        {"Cannot create the kill switch state directory", "Не удалось создать служебную папку блокировки.", false},
        {"Kill switch state directory has unsafe ownership", "У служебной папки блокировки небезопасные права доступа. Переустановите приложение.", false},
        {"Refusing a symbolic link for kill switch state", "Файл состояния блокировки подменён ссылкой, служба не будет его использовать. Переустановите приложение.", false},
        {"The kill switch requires macOS", "Эта блокировка работает только в macOS.", false},
        {"PF state management requires macOS", "Эта блокировка работает только в macOS.", false},
        {"Cannot write ", "Не удалось записать файл состояния блокировки: ", true},
        {"Cannot commit ", "Не удалось сохранить файл состояния блокировки: ", true},
        {"Cannot preserve unsafe recovery metadata", "Файл восстановления блокировки небезопасен, служба его не тронула. Снимите блокировку и включите её заново.", false},
        {"Cannot preserve damaged recovery metadata", "Файл восстановления блокировки повреждён, служба его не тронула. Снимите блокировку и включите её заново.", false},
        {"The VPN tunnel interface is not up", "Сетевой интерфейс VPN-туннеля не поднялся.", false},
        {"The VPN address was not configured on its interface", "Адрес VPN не назначен интерфейсу туннеля.", false},
        {"Selective PF state cleanup failed", "Не удалось разорвать старые сетевые соединения в PF.", false},
        {"Another instance is updating the kill switch", "Блокировку сейчас меняет другой процесс. Повторите через несколько секунд.", false},
        {"A VPN gateway and valid port are required", "Для блокировки нужны адрес VPN-сервера и правильный порт.", false},
        {"VPN gateway must be a literal IPv4 or IPv6 address", "Внутренняя ошибка: адрес VPN-сервера должен быть числовым (IPv4 или IPv6).", false},
        {"Too many VPN session endpoints", "Сервер VPN назвал слишком много адресов для соединения.", false},
        {"Invalid VPN interface or assigned tunnel address", "Недопустимое имя интерфейса VPN или адрес туннеля.", false},
        {"Invalid DTLS", "Недопустимый порт быстрого канала (DTLS).", false},
        {"Invalid VPN session", "Сервер VPN сообщил недопустимый адрес или порт для соединения.", false},
        {"The active PF ruleset has no standard com.apple", "В системном брандмауэре PF нет стандартной точки подключения com.apple/*, блокировку некуда установить. Подробности — в «Справка → Диагностика».", false},
        {"Another PF anchor runs before the kill switch", "Правила PF другой программы выполняются раньше блокировки и могут её обойти. Подробности — в «Справка → Диагностика».", false},
        {"PF is configured to skip a network interface", "В PF настроен пропуск сетевого интерфейса (set skip): трафик через него обходил бы блокировку.", false},
        {"Cannot inspect PF before boot protection", "Не удалось прочитать состояние PF перед восстановлением блокировки.", false},
        {"Cannot inspect PF", "Не удалось прочитать состояние брандмауэра PF: нужны права администратора.", false},
        {"Cisco Secure Client has active PF bypass rules", "У Cisco Secure Client есть активные правила PF в обход блокировки. Отключите Cisco Secure Client перед использованием этого VPN.", false},
        {"Cannot read boot protection configuration", "Не удалось прочитать сохранённые настройки блокировки.", false},
        {"Invalid boot protection configuration", "Сохранённые настройки блокировки повреждены. Снимите блокировку и включите её заново.", false},
        {"Invalid boot VPN gateway", "В сохранённых настройках блокировки указан недопустимый адрес VPN-сервера.", false},
        {"Cannot read kill switch recovery state", "Не удалось прочитать файл восстановления блокировки.", false},
        {"Invalid kill switch recovery state", "Файл восстановления блокировки повреждён. Нажмите «Снять блокировку».", false},
        {"Invalid PF recovery token", "Файл восстановления блокировки повреждён. Нажмите «Снять блокировку».", false},
        {"Cannot read kill switch state", "Не удалось прочитать состояние блокировки: нужны права администратора.", false},
        {"Orphaned kill switch rules found", "Найдены правила блокировки, оставшиеся от прежнего запуска. Нажмите «Снять блокировку», затем подключитесь снова.", false},
        {"PF rejected the kill switch rules: ", "Брандмауэр PF не принял правила блокировки: ", true},
        {"Cannot acquire the PF enable reference", "Не удалось включить брандмауэр PF.", false},
        {"Cannot install kill switch rules: ", "Не удалось установить правила блокировки: ", true},
        {"Cannot remove disallowed PF states; rules retained: ", "Не удалось разорвать соединения в обход VPN; правила блокировки оставлены. ", true},
        {"Invalid system DNS server", "У системного DNS-сервера недопустимый адрес.", false},
        {"Kill switch requires a valid HTTPS VPN gateway", "Для блокировки нужен правильный адрес VPN-сервера (https).", false},
        {"PF rejected the temporary DNS bootstrap rules", "Брандмауэр PF не принял временное разрешение на DNS-запрос адреса VPN-сервера.", false},
        {"Cannot install temporary DNS bootstrap rules", "Не удалось установить временное разрешение на DNS-запрос адреса VPN-сервера.", false},
        {"DNS lookup failed", "Не удалось узнать адрес VPN-сервера: DNS-запрос завершился ошибкой.", false},
        {"Cannot confirm removal of temporary DNS bootstrap access", "Не удалось подтвердить, что временное разрешение для DNS снято.", false},
        {"A different VPN gateway is already protected", "Блокировка уже настроена на другой VPN-сервер. Отключитесь и выберите сервер заново.", false},
        {"Could not remove the kill switch rules", "Не удалось удалить правила блокировки. Не считайте, что сеть открыта: повторите или запустите восстановление.", false},
        {"Rules removed, but the PF reference needs cleanup", "Правила блокировки удалены, но PF остался включённым за приложением. Нажмите «Снять блокировку» ещё раз.", false},
        {"Rules removed, but recovery state could not be deleted", "Правила блокировки удалены, но файл восстановления удалить не удалось.", false},
        {"OpenConnect blocking is not confirmed OFF", "Не подтверждено, что блокировка снята. Нажмите «Снять блокировку» или откройте «Справка → Диагностика».", false},
        {"Legacy firewall policy requires", "Правила блокировки остались от старой версии приложения. Снимите блокировку и включите её заново.", false},
        {"Existing connection states were not cleared", "Старые сетевые соединения не были разорваны, защита не подтверждена.", false},
        {"PF protection could not be verified", "Проверить правила блокировки в PF не удалось, защита под вопросом. Подключитесь заново или снимите блокировку.", false},
        {"No armed kill switch state was found", "Блокировка не включена.", false},
        {"No direct route to the VPN gateway", "Нет прямого маршрута до VPN-сервера. Отключите другие VPN-клиенты, проверьте Wi-Fi или кабель и подключитесь снова. Блокировка остаётся включённой.", false},
        {"pfctl timed out", "Команда pfctl не ответила вовремя; состояние брандмауэра нужно проверить.", false},
        {"No system DNS servers are available", "В системе не настроено ни одного DNS-сервера: адрес VPN-сервера узнать нечем.", false},
        {"No usable system DNS server is configured", "В системе не настроено ни одного пригодного DNS-сервера: адрес VPN-сервера узнать нечем.", false},
        {"The VPN host name cannot be sent in a DNS question", "Имя VPN-сервера нельзя отправить в DNS-запросе: проверьте адрес в настройках сервера.", false},
        {"The system resolver is not available", "Системная служба имён недоступна: адрес VPN-сервера узнать нечем.", false},
        {"The system resolver returned no address for the VPN host name", "Система не нашла адреса для имени VPN-сервера. Проверьте сеть и DNS.", false},
        {"No address was returned", "DNS не вернул ни одного адреса VPN-сервера.", false},
        {"VPN hostname could not be resolved", "Системные DNS-серверы не смогли назвать адрес VPN-сервера. Проверьте сеть и DNS.", false},
        {"PF has NAT or anchors but no root hook", "В PF есть правила других программ, но нет стандартной точки подключения; служба не стала менять их настройки.", false},
        {"Cannot initialize the empty PF ruleset", "Не удалось загрузить стандартные правила PF из /etc/pf.conf.", false},
        {"Cannot enumerate PF states: ", "Не удалось прочитать список сетевых соединений PF: ", true},
        {"Cannot read PF states: ", "Не удалось прочитать список сетевых соединений PF: ", true},
        {"Unsupported macOS PF state ABI", "Эта версия macOS хранит соединения PF в незнакомом формате; соединения не тронуты. Обновите приложение.", false},
        {"PF state table changed too quickly", "Список соединений PF менялся слишком быстро для надёжной проверки. Повторите.", false},
        {"Cannot remove a disallowed PF state: ", "Не удалось разорвать соединение в обход VPN: ", true},
        {"Invalid macOS PF state size", "Формат соединений PF в этой версии macOS не распознан, защита не подтверждена. Обновите приложение.", false},
        {"Unrecognized macOS PF state", "Формат соединений PF в этой версии macOS не распознан, защита не подтверждена. Обновите приложение.", false},
        {"Cannot open /dev/pf", "Не удалось открыть устройство брандмауэра /dev/pf.", false},
        {"Disallowed PF states survived selective removal", "Часть соединений в обход VPN разорвать не удалось, защита не подтверждена.", false},
        // --- the block outside the office ---
        {"This setting is managed by the administrator", "Эту настройку задаёт администратор.", false},
        {"The office is not set up on this computer", "Офис на этом компьютере не настроен. Обратитесь к администратору.", false},
        {"There is no network connection to open", "Сейчас нет сети, открывать нечего. Подключитесь к Wi-Fi или кабелю.", false},
        {"Opening by hand is available only in the mode", "Открыть вручную можно только в режиме «Вне офиса».", false},
        {"This network cannot be allowed", "Эту сеть разрешить нельзя.", false},
        {"The network is another one now", "Сеть уже другая: ничего не изменено.", false},
        {"The list of allowed networks could not be saved", "Не удалось сохранить список разрешённых сетей.", false},
        {"Unsupported local network parameter", "Служба не поняла команду. Обновите приложение.", false},
        {"The office settings could not be saved", "Не удалось сохранить настройки режима «Вне офиса».", false},
        {"The office exceptions could not be applied: ", "Не удалось открыть сеть в правилах блокировки: ", true},
        {"An office exception is not valid: ", "Правило для офисной сети неверно: ", true},
        // --- the kill switch on Windows (WFP) ---
        {"WFP ", "Сбой фильтра Windows (WFP): ", true},
        {"Unexpected number of owned WFP filters", "Число фильтров блокировки в Windows не совпадает с ожидаемым, защита не подтверждена.", false},
        {"VPN adapter was not found", "Сетевой адаптер VPN не найден.", false},
        {"VPN adapter is not up", "Сетевой адаптер VPN не включился.", false},
        {"VPN addresses were not assigned to the expected adapter", "Адреса VPN не назначены нужному адаптеру.", false},
        {"Incomplete persistent WFP policy", "Правила блокировки в Windows установлены не полностью. Нажмите «Снять блокировку».", false},
        {"Cannot locate System32", "Не найдена системная папка Windows.", false},
        {"Invalid VPN endpoint address or port", "Недопустимый адрес или порт VPN-сервера.", false},
        {"Cannot constrain the endpoint to LocalSystem", "Не удалось ограничить доступ к VPN-серверу системной службой.", false},
        {"Unsafe WFP state directory", "У служебных файлов блокировки небезопасные права доступа. Переустановите приложение.", false},
        {"Unsafe Windows service state", "У служебных файлов блокировки небезопасные права доступа. Переустановите приложение.", false},
        {"Cannot persist the Windows kill switch setting: ", "Не удалось сохранить настройку блокировки: ", true},
        {"Orphaned WFP protection found", "Найдены правила блокировки, оставшиеся от прежнего запуска. Нажмите «Снять блокировку».", false},
        {"Cannot read Windows service state", "Не удалось прочитать файл состояния службы.", false},
        {"Invalid Windows service state", "Файл состояния службы повреждён.", false},
        {"Invalid saved VPN", "В сохранённых настройках блокировки недопустимый адрес или порт VPN-сервера.", false},
        {"Invalid gateway address", "Недопустимый адрес VPN-сервера.", false},
        {"Protection removed, but the OFF state could not be saved: ", "Блокировка снята, но сохранить это не удалось: ", true},
        {"OpenConnect filtering is not confirmed OFF", "Не подтверждено, что блокировка снята.", false},
        {"The complete IPv4/IPv6 policy could not be verified", "Не удалось проверить правила блокировки для IPv4 и IPv6, защита не подтверждена.", false},
    };
    for (const auto& item : known)
        if (error.startsWith(QLatin1String(item.prefix))) {
            const auto translated = QString::fromUtf8(item.russian);
            if (item.tail) return translated + error.mid(int(qstrlen(item.prefix))).trimmed();
            // Keep the technical detail after the first sentence, if any.
            const int detail = error.indexOf(QLatin1Char('\n'));
            return detail > 0 ? translated + error.mid(detail) : translated;
        }
    return error;
}

// The 1.3.3 service names these situations with a code. A service that sends
// the same text without the code is recognised by how the text begins.
QString MainWindow::codeOfMessage(const QString& message)
{
    static const struct { const char* prefix; const char* code; } texts[] = {
        {"Kill switch was not enabled: the VPN gateway name could not be resolved", "gateway-unresolved-not-enabled"},
        {"The VPN gateway name could not be resolved while the kill switch is on", "gateway-unresolved-blocked"},
        {"Kill switch is requested but is not active", "requested-not-active"},
        {"None of the ", "gateway-addresses-exhausted"},
    };
    for (const auto& text : texts)
        if (message.startsWith(QLatin1String(text.prefix))) return QString::fromLatin1(text.code);
    return {};
}

QString MainWindow::codeText(const QString& code, const QString& message)
{
    using Lang::t;
    static const QStringList known{"gateway-unresolved-not-enabled", "gateway-unresolved-blocked",
        "requested-not-active", "gateway-addresses-exhausted"};
    if (!known.contains(code)) return {};
    // The window words these itself, in both languages: the service says
    // "kill switch" where the window says "the block", and adds a detail that
    // belongs to the diagnostics.
    if (code == QLatin1String("gateway-unresolved-not-enabled"))
        return t("The block was not turned on: the name of the VPN server could not be resolved. The network stays open. "
                 "Check the network and DNS, then turn the block on again.",
            "Блокировка не включена: не удалось узнать адрес VPN-сервера по его имени. Сеть осталась открытой. "
            "Проверьте сеть и DNS и включите блокировку ещё раз.");
    if (code == QLatin1String("gateway-unresolved-blocked"))
        return t("The block is on, and the name of the VPN server could not be resolved, so the VPN cannot be reached right now. "
                 "Check the network and DNS and connect again, or turn the block off.",
            "Блокировка включена, а адрес VPN-сервера по его имени узнать не удалось, поэтому до VPN сейчас не добраться. "
            "Проверьте сеть и DNS и подключитесь ещё раз или снимите блокировку.");
    if (code == QLatin1String("requested-not-active")) {
        // "Kill switch is requested but is not active: <reason>"
        const int colon = message.indexOf(QLatin1String("not active: "));
        const QString reason = colon >= 0 ? message.mid(colon + 12).trimmed() : QString();
        const QString text = t("The block should be on but is not active: the network is open.",
            "Блокировка должна быть включена, но сейчас не действует: сеть открыта.");
        if (reason.isEmpty()) return text;
        return text + QLatin1Char(' ') + t("Reason: %1", "Причина: %1").arg(serviceErrorText(reason));
    }
    // "None of the <M> VPN gateway addresses answered."
    static const QRegularExpression count(QStringLiteral("None of the (\\d{1,4}) "));
    const auto match = count.match(message);
    return match.hasMatch()
        ? t("None of the %1 addresses of the VPN server answered. Check the network; the server may be unavailable.",
            "Ни один из адресов VPN-сервера не ответил (проверено: %1). Проверьте сеть; возможно, сервер недоступен.")
            .arg(match.captured(1))
        : t("None of the addresses of the VPN server answered. Check the network; the server may be unavailable.",
            "Ни один из адресов VPN-сервера не ответил. Проверьте сеть; возможно, сервер недоступен.");
}

// The codes above describe the block, and the block changes: the service takes
// such a text back from its status, but nothing takes it back from the card of
// the VPN. That card therefore says what happened to the attempt.
QString MainWindow::attemptText(const QString& code)
{
    using Lang::t;
    if (code == QLatin1String("gateway-unresolved-not-enabled"))
        return t("The connection was not started: the block could not be turned on.",
            "Подключение не начато: блокировку включить не удалось.");
    if (code == QLatin1String("requested-not-active"))
        return t("The connection was not started: the block should be on, but it was not active at that moment.",
            "Подключение не начато: блокировка должна быть включена, но в тот момент не действовала.");
    if (code == QLatin1String("gateway-unresolved-blocked"))
        // The notice with the ways out is not always there: a block that still
        // pins another gateway has nothing to report. This advice stays true.
        return t("The connection failed: the address of the VPN server could not be found by its name. Check the network and DNS.",
            "Подключение не удалось: адрес VPN-сервера по его имени не найден. Проверьте сеть и DNS.");
    return {};
}

bool MainWindow::isAttemptText(const QString& text)
{
    if (text.isEmpty()) return false;
    for (const auto code : {"gateway-unresolved-not-enabled", "requested-not-active", "gateway-unresolved-blocked"})
        if (text == attemptText(QLatin1String(code))) return true;
    return false;
}

// The reason of a failed attempt that means "nothing answered": the time limit
// ran out, or the library could not open a connection at all.
static bool nothingAnswered(const QString& reason)
{
    if (reason.startsWith(QLatin1String("VPN connection timed out"))) return true;
    if (!reason.startsWith(QLatin1String("Could not reach the VPN login form"))) return false;
    const QString said = reason.section(QLatin1Char('\n'), 1).trimmed(); // the last error line of the library
    return said.isEmpty() || said.startsWith(QLatin1String("Failed to open HTTPS connection"))
        || said.startsWith(QLatin1String("Failed to connect"));
}

QString MainWindow::vpnEventText(const QString& code, const QString& message, const QString& detail)
{
    using Lang::t;
    const QString known = code.isEmpty() ? codeOfMessage(message) : code;
    if (known.startsWith(QLatin1String("ikev2-"))) return ConnectionWay::problem(known.mid(6), detail);
    if (const auto attempt = attemptText(known); !attempt.isEmpty()) return attempt;
    const auto coded = codeText(known, message);
    if (known == QLatin1String("gateway-addresses-exhausted")) {
        // Under the block the service names one failure for all the addresses
        // it tried and sends what the last attempt said as the detail. A
        // server that answered with a bad certificate did answer: then the
        // detail is what happened, not "check the network".
        if (detail.isEmpty() || nothingAnswered(detail)) return coded;
        static const QRegularExpression count(QStringLiteral("None of the (\\d{1,4}) "));
        const int tried = count.match(message).captured(1).toInt();
        const QString reason = serviceErrorText(detail);
        return tried > 1 ? reason + QLatin1Char(' ') + t("(addresses checked: %1)", "(проверено адресов: %1)").arg(tried)
                         : reason;
    }
    const QString text = coded.isEmpty() ? serviceErrorText(message) : coded;
    // The other detail: what went wrong while the service was cleaning up
    // between two attempts. It goes on a line of its own: the message may end
    // with a line of the library, without a full stop.
    const QString more = detail.isEmpty() || detail == message ? QString() : serviceErrorText(detail);
    return more.isEmpty() || more == text ? text : text + QLatin1Char('\n') + more;
}

// A label changes between an ordinary and an error look; the stylesheet picks
// the colour by this property, so the style has to be applied again.
static void setRole(QWidget* widget, const QString& role)
{
    if (widget->property("role").toString() == role) return;
    widget->setProperty("role", role);
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
}

namespace {
// The preview keeps its own settings, apart from the real ones, and it has a
// password store of its own too: one that only says what the interface shows
// when there is a store. It keeps nothing and returns nothing, so nothing done
// in a preview reads, writes, removes or asks for a password of the person.
class PreviewSecretStore : public SecretStore::Backend {
public:
    bool available() const override { return true; }
    QString confirmationName(bool russian) const override
    {
#ifdef Q_OS_WIN
        return russian ? QStringLiteral("Windows Hello или ПИН-код") : QStringLiteral("Windows Hello or the PIN");
#else
        return russian ? QStringLiteral("Touch ID или пароль этого Mac") : QStringLiteral("Touch ID or the password of this Mac");
#endif
    }
    bool save(const QString&, const QString&, QString*) override { return false; }
    bool has(const QString&) const override { return present; }
    void remove(const QString&) override { present = false; }
    void read(const QString&, QWidget*, const QString&,
        std::function<void(SecretStore::Result, QString, QString)> done) override
    {
        done(SecretStore::Result::Unavailable, {}, {});
    }
    bool present = false;
};
}

MainWindow::MainWindow(QWidget* parent, bool useTray, const QString profileName, NetworkGuard* guard,
    NetworkClient* service)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    if (qApp->property("previewMode").toBool()) SecretStore::setBackendForTests(std::make_shared<PreviewSecretStore>());
    m_startedAt = QDateTime::currentMSecsSinceEpoch();
    {
        OcSettings settings;
        Lang::setChoice(settings.value("Settings/language", "system").toString());
        Motion::setPreference(settings.value("Settings/animations", true).toBool());
    }
    ui->statusTitleLabel->setProperty("role", "title");
    ui->vpnPhaseLabel->setProperty("role", "muted");
    ui->killSwitchTitleLabel->setProperty("role", "heading");
    ui->killSwitchStatusLabel->setProperty("role", "muted");
    ui->officeModeText->setProperty("role", "muted");
    ui->vpnErrorLabel->setProperty("role", "error");
    ui->serviceStatusLabel->setProperty("role", "hint");
    ui->detailsToggle->setProperty("role", "disclosure");
    ui->connectionTypeButton->setProperty("role", "disclosure");
    ui->connectionTypeButton->setIconSize(QSize(12, 12));
    // The mark of a menu stands behind the words.
    ui->connectionTypeButton->setLayoutDirection(Qt::RightToLeft);
    ui->connectionTypeButton->hide();
    connect(ui->connectionTypeButton, &QToolButton::clicked, this, [this] {
        auto menu = new QMenu(this);
        menu->setObjectName("connectionTypeMenu");
        menu->setAttribute(Qt::WA_DeleteOnClose);
        fillTypeMenu(menu, ui->serverList->currentText());
        menu->popup(ui->connectionTypeButton->mapToGlobal(QPoint(0, ui->connectionTypeButton->height())));
    });
    ui->killSwitchOffButton->setProperty("role", "danger");
    ui->killSwitchOffButton->setCursor(Qt::PointingHandCursor);
    ui->killSwitchConfirmButton->setProperty("primary", true);
    ui->killSwitchCancelButton->setProperty("role", "quiet");
    ui->noticeCopyButton->setProperty("role", "quiet");
    ui->noticeCopyButton->setCursor(Qt::PointingHandCursor);
    // The layout keeps its distance from what is drawn: the native style
    // reserves a margin around a push button that a styled one does not use.
    for (auto button : {ui->killSwitchOffButton, ui->killSwitchConfirmButton, ui->killSwitchCancelButton, ui->noticeCopyButton})
        button->setAttribute(Qt::WA_LayoutUsesWidgetRect);
    // A command to be typed or pasted is set in a fixed-width face, apart from the prose.
    {
        QFont fixed = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        fixed.setPixelSize(11);
        ui->noticeCommandLabel->setFont(fixed);
        ui->noticeCommandLabel->setProperty("role", "command");
    }
    ui->noticeCommandLabel->hide();
    ui->noticeCopyButton->hide();
    m_reportLink = new QPushButton(ui->errorCard);
    m_reportLink->setObjectName("reportLink");
    m_reportLink->setProperty("role", "quiet");
    m_reportLink->setCursor(Qt::PointingHandCursor);
    m_reportLink->setAttribute(Qt::WA_LayoutUsesWidgetRect);
    m_reportLink->hide();
    connect(m_reportLink, &QPushButton::clicked, this, [this] { makeReport(this); });
    connect(ui->noticeCopyButton, &QPushButton::clicked, this, [this] {
        QGuiApplication::clipboard()->setText(recoveryCommand());
        ui->noticeCopyButton->setText(Lang::t("Copied", "Скопировано"));
        QTimer::singleShot(1500, this, [this] {
            ui->noticeCopyButton->setText(Lang::t("Copy the command", "Скопировать команду"));
        });
    });
    ui->detailsEmptyLabel->setProperty("role", "muted");
    ui->killSwitchStatusFrame->setProperty("problem", false);
    ui->detailsToggle->setIconSize(QSize(12, 12));
    for (auto label : {ui->connectionTypeLabelText, ui->ipV4LabelText, ui->ipV6LabelText, ui->dnsLabelText, ui->cipherCSTPLabelText,
             ui->cipherDTLSLabelText, ui->downloadLabelText, ui->uploadLaberText, ui->assignedLabelText})
        label->setProperty("role", "muted");
    // After the roles above: the stylesheet picks its rules by them, and the
    // widgets inside the scroll area are polished as soon as they are laid out.
    applyStyle();
    ui->vpnErrorLabel->hide();
    ui->errorCard->hide();
    ui->noticeCard->hide();
    ui->confirmCard->hide();
    ui->stepIndicator->hide();
    ui->quickAddressEdit->hide();
    // On screen for as long as the network is blocked, and when the switch
    // itself could not do its job.
    ui->killSwitchOffButton->hide();
    // Take the place of the switch where the office is set up.
    ui->officeChoice->hide();
    ui->officeModeText->hide();
    connect(ui->officeChoice, &OfficeChoice::chosen, this, &MainWindow::chooseMode);
    m_portalCard = new PortalCard(ui->contentPane);
    ui->mainLayout->insertWidget(ui->mainLayout->indexOf(ui->killSwitchOffButton), m_portalCard);
    connect(m_portalCard, &PortalCard::loginWanted, this, &MainWindow::openForLogin);
    connect(m_portalCard, &PortalCard::pageWanted, this, [] { QDesktopServices::openUrl(QUrl(Portal::address())); });
    connect(m_portalCard, &PortalCard::connectWanted, this, &MainWindow::connectFromOutside);
    {
        QFont caption = ui->serversCaptionLabel->font();
        caption.setLetterSpacing(QFont::AbsoluteSpacing, 0.9);
        ui->serversCaptionLabel->setFont(caption);
    }
    // The selector holds the saved servers and the chosen one, as it always
    // did; the sidebar is how it looks now. With no saved server an address is
    // typed into the field of the right-hand pane instead.
    ui->serverList->hide();
    ui->serverListView->setModel(ui->serverList->model());
    ui->serverListView->setModelColumn(ui->serverList->modelColumn());
    connect(ui->serverListView, &ServerListView::serverActivated, this,
        [this](const QModelIndex& index) { connectToServer(index.row()); });
    connect(ui->serverListView, &ServerListView::menuRequested, this, &MainWindow::showServerMenu);
    connect(ui->serverListView->selectionModel(), &QItemSelectionModel::currentChanged, this,
        [this](const QModelIndex& current) {
            if (!current.isValid() || current.row() == ui->serverList->currentIndex()) return;
            // Under a running session the choice stays where it is.
            if (ui->serverList->isEnabled()) ui->serverList->setCurrentIndex(current.row());
            else syncServerSelection();
        });
    connect(ui->serverList, &QComboBox::currentIndexChanged, this, [this] {
        syncServerSelection();
        updateConnectionType();
        closeKillSwitchConfirmation(); // it was asked because no server was chosen
    });
    connect(ui->serverList->model(), &QAbstractItemModel::rowsInserted, this, [this] { updateServerList(); });
    connect(ui->serverList->model(), &QAbstractItemModel::rowsRemoved, this, [this] { updateServerList(); });
    connect(ui->serverList->model(), &QAbstractItemModel::modelReset, this, [this] { updateServerList(); });
    connect(ui->addServerButton, &QPushButton::clicked, ui->actionNewProfile, &QAction::trigger);
    connect(ui->quickAddressEdit, &QLineEdit::textEdited, this,
        [this](const QString& text) { ui->serverList->setEditText(text); });
    connect(ui->quickAddressEdit, &QLineEdit::returnPressed, this, &MainWindow::on_connectClicked, Qt::QueuedConnection);

    connect(ui->killSwitchOffButton, &QPushButton::clicked, this, &MainWindow::leaveBlock);
    connect(ui->killSwitchConfirmButton, &QPushButton::clicked, this, [this] {
        const QString mode = m_confirmMode;
        closeKillSwitchConfirmation();
        if (!mode.isEmpty()) { requestMode(mode); return; }
        {
            QSignalBlocker blocker(ui->killSwitchCheckBox);
            ui->killSwitchCheckBox->setChecked(true);
        }
        requestKillSwitch(true);
    });
    connect(ui->killSwitchCancelButton, &QPushButton::clicked, this, &MainWindow::closeKillSwitchConfirmation);
    connect(ui->actionDiagnostics, &QAction::triggered, this, &MainWindow::showDiagnostics);
    connect(ui->actionLogWindow, &QAction::triggered, this, &MainWindow::showDiagnostics);
    connect(ui->actionPreferences, &QAction::triggered, this, &MainWindow::showPreferences);
    connect(ui->actionRestore, &QAction::triggered, this, &MainWindow::showMainWindow);
    connect(ui->actionMinimize, &QAction::triggered, this, &QWidget::showMinimized);
    connect(ui->detailsToggle, &QToolButton::toggled, this, [this](bool open) {
        ui->detailsWidget->setVisible(open);
        if (!qApp->property("previewMode").toBool()) {
            OcSettings settings;
            settings.setValue("MainWindow/details", open);
        }
        updateDetails();
        fitWindowHeight();
    });
    {
        OcSettings settings;
        const bool open = settings.value("MainWindow/details", false).toBool();
        ui->detailsWidget->setVisible(open);
        QSignalBlocker blocker(ui->detailsToggle);
        ui->detailsToggle->setChecked(open);
    }
    updateDetails();
    // The session clock: once a second, and only while someone can see it.
    m_clock = new QTimer(this);
    m_clock->setInterval(1000);
    connect(m_clock, &QTimer::timeout, this, [this] { setSubtitle(m_subtitle); });
    // Nothing keeps moving in a window nobody has touched for a minute.
    m_idleTimer = new QTimer(this);
    m_idleTimer->setSingleShot(true);
    m_idleTimer->setInterval(60000);
    connect(m_idleTimer, &QTimer::timeout, this, [this] { m_idleLong = true; updateMotion(); });
    // A reconnection within a few seconds needs no long explanation.
    m_serviceLostTimer = new QTimer(this);
    m_serviceLostTimer->setSingleShot(true);
    m_serviceLostTimer->setInterval(3000);
    connect(m_serviceLostTimer, &QTimer::timeout, this, [this] {
        m_serviceLostLong = m_serviceLost;
        updateStatusHeader();
    });
    m_checkTimer = new QTimer(this);
    m_checkTimer->setSingleShot(true);
    connect(m_checkTimer, &QTimer::timeout, this, [this] {
        m_checkingLong = true;
        if (!m_serviceLost) applyServiceStatus(m_serviceStatus);
    });
    // Clicking the Dock icon, or switching to the application while it has no
    // window on screen, brings the main window back.
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state == Qt::ApplicationActive) {
            m_idleTimer->stop();
            m_idleLong = false;
            Motion::refresh(); // "reduce motion" may have been changed meanwhile
            updateMotion();
            QTimer::singleShot(0, this, &MainWindow::applicationActivated);
        } else if (!m_idleLong && !m_idleTimer->isActive()) {
            m_idleTimer->start();
        }
    });
    connect(this, &MainWindow::connectionErrorChanged, this, [this](const QString& error) {
        cancelDialogsQuietly();
        // A text about the state of the block never goes into this card: see attemptText().
        const auto attempt = attemptText(codeOfMessage(error));
        auto text = attempt.isEmpty() ? serviceErrorText(error) : attempt;
        if (!m_passwordNote.isEmpty()) {
            text += QLatin1Char('\n') + m_passwordNote;
            m_passwordNote.clear();
        }
        showVpnError(text);
        Logger::instance().addMessage(text);
    }, Qt::QueuedConnection);



#ifdef Q_OS_MACOS
    if (guard) { // Injected offline test backend; production GUI never owns PF.
    const bool bootInstalled = false;
    m_killSwitch = guard ? guard : new NetworkGuard({}, "/var/run/openconnect-gui-killswitch/state.json",
        bootInstalled ? bootProtectionPath() : QString());
    bool bootEnabled = false;
    if (!qApp->property("previewMode").toBool()) {
        if (bootInstalled)
            m_killSwitch->restoreBootProtection(m_killSwitchError);
        else
            m_killSwitch->restore(m_killSwitchError);
        if (bootInstalled) {
            NetworkGuard::Policy policy;
            QString error;
            if (!NetworkGuard::readBootPolicy(bootProtectionPath(), policy, bootEnabled, error))
                m_killSwitchError = error;
        }
    }
    {
        QSignalBlocker blocker(ui->killSwitchCheckBox);
        OcSettings settings;
        ui->killSwitchCheckBox->setChecked(m_killSwitch->isArmed()
            || (bootInstalled ? bootEnabled : settings.value("Settings/killSwitch", false).toBool()));
    }
    m_killSwitch->requestEnabled(ui->killSwitchCheckBox->isChecked());
    connect(ui->killSwitchCheckBox, &QCheckBox::toggled,
        this, &MainWindow::toggleKillSwitch);
    connect(this, &MainWindow::killSwitchErrorChanged, this,
        [this](const QString& error) {
            m_killSwitchError = error;
            if (!error.isEmpty())
                Logger::instance().addMessage(error);
            refreshKillSwitch();
        }, Qt::QueuedConnection);
    m_killSwitchTimer = new QTimer(this);
    connect(m_killSwitchTimer, &QTimer::timeout, this, [this] {
        if (m_killSwitchBusy || m_killSwitchVerification.isRunning() || !m_killSwitch->isArmed())
            return;
        auto watcher = new QFutureWatcher<QString>(this);
        connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher] {
            const auto error = watcher->result();
            watcher->deleteLater();
            if (!m_killSwitchBusy && m_killSwitch->isArmed() && !error.isEmpty())
                m_killSwitchError = error;
            refreshKillSwitch();
        });
        m_killSwitchVerification = QtConcurrent::run([this] {
            QString error;
            m_killSwitch->verify(error);
            return error;
        });
        watcher->setFuture(m_killSwitchVerification);
    });
    m_killSwitchTimer->start(3000);
    connect(&futureWatcher, &QFutureWatcher<void>::finished, this, &MainWindow::refreshKillSwitch);
    refreshKillSwitch();
    } else if (!qApp->property("previewMode").toBool()) {
        initializeNetworkClient(service);
    } else {
        ui->killSwitchCheckBox->setEnabled(false);
        ui->killSwitchOffButton->setEnabled(false);
        ui->killSwitchStatusLabel->setText(Lang::t("Preview — the network is not changed.", "Просмотр интерфейса — сеть не изменяется."));
    }
#elif defined(Q_OS_WIN)
    if (!qApp->property("previewMode").toBool()) initializeNetworkClient(service);
    else {
        ui->killSwitchCheckBox->setEnabled(false);
        ui->killSwitchOffButton->setEnabled(false);
        ui->killSwitchStatusLabel->setText(Lang::t("Preview — the network is not changed.", "Просмотр интерфейса — сеть не изменяется."));
    }
#else
    ui->killSwitchCheckBox->hide();
    ui->killSwitchOffButton->hide();
    ui->killSwitchStatusLabel->hide();
#endif

    timer = new QTimer(this);
    m_reconnectTimer = new QTimer(this);
    m_reconnectTimer->setSingleShot(true);
    m_reconnectTimer->setObjectName("vpnReconnectTimer");
    connect(m_reconnectTimer, &QTimer::timeout, this, [this] {
        if (!m_recovering || m_userDisconnect || m_shownStatus != STATUS_DISCONNECTED) return;
        // No network, or not known yet which: an attempt could only fail.
        if (m_office.undecided()) { m_reconnectTimer->start(3000); return; }
        const QScopedValueRollback<bool> automatic(m_automaticAttempt, true);
        on_connectClicked();
    });
    this->cmd_fd = INVALID_SOCKET;

    downloadProgress = nullptr;
    manager = new QNetworkAccessManager();

    connect(ui->actionQuit, &QAction::triggered,
        [=]() {
            // The menu of the application, Cmd+Q, the tray menu and the panel
            // all come through here.
            if (!confirmQuitWhileBlocked()) return;
            if (m_trayIcon && m_disconnectAction->isEnabled() && !m_otherAccount) {
                quitAfterDisconnect();
            } else {
                qApp->quit();
            }
        });

    connect(timer, &QTimer::timeout,
        this, &MainWindow::request_update_stats,
        Qt::QueuedConnection);
    // Enter in an editable combo box would insert the typed text as an item of
    // its own. Only saved profiles belong in the list; a typed gateway becomes
    // one through the quick-connect dialog.
    ui->serverList->setInsertPolicy(QComboBox::NoInsert);
    connect(ui->serverList->lineEdit(), &QLineEdit::textChanged,
        this, &MainWindow::refreshConnectAvailability);
    connect(ui->serverList->lineEdit(), &QLineEdit::textChanged, this, [this](const QString& text) {
        if (ui->serverList->count() == 0 && ui->quickAddressEdit->text() != text) ui->quickAddressEdit->setText(text);
    });
    connect(ui->serverList->lineEdit(), &QLineEdit::returnPressed,
        this, &MainWindow::on_connectClicked,
        Qt::QueuedConnection);
    connect(this, &MainWindow::vpn_status_changed_sig,
        this, &MainWindow::changeStatus,
        Qt::QueuedConnection);
    connect(ui->connectionButton, &QPushButton::clicked,
        this, &MainWindow::on_connectClicked,
        Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));
    connect(this, &MainWindow::stats_changed_sig,
        this, &MainWindow::statsChanged,
        Qt::QueuedConnection);

    QNetworkProxyFactory::setUseSystemConfiguration(true);
    last_check_time = 0;

    if (useTray) {
        createTrayIcon();

        connect(m_trayIcon, &QSystemTrayIcon::activated,
            this, &MainWindow::iconActivated);
        connect(m_trayIcon, &QSystemTrayIcon::messageClicked, this, &MainWindow::showMainWindow);

        QFileSelector selector;
        QIcon icon(selector.select(QStringLiteral(":/images/network-disconnected.png")));
#ifdef Q_OS_MACOS
        icon.setIsMask(true); // a template picture; Windows shows its own in colour
#endif
        m_trayIcon->setIcon(icon);
        // A picture of the interface needs the panel, not an icon next to the clock.
        if (!qApp->property("previewScreenshot").toBool()) m_trayIcon->show();
    } else {
        Logger::instance().addMessage(QLatin1String("System doesn't support tray icon"));
        m_trayIcon = nullptr;
    }

    // TODO: initial state machine
    QStateMachine* machine = new QStateMachine(this);
    QState* s1_noProfiles = new QState();
    connect(s1_noProfiles, &QState::entered, this, &MainWindow::refreshConnectAvailability);
    s1_noProfiles->assignProperty(ui->serverList, "enabled", true);
    s1_noProfiles->assignProperty(ui->actionEditSelectedProfile, "enabled", false);
    s1_noProfiles->assignProperty(ui->actionRemoveSelectedProfile, "enabled", false);

    if (m_trayIcon) {
        s1_noProfiles->assignProperty(m_trayIconMenuConnections, "title", Lang::t("No saved servers", "Нет сохранённых серверов"));
        s1_noProfiles->assignProperty(m_trayIconMenuConnections, "enabled", false);
        s1_noProfiles->assignProperty(m_disconnectAction, "enabled", false);
    }
    machine->addState(s1_noProfiles);

    QState* s2_connectionReady = new QState();
    connect(s2_connectionReady, &QState::entered, this, &MainWindow::refreshConnectAvailability);
    s2_connectionReady->assignProperty(ui->serverList, "enabled", true);
    s2_connectionReady->assignProperty(ui->actionEditSelectedProfile, "enabled", true);
    s2_connectionReady->assignProperty(ui->actionRemoveSelectedProfile, "enabled", true);

    if (m_trayIcon) {
        s2_connectionReady->assignProperty(m_trayIconMenuConnections, "title", Lang::t("Connect to", "Подключиться к"));
        s2_connectionReady->assignProperty(m_trayIconMenuConnections, "enabled", true);
    }
    machine->addState(s2_connectionReady);

    class ServerListTransition : public QSignalTransition {
    public:
        ServerListTransition(QComboBox* cb, bool hasServers)
            : QSignalTransition(cb, SIGNAL(currentIndexChanged(int)))
            , hasServers(hasServers)
        {
        }

    protected:
        bool eventTest(QEvent* e)
        {
            if (!QSignalTransition::eventTest(e)) {
                return false;
            }
            QStateMachine::SignalEvent* se = static_cast<QStateMachine::SignalEvent*>(e);
            bool isEmpty = se->arguments().at(0).toInt() == -1;
            return (hasServers ? !isEmpty : isEmpty);
        }

    private:
        bool hasServers;
    };

    ServerListTransition* t1 = new ServerListTransition(ui->serverList, true);
    t1->setTargetState(s2_connectionReady);
    s1_noProfiles->addTransition(t1);

    ServerListTransition* t2 = new ServerListTransition(ui->serverList, false);
    t2->setTargetState(s1_noProfiles);
    s2_connectionReady->addTransition(t2);

    machine->setInitialState(s1_noProfiles);
    machine->start();
    connect(machine, &QStateMachine::started, [=]() {
        // Servers the administrator prepared at installation join the list
        // the first time this user starts the application.
        QString provisioned;
        if (!qApp->property("previewMode").toBool())
            provisioned = DefaultServers::import(DefaultServers::systemFile());
        // LCA: find better way to load/fill combobox...
        this->reload_settings();

        if (!profileName.isEmpty()) {
            // TODO: better place when refactor SM...
            const int profileIndex = ui->serverList->findText(profileName);
            if (profileIndex != -1) {
                ui->serverList->setCurrentIndex(profileIndex);
                emit on_connectClicked();
                return;
            } else {
                QMessageBox::warning(this,
                    Lang::t("Connection failed", "Не удалось подключиться"),
                    Lang::t("Selected VPN profile '<b>%1</b>' does not exist.", "Сервера «<b>%1</b>» нет в списке.").arg(profileName));
            }
        }

        OcSettings settings;
        const int currentIndex = settings.value("Profiles/currentIndex", -1).toInt();
        if (currentIndex != -1 && currentIndex < ui->serverList->count()) {
            ui->serverList->setCurrentIndex(currentIndex);
        }
        if (const int index = ui->serverList->findText(provisioned); !provisioned.isEmpty() && index != -1)
            ui->serverList->setCurrentIndex(index);
        // A picture of the interface names the sample server it wants chosen.
        if (const int index = ui->serverList->findText(qApp->property("previewServerName").toString()); index != -1)
            ui->serverList->setCurrentIndex(index);
        if (m_killSwitch && ui->killSwitchCheckBox->isChecked()
            && !m_killSwitch->isArmed() && !qApp->property("previewMode").toBool())
            toggleKillSwitch(true);
    });

    // The gear opens the application settings; everything else the menu bar
    // offers is repeated at the bottom of that window.
    ui->settingsButton->setIcon(Appearance::settingsIcon(Appearance::sidebarText()));
    ui->settingsButton->setIconSize(QSize(16, 16));
    ui->addServerButton->setIcon(Appearance::plusIcon(Appearance::sidebarText()));
    ui->addServerButton->setIconSize(QSize(16, 16));
    connect(ui->settingsButton, &QToolButton::clicked, this, &MainWindow::showPreferences);

    readSettings();
    // TODO: initial app window state machine
    m_appWindowStateMachine = new QStateMachine(this);

    QState* s111_normalWindow = new QState();
    m_appWindowStateMachine->addState(s111_normalWindow);
    s111_normalWindow->assignProperty(ui->actionRestore, "enabled", false);
    s111_normalWindow->assignProperty(ui->actionMinimize, "enabled", true);

    QState* s112_minimizedWindow = new QState();
    m_appWindowStateMachine->addState(s112_minimizedWindow);
#ifdef Q_OS_MACOS
    // On macOS a minimised window stays in the Dock like any other window, and
    // "hide to the menu bar" is a plain hide(). The two used to be combined:
    // the window was minimised and, 10 ms later, hidden while the animation
    // still ran. AppKit and Qt could then disagree about whether the window was
    // on screen, and when the system later brought it back the application
    // still treated it as hidden and painted nothing — an empty white window.
    Q_UNUSED(s112_minimizedWindow);
#else
    connect(s112_minimizedWindow, &QState::entered, [=]() {
        showMinimized();
        if (ui->actionMinimizeToTheNotificationArea->isChecked()) {
            QTimer::singleShot(10, this, SLOT(hide()));
        }
    });
    connect(s112_minimizedWindow, &QState::exited, [=]() {
        showMainWindow();
    });
#endif
    s112_minimizedWindow->assignProperty(ui->actionRestore, "enabled", true);
    s112_minimizedWindow->assignProperty(ui->actionMinimize, "enabled", false);

    // Starting hidden is decided before the window is first shown (startsHidden).
    m_appWindowStateMachine->setInitialState(s111_normalWindow);

    // TODO: move outside...
    class MinimizeEventTransition : public QEventTransition {
    public:
        MinimizeEventTransition(QMainWindow* mw, Qt::WindowState state)
            : QEventTransition(mw, QEvent::WindowStateChange)
            , m_mw(mw)
            , m_state(state)
        {
        }

    protected:
        bool eventTest(QEvent* e) override
        {
            if (!QEventTransition::eventTest(e)) {
                return false;
            }
            QStateMachine::WrappedEvent* we = static_cast<QStateMachine::WrappedEvent*>(e);
            if (we->event()->type() == QEvent::WindowStateChange) {
                return (m_mw->windowState() == m_state);
            }
            return false;
        }

    private:
        QMainWindow* m_mw;
        Qt::WindowState m_state;
    };
    // TODO: move outside...
    class RestoreEventTransition : public QEventTransition {
    public:
        RestoreEventTransition(QMainWindow* mw, Qt::WindowState state)
            : QEventTransition(mw, QEvent::WindowStateChange)
            , m_mw(mw)
            , m_state(state)
        {
        }

    protected:
        bool eventTest(QEvent* e) override
        {
            if (!QEventTransition::eventTest(e)) {
                return false;
            }
            QStateMachine::WrappedEvent* we = static_cast<QStateMachine::WrappedEvent*>(e);
            if (we->event()->type() == QEvent::WindowStateChange) {
                return (m_mw->windowState() == m_state);
            }
            return false;
        }

    private:
        QMainWindow* m_mw;
        Qt::WindowState m_state;
    };

    MinimizeEventTransition* minimizeEvent = new MinimizeEventTransition(this, Qt::WindowMinimized);
    minimizeEvent->setTargetState(s112_minimizedWindow);
    s111_normalWindow->addTransition(minimizeEvent);

    RestoreEventTransition* restoreEvent = new RestoreEventTransition(this, Qt::WindowNoState);
    restoreEvent->setTargetState(s111_normalWindow);
    s112_minimizedWindow->addTransition(restoreEvent);

    // start timer to check latest version
    QTimer::singleShot(4000, this, &MainWindow::tryCheckLatestVersion);

    m_appWindowStateMachine->start();
    retranslateUi();
    updateServerList();
    updateStatusHeader();
    fitWindowHeight();
}

// The height the window needs to show everything in the right-hand pane at its
// present width, but never more than the screen has: what does not fit there
// scrolls. A plain size hint misses wrapped text.
int MainWindow::neededHeight() const
{
    auto layout = ui->contentPane->layout();
    layout->activate();
    const int width = ui->contentScroll->width();
    const int content = layout->hasHeightForWidth() ? layout->totalHeightForWidth(width)
                                                    : layout->totalMinimumSize().height();
    if (content <= 0) return 0;
    int needed = content + height() - ui->contentScroll->height();
    if (const QScreen* display = screen()) {
        const int frame = windowHandle() && isVisible() ? frameGeometry().height() - geometry().height() : 0;
        needed = qMin(needed, display->availableGeometry().height() - qMax(frame, 28));
    }
    return qMax(needed, minimumHeight());
}

// The window is as tall as what it shows needs: it grows for wrapped lines
// (an error, a notice, the opened details) and returns to the height it had
// once they are gone. The height the user gives it is the height it returns
// to; a growth of its own is the only thing it ever takes back.
void MainWindow::fitWindowHeight()
{
    QTimer::singleShot(0, this, [this] {
        // A window that has never been on screen has no width to wrap its
        // text at; it is fitted when it is first shown.
        if (!m_shownOnce) return;
        const int needed = neededHeight();
        if (needed <= 0) return;
        if (needed <= height()) m_acceptedNeed = 0;
        // A scroll bar that takes room (not an overlay one) narrows the text,
        // and the scroll area keeps such a bar until the content fits at that
        // narrower width, where a line may wrap once more. A window that is
        // tall enough for the full width would keep the bar for good: taking
        // the bar away for a moment lets the area lay its content out anew.
        const auto releaseScrollBar = [this] {
            auto area = ui->contentScroll;
            if (area->verticalScrollBarPolicy() != Qt::ScrollBarAsNeeded || area->viewport()->width() >= area->width()) return;
            area->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            area->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        };
        const int target = qMax(needed, m_restHeight);
        if (target == height()) { releaseScrollBar(); return; }
        // The user made the window shorter than this very content: it scrolls
        // until there is more to show than there was then.
        if (target > height() && needed <= m_acceptedNeed) return;
        if (target < height() && !m_grown) return;
        m_fitTarget = target;
        m_grown = target > m_restHeight;
        resize(this->width(), target);
        releaseScrollBar();
    });
}

void MainWindow::resizeEvent(QResizeEvent* event)
{
    QMainWindow::resizeEvent(event);
    const bool widthChanged = width() != m_lastWidth;
    if (widthChanged) {
        m_lastWidth = width();
        // In a wide window the column of the right-hand pane keeps a width
        // that is comfortable to read and stays in the middle.
        const int side = qMax(28, (width() - ui->sidebar->maximumWidth() - 560) / 2);
        auto margins = ui->mainLayout->contentsMargins();
        if (margins.left() != side) {
            margins.setLeft(side); margins.setRight(side);
            ui->mainLayout->setContentsMargins(margins);
        }
    }
    if (!m_shownOnce) return;
    if (event->size().height() != event->oldSize().height() && event->size().height() != m_fitTarget) {
        // Not a height of our making: the user's, and the one to return to.
        m_restHeight = height();
        m_grown = false;
        const int needed = neededHeight();
        m_acceptedNeed = needed > height() ? needed : 0;
    }
    // Another width wraps the text differently.
    if (widthChanged) fitWindowHeight();
}

// The stylesheet carries a few fixed colours that differ between light and
// dark appearance, so it follows the system appearance.
void MainWindow::applyStyle()
{
    const bool dark = Appearance::isDark(qApp->palette());
    if (m_styleApplied && dark == m_darkStyle) return;
    m_styleApplied = true;
    m_darkStyle = dark;
    setStyleSheet(Appearance::styleSheet(dark));
    if (m_trayPanel) m_trayPanel->setStyleSheet(Appearance::styleSheet(dark));
    if (m_outsidePanel) m_outsidePanel->applyStyle();
    updateDetails(); // the mark of the details line is drawn in a colour of the appearance
}

void MainWindow::changeEvent(QEvent* event)
{
    QMainWindow::changeEvent(event);
    if (event->type() == QEvent::PaletteChange || event->type() == QEvent::ThemeChange
        || event->type() == QEvent::ApplicationPaletteChange)
        QTimer::singleShot(0, this, &MainWindow::applyStyle);
    else if (event->type() == QEvent::WindowStateChange)
        updateMotion();
    else if (event->type() == QEvent::ActivationChange && m_outsidePanel && m_outsidePanel->isVisible())
        updateOutsidePanel(); // the window in front of it says the same
}

void MainWindow::showEvent(QShowEvent* event)
{
    QMainWindow::showEvent(event);
    if (!m_shownOnce) {
        m_shownOnce = true;
        m_restHeight = height();
    }
    fitWindowHeight();
    updateMotion();
}

void MainWindow::hideEvent(QHideEvent* event)
{
    QMainWindow::hideEvent(event);
    updateMotion();
}

bool MainWindow::motionRunning() const
{
    return Motion::enabled() && isVisible() && !isMinimized() && !m_idleLong;
}

// One place decides whether anything may move or tick. The application spends
// days as an icon next to the clock: a hidden or minimised window, or one that
// has not been used for a while, runs no animation and no timer of its own.
void MainWindow::updateMotion()
{
    const bool window = motionRunning();
    ui->connectionButton->setMotion(window);
    ui->routeStrip->setMotion(window);
    ui->serverListView->setMotion(window);
    const bool panel = m_trayPanel && m_trayPanel->isVisible();
    if (m_trayPanel) m_trayPanel->action->setMotion(panel && Motion::enabled());
    const bool clock = m_shownStatus == STATUS_CONNECTED && ((isVisible() && !isMinimized()) || panel);
    if (clock && !m_clock->isActive()) { setSubtitle(m_subtitle); m_clock->start(); }
    else if (!clock) m_clock->stop();
}

QStringList MainWindow::previewViews()
{
    return {"off", "main", "connecting", "connected", "details", "disconnecting", "blocked", "blocked-connecting",
        "blocked-no-gateway", "blocked-unresolved", "blocked-details", "error", "error-killswitch", "unreachable",
        "starting", "confirm", "empty", "panel", "panel-off", "panel-connecting", "panel-blocked", "panel-confirm",
        "panel-error", "panel-unreachable", "server", "server-password", "password", "password-forgotten",
        "preferences", "diagnostics", "connected-ikev2", "connected-instead", "reconnecting", "error-ikev2", "type-menu",
        "report", "other-account", "panel-other-account"};
}

QStringList MainWindow::officePreviewViews()
{
    return {"office-inside", "office-outside", "office-other-connection", "office-second-connection", "office-opened",
        "office-offline", "office-checking", "office-connected", "office-waiting", "office-locked", "office-confirm",
        "office-tray", "office-tray-inside", "office-tray-opened", "office-panel", "office-panel-connection",
        "office-panel-ending", "office-panel-intro", "office-portal", "office-portal-page", "office-portal-done",
        "office-panel-portal", "office-panel-portal-done", "office-open-dialog", "office-journal", "office-settings",
        "office-network", "office-devices"};
}

static QString authTitle(const QString& title);

// What the service would report in each state. The preview feeds this to the
// same code that handles the real service, so a picture cannot show a state
// the window would never be in.
QJsonObject MainWindow::previewStatus(const QString& view, int step) const
{
    StoredServer profile;
    QString name = ui->serverList->currentText();
    QString host = QStringLiteral("vpn.example.com");
    if (!name.isEmpty() && profile.load(name)) {
        const QString gateway = profile.get_server_gateway();
        host = QUrl(gateway.contains("://") ? gateway : "https://" + gateway).host();
    }
    QJsonObject firewall{{"requested", false}, {"armed", false}, {"verified", true}, {"busy", false},
        {"recoveryRequired", false}, {"tunnel", false}, {"error", ""}, {"errorAction", ""},
        {"gatewayHost", ""}, {"gatewayPinned", 0}, {"notice", ""}, {"noticeDetail", ""}, {"errorCode", ""}};
    QJsonObject vpn{{"state", "disconnected"}, {"phaseElapsedMs", "0"}};
    const auto arm = [&](bool tunnel, int pinned) {
        firewall.insert("requested", true); firewall.insert("armed", true); firewall.insert("tunnel", tunnel);
        firewall.insert("gatewayHost", host); firewall.insert("gatewayPinned", pinned);
    };
    const bool other = view.endsWith("other-account");
    if (view == "connected" || view == "details" || view == "panel" || view == "office-connected" || other) {
        arm(true, 2);
        vpn = {{"state", "connected"}, {"phaseElapsedMs", "4354000"}, {"ip", "10.20.4.17"}, {"dns", "10.20.0.2"},
            {"cstp", "TLS 1.3 · AES-256-GCM"}, {"dtls", "DTLS 1.2 · AES-256-GCM"},
            {"server", QJsonObject{{"mtu", 1406}, {"dpd", 60}, {"keepalive", 300}, {"routes", 0}}}};
        if (other) vpn.insert("other", true);
    } else if (view.startsWith("connected-") || view == "reconnecting") {
        // The server offers both: IKEv2 was taken, or OpenConnect instead of it.
        const bool instead = view == "connected-instead";
        QJsonObject way{{"automatic", true}, {"type", instead ? "openconnect" : "ikev2"}};
        if (instead) way.insert("instead", "silent");
        arm(true, 2);
        vpn = {{"state", "connected"}, {"phaseElapsedMs", "4354000"}, {"ip", "10.20.4.17"}, {"dns", "10.20.0.2"}, {"way", way},
            {"cstp", instead ? "TLS 1.3 · AES-256-GCM" : "ESP:AES_GCM_16_256/NO_EXT_SEQ"}, {"dtls", instead ? "DTLS 1.2 · AES-256-GCM" : ""},
            {"server", QJsonObject{{"mtu", 1400}, {"routes", instead ? 0 : 3}}}};
        if (view == "reconnecting") vpn.insert("lost", true);
    } else if (view == "disconnecting") {
        arm(true, 2);
        vpn = {{"state", "disconnecting"}, {"phase", "cancelling"}, {"phaseElapsedMs", "1000"}};
    } else if (view == "connecting" || view == "panel-connecting" || view == "blocked-connecting") {
        arm(false, 3);
        static const char* phases[] = {"preparing", "login", "credentials", "tunnel"};
        vpn = {{"state", "connecting"}, {"phase", phases[qBound(1, step, 4) - 1]}, {"phaseElapsedMs", "4000"}};
        if (qBound(1, step, 4) == 2) { vpn.insert("attempt", 2); vpn.insert("attempts", 3); }
    } else if (view == "blocked" || view == "panel-blocked") {
        arm(false, 2);
    } else if (view == "blocked-no-gateway") {
        arm(false, 0);
        firewall.insert("gatewayHost", ""); firewall.insert("notice", "no-gateway");
    } else if (view == "blocked-unresolved" || view == "blocked-details") {
        arm(false, 0);
        firewall.insert("notice", "gateway-unresolved");
        firewall.insert("noticeDetail", "3 DNS servers asked, none answered");
    } else if (view == "error-killswitch") {
        firewall.insert("error", "Kill switch was not enabled: the VPN gateway name could not be resolved. "
            "3 DNS servers asked, none answered");
        firewall.insert("errorCode", "gateway-unresolved-not-enabled"); firewall.insert("errorAction", "enable");
    } else if (view.startsWith("office-") && view != "office-waiting") {
        arm(false, 2); // the rules are loaded in the office as well
    }
    QJsonObject status{{"schema", 1}, {"service", QJsonObject{{"version", PROJECT_VERSION}, {"pid", "412"}, {"uptimeMs", "86400000"}}},
        {"firewall", firewall}, {"vpn", vpn},
        {"local", QJsonObject{{"available", true}, {"why", ""}, {"here", true}, {"canAdd", false}, {"networks", 1},
            {"network", "c01d77e4"}, {"link", "Wi-Fi"}}}};
    if (view.startsWith("office-")) {
        const auto today = [](int hour, int minute) {
            return double(QDateTime(QDate::currentDate(), QTime(hour, minute)).toSecsSinceEpoch());
        };
        QJsonObject office{{"available", true}, {"mode", "outside"}, {"method", "exception"}, {"place", "outside"}, {"why", "silent"},
            {"lastOffice", today(9, 12)}, {"policyVersion", 3}};
        if (view == "office-inside" || view == "office-settings" || view == "office-tray-inside" || view == "office-panel-intro"
            || view == "office-confirm")
            office.insert("place", "office");
        else if (view == "office-other-connection" || view == "office-panel-connection") {
            office.insert("why", "other-connection"); office.insert("link", "iPhone USB");
        } else if (view == "office-second-connection") {
            office.insert("why", "second-connection"); office.insert("link", "iPhone USB"); office.insert("method", "watch");
        } else if (view == "office-opened" || view == "office-tray-opened" || view == "office-panel-ending") {
            office.insert("place", "opened"); office.insert("until", today(15, 40)); office.insert("openReason", "vpn");
        } else if (view == "office-portal" || view == "office-panel-portal") {
            office.insert("portal", "login");
        } else if (view.contains("portal")) {
            office.insert("place", "opened"); office.insert("until", today(15, 40)); office.insert("openReason", "portal");
            office.insert("portal", view == "office-portal-page" ? "login" : "done");
        } else if (view == "office-offline") office.insert("place", "offline");
        else if (view == "office-checking") { office.insert("place", "checking"); office.insert("checkingMs", 4000); }
        else if (view == "office-waiting") { office.insert("waiting", true); office.insert("lastOffice", 0); }
        else if (view == "office-locked") { office.insert("locked", true); office.insert("place", "office"); }
        status.insert("office", office);
    }
    return status;
}

QWidget* MainWindow::previewView(const QString& name, int step, const QString& errorText, const QString& errorDetail)
{
    if (!qApp->property("previewMode").toBool()) return this;
    // Every view is drawn as on a computer that can keep a password, with a
    // sample store of its own (see PreviewSecretStore) - whatever the view
    // shows, and whatever store was in use before.
    auto store = std::make_shared<PreviewSecretStore>();
    SecretStore::setBackendForTests(store);
    if (name == "password" || name == "password-forgotten") {
        const bool forgotten = name == "password-forgotten";
        auto dialog = new SecretPrompt(authTitle(QStringLiteral("Пароль VPN")), QStringLiteral("Password:"), !forgotten,
            forgotten ? SavedPassword::rejectedNote() : QString(), this);
        dialog->show();
        return dialog;
    }
    if (name == "server-password") {
        // A server with a remembered user name and password.
        const QString server = ui->serverList->currentText();
        OcSettings settings;
        settings.setValue(QStringLiteral("server:") + server + QStringLiteral("/username"), QStringLiteral("a.ivanov"));
        StoredServer::set_password_remembered(server, true);
        store->present = true;
    }
    if (name == "server" || name == "server-password") {
        auto dialog = new ServerSettingsDialog(ui->serverList->currentText(), this);
        if (auto tabs = dialog->findChild<QTabWidget*>("serverSettingsTabs")) {
            bool ok = false;
            const int page = qEnvironmentVariableIntValue("OCGUI_PREVIEW_PAGE", &ok);
            if (ok) tabs->setCurrentIndex(page);
        }
        dialog->show();
        return dialog;
    }
    if (name == "diagnostics") {
        m_serviceStatus = previewStatus("blocked-unresolved", step);
        showDiagnostics();
        return m_diagnostics;
    }
    if (name == "report") {
        makeReport(this);
        return findChild<QDialog*>("reportDialog");
    }
    // The question before ON is asked only when no server is chosen.
    if (name == "empty" || name == "confirm" || name == "panel-confirm") ui->serverList->clear();
    if (name == "starting") {
        // The application has started and the service has not answered yet.
        m_previewStarting = true;
        setSubtitle(unknownSubtitle());
        setKillSwitchStatus(Lang::t("Contacting the system service…", "Подключение к системной службе…"), false);
        updateStatusHeader();
        fitWindowHeight();
        return this;
    }
    m_serviceResponding = true;
    m_serviceLatency = 3;
    applyServiceStatus(previewStatus(name, step));
    if (m_shownStatus == STATUS_CONNECTED)
        statsChanged(QStringLiteral("22 MB"), QStringLiteral("184 MB"), dtls_cipher);
    if (name == "details" || name == "blocked-details" || name.startsWith("connected-")) ui->detailsToggle->setChecked(true);
    if (name == "error-ikev2")
        showVpnError(vpnEventText(QStringLiteral("ikev2-gateway-not-trusted"), {}, QStringLiteral("authority: CN=vpn.example.com / CN=Example internal CA")));
    if (name == "type-menu") {
        auto menu = new QMenu(this);
        fillTypeMenu(menu, ui->serverList->currentText());
        menu->popup(QPoint());
        return menu;
    }
    // "error-killswitch" with a message: a Connect refused because of the block, both cards.
    if (name == "error" || name == "panel-error" || (name == "error-killswitch" && !errorText.isEmpty())) {
        const QString message = errorText.isEmpty() ? QStringLiteral("None of the 3 VPN gateway addresses answered.") : errorText;
        showVpnError(vpnEventText({}, message, errorDetail));
    }
    if (name == "confirm" || name == "panel-confirm") {
        QString reason;
        killSwitchNeedsConfirmation(&reason);
        askKillSwitchConfirmation(reason);
    }
    if (name == "unreachable" || name == "panel-unreachable") {
        m_serviceLost = m_serviceLostLong = true;
        m_serviceResponding = false;
        updateServiceIndicator();
        setSubtitle(unknownSubtitle());
        setKillSwitchStatus(Lang::t("The state of the block is not known.", "Состояние блокировки неизвестно."), false);
    }
    if (name == "office-confirm") askKillSwitchConfirmation({}, QStringLiteral("never"));
    // The picture shows the controls as they are in use, not greyed out.
    ui->connectionButton->setEnabled(m_shownStatus != STATUS_DISCONNECTING
        && !ui->serverList->currentText().trimmed().isEmpty());
    ui->killSwitchCheckBox->setEnabled(!m_serviceLost);
    ui->killSwitchOffButton->setEnabled(true);
    updateStatusHeader();
    fitWindowHeight();
    if ((name.startsWith("panel") || name.startsWith("office-tray")) && m_trayPanel) {
        syncTrayPanel();
        m_trayPanel->fitHeight();
        return m_trayPanel;
    }
    if (name.startsWith("office-"))
        if (auto own = officePreview(name)) return own;
    return this;
}

// The windows of the block outside the office, with something in them.
QWidget* MainWindow::officePreview(const QString& name)
{
    if (name == "office-open-dialog") {
        openWithoutVpn();
        return m_openDialog;
    }
    if (name.startsWith("office-panel")) {
        using Kind = OutsidePanel::Kind;
        auto panel = outsidePanel();
        panel->setContent(name == "office-panel-ending" ? Kind::Ending : name == "office-panel-intro" ? Kind::Intro
                : name == "office-panel-portal" ? Kind::Login : name == "office-panel-portal-done" ? Kind::Done : Kind::Closed,
            name == "office-panel-connection" ? OfficeView::subtitle(m_office)
                : name == "office-panel-portal-done" ? OfficeView::line(m_office, false) : QString());
        if (qApp->property("previewScreenshot").toBool()) panel->setAttribute(Qt::WA_DontShowOnScreen);
        panel->appear();
        return panel;
    }
    if (name == "office-network") return new OfficeNetworkDialog(false, this);
    if (name == "office-journal") {
        const qint64 noon = QDateTime(QDate::currentDate(), QTime(12, 0)).toSecsSinceEpoch();
        const auto at = [noon](int minutes, QJsonObject entry) { entry.insert("t", double(noon + minutes * 60)); return entry; };
        auto journal = new OfficeJournal(qApp->applicationName(), this);
        journal->setEntries({at(-1262, {{"event", "policy"}, {"version", 3}}),
            at(-1261, {{"event", "mode"}, {"mode", "outside"}, {"method", "exception"}, {"by", "administrator"}}),
            at(-1260, {{"event", "proof"}, {"server", "10.20.0.10:8443"}, {"ms", 14}, {"link", "Ethernet"}, {"network", "5f2c19ab"}}),
            at(-1260, {{"event", "place"}, {"place", "office"}, {"link", "Ethernet"}, {"network", "5f2c19ab"}}),
            at(-1010, {{"event", "place"}, {"place", "offline"}}),
            at(-940, {{"event", "place"}, {"place", "outside"}, {"why", "silent"}, {"link", "Wi-Fi"}, {"network", "c01d77e4"}}),
            at(-939, {{"event", "opened"}, {"minutes", 15}, {"reason", "portal"}}),
            at(-936, {{"event", "vpn"}, {"seconds", 214}}),
            at(-936, {{"event", "closed"}, {"by", "vpn"}}),
            at(-170, {{"event", "place"}, {"place", "office"}, {"link", "Ethernet"}, {"network", "5f2c19ab"}}),
            at(-35, {{"event", "place"}, {"place", "outside"}, {"why", "other-connection"}, {"link", "iPhone USB"}, {"network", "77aa0312"}}),
            at(-31, {{"event", "place"}, {"place", "office"}, {"link", "Ethernet"}, {"network", "5f2c19ab"}})});
        journal->show();
        return journal;
    }
    return nullptr;
}

bool MainWindow::startsHidden(bool atSignIn, bool iconOnly) const
{
    return m_trayIcon && !qApp->property("previewMode").toBool()
        && (iconOnly || (atSignIn && ui->actionStartMinimized->isChecked()));
}

// State and visibility are two separate things. A window that the system puts
// on screen while the widget still counts as hidden is never painted, so every
// path that brings the window back goes through this one function, which sets
// both.
void MainWindow::showMainWindow()
{
    if (m_trayPanel) m_trayPanel->hide();
    // The window says the same; only that an opening ends soon it does not say.
    if (m_outsidePanel && m_outsidePanel->kind() != OutsidePanel::Kind::Ending) m_outsidePanel->hide();
    setWindowState(windowState() & ~Qt::WindowMinimized);
    show();
    raise();
    activateWindow();
}

void MainWindow::hideToTray()
{
    hide();
}

void MainWindow::applicationActivated()
{
#ifdef Q_OS_MACOS
    // Launching the application activates it too; that must not undo "start hidden".
    if (QDateTime::currentMSecsSinceEpoch() - m_startedAt < 1500) return;
    if (QGuiApplication::applicationState() != Qt::ApplicationActive) return;
    // So does a click on the small panel, and by now it may be closed with it.
    if (QDateTime::currentMSecsSinceEpoch() - m_outsideClosedAt < 1000) return;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        // Otherwise that panel is no window to come back to.
        if (widget == m_outsidePanel && !widget->geometry().contains(QCursor::pos())) continue;
        if (widget->isVisible() && widget->windowType() != Qt::ToolTip) return;
    }
    showMainWindow();
#endif
}

MainWindow::Hero MainWindow::hero() const
{
    // Without the service nothing is known: neither "off" nor "blocked" may be
    // claimed. That is so after the service is lost, and also from the start
    // of the application until its first answer.
    if (m_serviceLost || awaitingFirstStatus()) return Hero::Unknown;
    switch (m_shownStatus) {
    case STATUS_CONNECTED: return Hero::Connected;
    case STATUS_CONNECTING: return Hero::Connecting;
    case STATUS_DISCONNECTING: return Hero::Disconnecting;
    default: break;
    }
    if (blockedNow()) return Hero::Blocked;
    switch (m_officeShown.place) {
    case OfficeView::Place::Office: return Hero::Office;
    case OfficeView::Place::Opened: return Hero::Opened;
    case OfficeView::Place::Offline: return Hero::Offline;
    case OfficeView::Place::Checking: return Hero::Checking;
    case OfficeView::Place::Outside: case OfficeView::Place::None: break;
    }
    return Hero::Off;
}

bool MainWindow::awaitingFirstStatus() const
{
    return m_previewStarting || (m_networkClient && m_serviceStatus.isEmpty());
}

// The block is in force (whether or not a tunnel goes through it). With the
// mode "outside the office" its rules are loaded in the office too and let
// everything through there: only another network is closed by them.
bool MainWindow::blockArmed() const
{
    if (m_killSwitch) return m_killSwitch->isArmed();
    return m_confirmedArmed && (!m_officeShown.inForce() || m_officeShown.place == OfficeView::Place::Outside);
}

QString MainWindow::unknownSubtitle() const
{
    return m_serviceLost
        ? Lang::t("The state of the VPN and of the block is not known.", "Состояние VPN и блокировки неизвестно.")
        : Lang::t("The state of the VPN and of the block is not known yet.", "Состояние VPN и блокировки пока неизвестно.");
}

// What the line under the title says while nothing is connected or being connected.
QString MainWindow::restingSubtitle() const
{
    using Lang::t;
    const bool blocked = blockedNow();
    if (m_recovering && m_reconnectTimer && m_reconnectTimer->isActive() && !m_officeShown.undecided())
        // The announcement of the retry stays until the retry happens.
        return t("Connection lost. Reconnecting in %1 s…", "Соединение прервано. Повтор через %1 с…")
            .arg(qMax(1, (m_reconnectTimer->remainingTime() + 999) / 1000));
    if (m_officeShown.inForce() && (blocked || m_officeShown.place != OfficeView::Place::Outside))
        return OfficeView::subtitle(m_officeShown);
    if (blocked && m_firewallNotice == QLatin1String("no-gateway"))
        return ui->serverList->currentText().trimmed().isEmpty()
            ? t("No VPN server is chosen yet — the whole network is closed.",
                "Сервер VPN ещё не выбран — закрыта вся сеть.")
            : t("The way to the VPN is not open yet — the whole network is closed.",
                "Путь к VPN ещё не открыт — закрыта вся сеть.");
    if (blocked && m_firewallNotice == QLatin1String("gateway-unresolved"))
        return t("VPN server address unknown — the VPN cannot be reached.",
            "Адрес VPN-сервера неизвестен — VPN пока недоступен.");
    if (blocked)
        return t("The block is on. The network opens once the VPN is connected.",
            "Включена блокировка. Сеть откроется после подключения к VPN.");
    // An attempt that has just failed is named here; the card below says why.
    if (!ui->vpnErrorLabel->text().isEmpty())
        return t("The connection ended with an error.", "Подключение завершилось ошибкой.");
    return ui->serverList->count() > 0 || !ui->serverList->currentText().trimmed().isEmpty()
        ? t("Choose a server and press the button.", "Выберите сервер и нажмите кнопку.")
        : t("Add a server or type its address to connect.", "Добавьте сервер или введите его адрес, чтобы подключиться.");
}

// In the panel a long server name gives way: the address and the clock after
// it are what changes.
QString MainWindow::panelSubtitle() const
{
    QString text = ui->vpnPhaseLabel->text();
    const QString name = ui->serverList->currentText();
    if (!m_trayPanel || name.isEmpty() || !text.startsWith(name)) return text;
    // Whatever the rest of the line leaves of the room next to the small button.
    const QFontMetrics metrics = m_trayPanel->subtitle->fontMetrics();
    const int room = m_trayPanel->width() - 2 * 14 - m_trayPanel->action->sizeHint().width() - 10 - 4;
    const QString rest = text.mid(name.size());
    const QString shorter = metrics.elidedText(name, Qt::ElideMiddle, qMax(60, room - metrics.horizontalAdvance(rest)));
    return shorter == name ? text : shorter + rest;
}

QString MainWindow::recoveryCommand()
{
#ifdef Q_OS_WIN
    return QStringLiteral("\"%ProgramFiles%\\OpenConnect-GUI-KillSwitch\\openconnect-gui.exe\" --recover-killswitch");
#else
    return QStringLiteral("sudo /bin/sh \"/Library/Application Support/OpenConnect-GUI-KillSwitch/recover-killswitch.sh\"");
#endif
}

// The line under the kill switch: an ordinary remark, or an error in the same
// card an error of the VPN is shown in.
void MainWindow::setKillSwitchStatus(const QString& text, bool problem)
{
    setRole(ui->killSwitchStatusLabel, problem ? "error" : "muted");
    auto frame = ui->killSwitchStatusFrame;
    if (frame->property("problem").toBool() != problem) {
        frame->setProperty("problem", problem);
        frame->style()->unpolish(frame);
        frame->style()->polish(frame);
        frame->layout()->setContentsMargins(problem ? QMargins(12, 8, 12, 8) : QMargins());
        ui->killSwitchLayout->setSpacing(problem || !ui->officeChoice->isHidden() ? 6 : 2);
        fitWindowHeight();
    }
    if (text != ui->killSwitchStatusLabel->text()) {
        ui->killSwitchStatusLabel->setText(text);
        fitWindowHeight();
    }
    ui->killSwitchStatusLabel->setToolTip(problem ? QString() : text);
    placeReportLink();
}

// Next to what has gone wrong, everything for support is one press away. One
// link is enough, however many things are wrong.
void MainWindow::placeReportLink()
{
    if (!m_reportLink) return;
    QFrame* where = !ui->errorCard->isHidden() ? ui->errorCard
        : ui->killSwitchStatusFrame->property("problem").toBool() ? ui->killSwitchStatusFrame
        : !ui->noticeCard->isHidden() && !ui->noticeCommandLabel->text().isEmpty() ? ui->noticeCard : nullptr;
    if (where ? where == m_reportLink->parentWidget() && !m_reportLink->isHidden() : m_reportLink->isHidden()) return;
    if (where) static_cast<QBoxLayout*>(where->layout())->addWidget(m_reportLink, 0, Qt::AlignLeft);
    m_reportLink->setVisible(where);
    fitWindowHeight();
}

// One file with everything support may ask for.
void MainWindow::makeReport(QWidget* parent)
{
    ReportMaker::Window known;
    known.program = QStringLiteral("%1 %2").arg(QStringLiteral(APP_NAME), QStringLiteral(PROJECT_VERSION));
    known.uptime = m_reportMemory.seconds();
    known.failures = m_reportMemory.failures();
    known.vpnUsers = m_reportMemory.vpnUsers() + StoredServer::usernames();
    known.server = QStringLiteral("%1 %2").arg(selectedGateway(), StoredServer::protocol_of(ui->serverList->currentText().trimmed())).trimmed();
    known.errorText = &MainWindow::serviceErrorText;
    auto dialog = new ReportDialog(m_networkClient, known, parent);
    dialog->setModal(true);
    dialog->show();
}

// What belongs to the connection that is up. The fast channel comes and goes: of
// a connection that is still the same one the counters of the traffic tell it.
void MainWindow::showAssigned()
{
    if (cstp_cipher.isEmpty() || ui->cipherCSTPLabel->text() != cstp_cipher) ui->cipherDTLSLabel->setText(dtls_cipher);
    bool changed = false;
    for (const auto& [label, text] : {std::pair{ui->ipV4Label, ip}, {ui->ipV6Label, ip6}, {ui->dnsLabel, dns}, {ui->cipherCSTPLabel, cstp_cipher}})
        if (label->text() != text) { label->setText(text); changed = true; }
    if (changed) { updateDetails(); fitWindowHeight(); }
}

void MainWindow::clearAssigned()
{
    for (auto label : {ui->ipV4Label, ui->ipV6Label, ui->dnsLabel, ui->uploadLabel, ui->downloadLabel, ui->cipherCSTPLabel, ui->cipherDTLSLabel})
        label->clear();
}

// The rows of the details that have something to say; with no connection, one
// line saying so instead of eight empty captions.
void MainWindow::updateDetails()
{
    const QColor mark = Appearance::secondaryText(m_darkStyle);
    ui->detailsToggle->setIcon(Appearance::chevronIcon(mark, ui->detailsToggle->isChecked()));
    const std::pair<QLabel*, QLabel*> rows[] = {{ui->connectionTypeLabelText, ui->connectionTypeLabel}, {ui->ipV4LabelText, ui->ipV4Label}, {ui->ipV6LabelText, ui->ipV6Label},
        {ui->dnsLabelText, ui->dnsLabel}, {ui->cipherCSTPLabelText, ui->cipherCSTPLabel},
        {ui->cipherDTLSLabelText, ui->cipherDTLSLabel}, {ui->downloadLabelText, ui->downloadLabel},
        {ui->uploadLaberText, ui->uploadLabel}, {ui->assignedLabelText, ui->assignedLabel}};
    bool any = false, changed = false;
    for (const auto& [caption, value] : rows) {
        const bool shown = !value->text().isEmpty();
        any |= shown;
        if (caption->isHidden() == shown) { caption->setVisible(shown); value->setVisible(shown); changed = true; }
    }
    if (ui->detailsEmptyLabel->isHidden() == !any) { ui->detailsEmptyLabel->setVisible(!any); changed = true; }
    if (changed && ui->detailsToggle->isChecked()) fitWindowHeight();
}

// Under the title. At rest it is a button: the type kept for the chosen server,
// with a menu to change it. During a session it says what the service has
// really taken and cannot be pressed, like the choice of server.
void MainWindow::updateConnectionType()
{
    using Lang::t;
    const Hero state = hero();
    const bool session = state == Hero::Connecting || state == Hero::Connected || state == Hero::Disconnecting;
    QString text, help;
    if (session) {
        text = ConnectionWay::line(m_way);
        help = ConnectionWay::details(m_way);
    } else if (state != Hero::Unknown) {
        // In every state at rest: also in the office and without a network
        // the next connection can be chosen. Nothing to choose yet for an address that is only being typed.
        const auto protocol = StoredServer::protocol_of(ui->serverList->currentText());
        if (!protocol.isEmpty()) {
            text = t("Connection type: %1", "Тип подключения: %1").arg(ConnectionWay::nameInside(protocol));
            help = ConnectionWay::help(protocol);
        }
    }
    auto button = ui->connectionTypeButton;
    button->setText(text);
    button->setToolTip(help);
    button->setAccessibleName(text);
    button->setAccessibleDescription(help);
    button->setEnabled(!session);
    button->setIcon(session ? QIcon() : Appearance::chevronIcon(Appearance::secondaryText(m_darkStyle), true));
    // The mark next to the words: a button as wide as it asks to be leaves a gap there.
    button->setFixedWidth(button->fontMetrics().horizontalAdvance(text) + (session ? 8 : 12 + button->iconSize().width()));
    if (button->isHidden() != text.isEmpty()) {
        button->setVisible(!text.isEmpty());
        fitWindowHeight();
    }
}

// The types to choose from for one server; the one it has is marked.
void MainWindow::fillTypeMenu(QMenu* menu, const QString& server)
{
    menu->setToolTipsVisible(true);
    const auto current = StoredServer::protocol_of(server);
    auto types = ConnectionWay::choices();
    if (!current.isEmpty() && !types.contains(current)) types << current; // chosen in the settings of the server
    auto group = new QActionGroup(menu);
    for (const auto& type : std::as_const(types)) {
        auto action = menu->addAction(ConnectionWay::name(type));
        action->setObjectName(QStringLiteral("connectionType_") + type);
        action->setToolTip(ConnectionWay::help(type));
        action->setCheckable(true);
        action->setChecked(type == current);
        group->addAction(action);
        connect(action, &QAction::triggered, this, [this, server, type] {
            StoredServer::change_protocol(server, type);
            updateConnectionType();
        });
    }
}

bool MainWindow::blockedNow() const
{
    if (m_killSwitch) return m_killSwitch->isArmed() && !m_killSwitch->hasTunnel();
    return blockArmed() && !m_serviceStatus.value("firewall").toObject().value("tunnel").toBool();
}

// Which of the four steps the reported phase belongs to; -1 when the phase is
// not reported at all (then the steps are not shown).
int MainWindow::connectingStep() const
{
    if (m_phase.isEmpty()) return -1;
    if (m_phase == QLatin1String("preparing")) return 0;                                  // finding the gateway
    if (m_phase == QLatin1String("login")) return 1;                                      // TLS to the gateway
    if (m_phase == QLatin1String("credentials") || m_phase == QLatin1String("authenticating")) return 2;
    if (m_phase == QLatin1String("tunnel") || m_phase == QLatin1String("connected")) return 3;
    // "cancelling" and anything a newer service may add: stay where we were.
    return qMax(0, ui->stepIndicator->current());
}

QString MainWindow::sessionClock() const
{
    if (!m_connectedAt) return {};
    const qint64 seconds = qMax<qint64>(0, (QDateTime::currentMSecsSinceEpoch() - m_connectedAt) / 1000);
    const QString tail = QStringLiteral("%1:%2").arg(seconds / 60 % 60, 2, 10, QLatin1Char('0'))
        .arg(seconds % 60, 2, 10, QLatin1Char('0'));
    return seconds >= 3600 ? QString::number(seconds / 3600) + QLatin1Char(':') + tail : tail;
}

// The line under the title. While connected the session clock is appended to it.
void MainWindow::setSubtitle(const QString& text)
{
    m_subtitle = text;
    QString shown = text;
    if (m_shownStatus == STATUS_CONNECTED && !m_serviceLost)
        if (const QString clock = sessionClock(); !clock.isEmpty())
            shown += (shown.isEmpty() ? QString() : QStringLiteral(" · ")) + clock;
    if (shown == ui->vpnPhaseLabel->text()) return;
    ui->vpnPhaseLabel->setText(shown);
    if (m_trayPanel && m_trayPanel->isVisible()) m_trayPanel->subtitle->setText(panelSubtitle());
}

// The button's text says what pressing it does; the round button shows a glyph,
// so the same words are its tooltip and its name for a screen reader.
void MainWindow::setActionText(const QString& text)
{
    ui->connectionButton->setText(text);
    ui->connectionButton->setToolTip(text);
    ui->connectionButton->setAccessibleName(text);
}

void MainWindow::showVpnError(const QString& text)
{
    const bool changed = text != ui->vpnErrorLabel->text();
    ui->vpnErrorLabel->setText(text);
    ui->vpnErrorLabel->setVisible(!text.isEmpty());
    ui->errorCard->setVisible(!text.isEmpty());
    if (changed) m_reportMemory.failure(text);
    placeReportLink();
    if (!text.isEmpty() && changed) {
        ui->connectionButton->flashError(); // one short flash; the message itself stays
        if (m_trayPanel && m_trayPanel->isVisible()) m_trayPanel->action->flashError();
    }
    // The line under the title says that the attempt failed, and stops saying
    // so when the message is gone.
    if (changed && m_shownStatus == STATUS_DISCONNECTED && !m_serviceLost && !awaitingFirstStatus()
        && (m_networkClient || qApp->property("previewMode").toBool()))
        setSubtitle(restingSubtitle());
    fitWindowHeight();
    syncTrayPanel();
}

// The explanation under the route: what to do about it, in short lines. What
// is wrong is already said by the line under the title.
void MainWindow::updateNotice()
{
    using Lang::t;
    QString text, command;
    const Hero state = hero();
    const bool byNetwork = m_officeShown.inForce();
    if (state == Hero::Unknown && m_serviceLostLong && m_keptOut) {
        // Nothing is broken here, and installing it again would change nothing.
        text = t("The program is controlled from another account of this computer, so this window does not know whether the "
                 "VPN is connected or whether the block is on.\n"
                 "An administrator can give the control to every account.",
                 "Программой управляют из другой учётной записи этого компьютера, поэтому здесь не видно, подключён ли VPN и "
                 "включена ли блокировка.\n"
                 "Администратор может вернуть управление всем учётным записям.");
    } else if (state == Hero::Unknown && m_serviceLostLong) {
        text = t("The application gets no answer from its system service, so it does not know whether the VPN is "
                 "connected or whether the block is on. A block that was turned on earlier may still be in force.\n"
                 "The connection to the service normally returns by itself within seconds; if it does not, install the "
                 "application again.\n",
                 "Приложение не получает ответа от своей системной службы и поэтому не знает, подключён ли VPN и "
                 "включена ли блокировка. Блокировка, включённая раньше, может действовать и сейчас.\n"
                 "Обычно связь со службой возвращается сама за несколько секунд; если этого не происходит, "
                 "установите приложение заново.\n");
#ifdef Q_OS_WIN
        text += t("To remove the block without the application, run in an administrator command prompt:",
            "Снять блокировку без приложения — в командной строке от имени администратора:");
#else
        text += t("To remove the block without the application, run in Terminal:",
            "Снять блокировку без приложения — командой в Терминале:");
#endif
        command = recoveryCommand();
    } else if (state == Hero::Blocked && m_firewallNotice == QLatin1String("no-gateway")) {
        // The service means "no gateway is let through", which is not the same
        // as "no server is chosen in the list".
        const QString wayOut = byNetwork
            ? t("• or open the internet without VPN for a while.", "• или откройте интернет на время без VPN.")
            : t("• or turn the block off if you need the internet without VPN.",
                "• или снимите блокировку, если интернет нужен без VPN.");
        const QString first = !ui->serverList->currentText().trimmed().isEmpty()
            ? t("• press the round button to connect — the application will open the way to the chosen server;",
                "• нажмите круглую кнопку подключения — приложение откроет путь к выбранному серверу;")
            : ui->serverList->count() > 0
            ? t("• choose a server in the list and connect to it — the application will open the way to that server only;",
                "• выберите сервер в списке и подключитесь к нему — приложение откроет путь только к нему;")
            : t("• add a server and connect to it — the application will open the way to that server only;",
                "• добавьте сервер и подключитесь к нему — приложение откроет путь только к нему;");
        text = t("What to do:", "Что сделать:") + QLatin1Char('\n') + first + QLatin1Char('\n') + wayOut;
    } else if (state == Hero::Blocked && m_firewallNotice == QLatin1String("gateway-unresolved")) {
        const QString server = m_gatewayHost.isEmpty() ? ui->serverList->currentText() : m_gatewayHost;
        text = t("The address of the server %1 could not be found by its name.\n"
                 "• check the network and DNS, then connect again;\n",
                 "Не удалось узнать адрес сервера %1 по имени.\n"
                 "• проверьте сеть и DNS и подключитесь ещё раз;\n").arg(server)
            + (byNetwork ? t("• or open the internet without VPN for a while.", "• или откройте интернет на время без VPN.")
                         : t("• or turn the block off.", "• или снимите блокировку."));
    }
    if (text == ui->noticeLabel->text() && command == ui->noticeCommandLabel->text()
        && ui->noticeCard->isHidden() == text.isEmpty()) return;
    ui->noticeLabel->setText(text);
    ui->noticeCommandLabel->setText(command);
    ui->noticeCommandLabel->setVisible(!command.isEmpty());
    ui->noticeCopyButton->setVisible(!command.isEmpty());
    ui->noticeCard->setVisible(!text.isEmpty());
    placeReportLink();
    fitWindowHeight();
}

// Everything that depends on the state: the button and its ring, the title,
// the steps, the route, the way out of a block, the sidebar and the panel.
void MainWindow::updateStatusHeader()
{
    using Lang::t;
    const Hero state = hero();
    QString title, vpnCaption = QStringLiteral("VPN");
    PowerButton::State ring = PowerButton::State::Off;
    RouteStrip::Mode route = RouteStrip::Mode::Direct;
    switch (state) {
    case Hero::Connected:
        ring = PowerButton::State::Connected; route = RouteStrip::Mode::Protected;
        title = t("Connected", "Подключено");
        if (m_noData && !m_linkLost) {
            // Only IKEv2 is wanted, and the network drops what it carries.
            route = RouteStrip::Mode::Connecting;
            title = t("No data gets through", "Данные не проходят");
        }
        if (m_linkLost) {
            // The tunnel is up and nothing goes around it; the server is being called again.
            ring = PowerButton::State::Connecting; route = RouteStrip::Mode::Connecting;
            title = t("Reconnecting…", "Переподключение…");
        }
        break;
    case Hero::Connecting:
        ring = PowerButton::State::Connecting; route = RouteStrip::Mode::Connecting;
        title = t("Connecting…", "Подключение…");
        break;
    case Hero::Disconnecting:
        ring = PowerButton::State::Disconnecting;
        // The tunnel is still counted as up while it is being taken down; what
        // decides the picture is whether the block will close the network.
        route = blockArmed() ? RouteStrip::Mode::Blocked : RouteStrip::Mode::Direct;
        title = t("Disconnecting…", "Отключение…");
        break;
    case Hero::Blocked:
        ring = PowerButton::State::Blocked; route = RouteStrip::Mode::Blocked;
        title = t("Network is blocked", "Сеть заблокирована");
        break;
    case Hero::Unknown:
        ring = PowerButton::State::Unknown; route = RouteStrip::Mode::Unknown;
        title = m_serviceLost ? t("No contact with the service", "Нет связи со службой")
                              : t("Contacting the service…", "Связь со службой…");
        break;
    case Hero::Off:
        title = t("Not connected", "Не подключено");
        break;
    case Hero::Office:
    case Hero::Opened:
        title = OfficeView::title(m_officeShown.place);
        break;
    case Hero::Checking:
        ring = PowerButton::State::Unknown;
        Q_FALLTHROUGH();
    case Hero::Offline:
        route = RouteStrip::Mode::Unknown;
        title = OfficeView::title(m_officeShown.place);
        break;
    }
    if (state == Hero::Office) vpnCaption = t("No VPN needed", "VPN не нужен");
    else if (state == Hero::Offline) vpnCaption = title;
    else if (state == Hero::Checking) vpnCaption = t("Checking the network", "Идёт проверка сети");
    else if (state == Hero::Disconnecting) vpnCaption = t("VPN is disconnecting", "VPN отключается");
    else if (route == RouteStrip::Mode::Direct) vpnCaption = t("VPN is off — unprotected", "VPN выключен — без защиты");
    else if (route == RouteStrip::Mode::Blocked) vpnCaption = t("VPN is not connected", "VPN не подключён");
    else if (route == RouteStrip::Mode::Unknown) vpnCaption = t("State unknown", "Состояние неизвестно");
    ui->connectionButton->setState(ring);
    ui->statusTitleLabel->setText(title);
    updateConnectionType();

    // The steps are shown only when the service reports them.
    const int step = state == Hero::Connecting ? connectingStep() : -1;
    if (step >= 0) ui->stepIndicator->setCurrent(step);
    if (ui->stepIndicator->isHidden() != (step < 0)) {
        ui->stepIndicator->setVisible(step >= 0);
        fitWindowHeight();
    }

#ifdef Q_OS_WIN
    const QString local = t("This PC", "Этот компьютер");
#else
    const QString local = t("This Mac", "Этот Mac");
#endif
    auto strip = ui->routeStrip;
    strip->setMode(route);
    strip->setLabels(local, vpnCaption, t("Internet", "Интернет"));
    if (route == RouteStrip::Mode::Connecting) strip->setProgress(step < 0 ? 0.5 : (step + 1) / 4.0);
    {
        using Zone = RouteStrip::Zone;
        const QString direct = state == Hero::Office
            ? t("This is the office network: traffic goes straight to the internet, no VPN needed.",
                "Это офисная сеть: трафик идёт в интернет напрямую, VPN не нужен.")
            : t("Traffic goes straight to the internet; nothing protects it.",
                "Трафик идёт в интернет напрямую, его ничто не защищает.");
        const QString closed = t("The block has closed the network: nothing leaves this computer except the way to the VPN server.",
            "Блокировка закрыла сеть: с этого компьютера не уходит ничего, кроме пути к VPN-серверу.");
        const QString through = t("All traffic of this computer goes into the encrypted VPN tunnel.",
            "Весь трафик этого компьютера уходит в зашифрованный VPN-туннель.");
        const QString working = t("The connection to the VPN server is being made, step by step.",
            "Идёт подключение к VPN-серверу, шаг за шагом.");
        const QString unknown = state == Hero::Offline || state == Hero::Checking
            ? OfficeView::subtitle(m_officeShown)
            : t("The service does not answer, so the route is not known.",
                "Служба не отвечает, поэтому маршрут неизвестен.");
        QString first, vpn, second, internet;
        switch (route) {
        case RouteStrip::Mode::Direct:
            first = second = direct;
            vpn = t("The VPN is not in use.", "VPN сейчас не используется.");
            internet = t("The internet is reached directly, without VPN.", "Интернет доступен напрямую, без VPN.");
            break;
        case RouteStrip::Mode::Protected:
            first = through;
            vpn = t("The VPN server: traffic comes out to the internet from here.",
                "VPN-сервер: отсюда трафик выходит в интернет.");
            second = t("From the VPN server the traffic goes on to the internet.",
                "От VPN-сервера трафик идёт дальше в интернет.");
            internet = t("The internet sees the address of the VPN server, not yours.",
                "Интернет видит адрес VPN-сервера, а не ваш.");
            break;
        case RouteStrip::Mode::Connecting:
            first = working;
            vpn = t("The VPN server the connection is being made to.", "VPN-сервер, к которому идёт подключение.");
            second = internet = t("The internet will be reached through the VPN once it is connected.",
                "Интернет станет доступен через VPN, когда подключение завершится.");
            break;
        case RouteStrip::Mode::Blocked:
            first = second = closed;
            vpn = t("The VPN is not connected; connect to open the network.",
                "VPN не подключён; подключитесь, чтобы сеть открылась.");
            internet = m_officeShown.inForce()
                ? t("The internet is not reachable until the VPN is connected.", "Интернет недоступен, пока не подключён VPN.")
                : t("The internet is not reachable until the VPN is connected or the block is turned off.",
                    "Интернет недоступен, пока не подключён VPN или не снята блокировка.");
            break;
        case RouteStrip::Mode::Unknown:
            first = vpn = second = internet = unknown;
            break;
        }
        strip->setHelp(Zone::LocalNode, t("This computer.", "Этот компьютер.") + QLatin1Char(' ') + first);
        strip->setHelp(Zone::FirstSegment, first);
        strip->setHelp(Zone::VpnNode, vpn);
        strip->setHelp(Zone::SecondSegment, second);
        strip->setHelp(Zone::InternetNode, internet);
        strip->setAccessibleName(t("Route of the traffic", "Маршрут трафика"));
        strip->setAccessibleDescription(first);
    }

    // The way out is on screen for as long as the block is on and no VPN is
    // connected — also while a connection is being made or taken down, when
    // nothing passes either — and whenever the switch could not do its job.
    // Without the service the button could do nothing.
    const Leave leave = leaveAction();
    const bool wayOut = m_officeShown.inForce() ? leave == Leave::CloseAgain || mayOpenByHand() : blockArmed();
    const bool offButton = state != Hero::Unknown
        && ((wayOut && m_shownStatus != STATUS_CONNECTED) || m_firewallErrorLive);
    ui->killSwitchOffButton->setText(leave == Leave::OpenForAWhile ? t("Open without VPN…", "Открыть без VPN…")
        : leave == Leave::CloseAgain ? t("Close now", "Закрыть сейчас") : t("Turn the block off", "Снять блокировку"));
    ui->killSwitchOffButton->setToolTip(leave == Leave::OpenForAWhile
        ? t("Opens the internet for a while: to sign in to a Wi-Fi network, or when the VPN does not connect.",
            "Открывает интернет на время: чтобы войти в Wi-Fi или если VPN не подключается.")
        : leave == Leave::CloseAgain
        ? t("Closes the internet again without waiting for the time to run out.", "Закрывает интернет, не дожидаясь конца срока.")
        : t("Turns the block off even after a failed attempt to turn it on or restore it. Rules of other programs are not touched.",
            "Выключает блокировку даже после неудачного включения или восстановления. Правила других программ не затрагиваются."));
    setRole(ui->killSwitchOffButton, leave == Leave::CloseAgain ? QStringLiteral("quiet") : QStringLiteral("danger"));
    if (m_openWithoutVpnAction) {
        // Under the icon the same button is a line of the menu, in this mode only.
        m_openWithoutVpnAction->setVisible(offButton && leave != Leave::TurnOff);
        m_openWithoutVpnAction->setText(leave == Leave::CloseAgain ? t("Close the internet now", "Закрыть интернет сейчас")
                                                                  : ui->killSwitchOffButton->text());
    }
    if (ui->killSwitchOffButton->isHidden() == offButton) {
        ui->killSwitchOffButton->setVisible(offButton);
        fitWindowHeight();
    }
    if (m_portalCard->setKind(state == Hero::Unknown ? PortalCard::Kind::None : PortalCard::kindFor(m_officeShown,
            m_shownStatus == STATUS_CONNECTED, m_shownStatus != STATUS_DISCONNECTED))) fitWindowHeight();
    updateNotice();

    // A typed address stands in for the list until the first server is saved.
    const bool quick = ui->serverList->count() == 0 && state != Hero::Unknown && m_shownStatus == STATUS_DISCONNECTED;
    if (ui->quickAddressEdit->isHidden() == quick) {
        ui->quickAddressEdit->setVisible(quick);
        fitWindowHeight();
    }

    auto list = ui->serverListView;
    const int row = m_otherAccount ? -1 : ui->serverList->currentIndex(); // none of these is connected
    list->setActive(row, m_shownStatus == STATUS_CONNECTED ? ServerListView::Dot::Connected
        : m_shownStatus == STATUS_CONNECTING ? ServerListView::Dot::Connecting : ServerListView::Dot::Idle);
    list->setLocked(!ui->serverList->isEnabled());
    const bool onlyThere = m_officeShown.inForce() ? blockArmed() : m_confirmedArmed;
    list->setProtectedHost(onlyThere && m_gatewayPinned != 0 ? m_gatewayHost : QString());
    // What a row shows with a dot and a lock is also said in words, for a screen reader.
    for (int item = 0; item < ui->serverList->count(); ++item) {
        QStringList said;
        if (item == row && m_shownStatus == STATUS_CONNECTED) said << t("connected", "подключён");
        else if (item == row && m_shownStatus == STATUS_CONNECTING) said << t("connecting", "подключается");
        if (list->isProtected(list->model()->index(item, list->modelColumn())))
            said << t("the block lets traffic through to this server only", "блокировка пропускает трафик только к этому серверу");
        const QString description = said.join(QStringLiteral(", "));
        if (ui->serverList->itemData(item, Qt::AccessibleDescriptionRole).toString() != description) {
            // Quietly: the selector would answer a change of its current item
            // by putting the item's name over an address being typed.
            QSignalBlocker quiet(ui->serverList->model());
            ui->serverList->setItemData(item, description, Qt::AccessibleDescriptionRole);
        }
    }

    // Quitting does not open the network; the Quit command says so itself.
    const bool armed = blockArmed();
    ui->actionQuit->setText(armed ? t("&Quit — the block stays on", "&Выйти — блокировка останется")
                                  : t("&Quit", "&Выйти"));
    // The icon next to the clock is all that is on screen most of the time:
    // its tooltip tells a blocked network and a silent service from "not connected".
    if (m_trayIcon && m_shownStatus == STATUS_CONNECTED)
        m_trayIcon->setToolTip(m_otherAccount ? OtherAccount::text(true)
            : (m_linkLost ? t("The connection to %1 is being restored", "Связь с %1 восстанавливается")
                               : m_noData ? t("Connected to %1, but no data gets through", "Подключено к %1, но данные не проходят")
                                           : t("Connected to %1", "Подключено к %1")).arg(ui->serverList->currentText()));
    if (m_trayIcon && m_shownStatus == STATUS_DISCONNECTED)
        m_trayIcon->setToolTip(state == Hero::Blocked ? t("Network is blocked — VPN is not connected", "Сеть заблокирована — VPN не подключён")
            : state == Hero::Office ? t("Office network, the internet is open", "Офисная сеть, интернет открыт")
            : state == Hero::Opened ? t("The internet is open without VPN until %1", "Интернет открыт без VPN до %1")
                                          .arg(OfficeView::moment(m_officeShown.until))
            : state == Hero::Off ? t("Not connected", "Не подключено") : title);
    // ...and the icon itself carries a lock for as long as nothing passes.
    if (m_trayIcon) {
        const int kind = m_shownStatus == STATUS_CONNECTED && !m_linkLost && !m_noData ? 1
            : state != Hero::Unknown && blockArmed() ? 2 : 0;
        if (kind != m_trayIconKind) {
            m_trayIconKind = kind;
            QFileSelector selector;
            // One picture per state. macOS gets template pictures, which the
            // menu bar colours itself; Windows gets them in colour.
            QIcon icon(QPixmap(selector.select(kind == 1 ? QStringLiteral(":/images/network-connected.png")
                : kind == 2 ? QStringLiteral(":/images/network-blocked.png")
                            : QStringLiteral(":/images/network-disconnected.png"))));
#ifdef Q_OS_MACOS
            icon.setIsMask(true);
#endif
            m_trayIcon->setIcon(icon);
        }
    }
    updateMotion();
    syncTrayPanel();
}

// The panel shows what the main window shows; it keeps no state of its own.
void MainWindow::syncTrayPanel()
{
    if (!m_trayPanel) return;
    auto panel = m_trayPanel;
    panel->title->setText(ui->statusTitleLabel->text());
    panel->subtitle->setText(panelSubtitle());
    panel->subtitle->setVisible(!ui->vpnPhaseLabel->text().isEmpty());
    {
        QSignalBlocker blocker(panel->servers);
        panel->servers->setCurrentIndex(ui->serverList->currentIndex());
    }
    // Under a running session the server cannot be changed; its name is in
    // the line under the title, so the selector steps aside.
    panel->servers->setEnabled(ui->serverList->isEnabled());
    panel->servers->setVisible(ui->serverList->count() > 0 && ui->serverList->isEnabled());
    panel->action->setState(ui->connectionButton->state());
    panel->action->setText(ui->connectionButton->text());
    panel->action->setToolTip(ui->connectionButton->text());
    panel->action->setAccessibleName(ui->connectionButton->text());
    panel->action->setEnabled(ui->connectionButton->isEnabled());
    // One card for whatever went wrong: the VPN, the kill switch, or both.
    const bool switchProblem = ui->killSwitchStatusLabel->property("role").toString() == QLatin1String("error");
    QStringList problems;
    if (!ui->vpnErrorLabel->isHidden() && !ui->vpnErrorLabel->text().isEmpty()) problems << ui->vpnErrorLabel->text();
    if (switchProblem && !problems.contains(ui->killSwitchStatusLabel->text())) {
        // The card has four lines. After a Connect the block stopped, they go
        // to the state of the block (is the network open, and why), which is
        // also the reason; the sentence about the attempt follows.
        if (isAttemptText(problems.value(0))) problems.prepend(ui->killSwitchStatusLabel->text());
        else problems << ui->killSwitchStatusLabel->text();
    }
    panel->setError(problems.join(QLatin1Char('\n')));
    {
        QSignalBlocker blocker(panel->killSwitch);
        panel->killSwitch->setChecked(ui->killSwitchCheckBox->isChecked());
    }
    panel->killSwitch->setEnabled(ui->killSwitchCheckBox->isEnabled());
    panel->killSwitch->setVisible(!ui->killSwitchCheckBox->isHidden());
    panel->killSwitchLabel->setVisible(!ui->killSwitchCheckBox->isHidden() || m_office.available);
    panel->modeText->setText(ui->officeModeText->text());
    panel->modeText->setVisible(!ui->officeModeText->isHidden());
    panel->choice->setMode(ui->officeChoice->mode());
    panel->choice->setEnabled(ui->officeChoice->isEnabled());
    panel->choice->setVisible(!ui->officeChoice->isHidden());
    QString details = switchProblem ? QString() : ui->killSwitchStatusLabel->text();
    if (m_shownStatus == STATUS_CONNECTED && !ui->downloadLabel->text().isEmpty())
        details = QStringLiteral("↓ %1 · ↑ %2").arg(ui->downloadLabel->text(), ui->uploadLabel->text());
    panel->details->setText(details);
    panel->details->setVisible(!details.isEmpty());
    panel->blockOff->setVisible(!ui->killSwitchOffButton->isHidden());
    panel->blockOff->setEnabled(ui->killSwitchOffButton->isEnabled());
    panel->blockOff->setText(ui->killSwitchOffButton->text());
    panel->blockOff->setToolTip(ui->killSwitchOffButton->toolTip());
    setRole(panel->blockOff, ui->killSwitchOffButton->property("role").toString());
    panel->confirm->setVisible(m_confirmPending);
    panel->confirmText->setText(ui->confirmLabel->text());
    panel->confirmOn->setText(ui->killSwitchConfirmButton->text());
    panel->quitNote->setVisible(blockArmed() && !m_serviceLost);
    if (panel->isVisible()) panel->fitHeight();
}

void MainWindow::toggleTrayPanel()
{
    if (!m_trayPanel || !m_trayIcon) return;
    if (m_trayPanel->isVisible()) { m_trayPanel->hide(); return; }
    // The click that closed the panel is the same click that reports here.
    if (QDateTime::currentMSecsSinceEpoch() - m_trayPanel->hiddenAt < 300) return;
    syncTrayPanel();
    m_trayPanel->showNear(m_trayIcon->geometry());
}

// Every static caption of the main window, its menus and the tray, in the
// chosen language. Called again when the language is changed.
void MainWindow::retranslateUi()
{
    using Lang::t;
    ui->menuFile->setTitle(t("&Server", "&Сервер"));
    ui->menuHelp->setTitle(t("&Help", "&Справка"));
    ui->actionNewProfile->setText(t("&Add a server…", "&Добавить сервер…"));
    ui->actionNewProfileAdvanced->setText(t("Add a server with all settings…", "Добавить сервер со всеми настройками…"));
    ui->actionEditSelectedProfile->setText(t("Server &settings…", "&Настройки сервера…"));
    ui->actionRemoveSelectedProfile->setText(t("&Remove the server…", "&Удалить сервер…"));
    ui->actionPreferences->setText(t("Application settings…", "Настройки приложения…"));
    ui->actionQuit->setText(t("&Quit", "&Выйти"));
    ui->actionDiagnostics->setText(t("&Diagnostics…", "&Диагностика…"));
    ui->actionCheckForUpdates->setText(t("Check for &updates…", "Проверить &обновления…"));
    ui->actionLicense->setText(t("&Licenses", "&Лицензии"));
    ui->actionAbout->setText(t("&About", "&О программе"));
    ui->actionMinimize->setText(t("Mi&nimize", "&Свернуть"));
    ui->actionRestore->setText(t("&Open the window", "&Открыть окно"));
    for (auto action : {ui->actionNewProfile, ui->actionNewProfileAdvanced, ui->actionEditSelectedProfile,
             ui->actionRemoveSelectedProfile, ui->actionAbout, ui->actionMinimize, ui->actionRestore}) {
        action->setToolTip({});
        action->setStatusTip({});
    }

    ui->serversCaptionLabel->setText(t("SERVERS", "СЕРВЕРЫ"));
    ui->serverListView->setAccessibleName(t("Servers", "Серверы"));
    ui->serverListView->setAccessibleDescription(t(
        "Saved VPN servers. Return connects to the chosen one; Control+Return or the menu key opens its actions.",
        "Сохранённые VPN-серверы. Return подключает к выбранному, Control+Return или клавиша меню открывает действия."));
    ui->serverListView->setTips(t("Double click to connect.", "Двойной щелчок — подключиться."),
        t("The block lets traffic through to this server only.", "Блокировка пропускает трафик только к этому серверу."),
        t("Connect, set up or remove this server", "Подключить, настроить или удалить этот сервер"));
    ui->serversEmptyLabel->setText(t("No servers yet. Add the first one, or type its address on the right.",
        "Серверов пока нет. Добавьте первый или введите его адрес справа."));
    ui->addServerButton->setText(t("Add server", "Добавить сервер"));
    ui->addServerButton->setToolTip(t("Add a VPN server to the list", "Добавить VPN-сервер в список"));
    ui->addServerButton->setAccessibleName(ui->addServerButton->text());
    ui->quickAddressEdit->setPlaceholderText(t("Server address, for example vpn.example.com",
        "Адрес сервера, например vpn.example.com"));
    ui->quickAddressEdit->setAccessibleName(t("Server address", "Адрес сервера"));
    ui->serverList->lineEdit()->setPlaceholderText(ui->quickAddressEdit->placeholderText());
    ui->stepIndicator->setSteps({t("Gateway", "Шлюз"), t("Secure channel", "Защищённый канал"),
        t("Sign-in", "Вход"), t("Tunnel", "Туннель")});
    ui->stepIndicator->setToolTip(t(
        "The steps of a connection: reaching the VPN server, the encrypted channel to it, signing in, and the tunnel.",
        "Шаги подключения: связь с VPN-сервером, защищённый канал до него, вход и создание туннеля."));
    ui->killSwitchConfirmButton->setText(t("Turn on", "Включить"));
    ui->killSwitchCancelButton->setText(t("Cancel", "Отмена"));
    ui->killSwitchTitleLabel->setText(t("Block the internet without VPN", "Блокировать интернет без VPN"));
    const auto killSwitchHelp = t(
        "On: the network works only through the chosen VPN, and stays blocked if the VPN drops. Off: ordinary network access.",
        "Включено: сеть работает только через выбранный VPN и остаётся закрытой, если VPN оборвётся. Выключено: обычный доступ к сети.");
    ui->killSwitchCheckBox->setText({});
    ui->killSwitchCheckBox->setAccessibleName(ui->killSwitchTitleLabel->text());
    ui->killSwitchCheckBox->setToolTip(killSwitchHelp);
    ui->killSwitchTitleLabel->setToolTip(killSwitchHelp);
    ui->officeChoice->setTexts(ui->killSwitchTitleLabel->text());
    ui->settingsButton->setText(t("Settings", "Настройки"));
    ui->settingsButton->setToolTip(t("Application settings", "Настройки приложения"));
    ui->settingsButton->setAccessibleName(ui->settingsButton->toolTip());
    ui->assignedLabelText->setText(t("From the server", "От сервера"));
    ui->assignedLabelText->setToolTip(t(
        "What the server assigned to this connection. A setting left on \"auto\" takes its value from here.",
        "Что сервер назначил этому соединению. Настройка, оставленная в положении «авто», берёт значение отсюда."));
    ui->detailsToggle->setText(t("Connection details", "Сведения о соединении"));
    ui->detailsEmptyLabel->setText(t("No active connection.", "Нет активного соединения."));
    ui->noticeCopyButton->setText(t("Copy the command", "Скопировать команду"));
    m_reportLink->setText(t("Make a report…", "Собрать отчёт…"));
    ui->noticeCommandLabel->setAccessibleName(t("Command that removes the block", "Команда, которая снимает блокировку"));
    ui->connectionTypeLabelText->setText(t("Connection type", "Тип подключения"));
    ui->ipV4LabelText->setText(QStringLiteral("IPv4"));
    ui->ipV6LabelText->setText(QStringLiteral("IPv6"));
    ui->dnsLabelText->setText(QStringLiteral("DNS"));
    ui->cipherCSTPLabelText->setText(t("Encryption", "Шифрование"));
    ui->cipherDTLSLabelText->setText(t("Fast channel", "Быстрый канал"));
    ui->downloadLabelText->setText(t("Received", "Получено"));
    ui->uploadLaberText->setText(t("Sent", "Отправлено"));

    if (m_trayIcon) {
        m_openWindowAction->setText(t("Open the window", "Открыть окно"));
        m_disconnectAction->setText(t("Disconnect", "Отключиться"));
        if (m_trayPanel) {
            m_trayPanel->killSwitchLabel->setText(ui->killSwitchTitleLabel->text());
            m_trayPanel->killSwitch->setAccessibleName(ui->killSwitchTitleLabel->text());
            m_trayPanel->killSwitch->setToolTip(killSwitchHelp);
            m_trayPanel->openWindow->setText(t("Open the window", "Открыть окно"));
            m_trayPanel->quit->setText(t("Quit", "Выйти"));
            m_trayPanel->choice->setTexts(ui->killSwitchTitleLabel->text());
            m_trayPanel->confirmOn->setText(ui->killSwitchConfirmButton->text());
            m_trayPanel->confirmCancel->setText(ui->killSwitchCancelButton->text());
            m_trayPanel->quitNote->setText(t("The block stays on after you quit.",
                "После выхода блокировка останется включённой."));
        }
    }
    // Captions that depend on the state.
    if (m_shownStatus == STATUS_DISCONNECTED)
        setActionText(t("Connect", "Подключиться"));
    else if (m_shownStatus == STATUS_CONNECTED)
        setActionText(t("Disconnect", "Отключиться"));
    else if (m_shownStatus == STATUS_CONNECTING)
        setActionText(t("Cancel", "Отменить"));
    closeKillSwitchConfirmation();
    if (m_serviceLost || awaitingFirstStatus()) setSubtitle(unknownSubtitle());
    else if (!m_serviceStatus.isEmpty() && !m_killSwitch) applyServiceStatus(m_serviceStatus);
    else if (qApp->property("previewMode").toBool()) {
        ui->killSwitchStatusLabel->setText(t("Preview — the network is not changed.", "Просмотр интерфейса — сеть не изменяется."));
        setSubtitle(t("Choose a server and press the button.", "Выберите сервер и нажмите кнопку."));
    }
    updateServiceIndicator();
    updateStatusHeader();
}

static void term_thread(MainWindow* m, SOCKET* fd)
{
    char cmd = OC_CMD_CANCEL;

    if (*fd != INVALID_SOCKET) {
        m->vpn_status_changed(STATUS_DISCONNECTING);
        int ret = pipe_write(*fd, &cmd, 1);
        if (ret < 0) {
            Logger::instance().addMessage(QObject::tr("term_thread: IPC error: %1").arg(net_errno));
        }
        *fd = INVALID_SOCKET;
        ms_sleep(200);
    } else {
        m->vpn_status_changed(STATUS_DISCONNECTED);
    }
}

MainWindow::~MainWindow()
{
    // The widgets are destroyed after this body has run; nothing they report
    // on their way out may reach a window that is already half gone.
    ui->serverList->model()->disconnect(this);
    ui->serverListView->selectionModel()->disconnect(this);
    if (m_trayPanel) m_trayPanel->disconnect(this);
    cancelDialogsQuietly();
    endSignIn();
    int counter = 10;
    if (this->timer->isActive()) {
        timer->stop();
    }

    if (this->futureWatcher.isRunning() == true) {
        term_thread(this, &this->cmd_fd);
    }
    while (this->futureWatcher.isRunning() == true && counter > 0) {
        ms_sleep(200);
        counter--;
    }
    if (m_killSwitch && this->futureWatcher.isRunning())
        this->futureWatcher.future().waitForFinished();
    if (m_killSwitchBusy)
        m_killSwitchOperation.waitForFinished();
    m_killSwitchVerification.waitForFinished();

    writeSettings();

    delete ui;
    delete timer;
    delete manager;
    delete std::exchange(m_outsidePanel, nullptr);
    delete m_openDialog;
    delete m_trayPanel;
    delete m_killSwitch; // Deliberately does NOT disable protection.
}

void MainWindow::initializeNetworkClient(NetworkClient* client)
{
    m_networkClient = client ? client : new NetworkClient(this);
    m_networkClient->setParent(this);
    setKillSwitchStatus(Lang::t("Contacting the system service…", "Подключение к системной службе…"), false);
    setSubtitle(unknownSubtitle());
    connect(ui->killSwitchCheckBox, &QCheckBox::toggled, this, &MainWindow::toggleKillSwitch);
    connect(m_networkClient, &NetworkClient::statusChanged, this, [this](const QJsonObject& status) {
        // An answer: whatever was unknown is known again. What a click during
        // the silence was told ("the service is not available") is over too.
        if (m_serviceLost) m_requestError.clear();
        m_serviceLost = m_serviceLostLong = false;
        m_serviceLostTimer->stop();
        ui->killSwitchCheckBox->setEnabled(true);
        applyServiceStatus(status);
    });
    connect(m_networkClient, &NetworkClient::healthChanged, this, [this](bool responding, qint64 latency) {
        m_serviceResponding = responding; m_serviceLatency = latency;
        updateServiceIndicator();
    });
    connect(m_networkClient, &NetworkClient::unavailable, this, [this](const QString& error) {
        m_connectRequestPending = false;
        m_serviceResponding = false; updateServiceIndicator();
        m_keptOut = error.startsWith(QStringLiteral("На этом компьютере программой управляют"));
        // Said in so many words: without the service neither "off" nor
        // "blocked" is known, and a block set earlier may still be in force.
        if (!m_serviceLost) {
            m_serviceLost = true;
            m_serviceLostTimer->start();
            Logger::instance().addMessage(error);
        }
        closeKillSwitchConfirmation();
        m_wantedMode.clear();
        syncOfficeChoice();
        // What this session was about, and in which network, is not known any
        // more; and another run of the service has to be told the gateway again.
        m_dropHeld = false; m_heldError.clear();
        m_checkTimer->stop();
        m_hintedGateway.clear();
        setKillSwitchStatus(serviceErrorText(error) + QLatin1Char(' ') + (blockArmed()
            ? Lang::t("The block was on when the service last answered and is most likely still on.",
                "Когда служба отвечала в последний раз, блокировка была включена — скорее всего, она действует и сейчас.")
            : Lang::t("A block that was turned on earlier may still be in force.",
                "Блокировка, включённая раньше, может действовать и сейчас.")), false);
        // Keep the last confirmed indicator. Losing IPC never means OFF.
        {
            QSignalBlocker blocker(ui->killSwitchCheckBox);
            ui->killSwitchCheckBox->setChecked(m_confirmedArmed);
        }
        // The switch works through the service: without it a click could only
        // fail, and its failure would be read as the state of the block.
        ui->killSwitchCheckBox->setEnabled(false);
        // The tunnel lives in the service. Without the service nothing
        // confirms a connection, and a pending question cannot be answered.
        cancelDialogsQuietly();
        endSignIn();
        if (m_remoteVpnState != STATUS_DISCONNECTED && m_remoteVpnState != -1) {
            m_remoteVpnState = STATUS_DISCONNECTED;
            // Losing the service is not the VPN dropping: it may still be up there.
            m_wasConnected = false; m_recovering = false; m_reconnectTimer->stop();
            changeStatus(STATUS_DISCONNECTED);
        }
        setSubtitle(unknownSubtitle());
        updateStatusHeader();
        updateOutsidePanel();
    });
    connect(m_networkClient, &NetworkClient::notification, this, [this](const QJsonObject& event) {
        const auto kind = event.value("event").toString();
        if (kind == "error") {
            // Since 1.3.3 a message may carry a code, which decides the text,
            // and a detail: what the last attempt under the block really said.
            const auto message = event.value("message").toString();
            const auto detail = event.value("detail").toString();
            const auto text = vpnEventText(event.value("code").toString(), message, detail);
            // The log keeps what the service sent, word for word.
            if (text != message) Logger::instance().addMessage(message);
            if (!detail.isEmpty() && detail != message) Logger::instance().addMessage(detail);
            // The server refused the sign-in after the remembered password was
            // sent and every question was answered: that password is not the one.
            if (m_signIn.active && m_signIn.storedSent && !m_signIn.storedForgotten && m_authOpen == 0
                && m_signIn.reading.isEmpty() && signInWasRefused(event.value("code").toString(), message)) {
                forgetStoredPassword();
                m_passwordNote = m_signIn.note;
                m_signIn.note.clear();
            }
            // The end of a session that had been up is no accident in the
            // office; between two networks nobody can tell yet (connectionDropped()).
            if ((m_wasConnected || m_recovering) && (m_office.place == OfficeView::Place::Office || m_office.undecided())) {
                Logger::instance().addMessage(text);
                if (m_office.undecided()) m_heldError = text;
                QTimer::singleShot(0, this, &MainWindow::cancelDialogsQuietly);
                return;
            }
            connectionError(text);
        } else if (kind == "attempt") {
            // The session moved on to the next address of the gateway.
            if (m_serviceStatus.isEmpty()) return;
            auto status = m_serviceStatus;
            auto vpn = status.value("vpn").toObject();
            vpn.insert("attempt", event.value("index").toInt());
            vpn.insert("attempts", event.value("total").toInt());
            status.insert("vpn", vpn);
            applyServiceStatus(status);
        } else if (kind == "stats") {
            statsChanged(normalize_byte_size(event.value("tx").toString().toULongLong()),
                normalize_byte_size(event.value("rx").toString().toULongLong()), event.value("dtls").toString());
        } else if (kind == "auth") {
            handleAuthEvent(event);
        } else if (kind == "ended") {
            // A person has ended it, only not here: it is not brought back.
            m_userDisconnect = true; m_recovering = false; m_reconnectTimer->stop();
            cancelDialogsQuietly();
            Logger::instance().addMessage(OtherAccount::endedTitle() + QStringLiteral(". ") + OtherAccount::endedText());
            notify(OtherAccount::endedTitle(), OtherAccount::endedText(), false);
        } else if (kind == "progress") {
            Logger::instance().addMessage(event.value("message").toString());
        }
    });
    QTimer::singleShot(0, m_networkClient, &NetworkClient::start);
}

void MainWindow::applyServiceStatus(const QJsonObject& status)
{
    using Lang::t;
    m_serviceStatus = status; updateServiceIndicator();
    const auto firewall = status.value("firewall").toObject();
    m_confirmedArmed = firewall.value("armed").toBool();
    const bool busy = firewall.value("busy").toBool();
    {
        QSignalBlocker blocker(ui->killSwitchCheckBox);
        ui->killSwitchCheckBox->setChecked(busy ? firewall.value("requested").toBool() : m_confirmedArmed);
    }
    readOfficeStatus(status);
    if (confirmationSettled(busy)) closeKillSwitchConfirmation();
    const auto vpn = status.value("vpn").toObject();
    const auto state = vpn.value("state").toString();
    m_otherAccount = OtherAccount::holds(vpn);
    if (m_otherAccount) {
        // Somebody else has connected meanwhile: there is nothing to bring back.
        m_wasConnected = m_recovering = m_dropHeld = false; m_heldError.clear();
        if (m_reconnectTimer) m_reconnectTimer->stop();
        endSignIn();
    }
    if (state == "connected" && m_remoteVpnState != STATUS_CONNECTED) {
        // A successful connection answers whatever the last firewall command left on screen.
        m_commandError = {};
        m_requestError.clear();
    }
    // Fields a service older than 1.3.3 does not send: absent means "as before".
    m_gatewayHost = firewall.value("gatewayHost").toString();
    m_gatewayPinned = firewall.contains("gatewayPinned") ? firewall.value("gatewayPinned").toInt() : -1;
    const auto detail = firewall.value("noticeDetail").toString();
    auto notice = firewall.value("notice").toString();
    // Outside the office the service closes without a question to a name
    // server. An address nobody has asked for is not missing: Connect asks.
    if (m_office.inForce() && detail == QLatin1String("the name has not been looked up yet")) notice.clear();
    if (notice != m_firewallNotice) {
        m_firewallNotice = notice;
        // The detail is for whoever reads the log, not for the main window.
        if (!notice.isEmpty())
            Logger::instance().addMessage(QStringLiteral("Kill switch notice: %1. %2").arg(notice, detail));
    }

    QString error = firewall.value("error").toString();
    // That a network could not be let through matters there only: in any other
    // one the block does what it should.
    if (m_office.inForce() && !m_office.why.endsWith(QLatin1String("not-opened")) && OfficeView::officeNotOpened(error)) error.clear();
    QString code = firewall.value("errorCode").toString(), action = firewall.value("errorAction").toString();
    // "Turn the block off" is offered for an error only when there may be
    // something to turn off: not after a refused ON that left the network
    // verifiably open.
    m_firewallErrorLive = !busy && !error.isEmpty()
        && (m_confirmedArmed || !firewall.value("verified").toBool() || action == QLatin1String("disable"));
    // Since 1.3.3 the service itself keeps an error of the user's own command
    // in its status until the next command or a successful connection, and
    // takes back the ones that have healed: the window shows what it reports.
    // An older service dropped every error after its next check, so for it
    // the window remembers the error of a command.
    const bool serviceKeepsErrors = firewall.contains("errorCode");
    if (serviceKeepsErrors) {
        m_commandError = {};
    } else if (!error.isEmpty() && !action.isEmpty()) {
        m_commandError = {error, code, action, m_confirmedArmed};
    } else if (error.isEmpty() && !busy && !m_commandError.text.isEmpty()) {
        if (m_commandError.armed == m_confirmedArmed) {
            error = m_commandError.text; code = m_commandError.code; action = m_commandError.action;
        } else {
            m_commandError = {}; // the block has changed since: the message no longer describes it
        }
    }
    QString text;
    bool problem = false;
    const QString byMode = officeLine(state == "connected");
    if (!m_wantedMode.isEmpty()) text = ui->killSwitchStatusLabel->text(); // said by requestMode()
    else if (busy) text = firewall.value("requested").toBool() ? t("Turning the block on…", "Включение блокировки…")
        : t("Turning the block off…", "Выключение блокировки…");
    else if (!m_requestError.isEmpty()) {
        problem = true;
        text = serviceErrorText(m_requestError);
    } else if (!error.isEmpty()) {
        problem = true;
        if (code.isEmpty()) code = codeOfMessage(error);
        if (OfficeView::officeNotOpened(error)) text = serviceErrorText(error);
        else if (const auto coded = codeText(code, error); !coded.isEmpty()) text = coded;
        else text = !m_confirmedArmed && firewall.value("verified").toBool()
            ? (action == "disable"
                ? t("The block is off; its state could not be saved: %1", "Блокировка снята; ошибка сохранения состояния: %1")
                : t("The block is off. It could not be turned on: %1", "Блокировка выключена. Не удалось включить: %1"))
                .arg(serviceErrorText(error))
            : t("The state of protection is not confirmed: %1", "Состояние защиты не подтверждено: %1")
                .arg(serviceErrorText(error));
    }
    else if (!byMode.isEmpty()) text = byMode;
    else if (!firewall.value("verified").toBool())
        text = t("Waiting for the system protection check…", "Ожидание проверки системной защиты…");
    else if (!m_confirmedArmed)
        text = t("Off — the internet works without VPN too.", "Выключено — интернет работает и без VPN.");
    else text = firewall.value("tunnel").toBool()
        ? t("On — network only through the VPN.", "Включено — сеть работает только через VPN.")
        : t("On — no network without the VPN.", "Включено — без VPN сеть закрыта.");
    setKillSwitchStatus(text, problem);

    const auto phase = vpn.value("phase").toString();
    m_phase = state == "connecting" ? phase : QString();
    m_attempt = vpn.value("attempt").toInt();
    m_attempts = vpn.value("attempts").toInt();
    m_way = ConnectionWay::State::of(vpn);
    m_linkLost = state == "connected" && vpn.value("lost").toBool();
    const bool noData = state == "connected" && vpn.value("stalled").toBool();
    if (noData && !m_noData && !m_way.automatic)
        notify(t("The VPN is connected, but no data gets through", "VPN подключён, но данные не проходят"), ConnectionWay::problem(QStringLiteral("no-data"), {}), true);
    m_noData = noData;
    // A question of the other way that nobody has answered in time: the
    // connection goes on waiting for its server, and the question is void.
    if (state == "connected" && m_questionWhileLost && phase != "credentials") cancelDialogsQuietly();
    m_questionWhileLost = m_linkLost && phase == "credentials";
    tellAboutTheLoss();
    if (state == "connected") {
        // The last phase began when the tunnel was being set up, which makes
        // its age the age of the session — also after the window is reopened.
        if (!m_connectedAt)
            m_connectedAt = QDateTime::currentMSecsSinceEpoch() - vpn.value("phaseElapsedMs").toString().toLongLong();
    } else {
        m_connectedAt = 0;
    }
    QString phaseText;
    if (state == "connected") {
        phaseText = m_otherAccount ? OtherAccount::text(true) : ui->serverList->currentText();
        if (!m_otherAccount && !vpn.value("ip").toString().isEmpty()) phaseText += QStringLiteral(" · ") + vpn.value("ip").toString();
        if (m_linkLost) phaseText = phase == "credentials" && !m_otherAccount ? t("Waiting for your login or password", "Ожидание логина или пароля")
            : m_noData && !m_way.trying.isEmpty()
            ? t("The data does not get through over IKEv2, connecting over OpenConnect", "Данные по IKEv2 не проходят, подключаем OpenConnect")
            : m_noData ? t("The data does not get through over IKEv2", "Данные по IKEv2 не проходят")
            : m_way.type == QLatin1String("openconnect") || !m_way.trying.isEmpty()
            ? t("IKEv2 does not come back, connecting over OpenConnect", "IKEv2 не возвращается, подключаем OpenConnect")
            : t("The server does not answer, the connection is being restored", "Сервер не отвечает, связь восстанавливается");
        else if (m_noData) phaseText = m_way.automatic ? t("The data does not get through over IKEv2", "Данные по IKEv2 не проходят")
            : t("No data comes through over IKEv2. Choose “Automatic” or OpenConnect",
                "Данные по IKEv2 не приходят. Выберите «Автоматически» или OpenConnect");
    } else if (state == "disconnected") {
        phaseText = restingSubtitle();
    } else {
        phaseText = state == "disconnecting" ? t("Closing the connection", "Закрытие соединения")
            : m_otherAccount ? OtherAccount::text(false)
            : phase == "credentials" ? t("Waiting for your login or password", "Ожидание логина или пароля")
            : phase == "authenticating" ? t("Waiting for the sign-in server", "Ожидание ответа сервера авторизации")
            : phase == "tunnel" ? t("Setting up the tunnel", "Создание туннеля")
            : phase == "login" ? t("Contacting the sign-in server", "Соединение с сервером входа")
            : t("Preparing", "Подготовка подключения");
        // Which of the gateway's addresses is being tried, when the service says so.
        if (state == "connecting" && m_attempt > 0 && m_attempts > 1)
            phaseText += t(" · address %1 of %2", " · адрес %1 из %2").arg(m_attempt).arg(m_attempts);
        phaseText += t(" · %1 s", " · %1 с").arg(vpn.value("phaseElapsedMs").toString().toLongLong() / 1000);
    }
    const int next = state == "connected" ? STATUS_CONNECTED : state == "connecting" ? STATUS_CONNECTING
        : state == "disconnecting" ? STATUS_DISCONNECTING : STATUS_DISCONNECTED;
    {
        // Numbers the server assigned: what "auto" in the server settings resolves to.
        const auto assigned = vpn.value("server").toObject();
        QStringList parts;
        if (const int mtu = assigned.value("mtu").toInt(); mtu > 0) parts << QStringLiteral("MTU %1").arg(mtu);
        if (const int dpd = assigned.value("dpd").toInt(); dpd > 0)
            parts << t("link check every %1 s", "проверка связи каждые %1 с").arg(dpd);
        if (const int keepalive = assigned.value("keepalive").toInt(); keepalive > 0)
            parts << t("keepalive %1 s", "keepalive %1 с").arg(keepalive);
        if (const int idle = assigned.value("idleTimeout").toInt(); idle > 0)
            parts << t("disconnects after %1 min idle", "отключение через %1 мин простоя").arg(qMax(1, idle / 60));
        if (assigned.contains("routes")) {
            const int networks = assigned.value("routes").toInt();
            parts << (networks > 0 ? t("%1 networks through the VPN", "через VPN — сетей: %1").arg(networks)
                                   : t("all traffic through the VPN", "весь трафик через VPN"));
        }
        const auto text = state == "connected" ? parts.join(QStringLiteral(" · ")) : QString();
        const auto type = state == "connected" ? ConnectionWay::details(m_way) : QString();
        if (text != ui->assignedLabel->text() || type != ui->connectionTypeLabel->text()) {
            ui->assignedLabel->setText(text);
            ui->connectionTypeLabel->setText(type);
            updateDetails();
            fitWindowHeight();
        }
    }
    dns = vpn.value("dns").toString(); ip = vpn.value("ip").toString(); ip6 = vpn.value("ip6").toString();
    cstp_cipher = vpn.value("cstp").toString(); dtls_cipher = vpn.value("dtls").toString();
    if (m_way.type == QLatin1String("ikev2")) cstp_cipher = ConnectionWay::cipher(cstp_cipher);
    if (next != m_remoteVpnState) {
        // Connected may be the first snapshot after reopening the GUI.
        if (next == STATUS_CONNECTED && m_remoteVpnState != STATUS_CONNECTING) changeStatus(STATUS_CONNECTING);
        m_remoteVpnState = next;
        changeStatus(next);
    } else if (next == STATUS_CONNECTED) {
        showAssigned(); // made again: another address, or over the other kind of VPN
    }
    // After changeStatus(): the session clock belongs to the connected state.
    setSubtitle(phaseText);
    updateStatusHeader();
    followOffice();
}

void MainWindow::updateServiceIndicator()
{
    const auto service = m_serviceStatus.value("service").toObject();
    const auto version = service.value("version").toString();
    const bool mismatch = !version.isEmpty() && version != QStringLiteral(PROJECT_VERSION);
    const auto color = !m_serviceResponding ? "#c0392b" : mismatch ? "#b7791f" : "#22863a";
    const auto label = !m_serviceResponding ? Lang::t("Service: no reply — reconnecting…", "Служба: нет ответа — переподключение…")
        : mismatch ? Lang::t("Service: replies, update required", "Служба: отвечает, требуется обновление")
        : Lang::t("Service: replies", "Служба: отвечает");
    QString details;
    if (m_serviceResponding) {
        if (!version.isEmpty()) details += " · v" + version;
        if (m_serviceLatency >= 0) details += Lang::t(" · %1 ms", " · %1 мс").arg(m_serviceLatency);
    }
    ui->serviceStatusLabel->setText(QString("<span style='color:%1'>●</span> %2%3")
        .arg(color, label.toHtmlEscaped(), details.toHtmlEscaped()));
    ui->serviceStatusLabel->setAccessibleName(label + details);
    ui->serviceStatusLabel->setToolTip(Lang::t(
        "The background service that makes the VPN connection and blocks the network. Checked every 2 seconds. PID: %1. Running for %2 s. This line does not confirm that the block is on.",
        "Фоновая служба, которая устанавливает VPN-соединение и блокирует сеть. Проверяется каждые 2 секунды. PID: %1. Время работы: %2 с. Эта строка не подтверждает включение блокировки.")
        .arg(service.value("pid").toString()).arg(service.value("uptimeMs").toString().toLongLong() / 1000));
}

// Everything support may ask for, in one window: the log and the state of the
// background service. Nothing here changes the connection.
void MainWindow::showDiagnostics()
{
    if (m_diagnostics) {
        m_diagnostics->show(); m_diagnostics->raise(); m_diagnostics->activateWindow();
        return;
    }
    using Lang::t;
    auto dialog = new QDialog(this);
    m_diagnostics = dialog;
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setObjectName("diagnosticsDialog");
    dialog->setWindowTitle(t("Diagnostics", "Диагностика"));
    dialog->setWindowModality(Qt::NonModal);
    dialog->setStyleSheet(Appearance::styleSheet());
    dialog->resize(720, 480);
    auto layout = new QVBoxLayout(dialog);

    auto intro = new QLabel(t(
        "For finding the cause of a problem. Make a report and send the file to your administrator. Passwords are never written here.",
        "Для поиска причины сбоя. Соберите отчёт и отправьте файл администратору. Пароли сюда не записываются."), dialog);
    intro->setWordWrap(true);
    intro->setProperty("role", "muted");
    layout->addWidget(intro);

    auto tabs = new QTabWidget(dialog);
    auto log = new LogDialog(dialog);
    log->setWindowFlags(Qt::Widget);
    // The embedded log keeps its list; its own buttons give way to "Copy everything".
    if (auto side = log->findChild<QFrame*>("frame")) side->hide();
    tabs->addTab(log, t("Log", "Журнал"));
    auto text = new QPlainTextEdit(dialog);
    text->setReadOnly(true);
    text->setObjectName("serviceDiagnosticsText");
    text->setPlainText(QString::fromUtf8(QJsonDocument(m_serviceStatus).toJson(QJsonDocument::Indented)));
    tabs->addTab(text, t("Service", "Служба"));
    layout->addWidget(tabs, 1);

    auto detailed = new QCheckBox(dialog);
    detailed->setObjectName("detailedLogBox");
    detailed->setChecked(get_log_level() >= PRG_DEBUG);
    connect(detailed, &QCheckBox::toggled, this, [this](bool on) {
        (on ? ui->actionDebug : ui->actionInfo)->setChecked(true);
        OcSettings settings;
        settings.setValue("Settings/logLevel", get_log_level());
    });
    layout->addWidget(SettingRow::create(t("Detailed log", "Подробный журнал"),
        t("Records every step of the next connection. Turn on before reproducing a problem, turn off afterwards.",
          "Записывает каждый шаг следующего подключения. Включите перед повторением сбоя, потом выключите."),
        detailed, false, false, dialog));

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
    buttons->button(QDialogButtonBox::Close)->setText(t("Close", "Закрыть"));
    auto copy = buttons->addButton(t("Copy everything", "Скопировать всё"), QDialogButtonBox::ActionRole);
    auto report = buttons->addButton(t("Make a report…", "Собрать отчёт…"), QDialogButtonBox::ActionRole);
    report->setObjectName("diagnosticsReportButton");
    connect(report, &QPushButton::clicked, dialog, [this, dialog] { makeReport(dialog); });
    QPointer<QPlainTextEdit> output(text);
    QPointer<LogDialog> logView(log);
    connect(copy, &QPushButton::clicked, dialog, [output, logView] {
        QStringList lines;
        lines << QStringLiteral("%1 %2").arg(QStringLiteral(APP_NAME), QStringLiteral(PROJECT_VERSION));
        if (logView) {
            if (auto list = logView->findChild<QListWidget*>("listWidget"))
                for (int row = 0; row < list->count(); ++row) lines << list->item(row)->text();
        }
        if (output) lines << QString() << output->toPlainText();
        QGuiApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
    });
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::close);
    layout->addWidget(buttons);
    dialog->show();
    if (!m_networkClient) return;
    m_networkClient->request("diagnostics", {}, [output](const QJsonObject& result, const QString& error) {
        if (!output) return;
        output->appendPlainText(error.isEmpty()
            ? QString::fromUtf8(QJsonDocument(result).toJson(QJsonDocument::Indented)) : serviceErrorText(error));
    });
}

// Application-wide settings, each with a sentence saying what it does.
void MainWindow::showPreferences()
{
    using Lang::t;
    QDialog dialog(this);
    dialog.setObjectName("preferencesDialog");
    dialog.setWindowTitle(t("Application settings", "Настройки приложения"));
    dialog.setStyleSheet(Appearance::styleSheet());
    dialog.setMinimumWidth(460);
    auto outer = new QVBoxLayout(&dialog);
    // The office has a page of its own, also where it is still to be set up. So
    // have the devices at home, unless the service is older or the administrator
    // does not want it.
    auto tabs = new QTabWidget(&dialog);
    tabs->setObjectName("preferencesTabs");
    auto general = new QWidget(tabs);
    auto layout = new QVBoxLayout(general);
    auto office = new OfficeSettings(m_office, tabs);
    if (office->journal) connect(office->journal, &QPushButton::clicked, &dialog, [this, &dialog] { showOfficeJournal(&dialog); });
    tabs->addTab(general, t("General", "Общие"));
    tabs->addTab(office, t("Block outside the office", "Блокировка вне офиса"));
    LocalSettings* devices = nullptr;
    if (LocalSettings::offered(m_serviceStatus)) {
        devices = new LocalSettings(m_serviceStatus, tabs);
        devices->ask = [this](const QJsonObject& params) { askLocalNetwork(params); };
        // The preview has a state and no service.
        if (m_networkClient) connect(m_networkClient, &NetworkClient::statusChanged, devices, [devices](const QJsonObject& status) { devices->follow(status); });
        tabs->addTab(devices, t("Local network", "Локальная сеть"));
    }
    outer->addWidget(tabs);

    auto keepRunning = new QCheckBox(&dialog);
    keepRunning->setObjectName("keepRunningBox");
    keepRunning->setChecked(ui->actionMinimizeTheApplicationInsteadOfClosing->isChecked());
    layout->addWidget(SettingRow::create(t("Keep running when the window is closed", "Не завершать работу при закрытии окна"),
        t("The VPN stays connected and the icon stays next to the clock. Off: closing the window disconnects the VPN and quits.",
          "VPN остаётся подключённым, значок остаётся возле часов. Выключено: закрытие окна отключает VPN и завершает приложение."),
        keepRunning, false, false, &dialog));

#ifndef Q_OS_MACOS
    auto hideMinimized = new QCheckBox(&dialog);
    hideMinimized->setObjectName("hideMinimizedBox");
    hideMinimized->setChecked(ui->actionMinimizeToTheNotificationArea->isChecked());
    layout->addWidget(SettingRow::create(t("Hide the minimised window from the taskbar", "Убирать свёрнутое окно с панели задач"),
        t("A minimised window leaves only the icon next to the clock.",
          "От свёрнутого окна остаётся только значок возле часов."),
        hideMinimized, false, false, &dialog));
#endif

    auto startHidden = new QCheckBox(&dialog);
    startHidden->setObjectName("startHiddenBox");
    startHidden->setChecked(ui->actionStartMinimized->isChecked());
    layout->addWidget(SettingRow::create(t("Only the icon at sign-in", "При входе в систему — только значок"),
        t("After you sign in to the computer the application starts without a window, as the icon next to the clock. When you open it yourself, the window always opens.",
          "После входа в систему приложение запускается без окна, остаётся только значок возле часов. Когда вы открываете приложение сами, окно открывается всегда."),
        startHidden, false, false, &dialog));

    auto reconnect = new QCheckBox(&dialog);
    reconnect->setObjectName("autoReconnectBox");
    reconnect->setChecked(m_autoReconnect);
    layout->addWidget(SettingRow::create(t("Restore the VPN after it drops", "Восстанавливать VPN после обрыва"),
        t("When the connection ends by itself — after sleep, on another network, after a failure — the application connects again. "
          "You are asked for the password only if the server wants a new sign-in. A connection you ended yourself stays off.",
          "Если соединение прервалось само — после сна, в другой сети, из-за сбоя, — приложение подключается заново. "
          "Пароль спросит, только если сервер потребует войти снова. Соединение, которое вы отключили сами, не восстанавливается."),
        reconnect, false, false, &dialog));

    auto animations = new QCheckBox(&dialog);
    animations->setObjectName("animationsBox");
    animations->setChecked(Motion::preference());
    layout->addWidget(SettingRow::create(t("Animations", "Анимация"),
        Motion::systemReducesMotion()
            ? t("Shows the connection being made and the traffic going through the VPN in motion. "
                "Now off whatever is set here: the system setting “Reduce motion” is on.",
                "Показывает в движении, как идёт подключение и как трафик проходит через VPN. "
                "Сейчас отключена независимо от этой настройки: в системе включено «Уменьшение движения».")
            : t("Shows the connection being made and the traffic going through the VPN in motion. "
                "Off: the same is shown by still pictures.",
                "Показывает в движении, как идёт подключение и как трафик проходит через VPN. "
                "Выключено: то же самое показывается неподвижными изображениями."),
        animations, false, false, &dialog));

    auto language = new QComboBox(&dialog);
    language->setObjectName("languageBox");
    language->addItem(t("As in the system", "Как в системе"), "system");
    language->addItem(QStringLiteral("Русский"), "ru");
    language->addItem(QStringLiteral("English"), "en");
    language->setCurrentIndex(qMax(0, language->findData(Lang::choiceStorage())));
    layout->addWidget(SettingRow::create(t("Language", "Язык"),
        t("The language of this application's windows and messages.",
          "Язык окон и сообщений этого приложения."),
        language, false, false, &dialog));

    auto report = new QPushButton(t("Make a report…", "Собрать отчёт…"), &dialog);
    report->setObjectName("preferencesReportButton");
    report->setAutoDefault(false);
    connect(report, &QPushButton::clicked, &dialog, [this, &dialog] { makeReport(&dialog); });
    layout->addWidget(SettingRow::create(t("Report for support", "Отчёт для поддержки"),
        t("One file on the desktop with the logs, the state and the network of this computer. There are no passwords in it.",
          "Один файл на рабочем столе: журналы, состояние программы и сеть этого компьютера. Паролей в нём нет."),
        report, false, false, &dialog));

    // The rest of the menu, for those who came here through the gear.
    layout->addWidget(SettingRow::separator(&dialog));
    auto more = new QHBoxLayout;
    more->setSpacing(4);
    QAction* afterwards = nullptr;
    for (QAction* action : {ui->actionDiagnostics, ui->actionCheckForUpdates, ui->actionLicense, ui->actionAbout}) {
        auto link = new QPushButton(action->text().remove(QLatin1Char('&')), &dialog);
        link->setObjectName(QStringLiteral("link_") + action->objectName());
        link->setProperty("role", "link");
        link->setFlat(true);
        link->setCursor(Qt::PointingHandCursor);
        // Close the settings first: these windows belong to the main window.
        connect(link, &QPushButton::clicked, &dialog, [&dialog, &afterwards, action] {
            afterwards = action;
            dialog.reject();
        });
        more->addWidget(link);
    }
    more->addStretch(1);
    layout->addLayout(more);

    layout->addStretch(1);
    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    buttons->button(QDialogButtonBox::Ok)->setText(t("Save", "Сохранить"));
    buttons->button(QDialogButtonBox::Cancel)->setText(t("Cancel", "Отмена"));
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    outer->addWidget(buttons);
    // A new window gets two thirds of the screen at most. The longest page
    // needs more than that on a small one, and its lines would be cut.
    if (const auto display = screen()) {
        const int width = qMax(dialog.minimumWidth(), dialog.sizeHint().width());
        const int height = outer->hasHeightForWidth() ? outer->totalHeightForWidth(width) : dialog.sizeHint().height();
        dialog.resize(width, qMin(height, display->availableGeometry().height() - 40));
    }
    if (dialog.exec() != QDialog::Accepted) {
        if (afterwards) QTimer::singleShot(0, afterwards, &QAction::trigger);
        return;
    }

    ui->actionMinimizeTheApplicationInsteadOfClosing->setChecked(keepRunning->isChecked());
#ifndef Q_OS_MACOS
    ui->actionMinimizeToTheNotificationArea->setChecked(hideMinimized->isChecked());
#endif
    ui->actionStartMinimized->setChecked(startHidden->isChecked());
    m_autoReconnect = reconnect->isChecked();
    if (!m_autoReconnect) { m_recovering = false; m_reconnectTimer->stop(); }
    Motion::setPreference(animations->isChecked());
    updateMotion();
    update();
    const auto chosen = language->currentData().toString();
    const bool languageChanged = chosen != Lang::choiceStorage();
    Lang::setChoice(chosen);
    OcSettings settings;
    settings.setValue("Settings/language", chosen);
    writeSettings();
    if (languageChanged) retranslateUi();
    if (const auto changed = office->changes(); m_networkClient && !changed.isEmpty())
        m_networkClient->request("office", changed, [this](const QJsonObject&, const QString& error) {
            if (!error.isEmpty()) commandRefused(error);
        });
    if (devices) askLocalNetwork(devices->changes());
}

// Printers and other devices at home, see LocalSettings.
void MainWindow::askLocalNetwork(const QJsonObject& params)
{
    if (!m_networkClient || params.isEmpty()) return;
    m_networkClient->request("local-network", params, [this, quiet = params.contains("look")](const QJsonObject&, const QString& error) {
        if (!error.isEmpty() && !quiet) commandRefused(error);
    });
}

void MainWindow::killSwitchError(const QString& error)
{
    emit killSwitchErrorChanged(error);
}

void MainWindow::connectionError(const QString& error)
{
    emit connectionErrorChanged(error);
}

// The gateway of the chosen server as the service expects it; empty when no
// server is chosen.
QString MainWindow::selectedGateway() const
{
    StoredServer profile;
    QString name = ui->serverList->currentText().trimmed();
    QString gateway = !name.isEmpty() && profile.load(name) ? profile.get_server_gateway() : name;
    if (!gateway.isEmpty() && !gateway.contains("://")) gateway.prepend("https://");
    return gateway;
}

// Turning the block on closes the network at once. With a server chosen that
// is what the user asked for: the service finds the address of the server
// first and does not turn the block on when it cannot (a service older than
// 1.3.3 was never asked about either). With no server chosen the network
// closes with no way to the VPN, and the user is told first.
bool MainWindow::killSwitchNeedsConfirmation(QString* reason) const
{
    if (m_shownStatus == STATUS_CONNECTED) return false; // the tunnel is up; nothing stops
    if (!selectedGateway().isEmpty()) return false;
    if (reason) *reason = Lang::t("No VPN server is chosen yet, so there will be no way to the VPN either until you connect to one.",
        "Сервер VPN ещё не выбран, поэтому до подключения к серверу закрыт будет и путь к VPN.");
    return true;
}

void MainWindow::askKillSwitchConfirmation(const QString& reason, const QString& mode)
{
    using Lang::t;
    m_confirmPending = true;
    m_confirmMode = mode;
    const bool off = mode == QLatin1String("never");
    ui->confirmLabel->setText(off
        ? t("The internet will be open on every network, without VPN too. Turn the block off?",
            "Интернет будет открыт в любой сети, и без VPN тоже. Выключить блокировку?")
        : (mode == QLatin1String("outside")
            ? t("Outside the office the internet will be closed until a VPN connection is established.",
                "Вне офиса интернет будет закрыт, пока не установится VPN-соединение.")
            : t("The internet will stop right now and stay closed until a VPN connection is established.",
                "Интернет отключится прямо сейчас и останется закрытым, пока не установится VPN-соединение."))
            + QLatin1Char(' ') + reason);
    ui->killSwitchConfirmButton->setText(off ? t("Turn off", "Выключить") : t("Turn on", "Включить"));
    ui->confirmCard->show();
    fitWindowHeight();
    syncTrayPanel();
}

void MainWindow::closeKillSwitchConfirmation()
{
    if (!m_confirmPending && ui->confirmCard->isHidden()) return;
    m_confirmPending = false;
    m_confirmMode.clear();
    ui->confirmCard->hide();
    fitWindowHeight();
    syncTrayPanel();
}

void MainWindow::toggleKillSwitch(bool enabled)
{
    closeKillSwitchConfirmation();
    QString reason;
    if (enabled && m_networkClient && killSwitchNeedsConfirmation(&reason)) {
        // Not yet: the switch goes back until the user has agreed.
        {
            QSignalBlocker blocker(ui->killSwitchCheckBox);
            ui->killSwitchCheckBox->setChecked(m_confirmedArmed);
        }
        askKillSwitchConfirmation(reason);
        return;
    }
    requestKillSwitch(enabled);
}

void MainWindow::commandRefused(const QString& error)
{
    if (m_networkClient->available()) m_requestError = error;
    m_reportMemory.failure(error);
    Logger::instance().addMessage(error);
    setKillSwitchStatus(serviceErrorText(error), true);
    syncTrayPanel();
}

void MainWindow::requestKillSwitch(bool enabled)
{
    // A new command: what the previous one left on screen has been read.
    m_commandError = {};
    m_requestError.clear();
    if (m_networkClient) {
        QJsonObject command{{"enabled", enabled}};
        // Under the VPN of another account the block is for its server, which the
        // service knows, and not for the one that is chosen in this list.
        if (!enabled || !m_otherAccount) command.insert("gateway", enabled ? selectedGateway() : QString());
        setKillSwitchStatus(enabled ? Lang::t("Turning the block on…", "Включение блокировки…")
            : Lang::t("Turning the block off…", "Выключение блокировки…"), false);
        m_networkClient->request("firewall", command,
            [this](const QJsonObject&, const QString& error) {
                if (error.isEmpty()) return;
                {
                    QSignalBlocker blocker(ui->killSwitchCheckBox);
                    ui->killSwitchCheckBox->setChecked(m_confirmedArmed);
                }
                // The service refused the command. That stays on screen until
                // the user gives another one; status messages do not wipe it.
                // A command that never reached the service is another matter:
                // it says nothing about the block, and the state of "no
                // service" is shown by the whole window already.
                commandRefused(error);
            });
        return;
    }
    if (!m_killSwitch)
        return;
    m_killSwitch->requestEnabled(enabled);
    if (m_killSwitchBusy)
        return; // Keep the latest checkbox value; finish applies it next.
    QString gateway;
    if (enabled) {
        StoredServer profile;
        QString profileName = ui->serverList->currentText();
        if (profile.load(profileName) != 0)
            gateway = profile.get_server_gateway();
        if (gateway.isEmpty())
            gateway = ui->serverList->currentText();
        if (!gateway.isEmpty() && !gateway.contains("://"))
            gateway.prepend("https://");
    }
    m_killSwitchBusy = true;
    ui->killSwitchStatusLabel->setText(enabled ? Lang::t("Enabling protection…", "Включение блокировки…") : Lang::t("Disabling protection…", "Выключение блокировки…"));
    auto watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, enabled] {
        const auto error = watcher->result();
        watcher->deleteLater();
        m_killSwitchBusy = false;
        m_killSwitchError = error;
        if (ui->killSwitchCheckBox->isChecked() != enabled) {
            requestKillSwitch(ui->killSwitchCheckBox->isChecked());
            return;
        }
        const bool armed = m_killSwitch->isArmed();
        {
            QSignalBlocker blocker(ui->killSwitchCheckBox);
            ui->killSwitchCheckBox->setChecked(armed);
        }
        m_killSwitch->requestEnabled(armed);
        OcSettings settings;
        settings.setValue("Settings/killSwitch", armed);
        refreshKillSwitch();
        updateStatusHeader();
        if (m_connectAfterKillSwitch) {
            m_connectAfterKillSwitch = false;
            on_connectClicked();
        }
    });
    m_killSwitchOperation = QtConcurrent::run([this, enabled, gateway] {
        QString error;
        if (enabled)
            m_killSwitch->arm(QUrl(gateway), error);
        else
            m_killSwitch->disable(error);
        return error;
    });
    watcher->setFuture(m_killSwitchOperation);
}

// ---- The block outside the office ------------------------------------------

// A look at the network takes a moment and mostly ends where it began: what
// was on screen stays for the first three seconds of it.
void MainWindow::readOfficeStatus(const QJsonObject& status)
{
    using OfficeView::Place;
    constexpr int patienceMs = 3000;
    m_office = OfficeView::State::of(status);
    auto shown = m_office;
    if (m_office.place != Place::Checking) {
        m_checkTimer->stop();
        m_checkingLong = false;
    } else if (m_office.checkingMs >= patienceMs) {
        m_checkingLong = true;
    } else if (!m_checkingLong) {
        if (!m_checkTimer->isActive()) m_checkTimer->start(patienceMs - int(m_office.checkingMs));
        if (const auto& before = m_officeShown; before.inForce()) {
            shown.place = before.place; shown.why = before.why; shown.link = before.link;
            shown.until = before.until; shown.openReason = before.openReason; shown.portal = before.portal;
        }
    }
    // Signed in to the Wi-Fi: the next attempt of our own need not wait any longer.
    if (shown.signedIn() && !m_officeShown.signedIn() && m_recovering && m_reconnectTimer->isActive()) m_reconnectTimer->start(1000);
    // What was refused or failed in the network before is no news in this one.
    if (shown.place != m_officeShown.place) {
        m_requestError.clear();
        if (shown.place == Place::Office && m_shownStatus == STATUS_DISCONNECTED) showVpnError({});
    }
    m_officeShown = shown;
    // The choice of the person is on its way until a status carries it, or
    // until the service has answered and says otherwise.
    const bool busy = status.value("firewall").toObject().value("busy").toBool();
    if (m_office.mode == m_wantedMode || !m_office.available || (m_modeAnswered && !busy)) m_wantedMode.clear();
    syncOfficeChoice();
}

void MainWindow::followOffice()
{
    using OfficeView::Place;
    // The office needs no VPN. Neither does whoever has opened the internet by
    // hand, unless it was for the VPN: to sign in to a Wi-Fi network first, or
    // because it did not connect. There the attempts go on.
    const bool forVpn = m_office.openReason == QLatin1String("portal") || m_office.openReason == QLatin1String("vpn");
    const bool notNeeded = m_office.place == Place::Office || (m_office.openedByHand() && !forVpn);
    if (m_recovering && notNeeded) giveUpRecovery();
    if (m_dropHeld && !m_office.undecided()) {
        m_dropHeld = false;
        const QString error = std::exchange(m_heldError, {});
        if (!notNeeded) {
            if (!error.isEmpty()) showVpnError(error);
            connectionDropped();
        }
    }
    // A short look at the network does not take the question away.
    if (m_openDialog && !m_openDialog->isHidden() && !mayOpenByHand() && !m_office.undecided()) m_openDialog->reject();
    // The administrator may turn the mode on before this user has ever
    // connected. With the gateway known the service prepares the way to the
    // VPN while the network is still open.
    if (m_networkClient && m_office.mode == QLatin1String("outside") && m_gatewayHost.isEmpty() && !m_otherAccount && ui->serverList->currentIndex() >= 0)
        if (const auto gateway = selectedGateway(); !gateway.isEmpty() && gateway != m_hintedGateway) {
            m_hintedGateway = gateway;
            m_networkClient->request("office", {{"gateway", gateway}}, [](const QJsonObject&, const QString& error) {
                if (!error.isEmpty()) Logger::instance().addMessage(error);
            });
        }
    updateOutsidePanel();
}

// The line under the three positions. Empty when the firewall does not do
// what the mode says: then the words of the plain switch tell how it is.
QString MainWindow::officeLine(bool connected) const
{
    if (!m_office.available) return {};
    const auto line = OfficeView::line(m_officeShown, connected);
    if (m_officeShown.inForce())
        return m_officeShown.place != OfficeView::Place::Outside || m_confirmedArmed ? line : QString();
    if (!m_office.waiting) return m_confirmedArmed == (m_office.mode == QLatin1String("always")) ? line : QString();
    // "Always" was in force before and is until the office has been seen.
    return m_confirmedArmed ? Lang::t("On — no network without the VPN.", "Включено — без VPN сеть закрыта.") + QLatin1Char(' ') + line : line;
}

// Three positions in place of the switch, or only the name of a mode the
// administrator has set.
void MainWindow::syncOfficeChoice()
{
    const bool choice = m_office.available && !m_office.locked, named = m_office.available && m_office.locked;
    if (ui->officeChoice->isHidden() == choice || ui->officeModeText->isHidden() == named) {
        ui->officeChoice->setVisible(choice);
        ui->officeModeText->setVisible(named);
        ui->killSwitchCheckBox->setVisible(!m_office.available);
        ui->killSwitchLayout->setSpacing(choice || ui->killSwitchStatusFrame->property("problem").toBool() ? 6 : 2);
        fitWindowHeight();
    }
    const auto mode = m_wantedMode.isEmpty() ? m_office.mode : m_wantedMode;
    ui->officeChoice->setMode(mode);
    ui->officeChoice->setEnabled(!m_serviceLost);
    ui->officeModeText->setText(OfficeView::modeName(mode));
    ui->killSwitchTitleLabel->setToolTip(m_office.available ? OfficeView::modeHelp(mode) : ui->killSwitchCheckBox->toolTip());
}

void MainWindow::chooseMode(const QString& mode)
{
    closeKillSwitchConfirmation();
    const auto before = m_wantedMode.isEmpty() ? m_office.mode : m_wantedMode;
    // What is chosen already is sent again only when something went wrong with it.
    if (mode == before && !ui->killSwitchStatusFrame->property("problem").toBool()) return;
    QString reason;
    const bool off = mode == QLatin1String("never");
    if (off ? mode != before : killSwitchNeedsConfirmation(&reason)) {
        askKillSwitchConfirmation(reason, mode);
        return;
    }
    requestMode(mode);
}

void MainWindow::requestMode(const QString& mode)
{
    using Lang::t;
    if (!m_networkClient) return;
    m_commandError = {};
    m_requestError.clear();
    m_wantedMode = mode;
    m_modeAnswered = false;
    const int serial = ++m_modeSerial;
    QJsonObject command{{"mode", mode}};
    if (mode == QLatin1String("never")) {
        setKillSwitchStatus(t("Turning the block off…", "Выключение блокировки…"), false);
    } else {
        // With it the service finds the way to the VPN before it closes the rest.
        if (const auto gateway = selectedGateway(); !gateway.isEmpty() && !m_otherAccount) command.insert("gateway", gateway);
        const bool outside = mode == QLatin1String("outside");
        setKillSwitchStatus(outside ? t("Turning on the mode “Outside the office”…", "Включаем режим «Вне офиса»…")
                                    : t("Turning the block on…", "Включение блокировки…"), false);
        // Whoever has chosen it here needs no word about it from the small panel.
        if (outside) rememberExplained(m_explainedArrival);
    }
    syncOfficeChoice();
    syncTrayPanel();
    m_networkClient->request("office", command, [this, serial](const QJsonObject&, const QString& error) {
        if (serial != m_modeSerial) return; // another position was chosen since
        m_modeAnswered = true;
        if (error.isEmpty()) return;
        m_wantedMode.clear();
        syncOfficeChoice();
        commandRefused(error);
    });
}

// What was asked has been decided elsewhere meanwhile.
bool MainWindow::confirmationSettled(bool busy) const
{
    if (m_confirmMode.isEmpty()) return m_confirmedArmed || busy || m_office.available;
    return !m_office.available || m_office.locked || m_office.mode == m_confirmMode;
}

MainWindow::Leave MainWindow::leaveAction() const
{
    // An error of the firewall needs the stronger way out, in every mode.
    if (!m_officeShown.inForce() || m_firewallErrorLive) return Leave::TurnOff;
    return m_officeShown.place == OfficeView::Place::Opened ? Leave::CloseAgain : Leave::OpenForAWhile;
}

void MainWindow::leaveBlock()
{
    switch (leaveAction()) {
    case Leave::OpenForAWhile:
        openWithoutVpn();
        return;
    case Leave::CloseAgain:
        if (m_networkClient) m_networkClient->request("close", {}, [this](const QJsonObject&, const QString& error) {
            if (!error.isEmpty()) commandRefused(error);
        });
        return;
    case Leave::TurnOff:
        break;
    }
    // While the mode "outside the office" is chosen the service opens
    // everything for a day; of the other two this is the end.
    if (m_office.available && !m_office.locked && m_office.mode != QLatin1String("outside")) requestMode(QStringLiteral("never"));
    else toggleKillSwitch(false);
}

// Closed because of the network, open for a while already, or still not known
// after three seconds: nobody is kept waiting before a closed door.
bool MainWindow::mayOpenByHand() const
{
    using OfficeView::Place;
    return !m_serviceLost && m_shownStatus != STATUS_CONNECTED && (m_officeShown.place == Place::Outside
        || m_officeShown.openedByHand() || (m_officeShown.place == Place::Checking && m_checkingLong));
}

void MainWindow::openWithoutVpn()
{
    if (m_trayPanel) m_trayPanel->hide();
    if (!m_openDialog) {
        // Asked for from the icon it stands alone: a hidden window would take it along.
        m_openDialog = new OfficeOpenDialog(isVisible() && !isMinimized() ? this : nullptr);
        m_openDialog->setAttribute(Qt::WA_DeleteOnClose);
        if (m_office.openedByHand()) m_openDialog->choose(m_office.openReason);
        connect(m_openDialog, &OfficeOpenDialog::openWanted, this, &MainWindow::sendOpening);
    }
    m_openDialog->show();
    m_openDialog->raise();
    m_openDialog->activateWindow();
}

void MainWindow::sendOpening(const QString& reason, int minutes)
{
    if (!m_networkClient) return;
    m_networkClient->request("open", {{"minutes", minutes}, {"reason", reason}}, [this, reason](const QJsonObject&, const QString& error) {
        if (!error.isEmpty()) {
            Logger::instance().addMessage(error);
            if (m_openDialog) m_openDialog->setError(serviceErrorText(error));
            else commandRefused(error);
            return;
        }
        if (m_openDialog) m_openDialog->accept();
        if (reason != QLatin1String("portal")) return;
        // The Wi-Fi of a hotel answers any plain page with its own sign-in
        // page. The rules are loaded a moment after the answer of the service.
        QTimer::singleShot(1500, this, [this] {
            if (m_office.openedByHand()) QDesktopServices::openUrl(QUrl(Portal::address()));
        });
    });
}

void MainWindow::openForLogin() { sendOpening(QStringLiteral("portal"), PortalWords::minutes); }

// The window shows how it goes; without a server it says what to do.
void MainWindow::connectFromOutside()
{
    showMainWindow();
    if (selectedGateway().isEmpty()) return;
    // Signed in: from here on the internet is needed for the VPN only.
    if (m_office.signedIn() && m_networkClient) m_networkClient->request("close", {}, [](const QJsonObject&, const QString& error) {
        if (!error.isEmpty()) Logger::instance().addMessage(error);
    });
    QTimer::singleShot(0, this, &MainWindow::on_connectClicked);
}

// The window stops bringing the VPN back, without a word: an attempt it began
// by itself ends too, and with it any question for the password.
void MainWindow::giveUpRecovery()
{
    if (m_connectRequestPending) return; // the next status shows what became of it
    m_recovering = false;
    m_reconnectTimer->stop();
    if (m_shownStatus == STATUS_CONNECTING) {
        m_userDisconnect = true;
        cancelDialogsQuietly();
        if (m_networkClient) m_networkClient->request("disconnect");
    } else if (m_shownStatus == STATUS_DISCONNECTED) {
        showVpnError({});
        setSubtitle(restingSubtitle());
    }
}

// The person is looking at the window or at a dialog of it.
bool MainWindow::inFront() const
{
    if (!isVisible() || isMinimized()) return false;
    for (const QWidget* active = QApplication::activeWindow(); active; active = active->parentWidget())
        if (active == this) return true;
    return false;
}

// Each closed network is explained once, also when the application is started
// again there; and with that the mode itself needs no introduction any more.
void MainWindow::rememberExplained(const QString& arrival)
{
    OcSettings settings;
    if (arrival != m_explainedArrival) {
        m_explainedArrival = arrival;
        settings.setValue("Office/explainedArrival", arrival);
    }
    if (!m_introDone) {
        m_introDone = true;
        settings.setValue("Office/introduced", true);
    }
}

// The small panel next to the clock: what it has to say now, if anything. It
// is asked with every status, every two seconds, and needs no clock of its own.
void MainWindow::updateOutsidePanel()
{
    using OfficeView::Place;
    using Kind = OutsidePanel::Kind;
    if (qApp->property("previewMode").toBool()) return;
    // The day an OFF command opens for ends without a word, perhaps where it
    // began: what is closed then is explained once more.
    if (m_office.place == Place::Opened && !m_office.openedByHand() && !m_explainedArrival.isEmpty()) rememberExplained({});
    const auto onScreen = [this](const QString& topic) {
        return m_outsidePanel && m_outsidePanel->isVisible() && m_outsideTopic == topic;
    };
    Kind kind = Kind::Closed;
    QString topic, detail;
    int minutes = 2;
    // Nothing is explained while a VPN is up or on its way. Only the end of an
    // opening is announced also between two attempts of our own.
    const bool idle = m_shownStatus == STATUS_DISCONNECTED && !m_connectRequestPending && !m_recovering && !m_dropHeld;
    // A short look at the network changes nothing here either.
    if (idle && !m_serviceLost && m_office.place == Place::Checking && m_officeShown.place != Place::Checking) return;
    if (m_networkClient && !m_serviceLost && (idle || m_recovering)) {
        const qint64 left = m_office.until - QDateTime::currentSecsSinceEpoch();
        if (m_office.wantsLogin() && blockedNow()) {
            // Also between two attempts of our own: none of them can succeed here.
            kind = Kind::Login;
            topic = QStringLiteral("login ") + m_office.arrival;
        } else if (idle && m_office.signedIn() && left > 120) {
            kind = Kind::Done;
            topic = QStringLiteral("done ") + QString::number(m_office.until);
            detail = OfficeView::line(m_office, false);
        } else if (idle && m_office.place == Place::Outside && blockedNow()) {
            topic = m_office.arrival;
            if (topic == m_explainedArrival && !onScreen(topic)) topic.clear();
            // Which connection is in the way is what has to be known here.
            if (m_office.why.endsWith(QLatin1String("-connection"))) detail = OfficeView::subtitle(m_office);
        } else if (m_office.openedByHand() && left > 0 && left <= 120) {
            kind = Kind::Ending;
            topic = QStringLiteral("until ") + QString::number(m_office.until);
            if (topic == m_outsideClosed) topic.clear();
            minutes = left > 60 ? 2 : 1;
        } else if (idle && m_office.place == Place::Office && (!m_introDone || onScreen(QStringLiteral("intro")))) {
            kind = Kind::Intro;
            topic = QStringLiteral("intro");
        }
    }
    const bool iconPanel = m_trayPanel && m_trayPanel->isVisible(); // it stands in the same place
    const bool portal = kind == Kind::Login || kind == Kind::Done;
    if (portal) {
        // Each is said once. The window says it with a card of its own.
        if (topic == m_portalTold && !onScreen(topic)) topic.clear();
        else if (iconPanel || inFront()) { m_portalTold = topic; topic.clear(); }
    } else if (!topic.isEmpty() && kind == Kind::Closed && (iconPanel || inFront())) {
        // Whoever has one of these open reads the same there.
        rememberExplained(topic);
        topic.clear();
    } else if (iconPanel || (kind == Kind::Intro && inFront())) {
        topic.clear();
    }
    if (topic.isEmpty() || OutsidePanel::screenTaken()) {
        if (m_outsidePanel) m_outsidePanel->hide();
        return;
    }
    const bool there = onScreen(topic);
    outsidePanel()->setContent(kind, detail, minutes);
    if (there) return;
    m_outsideTopic = topic;
    if (portal) m_portalTold = topic;
    if (kind != Kind::Ending) rememberExplained(kind == Kind::Closed ? topic : kind == Kind::Login ? m_office.arrival : m_explainedArrival);
    m_outsidePanel->appear();
}

OutsidePanel* MainWindow::outsidePanel()
{
    if (m_outsidePanel) return m_outsidePanel;
    m_outsidePanel = new OutsidePanel;
    m_outsidePanel->icon = [this] { return m_trayIcon ? m_trayIcon->geometry() : QRect(); };
    connect(m_outsidePanel, &OutsidePanel::closedByPerson, this, [this] {
        m_outsideClosed = m_outsideTopic;
        m_outsideClosedAt = QDateTime::currentMSecsSinceEpoch();
    });
    connect(m_outsidePanel, &OutsidePanel::openWanted, this, &MainWindow::openWithoutVpn);
    connect(m_outsidePanel, &OutsidePanel::loginWanted, this, &MainWindow::openForLogin);
    connect(m_outsidePanel, &OutsidePanel::connectWanted, this, &MainWindow::connectFromOutside);
    return m_outsidePanel;
}

void MainWindow::showOfficeJournal(QWidget* parent)
{
    auto journal = new OfficeJournal(QStringLiteral("%1 %2").arg(QStringLiteral(APP_NAME), QStringLiteral(PROJECT_VERSION)), parent);
    journal->setAttribute(Qt::WA_DeleteOnClose);
    journal->setModal(true);
    journal->show();
    if (!m_networkClient) return;
    m_networkClient->request("office-journal", {}, [output = QPointer<OfficeJournal>(journal)](const QJsonObject& result, const QString& error) {
        if (!output) return;
        if (error.isEmpty()) output->setEntries(result.value("entries").toArray());
        else output->setError(serviceErrorText(error));
    });
}

void MainWindow::refreshKillSwitch()
{
    if (!m_killSwitch || m_killSwitchBusy)
        return;
    if (qApp->property("previewMode").toBool()) {
        ui->killSwitchCheckBox->setEnabled(false);
        ui->killSwitchStatusLabel->setText(Lang::t("Preview — connection and firewall controls are disabled.", "Просмотр интерфейса — сеть не изменяется."));
        return;
    }
    ui->killSwitchCheckBox->setEnabled(true);
    QString text;
    QString detail = m_killSwitchError;
    if (m_killSwitch->isArmed()) {
        if (detail.isEmpty()) {
            text = m_killSwitch->hasTunnel()
                ? Lang::t("Protected — traffic outside this VPN is blocked.", "Включено — сеть доступна только через этот VPN.")
                : Lang::t("Internet blocked — connect to VPN or turn off Kill switch.", "Интернет заблокирован. Подключите VPN или выключите блокировку.");
        }
    } else if (detail.isEmpty()) {
        text = ui->killSwitchCheckBox->isChecked()
            ? Lang::t("Protection has not been armed. Re-enable Kill switch to retry.", "Блокировка не включилась. Переключите её ещё раз, чтобы повторить.")
            : Lang::t("Off — internet access is allowed without VPN.", "Выключено — интернет работает и без VPN.");
    }
    if (!detail.isEmpty())
        text = Lang::t("Protection not confirmed: %1", "Состояние защиты не подтверждено: %1").arg(detail);
    ui->killSwitchStatusLabel->setText(text);
    ui->killSwitchStatusLabel->setToolTip(text);
    ui->killSwitchStatusLabel->setAccessibleDescription(text);
    updateStatusHeader();
}

void MainWindow::checkLatestVersion() const
{
    QNetworkRequest req(QUrl(APP_LATEST_RELEASE_URL));

    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);

    connect(manager, &QNetworkAccessManager::finished,
            this, &MainWindow::gotLatestVersion);

    Logger::instance().addMessage(QObject::tr("Checking for current version"));
    manager->get(req);
}

void MainWindow::tryCheckLatestVersion()
{
    if (qApp->property("previewMode").toBool() || m_networkClient
        || (m_killSwitch && m_killSwitch->isArmed()))
        return;
    time_t now = time(0);

    // Check during start up only a time every a few days to avoid
    // overloading the server.
    if (last_check_time == 0) {
        OcSettings settings;
        last_check_time = settings.value("Settings/last-check-time").toLongLong();
    }

    if (now - last_check_time < 5*86400) {
        Logger::instance().addMessage(QObject::tr("Skipping automatic check for current version"));
        return;
    }

    checkLatestVersion();
}

void MainWindow::gotLatestVersion(QNetworkReply *reply)
{
    QString version;
    version = reply->rawHeader("Location");

    Logger::instance().addMessage(QObject::tr("Version location: %1").arg(version));

    if (version.isEmpty() != true) {
        qsizetype n=version.lastIndexOf("/");
        if (n != -1) {
            // skip '/v'
            this->latest_version = version.mid(n+2);
            Logger::instance().addMessage(QObject::tr("Latest available version is %1, current %2").arg(this->latest_version).arg(INTERNAL_PROJECT_VERSION));

            if (m_trayIcon && m_trayIcon->supportsMessages() && latest_version.compare(INTERNAL_PROJECT_VERSION) != 0) {
                m_trayIcon->showMessage(Lang::t("New version available", "Доступна новая версия"), Lang::t("%1 version %2 is available!", "Доступна версия %2 приложения %1.").arg(QLatin1String(PRODUCT_NAME_SHORT)).arg(this->latest_version));
            }
        } else {
            Logger::instance().addMessage(QObject::tr("Unable to identify current version from %1").arg(version));
        }
    } else {
        Logger::instance().addMessage(QObject::tr("Unable to identify current version: %1").arg(reply->errorString()));
    }

    emit version_download_completed_sig();
    reply->deleteLater();
}

void MainWindow::vpn_status_changed(int connected)
{
    emit vpn_status_changed_sig(connected);
}

void MainWindow::vpn_status_changed(int connected, QString& dns, QString& ip, QString& ip6, QString& cstp_cipher, QString& dtls_cipher)
{
    this->dns = dns;
    this->ip = ip;
    this->ip6 = ip6;
    this->dtls_cipher = dtls_cipher;
    this->cstp_cipher = cstp_cipher;

    emit vpn_status_changed_sig(connected);
}

QString MainWindow::normalize_byte_size(uint64_t bytes)
{
    const unsigned unit = 1024; // TODO: add support for SI units? (optional)
    if (bytes < unit) {
        return QString("%1 B").arg(QString::number(bytes));
    }
    const int exp = static_cast<int>(std::log(bytes) / std::log(unit));
    static const char suffixChar[] = "KMGTPE";
    return QString("%1 %2B").arg(QString::number(bytes / std::pow(unit, exp), 'f', 3)).arg(suffixChar[exp - 1]);
}

void MainWindow::statsChanged(QString tx, QString rx, QString dtls)
{
    ui->downloadLabel->setText(rx);
    ui->uploadLabel->setText(tx);
    ui->cipherDTLSLabel->setText(dtls);
    updateDetails();
}

void MainWindow::updateStats(const struct oc_stats* stats, QString dtls)
{
    emit stats_changed_sig(
        normalize_byte_size(stats->tx_bytes),
        normalize_byte_size(stats->rx_bytes),
        dtls);
}

#define PREFIX "server:" // LCA: remove this...
void MainWindow::reload_settings()
{
    ui->serverList->clear();
    if (m_trayIcon) {
        m_trayIconMenuConnections->clear();
    }

    OcSettings settings;
    for (const auto& key : settings.allKeys()) {
        if (key.startsWith(PREFIX) && key.endsWith("/server")) {
            QString str{ key };
            str.remove(0, sizeof(PREFIX) - 1); /* remove prefix */
            str.remove(str.size() - 7, 7); /* remove /server suffix */
            ui->serverList->addItem(str);

            if (m_trayIcon) {
                QAction* act = m_trayIconMenuConnections->addAction(str);
                connect(act, &QAction::triggered, [act, this]() {
                    int idx = ui->serverList->findText(act->text());
                    if (idx != -1) {
                        ui->serverList->setCurrentIndex(idx);
                        on_connectClicked();
                    }
                });
            }
        }
    }
    refreshServerHosts();
    updateServerList();
}

// The sidebar marks the server the kill switch protects; for that every row
// knows the host of its gateway.
void MainWindow::refreshServerHosts()
{
    OcSettings settings;
    for (int row = 0; row < ui->serverList->count(); ++row) {
        QString gateway = settings.value(QStringLiteral(PREFIX) + ui->serverList->itemText(row) + "/server").toString();
        if (!gateway.isEmpty() && !gateway.contains("://")) gateway.prepend("https://");
        ui->serverList->setItemData(row, QUrl(gateway).host(), ServerListView::HostRole);
    }
}

// Makes the named server the chosen one. The selector is editable, and for an
// editable selector setCurrentText() only fills in the text: the chosen row,
// which the sidebar shows, would stay where it was.
void MainWindow::chooseServer(const QString& name)
{
    const int row = ui->serverList->findText(name);
    if (row >= 0) ui->serverList->setCurrentIndex(row);
    else ui->serverList->setEditText(name);
}

// The list follows the selector: the same servers, the same chosen one.
void MainWindow::syncServerSelection()
{
    auto view = ui->serverListView;
    const int row = ui->serverList->currentIndex();
    const QModelIndex index = row >= 0 ? view->model()->index(row, view->modelColumn()) : QModelIndex();
    if (view->currentIndex() != index) {
        QSignalBlocker blocker(view->selectionModel());
        view->setCurrentIndex(index);
    }
    // With its signals blocked the view does not follow the choice by itself.
    if (index.isValid()) view->scrollTo(index);
    view->viewport()->update();
}

void MainWindow::updateServerList()
{
    const bool empty = ui->serverList->count() == 0;
    ui->serversEmptyLabel->setVisible(empty);
    ui->serverListView->setVisible(!empty);
    syncServerSelection();
    updateStatusHeader();
}

void MainWindow::connectToServer(int row)
{
    if (row < 0 || row >= ui->serverList->count()) return;
    // Under a running session the choice of server is fixed.
    if (!ui->serverList->isEnabled() || m_shownStatus != STATUS_DISCONNECTED) return;
    ui->serverList->setCurrentIndex(row);
    on_connectClicked();
}

// What the old "⋯" button offered, now for the row it is opened on: connect or
// disconnect, the settings of the server (its name is changed there), removal,
// and adding another server.
QMenu* MainWindow::serverMenu(int row)
{
    using Lang::t;
    auto menu = new QMenu(this);
    menu->setObjectName("serverMenu");
    const bool valid = row >= 0 && row < ui->serverList->count();
    const bool chosen = valid && row == ui->serverList->currentIndex();
    const bool session = !ui->serverList->isEnabled(); // connecting, connected or disconnecting
    if (valid) {
        if (chosen && session) {
            auto stop = menu->addAction(m_shownStatus == STATUS_CONNECTING ? t("Cancel", "Отменить")
                                                                           : t("Disconnect", "Отключиться"));
            stop->setObjectName("serverMenuDisconnect");
            stop->setEnabled(m_shownStatus != STATUS_DISCONNECTING);
            connect(stop, &QAction::triggered, this, &MainWindow::on_disconnectClicked);
        } else {
            auto start = menu->addAction(t("Connect", "Подключиться"));
            start->setObjectName("serverMenuConnect");
            start->setEnabled(!session);
            connect(start, &QAction::triggered, this, [this, row] { connectToServer(row); });
        }
        menu->addSeparator();
        // The settings and the removal work on the chosen server, so the row is chosen first.
        const auto choose = [this, row] {
            if (ui->serverList->isEnabled()) ui->serverList->setCurrentIndex(row);
            return ui->serverList->currentIndex() == row;
        };
        auto type = menu->addMenu(t("Connection type", "Тип подключения"));
        type->setObjectName("serverMenuType");
        type->menuAction()->setObjectName("serverMenuType");
        type->setEnabled(!session);
        fillTypeMenu(type, ui->serverList->itemText(row));
        auto edit = menu->addAction(t("Server settings…", "Настройки сервера…"));
        edit->setObjectName("serverMenuSettings");
        edit->setEnabled(chosen || !session);
        connect(edit, &QAction::triggered, this, [this, choose] { if (choose()) ui->actionEditSelectedProfile->trigger(); });
        auto remove = menu->addAction(t("Remove the server…", "Удалить сервер…"));
        remove->setObjectName("serverMenuRemove");
        remove->setEnabled(chosen || !session);
        connect(remove, &QAction::triggered, this, [this, choose] { if (choose()) ui->actionRemoveSelectedProfile->trigger(); });
        menu->addSeparator();
    }
    menu->addAction(ui->actionNewProfile);
    menu->addAction(ui->actionNewProfileAdvanced);
    return menu;
}

void MainWindow::showServerMenu(const QModelIndex& index, const QPoint& position)
{
    auto menu = serverMenu(index.isValid() ? index.row() : -1);
    menu->setAttribute(Qt::WA_DeleteOnClose);
    menu->popup(position);
}

void MainWindow::refreshConnectAvailability()
{
    // An editable gateway is a valid quick-connect entry even when the combo
    // has no saved item/current index. Do not disturb Cancel/Disconnect while
    // a service session or local worker is active.
    if (m_networkClient && (m_connectRequestPending || m_remoteVpnState == STATUS_CONNECTING
            || m_remoteVpnState == STATUS_CONNECTED || m_remoteVpnState == STATUS_DISCONNECTING))
        return;
    if (!m_networkClient && (cmd_fd != INVALID_SOCKET || futureWatcher.isRunning()))
        return;
    ui->connectionButton->setEnabled(!qApp->property("previewMode").toBool()
        && !ui->serverList->currentText().trimmed().isEmpty());
}

void MainWindow::changeStatus(int val)
{
    m_shownStatus = val;
    // Runs after the branch below has updated the controls.
    const auto refreshHeader = qScopeGuard([this] { updateDetails(); updateStatusHeader(); });
    if (val == STATUS_CONNECTED) {
        signInSucceeded();
        if (m_recovering && !m_noData)
            notify(Lang::t("VPN is back", "VPN восстановлен"),
                Lang::t("Connected to %1", "Подключено к %1").arg(ui->serverList->currentText()), false);
        m_wasConnected = !m_otherAccount;
        m_recovering = false;
        m_dropHeld = false; m_heldError.clear();
        m_reconnectAttempts = 0;
        if (m_reconnectTimer) m_reconnectTimer->stop();
        // A successful connection answers whatever the last firewall command left on screen.
        m_commandError = {};
        m_requestError.clear();
        closeKillSwitchConfirmation();
        if (!m_connectedAt) m_connectedAt = QDateTime::currentMSecsSinceEpoch();

        ui->serverList->setEnabled(false);

        if (m_trayIcon) {
            m_trayIconMenuConnections->setEnabled(false);
            m_disconnectAction->setEnabled(true);
        }

        setActionText(Lang::t("Disconnect", "Отключиться"));

        showAssigned();

        timer->start(UPDATE_TIMER);

        if (this->minimize_on_connect && !m_noData && !m_otherAccount) { // a window that has something to say stays
            if (m_trayIcon) {
                hide();
                m_trayIcon->showMessage(Lang::t("Connected", "Подключено"),
                    Lang::t("You are connected to %1", "Вы подключены к %1").arg(ui->serverList->currentText()),
                    QSystemTrayIcon::Information,
                    10000);
            } else {
                this->setWindowState(Qt::WindowMinimized);
            }
        }

        if (m_trayIcon) {
            m_trayIcon->setToolTip(Lang::t("Connected to %1", "Подключено к %1").arg(ui->serverList->currentText()));
        }
    } else if (val == STATUS_CONNECTING) {
        if (m_signIn.active) m_signIn.started = true;
        clearAssigned(); // of a connection that was up until now

        // The icon itself follows the state in updateStatusHeader().
        if (m_trayIcon)
            m_trayIcon->setToolTip(m_otherAccount ? OtherAccount::text(false)
                : Lang::t("Connecting to %1", "Подключение к %1").arg(ui->serverList->currentText()));

        ui->serverList->setEnabled(false);

        if (m_trayIcon) {
            m_trayIconMenuConnections->setEnabled(false);
            m_disconnectAction->setEnabled(true);
        }

        setActionText(Lang::t("Cancel", "Отменить"));

        disconnect(ui->connectionButton, &QPushButton::clicked,
            this, &MainWindow::on_connectClicked);
        connect(ui->connectionButton, &QPushButton::clicked,
            this, &MainWindow::on_disconnectClicked,
            Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));
    } else if (val == STATUS_DISCONNECTED) {
        // The Connect this state ends; one that was only just requested is not over.
        if (m_signIn.started) endSignIn();
        m_connectedAt = 0;
        if (this->timer->isActive()) {
            timer->stop();
        }
        cmd_fd = INVALID_SOCKET;

        clearAssigned();
        Logger::instance().addMessage(QObject::tr("Disconnected"));

        ui->serverList->setEnabled(true);

        if (m_trayIcon) {
            m_trayIconMenuConnections->setEnabled(true);
            m_disconnectAction->setEnabled(false);
        }

        ui->connectionButton->setEnabled(true);
        setActionText(Lang::t("Connect", "Подключиться"));

        if (m_trayIcon) m_trayIcon->setToolTip(Lang::t("Not connected", "Не подключено"));
        disconnect(ui->connectionButton, &QPushButton::clicked,
            this, &MainWindow::on_disconnectClicked);
        connect(ui->connectionButton, &QPushButton::clicked,
            this, &MainWindow::on_connectClicked,
            Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));

        refreshConnectAvailability();
        {
            // Ended by itself — after having been up, or during our own attempt
            // to bring it back — and not because the user said so.
            const bool dropped = (m_wasConnected || m_recovering) && !m_userDisconnect && !m_quitRequested;
            m_wasConnected = false;
            if (dropped) QTimer::singleShot(0, this, &MainWindow::connectionDropped);
            else if (m_userDisconnect) m_recovering = false;
        }
        emit readyToShutdown();
    } else if (val == STATUS_DISCONNECTING) {
        ui->connectionButton->setEnabled(false);

        if (m_trayIcon)
            m_trayIcon->setToolTip(m_otherAccount ? Lang::t("Disconnecting…", "Отключение…")
                : Lang::t("Disconnecting from %1", "Отключение от %1").arg(ui->serverList->currentText()));
    } else {
        qDebug() << "TODO: was is das?";
    }
}

static void main_loop(VpnInfo* vpninfo, MainWindow* m)
{
    m->vpn_status_changed(STATUS_CONNECTING);

    bool pass_was_empty;
    bool reset_password = false;
    pass_was_empty = vpninfo->ss->get_password().isEmpty();

    QString ip, ip6, dns, cstp, dtls;

    int ret = 0;
    bool retry = false;
    int retries = 2;
    do {
        retry = false;
        ret = vpninfo->connect();
        if (ret != 0) {
            if (vpninfo->killSwitchFailed)
                goto fail;
            if (retries-- <= 0)
                goto fail;

            QString oldpass, oldgroup;
            if (pass_was_empty != true) {
                /* authentication failed in batch mode? switch to non
                 * batch and retry */
                oldpass = vpninfo->ss->get_password();
                oldgroup = vpninfo->ss->get_groupname();
                vpninfo->ss->clear_password();
                vpninfo->ss->clear_groupname();
                retry = true;
                reset_password = true;
                Logger::instance().addMessage(QObject::tr("Authentication failed in batch mode, retrying with batch mode disabled"));
                vpninfo->reset_vpn();
                continue;
            }

            /* if we didn't manage to connect on a retry, the failure reason
             * may not have been a changed password, reset it */
            if (reset_password == true) {
                vpninfo->ss->set_password(oldpass);
                vpninfo->ss->set_groupname(oldgroup);
            }

            Logger::instance().addMessage(vpninfo->last_err);
            goto fail;
        }

    } while (retry == true);

    vpninfo->get_info(dns, ip, ip6);
    vpninfo->get_cipher_info(cstp, dtls);
    vpninfo->ss->save();
    vpninfo->mainloop();

fail: // LCA: drop this 'goto' and optimize values...
    if (ret != 0 && !vpninfo->last_err.isEmpty())
        m->connectionError(vpninfo->last_err);
    if (vpninfo->killSwitch) {
        QString error;
        if (!vpninfo->killSwitch->lockTunnel(error))
            m->killSwitchError(error);
    }
    m->vpn_status_changed(STATUS_DISCONNECTED);

    delete vpninfo;
}

// Quit must not depend on a disconnect that cannot be confirmed: when the
// service does not answer, the application still exits.
void MainWindow::quitAfterDisconnect()
{
    m_quitRequested = true;
    connect(this, &MainWindow::readyToShutdown, qApp, &QApplication::quit, Qt::UniqueConnection);
    on_disconnectClicked();
}

// Quitting ends the VPN session and leaves the block where it is: from that
// moment nothing passes until the application is started again. Said once, in
// the path every Quit command takes (the application menu of macOS shows its
// own "Quit" caption, so the caption of the action cannot say it there).
bool MainWindow::confirmQuitWhileBlocked()
{
    using Lang::t;
    // The VPN of another account stays: nothing changes for the network.
    if (!blockArmed() || m_serviceLost || m_quitRequested || m_otherAccount || qApp->property("previewMode").toBool()) return true;
    // The words name the button that is there: see leaveAction().
    const bool byNetwork = m_officeShown.inForce() && leaveAction() != Leave::TurnOff;
    QMessageBox box(isVisible() ? this : nullptr);
    box.setObjectName("quitWhileBlockedBox");
    box.setIcon(QMessageBox::Warning);
    box.setWindowTitle(qApp->applicationName());
    box.setText(t("The block stays on after you quit.", "После выхода блокировка останется включённой."));
    box.setInformativeText(!byNetwork ? t(
        "The VPN will be disconnected, and the network stays closed until you start the application and connect again. "
        "To open the network, cancel and press “Turn the block off” first.",
        "VPN отключится, а сеть останется закрытой, пока вы снова не запустите приложение и не подключитесь. "
        "Чтобы открыть сеть, нажмите «Отмена» и сначала снимите блокировку.")
        : m_shownStatus == STATUS_CONNECTED ? t(
        "The VPN will be disconnected, and the internet stays closed until you connect again or are back on the office network.",
        "VPN отключится, и интернет будет закрыт, пока вы не подключитесь снова или не вернётесь в офисную сеть.")
        : t("The internet stays closed until you connect to the VPN or are back on the office network. "
        "To open it for a while, cancel and press “Open without VPN…”.",
        "Интернет останется закрытым, пока вы не подключитесь к VPN или не вернётесь в офисную сеть. "
        "Чтобы открыть его на время, нажмите «Отмена», затем «Открыть без VPN…»."));
    auto quit = box.addButton(t("Quit", "Выйти"), QMessageBox::AcceptRole);
    quit->setObjectName("quitWhileBlockedQuit");
    auto cancel = box.addButton(t("Cancel", "Отмена"), QMessageBox::RejectRole);
    cancel->setObjectName("quitWhileBlockedCancel");
    box.setDefaultButton(quit);
    box.setEscapeButton(cancel);
    box.exec();
    return box.clickedButton() == quit;
}

void MainWindow::cancelDialogsQuietly()
{
    const QScopedValueRollback<bool> byCode(m_dialogsCancelledByCode, true);
    emit cancelAuthDialogs();
    // A confirmation the system store is still showing no longer has a
    // question to answer: whatever it returns is dropped.
    if (!m_signIn.reading.isEmpty()) {
        const QString challenge = m_signIn.reading;
        m_signIn.reading.clear();
        // Its prompt goes off the screen too, where the system lets it go.
        // The store answers "not confirmed" for it; with `reading` empty
        // that answer is dropped like any late one.
        SecretStore::cancelReads();
        answerAuth(challenge, false, {});
    }
}

// ---- Signing in ------------------------------------------------------------

void MainWindow::wipe(QString& secret)
{
    secret.fill(QChar(0)); // detaches first if shared, then overwrites our buffer
    secret.clear();
}

// The service names the field since 1.4; an older one is known by the title
// it gives the question (vpninfo.cpp).
bool MainWindow::isUsernamePrompt(const QJsonObject& event)
{
    if (event.value("secret").toBool() || !event.value("choices").toArray().isEmpty()) return false;
    return event.value("field").toString() == QLatin1String("username")
        || event.value("title").toString() == QStringLiteral("Логин VPN");
}

void MainWindow::beginSignIn(const QString& server, const QUrl& gateway, const QString& username)
{
    endSignIn();
    m_signIn.active = true;
    m_signIn.serial = ++m_signInSerial;
    m_signIn.server = server;
    m_signIn.host = gateway.host().toLower();
    m_signIn.port = gateway.port(443);
    m_signIn.profileUser = username;
    m_passwordNote.clear();
}

// The Connect is over, one way or the other. Nothing typed outlives it.
void MainWindow::endSignIn()
{
    wipe(m_signIn.pending);
    // A confirmation still on screen has nothing left to confirm.
    const bool reading = !m_signIn.reading.isEmpty();
    m_signIn = {};
    if (reading) SecretStore::cancelReads();
}

QString MainWindow::signInUser() const
{
    return m_signIn.typedUser.isEmpty() ? m_signIn.profileUser : m_signIn.typedUser;
}

// The offer is made for the first secret of a Connect of a saved server and
// for a retry of that same field (handleAuthEvent decides which question it
// is), when it is known whose password it is and there is a store to keep it in.
bool MainWindow::mayOfferToRemember() const
{
    return m_signIn.active && !m_signIn.host.isEmpty() && !m_signIn.server.isEmpty()
        && !signInUser().trimmed().isEmpty() && SecretStore::available();
}

void MainWindow::forgetStoredPassword()
{
    if (!m_signIn.storedSent || m_signIn.storedForgotten) return;
    m_signIn.storedForgotten = true;
    SecretStore::remove(m_signIn.host, m_signIn.port, m_signIn.storedUser);
    StoredServer::set_password_remembered(m_signIn.server, false);
    m_signIn.note = SavedPassword::rejectedNote();
    Logger::instance().addMessage(QStringLiteral("The saved VPN password was not accepted by the server and was removed from the system store."));
}

// How a failed sign-in ended, by the error the service sent for it. A lost
// connection or a broken answer after the form says nothing about the
// password, and a remembered one must outlive it. The service names the two
// cases with a code: "auth-refused" when the server turned the sign-in down,
// another code ("auth-interrupted") for everything else. A service that sends
// no code at all is an older one; its text is the same for both cases, and
// there a password that may have been refused is not sent a second time.
bool MainWindow::signInWasRefused(const QString& code, const QString& message)
{
    if (!code.isEmpty()) return code == QLatin1String("auth-refused");
    return message.startsWith(QLatin1String("VPN authentication did not complete"));
}

void MainWindow::signInRefused()
{
    // What was typed first was not accepted: none of it is remembered.
    wipe(m_signIn.pending);
    forgetStoredPassword();
}

// "connected": the user name that worked is kept in the profile, and the
// password too if that was asked for - under the gateway and the user name of
// this Connect.
void MainWindow::signInSucceeded()
{
    if (!m_signIn.active) return;
    // The typed password leaves the record of the Connect before that record
    // is copied, so there is one buffer of it and it is wiped on the way out.
    QString password;
    password.swap(m_signIn.pending);
    const auto done = qScopeGuard([&password] { wipe(password); });
    const SignIn attempt = m_signIn;
    endSignIn();
    // The profile may have been edited or removed while the connection was
    // being made; then it is no longer the server this sign-in belongs to.
    const auto profile = SavedPassword::ofProfile(attempt.server);
    if (profile.server.isEmpty() || profile.host != attempt.host || profile.port != attempt.port
        || profile.username != attempt.profileUser)
        return;
    const QString user = attempt.typedUser.isEmpty() ? attempt.profileUser : attempt.typedUser;
    if (!attempt.typedUser.isEmpty() && attempt.typedUser != attempt.profileUser) {
        // Another user name from now on: a password remembered for the former one goes.
        if (!attempt.profileUser.trimmed().isEmpty() && StoredServer::password_remembered(attempt.server))
            SavedPassword::forget({attempt.server, attempt.host, attempt.port, attempt.profileUser});
        StoredServer::remember_username(attempt.server, attempt.typedUser);
    }
    if (password.isEmpty() || user.trimmed().isEmpty()) return;
    QString detail;
    if (SecretStore::save(attempt.host, attempt.port, user, password, &detail)) {
        StoredServer::set_password_remembered(attempt.server, true);
    } else {
        // Not remembered, and that is all: the connection is up. The person
        // is told in plain words; what the store said (a code) is for the log.
        StoredServer::set_password_remembered(attempt.server, false);
        if (!detail.isEmpty())
            Logger::instance().addMessage(QStringLiteral("The system store did not keep the VPN password: %1").arg(detail.left(200)));
        notify(Lang::t("The password was not saved", "Пароль не сохранён"),
            Lang::t("The system store did not accept it. It will be asked for at the next connection.",
                "Системное хранилище его не приняло. При следующем подключении пароль спросят снова."), false);
    }
}

void MainWindow::answerAuth(const QString& challenge, bool accepted, const QString& answer)
{
    if (!m_networkClient) return;
    m_networkClient->request("auth", {{"challenge", challenge}, {"accepted", accepted},
        {"answer", accepted ? answer : QString()}});
}

// The service names its questions in one language; the window shows them in
// the chosen one. A title it does not know is shown as received.
static QString authTitle(const QString& title)
{
    static const struct { const char* sent; const char* english; } known[] = {
        {"Логин VPN", "VPN user name"},
        {"Пароль VPN", "VPN password"},
        {"Группа доступа VPN", "VPN access group"},
        {"Выбор параметра VPN", "VPN option"},
        {"Дополнительные данные VPN", "More VPN sign-in data"},
    };
    if (Lang::russian()) return title;
    for (const auto& item : known)
        if (title == QString::fromUtf8(item.sent)) return QString::fromLatin1(item.english);
    return title;
}

// One field of the sign-in at a time, as the service asks for it.
void MainWindow::handleAuthEvent(const QJsonObject& event)
{
    const bool choice = !event.value("choices").toArray().isEmpty();
    const bool secret = !choice && event.value("secret").toBool();
    const bool username = isUsernamePrompt(event);
    // The user name asked again after a secret was sent: the form came back.
    if (m_signIn.active && username && m_signIn.secretAnswered) signInRefused();
    if (!secret) { showInputPrompt(event, username); return; }
    if (!m_signIn.active) { showSecretPrompt(event, false); return; }

    const QString label = event.value("label").toString();
    if (++m_signIn.secrets > 1) {
        // The same field once more is a retry: what was sent was not
        // accepted, and what is typed now may be remembered in its place.
        // Any other secret is a one-time code or the like and is never
        // offered to be remembered. Neither is answered from the store.
        const bool retry = label == m_signIn.firstSecretLabel;
        if (retry) signInRefused();
        showSecretPrompt(event, retry && mayOfferToRemember());
        return;
    }
    m_signIn.firstSecretLabel = label;
    const QString user = signInUser();
    if (!SavedPassword::stored({m_signIn.server, m_signIn.host, m_signIn.port, user})) {
        showSecretPrompt(event, mayOfferToRemember());
        return;
    }
    // A password is remembered for this gateway and this user. The system
    // asks the person to confirm; the window stays in use meanwhile.
    const QString challenge = event.value("challenge").toString();
    const quint64 serial = m_signIn.serial;
    m_signIn.reading = challenge;
    const QPointer<MainWindow> self(this);
    // The prompt belongs to this window, which stays where it is; the small
    // panel next to the clock hides as soon as something else gets the focus.
    SecretStore::read(m_signIn.host, m_signIn.port, user, this, SavedPassword::confirmationReason(m_signIn.server),
        [self, serial, challenge, user, event](SecretStore::Result result, QString password, QString detail) {
            if (!self || !self->m_signIn.active || self->m_signIn.serial != serial
                || self->m_signIn.reading != challenge) {
                wipe(password); // cancelled or over meanwhile
                return;
            }
            auto& attempt = self->m_signIn;
            attempt.reading.clear();
            if (result == SecretStore::Result::Ok && !password.isEmpty()) {
                attempt.storedSent = true;
                attempt.storedUser = user;
                attempt.secretAnswered = true;
                self->answerAuth(challenge, true, password);
                wipe(password);
                return;
            }
            wipe(password);
            // Not confirmed, or the store failed: the password is typed as
            // usual. What is stored stays as it is.
            if (result == SecretStore::Result::Failed)
                Logger::instance().addMessage(QStringLiteral("The system store did not return the saved VPN password: %1")
                    .arg(detail.left(200)));
            self->showSecretPrompt(event, self->mayOfferToRemember());
        });
}

// A user name, another text or a choice: the plain input window.
void MainWindow::showInputPrompt(const QJsonObject& event, bool username)
{
    auto dialog = new QInputDialog(this);
    dialog->setWindowTitle(authTitle(event.value("title").toString()));
    dialog->setWindowModality(Qt::NonModal);
    // In the language of the interface, as in the password window: no Qt
    // translation is installed, so the defaults would stay English.
    dialog->setOkButtonText(Lang::t("OK", "OK"));
    dialog->setCancelButtonText(Lang::t("Cancel", "Отмена"));
    const auto label = event.value("label").toString();
    const auto message = event.value("message").toString();
    QString text = (message.isEmpty() ? label : message + "\n\n" + label).toHtmlEscaped();
    if (m_signIn.active && !m_signIn.note.isEmpty()) {
        text = m_signIn.note.toHtmlEscaped() + QStringLiteral("<br><br>") + text.replace(QLatin1Char('\n'), QStringLiteral("<br>"));
        m_signIn.note.clear();
    }
    dialog->setLabelText(text);
    QStringList choices;
    for (const auto& choice : event.value("choices").toArray()) choices << choice.toString();
    if (!choices.isEmpty()) {
        dialog->setComboBoxItems(choices); dialog->setComboBoxEditable(false);
    } else {
        dialog->setTextEchoMode(QLineEdit::Normal);
        // The name that will be sent is shown, to be kept or corrected.
        if (username && m_signIn.active) dialog->setTextValue(signInUser());
    }
    const quint64 serial = m_signIn.active ? m_signIn.serial : 0;
    const QString challenge = event.value("challenge").toString();
    ++m_authOpen;
    connect(this, &MainWindow::cancelAuthDialogs, dialog, &QDialog::reject);
    connect(dialog, &QDialog::finished, this, [this, dialog, challenge, username, serial](int result) {
        --m_authOpen;
        const bool accepted = result == QDialog::Accepted;
        // Closing the sign-in window is the user's "no": do not ask again by ourselves.
        // Of a connection that is being made again it is only a "not this way".
        if (!accepted && !m_dialogsCancelledByCode && !m_linkLost) m_userDisconnect = true;
        const QString answer = accepted ? dialog->textValue() : QString();
        if (username) m_reportMemory.vpnUser(answer);
        if (accepted && username && serial && m_signIn.active && m_signIn.serial == serial)
            m_signIn.typedUser = answer.left(1024);
        answerAuth(challenge, accepted, answer);
        dialog->setTextValue({}); dialog->deleteLater();
    });
    dialog->show();
}

// A password or another secret. `offerRemember`: with "Remember the password".
void MainWindow::showSecretPrompt(const QJsonObject& event, bool offerRemember)
{
    const auto label = event.value("label").toString();
    const auto message = event.value("message").toString();
    QString note;
    if (m_signIn.active) { note = m_signIn.note; m_signIn.note.clear(); }
    auto dialog = new SecretPrompt(authTitle(event.value("title").toString()),
        message.isEmpty() ? label : message + "\n\n" + label, offerRemember, note, this);
    const quint64 serial = m_signIn.active ? m_signIn.serial : 0;
    const QString challenge = event.value("challenge").toString();
    ++m_authOpen;
    connect(this, &MainWindow::cancelAuthDialogs, dialog, &QDialog::reject);
    connect(dialog, &QDialog::finished, this, [this, dialog, challenge, serial](int result) {
        --m_authOpen;
        const bool accepted = result == QDialog::Accepted;
        // Closing the sign-in window is the user's "no": do not ask again by ourselves.
        // Of a connection that is being made again it is only a "not this way".
        if (!accepted && !m_dialogsCancelledByCode && !m_linkLost) m_userDisconnect = true;
        QString answer = dialog->takeSecret();
        if (accepted && serial && m_signIn.active && m_signIn.serial == serial) {
            m_signIn.secretAnswered = true;
            // Kept only until this Connect reports "connected" or ends.
            if (dialog->remember) {
                wipe(m_signIn.pending);
                if (dialog->rememberChecked() && !answer.isEmpty())
                    m_signIn.pending = QString(answer.constData(), answer.size());
            }
        }
        answerAuth(challenge, accepted, answer);
        wipe(answer);
        dialog->deleteLater();
    });
    dialog->show();
}

void MainWindow::notify(const QString& title, const QString& text, bool warning)
{
    Logger::instance().addMessage(title + QStringLiteral(": ") + text);
    if (m_trayIcon && m_trayIcon->isVisible())
        m_trayIcon->showMessage(title, text, warning ? QSystemTrayIcon::Warning : QSystemTrayIcon::Information, 15000);
}

// IKEv2 waits for its server as long as it takes, and with the window closed
// nobody would know why nothing opens.
void MainWindow::tellAboutTheLoss()
{
    if (!m_linkLost) { m_lostAt = 0; return; }
    const auto now = QDateTime::currentMSecsSinceEpoch();
    if (!m_lostAt) m_lostAt = now;
    if (m_lostAt < 0 || now - m_lostAt < 60000 || m_office.place == OfficeView::Place::Office) return;
    m_lostAt = -1; // said once
    if (m_noData) {
        notify(Lang::t("No data gets through over the VPN", "Данные через VPN не проходят"),
            Lang::t("Nothing comes through over IKEv2, and OpenConnect could not take over. Try another network.",
                "Данные по IKEv2 не приходят, а перейти на OpenConnect не удалось. Попробуйте другую сеть."), true);
        return;
    }
    notify(Lang::t("The VPN server does not answer", "VPN-сервер не отвечает"),
        Lang::t("The connection will come back by itself. To sign in to a Wi-Fi network first, disconnect the VPN.",
            "Связь восстановится сама. Если нужно сначала войти в сеть Wi-Fi, отключите VPN."), true);
}

// The connection ended without the user asking for it.
void MainWindow::connectionDropped()
{
    if (m_office.undecided()) {
        // On the way from one network to another. In the office nothing was
        // lost, anywhere else it was: followOffice() goes on once it is known.
        m_dropHeld = true;
        return;
    }
    if (m_office.place == OfficeView::Place::Office) {
        // Nobody misses a VPN there: no message, no window, no new attempt.
        giveUpRecovery();
        return;
    }
    bool blocked = false;
    if (m_networkClient) blocked = blockArmed();
    else if (m_killSwitch) blocked = m_killSwitch->isArmed();
    const bool first = !m_recovering;
    if (first) {
        m_recovering = true;
        m_reconnectAttempts = 0;
        m_dropTime = QDateTime::currentMSecsSinceEpoch();
        QString text = blocked
            ? Lang::t("The internet is blocked until the VPN is back.", "Интернет заблокирован, пока VPN не восстановится.")
            : Lang::t("Your traffic no longer goes through the VPN.", "Трафик больше не идёт через VPN.");
        if (m_autoReconnect) text += QLatin1Char(' ') + Lang::t("Reconnecting…", "Переподключение…");
        notify(Lang::t("VPN connection lost", "VPN-соединение прервано"), text, true);
        // A blocked network is not something to learn from a small banner that
        // the system may not even show: put the window in front.
        if (blocked && !qApp->property("previewMode").toBool()) showMainWindow();
    }
    if (m_autoReconnect) scheduleReconnect();
    else m_recovering = false;
}

void MainWindow::scheduleReconnect()
{
    // Quick at first (the network is usually back within seconds of waking),
    // then once a minute, and not for ever.
    static const int delays[] = {2, 5, 15, 30};
    const qint64 elapsed = QDateTime::currentMSecsSinceEpoch() - m_dropTime;
    // Outside the office the VPN is the way to the internet, so there it goes on.
    if (elapsed > 30 * 60 * 1000 && m_office.place != OfficeView::Place::Outside) {
        m_recovering = false;
        notify(Lang::t("VPN was not restored", "VPN не восстановлен"),
            Lang::t("Automatic reconnection stopped after 30 minutes. Connect manually.",
                "Автоматическое переподключение остановлено через 30 минут. Подключитесь вручную."), true);
        return;
    }
    const int seconds = m_reconnectAttempts < 4 ? delays[m_reconnectAttempts] : 60;
    ++m_reconnectAttempts;
    m_reconnectTimer->start(seconds * 1000);
    if (ui->vpnPhaseLabel->text().isEmpty() || m_shownStatus == STATUS_DISCONNECTED)
        setSubtitle(Lang::t("Connection lost. Reconnecting in %1 s…",
            "Соединение прервано. Повтор через %1 с…").arg(seconds));
    syncTrayPanel();
}

void MainWindow::on_disconnectClicked()
{
    // The user's own decision: no notification and no reconnection.
    m_userDisconnect = true;
    m_recovering = false;
    m_dropHeld = false; m_heldError.clear();
    if (m_reconnectTimer) m_reconnectTimer->stop();
    cancelDialogsQuietly();
    if (m_networkClient) {
        m_networkClient->request("disconnect", {}, [this](const QJsonObject&, const QString& error) {
            if (error.isEmpty()) return;
            if (m_quitRequested) qApp->quit(); else connectionError(error);
        });
        return;
    }
    if (this->timer->isActive()) {
        this->timer->stop();
    }
    Logger::instance().addMessage(QObject::tr("Disconnecting..."));
    term_thread(this, &this->cmd_fd);
}

void MainWindow::on_connectClicked()
{
    if (qApp->property("previewMode").toBool())
        return;
    // One Enter in the editable Server field reaches this slot twice (the line
    // edit and the combo box both handle the key), and the quick-connect dialog
    // runs a nested event loop: without this guard a second setup dialog opens
    // on top of the first.
    if (m_connectClickActive)
        return;
    const QScopedValueRollback<bool> active(m_connectClickActive, true);
    if (!m_automaticAttempt) {
        // The user took over: start counting from scratch.
        m_recovering = false;
        m_dropHeld = false; m_heldError.clear();
        m_reconnectAttempts = 0;
        if (m_reconnectTimer) m_reconnectTimer->stop();
    }
    m_userDisconnect = false;
    // Queued clicks, Enter and tray actions share one request. Wait for the
    // service reply/status before accepting another attempt; authentication
    // belongs to the existing session and must never start a second one.
    if (m_networkClient && (m_connectRequestPending || m_remoteVpnState == STATUS_CONNECTING
            || m_remoteVpnState == STATUS_CONNECTED || m_remoteVpnState == STATUS_DISCONNECTING))
        return;
    showVpnError({});
    if (m_killSwitch && m_killSwitchBusy) {
        m_connectAfterKillSwitch = true;
        ui->killSwitchStatusLabel->setText(Lang::t("Applying Kill switch — VPN connection will start next…", "Включается блокировка — после этого начнётся подключение к VPN…"));
        return;
    }
    VpnInfo* vpninfo = nullptr;
    StoredServer* ss = nullptr;
    QFuture<void> future;
    QString name, url;
    QList<QNetworkProxy> proxies;
    QUrl turl;
    QNetworkProxyQuery query;
    int rval;

    if (this->cmd_fd != INVALID_SOCKET) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("A previous VPN instance is still running (socket is active)", "Предыдущее VPN-соединение ещё не завершилось"));
        return;
    }

    if (this->futureWatcher.isRunning() == true) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("A previous VPN instance is still running", "Предыдущее VPN-соединение ещё не завершилось"));
        return;
    }

    if (ui->serverList->currentText().trimmed().isEmpty()) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("You need to specify a gateway. e.g. vpn.example.com:443", "Укажите адрес сервера, например vpn.example.com"));
        return;
    }

    ss = new StoredServer();

    name = ui->serverList->currentText();
    rval = ss->load(name);
    if (rval == 0) { // new entry
        // remove http?:// from string
        if (name.contains("/")) {
            turl = QUrl::fromUserInput(name);
            name = NewProfileDialog::urlToName(turl);
        } else {
            turl = QUrl::fromUserInput("https://" + name);
        }

        if (turl.isValid() == false) {
            delete ss;
            goto fail;
        }

        if (rval == 0) { // if a new server ask and set the protocol
            NewProfileDialog dialog(this);

            dialog.setUrl(turl);
            dialog.setQuickConnect();
            if (dialog.exec() != QDialog::Accepted) {
                delete ss;
                return;
            }
            //dialog saves the host, so we load again
            name = dialog.getNewProfileName();
            ss->load(name);
            // The address may have been corrected in the dialog: connect to
            // the gateway that was saved, not to the text typed before it.
            const auto saved = ss->get_server_gateway();
            const QUrl corrected(saved.contains("https://", Qt::CaseInsensitive) ? saved : "https://" + saved);
            if (!saved.isEmpty() && corrected.isValid()) turl = corrected;
            // Select the profile just saved by quick connect, including the
            // first profile on a fresh installation. setItemText(-1) cannot
            // add a missing combo item and would prompt again on each retry.
            int index = ui->serverList->findText(name);
            if (index < 0) {
                ui->serverList->addItem(name);
                index = ui->serverList->count() - 1;
            }
            ui->serverList->setCurrentIndex(index);
            refreshServerHosts();
        }

        if (name.compare(ui->serverList->currentText()) != 0) {
            // user typed https:// to a new entry. Replace the text of it
            // with the actual name.
            ui->serverList->setItemText(ui->serverList->currentIndex(), name);
        }
    } else {
        name = ss->get_server_gateway();
        if (name.contains("https://", Qt::CaseInsensitive)) {
            turl.setUrl(ss->get_server_gateway());
        } else {
            turl.setUrl("https://" + ss->get_server_gateway());
        }
    }

    query.setUrl(turl);

    if (m_networkClient) {
        const QJsonObject profile{{"gateway", turl.toString()}, {"protocol", ss->get_protocol_name()},
            {"proxy", ss->get_proxy()}, {"username", ss->get_username()}, {"group", ss->get_groupname()},
            {"disableUdp", ss->get_disable_udp()}, {"reconnectTimeout", ss->get_reconnect_timeout()},
            {"tls12Only", ss->get_tls12_only()},
            {"legacyAuth", ss->get_legacy_auth()},
            {"dtlsPeriod", ss->get_dtls_reconnect_timeout()}};
        QJsonObject request = profile;
        // Sent only when something is set, so an untouched profile makes the
        // same request as before.
        if (const auto options = ss->service_options(); !options.isEmpty())
            request.insert("options", options);
        minimize_on_connect = ss->get_minimize();
        const QString signInServer = ss->get_label(), signInUsername = ss->get_username();
        const bool unsupportedFiles = !ss->get_cert_file().isEmpty() || !ss->get_ca_cert_file().isEmpty()
            || !ss->get_vpnc_script_filename().isEmpty() || !ss->get_interface_name().isEmpty();
        delete ss;
        if (unsupportedFiles) {
            connectionError(Lang::t("This server was saved with a certificate, script or interface name. The service signs in by login and password only; open the server settings and save them again.",
                "Этот сервер сохранён с сертификатом, скриптом или именем интерфейса. Служба входит только по логину и паролю; откройте настройки сервера и сохраните их заново."));
            return;
        }
        m_connectRequestPending = true;
        beginSignIn(signInServer, turl, signInUsername);
        const quint64 signIn = m_signIn.serial;
        m_networkClient->request("connect", request, [this, signIn](const QJsonObject&, const QString& error) {
            m_connectRequestPending = false;
            if (error.isEmpty()) return;
            if (m_signIn.active && m_signIn.serial == signIn) endSignIn(); // refused: there is no Connect
            connectionError(error);
        });
        return;
    }

    /* ss is now deallocated by vpninfo */
    try {
        vpninfo = new VpnInfo(QStringLiteral("AnyConnect-compatible OpenConnect GUI VPN Agent"), ss, this);
    } catch (std::exception& ex) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("There was an issue initializing the VPN (%1).", "Не удалось подготовить VPN-соединение (%1).").arg(ex.what()));
        goto fail;
    }

    this->minimize_on_connect = vpninfo->get_minimize();

    vpninfo->setUrl(turl);

    vpninfo->killSwitch = m_killSwitch;

    this->cmd_fd = vpninfo->get_cmd_fd();
    if (this->cmd_fd == INVALID_SOCKET) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("There was an issue establishing IPC with openconnect; try restarting the application.", "Не удалось связаться с OpenConnect; перезапустите приложение."));
        goto fail;
    }

    if (ss->get_proxy()) {
        proxies = QNetworkProxyFactory::systemProxyForQuery(query);
        if (proxies.size() > 0 && proxies.at(0).type() != QNetworkProxy::NoProxy) {
            if (proxies.at(0).type() == QNetworkProxy::Socks5Proxy)
                url = "socks5://";
            else if (proxies.at(0).type() == QNetworkProxy::HttpCachingProxy
                || proxies.at(0).type() == QNetworkProxy::HttpProxy)
                url = "http://";

            if (url.isEmpty() == false) {

                QString str;
                if (proxies.at(0).user().isEmpty() != true) {
                    str = proxies.at(0).user() + ":" + proxies.at(0).password() + "@";
                }
                str += proxies.at(0).hostName();
                if (proxies.at(0).port() != 0) {
                    str += ":" + QString::number(proxies.at(0).port());
                }

                Logger::instance().addMessage(tr("Setting proxy to: %1").arg(str));

                int ret = openconnect_set_http_proxy(vpninfo->vpninfo, str.toUtf8().data());
                if (ret != 0) {
                    Logger::instance().addMessage(tr("Unexpected error setting proxy"));
                }
            }
        }
    }

    future = QtConcurrent::run(main_loop, vpninfo, this);

    this->futureWatcher.setFuture(future);

    return;
fail: // LCA: remote 'fail' label :/
    delete vpninfo;
}

void MainWindow::closeEvent(QCloseEvent* event)
{
    const bool keepRunning = m_trayIcon && m_trayIcon->isVisible()
        && ui->actionMinimizeTheApplicationInsteadOfClosing->isChecked();
    if (keepRunning && event->spontaneous()) {
        // The user closed the window with its close button: only hide it.
        // Minimising first and letting the close go through as well (the base
        // class accepted the event after this branch) left the window minimised
        // *and* closed; see showMainWindow().
        event->ignore();
#ifdef Q_OS_MACOS
        hideToTray();
#else
        this->showMinimized();
#endif
        return;
    }
    if (keepRunning) {
        // Not the close button: the application is quitting (Quit in the menu or
        // in the Dock, Cmd+Q, log-out). Refusing here would cancel the quit.
        event->accept();
        QMainWindow::closeEvent(event);
        return;
    }
    // Closing the window quits the application here. Asked by the user (not
    // by a log-out or by Quit, which has asked already), it gets the same
    // word about a block that stays.
    if (event->spontaneous() && !confirmQuitWhileBlocked()) {
        event->ignore();
        return;
    }
    event->accept();
    if (m_trayIcon && m_disconnectAction->isEnabled() && !m_otherAccount) {
        quitAfterDisconnect();
    } else {
        qApp->quit();
    }
    QMainWindow::closeEvent(event);
}

void MainWindow::request_update_stats()
{
    if (m_networkClient) return; // The service sends authenticated statistics events.
    char cmd = OC_CMD_STATS;
    if (this->cmd_fd != INVALID_SOCKET) {
        int ret = pipe_write(this->cmd_fd, &cmd, 1);
        if (ret < 0) {
            Logger::instance().addMessage(QObject::tr("update_stats: IPC error: %1").arg(net_errno));
            if (this->timer->isActive())
                this->timer->stop();
        }
    } else {
        Logger::instance().addMessage(QObject::tr("update_stats: invalid socket"));
        if (this->timer->isActive())
            this->timer->stop();
    }
}

void MainWindow::readSettings()
{
    OcSettings settings;
    settings.beginGroup("MainWindow");
    if (settings.contains("geometry")) {
        restoreGeometry(settings.value("geometry").toByteArray());
        // A geometry saved by a version with the narrow one-column window.
        // Widened where it stood, it may reach past the edge of the screen.
        if (width() < 680) {
            const QScreen* display = screen(); // the one the narrow window was on
            resize(700, qMax(height(), 460));
            if (display) {
                const QRect area = display->availableGeometry();
                const QSize outer = frameGeometry().size();
                move(qMax(area.left(), qMin(x(), area.right() + 1 - outer.width())),
                    qMax(area.top(), qMin(y(), area.bottom() + 1 - outer.height())));
            }
        }
    }

    //remove old settings if they exist
    if (settings.contains("size")) {
        settings.remove("size");
    }
    if (settings.contains("pos")) {
        settings.remove("pos");
    }
    settings.endGroup();

    settings.beginGroup("Settings");
    ui->actionMinimizeToTheNotificationArea->setChecked(settings.value("minimizeToTheNotificationArea", true).toBool());
    ui->actionMinimizeTheApplicationInsteadOfClosing->setChecked(settings.value("minimizeTheApplicationInsteadOfClosing", true).toBool());
    // Up to 1.4.1 "startMinimized" held for every start, also one by a person,
    // and was written with each exit, so a stored "false" says nothing about
    // what anybody wanted. On Windows the login item now starts with the icon
    // alone; on macOS it goes on as it was.
#ifdef Q_OS_MACOS
    const bool iconOnly = settings.value("startMinimized", false).toBool();
#else
    const bool iconOnly = true;
#endif
    ui->actionStartMinimized->setChecked(settings.value("iconOnlyAtSignIn", iconOnly).toBool());
    m_autoReconnect = settings.value("autoReconnect", true).toBool();

    ui->actionSingleInstanceMode->setChecked(settings.value("singleInstanceMode", true).toBool());
    connect(ui->actionSingleInstanceMode, &QAction::toggled, [](bool checked) {
        OcSettings settings;
        settings.setValue("Settings/singleInstanceMode", checked);
    });

    int loglevel = settings.value("logLevel", PRG_INFO).toInt();
    int action_idx = app_loglevel_tab(loglevel);

    if (action_idx == -1 )
        action_idx = app_loglevel_tab(PRG_INFO); //fallback to default

    ui->LogLevelGroup->actions().at(action_idx)->setChecked(true);

    settings.endGroup();

    m_explainedArrival = settings.value("Office/explainedArrival").toString();
    m_introDone = settings.value("Office/introduced", false).toBool();
}

void MainWindow::writeSettings()
{
    OcSettings settings;
    settings.beginGroup("MainWindow");
    // A window that was never on screen has no place of its own yet. Stored,
    // it would open in the corner of the screen from then on.
    if (m_shownOnce) settings.setValue("geometry", saveGeometry());
    settings.endGroup();

    settings.beginGroup("Settings");
    if (last_check_time > 0)
        settings.setValue("last-check-time", qint64(last_check_time));
    settings.setValue("minimizeToTheNotificationArea", ui->actionMinimizeToTheNotificationArea->isChecked());
    settings.setValue("minimizeTheApplicationInsteadOfClosing", ui->actionMinimizeTheApplicationInsteadOfClosing->isChecked());
    settings.setValue("iconOnlyAtSignIn", ui->actionStartMinimized->isChecked());
    settings.setValue("autoReconnect", m_autoReconnect);
    settings.setValue("animations", Motion::preference());
    settings.setValue("singleInstanceMode", ui->actionSingleInstanceMode->isChecked());
    settings.setValue("logLevel", this->get_log_level());
    settings.endGroup();

    settings.setValue("Profiles/currentIndex", ui->serverList->currentIndex());
}

void MainWindow::createTrayIcon()
{
    m_trayIconMenu = new QMenu(this);
    m_openWindowAction = new QAction(this);
    connect(m_openWindowAction, &QAction::triggered, this, &MainWindow::showMainWindow);
    m_trayIconMenu->addAction(m_openWindowAction);
    m_trayIconMenu->addSeparator();

    m_trayIconMenuConnections = new QMenu(this);
    m_trayIconMenu->addMenu(m_trayIconMenuConnections);
    m_disconnectAction = new QAction(this);
    m_trayIconMenu->addAction(m_disconnectAction);
    connect(m_disconnectAction, &QAction::triggered,
        this, &MainWindow::on_disconnectClicked);
    m_openWithoutVpnAction = new QAction(this);
    m_openWithoutVpnAction->setObjectName("openWithoutVpnAction");
    m_openWithoutVpnAction->setVisible(false);
    connect(m_openWithoutVpnAction, &QAction::triggered, this, &MainWindow::leaveBlock);
    m_trayIconMenu->addAction(m_openWithoutVpnAction);

    m_trayIconMenu->addSeparator();
    m_trayIconMenu->addAction(ui->actionPreferences);
    m_trayIconMenu->addAction(ui->actionDiagnostics);
    m_trayIconMenu->addSeparator();
    m_trayIconMenu->addAction(ui->actionQuit);

    m_trayIcon = new QSystemTrayIcon(this);
#ifndef Q_OS_MACOS
    // Windows shows the menu itself on a right click. On macOS a menu attached
    // to the status item would open on every click and leave no click for the
    // panel, so there the right click is handled in iconActivated().
    m_trayIcon->setContextMenu(m_trayIconMenu);
#endif
    m_trayIcon->setToolTip(Lang::t("Not connected", "Не подключено"));

    m_trayPanel = new TrayPanel;
    m_trayPanel->servers->setModel(ui->serverList->model());
    connect(m_trayPanel->servers, &QComboBox::activated, this, [this](int index) {
        if (ui->serverList->isEnabled()) ui->serverList->setCurrentIndex(index);
        syncTrayPanel();
    });
    m_trayPanel->setStyleSheet(Appearance::styleSheet(m_darkStyle));
    connect(m_trayPanel->action, &QPushButton::clicked, this, [this] { ui->connectionButton->click(); });
    connect(m_trayPanel->killSwitch, &QCheckBox::clicked, this, [this] {
        ui->killSwitchCheckBox->click();
        syncTrayPanel();
    });
    connect(m_trayPanel->choice, &OfficeChoice::chosen, this, &MainWindow::chooseMode);
    connect(m_trayPanel->blockOff, &QPushButton::clicked, this, [this] { ui->killSwitchOffButton->click(); });
    connect(m_trayPanel->confirmOn, &QPushButton::clicked, this, [this] { ui->killSwitchConfirmButton->click(); });
    connect(m_trayPanel->confirmCancel, &QPushButton::clicked, this, [this] { ui->killSwitchCancelButton->click(); });
    connect(m_trayPanel, &TrayPanel::hidden, this, &MainWindow::updateMotion);
    connect(m_trayPanel->openWindow, &QPushButton::clicked, this, &MainWindow::showMainWindow);
    connect(m_trayPanel->quit, &QPushButton::clicked, this, [this] {
        m_trayPanel->hide();
        ui->actionQuit->trigger();
    });
    m_panelTimer = new QTimer(this);
    m_panelTimer->setInterval(400);
    connect(m_panelTimer, &QTimer::timeout, this, [this] {
        if (m_trayPanel->isVisible()) syncTrayPanel();
        else m_panelTimer->stop();
    });
    connect(m_trayPanel, &TrayPanel::shown, this, [this] { syncTrayPanel(); updateMotion(); m_panelTimer->start(); updateOutsidePanel(); });
}

// One click opens the small panel at once, a double click the main window.
// Windows reports a double click as a click followed by a double click; a
// panel that is already open may take the second click for itself, and then
// two clicks arrive instead. Both end the same way: the window in front and
// no panel left open.
void MainWindow::iconActivated(QSystemTrayIcon::ActivationReason reason)
{
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const int pair = QApplication::doubleClickInterval();
    switch (reason) {
    case QSystemTrayIcon::DoubleClick:
        m_trayDoubleClickAt = now;
        m_trayClickAt = 0;
        showMainWindow();
        break;
    case QSystemTrayIcon::Trigger:
        // The release of a double click, where the system reports it too.
        if (now - m_trayDoubleClickAt < pair) break;
        if (now - m_trayClickAt < pair) {
            m_trayDoubleClickAt = now;
            m_trayClickAt = 0;
            showMainWindow();
            break;
        }
        m_trayClickAt = now;
        toggleTrayPanel();
        break;
    case QSystemTrayIcon::MiddleClick:
        toggleTrayPanel();
        break;
    case QSystemTrayIcon::Context:
#ifdef Q_OS_MACOS
        if (m_trayPanel) m_trayPanel->hide();
        m_trayIconMenu->popup(QCursor::pos());
#endif
        break;
    default:
        break;
    }
}

void MainWindow::on_actionNewProfile_triggered()
{
    NewProfileDialog dialog(this);
    connect(&dialog, &NewProfileDialog::connect,
        this, &MainWindow::on_connectClicked,
        Qt::QueuedConnection);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    reload_settings();
    chooseServer(dialog.getNewProfileName());
}

void MainWindow::on_actionNewProfileAdvanced_triggered()
{
    ServerSettingsDialog dialog({}, this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    reload_settings();
    chooseServer(dialog.profileName());
}

void MainWindow::on_actionEditSelectedProfile_triggered()
{
    ServerSettingsDialog dialog(ui->serverList->currentText(), this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    reload_settings();
    chooseServer(dialog.profileName());
}

#define PREFIX "server:" // LCA: remote this...
void MainWindow::on_actionRemoveSelectedProfile_triggered()
{
    QMessageBox mbox;
    mbox.setObjectName("removeServerBox");
    mbox.setText(Lang::t("Are you sure you want to remove '%1' host?", "Удалить сервер «%1» из списка?").arg(ui->serverList->currentText()));
    mbox.setStandardButtons(QMessageBox::Cancel);
    mbox.setDefaultButton(QMessageBox::Cancel);
    mbox.button(QMessageBox::Cancel)->setText(Lang::t("Cancel", "Отмена"));
    const auto remove = mbox.addButton(Lang::t("Remove", "Удалить"), QMessageBox::DestructiveRole);
    remove->setObjectName("removeServerConfirm");
    mbox.exec();

    if (mbox.clickedButton() == remove) {
        // A password remembered for this server goes with it.
        SavedPassword::forget(SavedPassword::ofProfile(ui->serverList->currentText()));
        OcSettings settings;
        QString prefix = PREFIX;
        for (const auto& key : settings.allKeys()) {
            //qDebug() << key << ":" << QString(prefix + ui->serverList->currentText());
            if (key.startsWith(prefix + ui->serverList->currentText() + "/")) {
                settings.remove(key);
            }
        }

        reload_settings(); // LCA: remove this feature...
    }
}

void MainWindow::on_actionAbout_triggered()
{
    QString txt = QLatin1String("<h2>") + QLatin1String(PRODUCT_NAME_LONG) + QLatin1String("</h2>");

    if (QLatin1String(PROJECT_VERSION).contains(QLatin1String("-g"))) {
        txt += Lang::t("Development snapshot <i>%1</i> (%2 bit)<br>", "Тестовая сборка <i>%1</i> (%2 бит)<br>").arg(PROJECT_VERSION).arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
        txt += Lang::t("Built at <i>%1</i><br>", "Собрана <i>%1</i><br>").arg(QLatin1String(appBuildOn));
    } else {
        txt += Lang::t("Version <i>%1</i> (%2 bit)<br>", "Версия <i>%1</i> (%2 бит)<br>").arg(PROJECT_VERSION).arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
    }

    txt += Lang::t("<br><i>%1</i> is free software developed by the OpenConnect GUI project community. See the license for more information.<br>", "<br><i>%1</i> — свободная программа на основе проекта OpenConnect GUI. Условия — в разделе «Лицензии».<br>").arg(APP_NAME);

    txt += Lang::t("<br>Visit <a href=\"%1\">our community web site</a> for more information, to contribute, file a bug or suggest a new feature.<br>", "<br>Исходный код, новые версии и сообщения об ошибках — на <a href=\"%1\">странице проекта</a>.<br>").arg(CMAKE_PROJECT_HOMEPAGE_URL);

    QMessageBox::about(this, Lang::t("About", "О программе"), txt);
}

void MainWindow::checkForUpdatesDialog()
{
    if (downloadProgress != nullptr) {
        disconnect(this, &MainWindow::version_download_completed_sig,
                   this, &MainWindow::checkForUpdatesDialog);
        this->downloadProgress->setValue(100);
        downloadProgress->done(0);
        delete downloadProgress;
        downloadProgress = nullptr;
    }


    QMessageBox mbox;
    QUrl getUri;
    mbox.setStandardButtons(QMessageBox::Ok);
    mbox.setDefaultButton(QMessageBox::Ok);
    QString txt = QLatin1String("<h2>") + QLatin1String(PRODUCT_NAME_LONG) + QLatin1String("</h2>");

    txt += Lang::t("<h3>Current version</h3>", "<h3>Установленная версия</h3>");
    if (QLatin1String(PROJECT_VERSION).contains(QLatin1String("-g"))) {
        txt += Lang::t("Development snapshot <i>%1</i> (%2 bit)<br>", "Тестовая сборка <i>%1</i> (%2 бит)<br>").arg(PROJECT_VERSION).arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
        txt += Lang::t("Built at <i>%1</i><br>", "Собрана <i>%1</i><br>").arg(QLatin1String(appBuildOn));
    } else {
        txt += Lang::t("Version <i>%1</i> (%2 bit)<br>", "Версия <i>%1</i> (%2 бит)<br>").arg(PROJECT_VERSION).arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
    }

    txt += Lang::t("<h3>Latest version</h3>", "<h3>Последняя версия</h3>");
    if (latest_version.isEmpty()) {
        txt += Lang::t("N/A<br>", "нет данных<br>");
    } else {
        if (latest_version.compare(INTERNAL_PROJECT_VERSION) != 0) {
            txt += Lang::t("Latest version is <i>%1</i><br><br>", "Последняя версия — <i>%1</i><br><br>").arg(latest_version);
#ifdef Q_OS_WIN
            mbox.addButton(Lang::t("Download %1", "Скачать %1").arg(latest_version), QMessageBox::AcceptRole);
            getUri = QUrl(tr(APP_DOWNLOAD_WIN_URL).arg(latest_version));
#else
            mbox.addButton(Lang::t("Get %1", "Получить %1").arg(latest_version), QMessageBox::AcceptRole);
            getUri = QUrl(APP_RELEASES_URL);
#endif
        } else {
            txt += Lang::t("You are up to date. Latest version is %1.<br>", "У вас последняя версия: %1.<br>").arg(latest_version);
        }
    }

    mbox.setInformativeText(txt);
    mbox.setWindowTitle(QLatin1String("Check for updates"));

    if (mbox.exec() == QMessageBox::Ok) {
        return;
    } else { // Download
        QDesktopServices::openUrl(getUri);
    }
    mbox.close();
}

void MainWindow::on_actionCheckForUpdates_triggered()
{
    if (m_networkClient) {
        // The page of the releases in the browser: the program itself downloads nothing.
        QDesktopServices::openUrl(QUrl(APP_RELEASES_URL));
        return;
    }
    // If we haven't checked the version already, force the check
    if (latest_version.isEmpty() && downloadProgress == nullptr) {
        const unsigned progress_max_value = 100;

        downloadProgress = new QProgressDialog("Checking for latest version...", "Abort", 0, progress_max_value, this);

        // ensure that this is called when download is complete
        connect(this, &MainWindow::version_download_completed_sig,
                this, &MainWindow::checkForUpdatesDialog,
                Qt::QueuedConnection);

        downloadProgress->setValue(25);
        checkLatestVersion();
        downloadProgress->show();
        downloadProgress->raise();
        downloadProgress->grabMouse();
        downloadProgress->grabKeyboard();
        return;
    }


    checkForUpdatesDialog();
}

void MainWindow::on_actionLicense_triggered()
{
    QString txt = QLatin1String("<h2>") + QLatin1String(PRODUCT_NAME_LONG) + QLatin1String("</h2>");

    txt += Lang::t("<br><br>Based on", "<br><br>В составе:");
    txt += tr("<br>- <a href=\"https://www.infradead.org/openconnect\">OpenConnect</a> ") + QLatin1String(openconnect_get_version());
    txt += tr("<br>- <a href=\"https://www.gnutls.org\">GnuTLS</a> v") + QLatin1String(gnutls_check_version(nullptr));
    txt += tr("<br>- <a href=\"https://github.com/gabime/spdlog\">spdlog</a> v%1.%2.%3").arg(QString::number(SPDLOG_VER_MAJOR)).arg(QString::number(SPDLOG_VER_MINOR)).arg(QString::number(SPDLOG_VER_PATCH));
    txt += tr("<br>- <a href=\"https://www.qt.io\">Qt</a> v%1").arg(QT_VERSION_STR);

    txt += tr("<br><br>%1<br>").arg(PRODUCT_NAME_COPYRIGHT_FULL);
    txt += tr("<br><i>%1</i> comes with ABSOLUTELY NO WARRANTY. This is free software, "
              "and you are welcome to redistribute it under the conditions "
              "of the GNU General Public License version 2.<br>")
               .arg(APP_NAME);

    QMessageBox::information(this, QLatin1String("License"), txt);
}

void MainWindow::on_actionWebSite_triggered()
{
    QDesktopServices::openUrl(QUrl(CMAKE_PROJECT_HOMEPAGE_URL));
}

void MainWindow::on_actionReport_an_issue_triggered()
{
    QDesktopServices::openUrl(QUrl(APP_ISSUES_URL));
}

int MainWindow::get_log_level()
{
    int ret = app_loglevel_tab(PRG_INFO);
    QAction* checked = ui->LogLevelGroup->checkedAction();

    if (checked != nullptr)
        ret = ui->LogLevelGroup->actions().indexOf(checked);

    return app_loglevel_rtab[ret];
}
