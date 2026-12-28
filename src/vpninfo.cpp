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

#include "vpninfo.h"
#include "LocalNetwork.h"
#include "VpnOptions.h"
#include "VpnTunnelParameters.h"
#include "NetworkGuard.h"
#include "VpnCallbacks.h"
#include "VpnProgress.h"
#include "config.h"
#include "dialog/MyCertMsgBox.h"
#include "dialog/MyInputDialog.h"
#include "dialog/MyMsgBox.h"
#include "dialog/mainwindow.h"
#include "gtdb.h"
#include "logger.h"
#include "server_storage.h"

#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QUrl>

#include <cerrno>
#include <cstdarg>
#include <cstdio>

static const char* OCG_PROTO_GLOBALPROTECT = "gp";
static const char* OCG_PROTO_FORTINET = "fortinet";

static int last_form_empty;

static int kill_switch_resolve(void* privdata, const char* node, const char* service,
    const struct addrinfo* hints, struct addrinfo** result)
{
    auto vpn = static_cast<VpnInfo*>(privdata);
    if (!vpn->pastAddress.isEmpty() && vpn->mUrl.host().compare(QString::fromUtf8(node ? node : ""), Qt::CaseInsensitive) == 0)
        return NetworkGuard::resolvePinned(vpn->mUrl.host(), {vpn->pastAddress}, node, service, hints, result);
    return vpn->killSwitch->resolve(node, service, hints, result);
}

// A socket before its first packet.
static void protect_socket(void* privdata, int fd)
{
    auto vpn = static_cast<VpnInfo*>(privdata);
#ifdef _WIN32
    const auto socket = qintptr(unsigned(fd));
#else
    const auto socket = qintptr(fd);
#endif
    if (vpn->goPast && !vpn->goPast(socket)) vpn->recordProgress(PRG_ERR, QStringLiteral("The connection could not be led past the tunnel."));
}

static void stats_vfn(void* privdata, const struct oc_stats* stats)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
    const char* cipher;
    QString dtls;

    cipher = openconnect_get_dtls_cipher(vpn->vpninfo);
    if (cipher != nullptr) {
        dtls = QLatin1String(cipher);
    }

    vpn->notifyStats(stats, dtls);
}

// privdata is set by the caller to be of type VpnInfo
// Access as: VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
static void progress_vfn(void* privdata, int level, const char* fmt, ...)
{
    char buf[512];
    size_t len;
    va_list args;

    /* don't spam */
    if (level == PRG_TRACE)
        return;

    buf[0] = 0;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    len = strlen(buf);
    if (len && buf[len - 1] == '\n')
        buf[len - 1] = 0;
    static_cast<VpnInfo*>(privdata)->recordProgress(level, QString::fromUtf8(buf));
}

static int process_auth_form(void* privdata, struct oc_auth_form* form)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
    if (!vpn->authFormSeen && vpn->callbacks) vpn->callbacks->authFormSeen();
    vpn->authFormSeen = true;
    bool ok;
    QString text;
    struct oc_form_opt* opt;
    QStringList gitems;
    QStringList ditems;
    int i, idx;

    if (form->banner) {
        Logger::instance().addMessage(QLatin1String(form->banner));
    }

    if (form->message) {
        Logger::instance().addMessage(QLatin1String(form->message));
    }

    if (form->error) {
        Logger::instance().addMessage(QLatin1String(form->error));
    }

    int empty = 1;
    if (form->authgroup_opt) {
        struct oc_form_opt_select* select_opt = form->authgroup_opt;

        for (i = 0; i < select_opt->nr_choices; i++) {
            ditems << select_opt->choices[i]->label;
            gitems << select_opt->choices[i]->name;
        }

        if (select_opt->nr_choices == 1) {
            openconnect_set_option_value(&select_opt->form,
                select_opt->choices[0]->name);
        } else if (gitems.contains(vpn->ss->get_groupname())) {
            openconnect_set_option_value(&select_opt->form,
                vpn->ss->get_groupname().toUtf8().data());
        } else {
            ok = vpn->requestInput("Группа доступа VPN", QString::fromUtf8(select_opt->form.label),
                ditems, false, {}, {}, text);

            if (!ok)
                goto fail;

            idx = ditems.indexOf(text);
            if (idx == -1)
                goto fail;

            openconnect_set_option_value(&select_opt->form,
                select_opt->choices[idx]->name);
            text = QLatin1String(select_opt->choices[idx]->name);

            Logger::instance().addMessage(QLatin1String("Saving group: ") + text);
            vpn->ss->set_groupname(text);
        }

        if (vpn->authgroup_set == 0) {
            vpn->authgroup_set = 1;
            return OC_FORM_RESULT_NEWGROUP;
        }
    }

    for (opt = form->opts; opt; opt = opt->next) {
        text.clear();
        if (opt->flags & OC_FORM_OPT_IGNORE)
            continue;

        if (opt->type == OC_FORM_OPT_SELECT) {
            QStringList items;
            struct oc_form_opt_select* select_opt = reinterpret_cast<oc_form_opt_select*>(opt);

            Logger::instance().addMessage(QString::fromUtf8("Select form: ") + QString::fromUtf8(opt->name));

            if (select_opt == form->authgroup_opt) {
                continue;
            }

            for (i = 0; i < select_opt->nr_choices; i++) {
                items << select_opt->choices[i]->label;
            }

            ok = vpn->requestInput("Выбор параметра VPN", QString::fromUtf8(opt->label), items,
                false, QString::fromUtf8(form->banner), QString::fromUtf8(form->message), text);

            if (!ok)
                goto fail;

            idx = items.indexOf(text);
            if (idx == -1)
                goto fail;

            openconnect_set_option_value(opt, select_opt->choices[idx]->name);
            empty = 0;
        } else if (opt->type == OC_FORM_OPT_TEXT) {
            Logger::instance().addMessage(QString::fromUtf8("Text form: ") + QString::fromUtf8(opt->name));

            if (vpn->form_attempt == 0
                && vpn->ss->get_username().isEmpty() == false
                && vpn->is_username_form_option(form, opt)) {
                openconnect_set_option_value(opt,
                    vpn->ss->get_username().toUtf8().data());
                vpn->form_attempt++;
                empty = 0;
                continue;
            }

            do {
                ok = vpn->requestInput(vpn->is_username_form_option(form, opt)
                        ? "Логин VPN" : "Дополнительные данные VPN",
                    QString::fromUtf8(opt->label), {}, false,
                    QString::fromUtf8(form->banner), QString::fromUtf8(form->message), text);

                if (!ok)
                    goto fail;
            } while (text.isEmpty() && vpn->is_username_form_option(form, opt));

            if (vpn->is_username_form_option(form, opt)) {
                vpn->ss->set_username(text);
            }

            openconnect_set_option_value(opt, text.toUtf8().data());
            vpn->form_attempt++;
            empty = 0;
        } else if (opt->type == OC_FORM_OPT_PASSWORD) {
            Logger::instance().addMessage(QString::fromUtf8("Password form: ") + QString::fromUtf8(opt->name));

            if (vpn->form_pass_attempt == 0
                && vpn->ss->get_password().isEmpty() == false
                && vpn->is_password_form_option(form, opt)
               ) {
                openconnect_set_option_value(opt,
                    vpn->ss->get_password().toUtf8().data());
                vpn->form_pass_attempt++;
                empty = 0;
                continue;
            }

            ok = vpn->requestInput("Пароль VPN", QString::fromUtf8(opt->label), {}, true,
                QString::fromUtf8(form->banner), QString::fromUtf8(form->message), text);

            if (!ok)
                goto fail;

            if (vpn->is_password_form_option(form, opt)
                && (vpn->password_set == 0 || vpn->form_pass_attempt != 0)) {
                vpn->ss->set_password(text);
                vpn->password_set = 1;
            }
            openconnect_set_option_value(opt, text.toUtf8().data());
            vpn->form_pass_attempt++;
            empty = 0;
        } else {
            Logger::instance().addMessage(QLatin1String("unknown type ") + QString::number((int)opt->type));
        }
    }

    /* prevent infinite loops if the authgroup requires certificate auth only */
    if (last_form_empty && empty) {
        return OC_FORM_RESULT_CANCELLED;
    }
    last_form_empty = empty;

    if (vpn->callbacks) vpn->callbacks->phase("authenticating");
    return OC_FORM_RESULT_OK;
fail:
    return OC_FORM_RESULT_CANCELLED;
}

static int validate_peer_cert(void* privdata, const char* reason)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
    if (vpn->callbacks) {
        // The privileged service never exposes certificate-bypass or arbitrary
        // CA-file access through IPC. Public trust is checked by libOpenConnect.
        vpn->last_err = QObject::tr("VPN server certificate validation failed: %1").arg(QString::fromUtf8(reason));
        vpn->notifyError(vpn->last_err);
        return -1;
    }
    unsigned char* der = nullptr;
    int der_size = openconnect_get_peer_cert_DER(vpn->vpninfo, &der);
    if (der_size <= 0) {
        Logger::instance().addMessage(QObject::tr("Peer's certificate has invalid size!"));
        return -1;
    }

    const char* hash = openconnect_get_peer_cert_hash(vpn->vpninfo);
    if (hash == nullptr) {
        Logger::instance().addMessage(QObject::tr("Error getting peer's certificate hash"));
        return -1;
    }

    gnutls_datum_t raw;
    raw.data = der;
    raw.size = der_size;

    gtdb tdb(vpn->ss);
    int ret = gnutls_verify_stored_pubkey(reinterpret_cast<const char*>(&tdb),
        tdb.tdb, "", "", GNUTLS_CRT_X509, &raw, 0);

    char* details = openconnect_get_peer_cert_details(vpn->vpninfo);
    QString dstr;
    if (details != nullptr) {
        dstr = QString::fromUtf8(details);
        free(details);
    }

    bool save = false;

    // If the existing server PIN uses an older algorithm than the current
    // we use, force save to update it to the latest.
    if (vpn->ss->server_pin_algo_is_legacy() == true)
        save = true;

    if (ret == GNUTLS_E_NO_CERTIFICATE_FOUND) {
        Logger::instance().addMessage(QObject::tr("peer is unknown"));

        QString hostInfoStr = QObject::tr("Host: ") + vpn->ss->get_server_gateway() + QObject::tr("\n") + hash;
        MyCertMsgBox msgBox(
            vpn->m,
            QObject::tr("This server's certificate cannot be validated with a trusted authority.<br><br>"
                        "<b>There is no guarantee that the server is the computer you think it is.</b>\n\n"
                        "If the information provided below is valid and you use another way to validate it, "
                        "hit 'Accurate information' to remember it and to carry on connecting.\n"
                        "If you cannot validate this information, hit <b>Cancel</b> to abandon the connection."),
            hostInfoStr,
            QObject::tr("Accurate information"),
            dstr);
        msgBox.show();
        if (msgBox.result() == false) {
            return -1;
        }

        save = true;
    } else if (ret == GNUTLS_E_CERTIFICATE_KEY_MISMATCH) {
        Logger::instance().addMessage(QObject::tr("peer's key has changed!"));

        MyCertMsgBox msgBox(vpn->m,
            QObject::tr("This peer is known and associated with a different key."
                        "It may be that the server has multiple keys "
                        "or you are (or were in the past) under attack. "
                        "Do you want to proceed?"),
            QObject::tr("Host: %1\n%2").arg(vpn->ss->get_server_gateway()).arg(hash),
            QObject::tr("The key was changed by the administrator"),
            dstr);
        msgBox.show();
        if (msgBox.result() == false) {
            return -1;
        }

        save = true;
    } else if (ret < 0) {
        QString str = QObject::tr("Could not verify certificate: ");
        str += gnutls_strerror(ret);
        Logger::instance().addMessage(str);
        return -1;
    }

    if (save != false) {
        Logger::instance().addMessage(QObject::tr("saving peer's public key"));
        ret = gnutls_store_pubkey(reinterpret_cast<const char*>(&tdb), tdb.tdb,
            "", "", GNUTLS_CRT_X509, &raw, 0, 0);
        if (ret < 0) {
            QString str = QObject::tr("Could not store certificate: %1").arg(gnutls_strerror(ret));
            Logger::instance().addMessage(str);
        } else {
            vpn->ss->save();
        }
    }
    return 0;
}

static int lock_token_vfn(void* privdata)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);

    openconnect_set_token_mode(vpn->vpninfo,
        (oc_token_mode_t)vpn->ss->get_token_type(),
        vpn->ss->get_token_str().toUtf8().data());

    return 0;
}

static int unlock_token_vfn(void* privdata, const char* newtok)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);

    vpn->ss->set_token_str(newtok);
    vpn->ss->save();
    return 0;
}

static QByteArray native_path(const QString& path) {
    return QDir::toNativeSeparators(path).toUtf8();
}

static void reconnected_vfn(void* privdata)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
    if (vpn->callbacks) vpn->callbacks->reconnected();
}

static void setup_tun_vfn(void* privdata)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
    if (vpn->callbacks) vpn->callbacks->phase("tunnel");

    QByteArray vpncScriptFullPath;
    QByteArray interface_name;

    if (!vpn->ss->get_vpnc_script_filename().isEmpty())
        vpncScriptFullPath = native_path(vpn->ss->get_vpnc_script_filename());
    else if (QDir::isAbsolutePath(DEFAULT_VPNC_SCRIPT))
        vpncScriptFullPath = native_path(QString(DEFAULT_VPNC_SCRIPT));
    else
        vpncScriptFullPath = native_path(QCoreApplication::applicationDirPath()
                                         + "/" + QString(DEFAULT_VPNC_SCRIPT));

    if (!vpn->ss->get_interface_name().isEmpty())
        interface_name = vpn->ss->get_interface_name().toUtf8();
#ifdef _WIN32
// API 5.10 (OpenConnect after 9.21, up to b2de2e63) only adds TCP keepalive:
// the Windows tunnel code is unchanged, so the workaround below still applies.
// Re-check it when the library moves past 5.10.
#if ! (OPENCONNECT_API_VERSION_MAJOR == 5 && (OPENCONNECT_API_VERSION_MINOR == 9 || OPENCONNECT_API_VERSION_MINOR == 10))
#error "Check whether openconnect#699 is fixed in this API version before keeping the interface-name workaround."
#endif
    else {
        //generate a "unique" interface name if no interface name was specified.
        //Normally libopenconnect will use the server name as interface name to force
        //switching to wintun on windows.
        //But, if TAP or openvpn's wintun adapters are already present on the system
        //and no interface name is specified, these are used instead.
        //So, use this "unique" interface name as a workaround to force wintun from openconnect.
        //See openconnect-gui#357 (comment 1758999655) and openconnect#699
        interface_name = vpn->generateUniqueInterfaceName();

        Logger::instance().addMessage(QObject::tr("Using generated interface name %1").arg(QString::fromUtf8(interface_name)));
    }
#endif

    int ret = openconnect_setup_tun_device(vpn->vpninfo,
                                           vpncScriptFullPath.constData(),
                                           interface_name.isEmpty() ? nullptr : interface_name.constData());
    if (ret != 0) {
        vpn->last_err = QObject::tr("Cannot create the VPN interface (error %1). See the connection log.").arg(ret);
        vpn->killSwitchFailed = true;
        vpn->notifyError(vpn->last_err);
        if (vpn->killSwitch)
            vpn->notifyFirewallError(vpn->last_err);
        const char cancel = OC_CMD_CANCEL;
#ifndef _WIN32
        (void)::write(vpn->get_cmd_fd(), &cancel, 1);
#else
        (void)::send(vpn->get_cmd_fd(), &cancel, 1, 0);
#endif
        return;
    }
    if (vpn->killSwitch && !vpn->attachKillSwitchTunnel()) {
        vpn->killSwitchFailed = true;
        vpn->notifyFirewallError(vpn->last_err);
        const char cancel = OC_CMD_CANCEL;
#ifndef _WIN32
        (void)::write(vpn->get_cmd_fd(), &cancel, 1);
#else
        (void)::send(vpn->get_cmd_fd(), &cancel, 1, 0);
#endif
        return;
    }
    QString dns, ip, ip6, cstp, dtls;
    vpn->get_info(dns, ip, ip6);
    vpn->get_cipher_info(cstp, dtls);
    vpn->notifyConnected(dns, ip, ip6, cstp, dtls);

    vpn->logVpncScriptOutput();
}

VpnInfo::VpnInfo(QString name, StoredServer* ss, MainWindow* m)
{
    initialize(name, ss, m, nullptr);
}

VpnInfo::VpnInfo(QString name, StoredServer* ss, VpnCallbacks* callbacks)
{
    initialize(name, ss, nullptr, callbacks);
}

void VpnInfo::initialize(QString name, StoredServer* ss, MainWindow* m, VpnCallbacks* callbacks)
{
    this->m = m;
    this->callbacks = callbacks;
    last_form_empty = 0;
    this->vpninfo = openconnect_vpninfo_new(name.toUtf8().data(), validate_peer_cert, nullptr,
        process_auth_form, progress_vfn, this);
    if (this->vpninfo == nullptr) {
        throw std::runtime_error("initial setup fails");
    }

    //get loglevel preference from profile
    int loglevel = ss->get_log_level();

    if (loglevel == -1) {
        //-1 means use application default
        loglevel = m ? m->get_log_level() : PRG_INFO;
    }

    // Collect only numeric HTTP statuses from debug progress in the service.
    // Header/body dumps never reach the GUI or logger.
    openconnect_set_loglevel(vpninfo, callbacks ? PRG_DEBUG : loglevel);

    this->cmd_fd = openconnect_setup_cmd_pipe(vpninfo);
    if (this->cmd_fd == INVALID_SOCKET) {
        Logger::instance().addMessage(QObject::tr("invalid socket"));
        throw std::runtime_error("pipe setup fails");
    }
    // Keep the nonblocking write endpoint supplied by libOpenConnect. The
    // service control thread must remain responsive if its worker stops
    // draining commands; a full pipe must never block OFF or status.

    this->last_err = "";
    this->ss = ss;
    this->m = m;
    authgroup_set = 0;
    password_set = 0;
    form_attempt = 0;
    form_pass_attempt = 0;
    openconnect_set_stats_handler(this->vpninfo, stats_vfn);
    if (ss->get_token_str().isEmpty() == false) {
        openconnect_set_token_callbacks(this->vpninfo, this, lock_token_vfn, unlock_token_vfn);
        openconnect_set_token_mode(this->vpninfo,
            (oc_token_mode_t)ss->get_token_type(),
            ss->get_token_str().toUtf8().data());
    }

    //openconnect_set_protocol() checks the token with UTF8CHECK
    openconnect_set_protocol(vpninfo, ss->get_protocol_name().toUtf8().data());

    openconnect_set_setup_tun_handler(vpninfo, setup_tun_vfn);
    openconnect_set_reconnected_handler(vpninfo, reconnected_vfn);
    openconnect_set_protect_socket_handler(vpninfo, protect_socket);
}

bool VpnInfo::applyOptions()
{
    const auto options = ss->service_options();
    if (options.isEmpty()) return true;
#ifdef OCGUI_HAVE_SESSION_OPTIONS
    const auto has = [&options](const char* key) { return options.contains(QLatin1String(key)); };
    const auto number = [&options](const char* key) { return options.value(QLatin1String(key)).toInt(); };
    const auto flag = [&options](const char* key) { return options.value(QLatin1String(key)).toBool(); };
    const auto text = [&options](const char* key) { return options.value(QLatin1String(key)).toString().toUtf8(); };
    int failed = 0;

    if (has("tcpKeepalive")) openconnect_set_tcp_keepalive(vpninfo, number("tcpKeepalive"));
    if (has("forceDpd")) openconnect_set_dpd(vpninfo, number("forceDpd"));
    if (flag("noHttpKeepalive")) openconnect_set_no_http_keepalive(vpninfo, 1);

    if (has("mtu")) openconnect_set_reqmtu(vpninfo, number("mtu"));
    if (has("baseMtu")) openconnect_set_base_mtu(vpninfo, number("baseMtu"));
    if (flag("disableIpv6")) failed |= openconnect_disable_ipv6(vpninfo);
    if (has("compression")) {
        const auto mode = text("compression");
        failed |= openconnect_set_compression_mode(vpninfo,
            mode == "none" ? OC_COMPRESSION_MODE_NONE
            : mode == "all" ? OC_COMPRESSION_MODE_ALL : OC_COMPRESSION_MODE_STATELESS);
    }
    if (flag("passTos")) openconnect_set_pass_tos(vpninfo, 1);
    if (has("queueLen")) openconnect_set_queue_len(vpninfo, number("queueLen"));
    if (has("dtlsLocalPort")) openconnect_set_dtls_local_port(vpninfo, number("dtlsLocalPort"));

    if (has("useragent")) failed |= openconnect_set_useragent(vpninfo, text("useragent").constData());
    if (has("versionString")) failed |= openconnect_set_version_string(vpninfo, text("versionString").constData());
    if (has("localHostname")) failed |= openconnect_set_localname(vpninfo, text("localHostname").constData());
    if (has("sni")) failed |= openconnect_set_sni(vpninfo, text("sni").constData());

    if (flag("pfs")) openconnect_set_pfs(vpninfo, 1);
    if (flag("allowInsecureCrypto")) failed |= openconnect_set_allow_insecure_crypto(vpninfo, 1);
    if (has("gnutlsPriority")) failed |= openconnect_set_gnutls_priority(vpninfo, text("gnutlsPriority").constData());
    if (has("dtlsCiphers") || has("dtls12Ciphers")) {
        m_dtlsCiphers = text("dtlsCiphers");
        m_dtls12Ciphers = text("dtls12Ciphers");
        openconnect_set_dtls_ciphers(vpninfo,
            m_dtlsCiphers.isEmpty() ? nullptr : m_dtlsCiphers.constData(),
            m_dtls12Ciphers.isEmpty() ? nullptr : m_dtls12Ciphers.constData());
    }
    if (failed) {
        last_err = QObject::tr("OpenConnect rejected one of the server settings.");
        return false;
    }
    recordProgress(PRG_INFO, QObject::tr("Server settings applied: %1").arg(options.keys().join(", ")));
    return true;
#else
    last_err = QObject::tr("Install a build whose OpenConnect library supports the server settings.");
    return false;
#endif
}

VpnInfo::~VpnInfo()
{
    if (vpninfo != nullptr) {
        openconnect_vpninfo_free(vpninfo);
    }

    delete ss;
}

void VpnInfo::setUrl(const QUrl& url)
{
    this->mUrl = url;

    if (mUrl.scheme().isEmpty()) {
        mUrl.setScheme(QStringLiteral("https"));
    }

    openconnect_parse_url(this->vpninfo, mUrl.url().toUtf8().constData());
}

int VpnInfo::connect()
{
    int ret;
    QString cert_file, key_file;
    QString ca_file;

#ifdef OCGUI_HAVE_TLS12_API
    if (callbacks) openconnect_set_password_auth_only(vpninfo, 1);
#endif
    if (ss->get_legacy_auth()) {
        openconnect_set_xmlpost(vpninfo, 0);
        recordProgress(PRG_INFO, QObject::tr("Cisco compatibility: legacy login form without XML POST."));
    }

    if (ss->get_tls12_only()) {
#ifdef OCGUI_HAVE_TLS12_API
        if (openconnect_set_tls12_only(vpninfo, 1) != 0) {
            last_err = QObject::tr("This OpenConnect TLS backend cannot apply TLS 1.2 compatibility.");
            return -1;
        }
        recordProgress(PRG_INFO, QObject::tr("TLS compatibility: TLS 1.2 only; certificate and hostname checks remain enabled."));
#else
        last_err = QObject::tr("Install a build with TLS 1.2 compatibility support.");
        return -1;
#endif
    }

    if (killSwitch) {
        if (killSwitch->isRequested() && ss->get_proxy()) {
            last_err = QObject::tr("Kill switch supports direct OpenConnect connections. Disable the profile proxy first.");
            killSwitchFailed = true;
            notifyFirewallError(last_err);
            return -1;
        }
        // Beside a tunnel that stands the rules are there already, and to load
        // them anew would take away what that one needs to come back.
        if (pastAddress.isEmpty() && !killSwitch->prepareConnection(mUrl, last_err, &last_err_code)) {
            killSwitchFailed = true;
            // Internal to the guard and the service, not a code for clients.
            if (last_err_code == QLatin1String("verification")) last_err_code.clear();
            if (callbacks) callbacks->failureCode(last_err_code);
            // An unresolved gateway name is not a firewall fault: the block
            // is intact. It reports this as its own persistent notice, or,
            // when it still pins another gateway, has nothing to report.
            if (last_err_code != QLatin1String("gateway-unresolved-blocked"))
                notifyFirewallError(last_err);
            return -1;
        }
        if (callbacks && pastAddress.isEmpty()) callbacks->gatewayPrepared();
        // Keep Host/SNI/certificate validation on the original DNS name, while
        // making connection attempts exclusively to the pre-arm IP allowlist.
        openconnect_override_getaddrinfo(vpninfo, kill_switch_resolve);
        notifyFirewallError({});
    }

    //disable DTLS early on if specified on profile
    if (this->ss->get_disable_udp() == true) {
        ret = openconnect_disable_dtls(vpninfo);
        if (ret != 0) {
            this->last_err = QObject::tr("Error disabling DTLS (%1)").arg(ret);
            return ret;
        }
    }

    cert_file = ss->get_cert_file();
    ca_file = ss->get_ca_cert_file();
    key_file = ss->get_key_file();

    if (key_file.isEmpty() == true)
        key_file = cert_file;

    if (cert_file.isEmpty() != true) {
        openconnect_set_client_cert(vpninfo, cert_file.toUtf8().data(),
            key_file.toUtf8().data());
    }

    if (ca_file.isEmpty() != true) {
        openconnect_set_system_trust(vpninfo, 0);
        openconnect_set_cafile(vpninfo, ca_file.toUtf8().data());
#ifdef Q_OS_MACOS
    } else {
        // The bundled GnuTLS has no usable system trust store: its compiled-in
        // path is a root-owned directory that normally does not exist, so a
        // user-writable file can never add a trusted CA to the root service.
        // The public roots shipped inside the application are the trust anchor.
        const auto roots = QCoreApplication::applicationDirPath()
            + QStringLiteral("/../Resources/ca-bundle.crt");
        if (QFileInfo::exists(roots))
            openconnect_set_cafile(vpninfo, roots.toUtf8().constData());
#elif defined(Q_OS_WIN)
    } else {
        const auto roots = QCoreApplication::applicationDirPath() + "/ca-bundle.crt";
        if (QFileInfo::exists(roots)) openconnect_set_cafile(vpninfo, roots.toUtf8().constData());
#endif
    }

#ifdef Q_OS_WIN32
    const QString osName{ "win" };
#elif defined Q_OS_MACOS
    const QString osName{ "mac-intel" };
#elif defined Q_OS_LINUX
    const QString osName = QString("linux%1").arg(QSysInfo::buildCpuArchitecture() == "i386" ? "" : "-64").toStdString().c_str();
#elif defined Q_OS_FREEBSD
    const QString osName = QString("freebsd%1").arg(QSysInfo::buildCpuArchitecture() == "i386" ? "" : "-64").toStdString().c_str();
#else
#error Define OS string of other platforms...
#endif
    const auto reportedOs = ss->option(QStringLiteral("reportedOs")).toString();
    openconnect_set_reported_os(vpninfo,
        (reportedOs.isEmpty() || reportedOs == QLatin1String("auto") ? osName : reportedOs).toUtf8().constData());

    if (!applyOptions()) return -1;

    if (callbacks) callbacks->phase("login");
    loginAttempted = true;
    ret = openconnect_obtain_cookie(vpninfo);
    if (ret != 0) {
        this->last_err = authFormSeen ? QObject::tr("VPN authentication did not complete.")
            : QObject::tr("Could not reach the VPN login form (TLS/network error).");
        if (!m_lastProgressError.isEmpty()) last_err += "\n" + m_lastProgressError;
        // After the form the interface must know whether the server refused
        // what was sent (-EPERM: the form ended with an error, HTTP 403;
        // -EACCES: a wrong name or password; HTTP 401, which is how ocserv
        // answers a wrong password) or the attempt was cut short (a lost
        // connection, a bad answer, a question left unanswered): only a
        // refusal makes it forget a remembered password. A 401 has no return
        // value of its own: the library tries HTTP authentication, which is
        // off, and ends with -EINVAL the first time and -ENOENT after that,
        // so it is known by the status of the last answer.
        if (authFormSeen)
            last_err_code = (ret == -EPERM || ret == -EACCES || m_lastHttpStatus == 401)
                ? QStringLiteral("auth-refused") : QStringLiteral("auth-interrupted");
        return ret;
    }

    noteKillSwitchPeer();

    // The session cookie authenticates everything from here on. The service
    // never stores credentials, so do not keep the typed password in memory
    // for the lifetime of the connection either.
    if (callbacks) {
        ss->clear_password();
        password_set = 0;
    }

    if (callbacks) callbacks->phase("tunnel");
    ret = openconnect_make_cstp_connection(vpninfo);
    if (ret != 0) {
        this->last_err = QObject::tr("Error establishing the CSTP channel");
        return ret;
    }
    noteKillSwitchPeer(); // the server may have moved the session to another node

    if (callbacks) {
        // Checked before the tunnel is configured: the network script runs with
        // the service's privileges and receives these server-provided values.
        const struct oc_ip_info* parameters = nullptr;
        const auto invalid = openconnect_get_ip_info(vpninfo, &parameters, nullptr, nullptr) != 0 || !parameters
            ? QStringLiteral("tunnel parameters") : VpnTunnelParameters::firstInvalid(*parameters);
        if (!invalid.isEmpty()) {
            last_err = QObject::tr("The VPN server sent an invalid network parameter (%1); the connection was refused.").arg(invalid);
            return -1;
        }
    }

    if (killSwitch) {
        const struct oc_ip_info* info = nullptr;
        const struct oc_vpn_option* dtlsOptions = nullptr;
        if (openconnect_get_ip_info(vpninfo, &info, nullptr, &dtlsOptions) != 0 || !info) {
            last_err = QObject::tr("Cannot inspect VPN tunnel parameters");
            killSwitchFailed = true;
            notifyFirewallError(last_err);
            return -1;
        }
        for (auto option = dtlsOptions; option; option = option->next) {
            const auto name = QString::fromUtf8(option->option);
            if (name.compare("port", Qt::CaseInsensitive) == 0
                || name.compare("X-DTLS-Port", Qt::CaseInsensitive) == 0) {
                bool valid = false;
                const auto port = QString::fromUtf8(option->value).toUInt(&valid);
                if (!valid || !port || port > 65535
                    || !killSwitch->allowDtlsPort(quint16(port), last_err)) {
                    if (last_err.isEmpty())
                        last_err = QObject::tr("Invalid DTLS port from VPN server");
                    killSwitchFailed = true;
                    notifyFirewallError(last_err);
                    return -1;
                }
            }
        }
    }

    if (this->ss->get_disable_udp() != true) {
        ret = openconnect_setup_dtls(vpninfo, ss->get_dtls_reconnect_timeout());

        if (ret != 0) {
            this->last_err = QObject::tr("Error setting up DTLS (%1)").arg(ret);

            //FIXME: this call we possibly fail since CSTP is already connected, but will try it anyway and fail if we can't
            //we don't have any other way in the openconnect library to disable it at this stage
            ret = openconnect_disable_dtls(vpninfo);

            if (ret != 0) {
                this->last_err += QObject::tr(". Cannot disable it (%1)").arg(ret);
            }

            return ret;
        }
    }

    return 0;
}

void VpnInfo::noteKillSwitchPeer()
{
    if (!killSwitch) return;
    const struct oc_ip_info* info = nullptr;
    // gateway_addr is the peer of the last TCP connection the library made.
    if (openconnect_get_ip_info(vpninfo, &info, nullptr, nullptr) != 0 || !info || !info->gateway_addr) return;
    const char* name = openconnect_get_dnsname(vpninfo);
    auto host = name ? QString::fromUtf8(name) : mUrl.host();
    if (host.startsWith('[') && host.endsWith(']')) host = host.mid(1, host.size() - 2); // IPv6 literal
    killSwitch->noteSessionPeer(host, quint16(openconnect_get_port(vpninfo)), QString::fromUtf8(info->gateway_addr));
    if (callbacks) callbacks->peer(QString::fromUtf8(info->gateway_addr));
}

bool VpnInfo::attachKillSwitchTunnel()
{
    const struct oc_ip_info* info = nullptr;
    const auto name = openconnect_get_ifname(vpninfo);
    if (!name || openconnect_get_ip_info(vpninfo, &info, nullptr, nullptr) != 0 || !info) {
        last_err = QObject::tr("Cannot identify the VPN tunnel for the kill switch");
        return false;
    }
    if (!killSwitch->attachTunnel(QString::fromUtf8(name),
            info->addr ? QString::fromUtf8(info->addr) : QString(),
            info->addr6 ? QString::fromUtf8(info->addr6) : QString(), last_err))
        return false;
    notifyFirewallError({});
    if (callbacks) {
        // The range of its own address is routed into the tunnel like the others.
        QStringList networks;
        if (info->addr && info->netmask) networks << QString::fromLatin1(info->addr) + QLatin1Char('/') + QString::fromLatin1(info->netmask);
        for (auto route = info->split_includes; route && networks.size() <= Office::mostVpnNetworks; route = route->next)
            networks << QString::fromLatin1(route->route);
        callbacks->tunnelNetworks(networks);
        callbacks->tunnelReady(QString::fromUtf8(name));
    }
    return true;
}

void VpnInfo::mainloop()
{
    while (true) {
        int ret = openconnect_mainloop(vpninfo,
            ss->get_reconnect_timeout(),
            RECONNECT_INTERVAL_MIN);
        if (ret != 0 || killSwitchFailed) {
            if (!killSwitchFailed)
                this->last_err = QObject::tr("Disconnected");
            logVpncScriptOutput();
            break;
        }
    }
}

void VpnInfo::get_info(QString& dns, QString& ip, QString& ip6)
{
    const struct oc_ip_info* info;
    int ret = openconnect_get_ip_info(this->vpninfo, &info, nullptr, nullptr);
    if (ret == 0) {
        if (info->addr) {
            ip = info->addr;
            if (info->netmask) {
                ip += "/";
                ip += info->netmask;
            }
        }
        if (info->addr6) {
            ip6 = info->addr6;
            if (info->netmask6) {
                ip6 += "/";
                ip6 += info->netmask6;
            }
        }

        dns = info->dns[0];
        if (info->dns[1]) {
            dns += ", ";
            dns += info->dns[1];
        }
        if (info->dns[2]) {
            dns += " ";
            dns += info->dns[2];
        }
    }
    return;
}

void VpnInfo::get_cipher_info(QString& cstp, QString& dtls)
{
    const char* cipher = openconnect_get_cstp_cipher(this->vpninfo);
    if (cipher != nullptr) {
        cstp = QLatin1String(cipher);
    }
    cipher = openconnect_get_dtls_cipher(this->vpninfo);
    if (cipher != nullptr) {
        dtls = QLatin1String(cipher);
    }
}

SOCKET VpnInfo::get_cmd_fd() const
{
    return cmd_fd;
}

void VpnInfo::reset_vpn()
{
    openconnect_reset_ssl(vpninfo);
    form_pass_attempt = 0;
    password_set = 0;
    authgroup_set = 0;
    form_attempt = 0;
}

bool VpnInfo::get_minimize() const
{
    return ss->get_minimize();
}

void VpnInfo::logVpncScriptOutput()
{
    if (callbacks)
        return; // Never read/delete a user-controlled /tmp/vpnc.log as root.
    /* now read %temp%\\vpnc.log and post it to our log */
    QString tfile = QDir::tempPath() + QLatin1String("/vpnc.log");
    QFile file(tfile);
    if (file.open(QIODevice::ReadOnly) == true) {
        QTextStream in(&file);

        QString bannerMessage;
        bool processBannerMessage = false;

        while (!in.atEnd()) {
            const QString line{ in.readLine() };
            Logger::instance().addMessage(line);

            if (line == QLatin1String("--------------------- BANNER ---------------------")) {
                processBannerMessage = true;
                continue;
            }
            if (line == QLatin1String("------------------- BANNER end -------------------")) {
                processBannerMessage = false;
                continue;
            }
            if (processBannerMessage) {
                bannerMessage += line + "\n";
            }
        }
        file.close();
        if (file.remove() != true) {
            Logger::instance().addMessage(QLatin1String("Could not remove ") + QDir::toNativeSeparators(tfile) + ": " + file.errorString());
        }

        if (ss->get_batch_mode() != true && bannerMessage.isEmpty() == false) {
            // TODO: msgbox title; e.g. Accept/Continue + Disconnect on buttons
            MyMsgBox msgBox(this->m,
                bannerMessage,
                QString(""),
                QString("Accept"));
            msgBox.show();
            if (msgBox.result() == false) {
                this->m->on_disconnectClicked();
            }
        }
    } else {
        Logger::instance().addMessage(QLatin1String("Could not open ") + QDir::toNativeSeparators(tfile) + ": " + file.errorString());
    }
}

void VpnInfo::recordProgress(int level, const QString& message)
{
    // The library reports a 200 at the debug level and every other status at
    // the information level, so the status is taken from every line.
    static const QRegularExpression response("^Got HTTP response: HTTP/1\\.[01] ([1-5][0-9]{2})(?:\\s|$)");
    const auto status = response.match(message);
    if (status.hasMatch()) m_lastHttpStatus = status.captured(1).toInt();
    if (callbacks && level > PRG_INFO) {
        if (status.hasMatch()) callbacks->progress(PRG_INFO, QString("HTTP response: %1").arg(status.captured(1)));
        return;
    }
    const auto safe = safeVpnProgress(message);
    if (safe.isEmpty()) return;
    if (level == PRG_ERR) m_lastProgressError = safe.left(1024);
    if (callbacks) callbacks->progress(level, safe);
    else Logger::instance().addMessage(safe);
}

bool VpnInfo::requestInput(const QString& title, const QString& label, const QStringList& choices,
    bool secret, const QString& banner, const QString& message, QString& answer)
{
    if (callbacks)
        return callbacks->input(title, label, choices, secret, banner, message, answer);
    if (!choices.isEmpty()) {
        MyInputDialog dialog(m, title, label, choices);
        dialog.set_banner(banner, message);
        dialog.show();
        return dialog.result(answer);
    }
    MyInputDialog dialog(m, title, label, secret ? QLineEdit::Password : QLineEdit::Normal);
    dialog.set_banner(banner, message);
    dialog.show();
    return dialog.result(answer);
}

void VpnInfo::notifyError(const QString& error)
{
    if (callbacks) callbacks->error(error); else m->connectionError(error);
}

void VpnInfo::notifyFirewallError(const QString& error)
{
    if (callbacks) callbacks->firewallError(error); else m->killSwitchError(error);
}

void VpnInfo::notifyStats(const struct oc_stats* stats, const QString& dtls)
{
    if (callbacks) callbacks->stats(stats, dtls); else m->updateStats(stats, dtls);
}

void VpnInfo::notifyConnected(QString& dns, QString& ip, QString& ip6, QString& cstp, QString& dtls)
{
    if (callbacks) {
        // Only numbers leave the service; server-supplied text stays inside.
        QJsonObject assigned;
        const struct oc_ip_info* info = nullptr;
        if (openconnect_get_ip_info(vpninfo, &info, nullptr, nullptr) == 0 && info) {
            if (info->mtu > 0) assigned.insert("mtu", info->mtu);
            int networks = 0;
            for (auto route = info->split_includes; route && networks < 100000; route = route->next) ++networks;
            assigned.insert("routes", networks); // 0: all traffic goes through the VPN
        }
        const int idle = openconnect_get_idle_timeout(vpninfo);
        if (idle > 0) assigned.insert("idleTimeout", idle);
        callbacks->serverSettings(assigned);
        callbacks->connected(dns, ip, ip6, cstp, dtls);
    }
    else m->vpn_status_changed(STATUS_CONNECTED, dns, ip, ip6, cstp, dtls);
}

QByteArray VpnInfo::generateUniqueInterfaceName()
{
    //generate a hash from server_gateway (as input) and username
    size_t uhash = qHash(this->ss->get_server_gateway() + this->ss->get_username(), 0);
    QString hash = QString::number(uhash, 16);
    QString host = mUrl.host();

#ifdef _WIN32
    /* Reduce host so the total length (host + underscore + hash) fits in openconnect's buffer size */
    qsizetype maxHostLen = OC_IFNAME_MAX_LENGTH - 1 - hash.length();
    host.truncate(maxHostLen);
#endif /* _WIN32 */
    return host.append("_").append(hash).toUtf8();
}

bool VpnInfo::is_username_form_option(struct oc_auth_form* form, struct oc_form_opt* opt)
{
    bool ret = false;
    QByteArray protocolName = this->ss->get_protocol_name().toUtf8();

    if (form && opt && opt->name) {
        if (strcasecmp(OCG_PROTO_GLOBALPROTECT, protocolName.constData()) == 0) {
            ret = ( (strcasecmp(form->auth_id, "_login") == 0) && (strcasecmp(opt->name, "user") == 0) );
        }
        else {
            ret = ( strcasecmp(opt->name, "username") == 0 );
        }
    }

    return ret;
}

bool VpnInfo::is_password_form_option(struct oc_auth_form* form, struct oc_form_opt* opt)
{
    bool ret = false;
    QByteArray protocolName = this->ss->get_protocol_name().toUtf8();

    if (form && opt && opt->name) {
        if (strcasecmp(OCG_PROTO_GLOBALPROTECT, protocolName.constData()) == 0) {
            ret = ( (strcasecmp(form->auth_id, "_login") == 0) && (strcasecmp(opt->name, "passwd") == 0) );
        }
        else if (strcasecmp(OCG_PROTO_FORTINET, protocolName.constData()) == 0) {
            ret = ( (strcasecmp(form->auth_id, "_login") == 0) && (strcasecmp(opt->name, "credential") == 0) );
        }
        else {
            ret = ( strcasecmp(opt->name, "password") == 0 );
        }
    }

    return ret;
}
