// SPDX-License-Identifier: GPL-2.0-or-later
#include "NetworkGuard.h"
#include "WindowsDnsBootstrap.h"
#include "WindowsOfficeFilters.h"
#include "WindowsSystemService.h"
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMutexLocker>
#include <QNetworkInterface>
#include <QSaveFile>
#include <QSet>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <tuple>
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include "WindowsWfpConstants.h"
#include <iphlpapi.h>
#include <netioapi.h>
#include <sddl.h>
// clang-format on
#include <vector>

namespace {
// Stable project-owned keys; no filters from another provider are mutated.
const GUID providerKey{ 0xe17433be, 0xa4d4, 0x4c79, { 0x91, 0x40, 0x8b, 0x9a, 0x54, 0xe2, 0x77, 0x61 } };
const GUID sublayerKey{ 0xd754b232, 0x635f, 0x478c, { 0xa4, 0xd6, 0xb8, 0xb5, 0x0b, 0x5b, 0xc2, 0x11 } };
const std::array<GUID, 4> layers{ FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 };
bool status(DWORD result, QString& error, const char* operation)
{
    if (!result)
        return true;
    error = QString("WFP %1 failed (0x%2)").arg(operation).arg(qulonglong(result), 8, 16, QChar('0'));
    return false;
}
struct Blob {
    FWP_BYTE_BLOB* value = nullptr;
    ~Blob()
    {
        if (value)
            FwpmFreeMemory0(reinterpret_cast<void**>(&value));
    }
};
struct SystemAccess {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    FWP_BYTE_BLOB blob{};
    SystemAccess()
    {
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;0x00000001;;;SY)", SDDL_REVISION_1, &descriptor, nullptr)) {
            blob.size = GetSecurityDescriptorLength(descriptor);
            blob.data = static_cast<UINT8*>(descriptor);
        }
    }
    ~SystemAccess()
    {
        if (descriptor)
            LocalFree(descriptor);
    }
};
struct Transaction {
    HANDLE engine;
    bool open;
    Transaction(HANDLE handle, QString& error)
        : engine(handle)
        , open(status(FwpmTransactionBegin0(handle, 0), error, "transaction"))
    {
    }
    ~Transaction()
    {
        if (open)
            FwpmTransactionAbort0(engine);
    }
    bool commit(QString& error)
    {
        if (!open)
            return false;
        const auto r = FwpmTransactionCommit0(engine);
        if (!r)
            open = false;
        return status(r, error, "commit");
    }
};
struct Conditions {
    std::vector<FWPM_FILTER_CONDITION0> values;
    FWP_BYTE_ARRAY16 v6{};
    FWP_V6_ADDR_AND_MASK mask{};
    std::deque<FWP_V4_ADDR_AND_MASK> ranges4; // a deque never moves what a condition points to
    std::deque<FWP_V6_ADDR_AND_MASK> ranges6;
    UINT64 luid = 0;
    void number(const GUID& key, UINT32 value, FWP_DATA_TYPE type = FWP_UINT32, FWP_MATCH_TYPE match = FWP_MATCH_EQUAL)
    {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = key;
        c.matchType = match;
        c.conditionValue.type = type;
        if (type == FWP_UINT8)
            c.conditionValue.uint8 = UINT8(value);
        else if (type == FWP_UINT16)
            c.conditionValue.uint16 = UINT16(value);
        else
            c.conditionValue.uint32 = value;
        values.push_back(c);
    }
    bool address(const GUID& key, const QString& value)
    {
        QHostAddress address(value);
        if (address.isNull())
            return false;
        if (address.protocol() == QAbstractSocket::IPv4Protocol)
            number(key, address.toIPv4Address());
        else {
            const auto bytes = address.toIPv6Address();
            std::memcpy(v6.byteArray16, bytes.c, 16);
            FWPM_FILTER_CONDITION0 c{};
            c.fieldKey = key;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
            c.conditionValue.byteArray16 = &v6;
            values.push_back(c);
        }
        return true;
    }
    void app(FWP_BYTE_BLOB* app)
    {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        c.conditionValue.byteBlob = app;
        values.push_back(c);
    }
    void user(FWP_BYTE_BLOB* sd)
    {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_ALE_USER_ID;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
        c.conditionValue.sd = sd;
        values.push_back(c);
    }
    void prefix(const QString& ip, UINT8 length)
    {
        const auto bytes = QHostAddress(ip).toIPv6Address();
        std::memcpy(mask.addr, bytes.c, 16);
        mask.prefixLength = length;
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_V6_ADDR_MASK;
        c.conditionValue.v6AddrMask = &mask;
        values.push_back(c);
    }
    // "10.20.0.0/16". Windows needs one of several conditions on the same field.
    void range(const GUID& key, const QString& text)
    {
        const QHostAddress address(text.section('/', 0, 0));
        const int length = text.section('/', 1).toInt();
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = key;
        c.matchType = FWP_MATCH_EQUAL;
        if (address.protocol() == QAbstractSocket::IPv4Protocol) {
            ranges4.push_back({ address.toIPv4Address(), length ? ~UINT32(0) << (32 - length) : 0 });
            c.conditionValue.type = FWP_V4_ADDR_MASK;
            c.conditionValue.v4AddrMask = &ranges4.back();
        } else {
            FWP_V6_ADDR_AND_MASK value{};
            const auto bytes = address.toIPv6Address();
            std::memcpy(value.addr, bytes.c, 16);
            value.prefixLength = UINT8(length);
            ranges6.push_back(value);
            c.conditionValue.type = FWP_V6_ADDR_MASK;
            c.conditionValue.v6AddrMask = &ranges6.back();
        }
        values.push_back(c);
    }
    void networkInterface(const GUID& key, UINT64 value)
    {
        luid = value;
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = key;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_UINT64;
        c.conditionValue.uint64 = &luid;
        values.push_back(c);
    }
};
bool filter(HANDLE engine, const GUID& layer, bool persistent, FWP_ACTION_TYPE action,
    UINT64 weight, Conditions& conditions, const wchar_t* name, QString& error, UINT64* id = nullptr, const GUID* key = nullptr)
{
    FWPM_FILTER0 item{};
    if (key)
        item.filterKey = *key; // otherwise Windows chooses one
    item.providerKey = const_cast<GUID*>(&providerKey);
    item.subLayerKey = sublayerKey;
    item.layerKey = layer;
    item.displayData.name = const_cast<wchar_t*>(name);
    item.flags = persistent ? FWPM_FILTER_FLAG_PERSISTENT : 0;
    item.action.type = action;
    item.weight.type = FWP_UINT64;
    item.weight.uint64 = &weight;
    item.numFilterConditions = UINT32(conditions.values.size());
    item.filterCondition = conditions.values.data();
    UINT64 result = 0;
    const auto ok = status(FwpmFilterAdd0(engine, &item, nullptr, &result), error, "add filter");
    if (id)
        *id = result;
    return ok;
}
GUID guid(const QUuid& key)
{
    GUID result{ key.data1, key.data2, key.data3, {} };
    std::copy(std::begin(key.data4), std::end(key.data4), result.Data4);
    return result;
}
// "office" receives the lasting office permits among them, by their key: also
// those another run of the service has left behind. "look" is shown each one.
QList<quint64> owned(HANDLE engine, QString& error, int* blocks = nullptr, QHash<QUuid, quint64>* office = nullptr,
    const std::function<void(const FWPM_FILTER0&)>& look = {})
{
    QList<quint64> result;
    if (blocks)
        *blocks = 0;
    FWPM_PROVIDER0* provider = nullptr;
    const auto found = FwpmProviderGetByKey0(engine, &providerKey, &provider);
    if (found == FWP_E_PROVIDER_NOT_FOUND)
        return result;
    if (!status(found, error, "read provider"))
        return result;
    FwpmFreeMemory0(reinterpret_cast<void**>(&provider));
    for (const auto& layer : layers) {
        FWPM_FILTER_ENUM_TEMPLATE0 request{};
        request.providerKey = const_cast<GUID*>(&providerKey);
        request.layerKey = layer;
        request.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
        request.actionMask = 0xffffffff;
        HANDLE enumeration = nullptr;
        if (!status(FwpmFilterCreateEnumHandle0(engine, &request, &enumeration), error, "enumerate"))
            return {};
        bool done = false;
        while (!done) {
            FWPM_FILTER0** entries = nullptr;
            UINT32 count = 0;
            const auto code = FwpmFilterEnum0(engine, enumeration, 128, &entries, &count);
            if (!status(code, error, "read filters")) {
                FwpmFilterDestroyEnumHandle0(engine, enumeration);
                return {};
            }
            for (UINT32 i = 0; i < count; ++i) {
                if (entries[i]->providerKey && IsEqualGUID(*entries[i]->providerKey, providerKey)) {
                    result << entries[i]->filterId;
                    const auto& id = entries[i]->filterKey;
                    const QUuid key(id.Data1, id.Data2, id.Data3, id.Data4[0], id.Data4[1], id.Data4[2], id.Data4[3],
                        id.Data4[4], id.Data4[5], id.Data4[6], id.Data4[7]);
                    if (office && WindowsOffice::isOfficeKey(key))
                        office->insert(key, entries[i]->filterId);
                    if (look)
                        look(*entries[i]);
                    if (blocks && entries[i]->action.type == FWP_ACTION_BLOCK && !entries[i]->numFilterConditions
                        && (entries[i]->flags & FWPM_FILTER_FLAG_PERSISTENT))
                        ++*blocks;
                }
            }
            if (entries)
                FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
            done = count < 128;
            if (result.size() > 2048) {
                error = "Unexpected number of owned WFP filters";
                break;
            }
        }
        FwpmFilterDestroyEnumHandle0(engine, enumeration);
        if (!error.isEmpty())
            return {};
    }
    return result;
}
bool literal(const QString& text)
{
    QHostAddress ip(text);
    return !text.contains('%') && !ip.isNull() && !ip.isLoopback() && !ip.isMulticast();
}
// Stands for "no gateway chosen yet" in a policy and in the saved state.
const QString unconfigured = QStringLiteral("unconfigured.invalid");
bool sameGateway(const QString& host, quint16 port, const QString& otherHost, quint16 otherPort)
{
    return port == otherPort && host.compare(otherHost, Qt::CaseInsensitive) == 0;
}
bool sameRules(const NetworkGuard::Policy& a, const NetworkGuard::Policy& b)
{
    return std::tie(a.host, a.addresses, a.port, a.udpPorts, a.interfaceName, a.ipv4, a.ipv6, a.ike)
        == std::tie(b.host, b.addresses, b.port, b.udpPorts, b.interfaceName, b.ipv4, b.ipv6, b.ike)
        && std::equal(a.sessionEndpoints.cbegin(), a.sessionEndpoints.cend(), b.sessionEndpoints.cbegin(), b.sessionEndpoints.cend(),
            [](const NetworkGuard::Endpoint& one, const NetworkGuard::Endpoint& other) {
                return std::tie(one.host, one.addresses, one.port, one.udpPorts)
                    == std::tie(other.host, other.addresses, other.port, other.udpPorts);
            });
}
// setAccess() has refused what is not valid.
QList<WindowsOffice::Permit> exceptionsFor(const Office::Access& access)
{
    QList<WindowsOffice::Permit> result;
    QString ignored;
    WindowsOffice::permits(access, result, ignored);
    return result;
}
// The DNS client returns answers as they arrive. Attempts go through the
// pinned list from its head, so IPv4 comes first, as on macOS: on a network
// without IPv6 the list must not start with addresses that cannot be reached.
// Nothing is dropped and each family keeps its order.
void ipv4First(QStringList& addresses)
{
    std::stable_partition(addresses.begin(), addresses.end(), [](const QString& ip) {
        return QHostAddress(ip).protocol() == QAbstractSocket::IPv4Protocol;
    });
}
// The saved intent and gateway. "enabled" is set as soon as it is known, also
// when the rest of the file turns out to be of no use.
bool readState(const QString& path, NetworkGuard::Policy& policy, bool& enabled, QString& error)
{
    if (!WindowsSystemService::trustedFile(path)) {
        error = "Unsafe Windows service state";
        return false;
    }
    // Windows refuses to replace a file whose read handle is still open: it is
    // closed again before anybody writes a fresh one.
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 65536) {
        error = "Cannot read Windows service state";
        return false;
    }
    QJsonParseError parse;
    const auto object = QJsonDocument::fromJson(file.readAll(), &parse).object();
    if (parse.error != QJsonParseError::NoError || object.value("schema").toInt() != 2 || !object.value("enabled").isBool()) {
        error = "Invalid Windows service state";
        return false;
    }
    enabled = object.value("enabled").toBool();
    policy = {};
    policy.host = object.value("host").toString();
    const auto port = object.value("port").toInt(443);
    if (port < 1 || port > 65535) {
        error = "Invalid saved VPN port";
        return false;
    }
    policy.port = quint16(port);
    policy.udpPorts << quint16(port);
    for (const auto& ip : object.value("addresses").toArray()) {
        if (!literal(ip.toString())) {
            error = "Invalid saved VPN address";
            return false;
        }
        policy.addresses << ip.toString();
    }
    return true;
}
bool tunnel(const NetworkGuard::Policy& policy, UINT64& luid, QString& error)
{
    NET_LUID result{};
    const auto alias = policy.interfaceName.toStdWString();
    MIB_IF_ROW2 row{};
    if (alias.empty() || ConvertInterfaceAliasToLuid(alias.c_str(), &result) != NO_ERROR) {
        error = "VPN adapter was not found";
        return false;
    }
    row.InterfaceLuid = result;
    if (GetIfEntry2(&row) != NO_ERROR || row.OperStatus != IfOperStatusUp) {
        error = "VPN adapter is not up";
        return false;
    }
    bool found4 = policy.ipv4.isEmpty(), found6 = policy.ipv6.isEmpty();
    // Qt's Windows interface name can be a GUID rather than the friendly alias.
    for (const auto& adapter : QNetworkInterface::allInterfaces()) {
        if (adapter.humanReadableName() != policy.interfaceName && adapter.index() != int(row.InterfaceIndex))
            continue;
        for (const auto& address : adapter.addressEntries()) {
            found4 |= !policy.ipv4.isEmpty() && address.ip() == QHostAddress(policy.ipv4);
            found6 |= !policy.ipv6.isEmpty() && address.ip() == QHostAddress(policy.ipv6);
        }
    }
    if (!found4 || !found6 || (policy.ipv4.isEmpty() && policy.ipv6.isEmpty())) {
        error = "VPN addresses were not assigned to the expected adapter";
        return false;
    }
    luid = result.Value;
    return true;
}
}

struct NetworkGuard::WindowsState {
    HANDLE persistent = nullptr, dynamic = nullptr;
    QList<quint64> permits; // gateway, name servers and tunnel, in the dynamic session
    bool current = false;   // they are those of m_policy; false after a failed replace()
    QStringList dns;        // the name servers of a lookup that is running now
    // Who asks a name server takes this one first and lets go of m_mutex while
    // it waits. Closing the network, an exception that is withdrawn, OFF and
    // the checks need only m_mutex, so none of them waits for a name server.
    QMutex lookups;
    std::atomic<bool> closing{ false }; // blockNow() came after the last command of a person
    // What was asked for last is what counts. The saved intent is older than
    // any command of this run, also of one that waits for m_mutex while a
    // restore reads the file.
    QMutex wishes;
    bool commanded = false;
    // The last gateway with known addresses. OFF keeps it, in the saved state
    // as well: closing the network must not depend on a name server.
    Endpoint remembered;
    QByteArray saved; // the state file as it was last written
    QList<WindowsOffice::Permit> exceptions; // what should let an office through
    QHash<QUuid, quint64> passing;           // those of them in the dynamic session
    ~WindowsState()
    {
        if (dynamic)
            FwpmEngineClose0(dynamic);
        if (persistent)
            FwpmEngineClose0(persistent);
    }
    void want(std::atomic<bool>& requested, bool on, bool command = true)
    {
        QMutexLocker lock(&wishes);
        if (!command && commanded)
            return;
        commanded |= command;
        requested = on;
    }
    void remember(const Policy& policy)
    {
        if (!policy.host.isEmpty() && policy.host != unconfigured && (!policy.addresses.isEmpty() || remembered.addresses.isEmpty()))
            remembered = { policy.host, policy.addresses, policy.port, {} };
    }
    // The recovery works in a process of its own and has read nothing yet, and
    // a service whose start failed neither.
    void recall(const QString& path)
    {
        Policy last;
        bool enabled = false;
        QString ignored;
        if (remembered.host.isEmpty() && QFile::exists(path) && readState(path, last, enabled, ignored))
            remember(last);
    }
    // What is written down: the intent and the gateway.
    QByteArray state(bool enabled, const Policy& policy) const
    {
        Endpoint gateway{ policy.host, policy.addresses, policy.port, {} };
        if (!enabled && gateway.addresses.isEmpty() && !remembered.host.isEmpty())
            gateway = remembered;
        const QJsonObject object{ { "schema", 2 }, { "enabled", enabled }, { "host", gateway.host }, { "port", int(gateway.port) },
            { "addresses", QJsonArray::fromStringList(gateway.addresses) } };
        return QJsonDocument(object).toJson();
    }
    bool open(QString& error)
    {
        if (persistent && dynamic)
            return true;
        if (!persistent && !status(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &persistent), error, "open engine"))
            return false;
        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        return dynamic || status(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &dynamic), error, "open dynamic session");
    }
    bool objects(QString& error)
    {
        if (!open(error))
            return false;
        FWPM_PROVIDER0 provider{};
        provider.providerKey = providerKey;
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        provider.serviceName = const_cast<wchar_t*>(L"OpenConnectKillSwitch");
        provider.displayData.name = const_cast<wchar_t*>(L"OpenConnect Kill Switch");
        auto code = FwpmProviderAdd0(persistent, &provider, nullptr);
        if (code != FWP_E_ALREADY_EXISTS && !status(code, error, "provider"))
            return false;
        FWPM_SUBLAYER0 layer{};
        layer.subLayerKey = sublayerKey;
        layer.providerKey = const_cast<GUID*>(&providerKey);
        layer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        layer.weight = 0xefff;
        layer.displayData.name = const_cast<wchar_t*>(L"OpenConnect network protection");
        code = FwpmSubLayerAdd0(persistent, &layer, nullptr);
        return code == FWP_E_ALREADY_EXISTS || status(code, error, "sublayer");
    }
    bool dhcpClient(Blob& id, QString& error)
    {
        wchar_t system[MAX_PATH]{};
        if (!GetSystemDirectoryW(system, MAX_PATH)) {
            error = "Cannot locate System32";
            return false;
        }
        const auto path = (QString::fromWCharArray(system) + "/svchost.exe").toStdWString();
        return status(FwpmGetAppIdFromFileName0(path.c_str(), &id.value), error, "DHCP app identity");
    }
    bool allowDhcp(size_t layer, FWP_BYTE_BLOB* client, QString& error)
    {
        Conditions ports;
        ports.app(client);
        ports.number(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP, FWP_UINT8);
        ports.number(FWPM_CONDITION_IP_LOCAL_PORT, layer % 2 ? 546 : 68, FWP_UINT16);
        ports.number(FWPM_CONDITION_IP_REMOTE_PORT, layer % 2 ? 547 : 67, FWP_UINT16);
        return filter(persistent, layers[layer], true, FWP_ACTION_PERMIT, 100, ports, L"OpenConnect system DHCP bootstrap", error);
    }
    // All of them at once, or they stay as they are.
    bool renew(const QList<quint64>& bootstrap, FWP_BYTE_BLOB* client, QString& error)
    {
        Transaction transaction(persistent, error);
        if (!transaction.open)
            return false;
        for (const auto id : bootstrap)
            if (!status(FwpmFilterDeleteById0(persistent, id), error, "remove DHCP permit"))
                return false;
        for (size_t i = 0; i < layers.size(); ++i)
            if (!allowDhcp(i, client, error))
                return false;
        return transaction.commit(error);
    }
    bool base(QString& error)
    {
        if (!objects(error))
            return false;
        Blob dhcp;
        QString unknown;
        const bool named = dhcpClient(dhcp, unknown);
        int count = 0;
        QList<quint64> bootstrap;
        bool renamed = false;
        owned(persistent, error, &count, nullptr, [&](const FWPM_FILTER0& item) {
            for (UINT32 i = 0; i < item.numFilterConditions; ++i) {
                const auto& condition = item.filterCondition[i];
                if (!(item.flags & FWPM_FILTER_FLAG_PERSISTENT) || !IsEqualGUID(condition.fieldKey, FWPM_CONDITION_ALE_APP_ID)
                    || condition.conditionValue.type != FWP_BYTE_BLOB_TYPE)
                    continue;
                const auto id = condition.conditionValue.byteBlob;
                bootstrap << item.filterId;
                renamed |= named && (id->size != dhcp.value->size || std::memcmp(id->data, dhcp.value->data, id->size));
            }
        });
        if (!error.isEmpty())
            return false;
        if (count == 4) {
            // The block outlives a restart, but the name in these permits holds
            // the number of the system volume, which may be another one then.
            // Without them the computer gets no address in any network. The
            // block itself is there either way.
            if (renamed)
                renew(bootstrap, dhcp.value, unknown);
            return true;
        }
        if (count) {
            error = "Incomplete persistent WFP policy; disable explicitly to recover";
            return false;
        }
        if (!named) {
            error = unknown;
            return false;
        }
        Transaction transaction(persistent, error);
        if (!transaction.open)
            return false;
        for (size_t i = 0; i < layers.size(); ++i) {
            Conditions all;
            if (!filter(persistent, layers[i], true, FWP_ACTION_BLOCK, 1, all, L"OpenConnect block outside VPN", error))
                return false;
            Conditions loop;
            loop.number(FWPM_CONDITION_FLAGS, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_UINT32, FWP_MATCH_FLAGS_ALL_SET);
            if (!filter(persistent, layers[i], true, FWP_ACTION_PERMIT, 100, loop, L"OpenConnect loopback bootstrap", error))
                return false;
            if (!allowDhcp(i, dhcp.value, error))
                return false;
            if (i % 2) {
                const QList<UINT16> types = i < 2 ? QList<UINT16>{ 133, 135, 136 } : QList<UINT16>{ 134, 135, 136 };
                const QStringList scopes = i < 2 ? QStringList{ "fe80::", "ff02::" } : QStringList{ "fe80::" };
                for (const auto& scope : scopes)
                    for (auto type : types) {
                        Conditions ndp;
                        ndp.prefix(scope, scope == "fe80::" ? 10 : 16);
                        ndp.number(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_ICMPV6, FWP_UINT8);
                        ndp.number(FWPM_CONDITION_IP_LOCAL_PORT, type, FWP_UINT16);
                        if (!filter(persistent, layers[i], true, FWP_ACTION_PERMIT, 100, ndp, L"OpenConnect IPv6 neighbor bootstrap", error))
                            return false;
                    }
            }
        }
        return transaction.commit(error);
    }
    bool endpoint(const QString& ip, quint16 port, UINT8 protocol, FWP_BYTE_BLOB* app, QString& error, QList<quint64>& ids,
        const wchar_t* name = L"OpenConnect service endpoint")
    {
        if (!literal(ip) || !port) {
            error = "Invalid VPN endpoint address or port";
            return false;
        }
        SystemAccess system;
        if (!system.descriptor) {
            error = "Cannot constrain the endpoint to LocalSystem";
            return false;
        }
        Conditions conditions;
        conditions.address(FWPM_CONDITION_IP_REMOTE_ADDRESS, ip);
        conditions.app(app);
        conditions.user(&system.blob);
        conditions.number(FWPM_CONDITION_IP_PROTOCOL, protocol, FWP_UINT8);
        conditions.number(FWPM_CONDITION_IP_REMOTE_PORT, port, FWP_UINT16);
        UINT64 id = 0;
        const auto index = QHostAddress(ip).protocol() == QAbstractSocket::IPv4Protocol ? 0 : 1;
        if (!filter(dynamic, layers[index], false, FWP_ACTION_PERMIT, 200, conditions, name, error, &id))
            return false;
        ids << id;
        return true;
    }
    bool service(Blob& app, QString& error)
    {
        const auto path = QDir::toNativeSeparators(QCoreApplication::applicationFilePath()).toStdWString();
        return status(FwpmGetAppIdFromFileName0(path.c_str(), &app.value), error, "service app identity");
    }
    // The program that speaks IKEv2 (src/ikev2); the service starts it.
    bool ikeEngine(Blob& app, QString& error)
    {
        const auto path = QDir::toNativeSeparators(QCoreApplication::applicationDirPath() + "/ocgui-ikev2.exe").toStdWString();
        return status(FwpmGetAppIdFromFileName0(path.c_str(), &app.value), error, "IKEv2 app identity");
    }
    // Gateway, tunnel and, while a lookup is running, its name servers.
    bool replace(const Policy& policy, QString& error)
    {
        current = false;
        if (!open(error))
            return false;
        Transaction transaction(dynamic, error);
        if (!transaction.open)
            return false;
        for (auto id : permits) {
            const auto code = FwpmFilterDeleteById0(dynamic, id);
            if (code != FWP_E_FILTER_NOT_FOUND && !status(code, error, "remove permit"))
                return false;
        }
        QList<quint64> next;
        Blob app;
        if (!service(app, error))
            return false;
        auto endpoints = policy.sessionEndpoints;
        endpoints.prepend({ policy.host, policy.addresses, policy.port, policy.udpPorts });
        for (const auto& endpoint : endpoints)
            for (const auto& ip : endpoint.addresses) {
                if (!this->endpoint(ip, endpoint.port, IPPROTO_TCP, app.value, error, next))
                    return false;
                for (auto port : endpoint.udpPorts)
                    if (!this->endpoint(ip, port, IPPROTO_UDP, app.value, error, next))
                        return false;
            }
        if (policy.ike) {
            Blob engine;
            if (!ikeEngine(engine, error))
                return false;
            for (const auto& ip : policy.addresses)
                for (const quint16 port : { 500, 4500 })
                    if (QHostAddress(ip).protocol() == QAbstractSocket::IPv4Protocol
                        && !this->endpoint(ip, port, IPPROTO_UDP, engine.value, error, next, L"OpenConnect IKEv2 gateway"))
                        return false;
        }
        for (const auto& server : std::as_const(dns)) {
            QHostAddress ip(server);
            if (ip.isLoopback())
                continue;
            ip.setScopeId({});
            if (!endpoint(ip.toString(), 53, IPPROTO_UDP, app.value, error, next)
                || !endpoint(ip.toString(), 53, IPPROTO_TCP, app.value, error, next))
                return false;
        }
        if (!policy.interfaceName.isEmpty()) {
            UINT64 luid = 0;
            if (!tunnel(policy, luid, error))
                return false;
            for (size_t i = 0; i < layers.size(); ++i) {
                const auto ip = i % 2 ? policy.ipv6 : policy.ipv4;
                if (ip.isEmpty())
                    continue;
                // The adapter that owns the address, not the one a packet leaves or
                // comes in through: after any change of the filters, also one of
                // another program, Windows judges a running connection by its next
                // packet, and that may be one of the other direction. Then only the
                // address and its adapter are known, and the connection would end.
                Conditions conditions;
                conditions.networkInterface(FWPM_CONDITION_IP_LOCAL_INTERFACE, luid);
                conditions.address(FWPM_CONDITION_IP_LOCAL_ADDRESS, ip);
                UINT64 id = 0;
                if (!filter(dynamic, layers[i], false, FWP_ACTION_PERMIT, 150, conditions, L"OpenConnect exact VPN adapter", error, &id))
                    return false;
                next << id;
            }
        }
        if (!transaction.commit(error))
            return false;
        permits = next;
        current = true;
        return true;
    }
    bool add(const WindowsOffice::Permit& permit, UINT64& id, QString& error)
    {
        if (permit.kind == WindowsOffice::Permit::Kind::Check) {
            Blob app;
            QList<quint64> ids;
            if (!service(app, error)
                || !endpoint(permit.remote.first().section('/', 0, 0), permit.port, IPPROTO_TCP, app.value, error, ids, L"OpenConnect check server"))
                return false;
            id = ids.first();
            return true;
        }
        Conditions conditions;
        conditions.networkInterface(permit.arrival ? FWPM_CONDITION_IP_ARRIVAL_INTERFACE : FWPM_CONDITION_IP_LOCAL_INTERFACE, permit.adapter);
        for (const auto& range : permit.local)
            conditions.range(FWPM_CONDITION_IP_LOCAL_ADDRESS, range);
        for (const auto& range : permit.remote)
            conditions.range(FWPM_CONDITION_IP_REMOTE_ADDRESS, range);
        if (permit.protocol)
            conditions.number(FWPM_CONDITION_IP_PROTOCOL, permit.protocol, FWP_UINT8);
        for (const auto port : permit.remotePorts)
            conditions.number(FWPM_CONDITION_IP_REMOTE_PORT, port, FWP_UINT16);
        for (const auto port : permit.localPorts)
            conditions.number(FWPM_CONDITION_IP_LOCAL_PORT, port, FWP_UINT16);
        if (permit.localPortsFrom)
            conditions.number(FWPM_CONDITION_IP_LOCAL_PORT, permit.localPortsFrom, FWP_UINT16, FWP_MATCH_GREATER_OR_EQUAL);
        // Only what outlives this process needs a key of its own. The filters
        // of a process that has just died may still be there for a moment.
        const auto key = guid(permit.key());
        using Kind = WindowsOffice::Permit::Kind;
        const bool closed = permit.kind == Kind::Closed;
        return filter(permit.lasting ? persistent : dynamic, layers[size_t(permit.layer)], permit.lasting,
            closed ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT, closed ? 145 : 140, conditions,
            closed ? L"OpenConnect local network, closed" : permit.kind == Kind::Device ? L"OpenConnect local network"
                : permit.kind == Kind::Neighbour ? L"OpenConnect office neighbour" : L"OpenConnect office connection",
            error, &id, permit.lasting ? &key : nullptr);
    }
    // One transaction: what is new comes, what is not wanted any more goes,
    // and nothing else is touched. All of it or nothing.
    bool change(bool lasting, const QList<WindowsOffice::Permit>& more, const QHash<QUuid, quint64>& less, QString& error)
    {
        if (more.isEmpty() && less.isEmpty())
            return true;
        const auto engine = lasting ? persistent : dynamic;
        Transaction transaction(engine, error);
        if (!transaction.open)
            return false;
        auto next = passing;
        for (const auto& permit : more) {
            UINT64 id = 0;
            if (!add(permit, id, error))
                return false;
            if (!lasting)
                next.insert(permit.key(), id);
        }
        for (auto entry = less.cbegin(); entry != less.cend(); ++entry) {
            const auto code = FwpmFilterDeleteById0(engine, entry.value());
            if (code != FWP_E_FILTER_NOT_FOUND && !status(code, error, "remove office permit"))
                return false;
            if (!lasting)
                next.remove(entry.key());
        }
        if (!transaction.commit(error))
            return false;
        passing = next;
        return true;
    }
    // Makes the loaded exceptions the given ones. It compares with what Windows
    // really holds, so the lasting ones of an earlier run are taken over or go.
    bool office(const QList<WindowsOffice::Permit>& wanted, QString& error)
    {
        error.clear();
        exceptions = wanted;
        if (!open(error))
            return false;
        QHash<QUuid, quint64> goneLasting;
        const auto ids = owned(persistent, error, nullptr, &goneLasting);
        if (!error.isEmpty())
            return false;
        auto gonePassing = passing;
        QList<WindowsOffice::Permit> newLasting, newPassing;
        for (const auto& permit : wanted) {
            // What is wanted never goes. It is added if Windows has lost it.
            if (!ids.contains((permit.lasting ? goneLasting : gonePassing).take(permit.key())))
                (permit.lasting ? newLasting : newPassing) << permit;
        }
        if ((!newLasting.isEmpty() || !newPassing.isEmpty()) && !objects(error))
            return false;
        // Windows does not let a dynamic session change persistent filters, so
        // these are two transactions, never open at the same time. What moves
        // from one to the other is added there before it goes here.
        bool done = true;
        for (const bool lasting : { goneLasting.isEmpty(), !goneLasting.isEmpty() }) {
            const auto& more = lasting ? newLasting : newPassing;
            const auto& less = lasting ? goneLasting : gonePassing;
            QString problem;
            if (change(lasting, more, less, problem))
                continue;
            // What was taken away must not stay because something new failed.
            QString ignored;
            if (!more.isEmpty())
                change(lasting, {}, less, ignored);
            if (done)
                error = problem;
            done = false;
        }
        return done;
    }
    // Exactly the filters that belong to the block, and no others of ours.
    bool complete(QString& error)
    {
        int blocks = 0;
        QHash<QUuid, quint64> lasting;
        const auto filters = owned(persistent, error, &blocks, &lasting);
        if (!error.isEmpty())
            return false;
        const QSet<quint64> loaded(filters.cbegin(), filters.cend());
        bool same = blocks == 4 && loaded.size() == 21 + lasting.size() + permits.size() + passing.size();
        for (const auto id : std::as_const(permits))
            same = same && loaded.contains(id);
        qsizetype expected = 0;
        for (const auto& permit : std::as_const(exceptions)) {
            const auto& there = permit.lasting ? lasting : passing;
            expected += permit.lasting;
            same = same && there.contains(permit.key()) && loaded.contains(there.value(permit.key()));
        }
        same = same && lasting.size() == expected && passing.size() == exceptions.size() - expected;
        if (!same)
            error = "The complete IPv4/IPv6 policy could not be verified";
        return same;
    }
    bool remove(QString& error)
    {
        if (!open(error))
            return false;
        // First close all dynamic permits owned by this process. A stopped or
        // crashed previous service already lost its permits in the WFP engine.
        if (!permits.isEmpty() || !passing.isEmpty()) {
            Transaction transaction(dynamic, error);
            if (!transaction.open)
                return false;
            for (auto id : permits + passing.values()) {
                const auto code = FwpmFilterDeleteById0(dynamic, id);
                if (code != FWP_E_FILTER_NOT_FOUND && !status(code, error, "remove dynamic filter"))
                    return false;
            }
            if (!transaction.commit(error))
                return false;
            permits.clear();
            passing.clear();
        }
        current = false;
        Transaction transaction(persistent, error);
        if (!transaction.open)
            return false;
        const auto ids = owned(persistent, error);
        if (!error.isEmpty())
            return false;
        // A service that hangs and cannot be ended keeps what it holds in its
        // own session. Those only let something through. The block goes all the
        // same; that something is left is found by the check that follows.
        constexpr DWORD ofAnotherSession = 0x8032000c; // FWP_E_WRONG_SESSION
        bool left = false;
        for (auto id : ids) {
            const auto code = FwpmFilterDeleteById0(persistent, id);
            if (code == ofAnotherSession)
                left = true;
            else if (!status(code, error, "remove owned filter"))
                return false;
        }
        if (!left) {
            const auto sub = FwpmSubLayerDeleteByKey0(persistent, &sublayerKey);
            if (sub != FWP_E_SUBLAYER_NOT_FOUND && !status(sub, error, "remove sublayer"))
                return false;
            const auto provider = FwpmProviderDeleteByKey0(persistent, &providerKey);
            if (provider != FWP_E_PROVIDER_NOT_FOUND && !status(provider, error, "remove provider"))
                return false;
        }
        if (!transaction.commit(error))
            return false;
        exceptions.clear();
        return true;
    }
};

NetworkGuard::NetworkGuard(Runner runner, QString statePath, QString bootPath, StatePruner prune, DnsLookup lookup, QStringList servers)
    : m_windows(std::make_unique<WindowsState>())
    , m_dnsLookup(lookup ? std::move(lookup) : DnsLookup(WindowsDnsBootstrap::lookup))
    , m_dnsServers(std::move(servers))
    , m_statePath(std::move(statePath))
    , m_bootPath(std::move(bootPath))
{
    Q_UNUSED(runner);
    Q_UNUSED(prune);
    m_requested = false;
}
NetworkGuard::~NetworkGuard() = default;
QString NetworkGuard::anchor() { return "OpenConnectKillSwitch WFP provider"; }
void NetworkGuard::requestEnabled(bool enabled) { m_windows->want(m_requested, enabled); }
bool NetworkGuard::isRequested() const { return m_requested; }
bool NetworkGuard::isArmed() const { return m_armed; }
bool NetworkGuard::hasTunnel() const { return m_hasTunnel; }
void NetworkGuard::setSystemLookup(SystemLookup lookup) { m_systemLookup = std::move(lookup); }
void NetworkGuard::setLog(Log log) { m_log = std::move(log); }
void NetworkGuard::log(const QString& line) const
{
    if (m_log)
        m_log(line);
}
NetworkGuard::GatewayStatus NetworkGuard::gatewayStatus() const
{
    QMutexLocker lock(&m_statusMutex);
    return m_status;
}
// Called with m_mutex held after a change of the policy. The snapshot has its
// own lock, so the service status never waits for WFP or DNS.
void NetworkGuard::publishUnlocked()
{
    GatewayStatus next;
    if (m_armed) {
        const bool chosen = m_policy.host != unconfigured;
        next.host = chosen ? m_policy.host : QString();
        next.port = m_policy.port;
        next.pinned = int(m_policy.addresses.size());
        if (!chosen) {
            next.notice = "no-gateway";
        } else if (m_policy.addresses.isEmpty()) {
            next.notice = "gateway-unresolved";
            next.noticeDetail = m_lookupDetail.isEmpty() ? QStringLiteral("the name has not been looked up yet") : m_lookupDetail;
        }
    }
    QMutexLocker lock(&m_statusMutex);
    if (next.notice != m_status.notice)
        log(QString("Kill switch notice '%1': gateway=%2 %3").arg(next.notice, next.host, next.noticeDetail));
    m_status = next;
}
// The installer flag exists for macOS upgrades; Windows restores as always.
bool NetworkGuard::restoreBootProtectionForInstaller(QString& error, bool& leftOff)
{
    leftOff = false;
    return restoreBootProtection(error);
}
NetworkGuard::Candidate NetworkGuard::gatewayCandidate(const QUrl& gateway) const
{
    QMutexLocker lock(&m_mutex);
    if (!m_armed || m_policy.addresses.isEmpty() || m_policy.port != gateway.port(443)
        || m_policy.host.compare(gateway.host(), Qt::CaseInsensitive) != 0)
        return {};
    return { m_policy.addresses.first(), int(m_policy.addresses.size()), m_policy.addresses };
}
// The permits cover every pinned address whatever the order, so reordering
// only rewrites the saved state.
bool NetworkGuard::demoteGatewayAddress(const QUrl& gateway, const QString& address, QString& error)
{
    QMutexLocker lock(&m_mutex);
    error.clear();
    if (!m_armed || m_policy.port != gateway.port(443) || m_policy.host.compare(gateway.host(), Qt::CaseInsensitive) != 0
        || m_policy.addresses.size() < 2 || !m_policy.addresses.contains(address) || m_policy.addresses.last() == address)
        return false;
    m_policy.addresses.removeAll(address);
    m_policy.addresses << address;
    log(QString("Gateway address demoted: host=%1 address=%2").arg(m_policy.host, address));
    return save(error);
}
bool NetworkGuard::promoteGatewayAddress(const QUrl& gateway, const QString& address, QString& error)
{
    QMutexLocker lock(&m_mutex);
    error.clear();
    if (!m_armed || m_policy.port != gateway.port(443) || m_policy.host.compare(gateway.host(), Qt::CaseInsensitive) != 0
        || !m_policy.addresses.contains(address) || m_policy.addresses.first() == address)
        return false;
    m_policy.addresses.removeAll(address);
    m_policy.addresses.prepend(address);
    log(QString("Gateway address promoted: host=%1 address=%2").arg(m_policy.host, address));
    return save(error);
}
void NetworkGuard::noteSessionPeer(const QString& host, quint16 port, const QString& address)
{
    QMutexLocker lock(&m_mutex);
    if (host.isEmpty() || !port || !literal(address))
        return;
    // One entry is enough here: the address the running session is connected
    // to. Enabling the block during that session pins it without asking DNS.
    Recent entry;
    entry.host = host;
    entry.port = port;
    entry.addresses << address;
    entry.peer = address;
    entry.live = true;
    m_recent.clear();
    m_recent << entry;
    if (m_armed && m_policy.port == port && m_policy.host.compare(host, Qt::CaseInsensitive) == 0
        && m_policy.addresses.contains(address) && m_policy.addresses.first() != address) {
        QString error;
        m_policy.addresses.removeAll(address);
        m_policy.addresses.prepend(address);
        save(error);
    }
}

bool NetworkGuard::save(QString& error)
{
    return saveIntent(bool(m_requested), error);
}
bool NetworkGuard::saveIntent(bool enabled, QString& error)
{
    if (!WindowsSystemService::trustedFile(QFileInfo(m_statePath).absolutePath())) {
        error = "Unsafe WFP state directory";
        return false;
    }
    m_windows->remember(m_policy);
    QSaveFile file(m_statePath);
    const auto data = m_windows->state(enabled, m_policy);
    if (!file.open(QIODevice::WriteOnly) || file.write(data) != data.size() || !file.commit()) {
        error = "Cannot persist the Windows kill switch setting: " + file.errorString();
        return false;
    }
    if (!WindowsSystemService::protectFile(m_statePath, error))
        return false;
    m_windows->saved = data;
    return true;
}
bool NetworkGuard::restore(QString& error) { return restoreBootProtection(error); }
bool NetworkGuard::restoreBootProtection(QString& error)
{
    QMutexLocker lock(&m_mutex);
    error.clear();
    if (!m_windows->open(error))
        return false;
    const auto existing = owned(m_windows->persistent, error);
    if (!error.isEmpty())
        return false;
    m_armed = !existing.isEmpty();
    const bool known = QFile::exists(m_statePath);
    bool enabled = m_armed;
    if (known)
        readState(m_statePath, m_policy, enabled, error);
    else if (m_armed)
        error = "Orphaned WFP protection found; disable explicitly to recover";
    m_windows->want(m_requested, enabled, false);
    if (!error.isEmpty()) {
        // The block stays as it is, but not with the exceptions of another time.
        QString ignored;
        if (m_armed)
            m_windows->office(exceptionsFor(m_access), ignored);
        return false;
    }
    // Nothing to restore, or ON was asked for meanwhile: that call loads it.
    if (!known || (m_requested && !enabled))
        return true;
    // Both write a fresh journal atomically, including explicit OFF.
    if (!m_requested)
        return disableUnlocked(error);
    return apply(m_policy, false, error);
}
bool NetworkGuard::apply(const Policy& policy, bool, QString& error)
{
    for (const auto& ip : policy.addresses)
        if (!literal(ip)) {
            error = "Invalid gateway address";
            return false;
        }
    m_failedVerification = false;
    m_policy = policy;
    return save(error) && enforceUnlocked(error);
}
// Loads the block for m_policy with the exceptions of m_access. They come
// first: in the office the block must not cut what is running there. And the
// block comes even if one of them could not be loaded: in doubt closed.
bool NetworkGuard::enforceUnlocked(QString& error)
{
    if (!m_windows->open(error))
        return false;
    m_policy.access = m_access;
    QString problem;
    m_windows->office(exceptionsFor(m_access), problem);
    if (!m_windows->base(error))
        return false;
    m_armed = true;
    publishUnlocked();
    if (!m_windows->replace(m_policy, error))
        return false;
    m_hasTunnel = !m_policy.interfaceName.isEmpty();
    // What Windows holds in the end is what counts.
    if (verifyUnlocked(error))
        return true;
    if (!problem.isEmpty()) {
        error = WindowsOffice::notApplied(problem);
        return false;
    }
    // Everything was applied; only reading it back failed. arm() reports
    // this as "verification", which a later check that passes may clear.
    m_failedVerification = true;
    return false;
}
bool NetworkGuard::arm(const QUrl& gateway, QString& error, QString* code)
{
    m_windows->closing = false;
    if (armRequested(gateway, error, code))
        return true;
    QMutexLocker lock(&m_mutex);
    if (m_armed) {
        if (m_failedVerification && code && code->isEmpty())
            *code = "verification";
        return false;
    }
    // This is the user's "enable", and no filter is installed: the caller
    // shows the switch as off. Save the same, or apply()'s journal, written
    // before the filters, would install this block at the next start. Only if
    // the network had to be closed meanwhile (blockNow()), ON stays.
    QString ignored;
    if (!m_windows->closing && saveIntent(false, ignored))
        log("Kill switch not enabled: saved as OFF");
    return false;
}
// Also used by Connect (prepareConnection), where a failure leaves the saved
// intent alone: nobody gave a command, and ON is still what the user wants.
bool NetworkGuard::armRequested(const QUrl& gateway, QString& error, QString* code)
{
    QMutexLocker names(&m_windows->lookups);
    QMutexLocker lock(&m_mutex);
    error.clear();
    m_failedVerification = false;
    if (code)
        code->clear();
    if (m_requested && !gateway.isEmpty() && (!gateway.isValid() || gateway.scheme() != "https" || gateway.host().isEmpty() || !gateway.userInfo().isEmpty() || gateway.hasQuery() || gateway.hasFragment() || gateway.port(443) < 1 || gateway.port(443) > 65535)) {
        error = "Enter a valid HTTPS VPN gateway";
        return false;
    }
    // m_mutex is free during a lookup. So after it everything is looked at
    // again: OFF, the block itself or a tunnel may have come meanwhile.
    QStringList found;
    while (m_requested) {
        Policy next;
        next.host = gateway.isEmpty() ? unconfigured : gateway.host();
        next.port = quint16(gateway.port(443));
        next.udpPorts << next.port;
        next.ike = m_tunnel.ike;
        next.addresses = found;
        if (next.addresses.isEmpty() && next.host == m_policy.host && next.port == m_policy.port)
            next.addresses = m_policy.addresses;
        if (QHostAddress ip(next.host); !ip.isNull())
            next.addresses = { ip.toString() };
        // The address a running session is connected to needs no DNS query.
        if (next.addresses.isEmpty())
            for (const auto& entry : m_recent)
                if (entry.live && sameGateway(entry.host, entry.port, next.host, next.port))
                    next.addresses = entry.addresses;
        // Nor do those looked up in the office, when the block was for another
        // gateway meanwhile: under it the name may not be answered at all.
        if (const auto& last = m_windows->remembered; m_armed && next.addresses.isEmpty() && sameGateway(last.host, last.port, next.host, next.port))
            next.addresses = last.addresses;
        if (!m_armed && !gateway.isEmpty() && next.addresses.isEmpty()) {
            // Nothing is blocked yet: resolve the name over the open network,
            // before the first filter exists. Without an address the block would
            // cut off everything, the VPN included, so it is not installed at all.
            QString lookupError;
            found = lookupGatewayUnlocked(next.host, lookupError);
            if (found.isEmpty() && m_requested && !m_armed) {
                error = "Kill switch was not enabled: the VPN gateway name could not be resolved. " + lookupError;
                if (code)
                    *code = "gateway-unresolved-not-enabled";
                return false;
            }
            continue;
        }
        if (!m_tunnel.interfaceName.isEmpty()) {
            UINT64 luid = 0;
            QString gone;
            if (tunnel(m_tunnel, luid, gone)) {
                next.interfaceName = m_tunnel.interfaceName;
                next.ipv4 = m_tunnel.ipv4;
                next.ipv6 = m_tunnel.ipv6;
            }
        }
        if (!apply(next, false, error) || gateway.isEmpty() || !next.addresses.isEmpty())
            return error.isEmpty();
        // The block was already active and the name is unknown: ask through the
        // temporary DNS permits. No answer is reported with its own code and as
        // a status notice; the block stays.
        found = lookupGatewayUnlocked(next.host, error);
        if (!m_requested)
            break;
        if (found.isEmpty()) {
            // m_lookupDetail is set when the name, not the firewall, failed.
            if (!m_lookupDetail.isEmpty()) {
                error = "The VPN gateway name could not be resolved while the kill switch is on. " + m_lookupDetail;
                if (code)
                    *code = "gateway-unresolved-blocked";
            }
            publishUnlocked();
            return false;
        }
        if (!error.isEmpty())
            return false;
    }
    return error.isEmpty();
}
bool NetworkGuard::prepareConnection(const QUrl& gateway, QString& error, QString* code)
{
    bool armed = false;
    {
        QMutexLocker lock(&m_mutex);
        m_tunnel = {};
        for (auto& entry : m_recent)
            entry.live = false; // the previous session is over
        armed = m_armed;
        if (!armed && !m_requested) {
            error.clear();
            if (code)
                code->clear();
            return true;
        }
    }
    if (armRequested(gateway, error, code))
        return true;
    if (!armed) {
        // ON is saved but was never applied: the network is open although
        // the user asked for protection. No VPN without saying exactly that.
        error = "Kill switch is requested but is not active: " + error;
        if (code)
            *code = "requested-not-active";
    }
    return false;
}
bool NetworkGuard::refreshGatewayAddresses(const QUrl& gateway, QString& error)
{
    QMutexLocker names(&m_windows->lookups);
    QMutexLocker lock(&m_mutex);
    error.clear();
    const auto host = gateway.host();
    const auto wanted = [&] {
        return m_armed && m_requested && !host.isEmpty() && QHostAddress(host).isNull()
            && m_policy.host.compare(host, Qt::CaseInsensitive) == 0 && m_policy.interfaceName.isEmpty();
    };
    if (!wanted())
        return false;
    // A failed lookup keeps the pinned addresses.
    auto fresh = lookupGatewayUnlocked(host, error);
    if (!error.isEmpty() || fresh.isEmpty() || !wanted()) {
        error.clear();
        return false;
    }
    // Only a new address is a reason to change the pin: a shorter answer must
    // not shrink it, and the same set must not undo the learned order.
    QStringList added;
    for (const auto& ip : fresh)
        if (!m_policy.addresses.contains(ip))
            added << ip;
    if (added.isEmpty())
        return false;
    auto next = m_policy;
    next.addresses = added;
    // In the office the name may lead to an inner address. It is of use there,
    // but must not cost the one that is needed outside (see rememberGateway()).
    const bool inner = !m_access.links.isEmpty()
        && std::all_of(added.cbegin(), added.cend(), [](const QString& ip) { return QHostAddress(ip).isPrivateUse(); });
    for (const auto& ip : m_policy.addresses)
        if (fresh.contains(ip) || (inner && !QHostAddress(ip).isPrivateUse()))
            next.addresses << ip;
    return apply(next, false, error);
}
// Called with "lookups" and m_mutex held. It lets go of m_mutex while the name
// servers are asked, so the caller has to look again at what it knew before.
QStringList NetworkGuard::lookupGatewayUnlocked(const QString& host, QString& error)
{
    m_lookupDetail.clear();
    const auto servers = m_dnsServers.isEmpty() ? WindowsDnsBootstrap::systemServers() : m_dnsServers;
    if (servers.isEmpty()) {
        error = m_lookupDetail = "No system DNS servers are available";
        return {};
    }
    // The temporary permits also belong to a block that is loaded meanwhile.
    m_windows->dns = servers;
    const bool blocked = m_armed;
    QString lookupError;
    QStringList addresses;
    QElapsedTimer took;
    took.start();
    const bool asked = !blocked || m_windows->replace(m_policy, error);
    if (asked) {
        m_mutex.unlock();
        try {
            addresses = m_dnsLookup(host, servers, lookupError);
        } catch (...) {
            lookupError = "DNS lookup failed";
        }
        m_mutex.lock();
    }
    m_windows->dns.clear();
    if (!asked || (m_armed && !m_windows->replace(m_policy, error)))
        return {};
    addresses.erase(std::remove_if(addresses.begin(), addresses.end(), [](const QString& ip) { return !literal(ip); }), addresses.end());
    error = lookupError;
    // Tells arm() that the name, not the firewall, is what failed.
    if (addresses.isEmpty())
        m_lookupDetail = lookupError.isEmpty() ? QString("No address was returned") : lookupError;
    log(QString("Gateway lookup %1: host=%2 servers=%3 addresses=%4 total=%5 ms %6")
            .arg(blocked ? "under the block" : "before enabling", host).arg(servers.size()).arg(addresses.size()).arg(took.elapsed()).arg(lookupError));
    ipv4First(addresses);
    return addresses;
}
bool NetworkGuard::lookUp(const QString& host, QStringList& addresses, QString& error)
{
    QMutexLocker names(&m_windows->lookups);
    QMutexLocker lock(&m_mutex);
    addresses.clear();
    error.clear();
    if (!m_armed || !m_requested)
        return true;
    // That detail is about the gateway, and the status shows it.
    const auto detail = m_lookupDetail;
    addresses = lookupGatewayUnlocked(host, error);
    // Without an address it says why, unless the filters are what failed.
    const bool failed = addresses.isEmpty() && m_lookupDetail.isEmpty();
    m_lookupDetail = detail;
    if (!failed)
        error.clear();
    return !failed;
}
bool NetworkGuard::attachTunnel(const QString& name, const QString& ipv4, const QString& ipv6, QString& error)
{
    QMutexLocker lock(&m_mutex);
    error.clear();
    m_tunnel.interfaceName = name;
    m_tunnel.ipv4 = ipv4.section('/', 0, 0);
    m_tunnel.ipv6 = ipv6.section('/', 0, 0);
    UINT64 luid = 0;
    if (!tunnel(m_tunnel, luid, error))
        return false;
    if (!m_armed || !m_requested)
        return true;
    auto next = m_policy;
    next.interfaceName = name;
    next.ipv4 = m_tunnel.ipv4;
    next.ipv6 = m_tunnel.ipv6;
    return apply(next, false, error);
}
bool NetworkGuard::allowDtlsPort(quint16 port, QString& error)
{
    QMutexLocker lock(&m_mutex);
    error.clear();
    if (!port) {
        error = "Invalid DTLS port";
        return false;
    }
    if (!m_tunnel.udpPorts.contains(port))
        m_tunnel.udpPorts << port; // for a block that is loaded during this session
    if (!m_armed || !m_requested)
        return true;
    auto next = m_policy;
    if (!next.udpPorts.contains(port))
        next.udpPorts << port;
    for (auto& endpoint : next.sessionEndpoints)
        if (!endpoint.udpPorts.contains(port))
            endpoint.udpPorts << port;
    return apply(next, false, error);
}
bool NetworkGuard::allowIke(QString& error, bool on)
{
    QMutexLocker lock(&m_mutex);
    error.clear();
    m_tunnel.ike = on;
    if (!m_armed || !m_requested || (m_policy.ike == on && m_windows->current))
        return true;
    auto next = m_policy;
    next.ike = on;
    return apply(next, false, error);
}
bool NetworkGuard::lockTunnel(QString& error)
{
    QMutexLocker lock(&m_mutex);
    error.clear();
    m_tunnel = {};
    for (auto& entry : m_recent)
        entry.live = false; // no session owns a connection any more
    if (!m_armed)
        return true;
    auto next = m_policy;
    next.interfaceName.clear();
    next.ipv4.clear();
    next.ipv6.clear();
    next.sessionEndpoints.clear();
    next.ike = false;
    return apply(next, false, error);
}
bool NetworkGuard::disable(QString& error)
{
    m_windows->want(m_requested, false);
    QMutexLocker lock(&m_mutex);
    error.clear();
    if (m_requested)
        return true; // the block was wanted again while this call waited
    return disableUnlocked(error);
}
// m_requested is false already and is not touched again: a blockNow() that
// waits for m_mutex now came after this OFF and has set it.
bool NetworkGuard::disableUnlocked(QString& error)
{
    m_windows->closing = false;
    if (m_policy.host.isEmpty())
        m_windows->recall(m_statePath);
    // Record OFF first so a crash in between cannot re-arm on restart, but a
    // full disk or an unusable state directory must not keep the network
    // blocked: OFF, recovery and uninstall all end here. Remove our filters
    // regardless and report the failed write afterwards.
    QString saveError;
    const bool saved = saveIntent(false, saveError);
    if (!m_windows->remove(error))
        return false;
    m_armed = false;
    m_hasTunnel = false;
    m_policy = {};
    m_lookupDetail.clear();
    publishUnlocked();
    if (!verifyUnlocked(error))
        return false;
    if (!saved) {
        error = "Protection removed, but the OFF state could not be saved: " + saveError;
        return false;
    }
    return true;
}
bool NetworkGuard::verifyUnlocked(QString& error)
{
    error.clear();
    if (!m_windows->open(error))
        return false;
    if (!m_armed) {
        const auto filters = owned(m_windows->persistent, error);
        if (error.isEmpty() && !filters.isEmpty())
            error = "OpenConnect filtering is not confirmed OFF";
        return error.isEmpty();
    }
    if (!m_windows->complete(error))
        return false;
    if (m_hasTunnel) {
        UINT64 luid = 0;
        if (!tunnel(m_policy, luid, error))
            return false;
    }
    return true;
}
bool NetworkGuard::verify(QString& error)
{
    QMutexLocker lock(&m_mutex);
    return verifyUnlocked(error);
}
bool NetworkGuard::verifySavedState(QString& error) { return restoreBootProtection(error) && verify(error); }
bool NetworkGuard::checkGatewayRoute(QString& error) const
{
    error.clear();
    return true;
}
QJsonObject NetworkGuard::diagnostics()
{
    QMutexLocker lock(&m_mutex);
    QString error;
    int blocks = 0;
    QList<quint64> filters;
    QHash<QUuid, quint64> lasting;
    if (m_windows->open(error))
        filters = owned(m_windows->persistent, error, &blocks, &lasting);
    // What is really loaded for an office, check servers not counted: 0 says
    // that nothing passes besides the VPN.
    auto office = lasting.size();
    for (const auto& permit : std::as_const(m_windows->exceptions))
        office += permit.kind != WindowsOffice::Permit::Kind::Check && filters.contains(m_windows->passing.value(permit.key()));
    return { { "backend", "Windows Filtering Platform" }, { "ownedFilterCount", filters.size() },
        { "persistentBlockLayers", blocks }, { "dynamicPermitCount", m_windows->permits.size() },
        { "officeFilterCount", office }, { "officeLastingCount", lasting.size() }, { "error", error } };
}
int NetworkGuard::resolvePinned(const QString& host, const QStringList& addresses, const char* node, const char* service,
    const struct addrinfo* hints, struct addrinfo** result)
{
    if (!result || !node || !service)
        return EAI_FAIL;
    *result = nullptr;
    QStringList chosen;
    if (QString::fromUtf8(node).compare(host, Qt::CaseInsensitive) == 0)
        chosen = addresses;
    else
        for (const auto& ip : addresses)
            if (QHostAddress(QString::fromUtf8(node)) == QHostAddress(ip))
                chosen << ip;
    struct addrinfo defaults{};
    if (hints)
        defaults = *hints;
    defaults.ai_flags |= AI_NUMERICHOST | AI_NUMERICSERV;
    struct addrinfo** tail = result;
    for (const auto& ip : chosen) {
        struct addrinfo* entry = nullptr;
        const auto bytes = ip.toLatin1();
        if (::getaddrinfo(bytes.constData(), service, &defaults, &entry))
            continue;
        *tail = entry;
        while (*tail)
            tail = &(*tail)->ai_next;
    }
    return *result ? 0 : EAI_NONAME;
}
int NetworkGuard::resolve(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** result)
{
    std::unique_lock<QMutex> names(m_windows->lookups, std::defer_lock);
    QMutexLocker lock(&m_mutex);
    if (!m_armed && !m_requested) {
        lock.unlock();
        return ::getaddrinfo(node, service, hints, result);
    }
    if (result)
        *result = nullptr;
    if (!m_armed || !node || !service)
        return EAI_FAIL;
    const auto host = QString::fromUtf8(node);
    bool valid = false;
    auto port = QString::fromLatin1(service).toUShort(&valid);
    if (!valid || !port)
        return EAI_SERVICE;
    // By name the library gets ONE address, the head of the pinned list; the
    // session moves to the next one itself (demoteGatewayAddress), because the
    // library never does that after a TLS failure.
    if (port == m_policy.port && host.compare(m_policy.host, Qt::CaseInsensitive) == 0)
        return resolvePinned(m_policy.host, m_policy.addresses.mid(0, 1), node, service, hints, result);
    if (port == m_policy.port && m_policy.addresses.contains(host))
        return resolvePinned(m_policy.host, m_policy.addresses, node, service, hints, result);
    for (const auto& endpoint : m_policy.sessionEndpoints)
        if (port == endpoint.port && (host.compare(endpoint.host, Qt::CaseInsensitive) == 0 || endpoint.addresses.contains(host)))
            return resolvePinned(endpoint.host, endpoint.addresses, node, service, hints, result);
    if (!m_requested || m_policy.sessionEndpoints.size() >= 16 || host.size() > 253)
        return EAI_NONAME;
    QString error;
    Endpoint endpoint;
    endpoint.host = host;
    endpoint.port = port;
    endpoint.udpPorts << port;
    if (literal(host)) {
        endpoint.addresses << host;
    } else {
        // "lookups" comes before m_mutex, see WindowsState.
        lock.unlock();
        names.lock();
        lock.relock();
        if (m_armed && m_requested)
            endpoint.addresses = lookupGatewayUnlocked(host, error);
    }
    if (!error.isEmpty() || endpoint.addresses.isEmpty() || !m_armed || !m_requested)
        return EAI_NONAME;
    auto next = m_policy;
    next.sessionEndpoints << endpoint;
    if (!apply(next, false, error))
        return EAI_FAIL;
    return resolvePinned(host, endpoint.addresses, node, service, hints, result);
}

// --- Blocking outside the office -------------------------------------------

bool NetworkGuard::setAccess(const Office::Access& access, QString& error)
{
    QMutexLocker lock(&m_mutex);
    error.clear();
    QList<WindowsOffice::Permit> exceptions;
    QString problem;
    if (!WindowsOffice::permits(access, exceptions, problem)) {
        error = WindowsOffice::notValid(problem);
        return false;
    }
    {
        QMutexLocker status(&m_statusMutex);
        m_access = access;
    }
    if (!m_armed)
        return true;
    m_policy.access = access;
    if (m_windows->office(exceptions, problem))
        return true;
    error = WindowsOffice::notApplied(problem);
    return false;
}

// As the status: the thread that talks to the window asks, and never waits for
// WFP.
Office::Access NetworkGuard::access() const
{
    QMutexLocker lock(&m_statusMutex);
    return m_access;
}

// The fuse: the computer is in a foreign network already. Nothing here waits
// for a name server, and nothing that is unknown keeps the network open.
bool NetworkGuard::blockNow(const QUrl& gateway, QString& error)
{
    m_windows->want(m_requested, true);
    QMutexLocker lock(&m_mutex);
    error.clear();
    if (!m_requested)
        return true; // OFF was chosen while this call waited
    m_windows->closing = true;
    m_windows->recall(m_statePath);

    const auto& remembered = m_windows->remembered;
    const bool known = m_armed && !m_policy.host.isEmpty() && m_policy.host != unconfigured;
    Policy next;
    if (gateway.isValid() && gateway.scheme() == "https" && !gateway.host().isEmpty() && gateway.port(443) > 0) {
        next.host = gateway.host();
        next.port = quint16(gateway.port(443));
    } else if (known) {
        next.host = m_policy.host;
        next.port = m_policy.port;
    } else {
        next.host = remembered.host.isEmpty() ? unconfigured : remembered.host;
        next.port = remembered.port;
    }
    next.udpPorts << next.port;
    if (QHostAddress ip(next.host); !ip.isNull())
        next.addresses << ip.toString();
    // The address a session is connected to comes first: it works.
    for (const auto& entry : std::as_const(m_recent))
        if (entry.live && sameGateway(entry.host, entry.port, next.host, next.port))
            next.addresses << entry.addresses;
    if (sameGateway(m_policy.host, m_policy.port, next.host, next.port))
        next.addresses << m_policy.addresses;
    if (sameGateway(remembered.host, remembered.port, next.host, next.port))
        next.addresses << remembered.addresses;
    next.addresses.erase(std::remove_if(next.addresses.begin(), next.addresses.end(), [](const QString& ip) { return !literal(ip); }), next.addresses.end());
    next.addresses.removeDuplicates();
    // Without an address of the wanted gateway a switch would only lose those
    // that work. Closed is closed: the present block stays.
    if (known && sameGateway(m_policy.host, m_policy.port, next.host, next.port)) {
        const auto addresses = next.addresses;
        next = m_policy;
        next.addresses = addresses;
    } else if (known && next.addresses.isEmpty() && !m_policy.addresses.isEmpty()) {
        next = m_policy;
    }
    // A running session is kept, also one the gateway has sent to another host.
    UINT64 luid = 0;
    QString ignored;
    const bool up = !m_tunnel.interfaceName.isEmpty() && tunnel(m_tunnel, luid, ignored);
    next.interfaceName = up ? m_tunnel.interfaceName : QString();
    next.ipv4 = up ? m_tunnel.ipv4 : QString();
    next.ipv6 = up ? m_tunnel.ipv6 : QString();
    next.ike = m_tunnel.ike;
    for (const auto& entry : std::as_const(m_recent))
        if (entry.live && !sameGateway(entry.host, entry.port, next.host, next.port)
            && std::none_of(next.sessionEndpoints.cbegin(), next.sessionEndpoints.cend(),
                [&](const Endpoint& other) { return sameGateway(entry.host, entry.port, other.host, other.port); }))
            next.sessionEndpoints << Endpoint{ entry.host, entry.addresses, entry.port, { entry.port } };
    for (const auto port : std::as_const(m_tunnel.udpPorts)) {
        if (!next.udpPorts.contains(port))
            next.udpPorts << port;
        for (auto& endpoint : next.sessionEndpoints)
            if (!endpoint.udpPorts.contains(port))
                endpoint.udpPorts << port;
    }

    if (m_armed && m_windows->current && sameRules(next, m_policy) && m_windows->saved == m_windows->state(true, next) && verifyUnlocked(ignored))
        return true;
    m_policy = next;
    if (!m_policy.addresses.isEmpty())
        m_lookupDetail.clear();
    // A disk that is full or a damaged folder must not keep the network open.
    QString unsaved;
    const bool saved = saveIntent(true, unsaved);
    const bool closed = enforceUnlocked(error);
    log(QString("Block loaded without a lookup: gateway=%1 pinned=%2 exceptions=%3 armed=%4 %5")
            .arg(m_policy.host).arg(m_policy.addresses.size()).arg(m_access.links.size()).arg(isArmed()).arg(closed ? unsaved : error));
    if (!closed)
        return false;
    // Where nothing can be written, an older ON closes at the next start as well.
    Policy older;
    bool on = false;
    if (saved || (readState(m_statePath, older, on, ignored) && on))
        return true;
    error = unsaved;
    return false;
}

bool NetworkGuard::rememberGateway(const QUrl& gateway, QString& error)
{
    error.clear();
    const auto host = gateway.host();
    const auto port = quint16(gateway.port(443));
    if (host.isEmpty() || !port || !QHostAddress(host).isNull())
        return true;
    // A block that is wanted but could not be loaded leaves the network open
    // by accident: what answers there is not to be remembered.
    const auto open = [this] { return m_armed ? !m_access.links.isEmpty() : !m_requested; };
    QMutexLocker lock(&m_mutex);
    if (!open())
        return true;
    lock.unlock();
    QString detail;
    QStringList found;
    QElapsedTimer took;
    took.start();
    try {
        const auto servers = m_dnsServers.isEmpty() ? WindowsDnsBootstrap::systemServers() : m_dnsServers;
        found = m_systemLookup ? m_systemLookup(host, detail) : m_dnsLookup(host, servers, detail);
    } catch (...) {
        detail = "DNS lookup failed";
    }
    const auto count = found.size();
    // Inside, a company may give its gateway an inner address. It is of no use
    // outside and would replace the one that is.
    found.erase(std::remove_if(found.begin(), found.end(), [](const QString& ip) { return !literal(ip) || QHostAddress(ip).isPrivateUse(); }), found.end());
    found.removeDuplicates();
    ipv4First(found);
    log(QString("Gateway lookup in the office: host=%1 addresses=%2 of %3 total=%4 ms %5").arg(host).arg(found.size()).arg(count).arg(took.elapsed()).arg(detail));
    lock.relock();
    if (found.isEmpty() || !open())
        return true;

    const bool pinned = sameGateway(m_policy.host, m_policy.port, host, port);
    const auto& remembered = m_windows->remembered;
    const auto known = pinned ? m_policy.addresses : sameGateway(remembered.host, remembered.port, host, port) ? remembered.addresses : QStringList();
    QStringList next;
    bool session = false;
    for (const auto& entry : std::as_const(m_recent)) {
        session |= entry.live;
        if (entry.live && sameGateway(entry.host, entry.port, host, port))
            next << entry.addresses;
    }
    // As in refreshGatewayAddresses(): only a new address is a reason to change
    // anything, and the order that experience has given the others stays.
    const bool news = std::any_of(found.cbegin(), found.cend(), [&](const QString& ip) { return !known.contains(ip); });
    for (const auto& ip : known)
        if (found.contains(ip))
            next << ip;
    next << found;
    next.removeDuplicates();
    if (!m_armed) {
        if (!news)
            return true;
        m_windows->remembered = { host, next, port, {} };
        m_policy = {}; // of a block that was not loaded
        return saveIntent(false, error); // a blockNow() that waits now writes its own
    }
    if (pinned ? !news : session)
        return true;
    auto policy = pinned ? m_policy : Policy{};
    if (!pinned) {
        policy.host = host;
        policy.port = port;
        policy.udpPorts << port;
    }
    policy.addresses = next;
    return apply(policy, false, error);
}
