// SPDX-License-Identifier: GPL-2.0-or-later
// Wintun, which OpenConnect already uses in this program, and the IP Helper API.
#include "platform.h"
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunknown-pragmas"
#include "wintun.h"
#pragma GCC diagnostic pop

#ifndef IP_UNICAST_IF
#define IP_UNICAST_IF 31
#endif

static struct {
    HMODULE library;
    WINTUN_CREATE_ADAPTER_FUNC* create;
    WINTUN_CLOSE_ADAPTER_FUNC* close;
    WINTUN_GET_ADAPTER_LUID_FUNC* luid;
    WINTUN_START_SESSION_FUNC* start;
    WINTUN_END_SESSION_FUNC* end;
    WINTUN_GET_READ_WAIT_EVENT_FUNC* wait;
    WINTUN_RECEIVE_PACKET_FUNC* receive;
    WINTUN_RELEASE_RECEIVE_PACKET_FUNC* release;
    WINTUN_ALLOCATE_SEND_PACKET_FUNC* allocate;
    WINTUN_SEND_PACKET_FUNC* send;
} wintun;

// SetInterfaceDnsSettings() of Windows 10 2004 and later: the headers of
// MinGW-w64 do not have it.
typedef struct {
    ULONG version; // 1
    ULONG64 flags;
    wchar_t *domain, *name_servers, *search_list;
    ULONG registration, register_name, llmnr, query_name;
    wchar_t* profile_servers;
} dns_settings_t;
typedef DWORD(WINAPI* set_dns_t)(GUID, const dns_settings_t*);
enum { DNS_NAME_SERVERS = 2 };

static WINTUN_ADAPTER_HANDLE adapter;
static WINTUN_SESSION_HANDLE session;
static HANDLE stop;
static volatile LONG leaving; // the same for a reader that never has to wait
static NET_LUID tunnel; // zero while there is none
static SRWLOCK writing = SRWLOCK_INIT;
static HANDLE watched[3];
static void (*network_changed)(void);
static bool named; // rules for names were written

static const wchar_t adapter_name[] = L"OpenConnect IKEv2";
// The same interface every time: Windows then takes it for the same network and
// does not number a new one at every connection.
static const GUID adapter_id = { 0x6f1d9a52, 0x3c84, 0x4e0b, { 0x9d, 0x57, 0x2a, 0xc1, 0x70, 0x8e, 0x45, 0xb6 } };

static bool fail(char* error, const char* what, DWORD code)
{
    snprintf(error, PLATFORM_ERROR, "%s: Windows error %lu", what, code);
    return false;
}

bool platform_start(void)
{
    WSADATA data;
    // Beyond the folder of this program only System32 is searched for libraries.
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    return !WSAStartup(MAKEWORD(2, 2), &data);
}

int64_t platform_clock(void) { return (int64_t)GetTickCount64(); }

bool platform_random(uint8_t* bytes, size_t length)
{
    return !BCryptGenRandom(NULL, bytes, (ULONG)length, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

// Those of the computer, not of a person: a company puts its own here.
void platform_authorities(void (*add)(const uint8_t* der, size_t length, bool own, void* context), void* context)
{
    const DWORD flags = CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG;
    const HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, L"ROOT");
    // Those Windows fetches by itself, from the list of Microsoft.
    const HCERTSTORE delivered = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, L"AuthRoot");
    const CERT_CONTEXT* one = NULL;
    while (store && (one = CertEnumCertificatesInStore(store, one))) {
        const CERT_CONTEXT* same = delivered
            ? CertFindCertificateInStore(delivered, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, one, NULL) : NULL;
        add(one->pbCertEncoded, one->cbCertEncoded, !same, context);
        if (same)
            CertFreeCertificateContext(same);
    }
    if (delivered)
        CertCloseStore(delivered, 0);
    if (store)
        CertCloseStore(store, 0);
}

static SOCKADDR_INET ipv4(const uint8_t address[4])
{
    SOCKADDR_INET result = { 0 };
    result.Ipv4.sin_family = AF_INET;
    memcpy(&result.Ipv4.sin_addr, address, 4);
    return result;
}

static void interface_name(const NET_LUID* luid, char name[PLATFORM_NAME])
{
    wchar_t alias[IF_MAX_STRING_SIZE + 1] = L"";
    name[0] = 0;
    if (ConvertInterfaceLuidToAlias(luid, alias, IF_MAX_STRING_SIZE + 1) == NO_ERROR)
        WideCharToMultiByte(CP_UTF8, 0, alias, -1, name, PLATFORM_NAME, NULL, NULL);
}

// ------------------------------------------------- the way past the tunnel

// Two halves are fine here: a socket that is led through an interface finds its
// route among those of that interface, whatever else there is.
bool platform_spares_zero(void) { return false; }
bool platform_reaches(const uint8_t destination[4], uint32_t index)
{
    (void)destination; (void)index;
    return true;
}

bool platform_way(const uint8_t destination[4], way_t* way)
{
    MIB_IPFORWARD_TABLE2* table;
    MIB_IPFORWARD_ROW2 best;
    ULONG best_metric = 0;
    uint32_t wanted;
    bool found = false;
    memset(way, 0, sizeof(*way));
    memcpy(&wanted, destination, 4);
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR)
        return false;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IPFORWARD_ROW2* row = &table->Table[i];
        const int length = row->DestinationPrefix.PrefixLength;
        const uint32_t mask = length ? htonl(0xffffffffu << (32 - length)) : 0;
        if ((tunnel.Value && row->InterfaceLuid.Value == tunnel.Value)
            || (row->DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr & mask) != (wanted & mask))
            continue;
        MIB_IPINTERFACE_ROW link;
        InitializeIpInterfaceEntry(&link);
        link.Family = AF_INET;
        link.InterfaceLuid = row->InterfaceLuid;
        if (GetIpInterfaceEntry(&link) != NO_ERROR || !link.Connected)
            continue;
        const ULONG metric = row->Metric + link.Metric;
        if (!found || length > best.DestinationPrefix.PrefixLength
            || (length == best.DestinationPrefix.PrefixLength && metric < best_metric)) {
            best = *row;
            best_metric = metric;
            found = true;
        }
    }
    FreeMibTable(table);
    if (!found)
        return false;
    // On that interface Windows knows best which address of ours to use.
    SOCKADDR_INET to = ipv4(destination), source;
    MIB_IPFORWARD_ROW2 ignored;
    if (GetBestRoute2(&best.InterfaceLuid, 0, NULL, &to, 0, &ignored, &source) != NO_ERROR || !source.Ipv4.sin_addr.s_addr)
        return false;
    way->index = best.InterfaceIndex;
    memcpy(way->source, &source.Ipv4.sin_addr, 4);
    memcpy(way->next_hop, &best.NextHop.Ipv4.sin_addr, 4);
    interface_name(&best.InterfaceLuid, way->name);
    return true;
}

int platform_addresses(way_t* list, int capacity)
{
    MIB_UNICASTIPADDRESS_TABLE* table;
    int count = 0;
    if (GetUnicastIpAddressTable(AF_INET, &table) != NO_ERROR)
        return 0;
    for (ULONG i = 0; i < table->NumEntries && count < capacity; ++i) {
        const MIB_UNICASTIPADDRESS_ROW* row = &table->Table[i];
        const uint8_t* address = (const uint8_t*)&row->Address.Ipv4.sin_addr;
        MIB_IPINTERFACE_ROW link;
        InitializeIpInterfaceEntry(&link);
        link.Family = AF_INET;
        link.InterfaceLuid = row->InterfaceLuid;
        if ((tunnel.Value && row->InterfaceLuid.Value == tunnel.Value) || address[0] == 127
            || row->DadState != IpDadStatePreferred || GetIpInterfaceEntry(&link) != NO_ERROR || !link.Connected)
            continue;
        memset(&list[count], 0, sizeof(*list));
        list[count].index = row->InterfaceIndex;
        memcpy(list[count].source, address, 4);
        interface_name(&row->InterfaceLuid, list[count++].name);
    }
    FreeMibTable(table);
    return count;
}

bool platform_send_through(intptr_t socket, uint32_t index)
{
    const DWORD value = htonl(index); // of all things in network order
    return !setsockopt((SOCKET)socket, IPPROTO_IP, IP_UNICAST_IF, (const char*)&value, sizeof(value));
}

static void changed(const NET_LUID* luid)
{
    if (network_changed && (!luid || !tunnel.Value || luid->Value != tunnel.Value))
        network_changed();
}
static VOID WINAPI address_changed(PVOID data, PMIB_UNICASTIPADDRESS_ROW row, MIB_NOTIFICATION_TYPE type)
{
    (void)data; (void)type;
    changed(row ? &row->InterfaceLuid : NULL);
}
static VOID WINAPI route_changed(PVOID data, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE type)
{
    (void)data; (void)type;
    changed(row ? &row->InterfaceLuid : NULL);
}
static VOID WINAPI link_changed(PVOID data, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE type)
{
    (void)data; (void)type;
    changed(row ? &row->InterfaceLuid : NULL);
}

bool platform_watch(void (*callback)(void))
{
    network_changed = callback;
    return NotifyUnicastIpAddressChange(AF_INET, address_changed, NULL, FALSE, &watched[0]) == NO_ERROR
        && NotifyRouteChange2(AF_INET, route_changed, NULL, FALSE, &watched[1]) == NO_ERROR
        && NotifyIpInterfaceChange(AF_INET, link_changed, NULL, FALSE, &watched[2]) == NO_ERROR;
}

void platform_unwatch(void)
{
    // Returns after the last call has come back.
    for (int i = 0; i < 3; ++i)
        if (watched[i])
            CancelMibChangeNotify2(watched[i]);
    memset(watched, 0, sizeof(watched));
    network_changed = NULL;
}

// ------------------------------------------------------------- the tunnel

static bool load(char* error)
{
    // Only from the folder of this program: a DLL loaded by a privileged process
    // must not come from the search path.
    wintun.library = LoadLibraryExW(L"wintun.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
    if (!wintun.library)
        return fail(error, "wintun.dll", GetLastError());
#define TAKE(member, name) \
    if (!(wintun.member = (void*)GetProcAddress(wintun.library, name))) \
        return fail(error, name, GetLastError())
    TAKE(create, "WintunCreateAdapter");
    TAKE(close, "WintunCloseAdapter");
    TAKE(luid, "WintunGetAdapterLUID");
    TAKE(start, "WintunStartSession");
    TAKE(end, "WintunEndSession");
    TAKE(wait, "WintunGetReadWaitEvent");
    TAKE(receive, "WintunReceivePacket");
    TAKE(release, "WintunReleaseReceivePacket");
    TAKE(allocate, "WintunAllocateSendPacket");
    TAKE(send, "WintunSendPacket");
#undef TAKE
    return true;
}

bool platform_open(char error[PLATFORM_ERROR])
{
    error[0] = 0;
    if (!load(error))
        return false;
    stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    leaving = 0;
    adapter = wintun.create(adapter_name, L"OpenConnect", &adapter_id);
    if (!adapter)
        return fail(error, "creating the tunnel interface", GetLastError());
    wintun.luid(adapter, &tunnel);
    session = wintun.start(adapter, 0x400000);
    if (!session)
        return fail(error, "starting the tunnel interface", GetLastError());
    return true;
}

static void servers_text(const tunnel_settings_t* settings, const wchar_t* separator, wchar_t* text, size_t size)
{
    text[0] = 0;
    for (int i = 0; i < settings->dns_count; ++i) {
        const uint8_t* a = settings->dns[i];
        const size_t used = wcslen(text);
        _snwprintf(text + used, size - used - 1, L"%ls%u.%u.%u.%u", i ? separator : L"", a[0], a[1], a[2], a[3]);
        text[size - 1] = 0;
    }
}

// --- "these names at those servers": the Name Resolution Policy Table

static const wchar_t local_rules[] = L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
// Where a domain sends its own rules. If there are any, Windows reads only these.
static const wchar_t domain_rules[] = L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";
static const wchar_t rule_name[] = L"OpenConnectIkev2";

static bool rules_of_a_domain(void)
{
    HKEY key;
    DWORD subkeys = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, domain_rules, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return false;
    RegQueryInfoKeyW(key, NULL, NULL, NULL, &subkeys, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    RegCloseKey(key);
    return subkeys > 0;
}

// The service that answers names reads its settings again.
static void read_rules_again(bool of_a_domain)
{
    if (of_a_domain) {
        const HMODULE userenv = LoadLibraryExW(L"userenv.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        BOOL(WINAPI * refresh)(BOOL, DWORD) = userenv ? (void*)GetProcAddress(userenv, "RefreshPolicyEx") : NULL;
        if (refresh)
            refresh(TRUE, 1 /* RP_FORCE */);
        if (userenv)
            FreeLibrary(userenv);
    }
    const SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    const SC_HANDLE names = manager ? OpenServiceW(manager, L"Dnscache", SERVICE_PAUSE_CONTINUE) : NULL;
    SERVICE_STATUS status;
    if (names) {
        ControlService(names, SERVICE_CONTROL_PARAMCHANGE, &status);
        CloseServiceHandle(names);
    }
    if (manager)
        CloseServiceHandle(manager);
    const HMODULE dnsapi = LoadLibraryExW(L"dnsapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    BOOL(WINAPI * flush)(void) = dnsapi ? (void*)GetProcAddress(dnsapi, "DnsFlushResolverCache") : NULL;
    if (flush)
        flush();
    if (dnsapi)
        FreeLibrary(dnsapi);
}

static bool remove_rule(const wchar_t* where)
{
    HKEY key;
    bool removed = false;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, where, 0, KEY_ALL_ACCESS, &key) == ERROR_SUCCESS) {
        removed = RegDeleteTreeW(key, rule_name) == ERROR_SUCCESS;
        RegCloseKey(key);
    }
    return removed;
}

static void forget_names(void)
{
    const bool local = remove_rule(local_rules), domain = remove_rule(domain_rules);
    if (local || domain)
        read_rules_again(domain);
    named = false;
}

// An interface of ours whose process hangs or is only just ending: it leads
// nowhere any more, so nothing may be led to it.
static void cut_off_leftover(void)
{
    MIB_IPFORWARD_TABLE2* routes;
    NET_LUID left;
    if (ConvertInterfaceGuidToLuid(&adapter_id, &left) != NO_ERROR || left.Value == tunnel.Value)
        return;
    if (GetIpForwardTable2(AF_INET, &routes) != NO_ERROR)
        return;
    for (ULONG i = 0; i < routes->NumEntries; ++i)
        if (routes->Table[i].InterfaceLuid.Value == left.Value)
            DeleteIpForwardEntry2(&routes->Table[i]);
    FreeMibTable(routes);
}

bool platform_alone(int milliseconds)
{
    // Kept until the process ends in whatever way; Windows then gives it on.
    // Anybody may take this name first: then there is no IKEv2, and OpenConnect
    // goes on without it.
    static HANDLE turn;
    static const wchar_t name[] = L"Global\\OpenConnectKillSwitch-ikev2";
    if (!turn)
        turn = CreateMutexW(NULL, FALSE, name);
    if (!turn) // made by the service: an administrator may only wait for it
        turn = OpenMutexW(SYNCHRONIZE, FALSE, name);
    if (!turn)
        return false;
    const DWORD got = WaitForSingleObject(turn, (DWORD)milliseconds);
    return got == WAIT_OBJECT_0 || got == WAIT_ABANDONED;
}

static DWORD WINAPI end_of_patience(void* milliseconds)
{
    Sleep((DWORD)(UINT_PTR)milliseconds);
    TerminateProcess(GetCurrentProcess(), 3);
    return 0;
}

void platform_limit(int milliseconds)
{
    const HANDLE thread = CreateThread(NULL, 0, end_of_patience, (void*)(UINT_PTR)milliseconds, 0, NULL);
    if (thread)
        CloseHandle(thread);
}

void platform_clean(void)
{
    // The routes first: the other one asks services of the system, and may wait.
    cut_off_leftover();
    forget_names();
}

static DWORD write_rule(const tunnel_settings_t* settings)
{
    // Several zero-terminated texts and one more zero. The dot in front makes
    // each of them mean the domain with everything below it.
    static wchar_t domains[PLATFORM_DOMAINS * (PLATFORM_DOMAIN + 2) + 1];
    wchar_t servers[PLATFORM_DNS * 17], *next = domains;
    HKEY rules, rule;
    const bool of_a_domain = rules_of_a_domain();
    memset(domains, 0, sizeof(domains));
    for (int i = 0; i < settings->domain_count; ++i) {
        *next++ = L'.';
        next += MultiByteToWideChar(CP_UTF8, 0, settings->domains[i], -1, next, PLATFORM_DOMAIN);
    }
    ++next;
    servers_text(settings, L";", servers, sizeof(servers) / sizeof(*servers));
    DWORD code = RegCreateKeyExW(HKEY_LOCAL_MACHINE, of_a_domain ? domain_rules : local_rules, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &rules, NULL);
    if (code != ERROR_SUCCESS)
        return code;
    RegDeleteTreeW(rules, rule_name);
    // Volatile: a computer that lost its power does not come back with it.
    code = RegCreateKeyExW(rules, rule_name, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &rule, NULL);
    RegCloseKey(rules);
    if (code != ERROR_SUCCESS)
        return code;
    const DWORD version = 2, options = 8; // "use these name servers"
    const struct { const wchar_t* name; DWORD type; const void* data; DWORD size; } values[] = {
        { L"Version", REG_DWORD, &version, sizeof(version) },
        { L"ConfigOptions", REG_DWORD, &options, sizeof(options) },
        { L"Name", REG_MULTI_SZ, domains, (DWORD)((next - domains) * (ptrdiff_t)sizeof(wchar_t)) },
        { L"GenericDNSServers", REG_SZ, servers, (DWORD)((wcslen(servers) + 1) * sizeof(wchar_t)) },
    };
    for (size_t i = 0; code == ERROR_SUCCESS && i < sizeof(values) / sizeof(*values); ++i)
        code = RegSetValueExW(rule, values[i].name, 0, values[i].type, values[i].data, values[i].size);
    RegCloseKey(rule);
    named = true;
    read_rules_again(of_a_domain);
    return code;
}

bool platform_configure(const tunnel_settings_t* settings, char error[PLATFORM_ERROR])
{
    DWORD code;
    error[0] = 0;

    // Another address than before: the old one goes first.
    MIB_UNICASTIPADDRESS_TABLE* table = NULL;
    if (GetUnicastIpAddressTable(AF_INET, &table) == NO_ERROR) {
        for (ULONG i = 0; i < table->NumEntries; ++i)
            if (table->Table[i].InterfaceLuid.Value == tunnel.Value
                && memcmp(&table->Table[i].Address.Ipv4.sin_addr, settings->address, 4))
                DeleteUnicastIpAddressEntry(&table->Table[i]);
        FreeMibTable(table);
    }

    MIB_UNICASTIPADDRESS_ROW address;
    InitializeUnicastIpAddressEntry(&address);
    address.InterfaceLuid = tunnel;
    address.Address = ipv4(settings->address);
    address.OnLinkPrefixLength = 32;
    address.DadState = IpDadStatePreferred;
    code = CreateUnicastIpAddressEntry(&address);
    if (code != NO_ERROR && code != ERROR_OBJECT_ALREADY_EXISTS)
        return fail(error, "setting the address", code);

    MIB_IPINTERFACE_ROW row;
    InitializeIpInterfaceEntry(&row);
    row.Family = AF_INET;
    row.InterfaceLuid = tunnel;
    code = GetIpInterfaceEntry(&row);
    if (code != NO_ERROR)
        return fail(error, "reading the interface", code);
    row.SitePrefixLength = 0; // GetIpInterfaceEntry() returns a value Set refuses
    row.UseAutomaticMetric = FALSE;
    row.Metric = 1;
    row.NlMtu = (ULONG)settings->mtu;
    code = SetIpInterfaceEntry(&row);
    if (code != NO_ERROR)
        return fail(error, "setting the MTU", code);

    // Names of the listed domains go to the VPN by a rule, all the others stay
    // where they are. Without a list the servers belong to the interface.
    const bool by_domain = settings->domain_count && settings->dns_count;
    if (!by_domain && named)
        forget_names();
    GUID guid;
    wchar_t servers[PLATFORM_DNS * 17] = L"";
    if (!by_domain)
        servers_text(settings, L",", servers, sizeof(servers) / sizeof(*servers));
    const dns_settings_t dns = { .version = 1, .flags = DNS_NAME_SERVERS, .name_servers = servers };
    const set_dns_t set_dns = (set_dns_t)(void*)GetProcAddress(GetModuleHandleW(L"iphlpapi.dll"), "SetInterfaceDnsSettings");
    code = set_dns ? ConvertInterfaceLuidToGuid(&tunnel, &guid) : ERROR_CALL_NOT_IMPLEMENTED;
    if (code == NO_ERROR)
        code = set_dns(guid, &dns);
    if (code != NO_ERROR)
        return fail(error, "setting the name servers", code);
    if (by_domain && (code = write_rule(settings)) != ERROR_SUCCESS)
        return fail(error, "setting the name servers of the domains", code);
    return true;
}

bool platform_route(const network_t* network, bool add, char error[PLATFORM_ERROR])
{
    error[0] = 0;
    if (network->family != 4)
        return fail(error, "IPv6 is not supported", 0);
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = tunnel;
    row.DestinationPrefix.Prefix = ipv4(network->address);
    row.DestinationPrefix.PrefixLength = network->length;
    row.NextHop.Ipv4.sin_family = AF_INET; // on link
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    const DWORD code = add ? CreateIpForwardEntry2(&row) : DeleteIpForwardEntry2(&row);
    if (code != NO_ERROR && code != (add ? ERROR_OBJECT_ALREADY_EXISTS : ERROR_NOT_FOUND))
        return fail(error, add ? "adding a route" : "removing a route", code);
    return true;
}

int platform_read(uint8_t* packet, int capacity)
{
    HANDLE events[] = { stop, wintun.wait(session) };
    while (!leaving) {
        DWORD size;
        BYTE* data = wintun.receive(session, &size);
        if (data) {
            const bool fits = size <= (DWORD)capacity;
            if (fits)
                memcpy(packet, data, size);
            wintun.release(session, data);
            if (fits)
                return (int)size;
            continue;
        }
        if (GetLastError() != ERROR_NO_MORE_ITEMS
            || WaitForMultipleObjects(2, events, FALSE, INFINITE) != WAIT_OBJECT_0 + 1)
            return 0;
    }
    return 0;
}

bool platform_write(const uint8_t* packet, int length)
{
    bool sent = false;
    AcquireSRWLockShared(&writing);
    if (session) {
        BYTE* data = wintun.allocate(session, (DWORD)length);
        if (data) {
            memcpy(data, packet, (size_t)length);
            wintun.send(session, data);
            sent = true;
        }
    }
    ReleaseSRWLockShared(&writing);
    return sent;
}

void platform_wake(void)
{
    InterlockedExchange(&leaving, 1);
    if (stop)
        SetEvent(stop);
}

void platform_close(void)
{
    if (named)
        forget_names();
    AcquireSRWLockExclusive(&writing);
    if (session)
        wintun.end(session);
    session = NULL;
    ReleaseSRWLockExclusive(&writing);
    if (adapter)
        wintun.close(adapter);
    adapter = NULL;
    tunnel.Value = 0;
    if (stop)
        CloseHandle(stop);
    stop = NULL;
}

const char* platform_interface(void)
{
    // Another adapter may have had the name already.
    static char name[PLATFORM_NAME];
    interface_name(&tunnel, name);
    return name;
}
