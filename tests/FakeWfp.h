// SPDX-License-Identifier: GPL-2.0-or-later
// The Windows Filtering Platform in memory, linked instead of fwpuclnt.lib:
// the real NetworkGuardWin.cpp runs against it without administrator rights
// and without touching the network. It knows the rules the guard relies on:
// one transaction at a time and all of it or nothing, a dynamic session whose
// filters end with it and which may only change its own, and unique keys.
#pragma once

#include <QByteArray>
#include <QCoreApplication>
#include <QHash>
#include <QHostAddress>
#include <QMap>
#include <QMutex>
#include <QStringList>
#include <QUuid>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include "WindowsWfpConstants.h"

#include <functional>
#include <map>
#include <memory>

class FakeWfp {
public:
    struct Filter {
        quint64 id = 0;
        QUuid key;
        int layer = -1;     // 0-3 as in NetworkGuardWin.cpp
        int session = 0;    // the dynamic session it ends with, 0: persistent
        bool permit = false;
        quint64 weight = 0;
        QString name;
        QStringList conditions; // "interface=7", "local=10.20.0.0/16"
        QByteArray program;     // the application it is for, as Windows names it
    };

    static FakeWfp& instance()
    {
        static FakeWfp fake;
        return fake;
    }

    QMap<quint64, Filter> filters;
    bool provider = false, sublayer = false;
    // Number of calls that did their work, by the name of the function
    // without "Fwpm".
    QHash<QString, int> calls;
    // Asked before every call: a result other than 0 is returned instead of
    // doing the work. None of the three may use this object again.
    std::function<DWORD(const QString& function)> fail;
    std::function<bool(const Filter&)> refuse; // a filter that Windows does not take
    std::function<void(const QStringList& texts)> committed; // what everybody sees after a transaction
    QStringList mistakes; // what the real one would answer with a crash or a leak
    // In front of the name of a system program. Windows names a program by the
    // number of its volume, and may give the volume another one at a start.
    QString volume;

    void reset()
    {
        QMutexLocker lock(&m_mutex);
        filters.clear();
        provider = sublayer = false;
        calls.clear();
        fail = {};
        refuse = {};
        committed = {};
        mistakes.clear();
        volume.clear();
        m_transaction = 0;
        m_memory.clear();
    }
    // Nothing is left open once every guard is gone.
    QStringList leftovers()
    {
        QMutexLocker lock(&m_mutex);
        auto result = mistakes;
        if (m_transaction) result << QStringLiteral("a transaction is open");
        if (!m_sessions.isEmpty()) result << QStringLiteral("a session is open");
        if (!m_enumerations.isEmpty()) result << QStringLiteral("an enumeration is open");
        if (!m_memory.empty()) result << QStringLiteral("memory was not freed");
        return result;
    }
    // One line for each filter, without what differs from run to run.
    QStringList texts(const std::function<bool(const Filter&)>& which = {})
    {
        QMutexLocker lock(&m_mutex);
        return visible(which);
    }
    static QString text(const Filter& filter)
    {
        static const char* const layers[] = {"connect4", "connect6", "accept4", "accept6"};
        return QStringLiteral("%1 %2 %3 %4 [%5]").arg(QLatin1String(filter.layer < 0 ? "?" : layers[filter.layer]),
            QLatin1String(filter.permit ? "permit" : "block")).arg(filter.weight)
            .arg(QLatin1String(filter.session ? "dynamic" : "persistent"), filter.conditions.join(QLatin1Char(' ')));
    }

    // --- what the functions below do ----------------------------------------

    DWORD begin(const char* function)
    {
        const auto name = QString::fromLatin1(function);
        const auto code = fail ? fail(name) : 0;
        if (!code) ++calls[name];
        return code;
    }
    template<typename Work> DWORD run(const char* function, Work work)
    {
        QMutexLocker lock(&m_mutex);
        const auto code = begin(function);
        return code ? code : DWORD(work());
    }

    DWORD open(const FWPM_SESSION0* session, HANDLE* handle)
    {
        const int id = ++m_lastSession;
        m_sessions.insert(id, session && (session->flags & FWPM_SESSION_FLAG_DYNAMIC));
        *handle = reinterpret_cast<HANDLE>(quintptr(id));
        return 0;
    }
    DWORD close(HANDLE handle)
    {
        const int id = number(handle);
        if (!m_sessions.contains(id)) { mistakes << QStringLiteral("closed an unknown session"); return invalidHandle; }
        if (m_transaction == id) rollback();
        m_sessions.remove(id);
        for (auto entry = filters.begin(); entry != filters.end();)
            entry = entry->session == id ? filters.erase(entry) : std::next(entry);
        return 0;
    }
    DWORD beginTransaction(HANDLE handle)
    {
        if (m_transaction == number(handle)) { mistakes << QStringLiteral("a transaction inside a transaction"); return transactionRuns; }
        // The real one waits here for the other session, 15 seconds at most.
        if (m_transaction) { mistakes << QStringLiteral("a transaction waits for the other session of the same process"); return timedOut; }
        m_transaction = number(handle);
        m_before = {filters, provider, sublayer};
        return 0;
    }
    DWORD commit(HANDLE handle)
    {
        if (m_transaction != number(handle)) return noTransaction;
        m_transaction = 0;
        if (committed) committed(visible());
        return 0;
    }
    DWORD abort(HANDLE handle)
    {
        if (m_transaction != number(handle)) return noTransaction;
        rollback();
        return 0;
    }
    DWORD addProvider(const FWPM_PROVIDER0* item)
    {
        if (provider) return alreadyExists;
        if (!(item->flags & FWPM_PROVIDER_FLAG_PERSISTENT)) mistakes << QStringLiteral("the provider is not persistent");
        m_provider = key(item->providerKey);
        provider = true;
        return 0;
    }
    DWORD getProvider(const GUID* wanted, FWPM_PROVIDER0** item)
    {
        if (!provider || key(*wanted) != m_provider) return providerNotFound;
        *item = allocate<FWPM_PROVIDER0>(1);
        return 0;
    }
    DWORD deleteProvider(const GUID* wanted)
    {
        if (!provider || key(*wanted) != m_provider) return providerNotFound;
        if (sublayer || !filters.isEmpty()) return inUse;
        provider = false;
        return 0;
    }
    DWORD addSublayer(const FWPM_SUBLAYER0* item)
    {
        if (sublayer) return alreadyExists;
        if (!provider) return providerNotFound;
        if (item->weight != 0xefff) mistakes << QStringLiteral("another weight of the sublayer");
        m_sublayer = key(item->subLayerKey);
        sublayer = true;
        return 0;
    }
    DWORD deleteSublayer(const GUID* wanted)
    {
        if (!sublayer || key(*wanted) != m_sublayer) return sublayerNotFound;
        if (!filters.isEmpty()) return inUse;
        sublayer = false;
        return 0;
    }
    DWORD add(HANDLE handle, const FWPM_FILTER0* item, UINT64* id)
    {
        const int session = number(handle);
        const bool persistent = item->flags & FWPM_FILTER_FLAG_PERSISTENT;
        if (persistent && m_sessions.value(session)) return lifetimeMismatch;
        if (!persistent && !m_sessions.value(session)) mistakes << QStringLiteral("a filter that nobody ends");
        if (!provider || !item->providerKey || key(*item->providerKey) != m_provider) return providerNotFound;
        if (!sublayer || key(item->subLayerKey) != m_sublayer) return sublayerNotFound;
        Filter filter;
        filter.id = ++m_lastFilter;
        filter.key = key(item->filterKey);
        if (filter.key.isNull()) filter.key = QUuid::createUuid();
        for (const auto& other : std::as_const(filters)) if (other.key == filter.key) return alreadyExists;
        filter.layer = layer(item->layerKey);
        filter.session = persistent ? 0 : session;
        filter.permit = item->action.type == FWP_ACTION_PERMIT;
        filter.weight = item->weight.type == FWP_UINT64 ? *item->weight.uint64 : 0;
        filter.name = QString::fromWCharArray(item->displayData.name);
        for (UINT32 index = 0; index < item->numFilterConditions; ++index) {
            const auto& one = item->filterCondition[index];
            filter.conditions << condition(one);
            if (one.conditionValue.type == FWP_BYTE_BLOB_TYPE)
                filter.program = QByteArray(reinterpret_cast<const char*>(one.conditionValue.byteBlob->data), qsizetype(one.conditionValue.byteBlob->size));
        }
        if (refuse && refuse(filter)) return timedOut;
        filters.insert(filter.id, filter);
        *id = filter.id;
        return 0;
    }
    DWORD remove(HANDLE handle, UINT64 id)
    {
        const int session = number(handle);
        if (!filters.contains(id)) return filterNotFound;
        const int owner = filters.value(id).session;
        if (owner != session && (owner || m_sessions.value(session))) return owner ? wrongSession : dynamicSession;
        filters.remove(id);
        return 0;
    }
    DWORD enumerate(const FWPM_FILTER_ENUM_TEMPLATE0* wanted, HANDLE* handle)
    {
        QList<quint64> ids;
        for (const auto& filter : std::as_const(filters)) if (filter.layer == layer(wanted->layerKey)) ids << filter.id;
        const int id = ++m_lastEnumeration;
        m_enumerations.insert(id, ids);
        *handle = reinterpret_cast<HANDLE>(quintptr(id));
        return 0;
    }
    DWORD next(HANDLE handle, UINT32 most, FWPM_FILTER0*** entries, UINT32* count)
    {
        auto& ids = m_enumerations[number(handle)];
        const auto part = ids.mid(0, most);
        ids = ids.mid(part.size());
        *count = UINT32(part.size());
        *entries = nullptr;
        if (part.isEmpty()) return 0;
        // As the real one: a single block of memory, freed with one call. Of the
        // conditions only the one for a program is filled in, always the first.
        qsizetype wanted = 0, letters = 0;
        for (const auto id : part) { wanted += filters.value(id).conditions.size(); letters += filters.value(id).program.size(); }
        const auto bytes = part.size() * (sizeof(FWPM_FILTER0*) + sizeof(FWPM_FILTER0) + sizeof(FWP_BYTE_BLOB)) + sizeof(GUID) + 16
            + size_t(wanted) * sizeof(FWPM_FILTER_CONDITION0) + size_t(letters);
        auto memory = allocate<char>(size_t(bytes));
        auto list = reinterpret_cast<FWPM_FILTER0**>(memory);
        auto items = reinterpret_cast<FWPM_FILTER0*>(memory + part.size() * qsizetype(sizeof(FWPM_FILTER0*)));
        auto owner = reinterpret_cast<GUID*>(items + part.size());
        *owner = guid(m_provider);
        auto blobs = reinterpret_cast<FWP_BYTE_BLOB*>(owner + 1);
        auto conditions = reinterpret_cast<FWPM_FILTER_CONDITION0*>(blobs + part.size());
        auto text = reinterpret_cast<UINT8*>(conditions + wanted);
        for (int index = 0; index < part.size(); ++index) {
            const auto filter = filters.value(part.at(index));
            items[index].filterId = filter.id;
            items[index].filterKey = guid(filter.key);
            items[index].providerKey = owner;
            items[index].flags = filter.session ? 0 : FWPM_FILTER_FLAG_PERSISTENT;
            items[index].action.type = filter.permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
            items[index].numFilterConditions = UINT32(filter.conditions.size());
            items[index].filterCondition = conditions;
            if (!filter.program.isEmpty()) {
                blobs[index] = { UINT32(filter.program.size()), text };
                memcpy(text, filter.program.constData(), size_t(filter.program.size()));
                text += filter.program.size();
                conditions->fieldKey = FWPM_CONDITION_ALE_APP_ID;
                conditions->conditionValue.type = FWP_BYTE_BLOB_TYPE;
                conditions->conditionValue.byteBlob = &blobs[index];
            }
            conditions += filter.conditions.size();
            list[index] = &items[index];
        }
        *entries = list;
        return 0;
    }
    DWORD endEnumeration(HANDLE handle) { return m_enumerations.remove(number(handle)) ? 0 : invalidHandle; }
    DWORD appId(const wchar_t* path, FWP_BYTE_BLOB** blob)
    {
        const auto name = QString::fromWCharArray(path).section(QLatin1Char('\\'), -1).section(QLatin1Char('/'), -1).toUtf8();
        const auto own = QCoreApplication::applicationFilePath().section(QLatin1Char('/'), -1).toUtf8();
        const auto value = name.compare(own, Qt::CaseInsensitive) == 0 ? QByteArray("service") : volume.toUtf8() + name.toLower();
        *blob = reinterpret_cast<FWP_BYTE_BLOB*>(allocate<char>(sizeof(FWP_BYTE_BLOB) + size_t(value.size())));
        (*blob)->size = UINT32(value.size());
        (*blob)->data = reinterpret_cast<UINT8*>(*blob + 1);
        memcpy((*blob)->data, value.constData(), size_t(value.size()));
        return 0;
    }
    void free(void** memory)
    {
        QMutexLocker lock(&m_mutex);
        if (!m_memory.erase(*memory)) mistakes << QStringLiteral("freed what was not allocated");
        *memory = nullptr;
    }

private:
    // Values of winerror.h; MinGW does not name all of them.
    static constexpr DWORD invalidHandle = 6;
    static constexpr DWORD filterNotFound = 0x80320003, providerNotFound = 0x80320005, sublayerNotFound = 0x80320007;
    static constexpr DWORD alreadyExists = 0x80320009, inUse = 0x8032000a, dynamicSession = 0x8032000b, wrongSession = 0x8032000c;
    static constexpr DWORD noTransaction = 0x8032000d, transactionRuns = 0x8032000e, timedOut = 0x80320012, lifetimeMismatch = 0x80320016;

    QStringList visible(const std::function<bool(const Filter&)>& which = {}) const
    {
        QStringList result;
        for (const auto& filter : filters)
            if (!which || which(filter)) result << text(filter);
        result.sort();
        return result;
    }

    struct Snapshot { QMap<quint64, Filter> filters; bool provider = false, sublayer = false; };
    void rollback()
    {
        filters = m_before.filters;
        provider = m_before.provider;
        sublayer = m_before.sublayer;
        m_transaction = 0;
    }
    static int number(HANDLE handle) { return int(reinterpret_cast<quintptr>(handle)); }
    static QUuid key(const GUID& id)
    {
        return QUuid(id.Data1, id.Data2, id.Data3, id.Data4[0], id.Data4[1], id.Data4[2], id.Data4[3], id.Data4[4], id.Data4[5], id.Data4[6], id.Data4[7]);
    }
    static GUID guid(const QUuid& id)
    {
        GUID result{};
        result.Data1 = id.data1; result.Data2 = id.data2; result.Data3 = id.data3;
        memcpy(result.Data4, id.data4, 8);
        return result;
    }
    static int layer(const GUID& id)
    {
        const QList<GUID> known{FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
        for (int index = 0; index < known.size(); ++index) if (key(known.at(index)) == key(id)) return index;
        return -1;
    }
    static QString condition(const FWPM_FILTER_CONDITION0& item)
    {
        static const QList<std::pair<GUID, const char*>> names{
            {FWPM_CONDITION_ALE_APP_ID, "app"}, {FWPM_CONDITION_ALE_USER_ID, "user"}, {FWPM_CONDITION_FLAGS, "flags"},
            {FWPM_CONDITION_IP_ARRIVAL_INTERFACE, "arrival"}, {FWPM_CONDITION_IP_LOCAL_ADDRESS, "local"},
            {FWPM_CONDITION_IP_LOCAL_INTERFACE, "interface"}, {FWPM_CONDITION_IP_LOCAL_PORT, "localport"},
            {FWPM_CONDITION_IP_NEXTHOP_INTERFACE, "nexthop"}, {FWPM_CONDITION_IP_PROTOCOL, "protocol"},
            {FWPM_CONDITION_IP_REMOTE_ADDRESS, "remote"}, {FWPM_CONDITION_IP_REMOTE_PORT, "port"}};
        QString name = QStringLiteral("?");
        for (const auto& known : names) if (key(known.first) == key(item.fieldKey)) name = QLatin1String(known.second);
        const bool address = name == QLatin1String("local") || name == QLatin1String("remote");
        const auto& value = item.conditionValue;
        QString text = QStringLiteral("?");
        const auto six = [](const UINT8* bytes) { return QHostAddress(static_cast<const quint8*>(bytes)).toString(); };
        switch (value.type) {
        case FWP_UINT8: text = QString::number(value.uint8); break;
        case FWP_UINT16: text = QString::number(value.uint16); break;
        case FWP_UINT32: text = address ? QHostAddress(quint32(value.uint32)).toString() : QString::number(value.uint32); break;
        case FWP_UINT64: text = QString::number(*value.uint64); break;
        case FWP_BYTE_ARRAY16_TYPE: text = six(value.byteArray16->byteArray16); break;
        case FWP_BYTE_BLOB_TYPE: text = QString::fromUtf8(reinterpret_cast<const char*>(value.byteBlob->data), int(value.byteBlob->size)); break;
        case FWP_SECURITY_DESCRIPTOR_TYPE: text = QStringLiteral("system"); break;
        case FWP_V6_ADDR_MASK: text = six(value.v6AddrMask->addr) + QLatin1Char('/') + QString::number(value.v6AddrMask->prefixLength); break;
        case FWP_V4_ADDR_MASK: {
            int length = 0;
            while (length < 32 && (value.v4AddrMask->mask & (0x80000000u >> length))) ++length;
            text = QHostAddress(quint32(value.v4AddrMask->addr)).toString() + QLatin1Char('/') + QString::number(length);
            if (length < 32 && value.v4AddrMask->mask << length) text += QLatin1String(" with holes");
            break;
        }
        default: break;
        }
        if (item.matchType != (name == QLatin1String("flags") ? FWP_MATCH_FLAGS_ALL_SET : FWP_MATCH_EQUAL)) text += QStringLiteral(" match %1").arg(int(item.matchType));
        return name + QLatin1Char('=') + text;
    }
    template<typename T> T* allocate(size_t count)
    {
        auto memory = std::shared_ptr<T>(new T[count](), std::default_delete<T[]>());
        m_memory[memory.get()] = memory;
        return memory.get();
    }

    QMutex m_mutex;
    QHash<int, bool> m_sessions; // dynamic or not
    int m_lastSession = 0, m_transaction = 0, m_lastEnumeration = 0;
    quint64 m_lastFilter = 1000;
    Snapshot m_before;
    QUuid m_provider, m_sublayer;
    QHash<int, QList<quint64>> m_enumerations;
    std::map<void*, std::shared_ptr<void>> m_memory;
};

// --- the functions of fwpuclnt.lib that the guard calls ----------------------

extern "C" {
DWORD WINAPI FwpmEngineOpen0(const wchar_t*, UINT32, SEC_WINNT_AUTH_IDENTITY_W*, const FWPM_SESSION0* session, HANDLE* engine)
{
    return FakeWfp::instance().run("EngineOpen", [&] { return FakeWfp::instance().open(session, engine); });
}
DWORD WINAPI FwpmEngineClose0(HANDLE engine)
{
    return FakeWfp::instance().run("EngineClose", [&] { return FakeWfp::instance().close(engine); });
}
DWORD WINAPI FwpmTransactionBegin0(HANDLE engine, UINT32)
{
    return FakeWfp::instance().run("TransactionBegin", [&] { return FakeWfp::instance().beginTransaction(engine); });
}
DWORD WINAPI FwpmTransactionCommit0(HANDLE engine)
{
    return FakeWfp::instance().run("TransactionCommit", [&] { return FakeWfp::instance().commit(engine); });
}
DWORD WINAPI FwpmTransactionAbort0(HANDLE engine)
{
    return FakeWfp::instance().run("TransactionAbort", [&] { return FakeWfp::instance().abort(engine); });
}
DWORD WINAPI FwpmProviderAdd0(HANDLE, const FWPM_PROVIDER0* provider, PSECURITY_DESCRIPTOR)
{
    return FakeWfp::instance().run("ProviderAdd", [&] { return FakeWfp::instance().addProvider(provider); });
}
DWORD WINAPI FwpmProviderGetByKey0(HANDLE, const GUID* key, FWPM_PROVIDER0** provider)
{
    return FakeWfp::instance().run("ProviderGet", [&] { return FakeWfp::instance().getProvider(key, provider); });
}
DWORD WINAPI FwpmProviderDeleteByKey0(HANDLE, const GUID* key)
{
    return FakeWfp::instance().run("ProviderDelete", [&] { return FakeWfp::instance().deleteProvider(key); });
}
DWORD WINAPI FwpmSubLayerAdd0(HANDLE, const FWPM_SUBLAYER0* sublayer, PSECURITY_DESCRIPTOR)
{
    return FakeWfp::instance().run("SubLayerAdd", [&] { return FakeWfp::instance().addSublayer(sublayer); });
}
DWORD WINAPI FwpmSubLayerDeleteByKey0(HANDLE, const GUID* key)
{
    return FakeWfp::instance().run("SubLayerDelete", [&] { return FakeWfp::instance().deleteSublayer(key); });
}
DWORD WINAPI FwpmFilterAdd0(HANDLE engine, const FWPM_FILTER0* filter, PSECURITY_DESCRIPTOR, UINT64* id)
{
    return FakeWfp::instance().run("FilterAdd", [&] { return FakeWfp::instance().add(engine, filter, id); });
}
DWORD WINAPI FwpmFilterDeleteById0(HANDLE engine, UINT64 id)
{
    return FakeWfp::instance().run("FilterDelete", [&] { return FakeWfp::instance().remove(engine, id); });
}
DWORD WINAPI FwpmFilterCreateEnumHandle0(HANDLE, const FWPM_FILTER_ENUM_TEMPLATE0* wanted, HANDLE* enumeration)
{
    return FakeWfp::instance().run("FilterEnumCreate", [&] { return FakeWfp::instance().enumerate(wanted, enumeration); });
}
DWORD WINAPI FwpmFilterEnum0(HANDLE, HANDLE enumeration, UINT32 most, FWPM_FILTER0*** entries, UINT32* count)
{
    return FakeWfp::instance().run("FilterEnum", [&] { return FakeWfp::instance().next(enumeration, most, entries, count); });
}
DWORD WINAPI FwpmFilterDestroyEnumHandle0(HANDLE, HANDLE enumeration)
{
    return FakeWfp::instance().run("FilterEnumDestroy", [&] { return FakeWfp::instance().endEnumeration(enumeration); });
}
DWORD WINAPI FwpmGetAppIdFromFileName0(const wchar_t* path, FWP_BYTE_BLOB** id)
{
    return FakeWfp::instance().run("AppId", [&] { return FakeWfp::instance().appId(path, id); });
}
void WINAPI FwpmFreeMemory0(void** memory) { FakeWfp::instance().free(memory); }
}
