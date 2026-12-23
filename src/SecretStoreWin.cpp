// SPDX-License-Identifier: GPL-2.0-or-later
// The password store of Windows: a generic credential of the user in
// Credential Manager, handed out only after the person has been confirmed by
// Windows Hello or, where Hello is not set up, by the password of the account.
//
// What protects what. Credential Manager keeps the entry encrypted for the
// user's account, and any program running as that user can read it with
// CredReadW: Windows asks nobody. The confirmation is therefore a rule of this
// application, not of the system. It stops a person at an unlocked computer,
// not a program that already runs as the user.
//
// MinGW has no C++/WinRT, so Windows Hello is called through the raw ABI.
// Every interface below is declared by hand; where each identifier and method
// order comes from is written next to it. The WinRT entry points are looked up
// in combase.dll at run time, so no extra import library is needed.
#include "SecretStore.h"
#include "SecretStoreCompletion.h"

#include <QTimer>
#include <QWidget>

#include <windows.h>

#include <objbase.h>
#include <wincred.h>

#include <atomic>
#include <cwchar>
#include <functional>
#include <memory>
#include <string>
#include <vector>

// Values from the Windows SDK, for a header that does not have them.
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
#ifndef CREDUIWIN_ENUMERATE_CURRENT_USER
#define CREDUIWIN_ENUMERATE_CURRENT_USER 0x200
#endif
#ifndef CRED_PACK_PROTECTED_CREDENTIALS
#define CRED_PACK_PROTECTED_CREDENTIALS 0x1
#endif

namespace SecretStore {
namespace {

// The beginning of an entry's name in Credential Manager ("Windows
// Credentials", "Generic Credentials").
const wchar_t kService[] = L"OpenConnect-GUI-KillSwitch/vpn-password";
// The title of the password prompt.
const wchar_t kCaption[] = L"OpenConnect VPN + Kill Switch";

// How long an unanswered Windows Hello prompt may stay before the read gives up.
const int kPromptLimitMs = 100000; // under the 120 s the service waits for an answer
// How many times a wrong account password may be typed.
const int kPasswordAttempts = 3;

// Only a fixed word and a number ever go into `detail`.
QString code(const char* what, unsigned long value)
{
    return QLatin1String(what) + QLatin1Char(' ') + QString::number(value);
}

// ---------------------------------------------------------------- WinRT ABI

// HSTRING (hstring.h) under another name: SecretStore::WinRtAbi::HStr, declared
// with the interfaces below.

// IUnknown, unknwn.h.
const GUID kIidUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
// IAgileObject, objidlbase.idl: uuid(94ea2b94-e9cc-49e0-c0ff-ee64ca8f5b90), no methods.
const GUID kIidAgileObject = { 0x94ea2b94, 0xe9cc, 0x49e0, { 0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90 } };
// IAsyncInfo, asyncinfo.idl: uuid(00000036-0000-0000-c000-000000000046).
const GUID kIidAsyncInfo = { 0x00000036, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
// IUserConsentVerifierStatics, windows.security.credentials.ui.idl:
// uuid(af4f3f91-564c-4ddc-b8b5-973447627c65).
const GUID kIidVerifierStatics = { 0xaf4f3f91, 0x564c, 0x4ddc, { 0xb8, 0xb5, 0x97, 0x34, 0x47, 0x62, 0x7c, 0x65 } };
// IUserConsentVerifierInterop, userconsentverifierinterop.h (Win32 metadata):
// 39e050c3-4e74-441a-8dc0-b81104df949c.
const GUID kIidVerifierInterop = { 0x39e050c3, 0x4e74, 0x441a, { 0x8d, 0xc0, 0xb8, 0x11, 0x04, 0xdf, 0x94, 0x9c } };
// The three below are instances of parameterized interfaces. Taken from
// windows.security.credentials.ui.h (IID___FIAsyncOperation_1_... and
// IID___FIAsyncOperationCompletedHandler_1_...) and recomputed with the WinRT
// rule: UUID version 5 over the namespace 11f47ad5-7b73-42c0-abae-878b1e16adee
// and "pinterface({piid};enum(Windows.Security.Credentials.UI.<Enum>;i4))",
// piid being 9fc2b0bb-e446-44e2-aa61-9cab8f636af2 for IAsyncOperation and
// fcdcf02c-e5d8-4478-915a-4d90b74b83a5 for AsyncOperationCompletedHandler.
// (IAsyncOperation<UserConsentVerifierAvailability>, ddd384f3-d818-5d83-ab4b-
// 32119c28587c, is returned already typed and is never asked for by its IID.)
// AsyncOperationCompletedHandler<UserConsentVerifierAvailability>
const GUID kIidAvailabilityHandler = { 0x28988174, 0xace2, 0x5c15, { 0xa0, 0xdf, 0x58, 0x0a, 0x26, 0xd9, 0x42, 0x94 } };
// IAsyncOperation<UserConsentVerificationResult>
const GUID kIidVerificationOperation = { 0xfd596ffd, 0x2318, 0x558f, { 0x9d, 0xbe, 0xd2, 0x1d, 0xf4, 0x37, 0x64, 0xa5 } };
// AsyncOperationCompletedHandler<UserConsentVerificationResult>
const GUID kIidVerificationHandler = { 0x0cffc6c9, 0x4c2b, 0x5cd4, { 0xb3, 0x8c, 0x7b, 0x8d, 0xf3, 0xff, 0x5a, 0xfb } };

// AsyncStatus, asyncinfo.idl: Started = 0, Completed, Canceled, Error.
const int kAsyncCompleted = 1;

// UserConsentVerifierAvailability, windows.security.credentials.ui.idl.
const int kAvailabilityAvailable = 0;
// UserConsentVerificationResult, the same file: Verified = 0,
// DeviceNotPresent = 1, NotConfiguredForUser = 2, DisabledByPolicy = 3,
// DeviceBusy = 4, RetriesExhausted = 5, Canceled = 6.
const int kVerified = 0;
const int kDeviceNotPresent = 1;
const int kNotConfiguredForUser = 2;
const int kDisabledByPolicy = 3;

} // namespace

// The system's interfaces, declared by hand because MinGW has no WinRT headers.
//
// They must NOT be in the unnamed namespace. A class there is known to the
// compiler in full: it sees that nothing in this file derives from, say,
// KsVerifierStatics, concludes that no object of that type can exist, and
// turns every call through such a pointer into unreachable code (GCC at -O2
// emitted a call to address 0: the interface crashed as soon as the password
// prompt asked Windows about Windows Hello). With a name that other files could
// use, the compiler has to assume the object comes from elsewhere, which it
// does: from Windows. This file is also compiled with -fno-devirtualize, and
// the build checks the finished program for calls to address 0.
namespace WinRtAbi {

// HSTRING is an opaque pointer (hstring.h); another name, so that it clashes
// with no header.
using HStr = void*;

// IInspectable, inspectable.h: IUnknown, then these three.
struct KsInspectable : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetIids(ULONG* count, IID** iids) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HStr* name) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTrustLevel(int* level) = 0;
};

// IAsyncInfo, asyncinfo.idl: Id, Status, ErrorCode, Cancel, Close.
struct KsAsyncInfo : public KsInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_Id(UINT32* id) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Status(int* status) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_ErrorCode(HRESULT* error) = 0;
    virtual HRESULT STDMETHODCALLTYPE Cancel() = 0;
    virtual HRESULT STDMETHODCALLTYPE Close() = 0;
};

struct KsOperation;

// AsyncOperationCompletedHandler<enum>, windows.security.credentials.ui.h
// (__FIAsyncOperationCompletedHandler_1_...Vtbl): IUnknown, then Invoke(info, status).
struct KsHandler : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Invoke(KsOperation* info, int status) = 0;
};

// IAsyncOperation<enum>, the same header (__FIAsyncOperation_1_...Vtbl):
// IInspectable, then put_Completed, get_Completed, GetResults. Both enums are
// 32-bit, so one declaration serves both instances.
struct KsOperation : public KsInspectable {
    virtual HRESULT STDMETHODCALLTYPE put_Completed(KsHandler* handler) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Completed(KsHandler** handler) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetResults(int* result) = 0;
};

// IUserConsentVerifierStatics, windows.security.credentials.ui.idl:
// IInspectable, then CheckAvailabilityAsync, RequestVerificationAsync.
struct KsVerifierStatics : public KsInspectable {
    virtual HRESULT STDMETHODCALLTYPE CheckAvailabilityAsync(KsOperation** operation) = 0;
    virtual HRESULT STDMETHODCALLTYPE RequestVerificationAsync(HStr message, KsOperation** operation) = 0;
};

// IUserConsentVerifierInterop, userconsentverifierinterop.h: IInspectable, then
// RequestVerificationForWindowAsync(appWindow, message, riid, asyncOperation).
struct KsVerifierInterop : public KsInspectable {
    virtual HRESULT STDMETHODCALLTYPE RequestVerificationForWindowAsync(HWND window, HStr message, REFIID iid, void** operation) = 0;
};

} // namespace WinRtAbi

namespace {

using namespace WinRtAbi;

// RoGetActivationFactory (roapi.h), WindowsCreateString and WindowsDeleteString
// (winstring.h), all three exported by combase.dll.
struct WinRt {
    HRESULT(WINAPI* getActivationFactory)(HStr classId, REFIID iid, void** factory) = nullptr;
    HRESULT(WINAPI* createString)(const wchar_t* text, UINT32 length, HStr* string) = nullptr;
    HRESULT(WINAPI* deleteString)(HStr string) = nullptr;

    bool usable() const { return getActivationFactory && createString && deleteString; }
};

template <typename Function>
Function entryPoint(HMODULE module, const char* name)
{
    // Through void(*)(): the conversion between two function pointer types that
    // the compiler accepts without a warning.
    return reinterpret_cast<Function>(reinterpret_cast<void (*)()>(GetProcAddress(module, name)));
}

const WinRt& winRt()
{
    static const WinRt api = [] {
        WinRt found;
        if (HMODULE module = LoadLibraryExW(L"combase.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
            found.getActivationFactory = entryPoint<decltype(found.getActivationFactory)>(module, "RoGetActivationFactory");
            found.createString = entryPoint<decltype(found.createString)>(module, "WindowsCreateString");
            found.deleteString = entryPoint<decltype(found.deleteString)>(module, "WindowsDeleteString");
        }
        return found;
    }();
    return api;
}

// The completion delegate handed to an operation. Agile: the system may call it
// on any thread, and it does nothing there but pass two numbers on.
class Handler final : public KsHandler {
public:
    // `answer(completed, value)`: `completed` false when the operation ended in
    // an error or was cancelled; `value` is the enum the operation returned.
    Handler(const GUID& iid, std::function<void(bool completed, int value)> answer)
        : m_iid(iid)
        , m_answer(std::move(answer))
    {
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** object) override
    {
        if (!object) return E_POINTER;
        if (IsEqualGUID(iid, kIidUnknown) || IsEqualGUID(iid, m_iid) || IsEqualGUID(iid, kIidAgileObject)) {
            *object = static_cast<KsHandler*>(this);
            AddRef();
            return S_OK;
        }
        *object = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override { return ULONG(InterlockedIncrement(&m_references)); }

    ULONG STDMETHODCALLTYPE Release() override
    {
        const LONG left = InterlockedDecrement(&m_references);
        if (left == 0) delete this;
        return ULONG(left);
    }

    HRESULT STDMETHODCALLTYPE Invoke(KsOperation* info, int status) override
    {
        int value = -1;
        const bool completed = status == kAsyncCompleted && info && SUCCEEDED(info->GetResults(&value));
        if (m_answer) m_answer(completed, value);
        return S_OK;
    }

private:
    // Deleted only through Release().
    ~Handler() = default;

    const GUID m_iid;
    const std::function<void(bool, int)> m_answer;
    LONG m_references = 1;
};

template <typename Interface>
Interface* verifierFactory(const GUID& iid)
{
    const WinRt& rt = winRt();
    if (!rt.usable()) return nullptr;
    static const wchar_t className[] = L"Windows.Security.Credentials.UI.UserConsentVerifier";
    HStr name = nullptr;
    if (FAILED(rt.createString(className, UINT32(wcslen(className)), &name))) return nullptr;
    void* factory = nullptr;
    const HRESULT hr = rt.getActivationFactory(name, iid, &factory);
    rt.deleteString(name);
    return SUCCEEDED(hr) ? static_cast<Interface*>(factory) : nullptr;
}

// Attaches the handler; the operation keeps itself alive until it has called it.
bool attach(KsOperation* operation, const GUID& handlerIid, std::function<void(bool, int)> answer)
{
    Handler* handler = new Handler(handlerIid, std::move(answer));
    const HRESULT hr = operation->put_Completed(handler);
    handler->Release();
    return SUCCEEDED(hr);
}

// Is Windows Hello set up for this user? False when the question could not be
// asked. `answer` may run on any thread.
bool askHelloAvailability(std::function<void(bool available)> answer)
{
    KsVerifierStatics* statics = verifierFactory<KsVerifierStatics>(kIidVerifierStatics);
    if (!statics) return false;
    KsOperation* operation = nullptr;
    const HRESULT hr = statics->CheckAvailabilityAsync(&operation);
    statics->Release();
    if (FAILED(hr) || !operation) return false;
    const bool attached = attach(operation, kIidAvailabilityHandler, [answer = std::move(answer)](bool completed, int value) {
        answer(completed && value == kAvailabilityAvailable);
    });
    operation->Release();
    return attached;
}

// Shows the Windows Hello prompt over `window`. Returns null when the prompt
// could not be started; otherwise the running operation, for Cancel().
// `answer` may run on any thread.
std::shared_ptr<KsOperation> requestHello(HWND window, const QString& reason, std::function<void(bool completed, int value)> answer)
{
    const WinRt& rt = winRt();
    if (!rt.usable() || !window) return {};
    KsVerifierInterop* interop = verifierFactory<KsVerifierInterop>(kIidVerifierInterop);
    if (!interop) return {};
    const std::wstring text = reason.toStdWString();
    HStr message = nullptr;
    HRESULT hr = rt.createString(text.c_str(), UINT32(text.size()), &message);
    void* raw = nullptr;
    if (SUCCEEDED(hr)) hr = interop->RequestVerificationForWindowAsync(window, message, kIidVerificationOperation, &raw);
    rt.deleteString(message);
    interop->Release();
    if (FAILED(hr) || !raw) return {};
    std::shared_ptr<KsOperation> operation(static_cast<KsOperation*>(raw), [](KsOperation* held) { held->Release(); });
    if (!attach(operation.get(), kIidVerificationHandler, std::move(answer))) return {};
    return operation;
}

void cancel(KsOperation* operation)
{
    void* raw = nullptr;
    if (FAILED(operation->QueryInterface(kIidAsyncInfo, &raw)) || !raw) return;
    KsAsyncInfo* info = static_cast<KsAsyncInfo*>(raw);
    info->Cancel();
    info->Release();
}

// ------------------------------------------------------ Credential Manager

void wipe(std::vector<wchar_t>& text)
{
    if (!text.empty()) SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
}

void wipe(std::wstring& text)
{
    if (!text.empty()) SecureZeroMemory(&text[0], text.size() * sizeof(wchar_t));
}

// Credential Manager finds an entry by its name without regard to the case of
// letters (CREDENTIALW, TargetName: "This member is case-insensitive"), while a
// key keeps the case of the user name: a gateway may tell "Ivan" from "ivan".
// So an entry counts as found only when the name it was stored under is the
// requested one letter for letter; otherwise the password saved for one name
// would be handed out under the other.
bool sameName(const wchar_t* stored, const std::wstring& wanted)
{
    return stored && wanted == stored;
}

Result readCredential(const std::wstring& target, QString* password, QString* detail)
{
    PCREDENTIALW credential = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &credential)) {
        const DWORD error = GetLastError();
        if (error == ERROR_NOT_FOUND) return Result::NotFound;
        *detail = code("credential read", error);
        return Result::Failed;
    }
    Result result = Result::Ok;
    const DWORD bytes = credential->CredentialBlobSize;
    if (!sameName(credential->TargetName, target)) {
        result = Result::NotFound;
    } else if (bytes == 0 || bytes % sizeof(wchar_t) != 0 || !credential->CredentialBlob) {
        *detail = QStringLiteral("credential empty");
        result = Result::Failed;
    } else {
        *password = QString::fromWCharArray(reinterpret_cast<const wchar_t*>(credential->CredentialBlob),
            qsizetype(bytes / sizeof(wchar_t)));
    }
    if (credential->CredentialBlob && bytes) SecureZeroMemory(credential->CredentialBlob, bytes);
    CredFree(credential);
    return result;
}

enum class Stored {
    None,
    Exact,    // under this very name
    OtherCase // under a name that differs in the case of letters: another key
};

Stored lookUp(const std::wstring& target)
{
    // Credential Manager has no way to ask for an entry without its secret;
    // the copy it returns is cleared at once and never leaves this function.
    PCREDENTIALW credential = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &credential)) return Stored::None;
    const Stored found = sameName(credential->TargetName, target) ? Stored::Exact : Stored::OtherCase;
    if (credential->CredentialBlob && credential->CredentialBlobSize)
        SecureZeroMemory(credential->CredentialBlob, credential->CredentialBlobSize);
    CredFree(credential);
    return found;
}

bool credentialExists(const std::wstring& target)
{
    return lookUp(target) == Stored::Exact;
}

// ------------------------------------------- the password of the account

// The user of a token, as a copy of its TOKEN_USER; empty on failure.
std::vector<BYTE> tokenUser(HANDLE token)
{
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size == 0) return {};
    std::vector<BYTE> buffer(size);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) return {};
    return buffer;
}

std::vector<BYTE> processUser()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    std::vector<BYTE> user = tokenUser(token);
    CloseHandle(token);
    return user;
}

bool sameUser(const std::vector<BYTE>& first, const std::vector<BYTE>& second)
{
    if (first.empty() || second.empty()) return false;
    PSID a = reinterpret_cast<const TOKEN_USER*>(first.data())->User.Sid;
    PSID b = reinterpret_cast<const TOKEN_USER*>(second.data())->User.Sid;
    return a && b && IsValidSid(a) && IsValidSid(b) && EqualSid(a, b);
}

// "DOMAIN\user" of this process, to fill the prompt in; empty on failure.
std::wstring processAccountName(const std::vector<BYTE>& user)
{
    if (user.empty()) return {};
    wchar_t name[512] = {};
    wchar_t domain[512] = {};
    DWORD nameLength = 512, domainLength = 512;
    SID_NAME_USE use = SidTypeUnknown;
    if (!LookupAccountSidW(nullptr, reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid, name, &nameLength, domain,
            &domainLength, &use))
        return {};
    return domain[0] ? std::wstring(domain) + L"\\" + name : std::wstring(name);
}

enum class Confirmation {
    Confirmed,
    Refused,   // cancelled, or the password was wrong every time
    Impossible // this account cannot be checked by a password (it has none), or the prompt does not work
};

// Does this name and password open a logon as the user of this process?
// 0 when it does, otherwise the Windows error.
DWORD checkPassword(const wchar_t* typedUser, const wchar_t* typedDomain, const wchar_t* password, const std::vector<BYTE>& self)
{
    // "DOMAIN\user" and "user@domain" are split the way Windows splits them.
    wchar_t user[CREDUI_MAX_USERNAME_LENGTH + 1] = {};
    wchar_t domain[CREDUI_MAX_DOMAIN_TARGET_LENGTH + 1] = {};
    std::wstring logonUser = typedUser;
    std::wstring logonDomain = typedDomain;
    if (CredUIParseUserNameW(typedUser, user, CREDUI_MAX_USERNAME_LENGTH + 1, domain, CREDUI_MAX_DOMAIN_TARGET_LENGTH + 1) == NO_ERROR
        && user[0]) {
        logonUser = user;
        if (domain[0]) logonDomain = domain;
    }
    // No domain: a name with '@' is a full one and LogonUserW wants null for
    // it; a plain name belongs to this computer.
    const wchar_t* domainArgument = !logonDomain.empty() ? logonDomain.c_str()
        : (logonUser.find(L'@') != std::wstring::npos ? nullptr : L".");

    HANDLE token = nullptr;
    DWORD error = 0;
    // The person sits at the computer, so the interactive logon right is the
    // one they certainly have. Where a policy refuses a second interactive
    // logon, the network one checks the same password.
    if (!LogonUserW(logonUser.c_str(), domainArgument, password, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &token)) {
        error = GetLastError();
        if (error == ERROR_LOGON_TYPE_NOT_GRANTED) {
            error = LogonUserW(logonUser.c_str(), domainArgument, password, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &token)
                ? 0 : GetLastError();
        }
    }
    if (error != 0 || !token) return error != 0 ? error : ERROR_LOGON_FAILURE;
    // A correct password of some other account confirms nothing.
    const bool same = sameUser(tokenUser(token), self);
    CloseHandle(token);
    return same ? 0 : ERROR_LOGON_FAILURE;
}

// The system's own credential prompt for the current user, and a real check of
// what was typed. Blocks until the person answers: call it off the thread of
// the interface.
Confirmation confirmWithPassword(HWND owner, const std::wstring& message, QString* detail)
{
    const std::vector<BYTE> self = processUser();
    if (self.empty()) {
        *detail = code("token", GetLastError());
        return Confirmation::Impossible;
    }

    // The prompt opens with the current account already filled in.
    const std::wstring account = processAccountName(self);
    std::vector<BYTE> filled;
    if (!account.empty()) {
        std::vector<wchar_t> name(account.begin(), account.end());
        name.push_back(L'\0');
        wchar_t noPassword[1] = { L'\0' };
        DWORD size = 0;
        CredPackAuthenticationBufferW(0, name.data(), noPassword, nullptr, &size);
        if (size > 0) {
            filled.resize(size);
            if (!CredPackAuthenticationBufferW(0, name.data(), noPassword, filled.data(), &size)) filled.clear();
        }
    }

    CREDUI_INFOW info = {};
    info.cbSize = sizeof(info);
    info.hwndParent = owner;
    info.pszMessageText = message.c_str();
    info.pszCaptionText = kCaption;

    DWORD shownError = 0;
    for (int attempt = 0; attempt < kPasswordAttempts; ++attempt) {
        ULONG package = 0;
        void* typed = nullptr;
        ULONG typedSize = 0;
        const DWORD prompt = CredUIPromptForWindowsCredentialsW(&info, shownError, &package,
            filled.empty() ? nullptr : filled.data(), ULONG(filled.size()), &typed, &typedSize, nullptr,
            CREDUIWIN_ENUMERATE_CURRENT_USER);
        if (prompt == ERROR_CANCELLED) {
            *detail = QStringLiteral("password cancelled");
            return Confirmation::Refused;
        }
        if (prompt != ERROR_SUCCESS || !typed) {
            *detail = code("credui", prompt);
            return Confirmation::Impossible;
        }

        std::vector<wchar_t> user(CREDUI_MAX_USERNAME_LENGTH + 1);
        std::vector<wchar_t> domain(CREDUI_MAX_DOMAIN_TARGET_LENGTH + 1);
        std::vector<wchar_t> password(CREDUI_MAX_PASSWORD_LENGTH + 1);
        DWORD userLength = DWORD(user.size()), domainLength = DWORD(domain.size()), passwordLength = DWORD(password.size());
        const BOOL unpacked = CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, typed, typedSize, user.data(),
            &userLength, domain.data(), &domainLength, password.data(), &passwordLength);
        const DWORD unpackError = unpacked ? 0 : GetLastError();
        SecureZeroMemory(typed, typedSize);
        CoTaskMemFree(typed);

        DWORD error = unpackError;
        bool blank = false;
        if (unpacked) {
            user.back() = domain.back() = password.back() = L'\0';
            blank = password[0] == L'\0';
            error = checkPassword(user.data(), domain.data(), password.data(), self);
        }
        wipe(password);
        if (error == 0) return Confirmation::Confirmed;
        // An account without a password cannot open a second logon, so nothing
        // was checked and nothing may be handed out.
        if (blank && error == ERROR_ACCOUNT_RESTRICTION) {
            *detail = QStringLiteral("account without password");
            return Confirmation::Impossible;
        }
        shownError = error; // the next prompt explains what was wrong
        *detail = code("logon", error);
    }
    return Confirmation::Refused;
}

// ------------------------------------------------------------- the backend

DWORD WINAPI runTask(LPVOID parameter)
{
    const std::unique_ptr<std::function<void()>> task(static_cast<std::function<void()>*>(parameter));
    (*task)();
    return 0;
}

bool startThread(std::function<void()> task)
{
    auto* held = new std::function<void()>(std::move(task));
    const HANDLE thread = CreateThread(nullptr, 0, runTask, held, 0, nullptr);
    if (!thread) {
        delete held;
        return false;
    }
    CloseHandle(thread);
    return true;
}

HWND ownerWindow(QWidget* parent)
{
    if (parent && parent->window()) return reinterpret_cast<HWND>(parent->window()->winId());
    return GetActiveWindow();
}

class CredentialBackend final : public Backend {
public:
    CredentialBackend(const QString& service, bool interactive)
        : m_service(service)
        , m_interactive(interactive)
        , m_state(std::make_shared<State>())
    {
    }

    bool available() const override
    {
        // Whether the account can be confirmed by a password is known only
        // once it has been tried: the first read that finds it impossible
        // (and no Windows Hello) switches the store off for this run.
        return !m_state->impossible.load();
    }

    QString confirmationName(bool russian) const override
    {
        probeHello();
        switch (m_state->hello.load()) {
        case HelloAvailable:
            return QStringLiteral("Windows Hello");
        case HelloMissing:
            return russian ? QString::fromUtf8("пароль учётной записи Windows") : QStringLiteral("the password of your Windows account");
        default:
            return russian ? QString::fromUtf8("Windows Hello или пароль учётной записи Windows")
                           : QStringLiteral("Windows Hello or the password of your Windows account");
        }
    }

    bool save(const QString& key, const QString& password, QString* detail) override
    {
        std::wstring target = targetName(key);
        std::wstring user = key.section(QLatin1Char('\n'), 1).toStdWString();
        // The password as UTF-16, without a terminator.
        std::wstring secret = password.toStdWString();
        const size_t bytes = secret.size() * sizeof(wchar_t);
        if (bytes == 0 || bytes > CRED_MAX_CREDENTIAL_BLOB_SIZE || target.size() > CRED_MAX_GENERIC_TARGET_NAME_LENGTH) {
            wipe(secret);
            if (detail) *detail = QStringLiteral("credential too long");
            return false;
        }
        // The one entry Credential Manager can hold for this name is taken by
        // a name in another case, and writing over an entry does not rename
        // it: left there, it would keep the old name and carry the new
        // password. It goes first; if it cannot, nothing is written.
        if (lookUp(target) == Stored::OtherCase && !CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0)) {
            const DWORD error = GetLastError();
            wipe(secret);
            if (detail) *detail = code("credential delete", error);
            return false;
        }
        wchar_t comment[] = L"VPN password, OpenConnect VPN + Kill Switch";
        CREDENTIALW credential = {};
        credential.Type = CRED_TYPE_GENERIC;
        credential.TargetName = &target[0];
        credential.Comment = comment;
        credential.CredentialBlobSize = DWORD(bytes);
        credential.CredentialBlob = reinterpret_cast<LPBYTE>(&secret[0]);
        credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
        // Shown as the user name of the entry; left out when Windows would refuse its length.
        if (!user.empty() && user.size() <= CRED_MAX_USERNAME_LENGTH) credential.UserName = &user[0];
        const BOOL written = CredWriteW(&credential, 0);
        const DWORD error = written ? 0 : GetLastError();
        wipe(secret);
        if (!written) {
            if (detail) *detail = code("credential write", error);
            return false;
        }
        return true;
    }

    bool has(const QString& key) const override { return credentialExists(targetName(key)); }

    void remove(const QString& key) override
    {
        // Only the entry of this very key: one stored under a name in another
        // case belongs to another user name and stays.
        const std::wstring target = targetName(key);
        if (lookUp(target) == Stored::Exact) CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0);
    }

    void cancelReads() override { m_pending.cancelAll(); }

    void read(const QString& key, QWidget* parent, const QString& reason,
        std::function<void(Result, QString password, QString detail)> done) override
    {
        const auto completion = Completion::create(std::move(done));
        const std::wstring target = targetName(key);
        // Nobody is asked to confirm for an entry that is not there.
        if (!credentialExists(target)) {
            completion->finish(Result::NotFound);
            return;
        }
        if (!m_interactive) {
            completion->finish(Result::Denied, {}, QStringLiteral("not interactive"));
            return;
        }

        const HWND owner = ownerWindow(parent);
        // Windows shows the text as it is, so the reason is made a sentence.
        const QString sentence = promptSentence(reason);
        const std::wstring message = sentence.toStdWString();
        const auto state = m_state;
        // Windows Hello answers once; the time limit or a Cancel in the
        // interface may answer instead of it.
        const auto answered = std::make_shared<std::atomic<bool>>(false);
        m_pending.add(completion);

        const std::shared_ptr<KsOperation> operation = requestHello(owner, sentence,
            [state, answered, completion, owner, message, target](bool completed, int value) {
                if (answered->exchange(true)) return;
                if (completed && value == kVerified) {
                    state->hello.store(HelloAvailable);
                    handOut(target, completion);
                    return;
                }
                const bool notSetUp = completed
                    && (value == kDeviceNotPresent || value == kNotConfiguredForUser || value == kDisabledByPolicy);
                if (notSetUp || !completed) {
                    // No Windows Hello on this computer for this user (or it
                    // broke): the password of the account confirms instead.
                    if (notSetUp) state->hello.store(HelloMissing);
                    passwordPath(state, owner, message, target, completion);
                    return;
                }
                // Cancelled, too many attempts, device busy.
                completion->finish(Result::Denied, {}, code("hello", static_cast<unsigned long>(value)));
            });

        if (!operation) {
            passwordPath(state, owner, message, target, completion);
            return;
        }
        // For cancelReads(). `answered` first: a cancelled operation reports
        // "not completed", which must not be taken for a broken Windows Hello
        // and answered with the password prompt.
        completion->setDismiss([held = std::weak_ptr<KsOperation>(operation), answered] {
            answered->store(true);
            if (const auto running = held.lock()) cancel(running.get());
        });
        // A prompt left alone must not hold the connection for ever, and an
        // answer that never comes must not either.
        QCoreApplication* app = QCoreApplication::instance();
        if (!app) return;
        QTimer::singleShot(kPromptLimitMs, app, [operation, answered, completion] {
            if (answered->exchange(true)) return;
            cancel(operation.get());
            completion->finish(Result::Denied, {}, QStringLiteral("timeout"));
        });
    }

private:
    enum Hello { HelloUnknown, HelloAvailable, HelloMissing };

    struct State {
        std::atomic<int> hello { HelloUnknown };
        std::atomic<bool> probing { false };
        std::atomic<int> probes { 0 };
        std::atomic<bool> impossible { false };
        // An account-password prompt of this store is on screen (or about to be).
        std::atomic<bool> prompting { false };
    };

    std::wstring targetName(const QString& key) const
    {
        return (m_service + QLatin1Char('/') + entryName(key)).toStdWString();
    }

    // The only place where the secret is read for handing out; reached only
    // from a successful confirmation.
    static void handOut(const std::wstring& target, const std::shared_ptr<Completion>& completion)
    {
        // Confirmed, but the interface has cancelled or the time ran out
        // meanwhile: the secret is not opened.
        if (completion->finished()) return;
        QString password, detail;
        const Result result = readCredential(target, &password, &detail);
        completion->finish(result, std::move(password), std::move(detail));
    }

    static void passwordPath(const std::shared_ptr<State>& state, HWND owner, const std::wstring& message,
        const std::wstring& target, const std::shared_ptr<Completion>& completion)
    {
        // One prompt at a time. Windows gives it no time limit and a program
        // cannot close it, so one left unanswered stays on screen; a second
        // read (the next automatic reconnection) must not put another on top
        // of it. That read is refused, and the interface asks for the VPN
        // password in its own window, which it closes itself.
        if (state->prompting.exchange(true)) {
            completion->finish(Result::Denied, {}, QStringLiteral("password prompt open"));
            return;
        }
        // The prompt waits for the person, and the check of a domain password
        // may wait for the network: neither on the thread of the interface.
        const bool started = startThread([state, owner, message, target, completion] {
            QString detail;
            Confirmation confirmation = Confirmation::Refused;
            {
                // Whichever way this block is left, the prompt is not on
                // screen any more and the next read may ask again. Before the
                // answer goes out, so that whoever gets it can read at once.
                struct Release {
                    std::shared_ptr<State> state;
                    ~Release() { state->prompting.store(false); }
                } release { state };
                // Cancelled before the prompt came up: nobody is asked.
                if (completion->finished()) return;
                const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
                confirmation = confirmWithPassword(owner, message, &detail);
                if (SUCCEEDED(com)) CoUninitialize();
            }
            switch (confirmation) {
            case Confirmation::Confirmed:
                handOut(target, completion);
                break;
            case Confirmation::Refused:
                completion->finish(Result::Denied, {}, detail);
                break;
            case Confirmation::Impossible:
                // Neither Windows Hello nor a password: the store is of no use
                // on this computer; available() says so from now on.
                state->impossible.store(true);
                completion->finish(Result::Unavailable, {}, detail);
                break;
            }
        });
        if (!started) {
            state->prompting.store(false);
            completion->finish(Result::Failed, {}, code("thread", GetLastError()));
        }
    }

    // Asks, in the background, whether Windows Hello is set up; the answer
    // only chooses the words of confirmationName().
    void probeHello() const
    {
        if (!m_interactive || m_state->hello.load() != HelloUnknown) return;
        if (m_state->probes.load() >= 3 || m_state->probing.exchange(true)) return;
        m_state->probes.fetch_add(1);
        const auto state = m_state;
        const bool asked = askHelloAvailability([state](bool available) {
            state->hello.store(available ? HelloAvailable : HelloMissing);
            state->probing.store(false);
        });
        if (!asked) m_state->probing.store(false);
    }

    const QString m_service;
    const bool m_interactive;
    const std::shared_ptr<State> m_state;
    PendingReads m_pending;
};

} // namespace

std::shared_ptr<Backend> platformBackend()
{
    return std::make_shared<CredentialBackend>(QString::fromWCharArray(kService), true);
}

std::shared_ptr<Backend> platformBackendForTests(const QString& service, bool interactive)
{
    if (service.trimmed().isEmpty() || service == QString::fromWCharArray(kService)) return {};
    return std::make_shared<CredentialBackend>(service, interactive);
}

} // namespace SecretStore
