// SPDX-License-Identifier: GPL-2.0-or-later
// The password store of macOS: an item of the user's login keychain, handed
// out only after LocalAuthentication has confirmed the person.
//
// Why the login keychain and a check made by this process, and not an item
// that the system itself ties to Touch ID: the application is signed ad hoc
// (no developer certificate, no team, no keychain access group). Tried on
// macOS 27.3 with an ad-hoc signed program:
//   SecItemAdd with kSecUseDataProtectionKeychain, with or without an
//   access-control object (kSecAccessControlUserPresence)   -> -34018
//   SecItemAdd with an access-control object, file keychain -> -34018
//   SecItemAdd / CopyMatching / Delete on the login keychain ->      0
// -34018 is errSecMissingEntitlement: the data-protection keychain, the only
// one that knows access control, is closed to such a program. So:
//   - the confirmation is asked by this application before it reads the item,
//     and nothing is read when it did not succeed;
//   - against other programs of the same user the item is guarded by the
//     keychain's own list of trusted applications. A program signed ad hoc is
//     known to it by the hash of its code, so after every update the keychain
//     does not recognise the application and asks the person for the keychain
//     password once ("Always Allow" puts the new build on the list). Seen in
//     the same trial, with interaction switched off, for a second build:
//     read -25293, delete -25244, while a silent SecItemUpdate went through and
//     left the item unreadable for both builds. Hence save() deletes and adds,
//     and never updates.
// Also seen: kSecUseAuthenticationUIFail and an LAContext with
// interactionNotAllowed are NOT honoured for a login keychain item (the system
// prompt appeared); only SecKeychainSetUserInteractionAllowed(false) is.
#define __STDC_WANT_LIB_EXT1__ 1 // memset_s
#include <string.h>

#include "SecretStore.h"
#include "SecretStoreCompletion.h"

#include <QElapsedTimer>
#include <QMutex>
#include <QMutexLocker>

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#if !__has_feature(objc_arc)
#error "SecretStoreMac.mm needs automatic reference counting: compile it with -fobjc-arc"
#endif

namespace SecretStore {
namespace {

// "Where" of the items in Keychain Access.
NSString* const kService = @"net.openconnect-vpn.gui.killswitch.vpn-password";
// The beginning of their "Name".
NSString* const kLabelPrefix = @"OpenConnect VPN + Kill Switch";

// How long an unanswered system prompt may stay before the read gives up.
const int64_t kPromptLimitSeconds = 100; // under the 120 s the service waits for an answer
// available() and confirmationName() are asked on every repaint of a form; the
// answer of the system is kept for this long.
const qint64 kStateLifetimeMs = 5000;

// Only a fixed word and a number ever go into `detail`.
QString code(const char* what, long value)
{
    return QLatin1String(what) + QLatin1Char(' ') + QString::number(value);
}

void wipe(QByteArray& bytes)
{
    if (!bytes.isEmpty()) memset_s(bytes.data(), size_t(bytes.size()), 0, size_t(bytes.size()));
    bytes.clear();
}

NSMutableDictionary* itemQuery(NSString* service, const QString& key)
{
    return [@{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : service,
        (__bridge id)kSecAttrAccount : key.toNSString(),
        // The file-based login keychain, said aloud.
        (__bridge id)kSecUseDataProtectionKeychain : @NO,
    } mutableCopy];
}

Result confirmationResult(NSInteger laCode)
{
    switch (laCode) {
    case LAErrorPasscodeNotSet: // the account has no password: nothing can confirm a person
        return Result::Unavailable;
    default: // cancelled, failed, locked out, not interactive, invalidated
        return Result::Denied;
    }
}

Result storeResult(OSStatus status)
{
    switch (status) {
    case errSecSuccess:
        return Result::Ok;
    case errSecItemNotFound:
        return Result::NotFound;
    case errSecUserCanceled: // the person pressed Deny in the keychain's own prompt
    case errSecAuthFailed:
    case errSecInteractionNotAllowed:
        return Result::Denied;
    default:
        return Result::Failed;
    }
}

// Reads the item. Called only after a successful confirmation, off the thread
// of the interface: right after an update the keychain may ask for its password.
void readItem(NSString* service, const QString& key, Result* result, QString* password, QString* detail)
{
    @autoreleasepool {
        NSMutableDictionary* query = itemQuery(service, key);
        query[(__bridge id)kSecReturnData] = @YES;
        query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
        CFTypeRef found = nullptr;
        const OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
        *result = storeResult(status);
        if (status != errSecSuccess) {
            *detail = code("keychain", status);
            if (found) CFRelease(found);
            return;
        }
        if (!found || CFGetTypeID(found) != CFDataGetTypeID() || CFDataGetLength((CFDataRef)found) <= 0) {
            *result = Result::Failed;
            *detail = QStringLiteral("keychain empty");
            if (found) CFRelease(found);
            return;
        }
        CFDataRef data = (CFDataRef)found;
        const size_t length = size_t(CFDataGetLength(data));
        *password = QString::fromUtf8(reinterpret_cast<const char*>(CFDataGetBytePtr(data)), qsizetype(length));
        // The copy the system made for us; cleared before it goes back to the heap.
        memset_s(const_cast<UInt8*>(CFDataGetBytePtr(data)), length, 0, length);
        CFRelease(found);
    }
}

class KeychainBackend final : public Backend {
public:
    KeychainBackend(NSString* service, NSString* labelPrefix, bool interactive)
        : m_service([service copy])
        , m_labelPrefix([labelPrefix copy])
        , m_interactive(interactive)
    {
    }

    bool available() const override
    {
        refresh();
        return m_canConfirm;
    }

    QString confirmationName(bool russian) const override
    {
        refresh();
        if (m_touchId)
            return russian ? QString::fromUtf8("Touch ID или пароль этого Mac") : QStringLiteral("Touch ID or the password of this Mac");
        return russian ? QString::fromUtf8("пароль этого Mac") : QStringLiteral("the password of this Mac");
    }

    bool save(const QString& key, const QString& password, QString* detail) override
    {
        @autoreleasepool {
            // Delete and add, never update: an update made by a build the
            // keychain does not trust leaves an item that nobody can read.
            OSStatus status = SecItemDelete((__bridge CFDictionaryRef)itemQuery(m_service, key));
            if (status != errSecSuccess && status != errSecItemNotFound) {
                if (detail) *detail = code("keychain delete", status);
                return false;
            }
            QByteArray utf8 = password.toUtf8();
            NSMutableDictionary* item = itemQuery(m_service, key);
            item[(__bridge id)kSecValueData] = [NSData dataWithBytesNoCopy:utf8.data() length:NSUInteger(utf8.size()) freeWhenDone:NO];
            item[(__bridge id)kSecAttrLabel] = [NSString stringWithFormat:@"%@: %@", m_labelPrefix, entryName(key).toNSString()];
            item[(__bridge id)kSecAttrDescription] = @"VPN password";
            status = SecItemAdd((__bridge CFDictionaryRef)item, nullptr);
            item = nil;
            wipe(utf8);
            if (status != errSecSuccess) {
                if (detail) *detail = code("keychain add", status);
                return false;
            }
            return true;
        }
    }

    bool has(const QString& key) const override
    {
        @autoreleasepool {
            // Attributes only: the keychain gives them without a prompt and
            // without opening the secret.
            NSMutableDictionary* query = itemQuery(m_service, key);
            query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
            return SecItemCopyMatching((__bridge CFDictionaryRef)query, nullptr) == errSecSuccess;
        }
    }

    void remove(const QString& key) override
    {
        @autoreleasepool {
            SecItemDelete((__bridge CFDictionaryRef)itemQuery(m_service, key));
        }
    }

    void read(const QString& key, QWidget*, const QString& reason,
        std::function<void(Result, QString password, QString detail)> done) override
    {
        const auto completion = Completion::create(std::move(done));
        @autoreleasepool {
            // Nobody is asked to confirm for an entry that is not there.
            if (!has(key)) {
                completion->finish(Result::NotFound);
                return;
            }
            LAContext* context = [[LAContext alloc] init];
            context.interactionNotAllowed = !m_interactive;
            // Zero is also the default: a confirmation is never reused, each
            // read asks again.
            context.touchIDAuthenticationAllowableReuseDuration = 0;
            // The system shows: "<application> is trying to <reason>." An empty
            // reason makes LocalAuthentication throw.
            NSString* text = reasonOrDefault(reason).toNSString();
            NSString* service = m_service;
            const QString item = key;
            // For cancelReads(): invalidating the context takes the prompt off
            // the screen. Let go as soon as the read is answered.
            completion->setDismiss([context] { [context invalidate]; });
            m_pending.add(completion);

            [context evaluatePolicy:LAPolicyDeviceOwnerAuthentication
                    localizedReason:text
                              reply:^(BOOL confirmed, NSError* error) {
                                  if (!confirmed) {
                                      completion->finish(confirmationResult(error.code), {}, code("la", long(error.code)));
                                      return;
                                  }
                                  // Confirmed, but the interface has cancelled or the
                                  // time ran out meanwhile: the secret is not opened.
                                  if (completion->finished()) return;
                                  // The only place where the secret is read, and only on this branch.
                                  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                      Result result = Result::Failed;
                                      QString password, detail;
                                      readItem(service, item, &result, &password, &detail);
                                      completion->finish(result, std::move(password), std::move(detail));
                                  });
                              }];

            // A prompt left alone must not hold the connection for ever, and a
            // reply that never comes must not either. Invalidating the context
            // takes the prompt off the screen.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, kPromptLimitSeconds * int64_t(NSEC_PER_SEC)),
                dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                    if (completion->finished()) return;
                    [context invalidate];
                    completion->finish(Result::Denied, {}, QStringLiteral("timeout"));
                });
        }
    }

    void cancelReads() override { m_pending.cancelAll(); }

private:
    // Asks the system whether it can confirm a person now, and how.
    void refresh() const
    {
        QMutexLocker lock(&m_lock);
        if (m_age.isValid() && m_age.elapsed() < kStateLifetimeMs) return;
        @autoreleasepool {
            // Touch ID, an Apple Watch, or the password of the account as the
            // system's own way out. False when the account has no password.
            LAContext* any = [[LAContext alloc] init];
            m_canConfirm = [any canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:nil];
            LAContext* biometry = [[LAContext alloc] init];
            m_touchId = m_canConfirm
                && [biometry canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:nil]
                && biometry.biometryType == LABiometryTypeTouchID;
        }
        m_age.start();
    }

    NSString* const m_service;
    NSString* const m_labelPrefix;
    const bool m_interactive;
    PendingReads m_pending;
    mutable QMutex m_lock;
    mutable QElapsedTimer m_age;
    mutable bool m_canConfirm = false;
    mutable bool m_touchId = false;
};

} // namespace

std::shared_ptr<Backend> platformBackend()
{
    return std::make_shared<KeychainBackend>(kService, kLabelPrefix, true);
}

std::shared_ptr<Backend> platformBackendForTests(const QString& service, bool interactive)
{
    if (service.trimmed().isEmpty() || service == QString::fromNSString(kService)) return {};
    if (!interactive) {
        // The only switch a login keychain item obeys (see the top of the
        // file). It is for the whole process, which is what a test wants.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        SecKeychainSetUserInteractionAllowed(false);
#pragma clang diagnostic pop
    }
    return std::make_shared<KeychainBackend>(service.toNSString(), service.toNSString(), interactive);
}

} // namespace SecretStore
