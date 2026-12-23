// SPDX-License-Identifier: GPL-2.0-or-later
// The store of the remembered VPN password: how a key is made, what the
// dispatch refuses before any backend is asked, how a read is answered exactly
// once, how a Cancel in the interface ends a read, and a round trip through
// the real system store under a throw-away name. Nothing here shows a system
// prompt and nothing touches the entries of the installed application.
#include "Lang.h"
#include "SecretStore.h"
#include "SecretStoreCompletion.h"

#include <QSet>
#include <QUrl>
#include <QtTest>

#include <atomic>
#include <cstdio>
#include <memory>
#include <thread>
#include <vector>

#ifdef Q_OS_MACOS
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#endif
#ifdef Q_OS_WIN
#include <windows.h>

#include <wincred.h>
#endif

using SecretStore::Result;

namespace {

// Records what the dispatch asks of a backend.
class FakeBackend final : public SecretStore::Backend {
public:
    bool usable = true;
    Result readResult = Result::Ok;
    QString stored;
    QStringList saved, asked, removed, read_;
    int cancels = 0;

    bool available() const override { return usable; }
    QString confirmationName(bool russian) const override { return russian ? QStringLiteral("проверка") : QStringLiteral("check"); }
    bool save(const QString& key, const QString& password, QString*) override
    {
        saved << key;
        stored = password;
        return true;
    }
    bool has(const QString& key) const override
    {
        const_cast<FakeBackend*>(this)->asked << key;
        return !stored.isEmpty();
    }
    void remove(const QString& key) override
    {
        removed << key;
        stored.clear();
    }
    void read(const QString& key, QWidget*, const QString&,
        std::function<void(Result, QString password, QString detail)> done) override
    {
        read_ << key;
        done(readResult, readResult == Result::Ok ? stored : QString(), {});
    }

    void cancelReads() override { ++cancels; }

    int calls() const { return saved.size() + asked.size() + removed.size() + read_.size(); }
};

// A backend written before cancelReads() existed, as the fake of the interface
// tests is: it must still be a complete backend.
class PlainBackend final : public SecretStore::Backend {
public:
    bool available() const override { return true; }
    QString confirmationName(bool) const override { return QStringLiteral("check"); }
    bool save(const QString&, const QString&, QString*) override { return false; }
    bool has(const QString&) const override { return false; }
    void remove(const QString&) override {}
    void read(const QString&, QWidget*, const QString&,
        std::function<void(Result, QString password, QString detail)> done) override
    {
        done(Result::NotFound, {}, {});
    }
};

struct Answer {
    int calls = 0;
    Result result = Result::Failed;
    QString password;
    QString detail;
    bool onApplicationThread = false;

    // An answer that arrives after a failed check has left the test function
    // finds nobody, instead of this object's old place on the stack.
    std::shared_ptr<bool> alive = std::make_shared<bool>(true);

    std::function<void(Result, QString, QString)> callback()
    {
        return [this, here = std::weak_ptr<bool>(alive)](Result r, QString p, QString d) {
            if (here.expired()) return;
            ++calls;
            result = r;
            password = std::move(p);
            detail = std::move(d);
            onApplicationThread = QThread::currentThread() == QCoreApplication::instance()->thread();
        };
    }
};

// A `detail` carries a fixed word and a number, never a secret.
bool hasNoSecret(const QString& detail, const QString& secret)
{
    return !detail.contains(secret) && detail.size() < 64;
}

#ifdef Q_OS_MACOS
// What the keychain holds under a service and an account, read by this very
// process, which created the item and is therefore not asked. -1 status when
// nothing came back.
struct KeychainItem {
    OSStatus status = -1;
    QByteArray data;
    QString label;
};

KeychainItem keychainItem(const QString& service, const QString& account)
{
    KeychainItem item;
    const CFStringRef cfService = service.toCFString();
    const CFStringRef cfAccount = account.toCFString();
    const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecReturnAttributes, kSecMatchLimit };
    const void* values[] = { kSecClassGenericPassword, cfService, cfAccount, kCFBooleanTrue, kCFBooleanTrue, kSecMatchLimitOne };
    const CFDictionaryRef query = CFDictionaryCreate(nullptr, keys, values, 6, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    CFTypeRef found = nullptr;
    item.status = SecItemCopyMatching(query, &found);
    if (item.status == errSecSuccess && found && CFGetTypeID(found) == CFDictionaryGetTypeID()) {
        const auto dictionary = static_cast<CFDictionaryRef>(found);
        if (const auto data = static_cast<CFDataRef>(CFDictionaryGetValue(dictionary, kSecValueData)))
            item.data = QByteArray(reinterpret_cast<const char*>(CFDataGetBytePtr(data)), qsizetype(CFDataGetLength(data)));
        if (const auto label = static_cast<CFStringRef>(CFDictionaryGetValue(dictionary, kSecAttrLabel)))
            item.label = QString::fromCFString(label);
    }
    if (found) CFRelease(found);
    CFRelease(query);
    CFRelease(cfService);
    CFRelease(cfAccount);
    return item;
}
#endif

#ifdef Q_OS_WIN
// The secret of a generic credential as text; null when there is no such entry.
QString credentialText(const QString& target)
{
    PCREDENTIALW credential = nullptr;
    if (!CredReadW(reinterpret_cast<const wchar_t*>(target.utf16()), CRED_TYPE_GENERIC, 0, &credential)) return QString();
    const QString text = QString::fromWCharArray(reinterpret_cast<const wchar_t*>(credential->CredentialBlob),
        qsizetype(credential->CredentialBlobSize / sizeof(wchar_t)));
    CredFree(credential);
    return text;
}

// The name a generic credential is stored under, which may differ from the
// name asked for in the case of letters; null when there is no such entry.
QString credentialName(const QString& target)
{
    PCREDENTIALW credential = nullptr;
    if (!CredReadW(reinterpret_cast<const wchar_t*>(target.utf16()), CRED_TYPE_GENERIC, 0, &credential)) return QString();
    const QString name = QString::fromWCharArray(credential->TargetName);
    CredFree(credential);
    return name;
}
#endif

} // namespace

class SecretStoreTest : public QObject {
    Q_OBJECT

private slots:
    void cleanup() { SecretStore::setBackendForTests(nullptr); }

    void keyNamesTheGatewayAndTheUser()
    {
        // The host in lower case, whatever the user typed.
        QCOMPARE(SecretStore::key("MSK.VPN.Example.ORG", 443, "ivan"), QStringLiteral("msk.vpn.example.org\nivan"));
        // The usual port is not part of the name; "no port" is the usual port.
        QCOMPARE(SecretStore::key("vpn.example.org", 443, "ivan"), SecretStore::key("vpn.example.org", 0, "ivan"));
        QCOMPARE(SecretStore::key("vpn.example.org", 443, "ivan"), SecretStore::key("vpn.example.org", -1, "ivan"));
        // Another port is another gateway.
        QCOMPARE(SecretStore::key("vpn.example.org", 8443, "ivan"), QStringLiteral("vpn.example.org:8443\nivan"));
        QVERIFY(SecretStore::key("vpn.example.org", 8443, "ivan") != SecretStore::key("vpn.example.org", 443, "ivan"));
        // Spaces around either part are a slip of typing.
        QCOMPARE(SecretStore::key("  vpn.example.org ", 443, "  ivan\t"), QStringLiteral("vpn.example.org\nivan"));
        // The user name keeps its case: the gateway may tell "Ivan" from "ivan".
        QVERIFY(SecretStore::key("vpn.example.org", 443, "Ivan") != SecretStore::key("vpn.example.org", 443, "ivan"));
        QCOMPARE(SecretStore::key("vpn.example.org", 443, "CORP\\Ivan"), QStringLiteral("vpn.example.org\nCORP\\Ivan"));
        // An IPv6 address arrives without brackets (QUrl::host()) and is
        // written in them: its last group must not read as a port.
        QCOMPARE(SecretStore::key("2001:DB8::1", 8443, "ivan"), QStringLiteral("[2001:db8::1]:8443\nivan"));
        QCOMPARE(SecretStore::key("2001:db8::1:8443", 443, "ivan"), QStringLiteral("[2001:db8::1:8443]\nivan"));
        QVERIFY(SecretStore::key("2001:db8::1", 8443, "ivan") != SecretStore::key("2001:db8::1:8443", 443, "ivan"));
        // The same address, however it is handed over.
        QCOMPARE(SecretStore::key("[2001:db8::1]", 8443, "ivan"), SecretStore::key("2001:db8::1", 8443, "ivan"));
        QCOMPARE(SecretStore::key("[::1]", 443, "ivan"), SecretStore::key("::1", 0, "ivan"));
        // The two spellings as the interface gets them from an address.
        const QUrl withPort(QStringLiteral("https://[2001:db8::1]:8443")), withoutPort(QStringLiteral("https://[2001:db8::1:8443]"));
        QVERIFY(withPort.isValid() && withoutPort.isValid());
        QVERIFY(SecretStore::key(withPort.host(), withPort.port(443), "ivan")
            != SecretStore::key(withoutPort.host(), withoutPort.port(443), "ivan"));
    }

    void differentPairsNeverShareAKey()
    {
        struct Pair { QString host; int port; QString user; };
        const std::vector<Pair> pairs = {
            { "a", 443, "b" }, { "a", 8443, "b" }, { "a", 443, "c" }, { "b", 443, "a" },
            { "ab", 443, "c" }, { "a", 443, "bc" }, { "a", 443, "B" }, { "a", 443, "b c" },
            { "a.b", 443, "c" }, { "a", 443, "b.c" }, { "a", 4430, "b" }, { "a", 44, "3b" },
            // IPv6: an address that ends in the other one's port.
            { "2001:db8::1", 8443, "b" }, { "2001:db8::1:8443", 443, "b" }, { "2001:db8::1", 443, "b" },
            { "::1", 1, "b" }, { "::1:1", 443, "b" }, { "::1", 443, "b" }, { "1", 1, "b" },
        };
        QSet<QString> keys, names;
        for (const Pair& pair : pairs) {
            const QString key = SecretStore::key(pair.host, pair.port, pair.user);
            QCOMPARE(key.count(QLatin1Char('\n')), 1);
            keys.insert(key);
            names.insert(SecretStore::entryName(key));
        }
        QCOMPARE(keys.size(), qsizetype(pairs.size()));
        QCOMPARE(names.size(), qsizetype(pairs.size()));
    }

    void aLineBreakInsideAPartIsRefused()
    {
        // The line break separates the two parts of a key. With one inside a
        // part, "a" + "b\nc" and "a\nb" + "c" would be one key, and a password
        // saved for the first pair would be offered to the second.
        QCOMPARE(SecretStore::key("a\nb", 443, "c"), SecretStore::key("a", 443, "b\nc"));

        const auto fake = std::make_shared<FakeBackend>();
        fake->stored = QStringLiteral("already there");
        SecretStore::setBackendForTests(fake);
        const QList<QPair<QString, QString>> broken = {
            { "a\nb", "c" }, { "a", "b\nc" }, { "a\rb", "c" }, { "a", QStringLiteral("b") + QChar(0) + QStringLiteral("c") },
            { "a\tb", "c" }, { "a", QStringLiteral("b") + QChar(0x7f) },
        };
        for (const auto& pair : broken) {
            QVERIFY(!SecretStore::save(pair.first, 443, pair.second, "secret"));
            QVERIFY(!SecretStore::has(pair.first, 443, pair.second));
            SecretStore::remove(pair.first, 443, pair.second);
            Answer answer;
            SecretStore::read(pair.first, 443, pair.second, nullptr, "reason", answer.callback());
            QCOMPARE(answer.calls, 1);
            QCOMPARE(answer.result, Result::NotFound);
            QVERIFY(answer.password.isEmpty());
        }
        QCOMPARE(fake->calls(), 0);
        QCOMPARE(fake->stored, QStringLiteral("already there"));
    }

    void entryNameIsOneUnambiguousLine()
    {
        QCOMPARE(SecretStore::entryName(SecretStore::key("MSK.vpn.example.org", 443, "ivan")), QStringLiteral("msk.vpn.example.org/ivan"));
        QCOMPARE(SecretStore::entryName(SecretStore::key("vpn.example.org", 8443, "CORP\\Ivan")),
            QStringLiteral("vpn.example.org:8443/CORP\\Ivan"));
        QCOMPARE(SecretStore::entryName(SecretStore::key("2001:db8::1", 8443, "ivan")), QStringLiteral("[2001:db8::1]:8443/ivan"));
        QCOMPARE(SecretStore::entryName(SecretStore::key("2001:db8::1:8443", 443, "ivan")), QStringLiteral("[2001:db8::1:8443]/ivan"));
        // The separator and the escape sign inside a part are escaped.
        QCOMPARE(SecretStore::entryName(QStringLiteral("a/b\nc%d")), QStringLiteral("a%2Fb/c%25d"));
        QVERIFY(SecretStore::entryName(QStringLiteral("a/b\nc")) != SecretStore::entryName(QStringLiteral("a\nb/c")));
        QVERIFY(SecretStore::entryName(QStringLiteral("a\nb%2Fc")) != SecretStore::entryName(QStringLiteral("a\nb/c")));
        // Nothing that breaks a line survives, whatever the key.
        const QString odd = SecretStore::entryName(QStringLiteral("a\nb\nc\r\td") + QChar(0x7f));
        QCOMPARE(odd, QStringLiteral("a/b%0Ac%0D%09d%7F"));
        QCOMPARE(SecretStore::entryName(QStringLiteral("no separator")), QStringLiteral("no separator"));
    }

    void anUnavailableBackendStoresAndReturnsNothing()
    {
        const auto fake = std::make_shared<FakeBackend>();
        fake->usable = false;
        fake->stored = QStringLiteral("left from before");
        SecretStore::setBackendForTests(fake);

        QVERIFY(!SecretStore::available());
        QCOMPARE(SecretStore::confirmationName(false), QStringLiteral("check"));
        QCOMPARE(SecretStore::confirmationName(true), QStringLiteral("проверка"));
        QVERIFY(!SecretStore::save("vpn.example.org", 443, "ivan", "secret"));
        QVERIFY(!SecretStore::has("vpn.example.org", 443, "ivan"));

        Answer answer;
        SecretStore::read("vpn.example.org", 443, "ivan", nullptr, "reason", answer.callback());
        QCOMPARE(answer.calls, 1);
        QCOMPARE(answer.result, Result::Unavailable);
        QVERIFY(answer.password.isEmpty());
        QCOMPARE(fake->calls(), 0);

        // An entry can still be taken away on a computer that can no longer
        // confirm a person.
        SecretStore::remove("vpn.example.org", 443, "ivan");
        QCOMPARE(fake->removed, QStringList { QStringLiteral("vpn.example.org\nivan") });
    }

    void anEmptyUserOrPasswordIsRefused()
    {
        const auto fake = std::make_shared<FakeBackend>();
        SecretStore::setBackendForTests(fake);
        QVERIFY(SecretStore::available());

        QVERIFY(!SecretStore::save("vpn.example.org", 443, "", "secret"));
        QVERIFY(!SecretStore::save("vpn.example.org", 443, "   ", "secret"));
        QVERIFY(!SecretStore::save("vpn.example.org", 443, "ivan", ""));
        QVERIFY(!SecretStore::save("", 443, "ivan", "secret"));
        QVERIFY(!SecretStore::save("  ", 443, "ivan", "secret"));
        QVERIFY(!SecretStore::has("vpn.example.org", 443, ""));
        QVERIFY(!SecretStore::has("vpn.example.org", 443, " "));
        SecretStore::remove("vpn.example.org", 443, "");
        Answer answer;
        SecretStore::read("vpn.example.org", 443, " ", nullptr, "reason", answer.callback());
        QCOMPARE(answer.calls, 1);
        QCOMPARE(answer.result, Result::NotFound);
        QCOMPARE(fake->calls(), 0);
    }

    void theDispatchPassesTheKeyAndAnswersOnce()
    {
        const auto fake = std::make_shared<FakeBackend>();
        SecretStore::setBackendForTests(fake);
        const QString key = QStringLiteral("vpn.example.org:8443\nivan");

        QVERIFY(SecretStore::save(" VPN.example.org", 8443, "ivan ", "secret"));
        QCOMPARE(fake->saved, QStringList { key });
        QCOMPARE(fake->stored, QStringLiteral("secret"));
        QVERIFY(SecretStore::has("vpn.example.org", 8443, "ivan"));
        QCOMPARE(fake->asked, QStringList { key });

        Answer answer;
        SecretStore::read("vpn.example.org", 8443, "ivan", nullptr, "reason", answer.callback());
        QCOMPARE(answer.calls, 1);
        QCOMPARE(answer.result, Result::Ok);
        QCOMPARE(answer.password, QStringLiteral("secret"));
        QCOMPARE(fake->read_, QStringList { key });

        fake->readResult = Result::Denied;
        Answer refused;
        SecretStore::read("vpn.example.org", 8443, "ivan", nullptr, "reason", refused.callback());
        QCOMPARE(refused.calls, 1);
        QCOMPARE(refused.result, Result::Denied);
        QVERIFY(refused.password.isEmpty());

        SecretStore::remove("vpn.example.org", 8443, "ivan");
        QCOMPARE(fake->removed, QStringList { key });
        QVERIFY(!SecretStore::has("vpn.example.org", 8443, "ivan"));
    }

    void aReadIsAnsweredOnceOnTheApplicationThread()
    {
        // The system answers on its own threads, and a time limit competes
        // with it: many threads finish one read at the same moment.
        for (int round = 0; round < 50; ++round) {
            Answer answer;
            const auto completion = SecretStore::Completion::create(answer.callback());
            std::vector<std::thread> threads;
            std::atomic<bool> go { false };
            for (int i = 0; i < 6; ++i) {
                threads.emplace_back([&go, completion, i] {
                    while (!go.load()) std::this_thread::yield();
                    if (i % 2)
                        completion->finish(Result::Ok, QStringLiteral("secret"));
                    else
                        completion->finish(Result::Denied, QStringLiteral("secret"), QStringLiteral("timeout"));
                });
            }
            go.store(true);
            for (auto& thread : threads) thread.join();
            QVERIFY(completion->finished());
            // Never from inside finish(): the caller of read() is not re-entered.
            QCOMPARE(answer.calls, 0);
            QTRY_COMPARE(answer.calls, 1);
            QCoreApplication::processEvents();
            QCOMPARE(answer.calls, 1);
            QVERIFY(answer.onApplicationThread);
            // A password travels with Ok and with nothing else.
            if (answer.result == Result::Ok) {
                QCOMPARE(answer.password, QStringLiteral("secret"));
            } else {
                QCOMPARE(answer.result, Result::Denied);
                QVERIFY(answer.password.isEmpty());
            }
        }
    }

    void aRefusalNeverCarriesAPassword()
    {
        for (const Result result : { Result::NotFound, Result::Denied, Result::Unavailable, Result::Failed }) {
            Answer answer;
            const auto completion = SecretStore::Completion::create(answer.callback());
            completion->finish(result, QStringLiteral("secret"), QStringLiteral("code 1"));
            completion->finish(Result::Ok, QStringLiteral("secret"));
            QTRY_COMPARE(answer.calls, 1);
            QCOMPARE(answer.result, result);
            QVERIFY(answer.password.isEmpty());
            QCOMPARE(answer.detail, QStringLiteral("code 1"));
        }
    }

    void aCancelledReadIsRefusedAndItsPromptTakenAway()
    {
        SecretStore::PendingReads pending;

        // One read waits for the person, one was answered before the Cancel.
        Answer waiting;
        int dismissed = 0;
        const auto read = SecretStore::Completion::create(waiting.callback());
        read->setDismiss([&dismissed] { ++dismissed; });
        pending.add(read);

        Answer earlier;
        int dismissedEarlier = 0;
        const auto answered = SecretStore::Completion::create(earlier.callback());
        const auto held = std::make_shared<int>(0);
        answered->setDismiss([&dismissedEarlier, held] { ++dismissedEarlier; });
        pending.add(answered);
        QCOMPARE(held.use_count(), 2L);
        answered->finish(Result::Ok, QStringLiteral("secret"));
        // What could dismiss a prompt is let go with the answer.
        QCOMPARE(held.use_count(), 1L);

        pending.cancelAll();
        QCOMPARE(dismissed, 1);
        QCOMPARE(dismissedEarlier, 0);
        // Not from inside the cancel: the interface is not re-entered.
        QCOMPARE(waiting.calls, 0);
        QTRY_COMPARE(waiting.calls, 1);
        QCOMPARE(waiting.result, Result::Denied);
        QCOMPARE(waiting.detail, QStringLiteral("cancelled"));
        QVERIFY(waiting.password.isEmpty());
        QVERIFY(waiting.onApplicationThread);
        QTRY_COMPARE(earlier.calls, 1);
        QCOMPARE(earlier.result, Result::Ok);
        QCOMPARE(earlier.password, QStringLiteral("secret"));

        // The person confirms a moment after the Cancel: nothing is delivered.
        read->finish(Result::Ok, QStringLiteral("secret"));
        // A second Cancel finds nothing to end.
        pending.cancelAll();
        read->cancel();
        answered->cancel();
        // A way to dismiss given after the answer is never used.
        read->setDismiss([&dismissed] { ++dismissed; });
        read->cancel();
        QCoreApplication::processEvents();
        QCOMPARE(waiting.calls, 1);
        QCOMPARE(earlier.calls, 1);
        QCOMPARE(dismissed, 1);
        QCOMPARE(dismissedEarlier, 0);

        // A read without a way to dismiss its prompt is still answered, and
        // one that no longer exists is passed over.
        Answer bare;
        const auto undismissable = SecretStore::Completion::create(bare.callback());
        pending.add(undismissable);
        {
            Answer nobody;
            pending.add(SecretStore::Completion::create(nobody.callback()));
        }
        pending.cancelAll();
        QTRY_COMPARE(bare.calls, 1);
        QCOMPARE(bare.result, Result::Denied);
        QVERIFY(undismissable->finished());
    }

    void theDispatchPassesACancelOn()
    {
        const auto fake = std::make_shared<FakeBackend>();
        SecretStore::setBackendForTests(fake);
        SecretStore::cancelReads();
        QCOMPARE(fake->cancels, 1);
        QCOMPARE(fake->calls(), 0);

        // Also on a computer that cannot confirm a person any more.
        fake->usable = false;
        SecretStore::cancelReads();
        QCOMPARE(fake->cancels, 2);

        // A backend that knows nothing of it is left alone.
        SecretStore::setBackendForTests(std::make_shared<PlainBackend>());
        SecretStore::cancelReads();
        QVERIFY(SecretStore::available());
    }

    void theReasonBecomesASentenceWhereTheSystemShowsItAsItIs()
    {
        const auto restore = qScopeGuard([] { Lang::setChoice(QStringLiteral("system")); });
        // What the interface passes: a verb phrase, as macOS wants it.
        Lang::setChoice(QStringLiteral("en"));
        QCOMPARE(SecretStore::reasonOrDefault(QString::fromUtf8("  connect to “Name” ")), QString::fromUtf8("connect to “Name”"));
        QCOMPARE(SecretStore::promptSentence(QString::fromUtf8("connect to “Name”")),
            QString::fromUtf8("Confirm that it is you to connect to “Name”."));
        QCOMPARE(SecretStore::reasonOrDefault(QStringLiteral("  ")), QStringLiteral("use the saved VPN password"));
        QCOMPARE(SecretStore::promptSentence(QString()), QStringLiteral("Confirm that it is you to use the saved VPN password."));
        // The name of a server is text, whatever it looks like.
        QCOMPARE(SecretStore::promptSentence(QString::fromUtf8("connect to “%1 %2”")),
            QString::fromUtf8("Confirm that it is you to connect to “%1 %2”."));

        Lang::setChoice(QStringLiteral("ru"));
        QCOMPARE(SecretStore::promptSentence(QString::fromUtf8("подключиться к «VPN Москва»")),
            QString::fromUtf8("Подтвердите, что это вы, чтобы подключиться к «VPN Москва»."));
        QCOMPARE(SecretStore::promptSentence(QString()),
            QString::fromUtf8("Подтвердите, что это вы, чтобы использовать сохранённый пароль VPN."));
    }

    void thePlatformStoreKeepsAndRefuses()
    {
        // A name of its own, so that nothing of the installed application is
        // touched; the real name is refused outright.
        const QString service = QStringLiteral("secret-store-test.%1.invalid").arg(QCoreApplication::applicationPid());
        QVERIFY(!SecretStore::platformBackendForTests(QString(), false));
#ifdef Q_OS_MACOS
        QVERIFY(!SecretStore::platformBackendForTests(QStringLiteral("net.openconnect-vpn.gui.killswitch.vpn-password"), false));
#else
        QVERIFY(!SecretStore::platformBackendForTests(QStringLiteral("OpenConnect-GUI-KillSwitch/vpn-password"), false));
#endif
        QVERIFY(SecretStore::platformBackend());

        const auto store = SecretStore::platformBackendForTests(service, false);
        QVERIFY(store);
        // The interface puts the name at the end of its own sentence: a few
        // words on one line, without a full stop.
        for (const bool russian : { false, true }) {
            const QString name = store->confirmationName(russian);
            QVERIFY(!name.isEmpty());
            QCOMPARE(name, name.simplified());
            QVERIFY2(!name.endsWith(QLatin1Char('.')), qPrintable(name));
        }

        const QString key = SecretStore::key("vpn.example.org", 8443, "CORP\\Ivan");
        const QString other = SecretStore::key("vpn.example.org", 443, "CORP\\Ivan");
        // The same user name in other letters: another key.
        const QString otherCase = SecretStore::key("vpn.example.org", 8443, "corp\\ivan");
        QVERIFY(otherCase != key);
        const QString password = QString::fromUtf8("пароль Ω secret-1");
        const QString second = QString::fromUtf8("другой-2");
        const auto tidy = qScopeGuard([&] {
            store->remove(key);
            store->remove(other);
            store->remove(otherCase);
        });
        store->remove(key);
        store->remove(other);
        store->remove(otherCase);
        QVERIFY(!store->has(key));
        QVERIFY(!store->has(otherCase));

        QString detail;
        if (!store->save(key, password, &detail)) {
            QVERIFY(hasNoSecret(detail, password));
            const QByteArray why = QStringLiteral("the system store cannot be used here without a prompt (%1); nothing was stored")
                                       .arg(detail).toUtf8();
            QTest::qSkip(why.constData(), __FILE__, __LINE__);
            return;
        }
        QVERIFY(store->has(key));
        QVERIFY(!store->has(other));

        // A password is never found under a user name that differs in the
        // case of letters, though Credential Manager itself looks names up
        // without regard to case. Nor does forgetting that name take it away.
        QVERIFY(!store->has(otherCase));
        Answer wrongCase;
        store->read(otherCase, nullptr, QStringLiteral("reason"), wrongCase.callback());
        QTRY_COMPARE_WITH_TIMEOUT(wrongCase.calls, 1, 20000);
        QCOMPARE(wrongCase.result, Result::NotFound);
        QVERIFY(wrongCase.password.isEmpty());
        store->remove(otherCase);
        QVERIFY(store->has(key));

#ifdef Q_OS_MACOS
        // Where the password really is: the login keychain, under this
        // service, the key as the account, UTF-8.
        KeychainItem item = keychainItem(service, key);
        QCOMPARE(item.status, OSStatus(errSecSuccess));
        QCOMPARE(item.data, password.toUtf8());
        QCOMPARE(item.label, service + QStringLiteral(": vpn.example.org:8443/CORP\\Ivan"));
#endif
#ifdef Q_OS_WIN
        // Where the password really is: a generic credential named after the
        // service and the key, UTF-16.
        const QString target = service + QStringLiteral("/vpn.example.org:8443/CORP\\Ivan");
        QCOMPARE(credentialText(target), password);
#endif

        // Saving again replaces.
        QVERIFY2(store->save(key, second, &detail), qPrintable(detail));
#ifdef Q_OS_MACOS
        item = keychainItem(service, key);
        QCOMPARE(item.status, OSStatus(errSecSuccess));
        QCOMPARE(item.data, second.toUtf8());
#endif
#ifdef Q_OS_WIN
        QCOMPARE(credentialText(target), second);
#endif

        // Nobody can confirm in a test, so the read must refuse: no password,
        // one answer, on the application thread, after read() has returned.
        Answer answer;
        store->read(key, nullptr, QStringLiteral("check that a read without a person is refused"), answer.callback());
        QCOMPARE(answer.calls, 0);
        QTRY_COMPARE_WITH_TIMEOUT(answer.calls, 1, 20000);
        QVERIFY2(answer.result == Result::Denied || answer.result == Result::Unavailable, qPrintable(answer.detail));
        QVERIFY(answer.password.isEmpty());
        QVERIFY(answer.onApplicationThread);
        QVERIFY(hasNoSecret(answer.detail, second));
        QTest::qWait(50);
        QCOMPARE(answer.calls, 1);
        // The refusal took nothing away.
        QVERIFY(store->has(key));

        // An entry that is not there is reported without asking anybody.
        Answer missing;
        store->read(other, nullptr, QStringLiteral("reason"), missing.callback());
        QTRY_COMPARE_WITH_TIMEOUT(missing.calls, 1, 20000);
        QCOMPARE(missing.result, Result::NotFound);
        QVERIFY(missing.password.isEmpty());

        // A Cancel in the interface right after the question: one answer, a
        // refusal, and the entry stays.
        Answer cancelled;
        store->read(key, nullptr, QStringLiteral("check that a cancelled read is refused"), cancelled.callback());
        store->cancelReads();
        QCOMPARE(cancelled.calls, 0);
        QTRY_COMPARE_WITH_TIMEOUT(cancelled.calls, 1, 20000);
        QCOMPARE(cancelled.result, Result::Denied);
        QVERIFY(cancelled.password.isEmpty());
        QVERIFY(cancelled.onApplicationThread);
        QTest::qWait(50);
        QCOMPARE(cancelled.calls, 1);
        store->cancelReads();
        QVERIFY(store->has(key));

        // The other user name gets a password of its own.
        QVERIFY2(store->save(otherCase, password, &detail), qPrintable(detail));
        QVERIFY(store->has(otherCase));
#ifdef Q_OS_MACOS
        // The keychain tells the two names apart: each keeps its own.
        QVERIFY(store->has(key));
        QCOMPARE(keychainItem(service, key).data, second.toUtf8());
        QCOMPARE(keychainItem(service, otherCase).data, password.toUtf8());
#endif
#ifdef Q_OS_WIN
        // Credential Manager has one entry for the two names. It now belongs
        // to the name saved last, under that name; the first name has nothing,
        // rather than the other one's password.
        QVERIFY(!store->has(key));
        QCOMPARE(credentialName(target), service + QStringLiteral("/vpn.example.org:8443/corp\\ivan"));
        QCOMPARE(credentialText(target), password);
        Answer evicted;
        store->read(key, nullptr, QStringLiteral("reason"), evicted.callback());
        QTRY_COMPARE_WITH_TIMEOUT(evicted.calls, 1, 20000);
        QCOMPARE(evicted.result, Result::NotFound);
        // Forgetting the first name leaves the entry of the second.
        store->remove(key);
        QVERIFY(store->has(otherCase));
        // And back: saving for the first name takes the entry over.
        QVERIFY2(store->save(key, second, &detail), qPrintable(detail));
        QVERIFY(store->has(key));
        QVERIFY(!store->has(otherCase));
        QCOMPARE(credentialName(target), target);
        QCOMPARE(credentialText(target), second);
#endif
        store->remove(otherCase);
        QVERIFY(!store->has(otherCase));
#ifdef Q_OS_MACOS
        QVERIFY(store->has(key));
#endif

        store->remove(key);
        QVERIFY(!store->has(key));
#ifdef Q_OS_MACOS
        QCOMPARE(keychainItem(service, key).status, OSStatus(errSecItemNotFound));
        QCOMPARE(keychainItem(service, otherCase).status, OSStatus(errSecItemNotFound));
#endif
#ifdef Q_OS_WIN
        QVERIFY(credentialText(target).isNull());
#endif
        // Removing what is not there is not an error.
        store->remove(key);

        // Two IPv6 gateways, one address ending in the other one's port: each
        // has an entry of its own in the real store, under its own name.
        const QString six = SecretStore::key("2001:db8::1", 8443, "ivan");
        const QString sixTwin = SecretStore::key("2001:db8::1:8443", 443, "ivan");
        const auto tidySix = qScopeGuard([&] {
            store->remove(six);
            store->remove(sixTwin);
        });
        store->remove(six);
        store->remove(sixTwin);
        QVERIFY2(store->save(six, password, &detail), qPrintable(detail));
        QVERIFY(store->has(six));
        QVERIFY(!store->has(sixTwin));
        QVERIFY2(store->save(sixTwin, second, &detail), qPrintable(detail));
#ifdef Q_OS_MACOS
        QCOMPARE(keychainItem(service, six).data, password.toUtf8());
        QCOMPARE(keychainItem(service, six).label, service + QStringLiteral(": [2001:db8::1]:8443/ivan"));
        QCOMPARE(keychainItem(service, sixTwin).data, second.toUtf8());
        QCOMPARE(keychainItem(service, sixTwin).label, service + QStringLiteral(": [2001:db8::1:8443]/ivan"));
#endif
#ifdef Q_OS_WIN
        QCOMPARE(credentialText(service + QStringLiteral("/[2001:db8::1]:8443/ivan")), password);
        QCOMPARE(credentialText(service + QStringLiteral("/[2001:db8::1:8443]/ivan")), second);
#endif
        store->remove(six);
        QVERIFY(!store->has(six));
        QVERIFY(store->has(sixTwin));
        store->remove(sixTwin);
        QVERIFY(!store->has(sixTwin));
    }
};

namespace {

// The interface is told to quit while a confirmation is still on screen, and
// the system answers when the application object is already being destroyed.
std::shared_ptr<SecretStore::Completion> s_unanswered;
std::shared_ptr<int> s_carried;
bool s_applicationWasThere = false;
long s_holdersAfterTheAnswer = -1;

void answerWhileTheApplicationLeaves()
{
    s_applicationWasThere = QCoreApplication::instance() != nullptr;
    if (s_unanswered) s_unanswered->finish(Result::Ok, QStringLiteral("secret"));
    s_holdersAfterTheAnswer = s_carried.use_count();
}

} // namespace

int main(int argc, char** argv)
{
    int result = 0;
    {
        QCoreApplication app(argc, argv);
        // Routines run last added first, so this one, added before any read
        // exists, runs after the store has learnt that the application leaves,
        // and while the application object is still there.
        qAddPostRoutine(answerWhileTheApplicationLeaves);
        SecretStoreTest test;
        result = QTest::qExec(&test, argc, argv);
        s_carried = std::make_shared<int>(0);
        s_unanswered = SecretStore::Completion::create([carried = s_carried](Result, QString, QString) {});
    }
    // Nothing may be posted to an application object that is being destroyed:
    // the callback is let go at once, so only this file still holds what it carried.
    if (!s_applicationWasThere || s_holdersAfterTheAnswer != 1) {
        fprintf(stderr, "FAIL!  : an answer during the end of the application was posted to it (application there: %d, holders: %ld)\n",
            int(s_applicationWasThere), s_holdersAfterTheAnswer);
        if (result == 0) result = 1;
    }
    // And after the application object is gone an answer is simply dropped.
    const auto late = SecretStore::Completion::create([](Result, QString, QString) {});
    late->finish(Result::Ok, QStringLiteral("secret"));
    late->cancel();
    return result;
}

#include "SecretStoreTest.moc"
