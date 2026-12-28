// SPDX-License-Identifier: GPL-2.0-or-later
// The service hashes on timers for as long as the computer runs: that must cost
// neither memory nor, with every time, a little more time.
#include "Digest.h"
#include "Footprint.h"

#include <QDirIterator>
#include <QFile>
#include <QTest>
#include <QThread>
#include <atomic>
#include <functional>
#include <memory>
#include <vector>

namespace {

const QByteArray ofAbc = QByteArray::fromHex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

} // namespace

class DigestTest : public QObject {
    Q_OBJECT

    // 20000 hashes, a thousand at a time, by "thousand".
    static void nothingGrows(const std::function<void()>& thousand)
    {
        // Without the provider being held it is 180 MB, and 0.2 s become 7.
        constexpr qint64 most = 8 * 1024;
        thousand(); // what is made once
        const auto before = footprint();
        const auto time = [&] { const auto begun = workedMs(); thousand(); return workedMs() - begun; };
        const double first = time();
        for (int count = 2; count < 20 && footprint() - before < most; ++count) thousand();
        const double last = time();
        const auto grown = footprint() - before;
        const auto said = QStringLiteral("+%1 KB, the first thousand %2 ms, the last %3 ms").arg(grown).arg(first, 0, 'f', 1).arg(last, 0, 'f', 1).toUtf8();
        QVERIFY2(grown < most, said.constData());
        QVERIFY2(last < 3 * first + 60, said.constData());
        qInfo("%s", said.constData());
    }

private slots:
    // First: whoever comes first makes what is held, and here that is eight at once.
    void theFirstOneMayComeFromAnyThread()
    {
        std::atomic<int> ready{0}, right{0};
        std::vector<std::unique_ptr<QThread>> threads;
        for (int number = 0; number < 8; ++number) {
            threads.emplace_back(QThread::create([&] {
                for (++ready; ready < 8;) QThread::yieldCurrentThread();
                for (int count = 0; count < 200; ++count) right += Digest::sha256("abc") == ofAbc;
            }));
            threads.back()->start();
        }
        for (const auto& thread : threads) thread->wait();
        QCOMPARE(right.load(), 8 * 200);
    }
    void itIsSha256()
    {
        QCOMPARE(Digest::sha256("abc"), ofAbc);
        QCOMPARE(Digest::sha256({}).toHex(), QByteArray("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        QCOMPARE(Digest::sha256(QByteArray(100000, 'x')), QCryptographicHash::hash(QByteArray(100000, 'x'), QCryptographicHash::Sha256));
    }
    void aWeekOfHashesTakesNoMemoryAndNoMoreTime()
    {
        QByteArray data(256, 'x');
        nothingGrows([&] { for (int count = 0; count < 1000; ++count) { data[0] = char(count); Digest::sha256(data); } });
    }
    // The threads of the service come and go.
    void noThreadLeavesAnythingBehind()
    {
        nothingGrows([] {
            for (int count = 0; count < 50; ++count) {
                const std::unique_ptr<QThread> thread(QThread::create([] { for (int each = 0; each < 20; ++each) Digest::sha256("abc"); }));
                thread->start();
                thread->wait();
            }
        });
    }
    // One place that goes past Digest.h before the first hash through it is enough.
    void everythingGoesThroughIt()
    {
        QStringList past;
        int files = 0;
        for (QDirIterator all(QStringLiteral(OCGUI_SOURCE_DIR "/src"), {"*.cpp", "*.h", "*.mm"}, QDir::Files, QDirIterator::Subdirectories); all.hasNext();) {
            QFile file(all.next());
            QVERIFY(file.open(QIODevice::ReadOnly));
            ++files;
            const auto text = file.readAll();
            for (const auto name : {"QCryptographicHash", "QMessageAuthenticationCode", "QPasswordDigestor"})
                if (text.contains(name) && all.fileName() != QLatin1String("Digest.h")) past << all.fileName();
        }
        QVERIFY(files > 50);
        QCOMPARE(past, QStringList());
    }
};

QTEST_GUILESS_MAIN(DigestTest)
#include "DigestTest.moc"
