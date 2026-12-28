// SPDX-License-Identifier: GPL-2.0-or-later
#include "ReportDialog.h"

#include "Appearance.h"
#include "Lang.h"

#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSaveFile>
#include <QStandardPaths>
#include <QStyle>
#include <QVBoxLayout>
#ifdef Q_OS_WIN
#include <windows.h>
#include <shlobj.h>
#endif

using Lang::t;

namespace {
// The folder of the file in Finder or Explorer, with the file selected.
void revealInFolder(const QString& file)
{
#ifdef Q_OS_WIN
    if (PIDLIST_ABSOLUTE item = ILCreateFromPathW(QDir::toNativeSeparators(file).toStdWString().c_str())) {
        SHOpenFolderAndSelectItems(item, 0, nullptr, 0);
        ILFree(item);
    }
#else
    QProcess::startDetached(QStringLiteral("/usr/bin/open"), {QStringLiteral("-R"), file});
#endif
}
}

ReportDialog::ReportDialog(NetworkClient* client, const ReportMaker::Window& window, QWidget* parent)
    : QDialog(parent), places(ReportMaker::Places::system()),
      folder(QStandardPaths::writableLocation(QStandardPaths::DesktopLocation)), reveal(revealInFolder),
      m_client(client), m_window(window)
{
    askWhere = [this](const QString& name) {
        return QFileDialog::getSaveFileName(this, t("Save the report", "Сохранить отчёт"), QDir::home().filePath(name),
            t("ZIP archive (*.zip)", "Архив ZIP (*.zip)"));
    };
    setObjectName("reportDialog");
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(t("Report for support", "Отчёт для поддержки"));
    setStyleSheet(Appearance::styleSheet());
    setMinimumWidth(440);
    auto column = new QVBoxLayout(this);
    column->setSpacing(8);
    text = new QLabel(t("The file will hold the logs, the state and the settings of the application, and the network of this computer: "
                        "addresses of servers and networks can be seen there.",
        "В файл попадут журналы, состояние и настройки приложения и сведения о сети этого компьютера: "
        "адреса серверов и сетей там видны."), this);
    note = new QLabel(t("There are no passwords, keys or certificates in it, and your user name is replaced by <user>. "
                        "It is not sent anywhere by itself.",
        "Паролей, ключей и сертификатов в нём нет, имя пользователя заменено на <user>. Сам файл никуда не отправляется."), this);
    text->setObjectName("reportText");
    note->setObjectName("reportNote");
    for (auto label : {text, note}) {
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse);
        column->addWidget(label);
    }
    note->setProperty("role", "muted");
    progress = new QProgressBar(this);
    progress->setObjectName("reportProgress");
    progress->setRange(0, 0);
    progress->setTextVisible(false);
    progress->hide();
    column->addWidget(progress);
    column->addStretch(1);

    auto buttons = new QDialogButtonBox(this);
    saveButton = buttons->addButton(t("Save to the desktop", "Сохранить на рабочий стол"), QDialogButtonBox::AcceptRole);
    saveButton->setObjectName("reportSave");
    saveButton->setDefault(true);
    closeButton = buttons->addButton(t("Cancel", "Отмена"), QDialogButtonBox::RejectRole);
    closeButton->setObjectName("reportClose");
    connect(saveButton, &QPushButton::clicked, this, &ReportDialog::begin);
    connect(closeButton, &QPushButton::clicked, this, &QDialog::reject);
    column->addWidget(buttons);
}

void ReportDialog::say(const QString& what, const QString& more, bool failed)
{
    text->setText(what);
    text->setProperty("role", failed ? "error" : "");
    text->style()->unpolish(text);
    text->style()->polish(text);
    note->setText(more);
    note->setVisible(!more.isEmpty());
}

void ReportDialog::begin()
{
    if (!m_file.isEmpty()) { reveal(m_file); return; } // saved already: the button shows it once more
    if (m_maker || qApp->property("previewMode").toBool()) return;
    saveButton->setEnabled(false);
    progress->show();
    say(t("Collecting…", "Собираем…"), {}, false);
    m_maker = new ReportMaker(m_client, m_window, places, this);
    connect(m_maker, &ReportMaker::finished, this, &ReportDialog::collected);
    m_maker->start();
}

bool ReportDialog::write(const QString& path, const QByteArray& data, QString& error)
{
    QSaveFile file(path);
    if (file.open(QIODevice::WriteOnly) && file.write(data) == data.size() && file.commit()) return true;
    error = file.errorString();
    return false;
}

void ReportDialog::collected()
{
    progress->hide();
    saveButton->setEnabled(true);
    closeButton->setText(t("Close", "Закрыть"));
    const auto maker = m_maker;
    m_maker = nullptr;
    maker->deleteLater();
    if (maker->archive().isEmpty()) {
        saveButton->setText(t("Try again", "Повторить"));
        say(t("The report could not be made: %1", "Собрать отчёт не удалось: %1").arg(maker->problem()), {}, true);
        return;
    }
    const auto name = SupportReport::fileName(maker->made());
    QString path = folder.isEmpty() ? QString() : QDir(folder).filePath(name), error;
    // The system may keep the desktop to itself: macOS asks the person, and
    // Windows can protect it from programs. Then the person says where.
    bool desktop = !path.isEmpty() && write(path, maker->archive(), error);
    if (!desktop) {
        path = askWhere(name);
        if (path.isEmpty() || !write(path, maker->archive(), error)) {
            saveButton->setText(t("Try again", "Повторить"));
            say(t("The report was not saved.", "Отчёт не сохранён."), error, true);
            return;
        }
    }
    m_file = path;
    say((desktop ? t("Saved on the desktop: %1", "Сохранено на рабочий стол: %1") : t("Saved: %1", "Сохранено: %1")).arg(QFileInfo(path).fileName()),
        t("Send this file to support.", "Отправьте этот файл в поддержку.")
            + (maker->serviceAnswered() ? QString() : QLatin1Char(' ') + t("The system service did not answer, so its state is not in the report.",
                "Системная служба не ответила, поэтому её состояния в отчёте нет.")), false);
    saveButton->setText(t("Show the file", "Показать файл"));
    adjustSize();
    reveal(path);
}
