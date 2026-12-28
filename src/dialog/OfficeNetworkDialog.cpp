// SPDX-License-Identifier: GPL-2.0-or-later
#include "OfficeNetworkDialog.h"

#include "../Digest.h"
#include "../DiskLimits.h"
#include "../Lang.h"
#include "Appearance.h"
#include "OfficeView.h"
#include "SettingRow.h"

#include <QComboBox>
#include <QDir>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFutureWatcher>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QSpinBox>
#include <QStyle>
#include <QTemporaryDir>
#include <QUuid>
#include <QtConcurrent>

using Lang::t;
using Office::Draft;

namespace {

QStringList lines(const QPlainTextEdit* edit)
{
    QStringList found;
    for (const auto& line : edit->toPlainText().split(QLatin1Char('\n')))
        if (const auto entry = line.trimmed(); !entry.isEmpty()) found << entry;
    return found;
}

QPlainTextEdit* list(const char* name, QWidget* parent)
{
    auto edit = new QPlainTextEdit(parent);
    edit->setObjectName(QLatin1String(name));
    edit->setLineWrapMode(QPlainTextEdit::NoWrap);
    edit->setTabChangesFocus(true);
    edit->setFixedHeight(edit->fontMetrics().lineSpacing() * 3 + 14);
    return edit;
}

// Under a field: what is wrong with it. What was typed is not markup.
QLabel* note(const char* name, QWidget* parent)
{
    auto label = new QLabel(parent);
    label->setObjectName(QLatin1String(name));
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    label->hide();
    return label;
}

// As high as what it shows, up to its greatest height; the rest scrolls.
class Answers : public QScrollArea {
public:
    Answers(QLabel* label, QWidget* parent) : QScrollArea(parent)
    {
        setWidget(label);
        setWidgetResizable(true);
        setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    }
    bool hasHeightForWidth() const override { return true; }
    int heightForWidth(int width) const override
    {
        const int frame = 2 * frameWidth();
        return widget()->heightForWidth(width - frame) + frame;
    }
};

// The file on its way to the administrator, gone with the last who needs it.
class Handover {
public:
    explicit Handover(const QByteArray& contents)
    {
#ifdef Q_OS_WIN
        // QTemporaryDir would shut everybody else out, also the administrator
        // whose password is typed over the shoulder of the person. Made like
        // this it has the rights of the temporary folder of the account.
        const QString name = Disk::handoverPrefix() + QUuid::createUuid().toString(QUuid::WithoutBraces);
        if (QDir::temp().mkdir(name)) m_folder = QDir::temp().filePath(name);
#else
        if (m_own.isValid()) m_folder = m_own.path();
#endif
        QFile file(path());
        m_ready = !m_folder.isEmpty() && file.open(QIODevice::WriteOnly | QIODevice::NewOnly) && file.write(contents) == contents.size() && file.flush();
    }
    ~Handover() { if (!m_folder.isEmpty()) QDir(m_folder).removeRecursively(); }
    Handover(const Handover&) = delete;
    Handover& operator=(const Handover&) = delete;
    QString path() const { return m_folder + QStringLiteral("/office.json"); }
    bool ready() const { return m_ready; }

private:
#ifndef Q_OS_WIN
    QTemporaryDir m_own;
#endif
    QString m_folder;
    bool m_ready = false;
};

// The command installs only the file with this number: the one the window
// wrote, or read and described (OfficeTool.h).
QStringList numbered(const QByteArray& file)
{
    return {QStringLiteral("--sha256"), QString::fromLatin1(Digest::sha256(file).toHex())};
}

void write(QLabel* label, const QStringList& text, const char* role)
{
    label->setText(text.join(QLatin1Char('\n')));
    if (label->property("role").toString() != QLatin1String(role)) {
        label->setProperty("role", role);
        label->style()->unpolish(label);
        label->style()->polish(label);
    }
    label->setVisible(!text.isEmpty());
}

} // namespace

OfficeNetworkDialog::OfficeNetworkDialog(const Office::ModeNow& now, bool locked, QWidget* parent)
    : QDialog(parent), m_backend(OfficeNetwork::backend()), m_now(now), m_installed(m_backend.installed()), m_brought(m_backend.brought()),
      m_cancelled(std::make_shared<std::atomic<bool>>(false)), m_locked(locked)
{
    setObjectName("officeNetworkDialog");
    setWindowTitle(t("Office network", "Офисная сеть"));
    setStyleSheet(Appearance::styleSheet());
    m_base = Draft::of(m_installed.value_or(QByteArray()));
    m_locked |= m_base.rest().value(QLatin1String("locked")).toBool();

    auto outer = new QVBoxLayout(this);
    m_page = new QScrollArea(this);
    m_page->setWidgetResizable(true);
    m_page->setFrameShape(QFrame::NoFrame);
    m_page->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto page = new QWidget(m_page);
    auto column = new QVBoxLayout(page);
    column->setContentsMargins(4, 4, 12, 4);
    column->setSpacing(2);
    m_page->setWidget(page);
    outer->addWidget(m_page, 1);

    if (m_locked) {
        auto why = new QLabel(t("These settings are managed by the administrator: the installed file does not allow changes here.",
            "Эти настройки задаёт администратор: установленный файл не разрешает менять их здесь."), page);
        why->setObjectName("officeNetworkLocked");
        why->setProperty("role", "caution");
        why->setWordWrap(true);
        column->addWidget(why);
    }
    auto intro = new QLabel(t("The program asks the name servers for the records, past the VPN. One right answer is enough: this is the office.",
        "Программа спрашивает у этих DNS-серверов эти записи, в обход VPN. Достаточно одного верного ответа: значит, это офис."), page);
    intro->setProperty("role", "muted");
    intro->setWordWrap(true);
    column->addWidget(intro);

    m_names = list("officeNames", page);
    m_names->setPlaceholderText(QStringLiteral("10.20.0.2"));
    column->addWidget(SettingRow::create(t("Name servers", "DNS-серверы"),
        t("The DNS servers of the office, one address in a line, 8 at most.", "Серверы офиса, по одному адресу в строке, не больше 8."),
        m_names, true, false, page));
    column->addWidget(m_namesNote = note("officeNamesNote", page));

    column->addWidget(SettingRow::sectionTitle(t("Records", "Записи"), page));
    auto recordHelp = new QLabel(t("Records that nobody outside the office gets to see. Best is a TXT record made only for this.",
        "Записи, которых не видно снаружи. Лучше всего текстовая (TXT), заведённая только для этого."), page);
    recordHelp->setProperty("role", "hint");
    recordHelp->setWordWrap(true);
    column->addWidget(recordHelp);
    m_rowColumn = new QVBoxLayout;
    m_rowColumn->setSpacing(4);
    column->addLayout(m_rowColumn);
    column->addWidget(m_recordsNote = note("officeRecordsNote", page));
    m_add = new QPushButton(t("Add a record", "Добавить запись"), page);
    m_add->setObjectName("officeRecordAdd");
    m_add->setProperty("role", "link");
    m_add->setFlat(true);
    m_add->setAutoDefault(false);
    column->addWidget(m_add, 0, Qt::AlignLeft);
    connect(m_add, &QPushButton::clicked, this, [this] {
        addRow({{}, QStringLiteral("TXT"), {}});
        m_rows.last().name->setFocus();
        edited();
    });

    m_networks = list("officeNetworks", page);
    m_networks->setPlaceholderText(QStringLiteral("10.20.0.0/16"));
    column->addWidget(SettingRow::create(t("Company networks", "Сети компании"),
        // The page "Local network" refuses a network for these ranges; here they are made.
        t("One range in a line; may be empty. Inside them another address of the computer does not close the internet. "
          "At home, devices in a network with the same addresses cannot be allowed.",
            "По одному диапазону в строке, можно оставить пустым. Внутри них смена адреса компьютера не закрывает интернет. "
            "Дома в сети с такими же адресами устройства разрешить нельзя."),
        m_networks, true, false, page));
    column->addWidget(m_networksNote = note("officeNetworksNote", page));

    m_days = new QSpinBox(page);
    m_days->setObjectName("officeDays");
    m_days->setRange(0, 30);
    column->addWidget(SettingRow::create(t("Remember the office, days", "Помнить офис, дней"),
        t("In a network known from these days the internet opens at once, and the check follows. 0: always wait for the answer.",
            "В сети, знакомой за эти дни, интернет открывается сразу, а проверка идёт следом. 0 — всегда ждать ответа."),
        m_days, false, false, page));

    m_method = new QComboBox(page);
    m_method->setObjectName("officeMethodBox");
    m_method->addItem(t("As chosen in the settings", "Как выбрано в настройках"), QString());
    m_method->addItem(t("Always closed, the office is the exception", "Закрыто всегда, офис — исключение"), QStringLiteral("exception"));
    m_method->addItem(t("Close on leaving the office", "Закрывать при уходе из офиса"), QStringLiteral("watch"));
    column->addWidget(SettingRow::create(t("How it closes", "Как закрывать"),
        t("The way this file sets when it is installed.", "Способ, который включит этот файл, когда его установят."),
        m_method, true, false, page));

    column->addWidget(m_rest = note("officeRest", page));

    column->addStretch(1);

    // Next to the buttons, where they are seen whatever part of the page is.
    m_answers = note("officeAnswers", this);
    m_answers->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_answers->setMargin(4);
    m_answersPlace = new Answers(m_answers, this);
    m_answersPlace->setObjectName("officeAnswersPlace");
    m_answersPlace->setAccessibleName(t("Answers of the servers", "Ответы серверов"));
    m_answersPlace->hide();
    outer->addWidget(m_answersPlace);
    outer->addWidget(m_message = note("officeNetworkMessage", this));
    auto files = new QHBoxLayout;
    m_check = new QPushButton(t("Check now", "Проверить сейчас"), this);
    m_check->setObjectName("officeCheckNow");
    m_check->setToolTip(t("Asks these servers from this computer, over every connection. Nothing is saved.",
        "Спросит эти серверы с этого компьютера, по каждому подключению. Ничего не сохраняет."));
    m_check->setAccessibleDescription(m_check->toolTip());
    connect(m_check, &QPushButton::clicked, this, &OfficeNetworkDialog::checkNow);
    m_file = new QPushButton(t("Choose a file…", "Выбрать файл…"), this);
    m_file->setObjectName("officeChooseFile");
    m_back = new QPushButton(t("Put back the installer's file", "Вернуть файл из установщика"), this);
    m_back->setObjectName("officePutBack");
    for (auto button : {m_check, m_file, m_back}) { button->setAutoDefault(false); files->addWidget(button); }
    files->addStretch(1);
    outer->addLayout(files);
    // The fields show the installed file. What the other one does to the mode
    // of this computer is said before anybody is asked for the rights.
    outer->addWidget(m_broughtNote = note("officeBroughtNote", this));
    m_broughtNote->setProperty("role", "hint");
    m_broughtNote->setText(m_brought ? OfficeNetwork::broughtInWords(*m_brought, m_now) : QString());
    m_back->setAccessibleDescription(m_broughtNote->text());
    connect(m_file, &QPushButton::clicked, this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, t("Choose office.json", "Выберите office.json"), {},
            t("Office settings (*.json);;All files (*)", "Настройки офиса (*.json);;Все файлы (*)"));
        if (!path.isEmpty()) takeFile(path);
    });
    connect(m_back, &QPushButton::clicked, this, &OfficeNetworkDialog::putBack);
    m_file->setVisible(!m_locked);
    // Without one: the file came by a command, or was made here.
    m_back->setVisible(!m_locked && m_brought.has_value());
    outer->addWidget(m_saving = note("officeSaving", this));

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, this);
    m_save = buttons->button(QDialogButtonBox::Save);
    m_save->setObjectName("officeNetworkSave");
    m_save->setText(t("Save", "Сохранить"));
    m_cancel = buttons->button(QDialogButtonBox::Cancel);
    m_cancel->setText(m_locked ? t("Close", "Закрыть") : t("Cancel", "Отмена"));
    m_save->setVisible(!m_locked);
    connect(buttons, &QDialogButtonBox::accepted, this, &OfficeNetworkDialog::save);
    connect(buttons, &QDialogButtonBox::rejected, this, &OfficeNetworkDialog::reject);
    outer->addWidget(buttons);
    setTabOrder(m_check, m_answersPlace);

    for (auto edit : {m_names, m_networks}) connect(edit, &QPlainTextEdit::textChanged, this, &OfficeNetworkDialog::edited);
    connect(m_days, &QSpinBox::valueChanged, this, &OfficeNetworkDialog::edited);
    connect(m_method, &QComboBox::currentIndexChanged, this, &OfficeNetworkDialog::edited);

    fill(m_base);
    Office::Policy ignored; QString error;
    if (m_installed && !Office::Policy::parse(*m_installed, ignored, error))
        setMessage(OfficeView::policyProblem(error) + QLatin1Char('.'), "error");
    // "Save" stays on a small screen; the page scrolls.
    resize(560, qMin(640, screen()->availableGeometry().height() - 40));
}

OfficeNetworkDialog::~OfficeNetworkDialog()
{
    *m_cancelled = true; // nobody waits for the answers any more
}

// Eight servers over every connection say more than a small screen has room
// for: the fields and the buttons keep theirs.
void OfficeNetworkDialog::resizeEvent(QResizeEvent* event)
{
    QDialog::resizeEvent(event);
    m_answersPlace->setMaximumHeight(height() / 4);
}

void OfficeNetworkDialog::addRow(const Draft::Line& line)
{
    Row row;
    row.box = new QWidget;
    auto column = new QVBoxLayout(row.box);
    column->setContentsMargins(0, 0, 0, 0);
    column->setSpacing(2);
    auto fields = new QHBoxLayout;
    row.name = new QLineEdit(line.name, row.box);
    row.name->setObjectName("officeRecordName");
    row.name->setPlaceholderText(QStringLiteral("office-check.example.com"));
    row.name->setAccessibleName(t("Name of the record", "Имя записи"));
    row.type = new QComboBox(row.box);
    row.type->setObjectName("officeRecordType");
    row.type->addItems({QStringLiteral("TXT"), QStringLiteral("A"), QStringLiteral("AAAA")});
    row.type->setCurrentText(line.type);
    row.type->setAccessibleName(t("Kind of the record", "Вид записи"));
    row.value = new QLineEdit(line.value, row.box);
    row.value->setObjectName("officeRecordValue");
    row.value->setAccessibleName(t("Value of the record", "Значение записи"));
    row.remove = new QPushButton(t("Remove", "Убрать"), row.box);
    row.remove->setObjectName("officeRecordRemove");
    row.remove->setProperty("role", "link");
    row.remove->setFlat(true);
    row.remove->setAutoDefault(false);
    fields->addWidget(row.name, 3);
    fields->addWidget(row.type);
    fields->addWidget(row.value, 2);
    fields->addWidget(row.remove);
    column->addLayout(fields);
    column->addWidget(row.note = note("officeRecordNote", row.box));
    const auto hint = [value = row.value](const QString& type) {
        value->setPlaceholderText(type == QLatin1String("TXT") ? t("any text", "любой текст")
            : type == QLatin1String("A") ? QStringLiteral("10.20.0.80") : QStringLiteral("2001:db8::80"));
    };
    hint(row.type->currentText());
    connect(row.type, &QComboBox::currentTextChanged, row.box, hint);
    connect(row.type, &QComboBox::currentTextChanged, this, &OfficeNetworkDialog::edited);
    for (auto edit : {row.name, row.value}) connect(edit, &QLineEdit::textChanged, this, &OfficeNetworkDialog::edited);
    connect(row.remove, &QPushButton::clicked, this, [this, box = row.box] {
        for (qsizetype index = 0; index < m_rows.size(); ++index)
            if (m_rows.at(index).box == box) { m_rows.removeAt(index); break; }
        box->hide();
        box->deleteLater();
        edited();
    });
    for (auto widget : {static_cast<QWidget*>(row.type), static_cast<QWidget*>(row.remove)}) widget->setEnabled(!m_locked);
    for (auto edit : {row.name, row.value}) edit->setReadOnly(m_locked);
    m_rowColumn->addWidget(row.box);
    row.box->show(); // now, not with the next turn of the event loop: it gets the focus
    m_rows << row;
    orderFields();
}

// A row is made after everything else in the window, and the Tab key would
// reach it after "Cancel".
void OfficeNetworkDialog::orderFields()
{
    QWidget* last = m_names;
    for (const auto& row : std::as_const(m_rows))
        for (const auto field : {static_cast<QWidget*>(row.name), static_cast<QWidget*>(row.type), static_cast<QWidget*>(row.value), static_cast<QWidget*>(row.remove)}) {
            setTabOrder(last, field);
            last = field;
        }
    setTabOrder(last, m_add);
    setTabOrder(m_add, m_networks);
}

void OfficeNetworkDialog::fill(const Draft& draft)
{
    m_filling = true;
    m_names->setPlainText(draft.names.join(QLatin1Char('\n')));
    m_networks->setPlainText(draft.networks.join(QLatin1Char('\n')));
    for (const auto& row : std::as_const(m_rows)) { row.box->hide(); row.box->deleteLater(); }
    m_rows.clear();
    for (const auto& record : draft.records) addRow(record);
    // Where there is nothing yet, the kind that is recommended.
    if (draft.records.isEmpty() && !m_locked) addRow({{}, QStringLiteral("TXT"), {}});
    m_days->setValue(draft.rememberDays);
    m_method->setCurrentIndex(qMax(0, m_method->findData(draft.method)));
    write(m_rest, OfficeNetwork::restInWords(draft), "caution");
    // To be read and copied, not to be changed.
    for (auto edit : {m_names, m_networks}) edit->setReadOnly(m_locked);
    m_days->setEnabled(!m_locked);
    m_method->setEnabled(!m_locked);
    m_add->setVisible(!m_locked);
    m_filling = false;
    edited();
}

Draft OfficeNetworkDialog::draft() const
{
    auto draft = m_base; // with what is not shown
    draft.names = lines(m_names);
    draft.networks = lines(m_networks);
    draft.records.clear();
    for (const auto& row : m_rows) draft.records << Draft::Line{row.name->text(), row.type->currentText(), row.value->text()};
    draft.rememberDays = m_days->value();
    draft.method = m_method->currentData().toString();
    return draft;
}

QByteArray OfficeNetworkDialog::contents() const
{
    const auto present = m_installed.value_or(QByteArray());
    const int next = Office::nextVersion(present);
    // A ready file that was not touched stays the very file other computers
    // have, unless its number would not let it replace the present one.
    if (!m_chosen.isEmpty() && Office::nextVersion(m_chosen) > next && draft().sameAs(Draft::of(m_chosen))) return m_chosen;
    return draft().file(next);
}

void OfficeNetworkDialog::edited()
{
    if (m_filling) return;
    setAnswers({}); // they are about other servers
    judge(false);
    // Fields that make no file yet change nothing about the mode.
    const auto wanted = contents();
    if (const auto after = m_locked ? std::nullopt : OfficeNetwork::wishesOf(wanted, m_now))
        write(m_saving, OfficeNetwork::savingInWords(wanted, m_now), after->opens || after->locked || after->mode != m_now.mode ? "caution" : "hint");
    const bool changed = !m_installed || !draft().sameAs(Draft::of(*m_installed)) || (!m_chosen.isEmpty() && contents() == m_chosen);
    m_save->setEnabled(!m_busy && changed);
    m_add->setEnabled(!m_busy && m_rows.size() < Draft::mostRecords);
    m_back->setEnabled(!m_busy && !m_locked && m_brought && (!m_installed || !Draft::of(*m_brought).sameAs(Draft::of(*m_installed))));
    m_broughtNote->setVisible(!m_back->isHidden() && m_back->isEnabled() && !m_broughtNote->text().isEmpty());
    m_file->setEnabled(!m_busy && !m_locked);
}

// Says next to each field what is wrong with it. Not before somebody has
// finished typing for the first time; "strict": that is now.
void OfficeNetworkDialog::judge(bool strict)
{
    m_judged |= strict;
    const auto now = draft();
    const auto problems = m_judged ? now.problems() : QList<Draft::Remark>();
    const auto remarks = now.remarks();
    const auto text = [](const QList<Draft::Remark>& all, Draft::Field field, int index) {
        QStringList found;
        for (const auto& remark : all)
            if (remark.field == field && remark.index == index) found << remark.text.left(1).toUpper() + remark.text.mid(1) + (remark.text.endsWith(QLatin1Char('.')) ? QString() : QStringLiteral("."));
        return found;
    };
    const auto tell = [&](QLabel* label, Draft::Field field, int index) {
        const auto wrong = text(problems, field, index);
        write(label, wrong.isEmpty() ? text(remarks, field, index) : wrong, wrong.isEmpty() ? "caution" : "error");
    };
    tell(m_namesNote, Draft::Field::Names, -1);
    tell(m_recordsNote, Draft::Field::Records, -1);
    tell(m_networksNote, Draft::Field::Networks, -1);
    for (int index = 0; index < m_rows.size(); ++index) tell(m_rows.at(index).note, Draft::Field::Records, index);
    const auto whole = text(problems, Draft::Field::File, -1);
    if (!whole.isEmpty()) setMessage(whole.join(QLatin1Char('\n')), "error");
    else if (!problems.isEmpty()) setMessage(t("Correct the marked fields.", "Исправьте отмеченные поля."), "error");
    else setMessage({}, "error");
    if (!strict || problems.isEmpty()) return;
    // The first of them may be out of sight.
    for (const auto label : m_page->widget()->findChildren<QLabel*>())
        if (label->property("role").toString() == QLatin1String("error") && !label->isHidden()) {
            m_page->widget()->layout()->activate();
            m_page->ensureWidgetVisible(label);
            break;
        }
}

void OfficeNetworkDialog::setMessage(const QString& text, const char* role)
{
    write(m_message, text.isEmpty() ? QStringList() : QStringList{text}, role);
}

void OfficeNetworkDialog::setAnswers(const QString& text)
{
    write(m_answers, text.isEmpty() ? QStringList() : QStringList{text}, "muted");
    m_answersPlace->setVisible(!text.isEmpty());
    m_answersPlace->updateGeometry(); // the height goes by the text
}

void OfficeNetworkDialog::setBusy(bool busy)
{
    m_busy = busy;
    m_page->widget()->setEnabled(!busy);
    for (auto button : {m_check, m_file, m_back, m_save, m_cancel}) button->setEnabled(!busy);
}

void OfficeNetworkDialog::takeFile(const QString& path)
{
    const auto contents = OfficeNetwork::readFile(path).value_or(QByteArray());
    Office::Policy ignored; QString error;
    if (!Office::Policy::parse(contents, ignored, error)) {
        setMessage(t("The file was not taken: %1.", "Файл не взят: %1.").arg(Office::policyErrorInWords(error)), "error");
        return;
    }
    m_chosen = contents;
    while (m_chosen.endsWith(' ')) m_chosen.chop(1); // as the command does before it installs one
    m_base = Draft::of(contents);
    fill(m_base);
}

void OfficeNetworkDialog::checkNow()
{
    judge(true);
    Office::Policy policy; QString error;
    if (!Office::Policy::parse(draft().file(1), policy, error) || !draft().problems().isEmpty()) return;
    setAnswers(t("Asking…", "Спрашиваем…"));
    m_check->setEnabled(false); // the keyboard goes on to the answers
    auto watcher = new QFutureWatcher<QList<OfficeTool::Asked>>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, policy, asked = draft()] {
        watcher->deleteLater();
        m_check->setEnabled(!m_busy);
        if (!asked.sameAs(draft())) return; // changed meanwhile
        setAnswers(OfficeNetwork::answersInWords(policy, watcher->result()));
    });
    watcher->setFuture(QtConcurrent::run([ask = m_backend.ask, policy, cancelled = m_cancelled] { return ask(policy, cancelled.get()); }));
}

void OfficeNetworkDialog::save()
{
    if (m_locked || m_busy || findChild<QMessageBox*>()) return;
    judge(true);
    if (!draft().problems().isEmpty()) return;
    const auto wanted = contents();
    const auto after = OfficeNetwork::wishesOf(wanted, m_now);
    if (!after || !after->opens) return saveNow(wanted);
    askFirst(QStringLiteral("officeSave"), t("Save these settings?", "Сохранить эти настройки?"), t("Save", "Сохранить"), *after,
        [this, wanted] { saveNow(wanted); });
}

void OfficeNetworkDialog::saveNow(const QByteArray& wanted)
{
    const auto file = std::make_shared<Handover>(wanted);
    if (!file->ready()) {
        setMessage(t("Not saved: there is no room for a temporary file.", "Не сохранено: не удалось создать временный файл."), "error");
        return;
    }
    // The file waits in a folder of the account, where any program of the
    // account can put another one while the system asks.
    run(QStringList{QStringLiteral("--office-policy-install"), file->path()} + numbered(wanted), wanted, false,
        [this, file, wanted] { return m_backend.installed() == wanted; },
        [file, wanted] { return OfficeNetwork::readFile(file->path()) != wanted; });
}

void OfficeNetworkDialog::putBack()
{
    if (m_locked || m_busy || !m_brought || findChild<QMessageBox*>()) return;
    const auto after = OfficeNetwork::wishesOf(*m_brought, m_now);
    if (!after || !after->opens) return putBackNow();
    askFirst(QStringLiteral("officePutBack"), t("Put back the installer's file?", "Вернуть файл из установщика?"), t("Put back", "Вернуть"), *after,
        [this] { putBackNow(); });
}

void OfficeNetworkDialog::askFirst(const QString& name, const QString& what, const QString& yes, const Office::Wishes& after, const std::function<void()>& goOn)
{
    auto question = new QMessageBox(QMessageBox::Warning, windowTitle(), what, QMessageBox::NoButton, this);
    question->setObjectName(name + QLatin1String("Question"));
    question->setAttribute(Qt::WA_DeleteOnClose);
    question->setInformativeText(OfficeNetwork::modeInWords(after, m_now).join(QLatin1Char(' ')));
    const auto agree = question->addButton(yes, QMessageBox::AcceptRole);
    agree->setObjectName(name + QLatin1String("Yes"));
    const auto no = question->addButton(t("Cancel", "Отмена"), QMessageBox::RejectRole);
    no->setObjectName(name + QLatin1String("No"));
    question->setDefaultButton(no);
    question->setEscapeButton(no);
    connect(question, &QMessageBox::buttonClicked, this, [agree, goOn](QAbstractButton* clicked) { if (clicked == agree) goOn(); });
    question->open();
}

void OfficeNetworkDialog::putBackNow()
{
    if (m_locked || m_busy || !m_brought) return;
    // The copy the window has read and described, and no other an installer may bring meanwhile.
    run(QStringList{QStringLiteral("--office-policy-reset")} + numbered(*m_brought), *m_brought, true,
        [this] { return m_backend.installed() == m_brought; }, [this] { return m_backend.brought() != m_brought; });
}

void OfficeNetworkDialog::run(const QStringList& arguments, const QByteArray& file, bool putBack, const std::function<bool()>& inPlace, const std::function<bool()>& exchanged)
{
    using AdministratorCommand::Result;
    setBusy(true);
    setMessage(t("Waiting for the administrator's consent…", "Ждём разрешения администратора…"), "muted");
    auto watcher = new QFutureWatcher<Result>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, file, putBack, inPlace, exchanged] {
        watcher->deleteLater();
        const auto result = watcher->result();
        setBusy(false);
        edited();
        // "Yes" is also said when a newer file is there and stays.
        if (result.kind == Result::Done && inPlace()) {
            m_news = OfficeNetwork::newsInWords(file, m_now, putBack);
            return accept();
        }
        QString why;
        if (result.kind == Result::Cancelled) why = t("Not saved: the rights of an administrator are needed.", "Не сохранено: нужны права администратора.");
        else if (result.kind == Result::Failed) why = t("Not saved: the administrator could not be asked. Is the program installed completely?",
            "Не сохранено: не удалось запросить права администратора. Программа установлена полностью?");
        // Not "not saved": a file is in force that did not come from here.
        else if (m_backend.installed() != m_installed) why = t("Another file is installed now, not the one in this window. Open this window again.",
            "Теперь установлен другой файл, не тот, что в этом окне. Откройте это окно заново.");
        // Looked at here: Windows hands over only yes or no.
        else if (exchanged()) why = putBack
            ? t("Not put back: an installer has brought another file meanwhile. Open this window again.",
                "Не возвращён: установщик за это время принёс другой файл. Откройте это окно заново.")
            : t("Not saved: the file was exchanged while the system asked for the rights. The installed file is as it was.",
                "Не сохранено: файл подменили, пока система спрашивала права. Установленный файл остался прежним.");
        else why = t("The file was not accepted.", "Файл не принят.") + (result.output.isEmpty() ? QString() : QLatin1Char(' ') + result.output);
        setMessage(why, "error");
    });
    // "inPlace" keeps the file until the command has ended, also without this window.
    watcher->setFuture(QtConcurrent::run([command = m_backend.command, arguments, window = quintptr(effectiveWinId()), cancelled = m_cancelled, inPlace] {
        return command(arguments, window, cancelled.get());
    }));
}

void OfficeNetworkDialog::reject()
{
    if (!m_busy) QDialog::reject();
}
