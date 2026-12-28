#include "NewProfileDialog.h"
#include "Lang.h"
#include "ui_NewProfileDialog.h"

#include "VpnProtocolModel.h"

#include "server_storage.h"

#include <QPushButton>
#include <OcSettings.h>
#include <QUrl>

#include <memory>

NewProfileDialog::NewProfileDialog(QWidget* parent)
    : QDialog(parent)
    , ui(new Ui::NewProfileDialog)
{
    ui->setupUi(this);
    VpnProtocolModel* model = new VpnProtocolModel(this);
    ui->protocolComboBox->setModel(model);

    using Lang::t;
    setWindowTitle(t("New server", "Новый сервер"));
    ui->labelGateway->setText(t("Address", "Адрес"));
    ui->lineEditGateway->setPlaceholderText(QStringLiteral("vpn.example.com"));
    ui->lineEditGateway->setToolTip(t(
        "The address of the VPN server from your administrator. A port and a group can be added like this: vpn.example.com:8443/group.",
        "Адрес VPN-сервера, который дал администратор. Порт и группу можно указать так: vpn.example.com:8443/group."));
    ui->labelName->setText(t("Name", "Название"));
    ui->lineEditName->setPlaceholderText(t("How the server appears in the list", "Как сервер называется в списке"));
    ui->lineEditName->setToolTip(t("Taken from the address. You can type any name that is convenient for you.",
        "Берётся из адреса. Можно вписать любое удобное вам название."));
    ui->labelProblem->setProperty("role", "error");
    ui->labelProblem->hide();
    ui->protocolLabel->setText(t("Connection type", "Тип подключения"));
    ui->protocolComboBox->setToolTip(t(
        "Automatic: IKEv2 first, and when it does not get through, OpenConnect. Choose another type only if the administrator named it.",
        "Автоматически: сначала IKEv2, а если он не проходит — OpenConnect. Другой тип выбирайте, только если его назвал администратор."));
    ui->labelNote->setText(t("Everything else can be changed later in the server settings.",
        "Всё остальное можно изменить позже в настройках сервера."));
    ui->buttonBox->button(QDialogButtonBox::Save)->setText(t("Save", "Сохранить"));
    ui->buttonBox->button(QDialogButtonBox::Cancel)->setText(t("Cancel", "Отмена"));
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setText(t("Save and connect", "Сохранить и подключиться"));
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setDefault(true);

    ui->buttonBox->button(QDialogButtonBox::Save)->setEnabled(false);
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setEnabled(false);
}

NewProfileDialog::~NewProfileDialog()
{
    delete ui;
}

void NewProfileDialog::setQuickConnect()
{
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setEnabled(true);
    ui->buttonBox->button(QDialogButtonBox::Save)->setVisible(false);
    ui->protocolComboBox->setFocus();
    this->quick_connect = true;
}

QString NewProfileDialog::urlToName(const QUrl & url)
{
    if (url.port(443) == 443)
        return url.host();
    else
        return (url.host() + tr(":%1").arg(url.port(443)));
}

QUrl NewProfileDialog::typedGateway(const QString& text)
{
    // Without the scheme QUrl takes "vpn.example.com" for a path, and
    // "vpn.example.com:8443" for a scheme.
    const auto typed = text.trimmed();
    const QUrl url(typed.contains(QStringLiteral("://")) ? typed : QStringLiteral("https://") + typed, QUrl::StrictMode);
    return url.isValid() && url.scheme() == QLatin1String("https") && !url.host().isEmpty() ? url : QUrl();
}

bool NewProfileDialog::nameTaken(const QString& name)
{
    return OcSettings().contains(QStringLiteral("server:%1/server").arg(name));
}

QString NewProfileDialog::suggestedName(const QString& text)
{
    const auto url = typedGateway(text);
    if (url.isEmpty()) return {};
    const auto name = urlToName(url);
    auto free = name;
    for (int number = 2; nameTaken(free); ++number) free = QStringLiteral("%1 (%2)").arg(name).arg(number);
    return free;
}

void NewProfileDialog::setUrl(QUrl & url)
{
    ui->lineEditGateway->setText(url.toString());
}

QString NewProfileDialog::getNewProfileName() const
{
    return ui->lineEditName->text().trimmed();
}

void NewProfileDialog::changeEvent(QEvent* e)
{
    QDialog::changeEvent(e);
    switch (e->type()) {
    case QEvent::LanguageChange:
        ui->retranslateUi(this);
        break;
    default:
        break;
    }
}

void NewProfileDialog::on_lineEditName_textEdited(const QString& text)
{
    // Whoever empties the field gets the name of the address back.
    own_name = !text.trimmed().isEmpty();
    if (!own_name) ui->lineEditName->setPlaceholderText(suggestedName(ui->lineEditGateway->text()));
    updateButtons();
}

void NewProfileDialog::on_lineEditGateway_textChanged(const QString& text)
{
    if (!own_name) ui->lineEditName->setText(suggestedName(text));
    updateButtons();
}

void NewProfileDialog::updateButtons()
{
    using Lang::t;
    const auto address = ui->lineEditGateway->text().trimmed(), name = getNewProfileName();
    QString problem;
    // Nothing is said about an address that is still being typed.
    const bool begun = QStringLiteral("https://").startsWith(address, Qt::CaseInsensitive);
    const bool valid = !typedGateway(address).isEmpty();
    if (!valid && !begun) problem = t("This is not the address of a VPN server. Example: vpn.example.com", "Это не похоже на адрес VPN-сервера. Пример: vpn.example.com");
    else if (name.contains(QLatin1Char('/')) || name.contains(QLatin1Char('\\'))) problem = t("The name must not contain slashes.", "В названии не должно быть косой черты.");
    else if (own_name && nameTaken(name)) problem = t("A server with this name already exists.", "Сервер с таким названием уже есть.");
    ui->labelProblem->setText(problem);
    ui->labelProblem->setVisible(!problem.isEmpty());

    const bool ready = valid && problem.isEmpty();
    ui->buttonBox->button(QDialogButtonBox::Save)->setEnabled(ready);
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setEnabled(ready);
}

void NewProfileDialog::on_buttonBox_clicked(QAbstractButton* button)
{
    if (quick_connect == false && ui->buttonBox->standardButton(button) == QDialogButtonBox::SaveAll) {
        emit connect();
    }
}

void NewProfileDialog::on_buttonBox_accepted()
{
    if (getNewProfileName().isEmpty()) ui->lineEditName->setText(suggestedName(ui->lineEditGateway->text()));
    auto ss{ std::make_unique<StoredServer>() };
    ss->set_label(getNewProfileName());
    ss->set_server_gateway(ui->lineEditGateway->text().trimmed());
    ss->set_protocol_name(ui->protocolComboBox->currentData(ROLE_PROTOCOL_NAME).toString());
    ss->save();

    accept();
}
