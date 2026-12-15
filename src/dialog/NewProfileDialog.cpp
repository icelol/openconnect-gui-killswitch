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
    ui->lineEditName->setToolTip(t("Any name that is convenient for you.", "Любое удобное вам название."));
    ui->checkBoxCustomize->setText(t("Own name", "Своё название"));
    ui->protocolLabel->setText(t("VPN type", "Тип VPN"));
    ui->protocolComboBox->setToolTip(t(
        "The equipment your organisation uses. If you do not know, keep Cisco AnyConnect.",
        "Какое оборудование стоит в вашей организации. Если не знаете — оставьте Cisco AnyConnect."));
    ui->labelNote->setText(t("Everything else can be changed later in the server settings.",
        "Всё остальное можно изменить позже в настройках сервера."));
    ui->buttonBox->button(QDialogButtonBox::Save)->setText(t("Save", "Сохранить"));
    ui->buttonBox->button(QDialogButtonBox::Cancel)->setText(t("Cancel", "Отмена"));
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setText(t("Save and connect", "Сохранить и подключиться"));
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setDefault(true);

    ui->buttonBox->button(QDialogButtonBox::Save)->setEnabled(false);
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setEnabled(false);

    quick_connect = false;
}

NewProfileDialog::~NewProfileDialog()
{
    delete ui;
}

void NewProfileDialog::setQuickConnect()
{
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setEnabled(true);
    ui->buttonBox->button(QDialogButtonBox::Save)->setVisible(false);
    ui->checkBoxCustomize->setVisible(false);
    ui->protocolComboBox->setFocus();
    this->quick_connect = true;
}

QString NewProfileDialog::urlToName(QUrl & url)
{
    if (url.port(443) == 443)
        return url.host();
    else
        return (url.host() + tr(":%1").arg(url.port(443)));
}

void NewProfileDialog::updateName(QUrl & url)
{
    ui->lineEditName->setText(urlToName(url));
}

void NewProfileDialog::setUrl(QUrl & url)
{
    updateName(url);
    ui->lineEditGateway->setText(url.toString());
}

QString NewProfileDialog::getNewProfileName() const
{
    return ui->lineEditName->text();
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

void NewProfileDialog::on_checkBoxCustomize_toggled(bool checked)
{
    if (checked == false) {
        QUrl url = QUrl::fromUserInput(ui->lineEditGateway->text());
        if (url.isValid()) {
            updateName(url);
        }

        ui->lineEditGateway->setFocus();
    } else {
        ui->lineEditName->setFocus();
    }
}

void NewProfileDialog::on_lineEditName_textChanged(const QString&)
{
    if (quick_connect == false)
        updateButtons();
}

void NewProfileDialog::on_lineEditGateway_textChanged(const QString& text)
{
    QUrl url(text, QUrl::StrictMode);
    if (ui->checkBoxCustomize->isChecked() == false && (url.isValid() || text.isEmpty())) {
        updateName(url);
    }

    updateButtons();
}

#define PREFIX "server:"
void NewProfileDialog::updateButtons()
{
    bool enableButtons{ false };
    if (ui->lineEditName->text().isEmpty() == false && ui->lineEditGateway->text().isEmpty() == false) {

        enableButtons = true;

        // TODO: refactor this too :/
        OcSettings settings;
        for (const auto& key : settings.allKeys()) {
            if (key.startsWith(PREFIX) && key.endsWith("/server")) {
                QString str{ key };
                str.remove(0, sizeof(PREFIX) - 1); /* remove prefix */
                str.remove(str.size() - 7, 7); /* remove /server suffix */
                if (str == ui->lineEditName->text()) {
                    enableButtons = false;
                    break;
                }
            }
        }
    }

    ui->buttonBox->button(QDialogButtonBox::Save)->setEnabled(enableButtons);
    ui->buttonBox->button(QDialogButtonBox::SaveAll)->setEnabled(enableButtons);
}

void NewProfileDialog::on_buttonBox_clicked(QAbstractButton* button)
{
    if (quick_connect == false && ui->buttonBox->standardButton(button) == QDialogButtonBox::SaveAll) {
        emit connect();
    }
}

void NewProfileDialog::on_buttonBox_accepted()
{
    auto ss{ std::make_unique<StoredServer>() };
    ss->set_label(ui->lineEditName->text());
    ss->set_server_gateway(ui->lineEditGateway->text());
    ss->set_protocol_name(ui->protocolComboBox->currentData(ROLE_PROTOCOL_NAME).toString());
    ss->save();

    accept();
}
