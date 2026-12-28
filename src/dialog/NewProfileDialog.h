#pragma once

#include <QDialog>
#include <QUrl>

class QAbstractButton;
namespace Ui {
class NewProfileDialog;
}

class NewProfileDialog : public QDialog {
    Q_OBJECT

public:
    explicit NewProfileDialog(QWidget* parent = 0);
    ~NewProfileDialog();
    void setUrl(QUrl &);
    static QString urlToName(const QUrl & url);
    // The gateway in what somebody typed, with or without "https://"; invalid
    // if there is none.
    static QUrl typedGateway(const QString& text);
    // A name for it that no other server has; empty if it is no address.
    static QString suggestedName(const QString& text);
    static bool nameTaken(const QString& name);
    void setQuickConnect();

    QString getNewProfileName() const;

signals:
    void connect();

protected:
    void changeEvent(QEvent* e);

private slots:
    void on_lineEditName_textEdited(const QString& text);
    void on_lineEditGateway_textChanged(const QString& text);

    void on_buttonBox_clicked(QAbstractButton* button);
    void on_buttonBox_accepted();

private:
    void updateButtons();

    Ui::NewProfileDialog* ui;
    bool quick_connect = false;
    bool own_name = false; // typed by the person: it does not follow the address any more
};
