#pragma once

#include "models/account_summary.h"

#include <QDialog>
#include <QString>

class QPushButton;
class QLineEdit;
class QCheckBox;
class QComboBox;
class QTimer;
class QLabel;
class QMimeData;

class AddAccountDialog : public QDialog {
public:
    explicit AddAccountDialog(QWidget *parent = nullptr);
    explicit AddAccountDialog(const AccountSummary &record,
                              QWidget *parent = nullptr);

    ~AddAccountDialog() override;

    QString serviceName() const;
    QString username() const;
    void showFavorite(bool checked);
    void enableGeneration(OtpType preferred = OtpType::TOTP);
    bool fromQr() const { return qrMode; }
    void correctCounter(quint64 minimum, QString secret);
    quint64 counter() const { return nextCounter; }
    bool automatic() const { return generated; }
    void warnDuplicates(const QList<AccountSummary> &others) { existing = others; }
    bool favorite() const;
    bool replacesSecret() const;
    QString takeSecret();
    OtpType otpType() const;
    OtpProfile profile() const { return parameters; }
    QString category() const { return groupName; }
    void enableOptions(const QStringList &names);

private:
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    bool eventFilter(QObject *target,QEvent *event) override;
    void importQr(const QMimeData *mime, const QString &path = {});
    void done(int result) override;
    void changeEvent(QEvent *event) override;
    void maskSecret();
    void clearSecret();

    void editOptions();
    void updateOptions();
    QPushButton *options;
    OtpProfile parameters;
    QStringList groups;
    QString groupName;
    bool qrMode = false;
    quint64 nextCounter = 0;
    QLineEdit *counterEdit = nullptr;
    QLabel *qrStatus = nullptr;
    bool generated = false;
    qint64 editing = 0;
    QList<AccountSummary> existing;
    QString acceptedSecret;
    QLineEdit *nameEdit;
    QLineEdit *usernameEdit;
    QLineEdit *secretEdit;
    QTimer *revealTimer;
    QComboBox *typeCombo;
    QCheckBox *replaceSecret;
    QCheckBox *star = nullptr;
};
