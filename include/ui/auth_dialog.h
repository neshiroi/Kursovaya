#pragma once

#include "auth/auth_manager.h"

#include "auth/vault_session.h"
#include <QDialog>
#include <QDeadlineTimer>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTimer;

class AuthDialog : public QDialog {
public:
    explicit AuthDialog(bool firstRun, AuthManager &authManager, QWidget *parent = nullptr);
    AuthDialog(bool firstRun, AuthManager &files, VaultSession &session,
               DatabaseConnection::Options options, bool migrate, int delay = 0);
    ~AuthDialog() override;

    void setLocked(bool changed);
    void done(int result) override;

private:
    void showEvent(QShowEvent *event) override;
    void changeEvent(QEvent *event) override;
    void submit();
    void updateControls();
    void clearInputs();
    void cancelRequest();

    VaultSession *vault = nullptr;
    DatabaseConnection::Options config;
    QLineEdit *oldPassword = nullptr;
    bool busy = false;
    QDeadlineTimer deadline{0};

    const bool firstRun;
    AuthManager &authManager;
    AuthManager::Request pending;
    bool authorized = false;
    QString prompt;

    QLineEdit *passwordEdit;
    QLineEdit *confirmEdit;
    QLabel *messageLabel;
    QPushButton *submitButton;
    QCheckBox *showPassword;
    QTimer *countdown;
};
