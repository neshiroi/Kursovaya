#include "ui/auth_dialog.h"
#include "database/migration_service.h"
#include "core/sensitive_data.h"

#include "ui/theme.h"
#include "ui/session_monitor.h"
#include <QCheckBox>
#include <QEvent>
#include <QFutureWatcher>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScopeGuard>
#include <QTimer>
#include <QVBoxLayout>
#include <QtConcurrentRun>

#include <utility>

namespace {
QString takeInput(QLineEdit *field)
{
    QString value = field->text();
    field->setText({});
    return value;
}
}

AuthDialog::AuthDialog(bool initialSetup, AuthManager &manager, QWidget *parent)
    : QDialog(parent), firstRun(initialSetup), authManager(manager)
{
    setWindowTitle(firstRun ? "Первоначальная настройка KeyForge" : "Вход в KeyForge");
    UiStyle::heading(*this, firstRun ? "Создание мастер-пароля" : "Вход в KeyForge");
    setFixedWidth(448);
    auto *layout = static_cast<QVBoxLayout *>(this->layout());

    prompt = firstRun ? "Придумайте пароль длиной не менее 8 символов."
                      : "Для доступа к хранилищу введите свой пароль.";
    messageLabel = new QLabel(this);
    messageLabel->setObjectName("authStatus");
    messageLabel->setTextFormat(Qt::PlainText);
    messageLabel->setWordWrap(true);
    layout->addWidget(messageLabel);

    passwordEdit = new QLineEdit(this);
    passwordEdit->setPlaceholderText("Пароль");
    passwordEdit->setEchoMode(QLineEdit::Password);
    layout->addWidget(passwordEdit);

    confirmEdit = new QLineEdit(this);
    confirmEdit->setPlaceholderText("Повторите пароль");
    confirmEdit->setEchoMode(QLineEdit::Password);
    if (firstRun)
        layout->addWidget(confirmEdit);
    else
        confirmEdit->hide();

    showPassword = new QCheckBox("Показать пароль", this);
    layout->addWidget(showPassword);
    auto *maskTimer = new QTimer(this);
    maskTimer->setSingleShot(true);
    connect(maskTimer, &QTimer::timeout, this, [this] { showPassword->setChecked(false); });
    connect(showPassword, &QCheckBox::toggled, this, [this, maskTimer](bool visible) {
        const auto mode = visible ? QLineEdit::Normal : QLineEdit::Password;
        passwordEdit->setEchoMode(mode);
        confirmEdit->setEchoMode(mode);
        if (visible)
            maskTimer->start(5000);
        else
            maskTimer->stop();
    });

    submitButton = new QPushButton(firstRun ? "Создать пароль" : "Войти", this);
    submitButton->setObjectName("authSubmit");
    submitButton->setStyleSheet("QPushButton { background: #7948E5; color: white; } QPushButton:hover { background: #8B5CF6; } QPushButton:disabled { background: #515665; }");
    submitButton->setDefault(true);
    layout->addWidget(submitButton);
    connect(submitButton, &QPushButton::clicked, this, &AuthDialog::submit);

    auto *cancel = new QPushButton("Отмена", this);
    cancel->setAutoDefault(false);
    layout->addWidget(cancel);
    connect(cancel, &QPushButton::clicked, this, &QDialog::reject);

    countdown = new QTimer(this);
    countdown->setInterval(100);
    connect(countdown, &QTimer::timeout, this, &AuthDialog::updateControls);
    updateControls();
}

AuthDialog::AuthDialog(bool initialSetup, AuthManager &files, VaultSession &session,
                       DatabaseConnection::Options options, bool migrate, int delay)
    : AuthDialog(initialSetup, files)
{
    vault = &session;
    connect(new SessionMonitor(this),&SessionMonitor::locked,this,[this] {
        if (!isVisible()) return;
        clearInputs();
        vault->lock();
    });
    config = std::move(options);
    deadline.setRemainingTime(delay * 1000);
    if (migrate) {
        oldPassword = new QLineEdit(this);
        oldPassword->setPlaceholderText("Прежний пароль файлов");
        oldPassword->setEchoMode(QLineEdit::Password);
        static_cast<QVBoxLayout *>(layout())->insertWidget(3, oldPassword);
        findChild<QLabel *>("heading")->setText("Перенос аккаунтов");
        setWindowTitle("Перенос аккаунтов");
        setTabOrder(oldPassword, passwordEdit);
        oldPassword->setFocus();
        passwordEdit->setPlaceholderText("Пароль хранилища и защищённой копии");
        submitButton->setText("Создать копию и перенести");
        prompt = "Введите прежний пароль и дважды пароль для базы и копии. Исходные файлы сохранятся.";
    }
    updateControls();
}

AuthDialog::~AuthDialog()
{
    cancelRequest();
}

void AuthDialog::showEvent(QShowEvent *event)
{
    QDialog::showEvent(event);
    updateControls();
}

void AuthDialog::changeEvent(QEvent *event)
{
    if (event->type() == QEvent::ActivationChange && !isActiveWindow())
        showPassword->setChecked(false);
    QDialog::changeEvent(event);
}

void AuthDialog::clearInputs()
{
    showPassword->setChecked(false);
    if (oldPassword) {
        QString old = takeInput(oldPassword);
        clearSensitive(old);
    }
    QString password = takeInput(passwordEdit);
    QString confirmation = takeInput(confirmEdit);
    clearSensitive(password);
    clearSensitive(confirmation);
}

void AuthDialog::cancelRequest()
{
    countdown->stop();
    if (vault && busy) {
        busy = false;
        vault->lock();
    }
    if (pending) {
        authManager.cancel(pending);
        pending.reset();
    }
    clearInputs();
}

void AuthDialog::done(int result)
{
    if (busy && oldPassword)
        return;
    if (result == Accepted && !authorized)
        return;
    authorized = false;
    cancelRequest();
    QDialog::done(result);
}

void AuthDialog::updateControls()
{
    const int remaining = vault ? static_cast<int>((deadline.remainingTime() + 999) / 1000)
                                : firstRun ? 0 : authManager.remainingSeconds();
    const bool ready = !busy && !pending && remaining == 0;
    const bool focus = ready && !passwordEdit->isEnabled();
    passwordEdit->setEnabled(ready);
    if (oldPassword)
        oldPassword->setEnabled(ready);
    confirmEdit->setEnabled(firstRun && ready);
    showPassword->setEnabled(ready);
    submitButton->setEnabled(ready);

    if (remaining > 0) {
        messageLabel->setText(QString("Неверный мастер-пароль. Повторите вход через %1 сек.").arg(remaining));
        if (!countdown->isActive())
            countdown->start();
    } else {
        countdown->stop();
        messageLabel->setText((busy || pending) ? (firstRun ? "Создаём хранилище…" : "Проверяем пароль…")
                                       : prompt);
        if (focus)
            passwordEdit->setFocus();
    }
}

void AuthDialog::submit()
{
    if (busy || pending || !submitButton->isEnabled() || (!vault && !firstRun && authManager.remainingSeconds() > 0))
        return;

    showPassword->setChecked(false);
    QString password = passwordEdit->text();
    const auto wipe = qScopeGuard([&] { clearSensitive(password); });
    if (password.isEmpty()) {
        messageLabel->setText("Введите пароль.");
        return;
    }

    if (firstRun) {
        QString error;
        if (!AuthManager::validateNewPassword(password, &error)) {
            messageLabel->setText(error);
            return;
        }
        if (password != confirmEdit->text()) {
            messageLabel->setText(AuthManager::message(AuthManager::Status::ConfirmationMismatch));
            QString confirmation = takeInput(confirmEdit);
            clearSensitive(confirmation);
            confirmEdit->setFocus();
            return;
        }
    }

    if (vault) {
        using Status = AuthManager::Status;
        QString old = oldPassword ? takeInput(oldPassword) : QString{};
        auto confirmation = takeInput(confirmEdit);
        clearInputs();
        busy = true;
        updateControls();
        auto *watcher = new QFutureWatcher<VaultSession::Outcome>(this);
        connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher] {
            watcher->deleteLater();
            if (!busy)
                return;
            busy = false;
            const auto outcome = watcher->result();
            if (outcome.status == Status::Success && vault->isCurrent(outcome) && vault->isUnlocked()) {
                authorized = true;
                accept();
                return;
            }
            prompt = AuthManager::message(outcome.status);
            deadline.setRemainingTime(outcome.remainingSeconds * 1000);
            updateControls();
        });
        if (oldPassword) {
            clearSensitive(confirmation);
            watcher->setFuture(QtConcurrent::run([this, previous = std::move(old),
                                                   next = std::move(password)]() mutable {
                const auto clear = qScopeGuard([&] { clearSensitive(previous); clearSensitive(next); });
                QString backup;
                const auto result = MigrationService::transfer(config, authManager, previous, next, backup);
                if (result != Status::Success)
                    return VaultSession::Outcome{result, authManager.remainingSeconds()};
                return vault->unlock(next).result();
            }));
        } else {
            watcher->setFuture(firstRun ? vault->create(std::move(password), std::move(confirmation))
                                        : vault->unlock(std::move(password)));
        }
        return;
    }
    clearInputs();
    const auto status = authManager.begin(firstRun, std::move(password), pending);
    if (status != AuthManager::Status::Success) {
        prompt = AuthManager::message(status);
        updateControls();
        return;
    }

    updateControls();
    auto *watcher = new QFutureWatcher<void>(this);
    const auto request = pending;
    connect(watcher, &QFutureWatcher<void>::finished, this, [this, watcher, request] {
        watcher->deleteLater();
        if (request != pending)
            return;
        const auto result = authManager.finish(request);
        pending.reset();
        if (result == AuthManager::Status::Success) {
            authorized = true;
            accept();
            return;
        }
        prompt = AuthManager::message(result);
        updateControls();
    });
    watcher->setFuture(QtConcurrent::run([request] { AuthManager::calculate(request); }));
}

void AuthDialog::setLocked(bool changed)
{
    setWindowTitle("KeyForge заблокирован");
    findChild<QLabel *>("heading")->setText("Хранилище заблокировано");
    prompt = changed ? "Пароль изменён. Введите новый мастер-пароль."
                     : "Введите мастер-пароль, чтобы продолжить.";
    submitButton->setText("Разблокировать");
    updateControls();
}
