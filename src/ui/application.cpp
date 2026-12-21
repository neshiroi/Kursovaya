#include "ui/application.h"
#include "ui/dashboard.h"
#include "ui/theme.h"
#include <QTimer>
#include "ui/auth_dialog.h"
#include "auth/auth_manager.h"

#include "database/postgres_repository.h"
#include <QFutureWatcher>
#include <QProgressDialog>
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFileDevice>
#include <QMessageBox>
#include <QLockFile>

int runApplication(QApplication &app, const DatabaseConnection::Options &config, const QString &dataDirectory,
                   const PrepareStorage &prepare)
{
    if (dataDirectory.isEmpty() || !QDir().mkpath(dataDirectory)) {
        QMessageBox::critical(
            nullptr,
            "Ошибка",
            "Не удалось создать каталог данных приложения."
        );
        return 1;
    }

    const QFileDevice::Permissions directoryPermissions =
        QFileDevice::ReadOwner |
        QFileDevice::WriteOwner |
        QFileDevice::ExeOwner;

    if (!QFile::setPermissions(dataDirectory, directoryPermissions)) {
        QMessageBox::critical(
            nullptr,
            "Ошибка безопасности",
            "Не удалось ограничить права доступа к каталогу данных."
        );
        return 1;
    }

    QLockFile lock(dataDirectory + "/keyforge.lock");
    lock.setStaleLockTime(0);
    if (!lock.tryLock()) {
        QMessageBox::warning(nullptr, "KeyForge",
            lock.error() == QLockFile::LockFailedError
                ? "Хранилище уже открыто. Перейдите в запущенное приложение."
                : "Не удалось заблокировать хранилище для безопасной работы.");
        return 1;
    }

    VaultSession session(config);
    AuthManager files(dataDirectory + "/auth.bin");
    using Status = AuthManager::Status;
    bool returning = false;
    bool changed = false;
    for (;;) {
        QProgressDialog progress("Подключение к локальному хранилищу…", "Отмена", 0, 0);
        QFutureWatcher<VaultSession::Outcome> watcher;
        QObject::connect(&watcher, &QFutureWatcherBase::finished, &progress, &QDialog::accept);
        watcher.setFuture(session.inspect());
        if (progress.exec() != QDialog::Accepted)
            return 0;
        const auto state = watcher.result();
        if (state.status != Status::Success && state.status != Status::Missing) {
            const auto message = !QSqlDatabase::isDriverAvailable("QPSQL")
                ? DatabaseConnection::message(DatabaseConnection::Error::DriverUnavailable)
                : AuthManager::message(state.status);
            if (QMessageBox::warning(nullptr, "Хранилище", message,
                                     QMessageBox::Retry | QMessageBox::Close) == QMessageBox::Retry)
                continue;
            return 1;
        }
        const bool setup = state.status == Status::Missing;
        if (returning && setup) {
            QMessageBox::warning(nullptr,"Хранилище","Хранилище недоступно. Проверьте состояние базы данных.");
            return 1;
        }
        bool migrate = false;
        if (setup) {
            const bool auth = QFile::exists(dataDirectory + "/auth.bin");
            const bool accounts = QFile::exists(files.accountsPath());
            const bool exported = QFile::exists(dataDirectory + "/hotp_accounts.dat");
            if (auth != accounts || (!auth && exported)) {
                QMessageBox::warning(nullptr, "Хранилище", AuthManager::message(Status::Incomplete));
                return 1;
            }
            if (auth) {
                const auto choice = UiStyle::chooseStorage();
                if (choice == UiStyle::FirstRun::Cancel)
                    return 0;
                migrate = choice == UiStyle::FirstRun::Transfer;
            }
        }
        {
            AuthDialog dialog(setup, files, session, config, migrate, state.remainingSeconds);
            if (returning)
                dialog.setLocked(changed);
            if (dialog.exec() != QDialog::Accepted || !session.isUnlocked())
                return 0;
        }
        if (!returning && prepare && !prepare(session))
            return 0;
        Dashboard window(session, config);
        window.onLocked = [&app] { QTimer::singleShot(0, &app, &QApplication::quit); };
        window.show();
        const int result = app.exec();
        if (!window.locked() || window.exiting())
            return result;
        returning = true;
        changed = window.changedPassword();
    }
}
