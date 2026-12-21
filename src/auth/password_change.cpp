#include "auth/password_change.h"
#include "auth/key_manager.h"
#include "core/sensitive_data.h"

#include <QtConcurrentRun>

#include <memory>
#include <utility>

namespace {

using Status = AuthManager::Status;

struct Inputs {
    VaultCredentials current;
    QString oldPassword;
    QString newPassword;
    QString confirmation;

    ~Inputs()
    {
        clearSensitive(oldPassword);
        clearSensitive(newPassword);
        clearSensitive(confirmation);
        clearSensitive(current.passwordHash);
    }
};

Status translate(KeyManager::Result result)
{
    switch (result) {
    case KeyManager::Result::Success: return Status::Success;
    case KeyManager::Result::InvalidMetadata: return Status::CorruptData;
    case KeyManager::Result::PasswordMismatch: return Status::WrongPassword;
    case KeyManager::Result::CryptoError: return Status::CryptoError;
    case KeyManager::Result::RandomError: return Status::RandomError;
    }
    return Status::CryptoError;
}

}

PasswordChange::Result PasswordChange::prepareInWorker(qint64 vaultId, const VaultCredentials &current,
                                                        const QString &oldPassword, const QString &newPassword,
                                                        const QString &confirmation)
{
    if (oldPassword.isEmpty() || !oldPassword.isValidUtf16() || !AuthManager::validateNewPassword(newPassword))
        return {Status::InvalidPassword, std::nullopt};
    if (newPassword != confirmation)
        return {Status::ConfirmationMismatch, std::nullopt};

    KeyManager::Result status;
    auto next = KeyManager::rewrap(vaultId, current, oldPassword, newPassword, current.kdf, &status);
    return {translate(status), std::move(next)};
}

QFuture<PasswordChange::Result> PasswordChange::prepare(qint64 vaultId, VaultCredentials current,
                                                        QString oldPassword, QString newPassword,
                                                        QString confirmation)
{
    auto inputs = std::make_unique<Inputs>();
    inputs->current = std::move(current);
    inputs->oldPassword = std::move(oldPassword);
    inputs->newPassword = std::move(newPassword);
    inputs->confirmation = std::move(confirmation);

    return QtConcurrent::run([vaultId, inputs = std::move(inputs)]() mutable -> Result {
        const auto data = std::move(inputs);
        return prepareInWorker(vaultId, data->current, data->oldPassword, data->newPassword, data->confirmation);
    });
}
