#pragma once

#include "auth/auth_manager.h"
#include "models/vault_credentials.h"

#include <QFuture>

namespace PasswordChange {

struct Result {
    AuthManager::Status status;
    std::optional<VaultCredentials> credentials;
};

Result prepareInWorker(qint64 vaultId, const VaultCredentials &current, const QString &oldPassword,
                       const QString &newPassword, const QString &confirmation);

QFuture<Result> prepare(qint64 vaultId, VaultCredentials current, QString oldPassword,
                        QString newPassword, QString confirmation);

}
