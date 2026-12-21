#pragma once
#include "auth/auth_manager.h"
#include "database/database_connection.h"

class MigrationService final {
public:
    using Status = AuthManager::Status;
    static Status transfer(const DatabaseConnection::Options &options, AuthManager &legacy,
                           const QString &password, const QString &newPassword, QString &backup);
    static bool restore(const QString &path, const QString &password, QByteArray &files);
};
