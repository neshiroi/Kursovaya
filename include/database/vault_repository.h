#pragma once

#include "auth/password_change.h"
#include "database/database_connection.h"
#include <QSqlQuery>

class VaultRepository final {
public:
    using Status = AuthManager::Status;

    struct Version {
        qint64 id = 0;
        qint64 revision = 0;
        QByteArray checksum;

        bool operator==(const Version &other) const;
    };

    struct Snapshot {
        Version version;
        VaultCredentials credentials;
        int failures = 0;
        int remainingSeconds = 0;

        ~Snapshot();
    };

    struct Result {
        Status status = Status::Unavailable;
        Version version{};
        int remainingSeconds = 0;
    };

    using Create = std::function<PasswordChange::Result(qint64)>;
    using Verify = std::function<PasswordChange::Result(const Snapshot &)>;
    using Active = std::function<bool()>;

    explicit VaultRepository(DatabaseConnection::Options options);

    Status load(Snapshot &snapshot) const;
    Status check(const Version &expected, qint64 *serial = nullptr) const;
    using Populate = std::function<bool(QSqlDatabase &, qint64)>;
    Result create(const Create &prepare, const Active &active, const Populate &populate = {}) const;
    Result attempt(const Version *expected, const Verify &verify, const Active &active) const;

private:
    using Transaction = std::function<Result(QSqlDatabase &, QSqlQuery &)>;
    Result transact(const Transaction &operation, const Active &active) const;

    DatabaseConnection::Options options;
};
