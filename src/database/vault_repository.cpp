#include "database/vault_repository.h"
#include "auth/password_hasher.h"
#include "core/secret_cipher.h"
#include "core/sensitive_data.h"

#include <QJsonDocument>
#include <QScopeGuard>
#include <QSqlError>
#include <QSqlQuery>

#include <algorithm>
#include <utility>

namespace {

using Status = VaultRepository::Status;
using Snapshot = VaultRepository::Snapshot;
using Result = VaultRepository::Result;
using Error = DatabaseConnection::Error;

Status failure(const QSqlQuery &query)
{
    const QString code = query.lastError().nativeErrorCode();
    if (code == "55P03" || code == "40P01")
        return Status::Busy;
    if (code == "42P01" || code == "42703" || code == "42883")
        return Status::CorruptData;
    return Status::Unavailable;
}

Status readSnapshot(QSqlDatabase &db, Snapshot &snapshot, bool lockRow)
{
    QSqlQuery query(db);
    if (!query.exec("SELECT a.revision,a.metadata_mac,a.imported,op.operation_id,op.vault_id,"
                    "op.account_id,op.proof,op.revision FROM keyforge.accounts a,"
                    "keyforge.account_operations op LIMIT 0"))
        return failure(query);
    QString sql = "SELECT id,auth_revision,auth_checksum,password_hash,salt,encrypted_master_key,"
                  "key_nonce,key_tag,kdf_parameters::text,failed_attempts,"
                  "least(60,greatest(0,ceil(extract(epoch FROM retry_after)-"
                  "extract(epoch FROM clock_timestamp()))))::int,"
                  "auth_checksum=keyforge.credential_checksum(v) FROM keyforge.vaults v LIMIT 2";
    if (lockRow)
        sql += " FOR UPDATE";
    if (!query.exec(sql))
        return failure(query);
    if (!query.next())
        return query.lastError().isValid() ? failure(query) : Status::Missing;

    const auto kdf = KdfParameters::fromJson(QJsonDocument::fromJson(query.value(8).toByteArray()).object());
    if (!kdf || !query.value(11).toBool())
        return Status::CorruptData;
    snapshot.version = {query.value(0).toLongLong(), query.value(1).toLongLong(), query.value(2).toByteArray()};
    auto &credentials = snapshot.credentials;
    credentials.passwordHash = query.value(3).toByteArray();
    credentials.salt = query.value(4).toByteArray();
    credentials.encryptedMasterKey = {query.value(5).toByteArray(), query.value(6).toByteArray(),
                                      query.value(7).toByteArray()};
    credentials.kdf = *kdf;
    snapshot.failures = query.value(9).toInt();
    snapshot.remainingSeconds = query.value(10).toInt();
    const auto &wrapped = credentials.encryptedMasterKey;
    if (snapshot.version.id <= 0 || snapshot.version.revision <= 0 || snapshot.version.checksum.size() != 32
        || credentials.passwordHash.size() != PasswordHasher::HashSize
        || credentials.salt.size() != KdfParameters::SaltSize || wrapped.ciphertext.size() != SecretCipher::KeySize
        || wrapped.nonce.size() != SecretCipher::NonceSize || wrapped.authTag.size() != SecretCipher::TagSize
        || snapshot.failures < 0 || snapshot.failures > static_cast<int>(AuthManager::delays.size())
        || query.next())
        return Status::CorruptData;
    return query.lastError().isValid() ? failure(query) : Status::Success;
}

Result writeCredentials(QSqlQuery &query, qint64 id, const VaultRepository::Version *expected,
                        const VaultCredentials &credentials)
{
    const QString sql = expected
        ? "UPDATE keyforge.vaults SET password_hash=?,salt=?,encrypted_master_key=?,key_nonce=?,"
          "key_tag=?,kdf_parameters=CAST(? AS jsonb),auth_revision=auth_revision+1,"
          "failed_attempts=0,retry_after='-infinity',updated_at=clock_timestamp() "
          "WHERE id=? AND auth_revision=? AND auth_checksum=?"
        : "INSERT INTO keyforge.vaults(password_hash,salt,encrypted_master_key,key_nonce,key_tag,"
          "kdf_parameters,id) VALUES(?,?,?,?,?,CAST(? AS jsonb),?)";
    if (!query.prepare(sql + " RETURNING id,auth_revision,auth_checksum"))
        return {failure(query)};
    query.addBindValue(credentials.passwordHash);
    query.addBindValue(credentials.salt);
    query.addBindValue(credentials.encryptedMasterKey.ciphertext);
    query.addBindValue(credentials.encryptedMasterKey.nonce);
    query.addBindValue(credentials.encryptedMasterKey.authTag);
    query.addBindValue(QString::fromUtf8(QJsonDocument(credentials.kdf.toJson()).toJson(QJsonDocument::Compact)));
    query.addBindValue(id);
    if (expected) {
        query.addBindValue(expected->revision);
        query.addBindValue(expected->checksum);
    }
    if (!query.exec()) {
        if (!expected && query.lastError().nativeErrorCode() == "23505")
            return {Status::AlreadyExists};
        return {Status::SaveError};
    }
    if (!query.next())
        return {Status::Conflict};
    return {Status::Success, {query.value(0).toLongLong(), query.value(1).toLongLong(),
                              query.value(2).toByteArray()}};
}

Result recordAttempt(QSqlQuery &query, const Snapshot &current, bool success)
{
    const int count = success ? 0 : std::min(current.failures + 1, static_cast<int>(AuthManager::delays.size()));
    const int delay = count ? AuthManager::delays[static_cast<size_t>(count - 1)] : 0;
    if (!query.prepare("UPDATE keyforge.vaults SET failed_attempts=?,"
                       "retry_after=clock_timestamp()+make_interval(secs=>CAST(? AS integer)) "
                       "WHERE id=? AND auth_revision=? AND auth_checksum=?"))
        return {failure(query)};
    query.addBindValue(count);
    query.addBindValue(delay);
    query.addBindValue(current.version.id);
    query.addBindValue(current.version.revision);
    query.addBindValue(current.version.checksum);
    if (!query.exec())
        return {Status::SaveError};
    if (query.numRowsAffected() != 1)
        return {Status::Conflict};
    return {success ? Status::Success : Status::WrongPassword, current.version, delay};
}

}

VaultRepository::VaultRepository(DatabaseConnection::Options config)
    : options(std::move(config))
{
    options.role = DatabaseConnection::Role::Application;
}

bool VaultRepository::Version::operator==(const Version &other) const
{
    return id == other.id && revision == other.revision && PasswordHasher::matches(checksum, other.checksum);
}

VaultRepository::Snapshot::~Snapshot()
{
    clearSensitive(credentials.passwordHash);
}

VaultRepository::Status VaultRepository::load(Snapshot &snapshot) const
{
    clearSensitive(snapshot.credentials.passwordHash);
    snapshot = {};
    Status status = Status::Unavailable;
    DatabaseConnection::run(options, [&](QSqlDatabase &db) {
        status = readSnapshot(db, snapshot, false);
        return Error::None;
    });
    if (status != Status::Success) {
        clearSensitive(snapshot.credentials.passwordHash);
        snapshot = {};
    }
    return status;
}

VaultRepository::Status VaultRepository::check(const Version &expected, qint64 *serial) const
{
    if (serial)
        *serial = 0;
    Status status = Status::Unavailable;
    DatabaseConnection::run(options, [&](QSqlDatabase &db) {
        QSqlQuery query(db);
        const QString column = serial ? "nextval('keyforge.encryption_number')" : "1";
        if (!query.prepare("SELECT " + column + " FROM keyforge.vaults v WHERE id=? AND auth_revision=? "
                           "AND auth_checksum=? AND auth_checksum=keyforge.credential_checksum(v)"))
            return Error::ConnectionFailed;
        query.addBindValue(expected.id);
        query.addBindValue(expected.revision);
        query.addBindValue(expected.checksum);
        if (!query.exec())
            return Error::ConnectionFailed;
        if (!query.next()) {
            status = query.lastError().isValid() ? Status::Unavailable : Status::Conflict;
        } else if (query.value(0).toLongLong() > 0) {
            if (serial)
                *serial = query.value(0).toLongLong();
            status = Status::Success;
        }
        return Error::None;
    });
    return status;
}

VaultRepository::Result VaultRepository::transact(const Transaction &operation, const Active &active) const
{
    Result result;
    const auto error = DatabaseConnection::run(options, [&](QSqlDatabase &db) {
        if (!db.transaction())
            return Error::ConnectionFailed;
        QSqlQuery write(db);
        auto rollback = qScopeGuard([&] { db.rollback(); });
        {
            QSqlQuery query(db);
            if (!query.exec("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                || !query.exec("SET LOCAL lock_timeout = '3s'")
                || !query.exec("SET LOCAL idle_in_transaction_session_timeout = '30s'")
                || !query.exec("SET LOCAL statement_timeout = '10s'"))
                return Error::ConnectionFailed;
        }
        if (!active()) {
            result = {Status::Cancelled};
            return Error::None;
        }
        result = operation(db, write);
        if (!active()) {
            result = {Status::Cancelled};
            return Error::None;
        }
        if (result.status != Status::Success && result.status != Status::WrongPassword
            && result.status != Status::Delayed)
            return Error::None;
        rollback.dismiss();
        return db.commit() ? Error::None : Error::CommitUnknown;
    });
    if (error == Error::CommitUnknown)
        return {Status::CommitUnknown, result.version};
    return result;
}

VaultRepository::Result VaultRepository::create(const Create &prepare, const Active &active,
                                                  const Populate &populate) const
{
    const auto result = transact([&](QSqlDatabase &db, QSqlQuery &write) -> Result {
        QSqlQuery query(db);
        if (!query.exec("SELECT pg_advisory_xact_lock(1262900047,2)") || !query.next())
            return {failure(query)};
        Snapshot current;
        const auto status = readSnapshot(db, current, false);
        if (status != Status::Missing)
            return {status == Status::Success ? Status::AlreadyExists : status};
        if (!query.exec("SELECT nextval('keyforge.vaults_id_seq')") || !query.next())
            return {failure(query)};
        const auto id = query.value(0).toLongLong();
        if (!active())
            return {Status::Cancelled};
        auto prepared = prepare(id);
        if (prepared.status != Status::Success || !prepared.credentials)
            return {prepared.status == Status::Success ? Status::CryptoError : prepared.status};
        const auto wipe = qScopeGuard([&] { clearSensitive(prepared.credentials->passwordHash); });
        const auto created = writeCredentials(write, id, nullptr, *prepared.credentials);
        if (created.status == Status::Success && populate && !populate(db, id))
            return {Status::SaveError};
        return created;
    }, active);
    if (result.status == Status::CommitUnknown && check(result.version) == Status::Success)
        return {Status::Success, result.version};
    return result;
}

VaultRepository::Result VaultRepository::attempt(const Version *expected, const Verify &verify,
                                                  const Active &active) const
{
    const auto result = transact([&](QSqlDatabase &db, QSqlQuery &write) -> Result {
        Snapshot current;
        const auto status = readSnapshot(db, current, true);
        if (status != Status::Success)
            return {status};
        if (expected && !(current.version == *expected))
            return {Status::Conflict};
        if (current.remainingSeconds > 0) {
            QSqlQuery query(db);
            if (!query.exec("UPDATE keyforge.vaults SET retry_after=clock_timestamp()+interval '60 seconds' "
                            "WHERE retry_after>clock_timestamp()+interval '60 seconds'"))
                return {failure(query)};
            return {Status::Delayed, current.version, current.remainingSeconds};
        }
        if (!active())
            return {Status::Cancelled};
        auto checked = verify(current);
        const auto wipe = qScopeGuard([&] {
            if (checked.credentials)
                clearSensitive(checked.credentials->passwordHash);
        });
        if (!active())
            return {Status::Cancelled};
        if (checked.status == Status::WrongPassword)
            return recordAttempt(write, current, false);
        if (checked.status != Status::Success)
            return {checked.status};
        if (!expected)
            return recordAttempt(write, current, true);
        if (!checked.credentials)
            return {Status::CryptoError};
        return writeCredentials(write, current.version.id, expected, *checked.credentials);
    }, active);
    if (result.status == Status::CommitUnknown && expected && result.version.revision > expected->revision
        && check(result.version) == Status::Success)
        return {Status::Success, result.version};
    return result;
}
