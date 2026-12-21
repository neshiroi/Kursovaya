#include "database/migration_runner.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSqlDriver>
#include <QSqlError>
#include <QSqlQuery>
#include <QThread>

static void loadMigrations()
{
    Q_INIT_RESOURCE(keyforge_migrations);
}

namespace {

using Error = DatabaseConnection::Error;

struct Migration {
    int version;
    QString sql;
    QByteArray checksum;
};

QList<Migration> readMigrations()
{
    static const QRegularExpression pattern(R"(\A([0-9]{3})_[a-z0-9_]+\.sql\z)");
    const QDir dir(":/keyforge/migrations");
    QList<Migration> migrations;
    const auto names = dir.entryList({"*.sql"}, QDir::Files, QDir::Name);
    for (const auto &name : names) {
        const auto match = pattern.match(name);
        const int version = match.captured(1).toInt();
        QFile file(dir.filePath(name));
        if (!match.hasMatch() || version != migrations.size() + 1 || !file.open(QIODevice::ReadOnly))
            return {};
        const auto bytes = file.readAll();
        if (file.error() != QFileDevice::NoError || bytes.trimmed().isEmpty() || !bytes.isValidUtf8())
            return {};
        migrations.append({version, QString::fromUtf8(bytes),
                           QCryptographicHash::hash(bytes, QCryptographicHash::Sha256)});
    }
    return migrations;
}

Error failure(const QSqlQuery &query)
{
    return query.lastError().nativeErrorCode() == "42501" ? Error::AccessDenied : Error::MigrationFailed;
}

Error applyLocked(QSqlDatabase &db, const QList<Migration> &migrations)
{
    QSqlQuery query(db);
    if (!query.exec("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        || !query.exec("SET LOCAL lock_timeout = '15s'")
        || !query.exec("SELECT pg_advisory_xact_lock(1262900047, 1)") || !query.next())
        return failure(query);

    if (!query.exec("SELECT to_regclass('keyforge.schema_migrations') IS NULL") || !query.next())
        return failure(query);
    if (query.value(0).toBool()
        && !query.exec("CREATE TABLE keyforge.schema_migrations ("
                       "version integer PRIMARY KEY CHECK (version > 0), "
                       "checksum bytea NOT NULL CHECK (octet_length(checksum) = 32), "
                       "applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)"))
        return failure(query);

    if (!query.exec("SELECT version, checksum FROM keyforge.schema_migrations ORDER BY version"))
        return failure(query);
    qsizetype applied = 0;
    while (query.next()) {
        if (applied >= migrations.size() || query.value(0).toInt() != migrations.at(applied).version
            || query.value(1).toByteArray() != migrations.at(applied).checksum)
            return Error::InvalidSchema;
        ++applied;
    }
    if (query.lastError().isValid())
        return failure(query);

    for (qsizetype i = applied; i < migrations.size(); ++i) {
        const auto &migration = migrations.at(i);
        if (!query.exec(migration.sql))
            return failure(query);
        while (query.nextResult()) {
        }
        if (query.lastError().isValid())
            return failure(query);
        if (!query.prepare("INSERT INTO keyforge.schema_migrations (version, checksum) VALUES (?, ?)"))
            return failure(query);
        query.addBindValue(migration.version);
        query.addBindValue(migration.checksum);
        if (!query.exec())
            return failure(query);
    }

    if (!query.exec("SELECT c.vault_id,c.name,c.proof,a.category,op.counter_key,op.counter_next,op.counter_mac,s.card_size,s.default_otp,s.restore_receipt,op.operation_id, op.proof, op.revision, v.auth_revision, v.failed_attempts, v.retry_after, v.auth_checksum, "
                    "keyforge.credential_checksum(v), 'keyforge.encryption_number'::regclass, "
                    "v.id, v.password_hash, v.salt, v.encrypted_master_key, v.key_nonce, "
                    "v.key_tag, v.kdf_parameters, v.created_at, v.updated_at, a.id, a.vault_id, "
                    "a.metadata_mac, a.revision, a.imported, a.service, a.username, a.encrypted_secret, a.nonce, a.auth_tag, a.otp_type, "
                    "a.counter, a.algorithm, a.digits, a.period, a.sort_order, a.is_favorite, "
                    "a.created_at, a.updated_at, s.vault_id, s.theme, s.account_view, s.auto_lock_timeout, "
                    "s.clipboard_timeout, s.sort_mode, s.hide_codes, s.minimize_to_tray, s.updated_at "
                    "FROM keyforge.account_operations op, keyforge.vaults v, keyforge.accounts a, keyforge.settings s, keyforge.categories c LIMIT 0"))
        return Error::InvalidSchema;
    return Error::None;
}

}

DatabaseConnection::Error MigrationRunner::apply(QSqlDatabase &database)
{
    if (!database.isValid() || database.driver()->thread() != QThread::currentThread()
        || !database.isOpen() || database.driverName() != "QPSQL")
        return Error::ConnectionFailed;

    static const auto migrations = [] {
        loadMigrations();
        return readMigrations();
    }();
    if (migrations.isEmpty())
        return Error::InvalidSchema;
    if (!database.transaction())
        return Error::MigrationFailed;

    auto rollback = qScopeGuard([&] { database.rollback(); });
    const auto result = applyLocked(database, migrations);
    if (result != Error::None)
        return result;
    if (!database.commit())
        return Error::CommitUnknown;
    rollback.dismiss();
    return Error::None;
}
