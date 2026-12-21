#pragma once
#include "auth/vault_session.h"
#include "storage/account_store.h"
#include "models/preferences.h"
#include <QHash>
#include <QSet>
#include "storage/backup_manager.h"

class KeyManager;
class PostgresRepository final : public AccountStore {
public:
    PostgresRepository(DatabaseConnection::Options config, VaultSession &session);
    bool load(QList<AccountSummary> &rows, QString *error) override;
    bool insert(AccountSummary &row, const QString &secret, QString *error) override;
    bool edit(const AccountSummary &original, AccountSummary &row,
              const std::optional<QString> &secret, QString *error) override;
    bool erase(const AccountSummary &row, QString *error) override;
    bool current(const AccountSummary &row, QString *error) override;
    bool generate(AccountSummary &row, quint64 time, QString &code, QString *error) override;
    bool exportBackup(const QString &path, const QString &password, const QList<AccountSummary> &expected,
                      const std::optional<QSet<qint64>> &selection, const Backup::Active &active, QString &error);
    bool restoreBackup(const QString &path, const QString &password, Backup::Preview &preview,
                       const Backup::Approval *approval, const Backup::Active &active, QString &error);
    bool insertQr(AccountSummary &row, const QString &secret, QString &error, quint64 *required = nullptr);
    bool verifyCode(const AccountSummary &row, quint64 time, const QString &input, bool &matches, QString &error);
    bool reveal(const AccountSummary &row, const VaultSession::Consumer &consumer, QString &error);
    bool categories(QStringList &names, QString &error) const;
    bool changeCategory(const QString &before, const QString &after, const QList<AccountSummary> &expected,
                        QString &error);
    bool reposition(const QList<AccountSummary> &expected, qint64 id, int offset, QString &error);
    bool preferences(Preferences &values, bool save, QString &error);
    bool visibleCodes(const QList<AccountSummary> &rows, quint64 time, QHash<qint64, QString> &codes,
                      QString &error) const;
    int listQueries() const { return queries; }

private:
    friend class MigrationService;
    static bool importRows(QSqlDatabase &db, qint64 vault, const KeyManager &key,
                           const QList<AccountRecord> &rows);
    enum class Action { Insert, Import, Edit, Delete, Verify, Generate };
    bool change(Action action, const AccountSummary &original, AccountSummary &row, const QString *secret,
                quint64 time, QString *code, QString *error, quint64 *required = nullptr);
    DatabaseConnection::Options options;
    VaultSession &session;
    VaultSession::Access access;
    QByteArray cachedProof;
    QByteArray cachedCiphertext;
    int queries = 0;
};
