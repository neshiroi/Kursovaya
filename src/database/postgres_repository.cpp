#include "database/postgres_repository.h"
#include "auth/password_hasher.h"
#include "auth/key_manager.h"
#include "storage/record_manager.h"
#include "core/otp.h"
#include "core/sensitive_data.h"

#include <QCryptographicHash>
#include <QDataStream>
#include <QIODevice>
#include <QSqlError>
#include <QScopeGuard>
#include <QUuid>
#include <limits>

namespace {
using namespace DatabaseConnection;
using Access = VaultSession::Access;
using Status = VaultSession::Status;

struct Row {
    AccountSummary info;
    EncryptedData sealed;
    QByteArray digest;
};

const QString columns =
    "id,service,username,otp_type,counter::text,revision,sort_order,is_favorite,imported,"
    "sha256(encrypted_secret),nonce,auth_tag,metadata_mac,algorithm,digits,period,"
    "(extract(epoch FROM created_at)*1000000)::bigint,"
    "NOT EXISTS (SELECT 1 FROM keyforge.account_operations op WHERE op.vault_id=accounts.vault_id "
    "AND op.account_id=accounts.id AND op.revision>accounts.revision) "
    "AND (category='' OR EXISTS (SELECT 1 FROM keyforge.categories c "
    "WHERE c.vault_id=accounts.vault_id AND c.name=accounts.category)),category";

bool fail(QString *error, const QString &message)
{
    if (error) *error = message;
    return false;
}

QByteArray canonical(qint64 vault, const Row &row)
{
    const auto &a = row.info;
    QByteArray data("KeyForge/account/v1");
    QDataStream stream(&data, QIODevice::Append);
    stream.setVersion(QDataStream::Qt_6_0);
    stream << vault << a.id << a.service << a.username << quint8(a.type) << quint64(a.counter)
           << a.revision << a.order << a.favorite << a.imported << row.digest
           << row.sealed.nonce << row.sealed.authTag;
    if (!a.profile.standard() || !a.category.isEmpty())
        stream << quint8(2) << quint8(a.profile.algorithm) << quint8(a.profile.digits)
               << quint8(a.profile.period) << (a.category.isEmpty() ? QString("") : a.category);
    return data;
}

bool readRow(QSqlQuery &q, Row &row, bool full)
{
    auto &a = row.info;
    const auto count = parseCounter(q.value(4).toString());
    const auto type = q.value(3).toString();
    if (!q.value(17).toBool() || !count || (type != "HOTP" && type != "TOTP") || !a.profile.setName(q.value(13).toString()))
        return false;
    a.id = q.value(0).toLongLong();
    a.service = q.value(1).toString();
    a.username = q.value(2).toString();
    a.type = type == "HOTP" ? OtpType::HOTP : OtpType::TOTP;
    a.profile.digits = q.value(14).toInt();
    a.profile.period = q.value(15).toInt();
    if (!a.profile.valid(a.type)) return false;
    a.category = q.value(18).toString();
    a.counter = *count;
    a.revision = q.value(5).toLongLong();
    a.order = q.value(6).toLongLong();
    a.favorite = q.value(7).toBool();
    a.imported = q.value(8).toBool();
    row.digest = q.value(9).toByteArray();
    row.sealed.nonce = q.value(10).toByteArray();
    row.sealed.authTag = q.value(11).toByteArray();
    a.proof = q.value(12).toByteArray();
    a.created = q.value(16).toLongLong();
    if (full)
        row.sealed.ciphertext = q.value(19).toByteArray();
    return a.id > 0 && a.revision > 0 && a.order >= 0;
}

bool writeRow(QSqlQuery &q, qint64 vault, const Row &row, bool insert)
{
    const auto &a = row.info;
    const auto &s = row.sealed;
    if (a.proof.size() != 32 || !a.profile.valid(a.type) || !q.prepare(insert
        ? "INSERT INTO keyforge.accounts(service,username,otp_type,counter,sort_order,is_favorite,"
          "encrypted_secret,nonce,auth_tag,metadata_mac,revision,algorithm,digits,period,category,id,vault_id,imported) "
          "VALUES(?,?,?,CAST(? AS numeric),?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        : "UPDATE keyforge.accounts SET service=?,username=?,otp_type=?,counter=CAST(? AS numeric),"
          "sort_order=?,is_favorite=?,encrypted_secret=?,nonce=?,auth_tag=?,metadata_mac=?,revision=?,"
          "algorithm=?,digits=?,period=?,category=?,updated_at=clock_timestamp() WHERE id=? AND vault_id=? AND revision=?"))
        return false;
    q.addBindValue(a.service);
    q.addBindValue(a.username);
    q.addBindValue(a.type == OtpType::HOTP ? "HOTP" : "TOTP");
    q.addBindValue(counterText(a.counter));
    q.addBindValue(a.order);
    q.addBindValue(a.favorite);
    q.addBindValue(s.ciphertext);
    q.addBindValue(s.nonce);
    q.addBindValue(s.authTag);
    q.addBindValue(a.proof);
    q.addBindValue(a.revision);
    q.addBindValue(a.profile.name());
    q.addBindValue(a.profile.digits);
    q.addBindValue(a.profile.period);
    q.addBindValue(a.category.isEmpty() ? QString("") : a.category);
    q.addBindValue(a.id);
    q.addBindValue(vault);
    if (insert)
        q.addBindValue(a.imported);
    else
        q.addBindValue(a.revision - 1);
    return q.exec() && q.numRowsAffected() == 1;
}

QByteArray fingerprint(VaultSession &session, const Access &access, QByteArrayView secret)
{
    QString text = QString::fromLatin1(secret);
    QByteArray raw;
    QByteArray input("KeyForge/counter-key/v1");
    const auto wipe = qScopeGuard([&] { clearSensitive(text); clearSensitive(raw); clearSensitive(input); });
    if (!Otp::decodeBase32(text,raw,Otp::SecretFormat::LegacyFile) || raw.isEmpty()) return {};
    input += raw;
    return session.metadataMac(access,input);
}

QByteArray counterMac(VaultSession &session, const Access &access, const QByteArray &key, quint64 next)
{
    return session.metadataMac(access,"KeyForge/counter-history/v1" + key + counterText(next).toLatin1());
}

bool minimumCounter(QSqlQuery &q, VaultSession &session, const Access &access, const QByteArray &key, quint64 &next)
{
    if (key.size()!=32 || !q.prepare("SELECT counter_next::text,counter_mac FROM keyforge.account_operations "
        "WHERE vault_id=? AND counter_key=? AND octet_length(counter_key)=32 ORDER BY keyforge.account_operations.counter_next DESC LIMIT 1"))
        return false;
    q.addBindValue(access.version.id);
    q.addBindValue(key);
    if (!q.exec()) return false;
    if (!q.next()) return !q.lastError().isValid();
    const auto value = parseCounter(q.value(0).toString());
    if (!value || !PasswordHasher::matches(q.value(1).toByteArray(),counterMac(session,access,key,*value)))
        return false;
    next = qMax(next,*value);
    return true;
}

bool journal(QSqlQuery &q, VaultSession &session, const Access &access, const AccountSummary &a,
             const QString &operation, const QByteArray &key, quint64 count, bool removed)
{
    if (!q.prepare("INSERT INTO keyforge.account_operations(operation_id,vault_id,account_id,proof,revision,"
                   "counter_key,counter_next,counter_mac) VALUES(CAST(? AS uuid),?,?,?,CAST(? AS numeric),?,"
                   "CAST(? AS numeric),?)")) return false;
    q.addBindValue(operation);
    q.addBindValue(access.version.id);
    q.addBindValue(a.id);
    q.addBindValue(a.proof);
    q.addBindValue(counterText(static_cast<quint64>(a.revision) + (removed ? 1u : 0u)));
    q.addBindValue(key.isEmpty() ? QByteArray("") : key);
    q.addBindValue(counterText(key.isEmpty() ? 0 : count));
    q.addBindValue(key.isEmpty() ? QByteArray("") : counterMac(session,access,key,count));
    return q.exec();
}

QByteArray categoryMac(VaultSession &session, const Access &access, const QString &name)
{
    return session.metadataMac(access,"KeyForge/category/v1/"+QByteArray::number(access.version.id)+"/"+name.toUtf8());
}

bool readNames(QSqlQuery &q, VaultSession &session, const Access &access, QStringList &names)
{
    names.clear();
    if (!q.prepare("SELECT name,proof FROM keyforge.categories WHERE vault_id=? ORDER BY name")) return false;
    q.addBindValue(access.version.id);
    if (!q.exec()) return false;
    QSet<QString> seen;
    while (q.next()) {
        const auto name = q.value(0).toString();
        if (names.size()>=4096 || !RecordManager::validCategory(name) || seen.contains(name.toCaseFolded())
            || !PasswordHasher::matches(q.value(1).toByteArray(),categoryMac(session,access,name))) return false;
        seen.insert(name.toCaseFolded());
        names.append(name);
    }
    return !q.lastError().isValid();
}

bool addName(QSqlQuery &q, VaultSession &session, const Access &access, const QString &name)
{
    if (!RecordManager::validCategory(name)
        || !q.prepare("INSERT INTO keyforge.categories(vault_id,name,proof) VALUES(?,?,?)")) return false;
    q.addBindValue(access.version.id);
    q.addBindValue(name);
    q.addBindValue(categoryMac(session,access,name));
    return q.exec() && q.numRowsAffected()==1;
}

bool vaultLock(QSqlQuery &q, const Access &access, bool exclusive = false)
{
    const auto &v = access.version;
    if (!q.prepare("SELECT id FROM keyforge.vaults v WHERE id=? AND auth_revision=? AND auth_checksum=? "
                   "AND auth_checksum=keyforge.credential_checksum(v) " + QString(exclusive ? "FOR UPDATE" : "FOR SHARE")))
        return false;
    q.addBindValue(v.id);
    q.addBindValue(v.revision);
    q.addBindValue(v.checksum);
    return q.exec() && q.next();
}
}

PostgresRepository::PostgresRepository(DatabaseConnection::Options config, VaultSession &owner)
    : options(std::move(config)), session(owner), access(owner.access())
{
    options.role = Role::Application;
}

bool PostgresRepository::load(QList<AccountSummary> &rows, QString *error)
{
    rows.clear();
    cachedProof.clear();
    cachedCiphertext.clear();
    queries = 0;
    QList<AccountSummary> result;
    const auto status = run(options, [&](QSqlDatabase &db) {
        QSqlQuery q(db);
        if (!db.transaction())
            return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        ++queries;
        if (!vaultLock(q, access))
            return Error::AccessDenied;
        ++queries;
        if (!q.prepare("SELECT " + columns + " FROM keyforge.accounts WHERE vault_id=? ORDER BY sort_order,id"))
            return Error::InvalidSchema;
        q.addBindValue(access.version.id);
        if (!q.exec())
            return Error::InvalidSchema;
        while (q.next()) {
            Row row;
            if (!readRow(q, row, false) || !PasswordHasher::matches(row.info.proof,
                    session.metadataMac(access, canonical(access.version.id, row))))
                return Error::InvalidSchema;
            result.append(row.info);
        }
        if (q.lastError().isValid())
            return Error::ConnectionFailed;
        return Error::None;
    });
    if (status == Error::InvalidSchema)
        return fail(error, "Не удалось проверить целостность записей. Работа с ними остановлена.");
    if (status != Error::None || !session.valid(access))
        return fail(error, "Не удалось прочитать хранилище. Проверьте подключение или войдите заново.");
    rows.swap(result);
    return true;
}

bool PostgresRepository::insert(AccountSummary &row, const QString &secret, QString *error)
{
    return change(Action::Insert, {}, row, &secret, 0, nullptr, error);
}

bool PostgresRepository::insertQr(AccountSummary &row, const QString &secret, QString &error, quint64 *required)
{
    if (required) *required = 0;
    if (row.type!=OtpType::HOTP && row.counter) return fail(&error,"Для TOTP счётчик не поддерживается.");
    return change(Action::Import,{},row,&secret,row.counter,nullptr,&error,required);
}

bool PostgresRepository::edit(const AccountSummary &original, AccountSummary &row,
                              const std::optional<QString> &secret, QString *error)
{
    return change(Action::Edit, original, row, secret ? &*secret : nullptr, 0, nullptr, error);
}

bool PostgresRepository::erase(const AccountSummary &row, QString *error)
{
    auto copy = row;
    return change(Action::Delete, row, copy, nullptr, 0, nullptr, error);
}

bool PostgresRepository::current(const AccountSummary &row, QString *error)
{
    auto copy = row;
    return change(Action::Verify, row, copy, nullptr, 0, nullptr, error);
}

bool PostgresRepository::generate(AccountSummary &row, quint64 time, QString &code, QString *error)
{
    clearSensitive(code);
    return change(Action::Generate, row, row, nullptr, time, &code, error);
}

bool PostgresRepository::change(Action action, const AccountSummary &original, AccountSummary &row,
                                const QString *secret, quint64 time, QString *code, QString *error, quint64 *required)
{
    const bool insert = action == Action::Insert || action == Action::Import;
    if ((insert || action==Action::Edit) && !row.profile.valid(row.type))
        return fail(error,"Проверьте параметры одноразового кода.");
    if ((insert || action == Action::Edit)
        && (!RecordManager::validateFields(row.service, row.username, row.type, error)
            || (secret && !RecordManager::validateOtpSecret(*secret, error))))
        return false;
    if (!session.valid(access))
        return fail(error, "Сеанс закрыт. Войдите заново.");
    const auto vault = access.version.id;
    const auto operation = QUuid::createUuid().toString(QUuid::WithoutBraces);
    Row stored;
    auto &a = stored.info;
    QString pending;
    const auto wipe = qScopeGuard([&] { clearSensitive(pending); });
    QString problem = "Не удалось выполнить операцию. Проверьте подключение и обновите список.";
    const auto result = run(options, [&](QSqlDatabase &db) {
        QSqlQuery q(db);
        if (!db.transaction())
            return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        if (!q.exec("SET LOCAL lock_timeout='4s'") || !vaultLock(q, access,true))
            return Error::AccessDenied;
        if (insert) {
            if (!q.exec("SELECT nextval('keyforge.accounts_id_seq')") || !q.next())
                return Error::InvalidSchema;
            a.id = q.value(0).toLongLong();
            a.order = a.id;
        } else {
            const bool cached = action == Action::Generate && original.type == OtpType::TOTP
                && PasswordHasher::matches(original.proof, cachedProof);
            const bool full = !cached && action != Action::Verify;
            const QString extra = full ? ",encrypted_secret" : "";
            if (!q.prepare("SELECT " + columns + extra + " FROM keyforge.accounts "
                           "WHERE vault_id=? AND id=? FOR UPDATE"))
                return Error::InvalidSchema;
            q.addBindValue(vault);
            q.addBindValue(original.id);
            if (!q.exec())
                return Error::ConnectionFailed;
            if (!q.next() || !readRow(q, stored, full)
                || !PasswordHasher::matches(a.proof, session.metadataMac(access, canonical(vault, stored)))
                || !PasswordHasher::matches(original.proof, a.proof) || original.revision != a.revision
                || original.type != a.type) {
                problem = "Запись изменилась, удалена или повреждена. Обновите список.";
                return Error::InvalidSchema;
            }
            if (cached)
                stored.sealed.ciphertext = cachedCiphertext;
        }
        if (action == Action::Verify)
            return Error::None;
        QByteArray history;
        quint64 recorded = a.counter;
        if (!insert && ((action == Action::Generate && a.type == OtpType::HOTP)
                        || ((action == Action::Delete || secret) && a.counter))) {
            if (!session.consumeLockedRecord(access,a.id,stored.sealed,[&](QByteArrayView bytes) {
                history = fingerprint(session,access,bytes);
            }) || history.size()!=32) return Error::InvalidSchema;
        }
        if (action == Action::Generate) {
            const bool hotp = a.type == OtpType::HOTP;
            if (hotp && (!minimumCounter(q,session,access,history,recorded) || recorded>a.counter)) {
                problem = "Известен более новый счётчик HOTP. Проверьте дубликаты и восстановите актуальное значение.";
                return Error::InvalidSchema;
            }
            if (hotp && a.counter == UINT64_MAX) {
                problem = "Счётчик HOTP достиг максимального значения.";
                return Error::InvalidSchema;
            }
            bool ok = false;
            const auto used = session.useSecret(a.id, stored.sealed, [&](QByteArrayView bytes) {
                const QLatin1StringView input(bytes.data(), bytes.size());
                const auto format = a.imported ? Otp::SecretFormat::LegacyFile : Otp::SecretFormat::Strict;
                ok = hotp ? Otp::hotp(input, a.counter, a.profile.digits, &pending, nullptr, format, a.profile.algorithm)
                          : Otp::totp(input, time, a.profile.period, a.profile.digits, &pending, nullptr, format, a.profile.algorithm);
            }).result();
            if (!ok || used.status != Status::Success || !session.isCurrent(used))
                return Error::InvalidSchema;
            if (!hotp) {
                cachedProof = a.proof;
                cachedCiphertext = stored.sealed.ciphertext;
                return Error::None;
            }
            recorded = ++a.counter;
        }
        if (insert || action == Action::Edit) {
            a.service = row.service.trimmed();
            a.username = row.username.trimmed();
            a.type = row.type;
            a.profile = row.profile;
            a.category = row.category;
            if (!a.category.isEmpty()) {
                QStringList names;
                if (!readNames(q,session,access,names) || !names.contains(a.category)) {
                    problem = "Категория недоступна. Обновите список.";
                    return Error::InvalidSchema;
                }
            }
            a.favorite = row.favorite;
            if (!insert)
                a.order = row.order;
            if (secret) {
                QByteArray bytes = secret->toLatin1();
                const auto cleanup = qScopeGuard([&] { clearSensitive(bytes); });
                const auto key = fingerprint(session,access,bytes);
                quint64 minimum = 0;
                if (!minimumCounter(q,session,access,key,minimum)) return Error::InvalidSchema;
                if (a.type==OtpType::HOTP || action==Action::Import) {
                    if (!q.prepare("SELECT " + columns + ",encrypted_secret FROM keyforge.accounts "
                                   "WHERE vault_id=? AND counter>CAST(? AS numeric)"))
                        return Error::InvalidSchema;
                    q.addBindValue(vault);
                    q.addBindValue(counterText(minimum));
                    if (!q.exec()) return Error::ConnectionFailed;
                    while (q.next()) {
                        Row live;
                        QByteArray other;
                        if (!readRow(q,live,true) || !PasswordHasher::matches(live.info.proof,
                                session.metadataMac(access,canonical(vault,live)))
                            || !session.consumeLockedRecord(access,live.info.id,live.sealed,[&](QByteArrayView value) {
                                other = fingerprint(session,access,value);
                            }) || other.size()!=32) return Error::InvalidSchema;
                        if (PasswordHasher::matches(key,other)) minimum = qMax(minimum,quint64(live.info.counter));
                    }
                    if (q.lastError().isValid()) return Error::ConnectionFailed;
                }
                if (action == Action::Import && a.type == OtpType::HOTP && time < minimum) {
                    if (required) *required = minimum;
                    problem = "Счётчик QR устарел. Укажите актуальный счётчик не меньше " + counterText(minimum) + ".";
                    return Error::InvalidSchema;
                }
                a.counter = qMax(quint64(a.counter),qMax(minimum,time));
                if (insert && a.counter) {
                    history = key;
                    recorded = a.counter;
                }
                const auto sealed = session.seal(a.id, std::move(bytes)).result();
                if (!sealed.encrypted || !session.isCurrent(sealed))
                    return Error::AccessDenied;
                stored.sealed = *sealed.encrypted;
                stored.digest = QCryptographicHash::hash(stored.sealed.ciphertext, QCryptographicHash::Sha256);
            }
        }
        if (action == Action::Delete) {
            if (!q.prepare("DELETE FROM keyforge.accounts WHERE vault_id=? AND id=? AND revision=?"))
                return Error::InvalidSchema;
            q.addBindValue(vault);
            q.addBindValue(a.id);
            q.addBindValue(a.revision);
            if (!q.exec() || q.numRowsAffected() != 1)
                return Error::MigrationFailed;
        } else {
            if (a.revision == std::numeric_limits<qint64>::max())
                return Error::InvalidSchema;
            ++a.revision;
            a.proof = session.metadataMac(access, canonical(vault, stored));
            if (!writeRow(q, vault, stored, insert))
                return Error::MigrationFailed;
        }
        if (!journal(q,session,access,a,operation,history,recorded,action == Action::Delete)
            || !session.valid(access))
            return Error::MigrationFailed;
        rollback.dismiss();
        return db.commit() ? Error::None : Error::CommitUnknown;
    });
    if (result == Error::CommitUnknown) {
        const auto confirmed = run(options, [&](QSqlDatabase &db) {
            QSqlQuery q(db);
            if (!q.prepare("SELECT proof FROM keyforge.account_operations WHERE operation_id=CAST(? AS uuid) "
                           "AND vault_id=? AND account_id=?"))
                return Error::InvalidSchema;
            q.addBindValue(operation);
            q.addBindValue(vault);
            q.addBindValue(a.id);
            return q.exec() && q.next() && PasswordHasher::matches(a.proof, q.value(0).toByteArray())
                ? Error::None : Error::CommitUnknown;
        });
        if (confirmed != Error::None)
            return fail(error, "Результат записи неизвестен. Обновите список. Автоматического повтора нет.");
    } else if (result != Error::None) {
        return fail(error, problem);
    }
    if (!session.valid(access))
        return fail(error, "Сеанс закрыт. После входа проверьте результат операции.");
    row = a;
    if (code)
        code->swap(pending);
    return true;
}

bool PostgresRepository::importRows(QSqlDatabase &db, qint64 vault, const KeyManager &key,
                                    const QList<AccountRecord> &rows)
{
    QSqlQuery query(db);
    qint64 position = 0;
    for (const auto &source : rows) {
        if (!query.exec("SELECT nextval('keyforge.encryption_number')") || !query.next())
            return false;
        const auto payload = key.sealRecord(source.id, query.value(0).toLongLong(), QByteArrayView(source.secret));
        if (!payload)
            return false;
        Row row;
        auto &a = row.info;
        a = {source.id, QString::fromUtf8(source.service), QString::fromUtf8(source.username),
             source.type, source.counter};
        a.imported = true;
        a.order = ++position;
        a.revision = 1;
        row.sealed = *payload;
        row.digest = QCryptographicHash::hash(payload->ciphertext, QCryptographicHash::Sha256);
        a.proof = key.metadataMac(canonical(vault, row));
        if (!writeRow(query, vault, row, true))
            return false;
    }
    if (!query.prepare("SELECT " + columns + ",encrypted_secret FROM keyforge.accounts "
                       "WHERE vault_id=? ORDER BY sort_order,id"))
        return false;
    query.addBindValue(vault);
    if (!query.exec())
        return false;
    for (const auto &source : rows) {
        Row row;
        const auto &a = row.info;
        QByteArray plain;
        const auto wipe = qScopeGuard([&] { clearSensitive(plain); });
        if (!query.next() || !readRow(query, row, true)
            || !PasswordHasher::matches(a.proof, key.metadataMac(canonical(vault, row)))
            || a.id != source.id || a.service != QString::fromUtf8(source.service)
            || a.username != QString::fromUtf8(source.username) || a.type != source.type
            || a.counter != source.counter || !a.imported
            || !key.openRecord(a.id, row.sealed, plain) || plain != source.secret)
            return false;
    }
    return !query.next() && !query.lastError().isValid();
}

namespace {
Error settingsQuery(QSqlQuery &q, qint64 vault, Preferences &values, bool save)
{
    const QStringList sorts{"manual", "service", "type", "created_at"};
    const auto index = static_cast<int>(values.order);
    if (index < 0 || index >= sorts.size() || values.timeout < 0 || values.timeout > 86400
        || values.clipboardSeconds < 0 || values.clipboardSeconds > 3600 || values.size < 0 || values.size > 2
        || (values.defaultType != OtpType::TOTP && values.defaultType != OtpType::HOTP))
        return Error::InvalidOptions;
    if (!q.prepare(save
        ? "INSERT INTO keyforge.settings(vault_id,theme,account_view,auto_lock_timeout,sort_mode,"
          "clipboard_timeout,hide_codes,card_size,default_otp,minimize_to_tray) "
          "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(vault_id) DO UPDATE SET theme=excluded.theme,"
          "account_view=excluded.account_view,auto_lock_timeout=excluded.auto_lock_timeout,"
          "sort_mode=excluded.sort_mode,clipboard_timeout=excluded.clipboard_timeout,"
          "hide_codes=excluded.hide_codes,card_size=excluded.card_size,default_otp=excluded.default_otp,minimize_to_tray=excluded.minimize_to_tray,updated_at=clock_timestamp()"
        : "SELECT theme,account_view,auto_lock_timeout,sort_mode,clipboard_timeout,hide_codes,card_size,default_otp,minimize_to_tray "
          "FROM keyforge.settings WHERE vault_id=?"))
        return Error::InvalidSchema;
    q.addBindValue(vault);
    if (save) {
        q.addBindValue(values.light ? "light" : "dark");
        q.addBindValue(values.list ? "list" : "grid");
        q.addBindValue(values.timeout);
        q.addBindValue(sorts.at(index));
        q.addBindValue(values.clipboardSeconds);
        q.addBindValue(values.hidden);
        q.addBindValue(values.size);
        q.addBindValue(values.defaultType == OtpType::HOTP ? "HOTP" : "TOTP");
        q.addBindValue(values.minimize);
    }
    if (!q.exec())
        return Error::MigrationFailed;
    if (!save) {
        values = {};
        if (q.next()) {
            const auto sort = sorts.indexOf(q.value(3).toString());
            if (sort < 0)
                return Error::InvalidSchema;
            values = {q.value(0) == "light", q.value(1) == "list", q.value(2).toInt(),
                      static_cast<RecordManager::Order>(sort), q.value(4).toInt(), q.value(5).toBool(),
                      q.value(6).toInt(), q.value(7) == "HOTP" ? OtpType::HOTP : OtpType::TOTP,q.value(8).toBool()};
        }
        return q.lastError().isValid() ? Error::ConnectionFailed : Error::None;
    }
    return q.numRowsAffected() == 1 ? Error::None : Error::MigrationFailed;
}
}

bool PostgresRepository::preferences(Preferences &values, bool save, QString &error)
{
    if (!session.valid(access))
        return fail(&error,"Сеанс закрыт.");
    const auto status = run(options, [&](QSqlDatabase &db) {
        if (!db.transaction())
            return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        QSqlQuery q(db);
        if (!q.exec("SET LOCAL statement_timeout='5s'") || !vaultLock(q, access))
            return Error::AccessDenied;
        const auto result = settingsQuery(q, access.version.id, values, save);
        if (!save || result != Error::None)
            return result;
        if (!session.valid(access))
            return Error::AccessDenied;
        rollback.dismiss();
        return db.commit() ? Error::None : Error::CommitUnknown;
    });
    if (status == Error::InvalidSchema)
        return fail(&error, "Нужно обновить структуру локальной базы данных.");
    if (status != Error::None || !session.valid(access))
        return fail(&error, status == Error::CommitUnknown ? message(status) :
                    save ? "Не удалось сохранить настройки. Повторите чтение."
                         : "Не удалось прочитать настройки. Проверьте подключение.");
    return true;
}

bool PostgresRepository::visibleCodes(const QList<AccountSummary> &rows, quint64 time,
                                      QHash<qint64, QString> &codes, QString &error) const
{
    for (auto &code : codes)
        clearSensitive(code);
    codes.clear();
    if (rows.isEmpty())
        return true;
    QHash<qint64, QString> pending;
    const auto wipe = qScopeGuard([&] {
        for (auto &code : pending)
            clearSensitive(code);
    });
    QHash<qint64, QByteArray> expected;
    QStringList slotsSql;
    for (const auto &row : rows) {
        slotsSql.append("?");
        expected.insert(row.id, row.proof);
    }
    const auto status = run(options, [&](QSqlDatabase &db) {
        if (!db.transaction())
            return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        QSqlQuery q(db);
        if (!q.exec("SET LOCAL statement_timeout='5s'") || !vaultLock(q, access))
            return Error::AccessDenied;
        if (!q.prepare("SELECT " + columns + ",CASE WHEN otp_type='TOTP' THEN encrypted_secret END "
                       "FROM keyforge.accounts WHERE vault_id=? AND id IN (" + slotsSql.join(',') + ")"))
            return Error::InvalidSchema;
        q.addBindValue(access.version.id);
        for (const auto &row : rows)
            q.addBindValue(row.id);
        if (!q.exec())
            return Error::ConnectionFailed;
        while (q.next()) {
            Row row;
            const auto &a = row.info;
            if (!readRow(q, row, true) || !PasswordHasher::matches(a.proof, expected.take(a.id))
                || !PasswordHasher::matches(a.proof, session.metadataMac(access, canonical(access.version.id, row))))
                return Error::InvalidSchema;
            if (a.type == OtpType::HOTP)
                continue;
            bool ok = false;
            if (!session.consumeLockedRecord(access, a.id, row.sealed, [&](QByteArrayView bytes) {
                ok = Otp::totp(QLatin1StringView(bytes.data(), bytes.size()), time, a.profile.period, a.profile.digits,
                               &pending[a.id], nullptr, a.imported ? Otp::SecretFormat::LegacyFile
                                                                  : Otp::SecretFormat::Strict, a.profile.algorithm);
            }) || !ok)
                return Error::InvalidSchema;
        }
        if (q.lastError().isValid())
            return Error::ConnectionFailed;
        return expected.isEmpty() ? Error::None : Error::InvalidSchema;
    });
    if (status != Error::None || !session.valid(access))
        return fail(&error, status == Error::InvalidSchema
            ? "Запись изменилась или повреждена. Обновите список."
            : "Не удалось получить коды. Проверьте подключение и сеанс.");
    codes.swap(pending);
    return true;
}

bool PostgresRepository::reposition(const QList<AccountSummary> &expected, qint64 id, int offset, QString &error)
{
    if ((offset != -1 && offset != 1) || !session.valid(access))
        return fail(&error, "Не удалось изменить порядок.");
    const auto vault = access.version.id;
    const auto receipt = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const auto result = run(options,[&](QSqlDatabase &db) {
        if (!db.transaction()) return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        QSqlQuery q(db);
        if (!q.exec("SET LOCAL lock_timeout='4s'") || !vaultLock(q,access,true)
            || !q.prepare("SELECT " + columns + " FROM keyforge.accounts WHERE vault_id=? ORDER BY sort_order,id FOR UPDATE"))
            return Error::AccessDenied;
        q.addBindValue(vault);
        if (!q.exec()) return Error::ConnectionFailed;
        QList<Row> rows;
        qsizetype source = -1;
        bool tied = false;
        while (q.next()) {
            Row row;
            const auto &a = row.info;
            const auto index = rows.size();
            if (index >= expected.size() || !readRow(q,row,false) || a.id != expected.at(index).id
                || !PasswordHasher::matches(a.proof,expected.at(index).proof)
                || !PasswordHasher::matches(a.proof,session.metadataMac(access,canonical(vault,row))))
                return Error::InvalidSchema;
            if (a.id == id) source = index;
            if (index && rows.last().info.order == a.order) tied = true;
            rows.append(row);
        }
        const auto dest = source + offset;
        if (source < 0 || dest < 0 || dest >= rows.size() || rows.size()!=expected.size() || q.lastError().isValid())
            return Error::InvalidSchema;
        rows.swapItemsAt(source,dest);
        for (qsizetype i = 0; i < rows.size(); ++i) {
            auto &row = rows[i];
            auto &a = row.info;
            if (!tied && i != source && i != dest) continue;
            if (a.revision == std::numeric_limits<qint64>::max() || !session.valid(access))
                return Error::AccessDenied;
            a.order = tied ? i+1 : expected.at(i).order;
            ++a.revision;
            a.proof = session.metadataMac(access,canonical(vault,row));
            if (a.proof.size()!=32 || !q.prepare("UPDATE keyforge.accounts SET sort_order=?,revision=?,"
                "metadata_mac=?,updated_at=clock_timestamp() WHERE vault_id=? AND id=? AND revision=?"))
                return Error::MigrationFailed;
            q.addBindValue(a.order);
            q.addBindValue(a.revision);
            q.addBindValue(a.proof);
            q.addBindValue(vault);
            q.addBindValue(a.id);
            q.addBindValue(a.revision-1);
            if (!q.exec() || q.numRowsAffected()!=1 || !q.prepare("INSERT INTO keyforge.account_operations"
                "(operation_id,vault_id,account_id,revision,proof) VALUES(CAST(? AS uuid),?,?,?,?)"))
                return Error::MigrationFailed;
            q.addBindValue(a.id == id ? receipt : QUuid::createUuid().toString(QUuid::WithoutBraces));
            q.addBindValue(vault);
            q.addBindValue(a.id);
            q.addBindValue(a.revision);
            q.addBindValue(a.proof);
            if (!q.exec()) return Error::MigrationFailed;
        }
        if (!session.valid(access)) return Error::AccessDenied;
        rollback.dismiss();
        return db.commit() ? Error::None : Error::CommitUnknown;
    });
    if (result == Error::None) return true;
    if (result == Error::CommitUnknown) {
        const auto verified = run(options,[&](QSqlDatabase &db) {
            QSqlQuery q(db);
            if (!q.prepare("SELECT 1 FROM keyforge.account_operations WHERE operation_id=CAST(? AS uuid) "
                           "AND vault_id=? AND account_id=?")) return Error::InvalidSchema;
            q.addBindValue(receipt);
            q.addBindValue(vault);
            q.addBindValue(id);
            return q.exec() && q.next() ? Error::None : Error::CommitUnknown;
        });
        if (verified == Error::None) return true;
        return fail(&error,message(result));
    }
    return fail(&error,result == Error::InvalidSchema ? "Состав или порядок аккаунтов изменился. Перечитайте список."
                                                       : "Не удалось сохранить порядок. Повторите чтение.");
}

namespace {
template <class Visitor>
bool scan(QSqlQuery &q, VaultSession &session, const Access &access, Visitor visit)
{
    const auto vault = access.version.id;
    if (!q.prepare("SELECT " + columns + ",encrypted_secret FROM keyforge.accounts WHERE vault_id=? "
                   "ORDER BY sort_order,id FOR UPDATE")) return false;
    q.addBindValue(vault);
    if (!q.exec()) return false;
    while (q.next()) {
        Row row;
        if (!readRow(q,row,true) || !PasswordHasher::matches(row.info.proof,
            session.metadataMac(access,canonical(vault,row))) || !visit(row)) return false;
    }
    return !q.lastError().isValid();
}

QString identity(const AccountSummary &a)
{
    return (a.service.trimmed()+QChar::Null+a.username.trimmed()).normalized(QString::NormalizationForm_C).toCaseFolded();
}
}

bool PostgresRepository::reveal(const AccountSummary &row, const VaultSession::Consumer &consumer, QString &error)
{
    const auto status = run(options,[&](QSqlDatabase &db) {
        if (!db.transaction()) return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        QSqlQuery q(db);
        if (!q.exec("SET LOCAL lock_timeout='4s'") || !vaultLock(q,access)
            || !q.prepare("SELECT " + columns + ",encrypted_secret FROM keyforge.accounts WHERE vault_id=? AND id=? FOR SHARE"))
            return Error::AccessDenied;
        q.addBindValue(access.version.id);
        q.addBindValue(row.id);
        Row stored;
        if (!q.exec() || !q.next() || !readRow(q,stored,true)
            || row.type!=stored.info.type || row.counter!=stored.info.counter || row.imported!=stored.info.imported
            || row.profile.algorithm!=stored.info.profile.algorithm || row.profile.digits!=stored.info.profile.digits
            || row.profile.period!=stored.info.profile.period || row.revision!=stored.info.revision
            || row.service!=stored.info.service || row.username!=stored.info.username
            || !PasswordHasher::matches(row.proof,stored.info.proof)
            || !PasswordHasher::matches(row.proof,session.metadataMac(access,canonical(access.version.id,stored)))
            || !session.consumeLockedRecord(access,row.id,stored.sealed,consumer)) return Error::InvalidSchema;
        return Error::None;
    });
    return (status==Error::None && session.valid(access)) || fail(&error,"Аккаунт изменился или недоступен. Обновите список.");
}

bool PostgresRepository::exportBackup(const QString &path, const QString &password, const QList<AccountSummary> &expected,
                                      const std::optional<QSet<qint64>> &selection, const Backup::Active &active, QString &error)
{
    Backup::Data data;
    const auto count = selection ? selection->size() : expected.size();
    if (count>Backup::MaxRows || (selection && !count)) return fail(&error,"Выберите от 1 до 20 000 аккаунтов.");
    data.entries.reserve(static_cast<size_t>(count));
    const auto ready = [&] { return active() && session.valid(access); };
    const auto status = run(options,[&](QSqlDatabase &db) {
        if (!ready() || !db.transaction()) return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        QSqlQuery q(db);
        if (!q.exec("SET LOCAL lock_timeout='4s'") || !vaultLock(q,access,true)) return Error::AccessDenied;
        QStringList names;
        if (!readNames(q,session,access,names)) return Error::InvalidSchema;
        if (!selection) data.categories = names;
        if (!selection && settingsQuery(q,access.version.id,data.settings.emplace(),false)!=Error::None)
            return Error::InvalidSchema;
        qsizetype i = 0;
        if (!scan(q,session,access,[&](const Row &row) {
            const auto &a = row.info;
            if (!ready() || i>=expected.size() || expected.at(i).id!=a.id
                || !PasswordHasher::matches(a.proof,expected.at(i).proof)) return false;
            ++i;
            if (selection && !selection->contains(a.id)) return true;
            if (!a.category.isEmpty()) {
                if (!names.contains(a.category)) return false;
                if (selection && !data.categories.contains(a.category)) data.categories.append(a.category);
            }
            auto &item = data.entries.emplace_back();
            item.row = a;
            return session.consumeLockedRecord(access,a.id,row.sealed,[&](QByteArrayView secret) {
                item.secret = secret.toByteArray();
            });
        }) || i!=expected.size() || data.entries.size()!=static_cast<size_t>(count)) return Error::InvalidSchema;
        return Error::None;
    });
    if (status!=Error::None) return fail(&error,"Невозможно проверить состав копии. Обновите список и повторите.");
    return Backup::save(path,password,data,ready,error);
}

bool PostgresRepository::restoreBackup(const QString &path, const QString &password, Backup::Preview &preview,
                                       const Backup::Approval *approval, const Backup::Active &active, QString &error)
{
    const auto ready = [&] { return active() && session.valid(access); };
    Backup::Data data;
    QByteArray digest;
    preview = {};
    if (!ready() || !Backup::open(path,password,data,digest,error)) return false;
    const auto vault = access.version.id;
    const auto receipt = QUuid::createUuid().toString(QUuid::WithoutBraces);
    Backup::Preview current;
    current.settings = data.settings;
    error = "Не удалось проверить хранилище. Повторите предварительный просмотр.";
    const auto status = run(options,[&](QSqlDatabase &db) {
        if (!ready() || !db.transaction()) return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        QSqlQuery q(db);
        Preferences prefs;
        if (!q.exec("SET LOCAL lock_timeout='4s'") || !vaultLock(q,access,true)
            || settingsQuery(q,vault,prefs,false)!=Error::None) return Error::AccessDenied;
        QSet<QByteArray> known;
        QSet<QString> names;
        QByteArray state("KeyForge/preview/v2");
        QDataStream out(&state,QIODevice::Append);
        out << digest << vault << access.version.revision << prefs.light << prefs.list << prefs.timeout
            << quint8(prefs.order) << prefs.clipboardSeconds << prefs.hidden << prefs.size
            << quint8(prefs.defaultType) << prefs.minimize;
        QStringList existing;
        if (!readNames(q,session,access,existing)) return Error::InvalidSchema;
        out << existing;
        QHash<QString,QString> namesByKey;
        for (const auto &name : existing) namesByKey.insert(name.toCaseFolded(),name);
        for (const auto &name : data.categories) {
            if (!namesByKey.contains(name.toCaseFolded())) {
                current.categories.append(name);
                namesByKey.insert(name.toCaseFolded(),name);
            }
        }
        if (namesByKey.size()>4096) return Error::InvalidSchema;
        qint64 order = 0;
        if (!scan(q,session,access,[&](const Row &row) {
            if (!ready()) return false;
            const auto &a = row.info;
            order = a.order;
            names.insert(identity(a));
            out << a.proof;
            QByteArray key;
            return session.consumeLockedRecord(access,a.id,row.sealed,[&](QByteArrayView secret) {
                key = fingerprint(session,access,secret);
                known.insert(key);
            }) && key.size()==32;
        })) return Error::InvalidSchema;
        QList<QByteArray> keys;
        for (const auto &entry : data.entries) {
            if (!ready()) return Error::AccessDenied;
            const auto key = fingerprint(session,access,entry.secret);
            const auto &a = entry.row;
            Backup::Item item{a,names.contains(identity(a)) || known.contains(key),a.counter};
            if (!a.category.isEmpty()) item.row.category = namesByKey.value(a.category.toCaseFolded());
            if (!minimumCounter(q,session,access,key,item.minimum)) return Error::InvalidSchema;
            out << item.conflict << item.minimum;
            current.items.append(item);
            keys.append(key);
            known.insert(key);
        }
        current.snapshot = session.metadataMac(access,state);
        if (!ready() || current.snapshot.size()!=32) return Error::AccessDenied;
        if (!approval) return Error::None;
        if (!PasswordHasher::matches(approval->snapshot,current.snapshot) || (approval->settings && !data.settings)) {
            error = "Копия или хранилище изменились. Выполните просмотр заново.";
            return Error::InvalidOptions;
        }
        bool changed = false;
        for (const auto &name : std::as_const(current.categories)) {
            if (!ready() || !addName(q,session,access,name)) return Error::MigrationFailed;
            changed = true;
        }
        for (int i=0; i<current.items.size(); ++i) {
            const auto &item = current.items.at(i);
            if (item.conflict) continue;
            Row row;
            auto &a = row.info;
            a = item.row;
            a.counter = item.minimum;
            if (a.type==OtpType::HOTP) {
                if (!approval->counters.contains(i) || approval->counters.value(i)<item.minimum) {
                    error = "Подтвердите актуальные счётчики HOTP. Значения нельзя уменьшать.";
                    return Error::InvalidOptions;
                }
                a.counter = approval->counters.value(i);
            }
            if (!ready() || order==std::numeric_limits<qint64>::max()
                || !q.exec("SELECT nextval('keyforge.accounts_id_seq'),nextval('keyforge.encryption_number')")
                || !q.next()) return Error::MigrationFailed;
            a.id = q.value(0).toLongLong();
            a.order = ++order;
            a.revision = 1;
            const auto sealed = session.sealLockedRecord(access,a.id,q.value(1).toLongLong(),
                                                         data.entries[static_cast<size_t>(i)].secret);
            if (!sealed) return Error::AccessDenied;
            row.sealed = *sealed;
            row.digest = QCryptographicHash::hash(row.sealed.ciphertext,QCryptographicHash::Sha256);
            a.proof = session.metadataMac(access,canonical(vault,row));
            if (!writeRow(q,vault,row,true) || !journal(q,session,access,a,QUuid::createUuid().toString(QUuid::WithoutBraces),
                                                       keys.at(i),a.counter,false)) return Error::MigrationFailed;
            changed = true;
        }
        if (!changed && !approval->settings) {
            error = "Нет новых аккаунтов для восстановления.";
            return Error::InvalidOptions;
        }
        if (approval->settings) prefs = *data.settings;
        if (settingsQuery(q,vault,prefs,true)!=Error::None
            || !q.prepare("UPDATE keyforge.settings SET restore_receipt=CAST(? AS uuid) WHERE vault_id=?"))
            return Error::MigrationFailed;
        q.addBindValue(receipt);
        q.addBindValue(vault);
        if (!q.exec() || q.numRowsAffected()!=1 || !ready()) return Error::MigrationFailed;
        rollback.dismiss();
        return db.commit() ? Error::None : Error::CommitUnknown;
    });
    if (status==Error::CommitUnknown) {
        const auto check = run(options,[&](QSqlDatabase &db) {
            QSqlQuery q(db);
            if (!q.prepare("SELECT 1 FROM keyforge.settings WHERE vault_id=? AND restore_receipt=CAST(? AS uuid)"))
                return Error::InvalidSchema;
            q.addBindValue(vault);
            q.addBindValue(receipt);
            return q.exec() && q.next() ? Error::None : Error::CommitUnknown;
        });
        if (check!=Error::None) return fail(&error,message(status));
    } else if (status!=Error::None) return false;
    if (!ready()) return fail(&error,"Операция прервана. Проверьте результат после входа.");
    preview = std::move(current);
    error.clear();
    return true;
}

bool PostgresRepository::verifyCode(const AccountSummary &row, quint64 time, const QString &input,
                                    bool &matches, QString &error)
{
    matches = false;
    const auto &profile = row.profile;
    const bool timed = row.type==OtpType::TOTP;
    if (!profile.valid(row.type) || (!timed && !row.counter))
        return fail(&error,"Сначала получите код HOTP.");
    bool valid = false;
    bool equal = false;
    const bool read = reveal(row,[&](QByteArrayView bytes) {
        const QLatin1StringView secret(bytes.data(),bytes.size());
        const auto format = row.imported ? Otp::SecretFormat::LegacyFile : Otp::SecretFormat::Strict;
        QString computed;
        const auto wipe = qScopeGuard([&] { clearSensitive(computed); });
        valid = timed ? Otp::totp(secret,time,profile.period,profile.digits,&computed,nullptr,format,profile.algorithm)
                      : Otp::hotp(secret,row.counter-1,profile.digits,&computed,nullptr,format,profile.algorithm);
        equal = valid && input.size()==computed.size()
            && CRYPTO_memcmp(input.constData(),computed.constData(),size_t(profile.digits)*sizeof(QChar))==0;
    },error);
    if (!read || !valid) return false;
    matches = equal;
    return true;
}

bool PostgresRepository::categories(QStringList &names, QString &error) const
{
    names.clear();
    const auto status = run(options,[&](QSqlDatabase &db) {
        if (!db.transaction()) return Error::ConnectionFailed;
        const auto rollback = qScopeGuard([&] { db.rollback(); });
        QSqlQuery q(db);
        if (!q.exec("SET LOCAL lock_timeout='4s'") || !vaultLock(q,access)) return Error::AccessDenied;
        return readNames(q,session,access,names) ? Error::None : Error::InvalidSchema;
    });
    if (status==Error::None && session.valid(access)) return true;
    names.clear();
    return fail(&error,"Не удалось прочитать категории. Проверьте структуру и целостность хранилища.");
}

bool PostgresRepository::changeCategory(const QString &before, const QString &after,
                                        const QList<AccountSummary> &expected, QString &error)
{
    if (before==after || (!after.isEmpty() && !RecordManager::validCategory(after)))
        return fail(&error,"Проверьте название категории. Допустимо до 63 байт UTF-8.");
    const auto vault = access.version.id;
    const auto status = run(options,[&](QSqlDatabase &db) {
        if (!db.transaction()) return Error::ConnectionFailed;
        auto rollback = qScopeGuard([&] { db.rollback(); });
        QSqlQuery q(db);
        QStringList names;
        if (!q.exec("SET LOCAL lock_timeout='4s'") || !vaultLock(q,access,true)
            || !readNames(q,session,access,names)) return Error::AccessDenied;
        if (!before.isEmpty() && !names.removeOne(before)) return Error::InvalidSchema;
        if (!after.isEmpty() && (names.size()>=4096 || names.contains(after,Qt::CaseInsensitive)
            || !addName(q,session,access,after))) return Error::InvalidOptions;
        if (!before.isEmpty()) {
            QList<Row> updates;
            qsizetype index = 0;
            if (!scan(q,session,access,[&](const Row &row) {
                if (index>=expected.size() || !PasswordHasher::matches(expected.at(index++).proof,row.info.proof))
                    return false;
                if (row.info.category==before) updates.append(row);
                return true;
            }) || index!=expected.size()) return Error::InvalidSchema;
            for (auto &row : updates) {
                auto &a = row.info;
                if (a.revision==std::numeric_limits<qint64>::max()) return Error::InvalidSchema;
                ++a.revision;
                a.category = after;
                a.proof = session.metadataMac(access,canonical(vault,row));
                if (!writeRow(q,vault,row,false)
                    || !journal(q,session,access,a,QUuid::createUuid().toString(QUuid::WithoutBraces),{},0,false))
                    return Error::MigrationFailed;
            }
            if (!q.prepare("DELETE FROM keyforge.categories WHERE vault_id=? AND name=?"))
                return Error::InvalidSchema;
            q.addBindValue(vault);
            q.addBindValue(before);
            if (!q.exec() || q.numRowsAffected()!=1) return Error::MigrationFailed;
        }
        if (!session.valid(access)) return Error::AccessDenied;
        rollback.dismiss();
        return db.commit() ? Error::None : Error::CommitUnknown;
    });
    if (status==Error::None && session.valid(access)) return true;
    if (status==Error::CommitUnknown) return fail(&error,message(status));
    return fail(&error,"Категории или аккаунты изменились. Проверьте данные и обновите список.");
}
