#include "database/migration_service.h"
#include "database/postgres_repository.h"
#include "auth/key_manager.h"
#include "auth/password_hasher.h"
#include "core/otp.h"
#include "core/secret_cipher.h"
#include "core/sensitive_data.h"
#include "storage/file_repository.h"

#include <QDir>
#include <QFile>
#include <QScopeGuard>
#include <QTemporaryFile>
#include <openssl/rand.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>

namespace {
const QByteArray magic("KeyForge/files/v1");
constexpr int authBytes = 60;
static_assert(sizeof(AccountRecord) == 208);

bool readFiles(const QString &directory, QByteArray &data)
{
    QFile auth(directory + "/auth.bin");
    QFile accounts(directory + "/accounts.dat");
    if (!auth.open(QIODevice::ReadOnly) || !accounts.open(QIODevice::ReadOnly)
        || auth.size() != authBytes || accounts.size() < 0 || accounts.size() > INT_MAX - 1024)
        return false;
    data.resize(authBytes + accounts.size());
    return auth.read(data.data(), authBytes) == authBytes
        && accounts.read(data.data() + authBytes, data.size() - authBytes) == data.size() - authBytes
        && accounts.atEnd();
}

bool backupFiles(const QString &directory, const QString &password, const QByteArray &files, QString &path)
{
    QByteArray salt(32, Qt::Uninitialized);
    VaultPasswordKeys keys;
    if (RAND_bytes(reinterpret_cast<unsigned char *>(salt.data()), 32) != 1
        || !PasswordHasher::deriveVaultKeys(password, salt, {}, keys))
        return false;
    const auto header = magic + salt;
    const auto sealed = SecretCipher::encryptOnce(keys.wrappingKey, files, header, 0);
    if (!sealed)
        return false;
    QTemporaryFile file(directory + "/KeyForge-v1-XXXXXX.kfb");
    const auto contents = header + sealed->nonce + sealed->authTag + sealed->ciphertext;
    if (!file.open() || file.write(contents) != contents.size() || !file.flush() || fsync(file.handle()) != 0)
        return false;
    const auto name = file.fileName();
    file.close();
    const int fd = open(QFile::encodeName(directory).constData(), O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return false;
    const bool synced = fsync(fd) == 0;
    close(fd);
    QByteArray restored;
    const auto wipe = qScopeGuard([&] { clearSensitive(restored); });
    if (!synced || !MigrationService::restore(name, password, restored) || restored != files)
        return false;
    file.setAutoRemove(false);
    path = name;
    return true;
}
}

bool MigrationService::restore(const QString &path, const QString &password, QByteArray &files)
{
    clearSensitive(files);
    QFile input(path);
    if (!input.open(QIODevice::ReadOnly) || input.size() > INT_MAX)
        return false;
    const auto header = input.read(magic.size() + 32);
    VaultPasswordKeys keys;
    if (!header.startsWith(magic) || header.size() != magic.size() + 32
        || !PasswordHasher::deriveVaultKeys(password, header.right(32), {}, keys))
        return false;
    EncryptedData sealed;
    sealed.nonce = input.read(12);
    sealed.authTag = input.read(16);
    sealed.ciphertext = input.readAll();
    return input.error() == QFileDevice::NoError && sealed.ciphertext.size() >= authBytes
        && (sealed.ciphertext.size() - authBytes) % sizeof(AccountRecord) == 0
        && SecretCipher::decrypt(keys.wrappingKey, sealed, header, files);
}

MigrationService::Status MigrationService::transfer(const DatabaseConnection::Options &options, AuthManager &legacy,
                                                    const QString &password, const QString &newPassword,
                                                    QString &backup)
{
    backup.clear();
    VaultRepository repository(options);
    VaultRepository::Snapshot current;
    const auto status = repository.load(current);
    if (status != Status::Missing)
        return status == Status::Success ? Status::AlreadyExists : status;
    if (!AuthManager::validateNewPassword(newPassword))
        return Status::InvalidPassword;
    AuthManager::Request attempt;
    const auto started = legacy.begin(false, password, attempt);
    if (started != Status::Success)
        return started;
    AuthManager::calculate(attempt);
    const auto directory = QFileInfo(legacy.accountsPath()).absolutePath();
    QFile sourceAuth(directory + "/auth.bin");
    QByteArray checked;
    const auto wipeAuth = qScopeGuard([&] { clearSensitive(checked); });
    if (sourceAuth.open(QIODevice::ReadOnly))
        checked = sourceAuth.read(authBytes + 1);
    const auto result = legacy.finish(attempt);
    if (result != Status::Success)
        return result;
    QByteArray files;
    QList<AccountRecord> rows;
    const auto wipe = qScopeGuard([&] {
        clearSensitive(files);
        for (auto &row : rows)
            clearSensitive(row.secret);
    });
    if (checked.size() != authBytes || !readFiles(directory, files) || !files.startsWith(checked)
        || !FileRepository(legacy.accountsPath()).readAll(&rows)
        || files.size() != authBytes + rows.size() * static_cast<qsizetype>(sizeof(AccountRecord)))
        return Status::CorruptData;
    for (qsizetype i = 0; i < rows.size(); ++i) {
        const auto &row = rows.at(i);
        QString sample;
        const auto clear = qScopeGuard([&] { clearSensitive(sample); });
        AccountRecord saved{};
        const auto erase = qScopeGuard([&] { clearSensitive(saved.secret); });
        std::memcpy(&saved, files.constData() + authBytes + i * sizeof(AccountRecord), sizeof(saved));
        if (saved.id != row.id || saved.type != row.type || saved.counter != row.counter
            || std::memcmp(saved.service, row.service, SERVICE_SIZE) != 0
            || std::memcmp(saved.username, row.username, USERNAME_SIZE) != 0
            || std::memcmp(saved.secret, row.secret, SECRET_SIZE) != 0
            || QString::fromUtf8(row.service).trimmed().isEmpty()
            || !Otp::hotp(QLatin1StringView(row.secret), row.counter, 6, &sample, nullptr, Otp::SecretFormat::LegacyFile))
            return Status::CorruptData;
    }
    if (!backupFiles(directory, newPassword, files, backup))
        return Status::SaveError;

    std::unique_ptr<KeyManager> key;
    return repository.create([&](qint64 id) -> PasswordChange::Result {
        auto credentials = KeyManager::create(id, newPassword);
        key = std::make_unique<KeyManager>(id);
        if (!credentials || key->unlock(newPassword, *credentials) != KeyManager::Result::Success)
            return {Status::CryptoError, std::nullopt};
        return {Status::Success, std::move(credentials)};
    }, [] { return true; }, [&](QSqlDatabase &db, qint64 id) {
        QByteArray check;
        const auto clear = qScopeGuard([&] { clearSensitive(check); });
        return PostgresRepository::importRows(db, id, *key, rows)
            && readFiles(directory, check) && files == check;
    }).status;
}
