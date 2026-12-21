#include "auth/auth_manager.h"
#include "auth/password_hasher.h"
#include "auth/password_policy.h"
#include "core/sensitive_data.h"
#include "storage/file_repository.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QScopeGuard>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <sys/stat.h>
#include <type_traits>
#include <utility>

namespace {

using Status = AuthManager::Status;

constexpr char AUTH_MAGIC[8] = {
    'K', 'F', 'A', 'U', 'T', 'H', '0', '1'
};

constexpr std::uint32_t AUTH_VERSION = 1;

struct AuthRecord {
    char magic[8]{};
    std::uint32_t version = AUTH_VERSION;
    unsigned char salt[PasswordHasher::SaltSize]{};
    unsigned char hash[PasswordHasher::HashSize]{};
};

static_assert(
    std::is_trivially_copyable<AuthRecord>::value,
    "AuthRecord must be trivially copyable"
);

Status readAuthRecord(const QString &path, AuthRecord &record)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Unbuffered))
        return Status::ReadError;
    const auto size = file.size();
    if (file.error() != QFileDevice::NoError)
        return Status::ReadError;
    if (size != static_cast<qint64>(sizeof(record)))
        return Status::CorruptData;
    if (file.read(reinterpret_cast<char *>(&record), sizeof(record)) != sizeof(record))
        return Status::ReadError;
    if (std::memcmp(record.magic, AUTH_MAGIC, sizeof(AUTH_MAGIC)) != 0
        || record.version != AUTH_VERSION)
        return Status::CorruptData;
    return Status::Success;
}

bool checkFile(const QString &path, bool &exists)
{
    struct stat status{};
    if (::lstat(QFile::encodeName(path).constData(), &status) == 0) {
        exists = true;
        return S_ISREG(status.st_mode);
    }
    exists = false;
    return errno == ENOENT;
}

Status inspect(const QString &path, bool &exists, AuthRecord &record)
{
    const QDir directory = QFileInfo(path).dir();
    bool accounts = false;
    if (!checkFile(path, exists) || !checkFile(directory.filePath("accounts.dat"), accounts))
        return Status::ReadError;
    if (!exists && !accounts) {
        bool exported = false;
        if (!checkFile(directory.filePath("hotp_accounts.dat"), exported))
            return Status::ReadError;
        if (!exported)
            return Status::Success;
    }
    if (!exists || !accounts)
        return Status::Incomplete;

    QFile data(directory.filePath("accounts.dat"));
    if (!data.open(QIODevice::ReadOnly))
        return Status::ReadError;
    return readAuthRecord(path, record);
}

Status prepare(const QString &path, bool setup, const QString &password, AuthRecord &record)
{
    bool exists = false;
    const auto status = inspect(path, exists, record);
    if (status != Status::Success)
        return status;
    if (setup && exists)
        return Status::AlreadyExists;
    if (!setup && !exists)
        return Status::Incomplete;

    QByteArray salt, hash;
    const auto cleanup = qScopeGuard([&] {
        clearSensitive(salt);
        clearSensitive(hash);
    });
    if (setup) {
        if (!PasswordHasher::generateSalt(&salt))
            return Status::RandomError;
    } else {
        salt = QByteArray(reinterpret_cast<const char *>(record.salt), PasswordHasher::SaltSize);
    }
    if (!PasswordHasher::hashPassword(password, salt, &hash))
        return Status::CryptoError;

    if (setup) {
        std::memcpy(record.magic, AUTH_MAGIC, sizeof(AUTH_MAGIC));
        std::memcpy(record.salt, salt.constData(), sizeof(record.salt));
        std::memcpy(record.hash, hash.constData(), sizeof(record.hash));
        return Status::Success;
    }

    const auto expected = QByteArray::fromRawData(reinterpret_cast<const char *>(record.hash),
                                                  PasswordHasher::HashSize);
    return PasswordHasher::matches(hash, expected) ? Status::Success : Status::WrongPassword;
}

Status save(const QString &path, const QString &accounts, const AuthRecord &record)
{
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Unbuffered)
        || !file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        || file.write(reinterpret_cast<const char *>(&record), sizeof(record)) != sizeof(record)
        || !FileRepository(accounts).createEmpty())
        return Status::SaveError;

    if (!file.commit()) {
        QFile::remove(accounts);
        return Status::SaveError;
    }
    return Status::Success;
}

}

struct AuthManager::Attempt {
    Attempt(QString path, bool initial, QString input)
        : filePath(std::move(path)), setup(initial), password(std::move(input)) {}

    ~Attempt()
    {
        clearSensitive(password);
        OPENSSL_cleanse(&record, sizeof(record));
    }

    QString filePath;
    bool setup;
    std::mutex mutex;
    QString password;
    AuthRecord record{};
    std::atomic<Status> result{Status::Busy};
};

AuthManager::AuthManager(const QString &path, Now timeSource)
    : filePath(path), now(std::move(timeSource))
{
}

QString AuthManager::accountsPath() const
{
    return QFileInfo(filePath).dir().filePath("accounts.dat");
}

QString AuthManager::message(Status status)
{
    switch (status) {
    case Status::Success: return {};
    case Status::WrongPassword: return "Неверный мастер-пароль.";
    case Status::InvalidPassword: return "Проверьте введённый пароль.";
    case Status::ConfirmationMismatch: return "Введённые пароли не совпадают.";
    case Status::CorruptData: return "Данные авторизации повреждены или имеют неизвестный формат.";
    case Status::ReadError: return "Не удалось прочитать хранилище. Проверьте доступ к файлам.";
    case Status::Incomplete: return "Хранилище неполное. Восстановите исходные файлы перед входом.";
    case Status::CryptoError: return "Не удалось выполнить криптографическую операцию. Повторите попытку.";
    case Status::RandomError: return "Не удалось получить случайные данные. Повторите попытку.";
    case Status::SaveError: return "Не удалось сохранить хранилище. Проверьте права доступа и место на диске.";
    case Status::AlreadyExists: return "Хранилище уже создано. Откройте приложение заново.";
    case Status::Busy: return "Дождитесь завершения текущей операции.";
    case Status::Delayed: return "Дождитесь окончания паузы перед входом.";
    case Status::Missing: return "Хранилище ещё не создано.";
    case Status::Conflict: return "Защита хранилища изменилась. Войдите заново.";
    case Status::Locked: return "Хранилище заблокировано.";
    case Status::Unavailable: return "Нет доступа к локальной базе данных.";
    case Status::CommitUnknown: return "Результат сохранения неизвестен. Проверьте состояние хранилища перед повтором.";
    case Status::Cancelled: return "Операция отменена.";
    }
    return "Не удалось выполнить операцию.";
}

bool AuthManager::hasCredentials(bool *exists, QString *error) const
{
    if (!exists)
        return false;
    AuthRecord record{};
    const auto cleanup = qScopeGuard([&] { OPENSSL_cleanse(&record, sizeof(record)); });
    const auto status = inspect(filePath, *exists, record);
    if (error)
        *error = message(status);
    return status == Status::Success;
}

bool AuthManager::validateNewPassword(const QString &password, QString *error)
{
    return PasswordPolicy::validate(password, error);
}

int AuthManager::remainingSeconds() const
{
    const auto instant = now();
    if (!failures || deadline <= instant)
        return 0;
    return static_cast<int>(std::chrono::ceil<std::chrono::seconds>(deadline - instant).count());
}

AuthManager::Status AuthManager::begin(bool setup, QString password, Request &request)
{
    const auto wipe = qScopeGuard([&] { clearSensitive(password); });
    if (active)
        return Status::Busy;
    if (!setup && remainingSeconds() > 0)
        return Status::Delayed;
    if (password.isEmpty() || (setup && !validateNewPassword(password)))
        return Status::InvalidPassword;

    active = std::make_shared<Attempt>(filePath, setup, std::move(password));
    request = active;
    return Status::Success;
}

void AuthManager::calculate(const Request &request)
{
    if (!request)
        return;
    QString password;
    {
        const std::lock_guard lock(request->mutex);
        password.swap(request->password);
    }
    if (password.isEmpty())
        return;
    const auto wipe = qScopeGuard([&] { clearSensitive(password); });
    request->result = prepare(request->filePath, request->setup, password, request->record);
}

void AuthManager::cancel(const Request &request)
{
    if (!request || request != active)
        return;
    const std::lock_guard lock(request->mutex);
    clearSensitive(request->password);
    active.reset();
}

AuthManager::Status AuthManager::finish(const Request &request)
{
    if (!request || request != active)
        return Status::Cancelled;
    const auto status = request->result.load();
    if (status == Status::Busy)
        return status;
    active.reset();
    const auto wipe = qScopeGuard([&] { OPENSSL_cleanse(&request->record, sizeof(request->record)); });
    if (status != Status::Success && status != Status::WrongPassword)
        return status;

    AuthRecord current{};
    const auto cleanup = qScopeGuard([&] { OPENSSL_cleanse(&current, sizeof(current)); });
    bool exists = false;
    const auto checked = inspect(filePath, exists, current);
    if (checked != Status::Success)
        return checked;
    if (request->setup)
        return exists ? Status::AlreadyExists : save(filePath, accountsPath(), request->record);

    if (!exists || CRYPTO_memcmp(&current, &request->record, sizeof(current)) != 0)
        return Status::ReadError;
    if (status == Status::WrongPassword) {
        failures = std::min(failures + 1, delays.size());
        deadline = now() + std::chrono::seconds(delays[failures - 1]);
    } else {
        failures = 0;
        deadline = {};
    }
    return status;
}

AuthManager::Status AuthManager::perform(bool setup, const QString &password)
{
    Request request;
    const auto status = begin(setup, password, request);
    if (status != Status::Success)
        return status;
    calculate(request);
    return finish(request);
}

bool AuthManager::registerPassword(const QString &password, QString *error)
{
    if (!validateNewPassword(password, error))
        return false;
    const auto status = perform(true, password);
    if (error)
        *error = message(status);
    return status == Status::Success;
}

bool AuthManager::authenticate(const QString &password, bool *authenticated, QString *error)
{
    if (!authenticated)
        return false;
    const auto status = perform(false, password);
    *authenticated = status == Status::Success;
    if (error)
        *error = message(status);
    return *authenticated || status == Status::WrongPassword;
}
