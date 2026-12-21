#include "storage/record_manager.h"
#include "core/otp.h"
#include "core/secret_generator.h"
#include <algorithm>
#include "core/sensitive_data.h"

#include <QScopeGuard>
#include <QRandomGenerator>
#include <QByteArray>

#include <cstring>
#include <limits>
#include <utility>

RecordManager::RecordManager(const QString &filePath)
    : repository(filePath) {
}

bool RecordManager::loadAll(QList<AccountSummary> *accounts, QString *error)
{
    if (backend)
        return accounts && backend->load(*accounts, error);
    return repository.readSummaries(accounts, error);
}

bool RecordManager::isCurrent() const
{
    return repository.isCurrent();
}

namespace {

bool setText(char *target, std::size_t capacity, const QString &value,
             const QString &field, QString *error)
{
    QByteArray bytes = value.toUtf8();
    const auto cleanup = qScopeGuard([&] { clearSensitive(bytes); });
    if (bytes.isEmpty() || bytes.contains('\0') || !value.isValidUtf16()) {
        if (error) *error = field + ": введите корректное непустое значение.";
        return false;
    }
    if (bytes.size() >= static_cast<qsizetype>(capacity)) {
        if (error) *error = field + QString(": превышен предел в %1 байт.").arg(capacity - 1);
        return false;
    }
    std::memset(target, 0, capacity);
    std::memcpy(target, bytes.constData(), static_cast<std::size_t>(bytes.size()));
    return true;
}

}

bool RecordManager::setFields(AccountRecord &record, const QString &service,
                              const QString &username, OtpType type, QString *error)
{
    if (type != OtpType::TOTP && type != OtpType::HOTP) {
        if (error) *error = "Неизвестный тип OTP.";
        return false;
    }
    record.type = type;
    return setText(record.service, SERVICE_SIZE, service.trimmed(), "Сервис", error)
        && setText(record.username, USERNAME_SIZE, username.trimmed(), "Логин", error);
}

bool RecordManager::validateFields(const QString &service, const QString &username,
                                   OtpType type, QString *error)
{
    AccountRecord record{};
    return setFields(record, service, username, type, error);
}

bool RecordManager::validCategory(const QString &name)
{
    return !name.isEmpty() && name==name.trimmed() && name.isValidUtf16() && name.toUtf8().size()<=63
        && std::all_of(name.cbegin(),name.cend(),[](QChar ch) { return ch.isPrint(); });
}

bool RecordManager::validateOtpSecret(const QString &secret, QString *error)
{
    if (secret.size()<=128 && Otp::isValidNewSecret(secret)) return true;
    if (error) *error = "Введите Base32-ключ до 128 символов, содержащий не менее 16 байт.";
    return false;
}

bool RecordManager::validateNewSecret(const QString &secret, QString *error)
{
    if (secret.size() >= static_cast<qsizetype>(SECRET_SIZE)) {
        if (error) *error = QString("Секрет может содержать до %1 символов с разделителями.").arg(SECRET_SIZE - 1);
        return false;
    }
    if (!Otp::isValidNewSecret(secret)) {
        if (error) *error = "Введите корректный Base32-секрет длиной не менее 16 байт после декодирования.";
        return false;
    }
    return true;
}

bool RecordManager::setSecret(AccountRecord &record, const QString &secret, QString *error)
{
    if (!validateNewSecret(secret, error))
        return false;

    clearSensitive(record.secret);
    const auto normalized = QStringView(secret).trimmed();
    for (qsizetype i = 0; i < normalized.size(); ++i)
        record.secret[i] = normalized[i].toUpper().toLatin1();
    return true;
}

bool RecordManager::add(const QString &service, const QString &username, const QString &secret,
                        OtpType type, std::uint32_t &createdId, QString *error) const
{
    createdId = 0;
    AccountRecord created{};
    const auto cleanup = qScopeGuard([&] { clearSensitive(created.secret); });
    if (!add(service, username, secret, type, &created, error))
        return false;
    createdId = created.id;
    return true;
}

bool RecordManager::add(const QString &service,
                        const QString &username,
                        const QString &secret,
                        OtpType type,
                        AccountRecord *created,
                        QString *error) const
{
    AccountRecord local{};
    AccountRecord &record = created ? *created : local;
    clearSensitive(record.secret);
    record = {};
    auto cleanup = qScopeGuard([&] {
        clearSensitive(record.secret);
        record = {};
    });
    if (!setFields(record, service, username, type, error) || !setSecret(record, secret, error))
        return false;

    bool found = false;

    for (int attempt = 0; attempt < 100; ++attempt) {
        const std::uint32_t candidate =
            QRandomGenerator::global()->generate();

        if (candidate == 0) {
            continue;
        }

        AccountRecord existing{};
        const auto wipe = qScopeGuard([&] { clearSensitive(existing.secret); });
        bool exists = false;

        if (!repository.findById(candidate, &existing, &exists, error)) {
            return false;
        }

        if (!exists) {
            record.id = candidate;
            found = true;
            break;
        }
    }

    if (!found) {
        if (error) *error = "Не удалось создать запись.";
        return false;
    }

    if (!repository.append(record, error)) {
        return false;
    }

    if (created)
        cleanup.dismiss();

    return true;
}

bool RecordManager::update(const AccountSummary &original,
                           const QString &service, const QString &username, OtpType type,
                           const std::optional<QString> &replacement, QString *error) const
{
    AccountRecord current{};
    const auto cleanup = qScopeGuard([&] { clearSensitive(current.secret); });
    if (backend) {
        auto changed = original;
        changed.service = service;
        changed.username = username;
        changed.type = type;
        return backend->edit(original, changed, replacement, error);
    }
    if (original.id <= 0 || original.id > UINT32_MAX)
        return false;
    const auto id = static_cast<std::uint32_t>(original.id);
    bool found = false;
    if (replacement) {
        if (!repository.readSelected(id, current, error))
            return false;
        found = true;
    } else if (!repository.findById(id, &current, &found, error)) {
        return false;
    }
    if (!found || original.type != current.type) {
        if (error) *error = "Запись изменилась. Обновите список и повторите редактирование.";
        return false;
    }
    return saveUpdate(current, service, username, type, replacement, error);
}

bool RecordManager::update(const AccountRecord &original,
                           const QString &service,
                           const QString &username,
                           OtpType type,
                           const std::optional<QString> &replacement,
                           QString *error) const
{
    if (!original.id || !std::memchr(original.service, '\0', SERVICE_SIZE)
        || !std::memchr(original.username, '\0', USERNAME_SIZE)
        || !std::memchr(original.secret, '\0', SECRET_SIZE)) {
        if (error) *error = "Некорректная исходная запись.";
        return false;
    }

    AccountRecord current{};
    const auto cleanup = qScopeGuard([&] { clearSensitive(current.secret); });
    bool found = false;
    if (!repository.findById(original.id, &current, &found, error))
        return false;
    if (!found || original.type != current.type ||
        (replacement && std::strcmp(current.secret, original.secret) != 0)) {
        if (error) *error = "Запись изменилась. Обновите список и повторите редактирование.";
        return false;
    }
    return saveUpdate(current, service, username, type, replacement, error);
}

bool RecordManager::saveUpdate(AccountRecord &current, const QString &service,
                               const QString &username, OtpType type,
                               const std::optional<QString> &replacement, QString *error) const
{
    if (!setFields(current, service, username, type, error))
        return false;
    if (replacement && !setSecret(current, *replacement, error))
        return false;

    bool updated = false;
    if (!repository.updateById(current.id, current, &updated, error))
        return false;
    if (!updated && error)
        *error = "Запись не была изменена.";
    return updated;
}

bool RecordManager::remove(std::uint32_t id, QString *error) const {
    bool deleted = false;

    if (!repository.deleteById(id, &deleted, error)) {
        return false;
    }

    if (!deleted && error) {
        *error = "Запись не найдена.";
    }

    return deleted;
}

bool RecordManager::find(std::uint32_t id,
                         AccountRecord *record,
                         bool *found,
                         QString *error) const {
    return repository.findById(id, record, found, error);
}

bool RecordManager::generateTotp(std::uint32_t id, std::uint64_t unixTime,
                                 QString *code, QString *error) const
{
    if (!code)
        return false;
    clearSensitive(*code);
    AccountRecord record{};
    const auto cleanup = qScopeGuard([&] { clearSensitive(record.secret); });
    if (!repository.readSelected(id, record, error))
        return false;
    if (record.type != OtpType::TOTP) {
        if (error) *error = "Для этой записи используется HOTP.";
        return false;
    }
    return Otp::totp(QLatin1StringView(record.secret), unixTime, 30, 6, code, error,
                     Otp::SecretFormat::LegacyFile);
}

bool RecordManager::generateNextHotp(std::uint32_t id,
                                     QString *code,
                                     QString *error) const {
    if (!code) {
        if (error) *error = "Не передан указатель для OTP-кода.";
        return false;
    }

    clearSensitive(*code);
    AccountRecord record{};
    const auto cleanup = qScopeGuard([&] { clearSensitive(record.secret); });
    bool found = false;

    if (!repository.findById(id, &record, &found, error)) {
        return false;
    }

    if (!found) {
        if (error) *error = "Запись не найдена.";
        return false;
    }

    if (record.type != OtpType::HOTP) {
        if (error) *error = "Для этой записи используется TOTP.";
        return false;
    }

    if (record.counter == std::numeric_limits<std::uint64_t>::max()) {
        if (error) *error = "Счётчик HOTP достиг максимального значения.";
        return false;
    }

    QString generatedCode;
    const auto wipe = qScopeGuard([&] { clearSensitive(generatedCode); });

    if (!Otp::hotp(QLatin1StringView(record.secret), record.counter, 6,
                   &generatedCode, error, Otp::SecretFormat::LegacyFile)) {
        return false;
    }

    ++record.counter;

    bool updated = false;

    if (!repository.updateById(id, record, &updated, error)) {
        return false;
    }

    if (!updated) {
        if (error) *error = "Не удалось сохранить новый счётчик HOTP.";
        return false;
    }

    *code = std::move(generatedCode);
    return true;
}

RecordManager::RecordManager(AccountStore &store) : backend(&store), repository(QString()) {}

bool RecordManager::add(AccountSummary &row, const QString &secret, QString *error)
{
    if (backend)
        return backend->insert(row, secret, error);
    std::uint32_t id = 0;
    const bool ok = add(row.service, row.username, secret, row.type, id, error);
    row.id = id;
    return ok;
}

bool RecordManager::addGenerated(AccountSummary &row, QString *error)
{
    QString secret;
    const auto wipe = qScopeGuard([&] { clearSensitive(secret); });
    if (!SecretGenerator::generate(secret,row.profile.algorithm)) {
        if (error) *error = "Не удалось создать секрет.";
        return false;
    }
    return add(row, secret, error);
}

bool RecordManager::save(const AccountSummary &original, AccountSummary &row,
                         const std::optional<QString> &replacement, QString *error)
{
    return backend ? backend->edit(original, row, replacement, error)
                   : update(original, row.service, row.username, row.type, replacement, error);
}

bool RecordManager::remove(const AccountSummary &row, QString *error)
{
    return backend ? backend->erase(row, error)
                   : row.id > 0 && row.id <= UINT32_MAX && remove(static_cast<std::uint32_t>(row.id), error);
}

bool RecordManager::current(const AccountSummary &row, QString *error)
{
    return backend ? backend->current(row, error) : isCurrent();
}

bool RecordManager::generate(AccountSummary &row, quint64 time, QString &code, QString *error)
{
    if (backend)
        return backend->generate(row, time, code, error);
    if (row.id <= 0 || row.id > UINT32_MAX)
        return false;
    const auto id = static_cast<std::uint32_t>(row.id);
    return row.type == OtpType::HOTP ? generateNextHotp(id, &code, error)
                                     : generateTotp(id, time, &code, error);
}

QList<AccountSummary> RecordManager::filter(QList<AccountSummary> rows, const QString &search,
                                           std::optional<OtpType> type, bool favorites, Order order)
{
    rows.removeIf([&](const AccountSummary &row) {
        return (type && row.type != *type) || (favorites && !row.favorite)
            || (!row.service.contains(search, Qt::CaseInsensitive)
                && !row.username.contains(search, Qt::CaseInsensitive));
    });
    std::stable_sort(rows.begin(), rows.end(), [order](const AccountSummary &a, const AccountSummary &b) {
        switch (order) {
        case Order::Manual: return a.order < b.order;
        case Order::Service: return a.service.compare(b.service, Qt::CaseInsensitive) < 0;
        case Order::Type: return a.type < b.type;
        case Order::Created: return a.created < b.created;
        }
        return false;
    });
    return rows;
}
