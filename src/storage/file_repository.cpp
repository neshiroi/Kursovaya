#include "storage/file_repository.h"
#include "core/sensitive_data.h"

#include <QFile>
#include <QSet>
#include <QScopeGuard>
#include <QSaveFile>
#include <QFileDevice>
#include <cstring>

namespace {

bool isValidRecord(const AccountRecord &record)
{
    if (record.id == 0) {
        return false;
    }

    if (record.type != OtpType::TOTP &&
        record.type != OtpType::HOTP) {
        return false;
    }

    if (!std::memchr(record.service, '\0', SERVICE_SIZE)) {
        return false;
    }

    if (!std::memchr(record.username, '\0', USERNAME_SIZE)) {
        return false;
    }

    if (!std::memchr(record.secret, '\0', SECRET_SIZE)) {
        return false;
    }

    if (record.service[0] == '\0' ||
        record.secret[0] == '\0') {
        return false;
    }

    return QByteArrayView(record.service).isValidUtf8()
        && QByteArrayView(record.username).isValidUtf8();
}

bool fail(QString *error, const QString &message)
{
    if (error) *error = message;
    return false;
}

bool openInput(QFile &file, QString *error)
{
    if (!file.open(QIODevice::ReadOnly | QIODevice::Unbuffered))
        return fail(error, "Не удалось открыть хранилище для чтения.");
    if (file.size() % static_cast<qint64>(sizeof(AccountRecord)) != 0)
        return fail(error, "Нарушен формат бинарного файла.");
    return true;
}

bool readRecord(QFile &file, AccountRecord &record, QSet<std::uint32_t> &ids, QString *error)
{
    if (file.read(reinterpret_cast<char *>(&record), sizeof(record)) != sizeof(record))
        return fail(error, "Ошибка чтения записи.");
    if (!isValidRecord(record) || ids.contains(record.id))
        return fail(error, "В хранилище обнаружена повреждённая или повторяющаяся запись.");
    ids.insert(record.id);
    return true;
}

bool matches(const struct stat &a, const struct stat &b)
{
    return S_ISREG(a.st_mode) && a.st_dev == b.st_dev && a.st_ino == b.st_ino
        && a.st_size == b.st_size
        && a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec
        && a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

template<typename Visitor>
bool scan(QFile &input, Visitor visit, QString *error)
{
    QSet<std::uint32_t> ids;
    while (!input.atEnd()) {
        AccountRecord record{};
        const auto cleanup = qScopeGuard([&] { clearSensitive(record.secret); });
        const qint64 offset = input.pos();
        if (!readRecord(input, record, ids, error))
            return false;
        visit(record, offset);
    }
    if (input.error() != QFileDevice::NoError || input.pos() != input.size())
        return fail(error, "Не удалось прочитать хранилище полностью.");
    return true;
}

void clearRecords(QList<AccountRecord> &records)
{
    if (records.isDetached()) {
        for (auto &record : records)
            clearSensitive(record.secret);
    }
    records.clear();
}

bool writeRecord(QSaveFile &file, const AccountRecord &record, QString *error)
{
    if (file.write(reinterpret_cast<const char *>(&record), sizeof(record)) != sizeof(record))
        return fail(error, "Ошибка записи во временный файл.");
    return true;
}

enum class Change { Append, Update, Delete };

bool rewrite(const QString &path, Change change, std::uint32_t id,
             const AccountRecord *replacement, bool *changed, QString *error)
{
    if (!changed)
        return fail(error, "Не задан результат операции.");
    *changed = false;
    if (change != Change::Delete
        && (!replacement || !isValidRecord(*replacement) || replacement->id != id))
        return fail(error, "Некорректная запись.");

    QFile input(path);
    if (!openInput(input, error))
        return false;

    QSaveFile output(path);
    if (!output.open(QIODevice::WriteOnly | QIODevice::Unbuffered)
        || !output.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner))
        return fail(error, "Не удалось подготовить временный файл для записи.");

    QSet<std::uint32_t> ids;
    while (!input.atEnd()) {
        AccountRecord current{};
        const auto cleanup = qScopeGuard([&] { clearSensitive(current.secret); });
        if (!readRecord(input, current, ids, error))
            return false;
        const AccountRecord *source = &current;
        if (current.id == id) {
            if (change == Change::Append)
                return fail(error, "Запись уже существует.");
            if (change == Change::Delete)
                continue;
            source = replacement;
        }
        if (!writeRecord(output, *source, error))
            return false;
    }
    if (input.error() != QFileDevice::NoError || input.pos() != input.size())
        return fail(error, "Не удалось прочитать хранилище полностью.");
    if (change == Change::Append) {
        if (!writeRecord(output, *replacement, error))
            return false;
    } else if (!ids.contains(id)) {
        return true;
    }
    if (!output.commit())
        return fail(error, "Не удалось сохранить изменения.");
    *changed = true;
    return true;
}

}

FileRepository::FileRepository(const QString &filePath)
    : databasePath(filePath)
{
}

QString FileRepository::filePath() const
{
    return databasePath;
}

bool FileRepository::createEmpty(QString *error) const
{
    QFile file(databasePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::NewOnly))
        return fail(error, "Не удалось создать новое хранилище.");
    if (!file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
        file.remove();
        return fail(error, "Не удалось ограничить доступ к новому файлу.");
    }
    return true;
}

bool FileRepository::append(const AccountRecord &record, QString *error) const
{
    bool added = false;
    return rewrite(databasePath, Change::Append, record.id, &record, &added, error) && added;
}

bool FileRepository::readAll(QList<AccountRecord> *records, QString *error) const
{
    if (!records)
        return fail(error, "Не задан список для чтения.");
    clearRecords(*records);
    QFile input(databasePath);
    if (!openInput(input, error))
        return false;

    const auto count = input.size() / static_cast<qint64>(sizeof(AccountRecord));
    records->reserve(qMin<qint64>(count, 4096));
    const bool ok = scan(input, [&](const AccountRecord &record, qint64) {
        records->append(record);
    }, error);
    if (!ok)
        clearRecords(*records);
    return ok;
}

bool FileRepository::readSummaries(QList<AccountSummary> *accounts, QString *error)
{
    offsets.clear();
    snapshot = {};
    if (!accounts)
        return fail(error, "Не задан список для чтения.");
    accounts->clear();
    QFile input(databasePath);
    if (!openInput(input, error))
        return false;
    if (::fstat(input.handle(), &snapshot) != 0)
        return fail(error, "Не удалось проверить состояние файла.");

    const bool ok = scan(input, [&](const AccountRecord &record, qint64 offset) {
        offsets.insert(record.id, offset);
        accounts->append({record.id, QString::fromUtf8(record.service), QString::fromUtf8(record.username),
                          record.type, record.counter});
    }, error);
    if (ok && isCurrent())
        return true;

    offsets.clear();
    snapshot = {};
    accounts->clear();
    return ok ? fail(error, "Файл изменился. Повторите чтение.") : false;
}

bool FileRepository::isCurrent() const
{
    struct stat current{};
    return ::stat(QFile::encodeName(databasePath).constData(), &current) == 0
        && matches(snapshot, current);
}

bool FileRepository::readSelected(std::uint32_t id, AccountRecord &record, QString *error) const
{
    clearSensitive(record.secret);
    record = {};
    const auto offset = offsets.constFind(id);
    if (offset == offsets.cend())
        return fail(error, "Запись не найдена. Обновите список.");

    QFile input(databasePath);
    if (!openInput(input, error))
        return false;
    struct stat current{};
    if (::fstat(input.handle(), &current) != 0 || !matches(snapshot, current)
        || !input.seek(offset.value()))
        return fail(error, "Не удалось открыть актуальную запись. Обновите список.");

    QSet<std::uint32_t> ids;
    const bool ok = readRecord(input, record, ids, error);
    if (ok && record.id == id && isCurrent())
        return true;
    clearSensitive(record.secret);
    record = {};
    return ok ? fail(error, "Запись изменилась. Обновите список.") : false;
}

bool FileRepository::findById(std::uint32_t id, AccountRecord *record,
                              bool *found, QString *error) const
{
    if (found)
        *found = false;
    if (record) {
        clearSensitive(record->secret);
        *record = {};
    }
    if (!record || !found)
        return fail(error, "Не заданы параметры поиска.");
    QFile input(databasePath);
    if (!openInput(input, error))
        return false;

    const bool ok = scan(input, [&](const AccountRecord &current, qint64) {
        if (current.id == id)
            *record = current;
    }, error);
    if (!ok) {
        clearSensitive(record->secret);
        *record = {};
        return false;
    }
    *found = record->id != 0;
    return true;
}

bool FileRepository::updateById(std::uint32_t id, const AccountRecord &record,
                                bool *updated, QString *error) const
{
    return rewrite(databasePath, Change::Update, id, &record, updated, error);
}

bool FileRepository::deleteById(std::uint32_t id, bool *deleted, QString *error) const
{
    return rewrite(databasePath, Change::Delete, id, nullptr, deleted, error);
}

bool FileRepository::exportByType(const QString &, OtpType, qsizetype *count, QString *error) const
{
    if (count)
        *count = 0;
    return fail(error, "Незашифрованный экспорт отключён.");
}
