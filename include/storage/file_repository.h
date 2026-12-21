#pragma once

#include "models/account_summary.h"

#include <QHash>
#include <QList>
#include <QString>
#include <sys/stat.h>

class FileRepository {
public:
    explicit FileRepository(const QString &filePath);

    QString filePath() const;

    bool createEmpty(QString *error = nullptr) const;

    bool append(const AccountRecord &record,
                QString *error = nullptr) const;

    bool readAll(QList<AccountRecord> *records,
                 QString *error = nullptr) const;

    bool readSummaries(QList<AccountSummary> *accounts,
                       QString *error = nullptr);

    bool isCurrent() const;

    bool readSelected(std::uint32_t id, AccountRecord &record,
                      QString *error = nullptr) const;

    bool findById(std::uint32_t id,
                  AccountRecord *record,
                  bool *found,
                  QString *error = nullptr) const;

    bool updateById(std::uint32_t id,
                    const AccountRecord &updatedRecord,
                    bool *updated,
                    QString *error = nullptr) const;

    bool deleteById(std::uint32_t id,
                    bool *deleted,
                    QString *error = nullptr) const;

    bool exportByType(const QString &destinationPath,
                      OtpType type,
                      qsizetype *exportedCount,
                      QString *error = nullptr) const;

private:
    QString databasePath;
    QHash<std::uint32_t, qint64> offsets;
    struct stat snapshot{};
};
