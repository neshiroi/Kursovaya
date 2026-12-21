#pragma once

#include "storage/file_repository.h"
#include "storage/account_store.h"

#include <QString>
#include <QList>
#include <optional>

class RecordManager {
public:
    explicit RecordManager(const QString &filePath);

    explicit RecordManager(AccountStore &store);
    bool persistent() const { return backend != nullptr; }
    bool add(AccountSummary &row, const QString &secret, QString *error);
    bool addGenerated(AccountSummary &row, QString *error);
    bool save(const AccountSummary &original, AccountSummary &row,
              const std::optional<QString> &replacement, QString *error);
    bool remove(const AccountSummary &row, QString *error);
    bool current(const AccountSummary &row, QString *error);
    bool generate(AccountSummary &row, quint64 time, QString &code, QString *error);
    enum class Order { Manual, Service, Type, Created };
    static QList<AccountSummary> filter(QList<AccountSummary> rows, const QString &search,
                                       std::optional<OtpType> type, bool favorites, Order order);

    bool loadAll(QList<AccountSummary> *accounts, QString *error = nullptr);
    bool isCurrent() const;

    static bool validateFields(const QString &service, const QString &username,
                               OtpType type, QString *error = nullptr);
    static bool validCategory(const QString &name);
    static bool validateOtpSecret(const QString &secret, QString *error = nullptr);
    static bool validateNewSecret(const QString &secret, QString *error = nullptr);

    bool add(const QString &service,
             const QString &username,
             const QString &secret,
             OtpType type,
             std::uint32_t &createdId,
             QString *error = nullptr) const;

    bool add(const QString &service,
             const QString &username,
             const QString &secret,
             OtpType type,
             AccountRecord *created = nullptr,
             QString *error = nullptr) const;

    bool update(const AccountSummary &original,
                const QString &service,
                const QString &username,
                OtpType type,
                const std::optional<QString> &replacement,
                QString *error = nullptr) const;

    bool update(const AccountRecord &original,
                const QString &service,
                const QString &username,
                OtpType type,
                const std::optional<QString> &replacement,
                QString *error = nullptr) const;

    bool remove(std::uint32_t id,
                QString *error = nullptr) const;

    bool find(std::uint32_t id,
              AccountRecord *record,
              bool *found,
              QString *error = nullptr) const;

    bool generateTotp(std::uint32_t id, std::uint64_t unixTime,
                      QString *code, QString *error = nullptr) const;

    bool generateNextHotp(std::uint32_t id,
                          QString *code,
                          QString *error = nullptr) const;

private:
    AccountStore *backend = nullptr;
    FileRepository repository;

    bool saveUpdate(AccountRecord &current, const QString &service,
                    const QString &username, OtpType type,
                    const std::optional<QString> &replacement, QString *error) const;

    static bool setFields(AccountRecord &record,
                          const QString &service,
                          const QString &username,
                          OtpType type,
                          QString *error);
    static bool setSecret(AccountRecord &record,
                          const QString &secret,
                          QString *error);
};
