#pragma once
#include "models/account_summary.h"
#include <QList>
#include <optional>

class AccountStore {
public:
    virtual ~AccountStore() = default;
    virtual bool load(QList<AccountSummary> &rows, QString *error) = 0;
    virtual bool insert(AccountSummary &row, const QString &secret, QString *error) = 0;
    virtual bool edit(const AccountSummary &original, AccountSummary &row,
                      const std::optional<QString> &secret, QString *error) = 0;
    virtual bool erase(const AccountSummary &row, QString *error) = 0;
    virtual bool current(const AccountSummary &row, QString *error) = 0;
    virtual bool generate(AccountSummary &row, quint64 time, QString &code, QString *error) = 0;
};
