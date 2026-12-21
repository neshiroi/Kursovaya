#pragma once
#include "models/account_summary.h"
#include "core/sensitive_data.h"

struct OtpImport {
    AccountSummary row;
    QString secret;
    void clear() { row = {}; clearSensitive(secret); }
    ~OtpImport() { clearSensitive(secret); }
};

namespace OtpAuth {
bool parse(QByteArrayView uri, OtpImport &result, QString &error);
QByteArray encode(const AccountSummary &row, QByteArrayView secret, QString &error);
}
