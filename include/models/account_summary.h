#pragma once

#include "models/otp_profile.h"

#include <QString>

struct AccountSummary {
    qint64 id = 0;
    QString service;
    QString username;
    OtpType type = OtpType::TOTP;
    std::uint64_t counter = 0;
    qint64 revision = 0;
    qint64 order = 0;
    bool favorite = false;
    bool imported = false;
    QByteArray proof{};
    qint64 created = 0;
    OtpProfile profile{};
    QString category{};
};
