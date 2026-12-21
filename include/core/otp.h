#pragma once

#include "models/otp_profile.h"
#include <QAnyStringView>
#include <QByteArray>
#include <QString>
#include <cstdint>

namespace Otp {
    enum class SecretFormat { Strict, LegacyFile };

    QString encodeBase32(QByteArrayView input);
    bool decodeBase32(QStringView input, QByteArray &output, SecretFormat format = SecretFormat::Strict);
    bool isValidNewSecret(const QString &secret);
    bool isValidBase32(const QString &secret);

    bool hotp(
        QAnyStringView secretBase32,
        std::uint64_t counter,
        int digits,
        QString *code,
        QString *error = nullptr,
        SecretFormat format = SecretFormat::Strict,
        OtpAlgorithm algorithm = OtpAlgorithm::Sha1
    );

    bool totp(
        QAnyStringView secretBase32,
        std::uint64_t unixTime,
        int period,
        int digits,
        QString *code,
        QString *error = nullptr,
        SecretFormat format = SecretFormat::Strict,
        OtpAlgorithm algorithm = OtpAlgorithm::Sha1
    );
}
