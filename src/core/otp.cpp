#include "core/otp.h"
#include "core/sensitive_data.h"

#include <QScopeGuard>

#include <openssl/hmac.h>
#include <openssl/evp.h>

#include <limits>

namespace {

template<typename Text>
bool decode(Text input, QByteArray &output, Otp::SecretFormat format)
{
    const bool legacy = format == Otp::SecretFormat::LegacyFile;
    std::uint32_t buffer = 0;
    unsigned bits = 0;
    qsizetype symbols = 0;
    qsizetype padding = 0;
    output.reserve(input.size() / 8 * 5 + 5);

    for (QChar ch : input) {
        if (ch == '-' || ch == ' ' || (ch >= '\t' && ch <= '\r'))
            continue;
        if (ch == '=') {
            ++padding;
            continue;
        }
        if (padding || ch.unicode() > 127)
            return false;

        ch = ch.toUpper();
        unsigned value;
        if (ch >= 'A' && ch <= 'Z')
            value = ch.unicode() - 'A';
        else if (ch >= '2' && ch <= '7')
            value = ch.unicode() - '2' + 26;
        else
            return false;

        ++symbols;
        buffer = (buffer << 5) | value;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            output.append(static_cast<char>(buffer >> bits));
            buffer &= (1u << bits) - 1u;
        }
    }

    if (output.isEmpty() || buffer != 0)
        return false;
    if (legacy)
        return true;

    const qsizetype remainder = symbols % 8;
    if (remainder == 1 || remainder == 3 || remainder == 6)
        return false;
    return padding == 0 || (remainder != 0 && padding == 8 - remainder);
}

}

namespace Otp {

QString encodeBase32(QByteArrayView input)
{
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if (input.size() > (std::numeric_limits<qsizetype>::max() - 4) / 8)
        return {};

    QString encoded;
    encoded.reserve((input.size() * 8 + 4) / 5);
    std::uint32_t buffer = 0;
    unsigned bits = 0;
    for (char byte : input) {
        buffer = (buffer << 8) | static_cast<unsigned char>(byte);
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            encoded.append(QLatin1Char(alphabet[buffer >> bits]));
            buffer &= (1u << bits) - 1u;
        }
    }
    if (bits != 0)
        encoded.append(QLatin1Char(alphabet[buffer << (5 - bits)]));
    return encoded;
}

bool decodeBase32(QStringView input, QByteArray &output, SecretFormat format)
{
    clearSensitive(output);
    if (input.isEmpty() || decode(input, output, format))
        return true;
    clearSensitive(output);
    return false;
}

bool isValidBase32(const QString &secret)
{
    QByteArray decoded;
    const auto cleanup = qScopeGuard([&] { clearSensitive(decoded); });
    return decode(QStringView(secret), decoded, SecretFormat::Strict);
}

bool isValidNewSecret(const QString &secret)
{
    QByteArray decoded;
    const auto cleanup = qScopeGuard([&] { clearSensitive(decoded); });
    return decode(QStringView(secret), decoded, SecretFormat::Strict) && decoded.size() >= 16;
}

bool hotp(
    QAnyStringView secretBase32,
    std::uint64_t counter,
    int digits,
    QString *code,
    QString *error,
    SecretFormat format,
    OtpAlgorithm algorithm
) {
    if (!code)
        return false;
    if (digits < 6 || digits > 8) {
        clearSensitive(*code);
        if (error) {
            *error = "Количество цифр должно быть от 6 до 8.";
        }
        return false;
    }

    QByteArray key;

    const auto cleanup = qScopeGuard([&] { clearSensitive(key); });
    const bool valid = secretBase32.visit([&](auto text) { return decode(text, key, format); });
    clearSensitive(*code);
    if (!valid || key.size() > std::numeric_limits<int>::max()) {
        if (error) {
            *error = "Некорректный Base32-секрет.";
        }
        return false;
    }

    unsigned char message[8];

    for (int i = 7; i >= 0; --i) {
        message[i] = static_cast<unsigned char>(counter & 0xff);
        counter >>= 8;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    const auto wipeDigest = qScopeGuard([&] { clearSensitive(digest); });
    unsigned int digestLength = 0;

    const EVP_MD *md = nullptr;
    switch (algorithm) {
    case OtpAlgorithm::Sha1: md = EVP_sha1(); break;
    case OtpAlgorithm::Sha256: md = EVP_sha256(); break;
    case OtpAlgorithm::Sha512: md = EVP_sha512(); break;
    }
    if (!md || !HMAC(
        md,
        key.constData(),
        static_cast<int>(key.size()),
        message,
        sizeof(message),
        digest,
        &digestLength
    )) {
        if (error) {
            *error = "Ошибка вычисления HMAC.";
        }
        return false;
    }

    const int offset = digest[digestLength - 1] & 0x0f;

    const std::uint32_t binary =
        (std::uint32_t(digest[offset] & 0x7f) << 24) |
        (std::uint32_t(digest[offset + 1]) << 16) |
        (std::uint32_t(digest[offset + 2]) << 8) |
        std::uint32_t(digest[offset + 3]);

    std::uint32_t modulus = 1;

    for (int i = 0; i < digits; ++i) {
        modulus *= 10;
    }

    const std::uint32_t otp = binary % modulus;

    *code = QString("%1").arg(
        otp,
        digits,
        10,
        QLatin1Char('0')
    );

    return true;
}

bool totp(
    QAnyStringView secretBase32,
    std::uint64_t unixTime,
    int period,
    int digits,
    QString *code,
    QString *error,
    SecretFormat format,
    OtpAlgorithm algorithm
) {
    if (period <= 0) {
        if (code)
            clearSensitive(*code);
        if (error) {
            *error = "Период должен быть положительным.";
        }
        return false;
    }

    return hotp(
        secretBase32,
        unixTime / static_cast<std::uint64_t>(period),
        digits,
        code,
        error,
        format,
        algorithm
    );
}

}
