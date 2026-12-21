#include "core/secret_generator.h"
#include "core/otp.h"
#include "core/sensitive_data.h"

#include <QScopeGuard>
#include <openssl/rand.h>

bool SecretGenerator::generate(QString &secret, OtpAlgorithm algorithm)
{
    clearSensitive(secret);
    if (algorithm>OtpAlgorithm::Sha512) return false;
    const int length = algorithm==OtpAlgorithm::Sha512 ? 64 : algorithm==OtpAlgorithm::Sha256 ? 32 : Sha1Bytes;
    QByteArray bytes(length,Qt::Uninitialized);
    const auto cleanup = qScopeGuard([&] { clearSensitive(bytes); });
    if (RAND_bytes(reinterpret_cast<unsigned char *>(bytes.data()),length) != 1)
        return false;

    secret = Otp::encodeBase32(bytes);
    return !secret.isEmpty();
}
