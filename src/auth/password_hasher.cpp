#include "auth/password_hasher.h"
#include "core/sensitive_data.h"

#include <QScopeGuard>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <limits>
#include <memory>

namespace {

constexpr auto algorithm = "PBKDF2-HMAC-SHA256+HKDF-SHA256";

bool pbkdf2(const QString &password, const QByteArray &salt, int iterations, QByteArray &output)
{
    QByteArray utf8 = password.toUtf8();
    const auto wipe = qScopeGuard([&] { clearSensitive(utf8); });
    if (utf8.size() > std::numeric_limits<int>::max()
        || salt.size() > std::numeric_limits<int>::max())
        return false;

    output.resize(PasswordHasher::HashSize);
    return PKCS5_PBKDF2_HMAC(utf8.constData(), static_cast<int>(utf8.size()),
                             reinterpret_cast<const unsigned char *>(salt.constData()),
                             static_cast<int>(salt.size()), iterations, EVP_sha256(),
                             PasswordHasher::HashSize,
                             reinterpret_cast<unsigned char *>(output.data())) == 1;
}

bool hkdf(const QByteArray &root, const QByteArray &salt, QByteArrayView purpose, QByteArray &output)
{
    using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    Context ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1
        || EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) != 1
        || EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(),
                reinterpret_cast<const unsigned char *>(salt.constData()), KdfParameters::SaltSize) != 1
        || EVP_PKEY_CTX_set1_hkdf_key(ctx.get(),
                reinterpret_cast<const unsigned char *>(root.constData()), PasswordHasher::HashSize) != 1
        || EVP_PKEY_CTX_add1_hkdf_info(ctx.get(),
                reinterpret_cast<const unsigned char *>(purpose.data()), static_cast<int>(purpose.size())) != 1)
        return false;

    size_t length = PasswordHasher::HashSize;
    output.resize(PasswordHasher::HashSize);
    return EVP_PKEY_derive(ctx.get(), reinterpret_cast<unsigned char *>(output.data()), &length) == 1
        && length == PasswordHasher::HashSize;
}

}

bool KdfParameters::isValid() const
{
    return version == Version && iterations >= MinIterations && iterations <= MaxIterations;
}

QJsonObject KdfParameters::toJson() const
{
    return {{"version", version}, {"algorithm", algorithm}, {"iterations", iterations}};
}

std::optional<KdfParameters> KdfParameters::fromJson(const QJsonObject &object)
{
    if (object.size() != 3 || object.value("algorithm").toString() != algorithm)
        return std::nullopt;

    const KdfParameters parameters{object.value("version").toInt(-1),
                                   object.value("iterations").toInt(-1)};
    if (!parameters.isValid())
        return std::nullopt;
    return parameters;
}

VaultPasswordKeys::~VaultPasswordKeys()
{
    clearSensitive(verifier);
    clearSensitive(wrappingKey);
}

bool PasswordHasher::deriveVaultKeys(const QString &password, const QByteArray &salt,
                                     const KdfParameters &parameters, VaultPasswordKeys &keys)
{
    clearSensitive(keys.verifier);
    clearSensitive(keys.wrappingKey);
    if (!parameters.isValid() || salt.size() != KdfParameters::SaltSize
        || password.isEmpty() || !password.isValidUtf16())
        return false;

    QByteArray root;
    const auto wipe = qScopeGuard([&] { clearSensitive(root); });
    if (!pbkdf2(password, salt, parameters.iterations, root)
        || !hkdf(root, salt, "KeyForge/v2/password-verifier", keys.verifier)
        || !hkdf(root, salt, "KeyForge/v2/vault-key-wrap", keys.wrappingKey)) {
        clearSensitive(keys.verifier);
        clearSensitive(keys.wrappingKey);
        return false;
    }
    return true;
}

bool PasswordHasher::deriveRecordKey(const QByteArray &vaultKey, const QByteArray &salt, QByteArray &output)
{
    clearSensitive(output);
    if (vaultKey.size() != HashSize || salt.size() != KdfParameters::SaltSize
        || !hkdf(vaultKey, salt, "KeyForge/v2/account-encryption", output)) {
        clearSensitive(output);
        return false;
    }
    return true;
}

bool PasswordHasher::deriveMetadataKey(const QByteArray &vaultKey, QByteArray &output)
{
    return vaultKey.size() == HashSize && hkdf(vaultKey, QByteArray(HashSize, 0),
                                              "KeyForge/v1/account-metadata", output);
}

bool PasswordHasher::matches(const QByteArray &actual, const QByteArray &expected)
{
    return actual.size() == HashSize && expected.size() == HashSize
        && CRYPTO_memcmp(actual.constData(), expected.constData(), HashSize) == 0;
}

bool PasswordHasher::generateSalt(QByteArray *salt)
{
    if (!salt)
        return false;
    salt->resize(SaltSize);
    if (RAND_bytes(reinterpret_cast<unsigned char *>(salt->data()), SaltSize) != 1) {
        salt->clear();
        return false;
    }
    return true;
}

bool PasswordHasher::hashPassword(const QString &password, const QByteArray &salt, QByteArray *hash)
{
    if (!hash)
        return false;
    if (salt.size() != SaltSize || !pbkdf2(password, salt, Iterations, *hash)) {
        clearSensitive(*hash);
        return false;
    }
    return true;
}

bool PasswordHasher::verifyPassword(const QString &password, const QByteArray &salt,
                                    const QByteArray &expectedHash)
{
    if (expectedHash.size() != HashSize)
        return false;
    QByteArray actualHash;
    const auto wipe = qScopeGuard([&] { clearSensitive(actualHash); });
    return hashPassword(password, salt, &actualHash) && matches(actualHash, expectedHash);
}
