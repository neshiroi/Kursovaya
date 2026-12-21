#include "auth/key_manager.h"
#include "auth/password_hasher.h"
#include "auth/password_policy.h"
#include "core/secret_cipher.h"
#include "core/sensitive_data.h"

#include <QScopeGuard>
#include <QtEndian>
#include <openssl/rand.h>
#include <openssl/hmac.h>

#include <utility>

namespace {

template<typename T>
void appendNumber(QByteArray &aad, T value)
{
    const auto encoded = qToBigEndian(value);
    aad.append(reinterpret_cast<const char *>(&encoded), sizeof(encoded));
}

QByteArray vaultAad(qint64 vaultId, const VaultCredentials &credentials)
{
    QByteArray aad("KeyForge/v1/vault-key");
    appendNumber(aad, vaultId);
    appendNumber(aad, static_cast<quint32>(credentials.kdf.version));
    appendNumber(aad, static_cast<quint32>(credentials.kdf.iterations));
    aad.append(credentials.salt);
    return aad;
}

QByteArray accountAad(qint64 vaultId, qint64 accountId)
{
    QByteArray aad("KeyForge/v1/account-secret");
    appendNumber(aad, vaultId);
    appendNumber(aad, accountId);
    return aad;
}

bool canProtect(qint64 vaultId, const QString &password, const KdfParameters &parameters)
{
    return vaultId > 0 && parameters.isValid() && PasswordPolicy::validate(password);
}

}

KeyManager::KeyManager(qint64 id)
    : vaultId(id)
{
}

KeyManager::~KeyManager()
{
    lock();
}

std::optional<VaultCredentials> KeyManager::create(qint64 vaultId, const QString &password,
                                                    KdfParameters parameters)
{
    if (!canProtect(vaultId, password, parameters))
        return std::nullopt;

    KeyManager manager(vaultId);
    manager.vaultKey.resize(SecretCipher::KeySize);
    if (RAND_priv_bytes(reinterpret_cast<unsigned char *>(manager.vaultKey.data()),
                        SecretCipher::KeySize) != 1)
        return std::nullopt;
    Result result;
    return manager.protect(password, parameters, result);
}

std::optional<VaultCredentials> KeyManager::rewrap(qint64 vaultId, const VaultCredentials &current,
                                                    const QString &oldPassword, const QString &newPassword,
                                                    KdfParameters parameters, Result *result)
{
    Result local;
    auto &status = result ? *result : local;
    if (!canProtect(vaultId, newPassword, parameters)) {
        status = Result::InvalidMetadata;
        return std::nullopt;
    }

    KeyManager manager(vaultId);
    status = manager.unlock(oldPassword, current);
    if (status != Result::Success)
        return std::nullopt;
    return manager.protect(newPassword, parameters, status);
}

std::optional<VaultCredentials> KeyManager::protect(const QString &password,
                                                     KdfParameters parameters, Result &result) const
{
    VaultCredentials credentials;
    credentials.kdf = parameters;
    credentials.salt.resize(KdfParameters::SaltSize);
    if (RAND_bytes(reinterpret_cast<unsigned char *>(credentials.salt.data()),
                   KdfParameters::SaltSize) != 1) {
        result = Result::RandomError;
        return std::nullopt;
    }

    result = Result::CryptoError;
    VaultPasswordKeys keys;
    if (!PasswordHasher::deriveVaultKeys(password, credentials.salt, parameters, keys))
        return std::nullopt;

    SecretCipher::EncryptionError error;
    auto wrapped = SecretCipher::encryptOnce(keys.wrappingKey, vaultKey, vaultAad(vaultId, credentials),
                                               0, &error);
    if (!wrapped) {
        if (error == SecretCipher::EncryptionError::Random)
            result = Result::RandomError;
        return std::nullopt;
    }
    result = Result::Success;
    credentials.passwordHash = std::move(keys.verifier);
    credentials.encryptedMasterKey = std::move(*wrapped);
    return credentials;
}

KeyManager::UnlockResult KeyManager::unlock(const QString &password,
                                             const VaultCredentials &credentials)
{
    lock();
    const auto &wrapped = credentials.encryptedMasterKey;
    if (vaultId <= 0 || !credentials.kdf.isValid()
        || credentials.salt.size() != KdfParameters::SaltSize
        || credentials.passwordHash.size() != PasswordHasher::HashSize
        || wrapped.ciphertext.size() != SecretCipher::KeySize
        || wrapped.nonce.size() != SecretCipher::NonceSize
        || wrapped.authTag.size() != SecretCipher::TagSize)
        return UnlockResult::InvalidMetadata;

    VaultPasswordKeys keys;
    if (!PasswordHasher::deriveVaultKeys(password, credentials.salt, credentials.kdf, keys))
        return UnlockResult::CryptoError;
    if (!PasswordHasher::matches(keys.verifier, credentials.passwordHash))
        return UnlockResult::PasswordMismatch;
    if (!SecretCipher::decrypt(keys.wrappingKey, wrapped, vaultAad(vaultId, credentials), vaultKey))
        return UnlockResult::CryptoError;
    return UnlockResult::Success;
}

bool KeyManager::isUnlocked() const
{
    return vaultKey.size() == SecretCipher::KeySize;
}

void KeyManager::lock()
{
    clearSensitive(vaultKey);
}

std::optional<EncryptedData> KeyManager::encryptSecret(qint64 accountId, QByteArrayView secret) const
{
    if (!isUnlocked() || accountId <= 0 || secret.empty())
        return std::nullopt;
    return SecretCipher::encrypt(vaultKey, secret, accountAad(vaultId, accountId));
}

bool KeyManager::decryptSecret(qint64 accountId, const EncryptedData &encrypted, QByteArray &secret) const
{
    if (!isUnlocked() || accountId <= 0 || encrypted.ciphertext.isEmpty()) {
        clearSensitive(secret);
        return false;
    }
    return SecretCipher::decrypt(vaultKey, encrypted, accountAad(vaultId, accountId), secret);
}

std::optional<EncryptedData> KeyManager::sealRecord(qint64 accountId, qint64 serial, QByteArrayView secret) const
{
    if (!isUnlocked() || accountId <= 0 || serial <= 0 || secret.empty())
        return std::nullopt;
    QByteArray salt(KdfParameters::SaltSize, Qt::Uninitialized);
    QByteArray key;
    const auto wipe = qScopeGuard([&] { clearSensitive(key); });
    if (RAND_bytes(reinterpret_cast<unsigned char *>(salt.data()), KdfParameters::SaltSize) != 1
        || !PasswordHasher::deriveRecordKey(vaultKey, salt, key))
        return std::nullopt;
    auto result = SecretCipher::encryptOnce(key, secret, accountAad(vaultId, accountId),
                                             static_cast<quint64>(serial));
    if (result)
        result->ciphertext.prepend(salt).prepend(char(2));
    return result;
}

bool KeyManager::openRecord(qint64 accountId, const EncryptedData &encrypted, QByteArray &secret) const
{
    clearSensitive(secret);
    constexpr int header = 1 + KdfParameters::SaltSize;
    if (!isUnlocked() || accountId <= 0 || encrypted.ciphertext.size() <= header
        || encrypted.ciphertext.front() != char(2))
        return false;
    QByteArray key;
    const auto wipe = qScopeGuard([&] { clearSensitive(key); });
    if (!PasswordHasher::deriveRecordKey(vaultKey, encrypted.ciphertext.mid(1, KdfParameters::SaltSize), key))
        return false;
    const EncryptedData payload{encrypted.ciphertext.mid(header), encrypted.nonce, encrypted.authTag};
    return SecretCipher::decrypt(key, payload, accountAad(vaultId, accountId), secret);
}

QByteArray KeyManager::metadataMac(const QByteArray &data) const
{
    QByteArray key;
    const auto wipe = qScopeGuard([&] { clearSensitive(key); });
    if (!PasswordHasher::deriveMetadataKey(vaultKey, key))
        return {};
    QByteArray result(32, Qt::Uninitialized);
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), key.constData(), 32, reinterpret_cast<const unsigned char *>(data.constData()),
              static_cast<size_t>(data.size()), reinterpret_cast<unsigned char *>(result.data()), &size) || size != 32)
        return {};
    return result;
}
