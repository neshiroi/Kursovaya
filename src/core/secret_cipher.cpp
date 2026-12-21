#include "core/secret_cipher.h"
#include "core/sensitive_data.h"

#include <QScopeGuard>
#include <QSet>
#include <QtEndian>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <limits>
#include <memory>
#include <mutex>

namespace {

using Context = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

bool reserveNonce(QByteArray &nonce, std::optional<quint64> serial)
{
    static std::mutex mutex;
    static QSet<QByteArray> issued;

    nonce.resize(SecretCipher::NonceSize);
    if (RAND_bytes(reinterpret_cast<unsigned char *>(nonce.data()), SecretCipher::NonceSize) != 1)
        return false;

    if (serial) {
        if (*serial != 0)
            qToBigEndian(*serial, nonce.data() + 4);
        return true;
    }

    const std::lock_guard lock(mutex);
    if (issued.size() >= 65536 || issued.contains(nonce))
        return false;
    issued.insert(nonce);
    return true;
}

const unsigned char *bytes(QByteArrayView value)
{
    return reinterpret_cast<const unsigned char *>(value.data());
}

bool transform(bool encrypting, QByteArrayView key, QByteArrayView nonce, QByteArrayView aad,
               QByteArrayView input, QByteArray &tag, QByteArray &output)
{
    constexpr int maxSize = std::numeric_limits<int>::max() - EVP_MAX_BLOCK_LENGTH;
    if (key.size() != SecretCipher::KeySize || nonce.size() != SecretCipher::NonceSize
        || tag.size() != SecretCipher::TagSize || input.size() > maxSize || aad.size() > maxSize)
        return false;

    Context ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx || EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr,
                                  encrypting ? 1 : 0) != 1
        || EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                               SecretCipher::NonceSize, nullptr) != 1
        || EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, bytes(key), bytes(nonce), -1) != 1)
        return false;

    int ignored = 0;
    if (!aad.empty() && EVP_CipherUpdate(ctx.get(), nullptr, &ignored, bytes(aad),
                                         static_cast<int>(aad.size())) != 1)
        return false;

    QByteArray pending(input.size() + EVP_MAX_BLOCK_LENGTH, Qt::Uninitialized);
    const auto wipe = qScopeGuard([&] { clearSensitive(pending); });
    auto *data = reinterpret_cast<unsigned char *>(pending.data());
    int written = 0;
    if (!input.empty() && EVP_CipherUpdate(ctx.get(), data, &written, bytes(input),
                                           static_cast<int>(input.size())) != 1)
        return false;
    if (!encrypting && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                                            SecretCipher::TagSize, tag.data()) != 1)
        return false;

    int finalBytes = 0;
    if (EVP_CipherFinal_ex(ctx.get(), data + written, &finalBytes) != 1)
        return false;
    if (encrypting && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                                           SecretCipher::TagSize, tag.data()) != 1)
        return false;

    pending.resize(written + finalBytes);
    output.swap(pending);
    return true;
}

}

namespace SecretCipher {

static std::optional<EncryptedData> seal(QByteArrayView key, QByteArrayView plaintext,
                                         QByteArrayView aad, std::optional<quint64> serial,
                                         EncryptionError *error)
{
    if (error)
        *error = EncryptionError::Crypto;
    if (key.size() != KeySize)
        return std::nullopt;

    EncryptedData result;
    if (!reserveNonce(result.nonce, serial)) {
        if (error)
            *error = EncryptionError::Random;
        return std::nullopt;
    }
    result.authTag.resize(TagSize);
    if (!transform(true, key, result.nonce, aad, plaintext, result.authTag, result.ciphertext))
        return std::nullopt;
    if (error)
        *error = EncryptionError::None;
    return result;
}

std::optional<EncryptedData> encrypt(QByteArrayView key, QByteArrayView plaintext,
                                     QByteArrayView aad, EncryptionError *error)
{
    return seal(key, plaintext, aad, std::nullopt, error);
}

std::optional<EncryptedData> encryptOnce(QByteArrayView singleUseKey, QByteArrayView plaintext,
                                         QByteArrayView aad, quint64 serial, EncryptionError *error)
{
    return seal(singleUseKey, plaintext, aad, serial, error);
}

bool decrypt(QByteArrayView key, const EncryptedData &encrypted, QByteArrayView aad,
             QByteArray &plaintext)
{
    QByteArray tag = encrypted.authTag;
    if (!transform(false, key, encrypted.nonce, aad, encrypted.ciphertext, tag, plaintext)) {
        clearSensitive(plaintext);
        return false;
    }
    return true;
}

}
