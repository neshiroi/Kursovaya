#pragma once

#include "models/vault_credentials.h"

#include <QByteArrayView>
#include <optional>

namespace SecretCipher {

inline constexpr int KeySize = 32;
inline constexpr int NonceSize = 12;
inline constexpr int TagSize = 16;

enum class EncryptionError { None, Random, Crypto };

std::optional<EncryptedData> encrypt(QByteArrayView key, QByteArrayView plaintext,
                                     QByteArrayView aad, EncryptionError *error = nullptr);

std::optional<EncryptedData> encryptOnce(QByteArrayView singleUseKey, QByteArrayView plaintext,
                                         QByteArrayView aad, quint64 serial,
                                         EncryptionError *error = nullptr);

bool decrypt(QByteArrayView key, const EncryptedData &encrypted, QByteArrayView aad,
             QByteArray &plaintext);

}
