#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <optional>

struct KdfParameters {
    static constexpr int Version = 2;
    static constexpr int MinIterations = 600000;
    static constexpr int MaxIterations = 2000000;
    static constexpr int SaltSize = 32;

    int version = Version;
    int iterations = MinIterations;

    bool isValid() const;
    QJsonObject toJson() const;
    static std::optional<KdfParameters> fromJson(const QJsonObject &object);
};

struct EncryptedData {
    QByteArray ciphertext;
    QByteArray nonce;
    QByteArray authTag;
};

struct VaultCredentials {
    QByteArray passwordHash;
    QByteArray salt;
    KdfParameters kdf;
    EncryptedData encryptedMasterKey;
};
