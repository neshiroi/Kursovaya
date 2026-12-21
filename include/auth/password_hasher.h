#pragma once

#include "models/vault_credentials.h"

#include <QByteArray>
#include <QString>

struct VaultPasswordKeys {
    VaultPasswordKeys() = default;
    ~VaultPasswordKeys();
    Q_DISABLE_COPY_MOVE(VaultPasswordKeys)

    QByteArray verifier;
    QByteArray wrappingKey;
};

class PasswordHasher {
public:
    static constexpr int SaltSize = 16;
    static constexpr int HashSize = 32;
    static constexpr int Iterations = 600000;

    static bool deriveVaultKeys(const QString &password, const QByteArray &salt,
                                const KdfParameters &parameters, VaultPasswordKeys &keys);

    static bool deriveRecordKey(const QByteArray &vaultKey, const QByteArray &salt, QByteArray &output);

    static bool deriveMetadataKey(const QByteArray &vaultKey, QByteArray &output);

    static bool matches(const QByteArray &actual, const QByteArray &expected);

    static bool generateSalt(QByteArray *salt);

    static bool hashPassword(
        const QString &password,
        const QByteArray &salt,
        QByteArray *hash
    );

    static bool verifyPassword(
        const QString &password,
        const QByteArray &salt,
        const QByteArray &expectedHash
    );
};
