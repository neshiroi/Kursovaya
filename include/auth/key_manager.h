#pragma once

#include "models/vault_credentials.h"

#include <QByteArrayView>
#include <QString>

class KeyManager final {
public:
    enum class Result { Success, InvalidMetadata, PasswordMismatch, CryptoError, RandomError };
    using UnlockResult = Result;

    explicit KeyManager(qint64 vaultId);
    ~KeyManager();
    Q_DISABLE_COPY_MOVE(KeyManager)

    static std::optional<VaultCredentials> create(qint64 vaultId, const QString &password,
                                                   KdfParameters parameters = {});
    static std::optional<VaultCredentials> rewrap(qint64 vaultId, const VaultCredentials &current,
                                                   const QString &oldPassword, const QString &newPassword,
                                                   KdfParameters parameters = {}, Result *result = nullptr);

    UnlockResult unlock(const QString &password, const VaultCredentials &credentials);
    bool isUnlocked() const;
    void lock();

    std::optional<EncryptedData> encryptSecret(qint64 accountId, QByteArrayView secret) const;
    bool decryptSecret(qint64 accountId, const EncryptedData &encrypted, QByteArray &secret) const;

    std::optional<EncryptedData> sealRecord(qint64 accountId, qint64 serial, QByteArrayView secret) const;
    QByteArray metadataMac(const QByteArray &data) const;
    bool openRecord(qint64 accountId, const EncryptedData &encrypted, QByteArray &secret) const;

private:
    std::optional<VaultCredentials> protect(const QString &password, KdfParameters parameters,
                                             Result &result) const;

    const qint64 vaultId;
    QByteArray vaultKey;
};
