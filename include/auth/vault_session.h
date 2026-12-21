#pragma once

#include "database/vault_repository.h"

class VaultSession final {
public:
    using Status = VaultRepository::Status;
    using Consumer = std::function<void(QByteArrayView)>;

    struct Outcome {
        Status status;
        int remainingSeconds = 0;
        quint64 generation = 0;
        std::optional<EncryptedData> encrypted{};
    };

    explicit VaultSession(DatabaseConnection::Options options);
    ~VaultSession();
    Q_DISABLE_COPY_MOVE(VaultSession)

    QFuture<Outcome> inspect();
    QFuture<Outcome> create(QString password, QString confirmation);
    QFuture<Outcome> unlock(QString password);
    QFuture<Outcome> changePassword(QString oldPassword, QString newPassword, QString confirmation);
    QFuture<Outcome> seal(qint64 accountId, QByteArray secret);
    QFuture<Outcome> useSecret(qint64 accountId, EncryptedData encrypted, Consumer consume);

    struct Access {
        VaultRepository::Version version;
        quint64 epoch = 0;
    };
    Access access() const;
    bool valid(const Access &access) const;
    QByteArray metadataMac(const Access &access, const QByteArray &data) const;
    bool isUnlocked() const;
    bool isCurrent(const Outcome &outcome) const;
    void lock();

private:
    friend class PostgresRepository;
    std::optional<EncryptedData> sealLockedRecord(const Access &access, qint64 id, qint64 serial,
                                                   QByteArrayView secret) const;
    bool consumeLockedRecord(const Access &access, qint64 id, const EncryptedData &sealed,
                             const Consumer &consumer) const;
    struct State;
    struct Request;
    QFuture<Outcome> start(std::shared_ptr<Request> request);

    std::shared_ptr<State> state;
};
