#include "auth/vault_session.h"
#include "auth/key_manager.h"
#include "auth/password_policy.h"
#include "core/sensitive_data.h"

#include <QPromise>
#include <QScopeGuard>
#include <QtConcurrentRun>

#include <mutex>
#include <utility>

namespace {
enum class Action { Inspect, Create, Unlock, Change, Seal, Open };

using Status = VaultSession::Status;

Status translate(KeyManager::Result result)
{
    switch (result) {
    case KeyManager::Result::Success: return Status::Success;
    case KeyManager::Result::PasswordMismatch: return Status::WrongPassword;
    case KeyManager::Result::InvalidMetadata: return Status::CorruptData;
    case KeyManager::Result::RandomError: return Status::RandomError;
    case KeyManager::Result::CryptoError: return Status::CryptoError;
    }
    return Status::CryptoError;
}
}

struct VaultSession::Request {
    explicit Request(Action kind) : action(kind) {}
    ~Request()
    {
        clearSensitive(password);
        clearSensitive(nextPassword);
        clearSensitive(confirmation);
        clearSensitive(secret);
    }

    Action action;
    QString password;
    QString nextPassword;
    QString confirmation;
    qint64 accountId = 0;
    QByteArray secret;
    EncryptedData encrypted;
    Consumer consume;
};

struct VaultSession::State {
    explicit State(DatabaseConnection::Options options) : repository(std::move(options)) {}

    VaultRepository repository;
    std::mutex mutex;
    quint64 generation = 0;
    quint64 epoch = 1;
    std::weak_ptr<Request> running;
    std::unique_ptr<KeyManager> key;
    VaultRepository::Version version;

    void reset()
    {
        ++epoch;
        key.reset();
        version = {};
        running.reset();
        ++generation;
    }

    Outcome record(Request &request, quint64 token, const VaultRepository::Version &expected,
                   const QPromise<Outcome> &promise)
    {
        qint64 serial = 0;
        const bool writing = request.action == Action::Seal;
        const auto status = repository.check(expected, writing ? &serial : nullptr);
        QByteArray plaintext;
        const auto wipe = qScopeGuard([&] { clearSensitive(plaintext); });
        {
            const std::lock_guard guard(mutex);
            if (generation != token || !key || promise.isCanceled())
                return {Status::Cancelled};
            if (status != Status::Success)
                return {status};
            if (writing) {
                auto sealed = key->sealRecord(request.accountId, serial, request.secret);
                if (!sealed)
                    return {Status::CryptoError};
                return {Status::Success, 0, token, std::move(sealed)};
            }
            if (!request.consume || !key->openRecord(request.accountId, request.encrypted, plaintext))
                return {Status::CryptoError};
        }
        if (promise.isCanceled())
            return {Status::Cancelled};
        request.consume(plaintext);
        return {Status::Success};
    }

    Outcome execute(Request &request, quint64 token, const VaultRepository::Version &expected,
                    const QPromise<Outcome> &promise)
    {
        const auto active = [&] {
            const std::lock_guard guard(mutex);
            return generation == token && !promise.isCanceled();
        };
        if (!active())
            return {Status::Cancelled};
        if (request.action == Action::Seal || request.action == Action::Open)
            return record(request, token, expected, promise);

        if (request.action == Action::Inspect) {
            VaultRepository::Snapshot snapshot;
            const auto status = repository.load(snapshot);
            if (status == Status::Success && expected.id && !(snapshot.version == expected))
                return {Status::Conflict};
            return {status, snapshot.remainingSeconds};
        }
        if (request.password.isEmpty() || !request.password.isValidUtf16())
            return {Status::InvalidPassword};

        std::unique_ptr<KeyManager> candidate;
        VaultRepository::Result result;
        if (request.action == Action::Create) {
            if (!PasswordPolicy::validate(request.password))
                return {Status::InvalidPassword};
            if (request.password != request.confirmation)
                return {Status::ConfirmationMismatch};
            clearSensitive(request.confirmation);
            result = repository.create([&](qint64 id) -> PasswordChange::Result {
                auto credentials = KeyManager::create(id, request.password);
                if (!credentials || !active())
                    return {Status::CryptoError, std::nullopt};
                candidate = std::make_unique<KeyManager>(id);
                const auto status = translate(candidate->unlock(request.password, *credentials));
                return {status, std::move(credentials)};
            }, active);
        } else {
            const bool changing = request.action == Action::Change;
            result = repository.attempt(changing ? &expected : nullptr,
                [&](const VaultRepository::Snapshot &snapshot) -> PasswordChange::Result {
                    if (changing)
                        return PasswordChange::prepareInWorker(snapshot.version.id, snapshot.credentials,
                            request.password, request.nextPassword, request.confirmation);
                    candidate = std::make_unique<KeyManager>(snapshot.version.id);
                    return {translate(candidate->unlock(request.password, snapshot.credentials)), std::nullopt};
                }, active);
        }
        if (result.status == Status::Success) {
            const std::lock_guard guard(mutex);
            if (generation != token || promise.isCanceled())
                return {Status::Cancelled};
            if (candidate)
                key = std::move(candidate);
            ++epoch;
            version = std::move(result.version);
        }
        return {result.status, result.remainingSeconds};
    }
};

VaultSession::VaultSession(DatabaseConnection::Options options)
    : state(std::make_shared<State>(std::move(options)))
{
}

VaultSession::~VaultSession()
{
    lock();
}

void VaultSession::lock()
{
    const std::lock_guard guard(state->mutex);
    state->reset();
}

bool VaultSession::isUnlocked() const
{
    const std::lock_guard guard(state->mutex);
    return state->key && state->key->isUnlocked();
}

bool VaultSession::isCurrent(const Outcome &outcome) const
{
    const std::lock_guard guard(state->mutex);
    return outcome.generation && outcome.generation == state->generation;
}

QFuture<VaultSession::Outcome> VaultSession::start(std::shared_ptr<Request> request)
{
    const std::lock_guard guard(state->mutex);
    if (!state->running.expired())
        return QtFuture::makeReadyFuture(Outcome{Status::Busy});
    if (request->action == Action::Create || request->action == Action::Unlock)
        state->reset();
    else if (request->action != Action::Inspect && !state->key)
        return QtFuture::makeReadyFuture(Outcome{Status::Locked});

    state->running = request;
    const auto token = ++state->generation;
    return QtConcurrent::run([owner = state, token, expected = state->version,
                              task = std::move(request)](QPromise<Outcome> &promise) mutable {
        const auto current = std::move(task);
        auto result = owner->execute(*current, token, expected, promise);
        {
            const std::lock_guard finish(owner->mutex);
            if (owner->generation != token) {
                result = {Status::Cancelled};
            } else {
                owner->running.reset();
                if (promise.isCanceled() || result.status == Status::Conflict || result.status == Status::Missing
                    || result.status == Status::CorruptData || result.status == Status::CommitUnknown
                    || result.status == Status::Unavailable)
                    owner->reset();
                result.generation = owner->generation;
            }
        }
        promise.addResult(std::move(result));
    });
}

QFuture<VaultSession::Outcome> VaultSession::inspect()
{
    return start(std::make_shared<Request>(Action::Inspect));
}

QFuture<VaultSession::Outcome> VaultSession::create(QString password, QString confirmation)
{
    auto request = std::make_shared<Request>(Action::Create);
    request->password = std::move(password);
    request->confirmation = std::move(confirmation);
    return start(std::move(request));
}

QFuture<VaultSession::Outcome> VaultSession::unlock(QString password)
{
    auto request = std::make_shared<Request>(Action::Unlock);
    request->password = std::move(password);
    return start(std::move(request));
}

QFuture<VaultSession::Outcome> VaultSession::changePassword(QString oldPassword, QString newPassword,
                                                           QString confirmation)
{
    auto request = std::make_shared<Request>(Action::Change);
    request->password = std::move(oldPassword);
    request->nextPassword = std::move(newPassword);
    request->confirmation = std::move(confirmation);
    return start(std::move(request));
}

QFuture<VaultSession::Outcome> VaultSession::seal(qint64 accountId, QByteArray secret)
{
    auto request = std::make_shared<Request>(Action::Seal);
    request->accountId = accountId;
    request->secret = std::move(secret);
    return start(std::move(request));
}

QFuture<VaultSession::Outcome> VaultSession::useSecret(qint64 accountId, EncryptedData encrypted,
                                                     Consumer consume)
{
    auto request = std::make_shared<Request>(Action::Open);
    request->accountId = accountId;
    request->encrypted = std::move(encrypted);
    request->consume = std::move(consume);
    return start(std::move(request));
}

VaultSession::Access VaultSession::access() const
{
    const std::lock_guard guard(state->mutex);
    return state->key ? Access{state->version, state->epoch} : Access{};
}

bool VaultSession::valid(const Access &access) const
{
    const std::lock_guard guard(state->mutex);
    return state->key && state->epoch == access.epoch && state->version == access.version;
}

QByteArray VaultSession::metadataMac(const Access &access, const QByteArray &data) const
{
    const std::lock_guard guard(state->mutex);
    if (!state->key || state->epoch != access.epoch || !(state->version == access.version))
        return {};
    return state->key->metadataMac(data);
}

bool VaultSession::consumeLockedRecord(const Access &access, qint64 id, const EncryptedData &sealed,
                                       const Consumer &consumer) const
{
    QByteArray plain;
    const auto wipe = qScopeGuard([&] { clearSensitive(plain); });
    {
        const std::lock_guard guard(state->mutex);
        if (!state->key || state->epoch != access.epoch || !(state->version == access.version)
            || !state->key->openRecord(id, sealed, plain))
            return false;
    }
    consumer(plain);
    return valid(access);
}

std::optional<EncryptedData> VaultSession::sealLockedRecord(const Access &access, qint64 id, qint64 serial,
                                                             QByteArrayView secret) const
{
    const std::lock_guard guard(state->mutex);
    if (!state->key || state->epoch != access.epoch || !(state->version == access.version))
        return std::nullopt;
    return state->key->sealRecord(id,serial,secret);
}
