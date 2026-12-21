#pragma once

#include <QString>
#include <array>
#include <chrono>
#include <functional>
#include <memory>

class AuthManager {
public:
    enum class Status {
        Success, WrongPassword, InvalidPassword, ConfirmationMismatch, CorruptData,
        ReadError, Incomplete, CryptoError, RandomError, SaveError, AlreadyExists,
        Busy, Delayed, Cancelled, Missing, Conflict, Locked, Unavailable, CommitUnknown
    };

    inline static constexpr std::array delays{0, 0, 5, 10, 30, 60};
    using Clock = std::chrono::steady_clock;
    using Now = std::function<Clock::time_point()>;
    struct Attempt;
    using Request = std::shared_ptr<Attempt>;

    explicit AuthManager(const QString &filePath, Now now = Clock::now);
    Q_DISABLE_COPY_MOVE(AuthManager)

    QString accountsPath() const;
    bool hasCredentials(bool *exists, QString *error = nullptr) const;

    static bool validateNewPassword(const QString &password, QString *error = nullptr);
    static QString message(Status status);

    int remainingSeconds() const;
    Status begin(bool setup, QString password, Request &request);
    static void calculate(const Request &request);
    Status finish(const Request &request);
    void cancel(const Request &request);

    bool registerPassword(const QString &password, QString *error = nullptr);
    bool authenticate(const QString &password, bool *authenticated, QString *error = nullptr);

private:
    Status perform(bool setup, const QString &password);

    QString filePath;
    Now now;
    std::size_t failures = 0;
    Clock::time_point deadline{};
    Request active;
};
