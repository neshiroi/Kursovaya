#pragma once

#include <QSqlDatabase>
#include <QString>
#include <functional>
#include <optional>

namespace DatabaseConnection {

enum class Role { Application, Migrator };

struct Options {
    QString database = "keyforge";
    QString socketDirectory = "/run/postgresql";
    int port = 5432;
    Role role = Role::Application;
};

enum class Error {
    None, InvalidOptions, DriverUnavailable, ConnectionFailed, AccessDenied,
    InvalidSchema, MigrationFailed, CommitUnknown
};

using Operation = std::function<Error(QSqlDatabase &)>;

Error run(const Options &options, const Operation &operation);
QString message(Error error);

QString counterText(quint64 counter);
std::optional<quint64> parseCounter(QStringView text);

}
