#include "database/database_connection.h"

#include <QRegularExpression>
#include <QScopeGuard>
#include <QSqlQuery>
#include <QUuid>

namespace DatabaseConnection {

Error run(const Options &options, const Operation &operation)
{
    static const QRegularExpression socketPath(R"(\A/[a-zA-Z0-9_./-]+\z)");
    if (!operation || (options.database != "keyforge" && options.database != "keyforge_test")
        || (options.role != Role::Application && options.role != Role::Migrator)
        || !socketPath.match(options.socketDirectory).hasMatch()
        || options.port < 1 || options.port > 65535
        || !qEnvironmentVariableIsEmpty("PGHOSTADDR") || !qEnvironmentVariableIsEmpty("PGSERVICE"))
        return Error::InvalidOptions;

    if (!QSqlDatabase::isDriverAvailable("QPSQL"))
        return Error::DriverUnavailable;

    const QString name = "keyforge-" + QUuid::createUuid().toString(QUuid::WithoutBraces);
    const auto remove = qScopeGuard([&] { QSqlDatabase::removeDatabase(name); });
    QSqlDatabase db = QSqlDatabase::addDatabase("QPSQL", name);
    if (!db.isValid())
        return Error::DriverUnavailable;
    const auto close = qScopeGuard([&] { db.close(); });

    const QString role = options.database + (options.role == Role::Migrator ? "_migrator" : "_app");
    db.setDatabaseName(options.database);
    db.setUserName(role);
    db.setHostName(options.socketDirectory);
    db.setPort(options.port);
    db.setConnectOptions("connect_timeout=3;application_name=keyforge");
    db.setNumericalPrecisionPolicy(QSql::HighPrecision);
    if (!db.open())
        return Error::ConnectionFailed;

    {
        QSqlQuery query(db);
        if (!query.exec("SET search_path = pg_catalog")
            || !query.exec("SELECT current_database(), current_user, inet_server_addr() IS NULL, "
                           "rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls "
                           "FROM pg_catalog.pg_roles WHERE rolname = current_user")
            || !query.next())
            return Error::ConnectionFailed;

        if (query.value(0).toString() != options.database || query.value(1).toString() != role
            || !query.value(2).toBool() || query.value(3).toBool())
            return Error::AccessDenied;
    }

    return operation(db);
}

QString message(Error error)
{
    switch (error) {
    case Error::None: return {};
    case Error::InvalidOptions: return "Проверьте параметры локального подключения.";
    case Error::DriverUnavailable: return "Недоступен драйвер PostgreSQL для Qt.";
    case Error::ConnectionFailed: return "Не удалось подключиться к локальной базе данных.";
    case Error::AccessDenied: return "Проверьте права доступа к базе данных.";
    case Error::InvalidSchema: return "Структура или версия базы данных несовместима.";
    case Error::MigrationFailed: return "Не удалось подготовить структуру базы данных.";
    case Error::CommitUnknown: return "Результат сохранения неизвестен. Повторно проверьте состояние базы данных.";
    }
    return "Ошибка работы с базой данных.";
}

QString counterText(quint64 counter)
{
    return QString::number(counter);
}

std::optional<quint64> parseCounter(QStringView text)
{
    if (text.isEmpty() || text.size() > 20)
        return std::nullopt;
    for (QChar ch : text) {
        if (ch < '0' || ch > '9')
            return std::nullopt;
    }
    bool ok = false;
    const auto value = text.toULongLong(&ok, 10);
    return ok ? std::optional<quint64>(value) : std::nullopt;
}

}
