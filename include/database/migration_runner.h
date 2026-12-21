#pragma once

#include "database/database_connection.h"

namespace MigrationRunner {

DatabaseConnection::Error apply(QSqlDatabase &database);

}
