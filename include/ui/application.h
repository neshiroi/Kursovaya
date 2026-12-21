#pragma once
#include "database/database_connection.h"

class QApplication;
class VaultSession;
using PrepareStorage = std::function<bool(VaultSession &)>;
int runApplication(QApplication &app, const DatabaseConnection::Options &config, const QString &dataDirectory,
                   const PrepareStorage &prepare = {});
