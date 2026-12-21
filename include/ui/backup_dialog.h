#pragma once
#include "models/account_summary.h"
class QWidget;
class PostgresRepository;

namespace BackupDialog {
bool show(QWidget *parent, PostgresRepository &repository, const QList<AccountSummary> &rows);
}
