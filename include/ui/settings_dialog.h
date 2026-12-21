#pragma once
#include "models/preferences.h"
#include "auth/vault_session.h"
#include <QDialog>

namespace SettingsDialog {
QStringList sortNames();
bool edit(QWidget *parent, Preferences &values, VaultSession &session, bool &passwordChanged);
void about(QWidget *parent);
}
