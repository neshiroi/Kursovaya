#pragma once
#include "models/preferences.h"
#include "core/sensitive_data.h"
#include <functional>
#include <vector>

namespace Backup {
constexpr int MaxRows = 20000;

struct Entry {
    AccountSummary row;
    QByteArray secret;
    ~Entry() { clearSensitive(secret); }
};

struct Data {
    QStringList categories;
    std::vector<Entry> entries;
    std::optional<Preferences> settings;
};

struct Item {
    AccountSummary row;
    bool conflict = false;
    quint64 minimum = 0;
};

struct Preview {
    QStringList categories;
    QList<Item> items;
    std::optional<Preferences> settings;
    QByteArray snapshot;
};

struct Approval {
    QByteArray snapshot;
    QHash<int,quint64> counters;
    bool settings = false;
};

using Active = std::function<bool()>;
bool save(const QString &path, const QString &password, const Data &data, const Active &active, QString &error);
bool open(const QString &path, const QString &password, Data &data, QByteArray &digest, QString &error);
}
