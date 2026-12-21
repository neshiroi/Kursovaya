#pragma once
#include <QObject>
#include <QVariantMap>

class SessionMonitor final : public QObject {
    Q_OBJECT
public:
    explicit SessionMonitor(QObject *parent);
signals:
    void locked();
private slots:
    void active(bool value);
    void properties(const QString &interface, const QVariantMap &changed, const QStringList &invalidated);
};
