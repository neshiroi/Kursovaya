#pragma once
#include <QMimeData>
#include <QPointer>
#include <QTimer>

class ClipboardManager {
public:
    ClipboardManager();
    ~ClipboardManager();
    void copy(const QString &digits, int seconds, qint64 period = -1, int secondsPerStep = 30);
    void expirePeriod(qint64 current);
    void clear();
private:
    QPointer<QMimeData> owned;
    QTimer timer;
    int divisor = 1;
    qint64 step = -1;
};
