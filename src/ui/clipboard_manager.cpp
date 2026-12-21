#include "ui/clipboard_manager.h"
#include <QApplication>
#include <QClipboard>

ClipboardManager::ClipboardManager()
{
    timer.setSingleShot(true);
    timer.setTimerType(Qt::PreciseTimer);
    QObject::connect(&timer, &QTimer::timeout, &timer, [this] { clear(); });
}

ClipboardManager::~ClipboardManager() { clear(); }

void ClipboardManager::copy(const QString &digits, int seconds, qint64 period, int secondsPerStep)
{
    timer.stop();
    auto *payload = new QMimeData;
    payload->setText(digits);
    owned = payload;
    step = period;
    divisor = secondsPerStep==60 ? 2 : 1;
    QApplication::clipboard()->setMimeData(payload);
    if (seconds > 0)
        timer.start(qMin(seconds, 86400) * 1000);
}

void ClipboardManager::expirePeriod(qint64 current)
{
    if (step >= 0 && step != current/divisor)
        clear();
}

void ClipboardManager::clear()
{
    timer.stop();
    step = -1;
    auto previous = owned;
    owned.clear();
    if (previous && QApplication::clipboard()->mimeData() == previous.data())
        QApplication::clipboard()->clear();
}
