#ifdef KEYFORGE_COMMISSION
#include "ui/commission.h"
#include <QTimer>
#include <csignal>

static volatile std::sig_atomic_t stopRequested = 0;

static void requestStop(int)
{
    stopRequested = 1;
}
#else
#include "ui/application.h"
#endif
#include "ui/theme.h"
#include <QApplication>
#include <QLibraryInfo>
#include <QStandardPaths>
#include <QTranslator>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);

    QTranslator russian;
    if (russian.load("qtbase_ru", QLibraryInfo::path(QLibraryInfo::TranslationsPath)))
        app.installTranslator(&russian);
    UiStyle::apply(false);
    QApplication::setOrganizationName("StudentProject");

#ifdef KEYFORGE_COMMISSION
    QApplication::setApplicationName("KeyForgeCommission");
    std::signal(SIGTERM, requestStop);
    std::signal(SIGINT, requestStop);
    QTimer shutdown;
    QObject::connect(&shutdown, &QTimer::timeout, &app, [] {
        if (stopRequested)
            QCoreApplication::exit(0);
    });
    shutdown.start(250);
    return runCommission(app, QStandardPaths::writableLocation(QStandardPaths::AppDataLocation));
#else
    QApplication::setApplicationName("KeyForge");
    return runApplication(app, {}, QStandardPaths::writableLocation(QStandardPaths::AppDataLocation));
#endif
}
