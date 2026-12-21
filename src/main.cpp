#ifdef KEYFORGE_COMMISSION
#include "ui/commission.h"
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
    return runCommission(app, QStandardPaths::writableLocation(QStandardPaths::AppDataLocation));
#else
    QApplication::setApplicationName("KeyForge");
    return runApplication(app, {}, QStandardPaths::writableLocation(QStandardPaths::AppDataLocation));
#endif
}
