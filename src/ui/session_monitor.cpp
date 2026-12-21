#include "ui/session_monitor.h"
#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>

namespace {
const QString login = "org.freedesktop.login1";
const QString session = login + ".Session";
const QString propertiesInterface = "org.freedesktop.DBus.Properties";
}

SessionMonitor::SessionMonitor(QObject *parent) : QObject(parent)
{
    auto desktop = QDBusConnection::sessionBus();
    for (const QString &service : QStringList{"org.gnome.ScreenSaver","org.freedesktop.ScreenSaver",
                                              "org.cinnamon.ScreenSaver","org.mate.ScreenSaver"}) {
        desktop.connect(service,{},service,"ActiveChanged",this,SLOT(active(bool)));
    }
    auto system = QDBusConnection::systemBus();
    system.connect(login,"/org/freedesktop/login1",login+".Manager","PrepareForSleep",this,SLOT(active(bool)));
    const QString id = qEnvironmentVariable("XDG_SESSION_ID");
    auto request = QDBusMessage::createMethodCall(login,"/org/freedesktop/login1",login+".Manager",
                                                 id.isEmpty() ? "GetSessionByPID" : "GetSession");
    if (id.isEmpty()) request << static_cast<uint>(QCoreApplication::applicationPid());
    else request << id;
    auto *watch = new QDBusPendingCallWatcher(system.asyncCall(request,2500),this);
    connect(watch,&QDBusPendingCallWatcher::finished,this,[this,watch,system]() mutable {
        watch->deleteLater();
        QDBusPendingReply<QDBusObjectPath> answer = *watch;
        if (!answer.isValid()) return;
        const auto path = answer.value().path();
        system.connect(login,path,session,"Lock",this,SIGNAL(locked()));
        system.connect(login,path,propertiesInterface,"PropertiesChanged",this,
                       SLOT(properties(QString,QVariantMap,QStringList)));
        auto read = QDBusMessage::createMethodCall(login,path,propertiesInterface,"Get");
        read << session << "LockedHint";
        auto *hint = new QDBusPendingCallWatcher(system.asyncCall(read,2500),this);
        connect(hint,&QDBusPendingCallWatcher::finished,this,[this,hint] {
            hint->deleteLater();
            QDBusPendingReply<QDBusVariant> result = *hint;
            if (result.isValid()) active(result.value().variant().toBool());
        });
    });
}

void SessionMonitor::active(bool value)
{
    if (value) emit locked();
}

void SessionMonitor::properties(const QString &interface, const QVariantMap &changed, const QStringList &invalidated)
{
    if (interface==session && (changed.value("LockedHint").toBool() || invalidated.contains("LockedHint")))
        emit locked();
}
