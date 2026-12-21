#include "ui/commission.h"
#include "ui/application.h"
#include "ui/session_monitor.h"
#include "ui/theme.h"
#include "auth/password_policy.h"
#include "core/secret_generator.h"
#include "database/migration_runner.h"
#include "database/postgres_repository.h"
#include <QDialog>
#include <QDir>
#include <QFutureWatcher>
#include <QLineEdit>
#include <QLockFile>
#include <QMessageBox>
#include <QProcess>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QVBoxLayout>
#include <QtConcurrentRun>
#include <pwd.h>
#include <unistd.h>

namespace {
bool writeNew(const QString &path, const QByteArray &contents)
{
    QFile file(path);
    return file.open(QIODevice::WriteOnly | QIODevice::NewOnly)
        && file.write(contents)==contents.size() && file.flush();
}

bool postgres(const QString &tool, const QStringList &args, const QByteArray &input = {})
{
    QProcess process;
    process.setStandardOutputFile(QProcess::nullDevice());
    process.setStandardErrorFile(QProcess::nullDevice());
    process.start("/usr/lib/postgresql/16/bin/"+tool,args);
    if (!process.waitForStarted()) return false;
    if (!input.isEmpty()) process.write(input);
    process.closeWriteChannel();
    if (!process.waitForFinished(45000)) {
        process.kill();
        process.waitForFinished();
        return false;
    }
    return process.exitStatus()==QProcess::NormalExit && process.exitCode()==0;
}

bool populate(const DatabaseConnection::Options &config, VaultSession &session,
              const QString &file, const QString &password)
{
    PostgresRepository repository(config,session);
    QString error;
    QList<AccountSummary> rows;
    if (!repository.load(rows,&error) || !rows.isEmpty()) return false;
    const auto active = [&] { return session.isUnlocked(); };
    Backup::Data data;
    data.settings = Preferences{};
    data.categories = {"Проекты","Связь"};
    const QStringList services{"GitHub","Google","Microsoft","Telegram","Dropbox","Яндекс"};
    data.entries.reserve(6);
    for (int i=0; i<services.size(); ++i) {
        auto &entry = data.entries.emplace_back();
        auto &row = entry.row;
        row.service = services.at(i);
        row.username = QString("student%1@example.invalid").arg(i+1);
        row.type = i==1 || i==4 ? OtpType::HOTP : OtpType::TOTP;
        row.category = data.categories.at(i%2);
        row.profile = {OtpAlgorithm(i%3),i%2 ? 6 : 8,i==2 ? 60 : 30};
        QString secret;
        if (!SecretGenerator::generate(secret,row.profile.algorithm)) return false;
        entry.secret = secret.toLatin1();
        clearSensitive(secret);
    }
    if (!Backup::save(file,password,data,active,error)) return false;
    data.entries.clear();
    Backup::Preview preview;
    if (!repository.restoreBackup(file,password,preview,nullptr,active,error)
        || preview.items.size()!=services.size()) return false;
    Backup::Approval approval{preview.snapshot,{},true};
    for (int i=0; i<preview.items.size(); ++i) {
        const auto &item = preview.items.at(i);
        if (item.conflict || item.minimum) return false;
        if (item.row.type==OtpType::HOTP) approval.counters.insert(i,0);
    }
    return repository.restoreBackup(file,password,preview,&approval,active,error);
}

bool prepareStand(const DatabaseConnection::Options &config, VaultSession &session, const QString &root)
{
    const QString marker = root+"/prepared";
    if (QFile::exists(marker)) return true;
    QDialog dialog;
    dialog.setWindowTitle("Подготовка к защите");
    dialog.setMinimumWidth(470);
    auto *layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(24,20,24,20);
    layout->setSpacing(12);
    layout->addWidget(UiStyle::label("Учебные аккаунты","heading",&dialog));
    auto *hint = UiStyle::label("Будут созданы четыре TOTP и два HOTP с нулевым счётчиком. "
                              "Придумайте отдельный пароль для зашифрованной копии. "
                              "Файл сохранится в каталоге учебного хранилища.","muted",&dialog);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    QLineEdit first,second;
    first.setPlaceholderText("Пароль копии");
    second.setPlaceholderText("Повторите пароль копии");
    for (auto *field : {&first,&second}) {
        field->setEchoMode(QLineEdit::Password);
        layout->addWidget(field);
    }
    auto *message = UiStyle::label({},"muted",&dialog);
    message->setWordWrap(true);
    layout->addWidget(message);
    auto *submit = UiStyle::button("Создать аккаунты и копию","primary",&dialog);
    layout->addWidget(submit);
    QObject::connect(new SessionMonitor(&dialog),&SessionMonitor::locked,&dialog,[&] {
        session.lock();
        dialog.reject();
    });
    QFutureWatcher<bool> watcher;
    QString password;
    const auto clean = qScopeGuard([&] {
        first.clear();
        second.clear();
        if (watcher.isRunning()) session.lock();
        watcher.waitForFinished();
        clearSensitive(password);
    });
    QObject::connect(submit,&QPushButton::clicked,&dialog,[&] {
        QString problem;
        if (!PasswordPolicy::validate(first.text(),&problem)) return message->setText(problem);
        if (first.text()!=second.text()) return message->setText("Пароли не совпадают.");
        password = first.text();
        for (auto *field : {&first,&second}) {
            field->clear();
            field->setEnabled(false);
        }
        submit->setEnabled(false);
        message->setText("Подготовка и проверка копии…");
        watcher.setFuture(QtConcurrent::run([&] {
            const auto file = root+"/start-"+QString::number(QDateTime::currentMSecsSinceEpoch())+".kfb";
            return populate(config,session,file,password) && writeNew(marker,"ready");
        }));
    });
    QObject::connect(&watcher,&QFutureWatcherBase::finished,&dialog,[&] {
        if (watcher.result()) dialog.accept();
        else message->setText("Подготовка не завершена. Закройте окно и проверьте учебное хранилище.");
    });
    return dialog.exec()==QDialog::Accepted && session.isUnlocked();
}
}

int runCommission(QApplication &app, const QString &directory)
{
    const auto fail = [] {
        QMessageBox::critical(nullptr,"KeyForge","Не удалось открыть учебное хранилище. "
            "Проверьте наличие PostgreSQL 16, права на каталог и другие запущенные экземпляры.");
        return 1;
    };
    for (const auto &key : QProcessEnvironment::systemEnvironment().keys())
        if (key.startsWith("PG")) qunsetenv(key.toLatin1().constData());
    const auto *user = getpwuid(getuid());
    if (!user || !getuid() || !QDir::isAbsolutePath(directory)) return fail();
    const QByteArray name(user->pw_name);
    if (!QRegularExpression("^[a-zA-Z0-9_.-]+$").match(QString::fromLatin1(name)).hasMatch()) return fail();
    if (!QDir().mkpath(directory)) return fail();
    const QFileInfo info(directory);
    if (info.isSymLink() || info.ownerId()!=getuid()
        || !QFile::setPermissions(directory,QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner)) return fail();
    QLockFile lock(directory+"/presentation.lock");
    lock.setStaleLockTime(0);
    if (!lock.tryLock()) return fail();
    QTemporaryDir socket("/tmp/keyforge-stand-XXXXXX");
    const auto path = socket.path();
    if (!socket.isValid() || !writeNew(path+"/peer.conf","local all all peer map=stand\n")
        || !writeNew(path+"/ident.conf","stand "+name+" bootstrap\nstand "+name+" keyforge_test_migrator\nstand "
                     +name+" keyforge_test_app\n")) return fail();
    const QString cluster = directory+"/cluster";
    const bool fresh = !QFileInfo::exists(cluster);
    if (QFileInfo(cluster).isSymLink()) return fail();
    if (fresh && (QFile::exists(directory+"/prepared")
        || !writeNew(directory+"/stand","KeyForgeCommission")
        || !postgres("initdb",{"-D",cluster,"-U","bootstrap","--auth-local=peer","--auth-host=reject",
                                "--locale=C.UTF-8","-E","UTF8"}))) return fail();
    if (!QFile::exists(directory+"/stand")) return fail();
    const QString args = "-c listen_addresses='' -k "+path+" -p 55438 -c hba_file="+path+
                         "/peer.conf -c ident_file="+path+"/ident.conf";
    if (!postgres("pg_ctl",{"-D",cluster,"-w","-t","25","-l",path+"/server.log","-o",args,"start"})) return fail();
    const auto stop = qScopeGuard([&] {
        if (!postgres("pg_ctl",{"-D",cluster,"-m","fast","-w","-t","25","stop"}))
            QMessageBox::warning(nullptr,"KeyForge","Проверьте завершение учебного сервера PostgreSQL.");
    });
    if (fresh) {
        QFile sql(":/commission/database/setup.sql");
        if (!sql.open(QIODevice::ReadOnly)
            || !postgres("psql",{"-X","-w","-h",path,"-p","55438","-U","bootstrap","-d","postgres",
                                 "-v","db=keyforge_test","-v","ON_ERROR_STOP=1"},sql.readAll())) return fail();
    }
    DatabaseConnection::Options config{"keyforge_test",path,55438,DatabaseConnection::Role::Migrator};
    if (DatabaseConnection::run(config,MigrationRunner::apply)!=DatabaseConnection::Error::None) return fail();
    config.role = DatabaseConnection::Role::Application;
    return runApplication(app,config,directory+"/app",[&](VaultSession &session) {
        return prepareStand(config,session,directory);
    });
}
