#include "ui/backup_dialog.h"
#include "ui/theme.h"
#include "database/postgres_repository.h"
#include "auth/password_policy.h"
#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFutureWatcher>
#include <QHeaderView>
#include <QLineEdit>
#include <QMessageBox>
#include <QScopeGuard>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QtConcurrentRun>
#include <atomic>

namespace {
struct Job {
    QString password, error;
    Backup::Preview preview;
    std::atomic_bool cancelled{false};
    ~Job() { clearSensitive(password); }
};

bool confirm(QWidget *parent, const QString &message)
{
    QMessageBox box(QMessageBox::Question,"Подтверждение",message,QMessageBox::Yes|QMessageBox::Cancel,parent);
    box.setDefaultButton(QMessageBox::Cancel);
    box.button(QMessageBox::Yes)->setText("Продолжить");
    box.button(QMessageBox::Cancel)->setText("Отмена");
    return box.exec()==QMessageBox::Yes;
}
}

bool BackupDialog::show(QWidget *parent, PostgresRepository &repository, const QList<AccountSummary> &rows)
{
    QDialog dialog(parent);
    dialog.setWindowTitle("Резервные копии");
    dialog.resize(616,480);
    auto *layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(20,14,20,14);
    layout->setSpacing(8);
    auto *body = new QWidget(&dialog);
    auto *form = new QVBoxLayout(body);
    form->setContentsMargins(0,0,0,0);
    form->setSpacing(8);
    layout->addWidget(body);
    form->addWidget(UiStyle::label(dialog.windowTitle(),"heading",body));
    auto *mode = new QComboBox(body);
    mode->addItems({"Полная копия","Экспорт выбранных аккаунтов","Восстановление из копии"});
    form->addWidget(mode);
    auto *hint = UiStyle::label({},"muted",body);
    hint->setWordWrap(true);
    form->addWidget(hint);
    auto *pathRow = new QHBoxLayout;
    auto *path = new QLineEdit(body);
    path->setPlaceholderText("Путь к файлу .kfb");
    auto *choose = UiStyle::button("Выбрать","secondary",body);
    pathRow->addWidget(path);
    pathRow->addWidget(choose);
    form->addLayout(pathRow);
    auto *passwords = new QHBoxLayout;
    auto *password = new QLineEdit(body);
    auto *repeat = new QLineEdit(body);
    for (auto *field : {password,repeat}) {
        field->setEchoMode(QLineEdit::Password);
        passwords->addWidget(field);
    }
    password->setPlaceholderText("Отдельный пароль копии");
    repeat->setPlaceholderText("Повторите пароль");
    form->addLayout(passwords);
    auto *tree = new QTreeWidget(body);
    tree->setRootIsDecorated(false);
    tree->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    tree->header()->setStretchLastSection(false);
    tree->setMinimumHeight(86);
    tree->setHeaderLabels({"Сервис","Логин","Тип","Действие"});
    tree->header()->setSectionResizeMode(QHeaderView::Stretch);
    tree->header()->setSectionResizeMode(2,QHeaderView::ResizeToContents);
    form->addWidget(tree,1);
    auto *apply = new QCheckBox("Заменить настройки приложения настройками из копии",body);
    form->addWidget(apply);
    auto *status = UiStyle::label({},"muted",&dialog);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *buttons = new QHBoxLayout;
    auto *cancel = UiStyle::button("Закрыть","flat",&dialog);
    auto *submit = UiStyle::button("Создать копию","primary",&dialog);
    buttons->addStretch();
    buttons->addWidget(cancel);
    buttons->addWidget(submit);
    layout->addLayout(buttons);
    Backup::Preview preview;
    QFutureWatcher<bool> watcher;
    std::shared_ptr<Job> job;
    QHash<int,QLineEdit *> inputs;
    bool restored = false;
    const auto add = [&](const AccountSummary &a, const QString &message) {
        auto *item = new QTreeWidgetItem(tree,{a.service,a.username,a.type==OtpType::HOTP?"HOTP":"TOTP",message});
        for (int col : {0,1}) item->setToolTip(col,item->text(col).toHtmlEscaped());
        item->setToolTip(2,a.profile.name()+QString(" · %1 цифр").arg(a.profile.digits)
            +(a.type==OtpType::TOTP ? QString(" · %1 с").arg(a.profile.period) : "")
            +(a.category.isEmpty() ? QString() : " · "+a.category.toHtmlEscaped()));
        return item;
    };
    const auto update = [&] {
        preview = {};
        inputs.clear();
        tree->clear();
        const auto index = mode->currentIndex();
        apply->hide();
        apply->setChecked(false);
        repeat->setVisible(index!=2);
        tree->setColumnHidden(3,index!=2);
        submit->setText(index==2 ? "Проверить копию" : "Создать копию");
        status->clear();
        if (index==2) {
            hint->setText("Откройте копию версии 2 или 3. Сначала вы увидите список и конфликты. Мастер-пароль останется прежним.");
        } else {
            hint->setText((index==0 ? QString("Все аккаунты (%1), ключи, счётчики, порядок, категории, избранное и настройки. ").arg(rows.size())
                                    : QString("Отметьте аккаунты для переноса с ключами и счётчиками, без настроек. "))
                          + "Пароль от 8 символов. Сохраните его отдельно. Выберите новое имя файла.");
            for (const auto &a : rows) {
                auto *item = add(a,{});
                if (index==1) item->setCheckState(0,Qt::Unchecked);
            }
        }
    };
    const auto clear = [&] {
        for (auto *field : {password,repeat}) {
            auto text = field->text();
            field->setText({});
            clearSensitive(text);
        }
    };
    update();
    QObject::connect(mode,&QComboBox::currentIndexChanged,&dialog,[&] { clear(); path->clear(); update(); });
    for (auto *field : {path,password})
        QObject::connect(field,&QLineEdit::textChanged,&dialog,[&] { if (!preview.snapshot.isEmpty()) update(); });
    QObject::connect(choose,&QPushButton::clicked,&dialog,[&] {
        QFileDialog file(&dialog,"Выберите файл",{},"Копии KeyForge (*.kfb)");
        file.setOption(QFileDialog::DontUseNativeDialog);
        if (mode->currentIndex()!=2) {
            file.setAcceptMode(QFileDialog::AcceptSave);
            file.setOption(QFileDialog::DontConfirmOverwrite);
            file.setDefaultSuffix("kfb");
        } else file.setFileMode(QFileDialog::ExistingFile);
        if (file.exec()==QDialog::Accepted) path->setText(file.selectedFiles().first());
    });
    QObject::connect(cancel,&QPushButton::clicked,&dialog,&QDialog::reject);
    QObject::connect(submit,&QPushButton::clicked,&dialog,[&] {
        if (watcher.isRunning() || !submit->isEnabled()) return;
        const auto file = path->text();
        const auto index = mode->currentIndex();
        const bool commit = !preview.snapshot.isEmpty();
        if (file.trimmed().isEmpty()) return status->setText("Выберите файл.");
        QString problem;
        std::optional<QSet<qint64>> selection;
        Backup::Approval approval;
        if (index!=2) {
            if (!PasswordPolicy::validate(password->text(),&problem)) return status->setText(problem);
            if (password->text()!=repeat->text()) return status->setText("Пароли не совпадают.");
            if (index==1) {
                selection.emplace();
                for (int i=0; i<tree->topLevelItemCount(); ++i)
                    if (tree->topLevelItem(i)->checkState(0)==Qt::Checked) selection->insert(rows.at(i).id);
                if (selection->isEmpty()) return status->setText("Отметьте хотя бы один аккаунт.");
            }
            if (!confirm(&dialog,QString("Создать зашифрованную копию? Число аккаунтов — %1.")
                         .arg(selection ? selection->size() : rows.size()))) return;
        } else if (commit) {
            approval.snapshot = preview.snapshot;
            approval.settings = apply->isChecked();
            int count = 0;
            for (int i=0; i<preview.items.size(); ++i) {
                if (preview.items[i].conflict) continue;
                ++count;
                if (!inputs.contains(i)) continue;
                const auto value = DatabaseConnection::parseCounter(inputs[i]->text());
                if (!value || *value<preview.items[i].minimum)
                    return status->setText("Введите актуальный следующий счётчик не ниже указанного минимума для каждого HOTP.");
                approval.counters.insert(i,*value);
            }
            if (!count && !approval.settings && preview.categories.isEmpty()) return status->setText("Нет новых аккаунтов или выбранных настроек.");
            if (!confirm(&dialog,QString("Добавить аккаунты (%1) и категории (%4)? Будут пропущены конфликты (%2). %3")
                .arg(count).arg(preview.items.size()-count).arg(approval.settings ? "Настройки будут заменены." : "Настройки сохранятся.").arg(preview.categories.size()))) return;
        }
        if (!dialog.isVisible()) return;
        job = std::make_shared<Job>();
        job->password = password->text();
        body->setEnabled(false);
        submit->setEnabled(false);
        status->setText("Пожалуйста, подождите…");
        QObject::connect(&watcher,&QFutureWatcherBase::finished,&dialog,[&,index,commit] {
            body->setEnabled(true);
            submit->setEnabled(true);
            if (!watcher.result()) return status->setText(job->error);
            if (index!=2 || commit) {
                restored = commit;
                if (commit) return dialog.accept();
                clear();
                return status->setText("Зашифрованная копия создана.");
            }
            preview = std::move(job->preview);
            tree->clear();
            tree->header()->setSectionResizeMode(3,QHeaderView::Fixed);
            tree->setColumnWidth(3,215);
            int conflicts = 0;
            for (int i=0; i<preview.items.size(); ++i) {
                const auto &a = preview.items.at(i);
                auto *item = add(a.row,a.conflict ? "Пропустить" : "Добавить");
                if (a.conflict) ++conflicts;
                else if (a.row.type==OtpType::HOTP) {
                    auto *field = new QLineEdit(tree);
                    field->setPlaceholderText("≥ "+QString::number(a.minimum));
                    field->setToolTip("Следующий счётчик от "+QString::number(a.minimum));
                    item->setText(3,{});
                    item->setSizeHint(3,QSize(135,44));
                    tree->setItemWidget(item,3,field);
                    inputs.insert(i,field);
                }
            }
            hint->setText("Совпадения сервиса и логина или ключа пропускаются. "
                          "Для HOTP уточните следующий счётчик у сервиса и введите вручную. Копия может быть устаревшей.");
            apply->setVisible(preview.settings.has_value());
            submit->setText("Восстановить");
            status->setText(QString("К добавлению — %1. Конфликтов — %2. Новых категорий — %3.").arg(preview.items.size()-conflicts).arg(conflicts).arg(preview.categories.size()));
        },Qt::SingleShotConnection);
        watcher.setFuture(QtConcurrent::run([&repository,rows,file,selection,approval,index,commit,task=job] {
            const auto wipe = qScopeGuard([&] { clearSensitive(task->password); });
            const auto active = [&] { return !task->cancelled.load(); };
            return index!=2 ? repository.exportBackup(file,task->password,rows,selection,active,task->error)
                : repository.restoreBackup(file,task->password,task->preview,commit ? &approval : nullptr,active,task->error);
        }));
    });
    dialog.exec();
    if (job) job->cancelled = true;
    clear();
    watcher.waitForFinished();
    return restored;
}
