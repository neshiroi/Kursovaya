#include "ui/session_monitor.h"
#include "ui/dashboard.h"
#include "ui/add_account_dialog.h"
#include "ui/settings_dialog.h"
#include "ui/theme.h"
#include "ui/backup_dialog.h"
#include "core/qr_manager.h"
#include <QPainter>
#include <QStyle>
#include "core/sensitive_data.h"
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QLineEdit>
#include <QMenu>
#include <QSystemTrayIcon>
#include <QMessageBox>
#include <QScopeGuard>
#include <QSignalBlocker>
#include <QShortcut>
#include <QGraphicsOpacityEffect>
#include <QPropertyAnimation>
#include <QToolTip>
#include <QVBoxLayout>
#include <QtConcurrentRun>

namespace {
const QStringList sections{"Все аккаунты","Избранное","TOTP","HOTP","Резервные копии","Настройки","О программе","Заблокировать"};
const QStringList symbols{"all","star","clock","counter","backup","settings","info","lock"};
struct ProtectedImage {
    QImage value;
    ~ProtectedImage() { if (!value.isNull()) value.fill(0); }
};

class QrView final : public QWidget {
public:
    QrView(const QImage &value, QWidget *parent) : QWidget(parent), image(value) { setFixedSize(image.size()); }
private:
    void paintEvent(QPaintEvent *) override { QPainter(this).drawImage(0,0,image); }
    const QImage &image;
};

struct Codes {
    QHash<qint64, QString> values;
    QString error;
    ~Codes() { for (auto &value : values) clearSensitive(value); }
};
struct Sensitive {
    QString value;
    ~Sensitive() { clearSensitive(value); }
};
}

Dashboard::Dashboard(VaultSession &owner, const DatabaseConnection::Options &config)
    : session(owner), repository(config,session), manager(repository)
{
    setWindowTitle("KeyForge Authenticator");
    setMinimumSize(660,480);
    resize(1180,740);
    auto *root = new QWidget(this);
    root->setObjectName("surface");
    setCentralWidget(root);
    auto *row = new QHBoxLayout(root);
    row->setContentsMargins(0,0,0,0);
    row->setSpacing(0);
    side = new QFrame(root);
    side->setObjectName("sidebar");
    row->addWidget(side);
    auto *nav = new QVBoxLayout(side);
    nav->setContentsMargins(14,16,14,12);
    nav->setSpacing(4);
    auto *logoRow = new QHBoxLayout;
    auto *mark = UiStyle::label({}, {}, side);
    mark->setPixmap(UiStyle::icon("brand").pixmap(37,37));
    brand = UiStyle::label("KeyForge","brand",side);
    logoRow->setContentsMargins(5,0,0,0);
    logoRow->setSpacing(11);
    logoRow->addWidget(mark);
    logoRow->addWidget(brand);
    logoRow->addStretch();
    nav->addLayout(logoRow);
    nav->addSpacing(14);
    for (int i = 0; i < sections.size(); ++i) {
        if (i == 4) nav->addStretch();
        if (i == 7) nav->addSpacing(6);
        auto *item = UiStyle::button({}, "nav",side);
        item->setAccessibleName(sections.at(i));
        item->setToolTip(sections.at(i));
        item->setCheckable(i < 4);
        nav->addWidget(item);
        navigation.append(item);
        if (i < 4)
            connect(item,&QPushButton::clicked,this,[this,i] {
                section = i;
                activeCategory.clear();
                const QSignalBlocker blocker(search);
                search->clear();
                filter();
            });
    }
    connect(navigation.at(4),&QPushButton::clicked,this,[this] {
        if (busy || failed || closed) return;
        const bool restored = BackupDialog::show(this,repository,accounts);
        if (!closed) load(cards->selectedId(),restored,restored ? "Восстановление завершено" : QString());
    });
    settingsButton = navigation.at(5);
    lockButton = navigation.last();
    connect(settingsButton,&QPushButton::clicked,this,&Dashboard::settings);
    connect(navigation.at(6),&QPushButton::clicked,this,[this] { SettingsDialog::about(this); });
    connect(lockButton,&QPushButton::clicked,this,&Dashboard::lock);

    content = new QWidget(root);
    row->addWidget(content,1);
    auto *body = new QVBoxLayout(content);
    body->setContentsMargins(28,24,20,16);
    body->setSpacing(18);
    auto *top = new QHBoxLayout;
    top->setSpacing(12);
    title = UiStyle::label(sections.first(),"title",content);
    count = UiStyle::label("0","count",content);
    top->addWidget(title);
    top->addWidget(count,0,Qt::AlignVCenter);
    top->addStretch();
    add = UiStyle::button(" Добавить аккаунт","primary",content,"plus");
    eye = UiStyle::button({},"mode",content);
    eye->setFixedWidth(42);
    top->addWidget(eye);
    connect(eye,&QPushButton::clicked,this,[this] {
        auto values = preferences;
        values.hidden = !values.hidden;
        if (values.hidden)
            cards->configure(true,values.size);
        save(values);
    });
    top->addWidget(add);
    body->addLayout(top);
    auto *tools = new QHBoxLayout;
    tools->setSpacing(9);
    search = new QLineEdit(content);
    search->setPlaceholderText("Поиск по сервису или логину");
    search->setClearButtonEnabled(true);
    search->setAccessibleName("Поиск по сервису или логину");
    search->addAction(UiStyle::icon("search"),QLineEdit::LeadingPosition);
    tools->addWidget(search,1);
    sort = new QComboBox(content);
    sort->setAccessibleName("Сортировка");
    sort->addItems(SettingsDialog::sortNames());
    tools->addWidget(sort);
    categoryButton = UiStyle::button({},"mode",content,"folder");
    categoryButton->setAccessibleName("Категории");
    categoryButton->setFixedWidth(42);
    categoryButton->setCheckable(true);
    tools->addWidget(categoryButton);
    connect(categoryButton,&QPushButton::clicked,this,&Dashboard::categoryMenu);
    grid = UiStyle::button({},"mode",content);
    list = UiStyle::button({},"mode",content);
    for (auto *button : {grid,list}) {
        button->setToolTip(button == grid ? "Сетка" : "Список");
        button->setAccessibleName(button->toolTip());
        button->setFixedWidth(42);
        button->setCheckable(true);
        tools->addWidget(button);
        connect(button,&QPushButton::clicked,this,[this,button] {
            auto next = preferences;
            next.list = button == list;
            if (next.list == preferences.list)
                button->setChecked(true);
            else
                save(next);
        });
    }
    body->addLayout(tools);
    cards = new AccountCards(content);
    body->addWidget(cards,1);
    empty = new QWidget(content);
    auto *blank = new QVBoxLayout(empty);
    blank->addStretch();
    emptyIcon = UiStyle::label({}, {},empty);
    emptyIcon->setFixedHeight(52);
    emptyTitle = UiStyle::label({}, "heading",empty);
    emptyText = UiStyle::label({}, "muted",empty);
    emptyText->setWordWrap(true);
    for (auto *label : {emptyIcon,emptyTitle,emptyText}) {
        label->setAlignment(Qt::AlignCenter);
        blank->addWidget(label);
    }
    blank->addSpacing(12);
    first = UiStyle::button(" Добавить первый аккаунт","primary",empty,"plus");
    retry = UiStyle::button("Повторить чтение","secondary",empty);
    blank->addWidget(first,0,Qt::AlignCenter);
    blank->addWidget(retry,0,Qt::AlignCenter);
    blank->addStretch();
    body->addWidget(empty,1);
    empty->hide();
    status = UiStyle::label("Загружаем аккаунты…","success",content);
    status->setMinimumHeight(20);
    status->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    body->addWidget(status);
    auto *opacity = new QGraphicsOpacityEffect(status);
    status->setGraphicsEffect(opacity);
    auto *fade = new QPropertyAnimation(opacity,"opacity",status);
    fade->setStartValue(0.15);
    fade->setEndValue(1.);
    fade->setDuration(140);
    toast.setSingleShot(true);
    connect(&toast,&QTimer::timeout,status,&QLabel::clear);
    connect(add,&QPushButton::clicked,this,[this] { form(); });
    connect(first,&QPushButton::clicked,this,[this] { form(); });
    connect(retry,&QPushButton::clicked,this,[this] { load(); });
    connect(search,&QLineEdit::textChanged,this,[this] { filter(cards->selectedId()); });
    connect(sort,&QComboBox::activated,this,[this](int index) {
        auto next = preferences;
        next.order = static_cast<RecordManager::Order>(index);
        save(next);
    });
    cards->action = [this](AccountSummary a, AccountCards::Action command, QPoint point) {
        act(std::move(a),command,point);
    };
    cards->visibleChanged = [this] { requestCodes(); };
    debounce.setSingleShot(true);
    connect(&debounce,&QTimer::timeout,this,&Dashboard::refresh);
    auto *find = new QShortcut(QKeySequence::Find,this);
    auto *create = new QShortcut(QKeySequence::New,this);
    connect(find,&QShortcut::activated,this,[this] { search->setFocus(); search->selectAll(); });
    connect(create,&QShortcut::activated,add,&QPushButton::click);
    search->setToolTip("Найти аккаунт · Ctrl+F");
    add->setToolTip("Добавить аккаунт · Ctrl+N");
    lockButton->setToolTip("Заблокировать · Ctrl+L");
    connect(new SessionMonitor(this),&SessionMonitor::locked,this,&Dashboard::lock);
    tray = new QSystemTrayIcon(UiStyle::icon("brand"),this);
    tray->setToolTip("KeyForge Authenticator");
    auto *trayMenu = new QMenu(this);
    trayMenu->setObjectName("trayMenu");
    trayMenu->addAction("Открыть",this,&Dashboard::restoreWindow);
    trayMenu->addAction("Заблокировать",this,&Dashboard::lock);
    trayMenu->addAction("Завершить",this,[this] {
        quitRequested = true;
        onLocked = {};
        lock();
        qApp->quit();
    });
    tray->setContextMenu(trayMenu);
    connect(tray,&QSystemTrayIcon::activated,this,[this](QSystemTrayIcon::ActivationReason reason) {
        if (reason==QSystemTrayIcon::Trigger || reason==QSystemTrayIcon::DoubleClick) restoreWindow();
    });
    if (QSystemTrayIcon::isSystemTrayAvailable()) tray->show();
    activity.start();
    qApp->installEventFilter(this);
    connect(&timer,&QTimer::timeout,this,[this] {
        if (preferences.timeout && activity.elapsed() >= preferences.timeout*1000LL) {
            lock();
            return;
        }
        if (inTray && !QSystemTrayIcon::isSystemTrayAvailable()) restoreWindow();
        cards->tick();
        const auto now = QDateTime::currentSecsSinceEpoch()/30;
        clipboard.expirePeriod(now);
        if (step != now) {
            step = now;
            requestCodes();
        }
    });
    timer.start(150);
    layoutControls();
    load();
}

Dashboard::~Dashboard()
{
    qApp->removeEventFilter(this);
    if (!closed)
        session.lock();
    operation.waitForFinished();
    calculation.waitForFinished();
    clipboard.clear();
}

void Dashboard::resizeEvent(QResizeEvent *event)
{
    QMainWindow::resizeEvent(event);
    layoutControls();
}

void Dashboard::layoutControls()
{
    const bool compact = width() < 990;
    side->setFixedWidth(compact ? 78 : 222);
    brand->setVisible(!compact);
    search->setPlaceholderText(width() < 850 ? "Поиск" : "Поиск по сервису или логину");
    QList<qsizetype> totals{accounts.size(),0,0,0};
    for (const auto &row : std::as_const(accounts)) {
        if (row.favorite) ++totals[1];
        ++totals[row.type == OtpType::TOTP ? 2 : 3];
    }
    categoryButton->setChecked(!activeCategory.isEmpty());
    categoryButton->setIcon(UiStyle::icon("folder",activeCategory.isEmpty() ? QColor() : UiStyle::accent()));
    categoryButton->setToolTip(activeCategory.isEmpty() ? "Категории" : "Категория — "+activeCategory.toHtmlEscaped());
    eye->setIcon(UiStyle::icon(preferences.hidden ? "mask" : "eye"));
    eye->setToolTip(preferences.hidden ? "Показать коды" : "Скрыть коды");
    eye->setAccessibleName(eye->toolTip());
    for (int i = 0; i < navigation.size(); ++i) {
        auto *button = navigation.at(i);
        QString text = "  " + sections.at(i);
        if (i < 4) {
            const auto suffix = "   " + QString::number(totals.at(i));
            if (button->fontMetrics().horizontalAdvance(text + suffix) < 142)
                text += suffix;
            button->setToolTip(sections.at(i) + suffix);
        }
        button->setText(compact ? QString() : text);
        button->setIcon(UiStyle::icon(symbols.at(i),i == section ? UiStyle::accent() : QColor()));
        button->setChecked(i == section);
    }
    grid->setIcon(UiStyle::icon("grid", !preferences.list ? UiStyle::accent() : QColor()));
    list->setIcon(UiStyle::icon("list", preferences.list ? UiStyle::accent() : QColor()));
}

bool Dashboard::eventFilter(QObject *object, QEvent *event)
{
    if (!closed && event->type() == QEvent::KeyPress) {
        auto *key = static_cast<QKeyEvent *>(event);
        auto *target = object;
        while (target && target!=this) target = target->parent();
        if (key->key() == Qt::Key_L && key->modifiers() == Qt::ControlModifier
            && target==this) {
            lock();
            return true;
        }
    }
    if (!closed && event->spontaneous()) {
        switch (event->type()) {
        case QEvent::KeyPress:
        case QEvent::MouseButtonPress:
        case QEvent::MouseMove:
        case QEvent::Wheel:
        case QEvent::TouchBegin:
            activity.restart();
            break;
        default: break;
        }
    }
    return QMainWindow::eventFilter(object,event);
}

void Dashboard::lock()
{
    if (closed) return;
    closed = true;
    tray->hide();
    timer.stop();
    debounce.stop();
    session.lock();
    QToolTip::hideText();
    clipboard.clear();
    cards->clearCodes();
    cards->display({},false);
    status->clear();
    accounts.clear();
    categories.clear();
    activeCategory.clear();
    search->clear();
    for (auto *child : findChildren<QMenu *>()) child->close();
    for (auto *child : findChildren<QDialog *>()) child->reject();
    hide();
    if (onLocked) onLocked();
}

void Dashboard::restoreWindow()
{
    if (closed) return;
    inTray = false;
    if (isMinimized()) setWindowState(windowState() & ~Qt::WindowMinimized);
    show();
    QWidget *target = QApplication::activeModalWidget();
    if (!target) target = this;
    target->raise();
    target->activateWindow();
}

void Dashboard::changeEvent(QEvent *event)
{
    QMainWindow::changeEvent(event);
    if (event->type()!=QEvent::WindowStateChange || !isMinimized() || closed || !preferences.minimize) return;
    QTimer::singleShot(0,this,[this] {
        if (closed || !isMinimized() || !QSystemTrayIcon::isSystemTrayAvailable()) return;
        if (!tray->isVisible()) tray->show();
        if (tray->isVisible()) {
            inTray = true;
            hide();
        }
    });
}

void Dashboard::closeEvent(QCloseEvent *event)
{
    if (!closed)
        session.lock();
    clipboard.clear();
    QMainWindow::closeEvent(event);
}

void Dashboard::notify(const QString &message)
{
    if (auto *fade = status->findChild<QPropertyAnimation *>())
        fade->start();
    status->setText(message);
    toast.start(3200);
}

void Dashboard::run(std::function<bool(QString &)> work, std::function<void()> done)
{
    if (closed || busy) return;
    busy = true;
    ++generation;
    content->setEnabled(false);
    settingsButton->setEnabled(false);
    navigation.at(4)->setEnabled(false);
    auto problem = std::make_shared<QString>();
    connect(&operation,&QFutureWatcherBase::finished,this,[this,problem,done = std::move(done)] {
        busy = false;
        if (closed) return;
        content->setEnabled(true);
        settingsButton->setEnabled(true);
        navigation.at(4)->setEnabled(!failed);
        if (!session.isUnlocked()) {
            lock();
            return;
        }
        if (!operation.result())
            error(*problem);
        else
            done();
        if (pending && !busy)
            requestCodes();
    },Qt::SingleShotConnection);
    operation.setFuture(QtConcurrent::run([work = std::move(work),problem] { return work(*problem); }));
}

void Dashboard::error(const QString &message)
{
    failed = true;
    pending = false;
    ++generation;
    accounts.clear();
    cards->clearCodes();
    clipboard.clear();
    filter();
    emptyText->setText(message);
    status->clear();
}

void Dashboard::load(qint64 preferred, bool committed, const QString &notice)
{
    cards->clearCodes();
    clipboard.clear();
    auto rows = std::make_shared<QList<AccountSummary>>();
    auto values = std::make_shared<Preferences>();
    auto names = std::make_shared<QStringList>();
    run([this,rows,values,committed,names](QString &problem) {
        if (repository.preferences(*values,false,problem) && manager.loadAll(rows.get(),&problem)
            && repository.categories(*names,problem))
            return true;
        if (committed)
            problem.prepend("Изменения сохранены. Не удалось обновить список. ");
        return false;
    },[this,rows,values,preferred,notice,names] {
        failed = false;
        preferences = *values;
        accounts.swap(*rows);
        categories.swap(*names);
        if (!categories.contains(activeCategory)) activeCategory.clear();
        applyPreferences();
        filter(preferred);
        notify(notice);
    });
}

void Dashboard::applyPreferences()
{
    if (UiStyle::light() != preferences.light)
        UiStyle::apply(preferences.light);
    cards->configure(preferences.hidden,preferences.size);
    grid->setChecked(!preferences.list);
    list->setChecked(preferences.list);
    sort->setCurrentIndex(static_cast<int>(preferences.order));
    layoutControls();
}

void Dashboard::save(Preferences values)
{
    run([this,values](QString &problem) mutable { return repository.preferences(values,true,problem); },
        [this,values] {
            preferences = values;
            applyPreferences();
            filter(cards->selectedId());
            notify("Настройки сохранены");
        });
}

void Dashboard::settings()
{
    auto next = preferences;
    if (SettingsDialog::edit(this,next,session,changed))
        save(next);
    if (changed || !session.isUnlocked())
        lock();
}

void Dashboard::filter(qint64 preferred)
{
    if (closed) return;
    layoutControls();
    title->setText(sections.at(section));
    const auto term = search->text().trimmed();
    std::optional<OtpType> type;
    if (section >= 2)
        type = section == 2 ? OtpType::TOTP : OtpType::HOTP;
    auto rows = RecordManager::filter(accounts,term,type,section == 1,preferences.order);
    if (!activeCategory.isEmpty()) {
        rows.removeIf([&](const AccountSummary &a) { return a.category!=activeCategory; });
        title->setText(fontMetrics().elidedText(activeCategory,Qt::ElideRight,width()<900 ? 94 : 240));
    }
    count->setText(term.isEmpty() ? QString::number(rows.size()) :
                   QString("%1 из %2").arg(rows.size()).arg(accounts.size()));
    const bool blank = rows.isEmpty();
    empty->setVisible(blank);
    cards->setVisible(!blank);
    navigation.at(4)->setEnabled(!failed);
    add->setEnabled(!failed);
    categoryButton->setEnabled(!failed);
    search->setEnabled(!failed);
    sort->setEnabled(!failed);
    first->setVisible(!failed && accounts.isEmpty());
    retry->setVisible(failed);
    if (blank) {
        const bool query = !term.isEmpty() || !activeCategory.isEmpty();
        emptyIcon->setPixmap(UiStyle::icon(query ? "search" : symbols.at(section),UiStyle::accent()).pixmap(44,44));
        emptyTitle->setText(failed ? "Хранилище недоступно" : query ? "Ничего не найдено" :
                            section == 1 ? "Нет избранных аккаунтов" :
                            section ? "Нет аккаунтов " + sections.at(section) : "Здесь появятся ваши коды");
        if (!failed)
            emptyText->setText(query ? "Проверьте поисковый запрос или выберите другой раздел." :
                               section == 1 ? "Нажмите на звезду в карточке аккаунта." :
                               "Добавьте аккаунт с новым или существующим секретом.");
    }
    cards->display(std::move(rows),preferences.list,preferred);
}

void Dashboard::requestCodes()
{
    if (closed || failed) return;
    ++generation;
    pending = true;
    debounce.start(65);
}

void Dashboard::refresh()
{
    if (busy || calculating || closed || failed) return;
    pending = false;
    auto visible = cards->visibleRows();
    if (visible.isEmpty()) {
        cards->clearCodes(false);
        return;
    }
    const auto now = QDateTime::currentSecsSinceEpoch();
    step = now/30;
    if (now < 0) {
        error("Проверьте системное время.");
        return;
    }
    calculating = true;
    auto result = std::make_shared<Codes>();
    connect(&calculation,&QFutureWatcherBase::finished,this,[this,result,token = generation,now] {
        calculating = false;
        if (closed || failed) return;
        if (pending || token != generation || now/30 != QDateTime::currentSecsSinceEpoch()/30) {
            requestCodes();
            return;
        }
        if (!calculation.result())
            error(result->error);
        else
            cards->setCodes(result->values,now/30);
    },Qt::SingleShotConnection);
    calculation.setFuture(QtConcurrent::run([this,result,visible = std::move(visible),now] {
        return repository.visibleCodes(visible,static_cast<quint64>(now),result->values,result->error);
    }));
}

void Dashboard::form(AccountSummary row)
{
    if (busy || closed || failed) return;
    auto *dialog = row.id ? new AddAccountDialog(row,this) : new AddAccountDialog(this);
    if (!row.id) dialog->enableGeneration(preferences.defaultType);
    dialog->enableOptions(categories);
    dialog->showFavorite(row.favorite);
    dialog->warnDuplicates(accounts);
    submitForm(dialog,row);
}

void Dashboard::submitForm(AddAccountDialog *dialog, AccountSummary row)
{
    const bool editing = row.id != 0;
    const auto original = row;
    if (dialog->exec() != QDialog::Accepted || closed) {
        dialog->deleteLater();
        return;
    }
    row.service = dialog->serviceName();
    row.username = dialog->username();
    row.type = dialog->otpType();
    row.profile = dialog->profile();
    row.category = dialog->category();
    row.favorite = dialog->favorite();
    const bool qr = dialog->fromQr();
    if (qr) row.counter = dialog->counter();
    auto saved = std::make_shared<AccountSummary>(row);
    const bool automatic = dialog->automatic();
    const bool replace = dialog->replacesSecret();
    cards->clearCodes();
    clipboard.clear();
    auto input = std::make_shared<Sensitive>();
    input->value = dialog->takeSecret();
    auto required = std::make_shared<quint64>(0);
    connect(&operation,&QFutureWatcherBase::finished,dialog,[this,dialog,required] {
        if (closed || !*required) dialog->deleteLater();
    },Qt::SingleShotConnection);
    run([this,saved,original,automatic,replace,qr,input,required](QString &problem) {
        if (qr) return repository.insertQr(*saved,input->value,problem,required.get()) || *required!=0;
        if (!original.id)
            return automatic ? manager.addGenerated(*saved,&problem) : manager.add(*saved,input->value,&problem);
        std::optional<QString> key;
        if (replace) key = std::move(input->value);
        const auto clear = qScopeGuard([&] { if (key) clearSensitive(*key); });
        return manager.save(original,*saved,key,&problem);
    },[this,saved,editing,dialog,input,required,original] {
        if (*required) {
            dialog->correctCounter(*required,std::move(input->value));
            submitForm(dialog,original);
            return;
        }
        clearSensitive(input->value);
        if (!editing) {
            section = 0;
            activeCategory.clear();
            const QSignalBlocker blocker(search);
            search->clear();
        }
        load(saved->id,true,editing ? "Изменения сохранены" : "Аккаунт добавлен");
    });
}

void Dashboard::act(AccountSummary row, AccountCards::Action command, QPoint point)
{
    if (busy || closed || failed) return;
    if (!row.id) {
        notify("Выберите аккаунт");
        return;
    }
    const bool manual = activeCategory.isEmpty() && section == 0 && search->text().trimmed().isEmpty()
        && preferences.order == RecordManager::Order::Manual;
    if (command == AccountCards::Menu) {
        QMenu menu(this);
        menu.setObjectName("actions");
        auto *copy = menu.addAction(UiStyle::icon("copy"),"Копировать код");
        copy->setEnabled(!cards->digits(row).isEmpty());
        QAction *next = nullptr;
        if (row.type == OtpType::HOTP)
            next = menu.addAction(UiStyle::icon("next"),"Следующий код HOTP");
        auto *verify = menu.addAction(UiStyle::icon("check"),"Проверить код");
        verify->setEnabled(row.type==OtpType::TOTP || !cards->digits(row).isEmpty());
        verify->setToolTip("Для HOTP сначала получите код");
        auto *qr = menu.addAction(UiStyle::icon("qr"),"Показать QR-код");
        auto *edit = menu.addAction(UiStyle::icon("edit"),"Изменить");
        auto *favorite = menu.addAction(UiStyle::icon("star"),row.favorite ? "Убрать из избранного" : "В избранное");
        auto *up = menu.addAction("Выше   Alt+↑");
        auto *down = menu.addAction("Ниже   Alt+↓");
        up->setEnabled(manual && !accounts.isEmpty() && accounts.first().id != row.id);
        down->setEnabled(manual && !accounts.isEmpty() && accounts.last().id != row.id);
        if (!manual) {
            up->setVisible(false);
            down->setVisible(false);
        }
        auto *remove = menu.addAction(UiStyle::icon("remove"),"Удалить");
        auto *choice = menu.exec(point);
        if (!choice || closed || failed) return;
        command = choice == verify ? AccountCards::Verify : choice == qr ? AccountCards::Qr : choice == up ? AccountCards::Up : choice == down ? AccountCards::Down :
                  choice == copy ? AccountCards::Copy : choice == next ? AccountCards::Next :
                  choice == edit ? AccountCards::Edit : choice == favorite ? AccountCards::Favorite :
                  choice == remove ? AccountCards::Delete : AccountCards::Select;
    }
    if (command == AccountCards::Up || command == AccountCards::Down) {
        if (!manual) {
            notify("Выберите все аккаунты без поиска и ручной порядок.");
            return;
        }
        const int offset = command == AccountCards::Up ? -1 : 1;
        if (accounts.isEmpty() || (offset < 0 ? accounts.first() : accounts.last()).id == row.id)
            return;
        run([this,row,offset,snapshot = accounts](QString &problem) {
            return repository.reposition(snapshot,row.id,offset,problem);
        },[this,row] { load(row.id,true,"Порядок сохранён"); });
    } else if (command==AccountCards::Verify) {
        QDialog dialog(this);
        UiStyle::heading(dialog,"Локальная проверка");
        auto *hint = UiStyle::label(row.service+" · "+row.username+"\n"
            +(row.type==OtpType::HOTP ? "Последний выданный HOTP. Счётчик не изменится." : "Текущий TOTP.")
            +" Сверка выполняется на этом устройстве без обращения к сервису.","muted",&dialog);
        hint->setWordWrap(true);
        dialog.layout()->addWidget(hint);
        auto *field = new QLineEdit(&dialog);
        field->setPlaceholderText(QString("Введите код из %1 цифр").arg(row.profile.digits));
        field->setEchoMode(QLineEdit::Password);
        dialog.layout()->addWidget(field);
        auto *message = UiStyle::label({},"error",&dialog);
        dialog.layout()->addWidget(message);
        auto *controls = new QHBoxLayout;
        auto *cancel = UiStyle::button("Отмена","flat",&dialog);
        auto *submit = UiStyle::button("Проверить","primary",&dialog);
        controls->addStretch();
        controls->addWidget(cancel);
        controls->addWidget(submit);
        static_cast<QVBoxLayout *>(dialog.layout())->addLayout(controls);
        submit->setDefault(true);
        connect(cancel,&QPushButton::clicked,&dialog,&QDialog::reject);
        connect(submit,&QPushButton::clicked,&dialog,[&] {
            auto digits = field->text();
            const auto wipe = qScopeGuard([&] { clearSensitive(digits); });
            if (digits.size()!=row.profile.digits || !std::all_of(digits.cbegin(),digits.cend(),
                [](QChar c) { return c>='0' && c<='9'; })) {
                message->setText("Проверьте длину кода и введите только цифры.");
                return;
            }
            dialog.accept();
        });
        const bool accepted = dialog.exec()==QDialog::Accepted;
        auto input = std::make_shared<Sensitive>();
        input->value = field->text();
        field->setText({});
        if (!accepted || closed) return;
        const auto time = QDateTime::currentSecsSinceEpoch();
        auto match = std::make_shared<bool>(false);
        run([this,row,input,match,time](QString &problem) {
            const auto wipe = qScopeGuard([&] { clearSensitive(input->value); });
            return repository.verifyCode(row,static_cast<quint64>(time),input->value,*match,problem);
        },[this,row,match,time] {
            const bool expired = row.type==OtpType::TOTP
                && time/row.profile.period!=QDateTime::currentSecsSinceEpoch()/row.profile.period;
            QMessageBox::information(this,"Локальная проверка",expired ? "Код обновился. Повторите проверку."
                : *match ? "Код совпадает. Проверка выполнена только на этом устройстве." : "Введённый код не совпадает.");
        });
    } else if (command == AccountCards::Qr) {
        QMessageBox warning(QMessageBox::Warning,"Показ QR-кода",
            "QR раскрывает секрет аккаунта. Любой, кто его увидит, сможет создавать коды. Показать на 30 секунд?",
            QMessageBox::Yes|QMessageBox::Cancel,this);
        warning.setDefaultButton(QMessageBox::Cancel);
        warning.button(QMessageBox::Yes)->setText("Показать");
        warning.button(QMessageBox::Cancel)->setText("Отмена");
        if (warning.exec()!=QMessageBox::Yes || closed) return;
        auto image = std::make_shared<ProtectedImage>();
        auto issue = std::make_shared<QString>();
        run([this,row,image,issue](QString &problem) {
            return repository.reveal(row,[&](QByteArrayView secret) {
                image->value = QrManager::generate(row,secret,*issue);
            },problem);
        },[this,image,row,issue] {
            if (image->value.isNull()) {
                QMessageBox::warning(this,"Показ QR-кода",*issue);
                return;
            }
            QDialog dialog(this);
            dialog.setWindowTitle("QR-код аккаунта");
            auto *layout = new QVBoxLayout(&dialog);
            auto *titleLabel = UiStyle::label(row.service+" · "+row.username,"muted",&dialog);
            titleLabel->setWordWrap(true);
            layout->addWidget(titleLabel);
            layout->addWidget(new QrView(image->value,&dialog),0,Qt::AlignCenter);
            auto *hideButton = UiStyle::button("Скрыть QR-код","primary",&dialog);
            layout->addWidget(hideButton);
            connect(hideButton,&QPushButton::clicked,&dialog,&QDialog::reject);
            QTimer::singleShot(30000,&dialog,&QDialog::reject);
            dialog.exec();
            image->value.fill(0);
        });
    } else if (command == AccountCards::Edit) {
        form(row);
    } else if (command == AccountCards::Favorite) {
        run([this,row](QString &problem) {
            auto modified = row;
            modified.favorite = !row.favorite;
            return manager.save(row,modified,std::nullopt,&problem);
        },[this,row] { load(row.id,true,row.favorite ? "Убрано из избранного" : "Добавлено в избранное"); });
    } else if (command == AccountCards::Delete) {
        QMessageBox confirm(QMessageBox::Question,"Удаление аккаунта",
            "Удалить аккаунт?",QMessageBox::Yes | QMessageBox::Cancel,this);
        confirm.setInformativeText(QString("Сервис — %1\nЛогин — %2\n\nОтменить удаление будет нельзя.")
            .arg(row.service,row.username.isEmpty() ? "без имени" : row.username));
        confirm.setIconPixmap(UiStyle::icon("remove", QColor("#EF4444")).pixmap(32,32));
        confirm.setTextFormat(Qt::PlainText);
        confirm.button(QMessageBox::Yes)->setObjectName("danger");
        confirm.button(QMessageBox::Yes)->setText("Удалить");
        confirm.button(QMessageBox::Yes)->style()->unpolish(confirm.button(QMessageBox::Yes));
        confirm.button(QMessageBox::Yes)->style()->polish(confirm.button(QMessageBox::Yes));
        confirm.button(QMessageBox::Cancel)->setText("Отмена");
        confirm.setDefaultButton(QMessageBox::Cancel);
        confirm.button(QMessageBox::Cancel)->setFocus();
        if (confirm.exec() != QMessageBox::Yes || closed) return;
        cards->clearCodes();
        clipboard.clear();
        run([this,row](QString &problem) { return manager.remove(row,&problem); },
            [this] { load(0,true,"Аккаунт удалён"); });
    } else if (command == AccountCards::Next && row.type == OtpType::HOTP) {
        auto issued = std::make_shared<AccountSummary>(row);
        auto code = std::make_shared<Sensitive>();
        clipboard.clear();
        cards->clearCodes();
        run([this,issued,code](QString &problem) {
            if (!manager.generate(*issued,0,code->value,&problem))
                return false;
            if (manager.current(*issued,&problem))
                return true;
            problem.prepend("Счётчик сохранён. Повторите чтение. ");
            return false;
        },[this,issued,code] {
            for (auto &account : accounts)
                if (account.id == issued->id) {
                    account = *issued;
                    filter(issued->id);
                    cards->setHotp(issued->id,code->value);
                    notify("Код сформирован, счётчик сохранён");
                    return;
                }
            error("Счётчик сохранён. Обновите список.");
        });
    } else if (command == AccountCards::Copy) {
        auto code = std::make_shared<Sensitive>();
        code->value = cards->digits(row);
        if (code->value.isEmpty()) {
            notify(row.type == OtpType::HOTP ? "Сначала получите следующий код" : "Дождитесь обновления кода");
            return;
        }
        const auto at = QDateTime::currentSecsSinceEpoch()/row.profile.period;
        run([this,row](QString &problem) { return manager.current(row,&problem); },
            [this,code,row,at] {
                if ((row.type == OtpType::TOTP && at != QDateTime::currentSecsSinceEpoch()/row.profile.period)
                    || code->value != cards->digits(row)) {
                    notify("Код обновился. Скопируйте его ещё раз.");
                    return;
                }
                clipboard.copy(code->value,preferences.clipboardSeconds,row.type == OtpType::TOTP ? at : -1,row.profile.period);
                notify("Код скопирован");
            });
    }
}

void Dashboard::categoryMenu()
{
    categoryButton->setChecked(!activeCategory.isEmpty());
    QMenu menu(this);
    auto *all = menu.addAction("Все категории");
    all->setCheckable(true);
    all->setChecked(activeCategory.isEmpty());
    auto *create = menu.addAction("Создать категорию");
    auto *rename = menu.addAction("Переименовать выбранную");
    auto *remove = menu.addAction("Удалить выбранную");
    rename->setEnabled(!activeCategory.isEmpty());
    remove->setEnabled(!activeCategory.isEmpty());
    QHash<QAction *,QString> choices;
    if (!categories.isEmpty()) menu.addSeparator();
    for (const auto &name : std::as_const(categories)) {
        auto *action = menu.addAction(QString(name).replace("&","&&"));
        action->setCheckable(true);
        action->setChecked(activeCategory==name);
        choices.insert(action,name);
    }
    const auto previous = activeCategory;
    auto *choice = menu.exec(categoryButton->mapToGlobal(categoryButton->rect().bottomLeft()));
    if (!choice || closed || failed) return;
    if (choice==create || choice==rename) return editCategory(choice==create ? QString() : previous);
    if (choice==remove) {
        QMessageBox confirm(QMessageBox::Question,"Удаление категории","Удалить категорию «"+previous+
            "»? Аккаунты останутся без категории.",QMessageBox::Yes|QMessageBox::Cancel,this);
        confirm.setTextFormat(Qt::PlainText);
        confirm.setDefaultButton(QMessageBox::Cancel);
        confirm.button(QMessageBox::Yes)->setText("Удалить");
        if (confirm.exec()!=QMessageBox::Yes || closed) return;
        run([this,previous,rows=accounts](QString &problem) {
            return repository.changeCategory(previous,{},rows,problem);
        },[this] { load(0,true,"Категория удалена"); });
        return;
    }
    activeCategory = choices.value(choice);
    filter(cards->selectedId());
}

void Dashboard::editCategory(const QString &name)
{
    QDialog dialog(this);
    UiStyle::heading(dialog,name.isEmpty() ? "Новая категория" : "Переименование категории");
    auto *field = new QLineEdit(name,&dialog);
    field->setPlaceholderText("Название категории");
    field->selectAll();
    dialog.layout()->addWidget(field);
    auto *issue = UiStyle::label({},"error",&dialog);
    issue->setWordWrap(true);
    dialog.layout()->addWidget(issue);
    auto *actions = new QHBoxLayout;
    auto *cancel = UiStyle::button("Отмена","flat",&dialog);
    auto *saveButton = UiStyle::button("Сохранить","primary",&dialog);
    saveButton->setDefault(true);
    actions->addStretch();
    actions->addWidget(cancel);
    actions->addWidget(saveButton);
    static_cast<QVBoxLayout *>(dialog.layout())->addLayout(actions);
    connect(cancel,&QPushButton::clicked,&dialog,&QDialog::reject);
    connect(saveButton,&QPushButton::clicked,&dialog,[&] {
        auto others = categories;
        others.removeOne(name);
        const auto next = field->text().trimmed();
        if (!RecordManager::validCategory(next)) return issue->setText("Введите название до 63 байт UTF-8.");
        if (others.contains(next,Qt::CaseInsensitive)) return issue->setText("Такая категория уже есть.");
        dialog.accept();
    });
    if (dialog.exec()!=QDialog::Accepted || closed) return;
    const auto next = field->text().trimmed();
    if (name==next) return;
    run([this,name,next,rows=accounts](QString &problem) {
        return repository.changeCategory(name,next,rows,problem);
    },[this,next,name] {
        if (!name.isEmpty()) activeCategory = next;
        load(0,true,"Категория сохранена");
    });
}
