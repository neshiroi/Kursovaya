#include "ui/settings_dialog.h"
#include "ui/theme.h"
#include "core/sensitive_data.h"
#include <QComboBox>
#include <QCheckBox>
#include <QApplication>
#include <QTimer>
#include <QSystemTrayIcon>
#include <QFormLayout>
#include <QFutureWatcher>
#include <QLineEdit>
#include <QVBoxLayout>

namespace {
bool changePassword(QWidget *parent, VaultSession &session)
{
    QDialog dialog(parent);
    UiStyle::heading(dialog, "Смена мастер-пароля");
    auto *help = UiStyle::label("Введите прежний пароль и новый пароль длиной от 8 символов. "
                                "После смены потребуется войти заново.", "muted", &dialog);
    help->setWordWrap(true);
    dialog.layout()->addWidget(help);
    QList<QLineEdit *> fields;
    for (const auto *hint : {"Текущий пароль", "Новый пароль", "Повторите новый пароль"}) {
        auto *field = new QLineEdit(&dialog);
        field->setPlaceholderText(hint);
        field->setEchoMode(QLineEdit::Password);
        fields.append(field);
        dialog.layout()->addWidget(field);
    }
    auto *reveal = new QCheckBox("Показать пароли на 5 секунд",&dialog);
    dialog.layout()->addWidget(reveal);
    QTimer mask;
    mask.setSingleShot(true);
    QObject::connect(reveal,&QCheckBox::toggled,&dialog,[&](bool visible) {
        for (auto *field : fields)
            field->setEchoMode(visible ? QLineEdit::Normal : QLineEdit::Password);
        if (visible) mask.start(5000);
        else mask.stop();
    });
    QObject::connect(&mask,&QTimer::timeout,&dialog,[&] { reveal->setChecked(false); });
    QObject::connect(qApp,&QGuiApplication::applicationStateChanged,&dialog,[reveal](Qt::ApplicationState state) {
        if (state != Qt::ApplicationActive) reveal->setChecked(false);
    });
    auto *error = UiStyle::label({}, "error", &dialog);
    error->hide();
    error->setWordWrap(true);
    dialog.layout()->addWidget(error);
    auto *save = UiStyle::button("Сменить пароль", "primary", &dialog);
    auto *cancel = UiStyle::button("Отмена", "flat", &dialog);
    auto *actions = new QHBoxLayout;
    actions->addStretch();
    actions->addWidget(cancel);
    actions->addWidget(save);
    static_cast<QVBoxLayout *>(dialog.layout())->addLayout(actions);
    static_cast<QVBoxLayout *>(dialog.layout())->setSpacing(10);
    const auto clear = [&] {
        for (auto *field : fields) {
            auto value = field->text();
            field->setText({});
            clearSensitive(value);
        }
    };
    QFutureWatcher<VaultSession::Outcome> watcher;
    QObject::connect(cancel, &QPushButton::clicked, &dialog, &QDialog::reject);
    QObject::connect(save, &QPushButton::clicked, &dialog, [&] {
        reveal->setChecked(false);
        QString problem;
        if (fields[0]->text().isEmpty())
            problem = "Введите текущий пароль.";
        else if (AuthManager::validateNewPassword(fields[1]->text(), &problem)
                 && fields[1]->text() != fields[2]->text())
            problem = "Пароли не совпадают.";
        if (!problem.isEmpty()) {
            error->show();
            error->setText(problem);
            return;
        }
        dialog.setEnabled(false);
        watcher.setFuture(session.changePassword(fields[0]->text(),fields[1]->text(),fields[2]->text()));
        clear();
    });
    QObject::connect(&watcher, &QFutureWatcherBase::finished, &dialog, [&] {
        dialog.setEnabled(true);
        const auto result = watcher.result();
        if (!session.isCurrent(result) || !session.isUnlocked()) {
            dialog.reject();
            return;
        }
        if (result.status == AuthManager::Status::Success)
            dialog.accept();
        else {
            error->show();
            error->setText(AuthManager::message(result.status));
        }
    });
    save->setDefault(true);
    const bool changed = dialog.exec() == QDialog::Accepted;
    clear();
    if (watcher.isRunning())
        session.lock();
    return changed;
}
}

QStringList SettingsDialog::sortNames()
{
    return {"Вручную", "По сервису", "По типу", "По дате создания"};
}

bool SettingsDialog::edit(QWidget *parent, Preferences &values, VaultSession &session, bool &passwordChanged)
{
    QDialog dialog(parent);
    dialog.setWindowTitle("Настройки");
    auto *layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(22,16,22,16);
    layout->setSpacing(8);
    layout->addWidget(UiStyle::label("Настройки","heading",&dialog));
    dialog.setMinimumWidth(470);
    auto *root = static_cast<QVBoxLayout *>(dialog.layout());
    auto *form = new QFormLayout;
    form->setVerticalSpacing(6);
    form->setHorizontalSpacing(22);
    root->addLayout(form);
    const auto combo = [&](const QString &label, const QStringList &items, int current) {
        auto *box = new QComboBox(&dialog);
        box->addItems(items);
        box->setCurrentIndex(current);
        form->addRow(label, box);
        return box;
    };
    auto *theme = combo("Тема", {"Тёмная","Светлая"}, values.light);
    auto *view = combo("Отображение", {"Сетка","Список"}, values.list);
    auto *order = combo("Сортировка", sortNames(), static_cast<int>(values.order));
    auto *timeout = new QComboBox(&dialog);
    for (int minutes : {1, 3, 5, 10, 15, 30, 60, 0})
        timeout->addItem(minutes ? QString("Через %1 мин").arg(minutes) : "Отключена", minutes * 60);
    if (timeout->findData(values.timeout) < 0)
        timeout->addItem(QString("Через %1 с").arg(values.timeout),values.timeout);
    timeout->setCurrentIndex(timeout->findData(values.timeout));
    form->addRow("Автоблокировка", timeout);
    auto *size = combo("Размер карточек", {"Компактный","Обычный","Крупный"},values.size);
    auto *type = combo("Тип по умолчанию", {"TOTP","HOTP"},values.defaultType == OtpType::HOTP);
    auto *interval = new QComboBox(&dialog);
    for (int seconds : {5,10,15,30,60,120,0})
        interval->addItem(seconds ? QString("Через %1 с").arg(seconds) : "Без таймера",seconds);
    if (interval->findData(values.clipboardSeconds)<0)
        interval->addItem(QString("Через %1 с").arg(values.clipboardSeconds),values.clipboardSeconds);
    interval->setCurrentIndex(interval->findData(values.clipboardSeconds));
    interval->setToolTip("Код также удаляется при блокировке, выходе или окончании периода TOTP. История буфера может сохраняться.");
    form->addRow("Очистка буфера",interval);
    auto *hide = new QCheckBox("Скрывать коды",&dialog);
    hide->setChecked(values.hidden);
    auto *tray = new QCheckBox("Сворачивать в трей",&dialog);
    tray->setChecked(values.minimize);
    tray->setEnabled(QSystemTrayIcon::isSystemTrayAvailable());
    tray->setToolTip(tray->isEnabled() ? "В трее доступны открытие, блокировка и выход."
                                      : "В этой среде системный трей недоступен.");
    auto *flags = new QHBoxLayout;
    flags->addWidget(hide);
    flags->addWidget(tray);
    root->addLayout(flags);
    auto *change = UiStyle::button("Сменить мастер-пароль", "secondary", &dialog, "lock");
    root->addWidget(change);
    QObject::connect(change, &QPushButton::clicked, &dialog, [&] {
        passwordChanged = changePassword(&dialog,session);
        if (passwordChanged || !session.isUnlocked())
            dialog.reject();
    });
    auto *buttons = new QHBoxLayout;
    auto *cancel = UiStyle::button("Отмена", "flat", &dialog);
    auto *save = UiStyle::button("Сохранить", "primary", &dialog);
    buttons->addStretch();
    buttons->addWidget(cancel);
    buttons->addWidget(save);
    root->addLayout(buttons);
    QObject::connect(save, &QPushButton::clicked, &dialog, &QDialog::accept);
    QObject::connect(cancel, &QPushButton::clicked, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return false;
    values = {theme->currentIndex() == 1, view->currentIndex() == 1, timeout->currentData().toInt(),
              static_cast<RecordManager::Order>(order->currentIndex()),interval->currentData().toInt(),
              hide->isChecked(),size->currentIndex(),type->currentIndex() ? OtpType::HOTP : OtpType::TOTP,tray->isChecked()};
    return true;
}

void SettingsDialog::about(QWidget *parent)
{
    QDialog dialog(parent);
    UiStyle::heading(dialog, "KeyForge Authenticator");
    auto *text = UiStyle::label("Версия " KEYFORGE_VERSION "\n\nЛокальный аутентификатор для Linux. "
                               "Коды TOTP обновляются каждые 30 или 60 секунд. Для HOTP запросите следующий код вручную.",
                               "muted", &dialog);
    text->setWordWrap(true);
    dialog.layout()->addWidget(text);
    auto *close = UiStyle::button("Закрыть", "primary", &dialog);
    dialog.layout()->addWidget(close);
    QObject::connect(close, &QPushButton::clicked, &dialog, &QDialog::accept);
    dialog.exec();
}
