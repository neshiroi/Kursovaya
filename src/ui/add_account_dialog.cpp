#include "ui/add_account_dialog.h"
#include "core/sensitive_data.h"
#include "storage/record_manager.h"

#include "ui/theme.h"
#include "core/qr_manager.h"
#include "database/database_connection.h"
#include <QApplication>
#include <QClipboard>
#include <QFileDialog>
#include <QMimeData>
#include <QDropEvent>
#include <QKeyEvent>
#include <QScopeGuard>
#include <QButtonGroup>
#include <QLineEdit>
#include <QEvent>
#include <QToolButton>
#include <QStyle>
#include <QTimer>
#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QDialogButtonBox>
#include <QMessageBox>
#include <QVBoxLayout>
#include <utility>

AddAccountDialog::AddAccountDialog(QWidget *parent)
    : QDialog(parent) {

    setWindowTitle("Добавить аккаунт");
    setFixedWidth(510);

    nameEdit = new QLineEdit(this);
    nameEdit->setPlaceholderText("Например, GitHub");

    usernameEdit = new QLineEdit(this);
    usernameEdit->setPlaceholderText("Имя пользователя или email");

    secretEdit = new QLineEdit(this);
    secretEdit->setToolTip("Введите секрет Base32, предоставленный сервисом для настройки аутентификатора.");
    secretEdit->setEchoMode(QLineEdit::Password);
    secretEdit->setPlaceholderText("Введите Base32-секрет");

    auto *reveal = new QToolButton(this);
    reveal->setText("Показать");
    reveal->setToolTip("Удерживайте, чтобы увидеть введённый секрет до 5 секунд");
    revealTimer = new QTimer(this);
    revealTimer->setSingleShot(true);
    revealTimer->setTimerType(Qt::PreciseTimer);
    connect(revealTimer, &QTimer::timeout, this, &AddAccountDialog::maskSecret);
    connect(reveal, &QToolButton::pressed, this, [this] {
        if (secretEdit->isEnabled() && !secretEdit->text().isEmpty()) {
            secretEdit->deselect();
            secretEdit->setReadOnly(true);
            secretEdit->setEchoMode(QLineEdit::Normal);
            revealTimer->start(5000);
        }
    });
    connect(reveal, &QToolButton::released, this, &AddAccountDialog::maskSecret);

    auto *secretRow = new QHBoxLayout;
    secretRow->addWidget(secretEdit);
    secretRow->addWidget(reveal);

    replaceSecret = new QCheckBox("Заменить секрет", this);
    replaceSecret->hide();
    connect(secretEdit, &QLineEdit::textChanged, reveal, [reveal](const QString &input) {
        reveal->setEnabled(!input.isEmpty());
    });
    reveal->setEnabled(false);
    connect(replaceSecret, &QCheckBox::toggled, this, [this](bool enabled) {
        secretEdit->setEnabled(enabled);
        secretEdit->setPlaceholderText(enabled ? "Введите новый Base32-секрет"
                                               : "Без изменений");
        if (!enabled)
            clearSecret();
    });

    typeCombo = new QComboBox(this);
    typeCombo->addItems({"TOTP", "HOTP"});
    typeCombo->setToolTip("TOTP меняется через 30 или 60 секунд. Новый HOTP выдаётся вручную и увеличивает счётчик.");

    auto *form = new QFormLayout;
    form->setVerticalSpacing(12);
    form->setHorizontalSpacing(16);
    form->addRow("Сервис:", nameEdit);
    form->addRow("Пользователь:", usernameEdit);
    form->addRow(replaceSecret);
    form->addRow("Секрет:", secretRow);
    auto *typeRow = new QHBoxLayout;
    typeRow->addWidget(typeCombo,1);
    options = UiStyle::button("Параметры","secondary",this);
    options->setAccessibleName("Параметры кода");
    options->hide();
    typeRow->addWidget(options);
    form->addRow("Тип кода:",typeRow);
    connect(options,&QPushButton::clicked,this,&AddAccountDialog::editOptions);
    connect(typeCombo,&QComboBox::currentIndexChanged,this,[this] {
        if (otpType()==OtpType::HOTP) parameters.period = 30;
        updateOptions();
    });

    auto *buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
        this
    );

    buttons->button(QDialogButtonBox::Ok)->setText("Добавить");
    buttons->button(QDialogButtonBox::Ok)->setObjectName("primary");
    auto *primary = buttons->button(QDialogButtonBox::Ok);
    primary->style()->unpolish(primary);
    primary->style()->polish(primary);
    buttons->button(QDialogButtonBox::Cancel)->setText("Отмена");
    connect(buttons, &QDialogButtonBox::accepted,
            this, [this]() {
        QString error;
        if (qrMode && secretEdit->text().isEmpty()) {
            qrStatus->setText("Сначала прочитайте QR или вставьте ссылку.");
            return;
        }
        if (qrMode && otpType()==OtpType::HOTP) {
            const auto value = DatabaseConnection::parseCounter(counterEdit->text());
            if (!value || *value<nextCounter) {
                qrStatus->setText("Уточните у сервиса следующий счётчик. Минимум — "+QString::number(nextCounter)+".");
                return;
            }
            nextCounter = *value;
        }
        if (!RecordManager::validateFields(serviceName(), username(), otpType(), &error)
            || (secretEdit->isEnabled() && !(options->isHidden() ? RecordManager::validateNewSecret(secretEdit->text(),&error)
                                                          : RecordManager::validateOtpSecret(secretEdit->text(),&error)))) {
            QMessageBox::warning(this, "Проверка данных", error);
            return;
        }

        for (const auto &other : std::as_const(existing)) {
            if (other.id != editing && other.service.compare(serviceName(), Qt::CaseInsensitive) == 0
                && other.username.compare(username(), Qt::CaseInsensitive) == 0) {
                QMessageBox warning(QMessageBox::Question, "Похожий аккаунт",
                    "Аккаунт с таким сервисом и логином уже есть. Всё равно сохранить?",
                    QMessageBox::Yes | QMessageBox::Cancel, this);
                warning.setIconPixmap(UiStyle::icon("info", QColor("#F59E0B")).pixmap(32,32));
                warning.button(QMessageBox::Yes)->setText("Сохранить");
                warning.button(QMessageBox::Cancel)->setText("Вернуться");
                warning.setDefaultButton(QMessageBox::Cancel);
                if (warning.exec() != QMessageBox::Yes)
                    return;
                break;
            }
        }
        accept();
    });

    connect(buttons, &QDialogButtonBox::rejected,
            this, &QDialog::reject);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(26,24,26,24);
    layout->setSpacing(12);
    layout->addWidget(UiStyle::label(windowTitle(), "heading", this));
    layout->addLayout(form);
    layout->addWidget(buttons);
}

AddAccountDialog::AddAccountDialog(const AccountSummary &record,
                                   QWidget *parent)
    : AddAccountDialog(parent) {

    setWindowTitle("Редактировать аккаунт");

    editing = record.id;
    parameters = record.profile;
    groupName = record.category;
    findChild<QLabel *>("heading")->setText(windowTitle());
    findChild<QDialogButtonBox *>()->button(QDialogButtonBox::Ok)->setText("Сохранить");
    nameEdit->setText(record.service);
    usernameEdit->setText(record.username);
    replaceSecret->show();
    auto *form = static_cast<QFormLayout *>(static_cast<QVBoxLayout *>(layout())->itemAt(1)->layout());
    form->setRowVisible(3,false);
    connect(replaceSecret,&QCheckBox::toggled,this,[this,form](bool show) {
        form->setRowVisible(3,show);
        adjustSize();
    });
    secretEdit->setEnabled(false);
    secretEdit->setPlaceholderText("Без изменений");

    typeCombo->setCurrentIndex(
        record.type == OtpType::HOTP ? 1 : 0
    );
}

AddAccountDialog::~AddAccountDialog()
{
    clearSecret();
}

void AddAccountDialog::changeEvent(QEvent *event)
{
    if (event->type() == QEvent::ActivationChange && !isActiveWindow())
        maskSecret();
    QDialog::changeEvent(event);
}

void AddAccountDialog::maskSecret()
{
    revealTimer->stop();
    secretEdit->setEchoMode(QLineEdit::Password);
    secretEdit->setReadOnly(false);
}

void AddAccountDialog::clearSecret()
{
    maskSecret();
    clearSensitive(acceptedSecret);
    QString input = secretEdit->text();
    secretEdit->setText({});
    clearSensitive(input);
}

void AddAccountDialog::done(int result)
{
    if (result == QDialog::Accepted && secretEdit->isEnabled()) {
        maskSecret();
        clearSensitive(acceptedSecret);
        acceptedSecret = secretEdit->text();
        secretEdit->setText({});
    } else {
        clearSecret();
    }
    QDialog::done(result);
}

QString AddAccountDialog::serviceName() const {
    return nameEdit->text().trimmed();
}

QString AddAccountDialog::username() const {
    return usernameEdit->text().trimmed();
}

bool AddAccountDialog::replacesSecret() const {
    return replaceSecret->isChecked();
}

QString AddAccountDialog::takeSecret() {
    return std::exchange(acceptedSecret, {});
}

OtpType AddAccountDialog::otpType() const {
    return static_cast<OtpType>(typeCombo->currentIndex());
}

void AddAccountDialog::showFavorite(bool checked)
{
    star = new QCheckBox("Избранное", this);
    star->setChecked(checked);
    auto *root = static_cast<QVBoxLayout *>(layout());
    root->insertWidget(root->count() - 1, star);
}

bool AddAccountDialog::favorite() const
{
    return star && star->isChecked();
}

void AddAccountDialog::enableGeneration(OtpType preferred)
{
    typeCombo->setCurrentIndex(preferred == OtpType::HOTP ? 1 : 0);
    auto *root = static_cast<QVBoxLayout *>(layout());
    auto *form = static_cast<QFormLayout *>(root->itemAt(1)->layout());
    auto *tabs = new QHBoxLayout;
    auto *group = new QButtonGroup(this);
    auto *automaticButton = UiStyle::button("Автогенерация", "tab", this);
    auto *manual = UiStyle::button("Ручной ввод", "tab", this);
    auto *qr = UiStyle::button("QR-код","tab",this,"qr");
    for (auto *item : {automaticButton, manual, qr}) {
        item->setCheckable(true);
        group->addButton(item);
        tabs->addWidget(item);
    }
    root->insertLayout(1, tabs);
    auto *help = UiStyle::label("Для самостоятельного подключения или тестирования. Созданный ключ "
                               "сам по себе не связывает аккаунт со сторонним сервисом.", "muted", this);
    help->setWordWrap(true);
    root->insertWidget(2, help);
    auto *panel = new QWidget(this);
    auto *input = new QVBoxLayout(panel);
    input->setContentsMargins(0,0,0,0);
    auto *actions = new QHBoxLayout;
    auto *file = UiStyle::button("Открыть файл","secondary",panel);
    auto *paste = UiStyle::button("Вставить   Ctrl+V","secondary",panel);
    actions->addWidget(file);
    actions->addWidget(paste);
    input->addLayout(actions);
    qrStatus = UiStyle::label({},"muted",panel);
    qrStatus->setWordWrap(true);
    input->addWidget(qrStatus);
    root->insertWidget(3,panel);
    connect(file,&QPushButton::clicked,this,[this] {
        QFileDialog chooser(this,"Открыть QR",{},"Изображения (*.png *.jpg *.jpeg *.PNG *.JPG *.JPEG)");
        chooser.setOption(QFileDialog::DontUseNativeDialog);
        chooser.setFileMode(QFileDialog::ExistingFile);
        if (chooser.exec()==QDialog::Accepted && isVisible()) importQr(nullptr,chooser.selectedFiles().first());
    });
    connect(paste,&QPushButton::clicked,this,[this] { importQr(QApplication::clipboard()->mimeData()); });
    connect(group,&QButtonGroup::buttonToggled,this,[=](QAbstractButton *button,bool checked) {
        if (!checked) return;
        if (qrMode) {
            nameEdit->clear();
            usernameEdit->clear();
            parameters = {};
            typeCombo->setCurrentIndex(preferred==OtpType::HOTP ? 1 : 0);
        }
        generated = button==automaticButton;
        qrMode = button==qr;
        clearSecret();
        if (counterEdit) counterEdit->hide();
        setAcceptDrops(qrMode);
        for (auto *field : {nameEdit,usernameEdit}) field->setAcceptDrops(!qrMode);
        secretEdit->setEnabled(!generated);
        typeCombo->setEnabled(!qrMode);
        updateOptions();
        form->setRowVisible(3,button==manual);
        help->setVisible(generated);
        panel->setVisible(qrMode);
        qrStatus->setText("Перетащите PNG или JPEG сюда либо вставьте изображение или ссылку otpauth:// из буфера.");
        if (qrMode) qApp->installEventFilter(this);
        else qApp->removeEventFilter(this);
        adjustSize();
    });
    automaticButton->setChecked(true);
}

bool AddAccountDialog::eventFilter(QObject *target,QEvent *event)
{
    if (qrMode && isVisible() && QApplication::activeModalWidget()==this && event->type()==QEvent::KeyPress
        && static_cast<QKeyEvent *>(event)->matches(QKeySequence::Paste)) {
        importQr(QApplication::clipboard()->mimeData());
        return true;
    }
    return QDialog::eventFilter(target,event);
}

void AddAccountDialog::dragEnterEvent(QDragEnterEvent *event)
{
    if (qrMode) event->acceptProposedAction();
}

void AddAccountDialog::dropEvent(QDropEvent *event)
{
    if (qrMode) {
        event->setDropAction(Qt::CopyAction);
        event->accept();
        importQr(event->mimeData());
    }
}

void AddAccountDialog::importQr(const QMimeData *mime, const QString &path)
{
    clearSecret();
    if (counterEdit) counterEdit->hide();
    nextCounter = 0;
    QString error = "Выберите один локальный файл или вставьте ссылку настройки.";
    OtpImport decoded;
    bool ok = false;
    if (!path.isEmpty()) ok = QrManager::readFile(path,decoded,error);
    else if (mime && mime->hasUrls() && mime->urls().size()==1 && mime->urls().first().isLocalFile()
             && mime->urls().first().host().isEmpty())
        ok = QrManager::readFile(mime->urls().first().toLocalFile(),decoded,error);
    else if (mime && (mime->hasFormat("image/png") || mime->hasFormat("image/jpeg"))) {
        auto bytes = mime->data(mime->hasFormat("image/png") ? "image/png" : "image/jpeg");
        const auto wipe = qScopeGuard([&] { clearSensitive(bytes); });
        ok = QrManager::readBytes(bytes,decoded,error);
    } else if (mime && mime->hasImage()) {
        ok = QrManager::readImage(qvariant_cast<QImage>(mime->imageData()),decoded,error);
    } else if (mime && mime->hasText()) {
        auto value = mime->text();
        auto bytes = QStringView(value).trimmed().toUtf8();
        const auto wipe = qScopeGuard([&] { clearSensitive(bytes); clearSensitive(value); });
        ok = value.isValidUtf16() && OtpAuth::parse(bytes,decoded,error);
    }
    if (!ok) return qrStatus->setText(error);
    const auto &a = decoded.row;
    nameEdit->setText(a.service);
    usernameEdit->setText(a.username);
    typeCombo->setCurrentIndex(a.type==OtpType::HOTP ? 1 : 0);
    parameters = a.profile;
    updateOptions();
    secretEdit->setText(decoded.secret);
    qrStatus->setText("Проверьте сервис, логин и параметры кода перед сохранением.");
    if (a.type==OtpType::HOTP) {
        nextCounter = a.counter;
        if (!counterEdit) {
            counterEdit = new QLineEdit(this);
            counterEdit->setAcceptDrops(false);
            counterEdit->setAccessibleName("Следующий счётчик HOTP");
            static_cast<QVBoxLayout *>(layout())->insertWidget(4,counterEdit);
        }
        counterEdit->clear();
        counterEdit->setPlaceholderText("Следующий счётчик ≥ "+QString::number(nextCounter));
        counterEdit->show();
        qrStatus->setText("QR может устареть. Уточните следующий счётчик у сервиса и введите его.");
    }
    adjustSize();
}

void AddAccountDialog::correctCounter(quint64 minimum, QString secret)
{
    nextCounter = minimum;
    secretEdit->setText(secret);
    clearSensitive(secret);
    counterEdit->setPlaceholderText("Следующий счётчик ≥ "+QString::number(minimum));
    counterEdit->selectAll();
    counterEdit->setFocus();
    qrStatus->setText("Этот ключ уже использовался. Уточните у сервиса счётчик не ниже "+QString::number(minimum)+".");
}

void AddAccountDialog::enableOptions(const QStringList &names)
{
    groups = names;
    options->show();
    updateOptions();
}

void AddAccountDialog::updateOptions()
{
    const QString summary = parameters.name().insert(3,'-') + " · " + QString::number(parameters.digits)
        + (otpType()==OtpType::TOTP ? QString(" · %1 с").arg(parameters.period) : "");
    options->setText(summary);
    options->setToolTip("Параметры кода и категория");
}

void AddAccountDialog::editOptions()
{
    QDialog dialog(this);
    dialog.setWindowTitle("Параметры кода");
    UiStyle::heading(dialog,dialog.windowTitle());
    auto *form = new QFormLayout;
    static_cast<QVBoxLayout *>(dialog.layout())->addLayout(form);
    const auto combo = [&](const QString &name,const QStringList &values,int index) {
        auto *field = new QComboBox(&dialog);
        field->addItems(values);
        field->setCurrentIndex(index);
        field->setEnabled(!qrMode);
        form->addRow(name,field);
        return field;
    };
    auto *algorithm = combo("Алгоритм",{"SHA-1","SHA-256","SHA-512"},int(parameters.algorithm));
    auto *digits = combo("Цифры",{"6","8"},parameters.digits==8);
    auto *period = combo("Период",{"30 секунд","60 секунд"},parameters.period==60);
    form->setRowVisible(period,otpType()==OtpType::TOTP);
    auto *categoryBox = combo("Категория",QStringList{"Без категории"}+groups,int(groups.indexOf(groupName))+1);
    categoryBox->setEnabled(!groups.isEmpty());
    auto *hint = UiStyle::label(qrMode ? "Параметры кода получены из QR и доступны только для чтения."
        : "Параметры должны совпадать с настройками сервиса. Изменение параметров сохраняет ключ и счётчик.","muted",&dialog);
    hint->setWordWrap(true);
    dialog.layout()->addWidget(hint);
    auto *actions = new QHBoxLayout;
    auto *cancel = UiStyle::button("Отмена","flat",&dialog);
    auto *acceptButton = UiStyle::button("Применить","primary",&dialog);
    actions->addStretch();
    actions->addWidget(cancel);
    actions->addWidget(acceptButton);
    static_cast<QVBoxLayout *>(dialog.layout())->addLayout(actions);
    connect(cancel,&QPushButton::clicked,&dialog,&QDialog::reject);
    connect(acceptButton,&QPushButton::clicked,&dialog,&QDialog::accept);
    if (dialog.exec()!=Accepted) return;
    parameters = {OtpAlgorithm(algorithm->currentIndex()),digits->currentIndex() ? 8 : 6,
                  otpType()==OtpType::TOTP && period->currentIndex() ? 60 : 30};
    groupName = categoryBox->currentIndex()>0 ? categoryBox->currentText() : QString();
    updateOptions();
}
