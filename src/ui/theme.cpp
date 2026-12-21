#include "ui/theme.h"
#include <QApplication>
#include <QDialog>
#include <QFile>
#include <QMessageBox>
#include <QPainter>
#include <QPixmapCache>
#include <QVBoxLayout>

static void initResources()
{
    Q_INIT_RESOURCE(resources);
}

namespace UiStyle {
bool light() { return qApp->property("light").toBool(); }
QColor accent() { return light() ? QColor("#693ACE") : QColor("#BDA9FF"); }

QIcon icon(const QString &name, const QColor &color)
{
    const auto path = ":/ui/icons/" + name + ".svg";
    if (name == "brand")
        return QIcon(path);
    const auto tint = color.isValid() ? color : light() ? QColor("#535D70") : QColor("#B5BBC9");
    const auto key = path + tint.name();
    QPixmap image;
    if (QPixmapCache::find(key, &image))
        return QIcon(image);
    image = QIcon(path).pixmap(48,48);
    QPainter painter(&image);
    painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
    painter.fillRect(image.rect(), tint);
    painter.end();
    QPixmapCache::insert(key,image);
    return QIcon(image);
}

void apply(bool enabled)
{
    static const QString source = [] {
        initResources();
        QFile file(":/ui/style.qss");
        file.open(QIODevice::ReadOnly);
        return QString::fromUtf8(file.readAll());
    }();
    qApp->setProperty("light", enabled);
    QString sheet = source;
    if (enabled) {
        sheet.replace("#101114", "#F5F6FA").replace("#16181D", "#EDEFF5")
             .replace("#1E2128", "#FFFFFF").replace("#2B2F38", "#DADDE8")
             .replace("#F4F4F5", "#191D2A").replace("#9CA3AF", "#596277")
             .replace("#BDA9FF", "#6232C7").replace("#302747", "#E8DEFF")
             .replace("#493872", "#CBB9FF").replace("#392F24", "#FFEDD3")
             .replace("#F59E0B", "#924300").replace("#22C55E", "#117B44")
             .replace("#EF4444", "#C62828");
    }
    qApp->setStyleSheet(sheet);
    qApp->setWindowIcon(icon("brand"));
}

QLabel *label(const QString &text, const QString &role, QWidget *parent)
{
    auto *widget = new QLabel(text, parent);
    widget->setTextFormat(Qt::PlainText);
    widget->setObjectName(role);
    return widget;
}

QPushButton *button(const QString &text, const QString &role, QWidget *parent, const QString &symbol)
{
    auto *widget = new QPushButton(text, parent);
    widget->setObjectName(role);
    widget->setAutoDefault(false);
    widget->setCursor(Qt::PointingHandCursor);
    if (!symbol.isEmpty()) {
        widget->setIcon(icon(symbol, role == "primary" ? QColor(Qt::white) : QColor()));
        widget->setIconSize(QSize(20,20));
    }
    return widget;
}

void heading(QDialog &dialog, const QString &title)
{
    dialog.setWindowTitle(title);
    dialog.setMinimumWidth(448);
    auto *layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(28,26,28,26);
    layout->setSpacing(14);
    auto *logo = label({}, {}, &dialog);
    logo->setPixmap(icon("brand").pixmap(42,42));
    layout->addWidget(logo);
    layout->addWidget(label(title, "heading", &dialog));
}

FirstRun chooseStorage()
{
    QDialog dialog;
    heading(dialog, "Найдены прежние аккаунты");
    dialog.setFixedWidth(500);
    auto *text = label("Можно перенести аккаунты с защищённой копией или начать с пустого хранилища. "
                       "Исходные файлы останутся на месте. Старый экспорт HOTP не добавляется.", "muted", &dialog);
    text->setWordWrap(true);
    dialog.layout()->addWidget(text);
    auto *transfer = button("Перенести существующие аккаунты", "primary", &dialog);
    auto *empty = button("Создать пустое хранилище", "secondary", &dialog);
    auto *cancel = button("Отмена", "flat", &dialog);
    for (auto *item : {transfer, empty, cancel})
        dialog.layout()->addWidget(item);
    QObject::connect(transfer, &QPushButton::clicked, &dialog, &QDialog::accept);
    QObject::connect(cancel, &QPushButton::clicked, &dialog, &QDialog::reject);
    QObject::connect(empty, &QPushButton::clicked, &dialog, [&] {
        QMessageBox confirm(QMessageBox::Warning, "Создать пустое хранилище?",
            "Старые файлы сохранятся, но аккаунты из них не появятся в приложении. "
            "После создания нового хранилища перенос при запуске станет недоступен.",
            QMessageBox::Yes | QMessageBox::Cancel, &dialog);
        confirm.setIconPixmap(icon("info", QColor("#F59E0B")).pixmap(32,32));
        confirm.button(QMessageBox::Yes)->setText("Создать пустое");
        confirm.button(QMessageBox::Cancel)->setText("Отмена");
        confirm.setDefaultButton(QMessageBox::Cancel);
        if (confirm.exec() == QMessageBox::Yes)
            dialog.done(2);
    });
    const int result = dialog.exec();
    return result == 2 ? FirstRun::Empty : result == 1 ? FirstRun::Transfer : FirstRun::Cancel;
}
}
