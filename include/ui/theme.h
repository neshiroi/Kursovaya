#pragma once
#include <QIcon>
#include <QLabel>
#include <QPushButton>

namespace UiStyle {
void apply(bool light);
bool light();
QColor accent();
QIcon icon(const QString &name, const QColor &color = {});
QLabel *label(const QString &text, const QString &role, QWidget *parent);
QPushButton *button(const QString &text, const QString &role, QWidget *parent, const QString &symbol = {});
void heading(QDialog &dialog, const QString &title);
enum class FirstRun { Cancel, Transfer, Empty };
FirstRun chooseStorage();
}
