#pragma once
#include "models/account_summary.h"
#include <QAbstractScrollArea>
#include <QHash>
#include <functional>

class AccountCards final : public QAbstractScrollArea {
public:
    enum Action { Select, Copy, Next, Favorite, Menu, Edit, Delete, Up, Down, Qr, Verify };
    explicit AccountCards(QWidget *parent);
    ~AccountCards() override;
    std::function<void(AccountSummary, Action, QPoint)> action;
    std::function<void()> visibleChanged;
    void display(QList<AccountSummary> entries, bool asList, qint64 preferred = 0);
    QList<AccountSummary> visibleRows() const;
    void clearCodes(bool all = true);
    void setCodes(QHash<qint64, QString> &codes, qint64 step);
    void setHotp(qint64 id, QString &code);
    QString digits(const AccountSummary &row) const;
    qint64 selectedId() const;
    QRect cardRect(int index) const;
    int count() const { return static_cast<int>(rows.size()); }
    void tick();
    void configure(bool masked, int size);
    bool masked() const { return hidden; }

private:
    void recompute();
    void scrollContentsBy(int, int) override;
    void resizeEvent(QResizeEvent *) override;
    void paintEvent(QPaintEvent *) override;
    void keyPressEvent(QKeyEvent *) override;
    void mouseMoveEvent(QMouseEvent *) override;
    void mousePressEvent(QMouseEvent *) override;
    void mouseReleaseEvent(QMouseEvent *) override;
    bool viewportEvent(QEvent *) override;
    int indexAt(QPoint point) const;
    Action hit(int index, QPoint point) const;
    void focusRow(int index);
    int first() const;
    int end() const;
    QList<AccountSummary> rows;
    QHash<qint64, QString> totp;
    QString hotp;
    qint64 issued = 0;
    qint64 period = -1;
    bool list = false;
    bool wide = false;
    bool hidden = false;
    int cardSize = 1;
    int columns = 1;
    int stride = 186;
    int selected = -1;
    QPoint hover{-1,-1};
    qint64 pressed = 0;
    Action pressedAction = Select;
};
