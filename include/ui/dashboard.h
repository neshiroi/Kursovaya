#pragma once
#include "database/postgres_repository.h"
#include "ui/account_cards.h"
#include <QElapsedTimer>
#include <QFutureWatcher>
#include <QMainWindow>
#include "ui/clipboard_manager.h"
#include <QTimer>

class QSystemTrayIcon;
class AddAccountDialog;
class QComboBox;
class QLineEdit;
class QPushButton;
class QLabel;

class Dashboard final : public QMainWindow {
public:
    explicit Dashboard(VaultSession &owner, const DatabaseConnection::Options &config);
    ~Dashboard() override;
    bool locked() const { return closed; }
    bool exiting() const { return quitRequested; }
    bool changedPassword() const { return changed; }
    AccountCards &view() const { return *cards; }
    void lock();
    std::function<void()> onLocked;

private:
    void resizeEvent(QResizeEvent *) override;
    bool eventFilter(QObject *, QEvent *) override;
    void changeEvent(QEvent *) override;
    void restoreWindow();
    void closeEvent(QCloseEvent *) override;
    void layoutControls();
    void run(std::function<bool(QString &)> work, std::function<void()> done);
    void load(qint64 preferred = 0, bool committed = false, const QString &notice = {});
    void error(const QString &message);
    void filter(qint64 preferred = 0);
    void requestCodes();
    void refresh();
    void applyPreferences();
    void save(Preferences values);
    void settings();
    void categoryMenu();
    void editCategory(const QString &name);
    void form(AccountSummary row = {});
    void submitForm(AddAccountDialog *dialog, AccountSummary row);
    void act(AccountSummary row, AccountCards::Action action, QPoint point);
    void notify(const QString &message);
    VaultSession &session;
    PostgresRepository repository;
    RecordManager manager;
    Preferences preferences;
    QList<AccountSummary> accounts;
    QStringList categories;
    QString activeCategory;
    QPushButton *categoryButton;
    QFutureWatcher<bool> operation, calculation;
    QElapsedTimer activity;
    QTimer timer, debounce, toast;
    qint64 step = -1;
    quint64 generation = 0;
    bool busy = false, calculating = false, pending = false;
    bool changed = false, closed = false, failed = false;
    QSystemTrayIcon *tray = nullptr;
    bool inTray = false, quitRequested = false;
    ClipboardManager clipboard;
    int section = 0;
    QWidget *side, *content, *empty;
    QPushButton *eye, *add, *first, *grid, *list, *retry, *settingsButton, *lockButton;
    QList<QPushButton *> navigation;
    QLabel *title, *count, *status, *emptyTitle, *emptyText, *emptyIcon, *brand;
    QLineEdit *search;
    QComboBox *sort;
    AccountCards *cards;
};
