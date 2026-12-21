#include "ui/account_cards.h"
#include "ui/theme.h"
#include "core/sensitive_data.h"
#include <QDateTime>
#include <QHelpEvent>
#include <QKeyEvent>
#include <QPainter>
#include <QScrollBar>
#include <QToolTip>

namespace {
constexpr int gap = 16;
QIcon serviceIcon(const QString &name)
{
    static const QHash<QString,QIcon> icons = [] {
        QHash<QString,QIcon> result;
        for (const QString &key : QStringList{"google","microsoft","telegram","github","dropbox","yandex"})
            result.insert(key,QIcon(":/ui/icons/"+key+".svg"));
        result.insert("gmail",result.value("google"));
        result.insert("яндекс",result.value("yandex"));
        result.insert("outlook",result.value("microsoft"));
        return result;
    }();
    return icons.value(name.trimmed().toCaseFolded());
}
struct Parts {
    QRect badge, service, login, type, code, copy, star, menu, control;
    Parts(QRect rect, bool wide)
    {
        const int x = rect.x(), y = rect.y(), r = x + rect.width();
        const int top = y + (wide ? 24 : 19);
        badge = {x+20,top,42,42};
        star = {r-82,top+4,32,32};
        menu = {r-45,top+4,32,32};
        const int limit = wide ? r-516 : r-88;
        service = {x+75,top-2,limit-x-75,23};
        login = {x+75,top+22,limit-x-75,21};
        const int mid = wide ? y+45 : y+115;
        type = {wide ? r-506 : x+20, wide ? mid-12 : y+77, 51,22};
        code = {wide ? r-442 : x+18,wide ? mid-23 : y+104,151,45};
        copy = {code.right()+2,code.center().y()-13,26,26};
        control = {wide ? r-236 : r-141,code.center().y()-21,130,42};
    }
};

void drawText(QPainter &p, QRect rect, const QString &value, QColor color, int size,
              bool bold = false, bool center = false)
{
    auto font = p.font();
    font.setPixelSize(size);
    font.setWeight(bold ? QFont::DemiBold : QFont::Normal);
    p.setFont(font);
    p.setPen(color);
    p.drawText(rect, Qt::AlignVCenter | (center ? Qt::AlignHCenter : Qt::AlignLeft),
               p.fontMetrics().elidedText(value, Qt::ElideRight, rect.width()));
}

void rounded(QPainter &p, QRect box, int radius, QColor fill, QColor outline = Qt::transparent)
{
    p.setBrush(fill);
    p.setPen(outline);
    p.drawRoundedRect(box, radius, radius);
}
}

AccountCards::AccountCards(QWidget *parent) : QAbstractScrollArea(parent)
{
    setFrameShape(QFrame::NoFrame);
    setFocusPolicy(Qt::StrongFocus);
    setMouseTracking(true);
    setAccessibleName("Аккаунты. Стрелки для выбора, ввод для копирования, меню для действий");
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOn);
    viewport()->setAutoFillBackground(false);
}

AccountCards::~AccountCards() { clearCodes(); }

void AccountCards::display(QList<AccountSummary> entries, bool asList, qint64 preferred)
{
    rows = std::move(entries);
    list = asList;
    selected = rows.isEmpty() ? -1 : 0;
    pressed = 0;
    for (int i = 0; i < count(); ++i)
        if (rows.at(i).id == preferred)
            selected = i;
    recompute();
    if (!preferred)
        verticalScrollBar()->setValue(0);
    else
        focusRow(selected);
}

void AccountCards::configure(bool masked, int size)
{
    hidden = masked;
    cardSize = size;
    recompute();
}

void AccountCards::recompute()
{
    wide = list && viewport()->width() >= 784;
    columns = list ? 1 : qMax(1, (viewport()->width() + gap) / (348 + gap + (cardSize == 0 ? -8 : cardSize == 2 ? 84 : 0)));
    stride = (wide ? 104 : 186) + (cardSize - 1) * (wide ? 6 : 8);
    auto *bar = verticalScrollBar();
    bar->setPageStep(viewport()->height());
    bar->setSingleStep(stride / 3);
    bar->setRange(0, qMax(0, ((count()+columns-1)/columns)*stride - gap - viewport()->height()));
    scrollContentsBy(0,0);
}

void AccountCards::resizeEvent(QResizeEvent *event)
{
    QAbstractScrollArea::resizeEvent(event);
    recompute();
}

void AccountCards::scrollContentsBy(int, int)
{
    viewport()->update();
    if (visibleChanged)
        visibleChanged();
}

QRect AccountCards::cardRect(int index) const
{
    const int width = (viewport()->width()+gap)/columns;
    return {index%columns*width+1, index/columns*stride-verticalScrollBar()->value()+1,
            width-gap-2,stride-gap-2};
}

int AccountCards::first() const { return verticalScrollBar()->value()/stride*columns; }
int AccountCards::end() const
{
    return qMin(count(), ((verticalScrollBar()->value()+viewport()->height()+stride-1)/stride)*columns);
}

QList<AccountSummary> AccountCards::visibleRows() const
{
    return rows.mid(first(),end()-first());
}

void AccountCards::clearCodes(bool all)
{
    for (auto &code : totp)
        clearSensitive(code);
    totp.clear();
    period = -1;
    if (all) {
        issued = 0;
        clearSensitive(hotp);
    }
    viewport()->update();
}

void AccountCards::setCodes(QHash<qint64, QString> &codes, qint64 step)
{
    clearCodes(false);
    period = step;
    totp.swap(codes);
}

void AccountCards::setHotp(qint64 id, QString &code)
{
    clearSensitive(hotp);
    issued = id;
    hotp.swap(code);
    viewport()->update();
}

QString AccountCards::digits(const AccountSummary &row) const
{
    if (row.type == OtpType::HOTP)
        return issued == row.id ? hotp : QString();
    const auto seconds = row.profile.period;
    return period>=0 && period*30/seconds == QDateTime::currentSecsSinceEpoch()/seconds ? totp.value(row.id) : QString();
}

void AccountCards::tick()
{
    if (period>=0 && period/2!=QDateTime::currentSecsSinceEpoch()/60)
        clearCodes(false);
    viewport()->update();
}

void AccountCards::paintEvent(QPaintEvent *)
{
    QPainter p(viewport());
    p.setRenderHint(QPainter::Antialiasing);
    const bool light = UiStyle::light();
    const QColor ink(light ? "#191D2A" : "#F4F4F5");
    const QColor muted(light ? "#596277" : "#9CA3AF");
    const QColor border(light ? "#DADDE8" : "#2B2F38");
    const QColor accent = UiStyle::accent();
    const auto now = QDateTime::currentMSecsSinceEpoch();
    p.fillRect(viewport()->rect(), light ? QColor("#F5F6FA") : QColor("#101114"));
    for (int i = first(); i < end(); ++i) {
        const auto &a = rows.at(i);
        const auto rect = cardRect(i);
        const Parts part(rect, wide);
        const auto duration = a.profile.period*1000;
        const auto remaining = duration - now%duration;
        const bool timed = a.type == OtpType::TOTP;
        const bool active = i == selected && hasFocus();
        const QColor surface(light ? "#FFFFFF" : "#1E2128");
        rounded(p, rect, 16, surface, active ? QColor("#8B5CF6") :
                rect.contains(hover) ? QColor("#706482") : border);
        const auto icon = serviceIcon(a.service);
        if (!icon.isNull()) icon.paint(&p,part.badge);
        else {
            const int hue = static_cast<int>(qChecksum(a.service.toUtf8()) % 320);
            const auto tint = QColor::fromHsl(hue,140,light ? 78 : 190);
            rounded(p,part.badge,12,QColor::fromHsl(hue,light ? 174 : 76,light ? 239 : 62));
            drawText(p,part.badge,a.service.left(a.service.front().isHighSurrogate() ? 2 : 1).toUpper(),
                     tint,21,true,true);
        }
        drawText(p,part.service,a.service,ink,17,true);
        drawText(p,part.login,a.username.isEmpty() ? "без имени" : a.username,muted,14);
        const QColor kind = timed ? accent : QColor(light ? "#924300" : "#FFBA54");
        rounded(p,part.type,6,QColor(kind.red(),kind.green(),kind.blue(),32));
        drawText(p,part.type,timed ? "TOTP" : "HOTP",kind,12,true,true);
        auto code = digits(a);
        const bool ready = code.size() == a.profile.digits;
        if (ready && hidden)
            code = a.profile.digits==8 ? "•••• ••••" : "••• •••";
        else if (ready)
            code.insert(a.profile.digits/2, ' ');
        p.save();
        auto mono = p.font();
        mono.setFamily("DejaVu Sans Mono");
        p.setFont(mono);
        drawText(p,part.code,ready ? code : (a.profile.digits==8 ? "–––– ––––" : "––– –––"),
                 ready ? (part.code.contains(hover) ? accent : ink) : muted,a.profile.digits==8 ? 26 : 34,true);
        p.restore();
        clearSensitive(code);
        const auto symbol = [&](const QRect &box, const QString &name, QColor color) {
            if (box.contains(hover))
                rounded(p, box, 7, pressed == a.id ? QColor("#7948E5") : border);
            UiStyle::icon(name,color).paint(&p,box.adjusted(6,6,-6,-6));
        };
        symbol(part.star,"star",a.favorite ? QColor("#F59E0B") : muted);
        symbol(part.menu,"more",muted);
        if (ready)
            symbol(part.copy,"copy",muted);
        if (timed) {
            auto ring = part.control;
            ring.setLeft(ring.right()-41);
            ring.adjust(2,2,-2,-2);
            const auto color = remaining <= 5000 ? QColor(light ? "#B75B00" : "#F59E0B") : accent;
            p.setBrush(Qt::NoBrush);
            p.setPen(QPen(border,3));
            p.drawEllipse(ring);
            p.setPen(QPen(color,3,Qt::SolidLine,Qt::RoundCap));
            p.drawArc(ring,90*16,static_cast<int>(-remaining*5760/duration));
            drawText(p,ring,QString::number((remaining+999)/1000),color,14,true,true);
        } else {
            const auto box = part.control.adjusted(0,2,0,-2);
            rounded(p,box,9,box.contains(hover) ? QColor("#7948E5") : border);
            drawText(p,box,ready ? "Следующий код" : "Получить код",box.contains(hover) ? QColor(Qt::white) : ink,13,true,true);
        }
    }
}

int AccountCards::indexAt(QPoint point) const
{
    for (int i = first(); i < end(); ++i)
        if (cardRect(i).contains(point))
            return i;
    return -1;
}

AccountCards::Action AccountCards::hit(int index, QPoint point) const
{
    const Parts part(cardRect(index),wide);
    if (part.star.contains(point)) return Favorite;
    if (part.menu.contains(point)) return Menu;
    if (part.code.contains(point) || part.copy.contains(point)) return Copy;
    if (part.control.contains(point) && rows.at(index).type == OtpType::HOTP) return Next;
    return Select;
}

qint64 AccountCards::selectedId() const
{
    return selected >= 0 && selected < count() ? rows.at(selected).id : 0;
}

void AccountCards::focusRow(int index)
{
    if (!count()) return;
    selected = qBound(0,index,count()-1);
    const auto rect = cardRect(selected);
    auto *bar = verticalScrollBar();
    if (rect.top() < 0) bar->setValue(bar->value()+rect.top()-1);
    else if (rect.bottom() >= viewport()->height())
        bar->setValue(bar->value()+rect.bottom()-viewport()->height()+2);
    viewport()->update();
}

void AccountCards::keyPressEvent(QKeyEvent *event)
{
    if (!selectedId()) {
        if (count() && action)
            action({},Select,{});
        return;
    }
    Action command = Select;
    switch (event->key()) {
    case Qt::Key_Left: focusRow(selected-1); return;
    case Qt::Key_Right: focusRow(selected+1); return;
    case Qt::Key_Up:
        if (event->modifiers() == Qt::AltModifier) { command = Up; break; }
        focusRow(selected-columns); return;
    case Qt::Key_Down:
        if (event->modifiers() == Qt::AltModifier) { command = Down; break; }
        focusRow(selected+columns); return;
    case Qt::Key_Home: focusRow(0); return;
    case Qt::Key_End: focusRow(count()-1); return;
    case Qt::Key_Enter:
    case Qt::Key_Return: command = Copy; break;
    case Qt::Key_Menu:
    case Qt::Key_F10:
    case Qt::Key_Space: command = Menu; break;
    case Qt::Key_Delete: command = Delete; break;
    default: QAbstractScrollArea::keyPressEvent(event); return;
    }
    if (action && !event->isAutoRepeat())
        action(rows.at(selected), command, viewport()->mapToGlobal(cardRect(selected).center()));
}

void AccountCards::mouseMoveEvent(QMouseEvent *event)
{
    hover = event->pos();
    const int i = indexAt(hover);
    viewport()->setCursor(i >= 0 && hit(i,hover) != Select ? Qt::PointingHandCursor : Qt::ArrowCursor);
    viewport()->update();
}

bool AccountCards::viewportEvent(QEvent *event)
{
    if (event->type() == QEvent::Leave) {
        hover = {-1,-1};
        viewport()->update();
    }
    if (event->type() == QEvent::ToolTip) {
        auto *help = static_cast<QHelpEvent *>(event);
        const int i = indexAt(help->pos());
        if (i >= 0) {
            const auto &row = rows.at(i);
            QString tip;
            const Parts parts(cardRect(i),wide);
            if (parts.type.contains(help->pos())) {
                tip = row.profile.name().insert(3,'-') + QString(" · %1 цифр. ").arg(row.profile.digits)
                    + (row.type == OtpType::TOTP ? QString("Обновление каждые %1 секунд.").arg(row.profile.period)
                        : "HOTP выдаётся вручную. Каждый новый код увеличивает счётчик.");
            } else switch (hit(i,help->pos())) {
            case Favorite: tip = row.favorite ? "Убрать из избранного" : "В избранное"; break;
            case Copy: tip = "Скопировать код"; break;
            case Menu: tip = "Действия"; break;
            case Next: tip = "Получить следующий код HOTP"; break;
            default: tip = "<qt>" + row.service.toHtmlEscaped() + "<br>" + row.username.toHtmlEscaped() + "</qt>";
            }
            QToolTip::showText(help->globalPos(),tip,viewport());
        }
        return true;
    }
    return QAbstractScrollArea::viewportEvent(event);
}

void AccountCards::mousePressEvent(QMouseEvent *event)
{
    const int index = indexAt(event->pos());
    if (index < 0) {
        pressed = 0;
        return;
    }
    selected = index;
    pressed = selectedId();
    if (pressed)
        pressedAction = hit(selected,event->pos());
    viewport()->update();
}

void AccountCards::mouseReleaseEvent(QMouseEvent *event)
{
    const int i = indexAt(event->pos());
    if (i < 0 || !pressed || rows.at(i).id != pressed || !action)
        return;
    pressed = 0;
    if (event->button() == Qt::RightButton)
        action(rows.at(i), Menu, event->globalPosition().toPoint());
    else if (event->button() == Qt::LeftButton && pressedAction == hit(i,event->pos()) && pressedAction != Select)
        action(rows.at(i), pressedAction, event->globalPosition().toPoint());
}
