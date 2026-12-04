#include "window.h"
#include "chart.h"
#include "core/firewall.h"
#include "fleet/common.h"
#include "language.h"
#include "maintenance_dialog.h"
#include "ngfw_page.h"
#include "theme.h"
#include "visuals.h"
#include <QApplication>
#include <QBoxLayout>
#include <QButtonGroup>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGridLayout>
#include <QHeaderView>
#include <QHostAddress>
#include <QHostInfo>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QPainter>
#include <QPainterPath>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QStandardPaths>
#include <QStyle>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTextDocument>
#include <QtConcurrent>
#ifdef Q_OS_WIN
#include <windows.h>

#include <shellapi.h>
#endif

namespace siem {
namespace {
QStringList pageTitles() {
    return {QCoreApplication::translate("Window", "Обзор безопасности"),
            QCoreApplication::translate("Window", "Оповещения"),
            QCoreApplication::translate("Window", "Инциденты"),
            QCoreApplication::translate("Window", "События безопасности"),
            QCoreApplication::translate("Window", "Активы"),
            QCoreApplication::translate("Window", "Правила и NGFW"),
            QCoreApplication::translate("Window", "Антивирус"),
            QCoreApplication::translate("Window", "Сетевой движок"),
            QCoreApplication::translate("Window", "Отчёты"),
            QCoreApplication::translate("Window", "Настройки")};
}
QStringList pageSubtitles() {
    return {QCoreApplication::translate("Window", "Безопасность инфраструктуры в реальном времени"),
            QCoreApplication::translate("Window", "События, которые требуют вашего внимания"),
            QCoreApplication::translate("Window", "Расследование и реагирование на угрозы"),
            QCoreApplication::translate("Window", "Единый журнал событий вашей инфраструктуры"),
            QCoreApplication::translate("Window", "Устройства, обнаруженные в источниках событий"),
            QCoreApplication::translate("Window", "Корреляция событий и политики сетевой защиты"),
            QCoreApplication::translate("Window", "Проверка файлов, сигнатуры и карантин"),
            QCoreApplication::translate("Window", "Мониторинг DPDK и интеграция с FD.io VPP"),
            QCoreApplication::translate("Window", "Экспорт данных и журнал действий аналитика"),
            QCoreApplication::translate("Window", "Подключения и параметры рабочего пространства")};
}
QString greetingText(const QString &teamName = {}) {
    const int hour = QTime::currentTime().hour();
    const bool isEn = QLocale().language() == QLocale::English;
    const QString name = teamName.trimmed().isEmpty() ? (isEn ? QString("SOC Team") : QString("Команда SOC"))
                                                      : teamName.trimmed();
    if (hour >= 5 && hour < 12)
        return (isEn ? "Good morning, " : "Доброе утро, ") + name;
    if (hour >= 12 && hour < 18)
        return (isEn ? "Good afternoon, " : "Добрый день, ") + name;
    if (hour >= 18 && hour < 23)
        return (isEn ? "Good evening, " : "Добрый вечер, ") + name;
    return (isEn ? "Good night, " : "Доброй ночи, ") + name;
}
QString initialsOf(const QString &name) {
    const auto parts = name.trimmed().split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
    if (parts.isEmpty())
        return "SA";
    if (parts.size() == 1)
        return parts[0].left(2).toUpper();
    return (parts[0].left(1) + parts[1].left(1)).toUpper();
}
QString dateSubtitle() {
    const auto dt = QDateTime::currentDateTime();
    const bool isEn = QLocale().language() == QLocale::English;
    const QLocale loc = QLocale();
    if (isEn)
        return loc.toString(dt, "dddd, MMMM d, yyyy") + " · Infrastructure operational";
    QString day = loc.toString(dt, "dddd");
    if (!day.isEmpty())
        day[0] = day[0].toUpper();
    return day + ", " + loc.toString(dt, "d MMMM yyyy") + " · Инфраструктура в норме";
}
QLabel *label(const QString &text, const char *name = nullptr) {
    auto *l = new QLabel(text);
    l->setTextFormat(Qt::PlainText);
    if (name)
        l->setObjectName(name);
    return l;
}
QIcon icon(int index, const QColor &color = QColor("#aebcdb")) {
    QPixmap pix(48, 48);
    pix.fill(Qt::transparent);
    pix.setDevicePixelRatio(2.0);
    QPainter p(&pix);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(color, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    if (index == 0) {
        p.drawRoundedRect(QRectF(4, 4, 16, 16), 3, 3);
        p.drawRect(QRectF(8, 8, 3, 3));
        p.drawLine(14, 9, 17, 9);
        p.drawLine(8, 15, 17, 15);
    } else if (index == 1) {
        QPainterPath path;
        path.moveTo(5, 17);
        path.lineTo(7, 14);
        path.lineTo(7, 9);
        path.cubicTo(7, 2, 17, 2, 17, 9);
        path.lineTo(17, 14);
        path.lineTo(19, 17);
        path.closeSubpath();
        p.drawPath(path);
        p.drawArc(QRectF(10, 17, 4, 4), 180 * 16, 180 * 16);
    } else if (index == 2) {
        p.drawRoundedRect(QRectF(5, 5, 14, 15), 2, 2);
        p.drawLine(9, 3, 15, 3);
        p.drawLine(8, 12, 11, 15);
        p.drawLine(11, 15, 17, 9);
    } else if (index == 3) {
        p.drawRoundedRect(QRectF(5, 3, 14, 18), 2, 2);
        for (int y = 8; y <= 16; y += 4)
            p.drawLine(9, y, 15, y);
    } else if (index == 4) {
        p.drawRoundedRect(QRectF(3, 4, 18, 13), 2, 2);
        p.drawLine(12, 17, 12, 21);
        p.drawLine(8, 21, 16, 21);
        p.drawLine(6, 13, 9, 10);
        p.drawLine(9, 10, 13, 13);
        p.drawLine(13, 13, 18, 8);
    } else if (index == 5) {
        for (int y : {6, 12, 18})
            p.drawLine(3, y, 21, y);
        p.setBrush(Qt::NoBrush);
        p.drawEllipse(QPointF(8, 6), 2, 2);
        p.drawEllipse(QPointF(16, 12), 2, 2);
        p.drawEllipse(QPointF(10, 18), 2, 2);
    } else if (index == 6) {
        QPainterPath path;
        path.moveTo(12, 2);
        path.lineTo(20, 6);
        path.lineTo(19, 14);
        path.quadTo(18, 19, 12, 22);
        path.quadTo(6, 19, 5, 14);
        path.lineTo(4, 6);
        path.closeSubpath();
        p.drawPath(path);
        p.drawLine(8, 12, 11, 15);
        p.drawLine(11, 15, 16, 9);
    } else if (index == 7) {
        p.drawLine(12, 6, 5, 17);
        p.drawLine(12, 6, 19, 17);
        p.drawLine(5, 17, 19, 17);
        p.setBrush(Qt::NoBrush);
        for (auto point : {QPointF(12, 5), QPointF(5, 18), QPointF(19, 18)})
            p.drawEllipse(point, 3, 3);
    } else if (index == 8) {
        p.drawLine(5, 20, 5, 14);
        p.drawLine(12, 20, 12, 5);
        p.drawLine(19, 20, 19, 10);
    } else if (index == 10) {
        p.drawEllipse(QPointF(10, 10), 6, 6);
        p.drawLine(15, 15, 21, 21);
    } else {
        p.drawEllipse(QPointF(12, 12), 7, 7);
        p.drawEllipse(QPointF(12, 12), 2, 2);
        for (int i = 0; i < 8; ++i) {
            p.save();
            p.translate(12, 12);
            p.rotate(i * 45);
            p.drawLine(0, 7, 0, 10);
            p.restore();
        }
    }
    return QIcon(pix);
}
QLabel *circleIcon(int index, const QColor &color = QColor("#E65C82"),
                   const char *objectName = "circleIcon") {
    auto *l = new QLabel;
    l->setObjectName(objectName);
    l->setProperty("iconIndex", index);
    l->setFixedSize(34, 34);
    l->setAlignment(Qt::AlignCenter);
    l->setPixmap(icon(index, color).pixmap(17, 17));
    return l;
}
QPushButton *button(const QString &text, const char *style = nullptr) {
    auto *b = new QPushButton(text);
    b->setCursor(Qt::PointingHandCursor);
    if (style)
        b->setObjectName(style);
    return b;
}
QFrame *card(QVBoxLayout **layout) {
    auto *f = new QFrame;
    f->setObjectName("card");
    *layout = new QVBoxLayout(f);
    (*layout)->setContentsMargins(18, 16, 18, 16);
    (*layout)->setSpacing(12);
    return f;
}
QWidget *scrollArea(QWidget *content) {
    auto *s = new QScrollArea;
    s->setWidgetResizable(true);
    s->setWidget(content);
    s->setFrameShape(QFrame::NoFrame);
    s->verticalScrollBar()->setSingleStep(28);
    return s;
}
QTableWidget *table(const QStringList &headers) {
    auto *t = new QTableWidget(0, headers.size());
    t->setHorizontalHeaderLabels(headers);
    t->verticalHeader()->hide();
    t->verticalHeader()->setDefaultSectionSize(46);
    t->horizontalHeader()->setStretchLastSection(true);
    t->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    t->horizontalHeader()->setMinimumSectionSize(72);
    t->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    t->horizontalHeader()->setDefaultSectionSize(140);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setSelectionMode(QAbstractItemView::SingleSelection);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->setShowGrid(false);
    t->setAlternatingRowColors(true);
    t->setWordWrap(false);
    t->setMinimumHeight(180);
    return t;
}
QString localTime(const QVariant &v) {
    const auto dt = QDateTime::fromString(v.toString(), Qt::ISODateWithMs);
    return dt.isValid() ? dt.toLocalTime().toString("dd.MM  HH:mm:ss") : v.toString();
}
QString criticalityLabel(const QString &c) {
    const QString k = c.trimmed().toLower();
    if (k == "critical")
        return QCoreApplication::translate("Window", "Критичный");
    if (k == "high")
        return QCoreApplication::translate("Window", "Высокий");
    if (k == "medium")
        return QCoreApplication::translate("Window", "Средний");
    if (k == "low")
        return QCoreApplication::translate("Window", "Низкий");
    return c;
}
QColor pastelSeverityColor(const QString &s) {
    if (s == "critical")
        return QColor("#F28B9C");
    if (s == "high")
        return QColor("#F0A485");
    if (s == "medium")
        return QColor("#E2BD78");
    return QColor("#9597AE");
}
QColor pastelStatusColor(const QString &st) {
    if (st == "resolved")
        return QColor("#6CD0B2");
    if (st == "open")
        return QColor("#F094A8");
    return QColor("#B49DF2");
}
void populate(QTableWidget *t, const QList<QVariantMap> &rows, const QStringList &keys) {
    const auto selected = t->currentRow() >= 0 ? t->item(t->currentRow(), 0)->data(Qt::UserRole) : QVariant();
    QSignalBlocker block(t);
    t->setUpdatesEnabled(false);
    t->setRowCount(int(rows.size()));
    int restore = -1;
    for (int row = 0; row < rows.size(); ++row) {
        const auto &r = rows[row];
        for (int col = 0; col < keys.size(); ++col) {
            auto k = keys[col];
            QString rawVal = r[k].toString();
            QString value = rawVal;
            if (k == "time" || k == "last_seen" || k == "sla_due")
                value = rawVal.isEmpty() ? QStringLiteral("—") : localTime(r[k]);
            else if (k == "severity")
                value = severityLabel(value);
            else if (k == "criticality")
                value = criticalityLabel(value);
            else if (k == "status")
                value = statusLabel(value);
            else if (k == "enabled")
                value = r[k].toInt() ? QCoreApplication::translate("Window", "Включено")
                                     : QCoreApplication::translate("Window", "Выключено");
            else if ((k == "assignee" || k == "owner" || k == "tags") && value.trimmed().isEmpty())
                value = QStringLiteral("—");
            auto *item = new QTableWidgetItem(value);
            item->setData(Qt::UserRole, r.value("id", r.value("host")));
            item->setData(Qt::UserRole + 1, QJsonObject::fromVariantMap(r));
            item->setToolTip(value);
            if (k == "severity" || k == "criticality")
                item->setForeground(pastelSeverityColor(rawVal.toLower()));
            else if (k == "status")
                item->setForeground(pastelStatusColor(rawVal.toLower()));
            else if (value == QStringLiteral("—"))
                item->setForeground(QColor("#6E708A"));
            t->setItem(row, col, item);
        }
        if (r.value("id", r.value("host")) == selected)
            restore = row;
    }
    if (restore >= 0)
        t->selectRow(restore);
    t->setUpdatesEnabled(true);
}
QWidget *badge(const QString &text, const QString &tone = "green") {
    auto *l = label(text);
    l->setObjectName("badge");
    l->setProperty("tone", tone);
    l->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    return l;
}
bool save(const QString &path, const QByteArray &content, QString *error) {
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(content) != content.size() || !f.commit()) {
        *error = f.errorString();
        return false;
    }
    return true;
}
QComboBox *combo(const QStringList &list) {
    auto *c = new QComboBox;
    c->addItems(list);
    return c;
}
void populateJson(QTableWidget *t, const QJsonArray &rows, const QStringList &keys,
                  const QStringList &labels = {}) {
    if (!t)
        return;
    const auto selectedKey = t->currentRow() >= 0 && t->item(t->currentRow(), 0)
                                 ? t->item(t->currentRow(), 0)->data(Qt::UserRole)
                                 : QVariant();
    QSignalBlocker block(t);
    t->setUpdatesEnabled(false);
    if (!labels.isEmpty()) {
        t->setColumnCount(keys.size());
        t->setHorizontalHeaderLabels(labels);
    }
    t->setRowCount(int(rows.size()));
    int restore = -1;
    for (int row = 0; row < rows.size(); ++row) {
        const auto obj = rows[row].toObject();
        const QVariant rowKey = obj.contains("id")         ? obj.value("id").toVariant()
                                : obj.contains("identity") ? QVariant(obj.value("identity").toString())
                                : obj.contains("host")     ? QVariant(obj.value("host").toString())
                                                           : QVariant(obj.value(keys.value(0)).toVariant());
        for (int col = 0; col < keys.size(); ++col) {
            const auto &k = keys[col];
            const auto val = obj.value(k);
            const QString rawVal = val.toVariant().toString();
            QString text = rawVal;
            if (k == "time" || k == "last_seen" || k == "seen" || k == "created" || k == "sla_due" || k == "first_seen")
                text = rawVal.isEmpty() ? QStringLiteral("—") : (rawVal.contains('T') ? localTime(rawVal) : rawVal);
            else if (k == "severity" || k == "level")
                text = severityLabel(text);
            else if (k == "criticality")
                text = criticalityLabel(text);
            else if (k == "status")
                text = statusLabel(text);
            else if (k == "enabled")
                text = val.toVariant().toInt() ? QCoreApplication::translate("Window", "Включено")
                                               : QCoreApplication::translate("Window", "Выключено");
            else if (k == "revoked" || k == "managed")
                text = val.toVariant().toInt() ? QCoreApplication::translate("Window", "Да")
                                               : QCoreApplication::translate("Window", "Нет");
            else if ((k == "assignee" || k == "owner" || k == "tags" || k == "expires") && text.trimmed().isEmpty())
                text = QStringLiteral("—");
            auto *item = new QTableWidgetItem(text);
            item->setData(Qt::UserRole, rowKey);
            item->setData(Qt::UserRole + 1, obj);
            item->setToolTip(text);
            if (k == "severity" || k == "level" || k == "criticality")
                item->setForeground(pastelSeverityColor(rawVal.toLower()));
            else if (k == "status")
                item->setForeground(pastelStatusColor(rawVal.toLower()));
            else if (text == QStringLiteral("—"))
                item->setForeground(QColor("#6E708A"));
            t->setItem(row, col, item);
        }
        if (selectedKey.isValid() && rowKey == selectedKey)
            restore = row;
    }
    if (restore >= 0)
        t->selectRow(restore);
    t->setUpdatesEnabled(true);
}
QString maintenanceHelperScript(const QString &name) {
    const QDir appDir(QCoreApplication::applicationDirPath());
    const QStringList candidates{
        appDir.filePath("maintenance/" + name),
        appDir.filePath("../libexec/sentinel-siem/" + name),
        appDir.filePath("../lib/sentinel-siem/" + name),
        appDir.filePath("../share/doc/sentinel-siem/scripts/" + name),
    };
    for (const auto &c : candidates) {
        const QFileInfo info(c);
        if (info.isFile() && info.isReadable())
            return info.canonicalFilePath();
    }
    return {};
}
} // namespace

Window::Window(Store &s, bool demo)
    : store_(&s), demo_(demo), fleetMode_(false), authenticated_(true),
      localRepo_(std::make_unique<fleet::Repository>(s)),
      collector_(std::make_unique<Collector>(s, this)), scanner_(this),
      engines_(std::make_unique<Engines>(s, this)) {
    buildUi();
}

Window::Window(const QJsonObject &fleetConfig, QWidget *parent)
    : QMainWindow(parent), store_(nullptr), demo_(false), fleetMode_(true), authenticated_(false),
      rpcClient_(std::make_unique<fleet::RpcClient>(fleetConfig)), scanner_(this) {
    buildUi();
}

Window::~Window() = default;

void Window::callApi(const QString &method, const QJsonObject &params, RpcCallback callback) {
    if (fleetMode_ && rpcClient_) {
        rpcQueue_.append({method, params, std::move(callback)});
        pumpRpcQueue();
        return;
    }
    if (!localRepo_) {
        if (callback)
            callback({}, QCoreApplication::translate("Window", "Хранилище недоступно"));
        return;
    }
    QJsonObject res;
    QString err;
    try {
        res = localRepo_->dispatchLocalAdmin(method, params);
    } catch (const std::exception &e) {
        err = QString::fromUtf8(e.what());
    }
    if (callback)
        callback(res, err);
}

void Window::pumpRpcQueue() {
    if (!rpcClient_ || rpcClient_->busy() || rpcQueue_.isEmpty())
        return;
    auto req = rpcQueue_.takeFirst();
    rpcClient_->call(req.method, req.params, [this, cb = std::move(req.callback)](const QJsonObject &r, const QString &err) {
        if (cb)
            cb(r, err);
        else if (!err.isEmpty())
            notify(err, true);
        QTimer::singleShot(0, this, &Window::pumpRpcQueue);
    });
}

void Window::applyRolePermissions() {
    const bool isAdmin = !fleetMode_ || operatorRole_ == "admin";
    const bool isAnalyst = isAdmin || operatorRole_ == "analyst";
    for (auto *w : adminControls_)
        if (w)
            w->setEnabled(isAdmin);
    for (auto *w : analystControls_)
        if (w)
            w->setEnabled(isAnalyst);
}

void Window::buildUi() {
    const bool demo = demo_;
    setWindowTitle(fleetMode_
                       ? QCoreApplication::translate("Window", "Sentinel SIEM — Управление парком")
                       : QCoreApplication::translate("Window", "Sentinel SIEM — Панель безопасности"));
    setMinimumSize(1160, 780);
    resize(1600, 1020);
    setWindowIcon(QIcon(":/sentinel.svg"));
    const bool isEn = QLocale().language() == QLocale::English;

    auto *root = new QWidget;
    root->setObjectName("root");
    setCentralWidget(root);
    auto *outer = new QHBoxLayout(root);
    outer->setContentsMargins(18, 18, 18, 18);
    outer->setSpacing(12);

    // ==========================================
    // LEFT COLLAPSIBLE TWILIGHT-SLATE SIDEBAR
    // ==========================================
    sidebar_ = new QWidget;
    sidebar_->setObjectName("sidebar");
    sidebar_->setFixedWidth(246);
    auto *sl = new QVBoxLayout(sidebar_);
    sl->setContentsMargins(16, 20, 16, 18);
    sl->setSpacing(6);

    // Top operator profile block (circular avatar + uppercase name)
    profileBtn_ = button("", "profileBtn");
    profileBtn_->setFixedHeight(46);
    profileBtn_->setToolTip(QCoreApplication::translate("Window", "Открыть настройки и профиль"));
    auto *pRow = new QHBoxLayout(profileBtn_);
    pRow->setContentsMargins(6, 4, 6, 4);
    pRow->setSpacing(12);
    sidebarAvatar_ = label("SA", "sidebarAvatar");
    sidebarAvatar_->setAlignment(Qt::AlignCenter);
    sidebarAvatar_->setFixedSize(36, 36);
    pRow->addWidget(sidebarAvatar_, 0, Qt::AlignVCenter);
    profileTextWrap_ = new QWidget;
    auto *ptl = new QVBoxLayout(profileTextWrap_);
    ptl->setContentsMargins(0, 0, 0, 0);
    ptl->setSpacing(1);
    sidebarName_ = label("", "sidebarProfileName");
    sidebarRole_ = label("", "sidebarProfileRole");
    ptl->addWidget(sidebarName_);
    ptl->addWidget(sidebarRole_);
    pRow->addWidget(profileTextWrap_, 1);
    sl->addWidget(profileBtn_);
    connect(profileBtn_, &QPushButton::clicked, this, [this] { navigate(9); });
    sl->addSpacing(8);

    cmdPillBtn_ = button(QCoreApplication::translate("Window", "Поиск событий…"), "cmdPill");
    cmdPillBtn_->setFixedHeight(36);
    cmdPillBtn_->setIcon(icon(10, QColor("#8E90A6")));
    cmdPillBtn_->setIconSize(QSize(14, 14));
    auto *cmdLayout = new QHBoxLayout(cmdPillBtn_);
    cmdLayout->setContentsMargins(10, 4, 8, 4);
    cmdLayout->addStretch();
    auto *kBadge = label("Ctrl+K", "cmdKeyBadge");
    kBadge->setFixedHeight(22);
    kBadge->setAlignment(Qt::AlignCenter);
    kBadge->setAttribute(Qt::WA_TransparentForMouseEvents);
    cmdLayout->addWidget(kBadge, 0, Qt::AlignVCenter);
    sl->addWidget(cmdPillBtn_);
    sl->addSpacing(10);

    auto *navGroup = new QButtonGroup(this);
    navGroup->setExclusive(true);

    const QStringList names = {
        QCoreApplication::translate("Window", "Обзор"),
        QCoreApplication::translate("Window", "Оповещения"),
        QCoreApplication::translate("Window", "Инциденты"),
        QCoreApplication::translate("Window", "Аналитика и события"),
        QCoreApplication::translate("Window", "Активы"),
        QCoreApplication::translate("Window", "Правила и NGFW"),
        QCoreApplication::translate("Window", "Антивирус"),
        QCoreApplication::translate("Window", "Сетевой движок"),
        QCoreApplication::translate("Window", "Отчёты"),
        QCoreApplication::translate("Window", "Настройки"),
    };

    auto makeNavButton = [&](int pageIdx) -> QPushButton * {
        const QString upperTitle = names[pageIdx].toUpper();
        auto *b = button(upperTitle, "nav");
        b->setProperty("pageTitle", upperTitle);
        b->setIcon(icon(pageIdx, QColor("#8E90A6")));
        b->setIconSize(QSize(17, 17));
        b->setFixedHeight(36);
        b->setCheckable(true);
        b->setToolTip(names[pageIdx]);
        b->setAccessibleName(names[pageIdx]);
        if (pageIdx == 2 || pageIdx == 1) {
            auto *bl = new QHBoxLayout(b);
            bl->setContentsMargins(8, 0, 8, 0);
            bl->addStretch();
            auto *cnt = label("", "navBadge");
            cnt->setAttribute(Qt::WA_TransparentForMouseEvents);
            cnt->setFixedHeight(20);
            cnt->setMinimumWidth(22);
            cnt->setAlignment(Qt::AlignCenter);
            if (pageIdx == 1)
                cnt->setProperty("tone", "alert");
            cnt->hide();
            bl->addWidget(cnt, 0, Qt::AlignVCenter);
            if (pageIdx == 2)
                incidentNavBadge_ = cnt;
            else
                alertNavBadge_ = cnt;
        }
        navGroup->addButton(b, pageIdx);
        navByPage_[pageIdx] = b;
        connect(b, &QPushButton::clicked, this, [this, pageIdx] { navigate(pageIdx); });
        return b;
    };

    auto addSection = [&](const QString &titleText, const QList<int> &pages) {
        auto *sec = label(titleText, "navSection");
        sl->addWidget(sec);
        sidebarSectionLabels_ << sec;
        for (int pageIdx : pages)
            sl->addWidget(makeNavButton(pageIdx));
        sl->addSpacing(6);
    };

    addSection(isEn ? "MAIN" : "ОСНОВНОЕ", {0, 3, 2, 4});
    addSection(isEn ? "WORKSPACE" : "ЗАЩИТА", {5, 6, 7, 8, 1});

    sl->addStretch();
    sidebarStatusNote_ = label(
        QCoreApplication::translate("Window",
                                    "Мониторинг периметра, правила Sigma и сетевая телеметрия работают в фоне."),
        "sidebarStatusNote");
    sidebarStatusNote_->setWordWrap(true);
    sl->addWidget(sidebarStatusNote_);

    auto *div = new QFrame;
    div->setObjectName("sidebarDivider");
    sl->addWidget(div);

    // Preferences / Settings pinned at bottom-left matching reference screenshot
    sl->addWidget(makeNavButton(9));

    outer->addWidget(sidebar_);

    // Floating circular sidebar collapse toggle button between sidebar & main board
    auto *dockCol = new QVBoxLayout;
    dockCol->setContentsMargins(0, 22, 0, 0);
    dockToggleBtn_ = button("‹", "dockToggle");
    dockToggleBtn_->setFixedSize(28, 28);
    dockToggleBtn_->setToolTip(QCoreApplication::translate("Window", "Свернуть / развернуть боковую панель"));
    dockCol->addWidget(dockToggleBtn_);
    dockCol->addStretch();
    outer->addLayout(dockCol);
    connect(dockToggleBtn_, &QPushButton::clicked, this, [this] { setSidebarOpen(!sidebarExpanded_); });

    // ==========================================
    // RIGHT MAIN TWILIGHT-SLATE WORKSPACE BOARD
    // ==========================================
    surface_ = new QFrame;
    surface_->setObjectName("surface");
    auto *bl = new QVBoxLayout(surface_);
    bl->setContentsMargins(26, 20, 26, 16);
    bl->setSpacing(14);

    auto *heading = new QHBoxLayout;
    heading->setSpacing(10);
    auto *ht = new QVBoxLayout;
    ht->setSpacing(2);
    title_ = label(pageTitles()[0], "title");
    subtitle_ = label(pageSubtitles()[0], "subtitle");
    ht->addWidget(title_);
    ht->addWidget(subtitle_);
    heading->addLayout(ht);
    heading->addStretch();

    search_ = new QLineEdit;
    search_->setObjectName("globalSearch");
    search_->setPlaceholderText(QCoreApplication::translate("Window", "Поиск…   Ctrl+K"));
    search_->setMinimumWidth(190);
    search_->setMaximumWidth(235);
    search_->setFixedHeight(36);
    search_->addAction(icon(10, QColor("#8E90A6")), QLineEdit::LeadingPosition);
    heading->addWidget(search_);

    range_ = combo({QCoreApplication::translate("Window", "Последние 24 часа"),
                    QCoreApplication::translate("Window", "Последние 7 дней"),
                    QCoreApplication::translate("Window", "Последние 30 дней")});
    range_->setObjectName("periodSelector");
    range_->setFixedHeight(36);
    heading->addWidget(range_);

    auto *activityLog = button(QCoreApplication::translate("Window", "Журнал аудита"), "quietAction");
    activityLog->setFixedHeight(36);
    activityLog->setIcon(icon(8, QColor("#C8CADC")));
    activityLog->setIconSize(QSize(14, 14));
    activityLog->setToolTip(QCoreApplication::translate("Window", "Отчёты и журнал аудита действий"));
    connect(activityLog, &QPushButton::clicked, this, [this] { navigate(8); });
    heading->addWidget(activityLog);

    auto *importEventsBtn = button(QCoreApplication::translate("Window", "+  Импорт событий"), "darkPill");
    importEventsBtn->setFixedHeight(36);
    importEventsBtn->setToolTip(QCoreApplication::translate("Window", "Импорт журналов JSONL / Syslog / EVE"));
    connect(importEventsBtn, &QPushButton::clicked, this, &Window::importEvents);
    heading->addWidget(importEventsBtn);
    bl->addLayout(heading);

    notice_ = label("", "notice");
    notice_->setWordWrap(true);
    notice_->hide();
    bl->addWidget(notice_);

    stack_ = new QStackedWidget;
    stack_->addWidget(dashboard());
    stack_->addWidget(eventsPage(true));
    stack_->addWidget(incidentsPage());
    stack_->addWidget(eventsPage(false));
    stack_->addWidget(assetsPage());
    stack_->addWidget(rulesPage());
    stack_->addWidget(antivirusPage());
    stack_->addWidget(enginesPage());
    stack_->addWidget(reportsPage());
    stack_->addWidget(settingsPage());
    bl->addWidget(stack_, 1);

    auto *bottom = new QHBoxLayout;
    bottom->setContentsMargins(2, 2, 2, 2);
    footer_ = label(fleetMode_
                        ? QCoreApplication::translate("Window", "●  mTLS Fleet · подключение к серверу…")
                        : (demo ? QCoreApplication::translate("Window", "●  Демо · изолированный режим")
                                : QCoreApplication::translate("Window", "●  PostgreSQL · локальное рабочее пространство")),
                    "workspaceStatus");
    footer_->setMinimumHeight(18);
    bottom->addWidget(footer_);
    bottom->addStretch();
    bottom->addWidget(
        label(QCoreApplication::translate("Window", "Sentinel SIEM  0.4.0  ·  Единая панель безопасности"),
              "workspaceStatus"));
    bl->addLayout(bottom);

    outer->addWidget(surface_, 1);

    frostApplyTimer_.setSingleShot(true);
    frostApplyTimer_.setInterval(70);
    connect(&frostApplyTimer_, &QTimer::timeout, this,
            [this] { applyFrostOpacity(!frostSlider_ || !frostSlider_->isSliderDown()); });

    connect(cmdPillBtn_, &QPushButton::clicked, this, [this] {
        search_->setFocus();
        search_->selectAll();
    });
    searchDebounce_.setSingleShot(true);
    searchDebounce_.setInterval(250);
    connect(search_, &QLineEdit::textChanged, this, [this] { searchDebounce_.start(); });
    connect(&searchDebounce_, &QTimer::timeout, this, [this] {
        eventPage_[0] = eventPage_[1] = 0;
        dirty_ = true;
        refreshData();
    });
    connect(search_, &QLineEdit::returnPressed, this, [this] { navigate(3); });
    connect(range_, qOverload<int>(&QComboBox::currentIndexChanged), this, [this](int idx) {
        if (idx >= 0 && idx < periodButtons_.size())
            periodButtons_[idx]->setChecked(true);
        eventPage_[0] = eventPage_[1] = 0;
        dirty_ = true;
        refreshData();
    });
    auto *shortcut = new QShortcut(QKeySequence("Ctrl+K"), this);
    connect(shortcut, &QShortcut::activated, search_, qOverload<>(&QLineEdit::setFocus));
    if (store_)
        connect(store_, &Store::changed, this, [this] { dirty_ = true; });
    if (collector_)
        connect(collector_.get(), &Collector::error, this, [this](const QString &e) { notify(e, true); });
    if (engines_)
        connect(engines_.get(), &Engines::changed, this, &Window::refreshEngines);
    connect(&scanner_, &Scanner::finished, this, [this](const ScanResult &r) {
        scanFindings_ = r.findings;
        findings_->setRowCount(int(r.findings.size()));
        for (int i = 0; i < r.findings.size(); ++i) {
            auto f = r.findings[i];
            findings_->setItem(i, 0, new QTableWidgetItem(f.path));
            findings_->setItem(i, 1, new QTableWidgetItem(f.signature));
            findings_->setItem(i, 2, new QTableWidgetItem(f.sha256));
            if (store_) {
                Event e;
                e.source = QCoreApplication::translate("Window", "Антивирус");
                e.host = QHostInfo::localHostName();
                e.category = "malware";
                e.severity = "high";
                e.message = "malware · " + f.signature + " · " + f.path;
                store_->ingest(e);
            }
        }
        auto text =
            QString(QCoreApplication::translate("Window",
                                                "%1 · Проверено: %2 · Обнаружено: %3 · Пропущено: %4\n%5"))
                .arg(r.cancelled ? QCoreApplication::translate("Window", "Отменено")
                                 : QCoreApplication::translate("Window", "Проверка завершена"))
                .arg(r.scanned)
                .arg(r.findings.size())
                .arg(r.skipped)
                .arg(r.clamUsed
                         ? QCoreApplication::translate("Window", "ClamAV + локальные сигнатуры")
                         : QCoreApplication::translate(
                               "Window",
                               "EICAR + локальные SHA-256. ClamAV недоступен; это ограниченная проверка."));
        if (!r.errors.isEmpty())
            text += QCoreApplication::translate("Window", "\nОшибки: ") + r.errors.join('\n');
        scanStatus_->setText(text);
        if (store_)
            store_->audit("antivirus.scan", text);
        dirty_ = true;
    });
    watchDebounce_.setSingleShot(true);
    watchDebounce_.setInterval(2000);
    connect(&watcher_, &QFileSystemWatcher::directoryChanged, this, [this] { watchDebounce_.start(); });
    connect(&watchDebounce_, &QTimer::timeout, this, [this] {
        if (!watchScan_->isChecked())
            return;
        if (scanner_.busy()) {
            watchDebounce_.start();
            return;
        }
        scan();
    });
    refresh_.setInterval(700);
    connect(&refresh_, &QTimer::timeout, this, [this] {
        if (dirty_)
            refreshData();
    });
    refresh_.start();
    externalRefresh_.setInterval(5000);
    connect(&externalRefresh_, &QTimer::timeout, this, [this] {
        if (!demo_ && isVisible() && isActiveWindow())
            dirty_ = true;
    });
    externalRefresh_.start();
    for (const auto &entry :
         QList<QPair<QString, int>>{{"Ctrl+1", 0}, {"Ctrl+2", 2}, {"Ctrl+3", 3}, {"Ctrl+4", 5}}) {
        auto *key = new QShortcut(QKeySequence(entry.first), this);
        connect(key, &QShortcut::activated, this, [this, entry] { navigate(entry.second); });
    }
    auto *reload = new QShortcut(QKeySequence("F5"), this);
    connect(reload, &QShortcut::activated, this, [this] {
        refreshData();
        refreshEngines();
    });
    search_->setClearButtonEnabled(true);
    search_->setToolTip(QCoreApplication::translate(
        "Window", "Поиск по событиям, инцидентам и активам · Ctrl+K. Enter — открыть события."));

    const QString initialAccent =
        qApp->property("themeOverride").isValid()
            ? normalizeAccent(qApp->property("themeOverride").toString())
            : normalizeAccent(settings_.value("ui/accent", "coral").toString());
    const int initialFrost = qBound(40, settings_.value("ui/frost", 85).toInt(), 100);
    applyAppearance(initialAccent, initialFrost);
    setSidebarOpen(demo_ ? true : settings_.value("ui/expandedNav", true).toBool());
    syncProfileLabels();
    applyRolePermissions();
    navigate(0);
    if (engines_) {
        refreshEngines();
        if (!demo_ && collector_ && settings_.value("collector/enabled", false).toBool())
            startCollector();
        if (!qApp->property("enginesDisabled").toBool()) {
            engines_->startVppMonitoring(settings_.value("vpp/socket", "/run/vpp/cli.sock").toString(), 15000);
            QTimer::singleShot(800, this, &Window::autoStartEngines);
        }
    }
}

QWidget *Window::dashboard() {
    auto *page = new QWidget;
    page->setObjectName("dashboard");
    auto *layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(12);

    // ==========================================
    // ROW 1: FULL-WIDTH INTERACTIVE PERIMETER WORLD MAP
    // ==========================================
    auto *heroCard = new QFrame;
    heroCard->setObjectName("heroCard");
    heroCard->setMinimumHeight(246);
    auto *heroLayout = new QVBoxLayout(heroCard);
    heroLayout->setContentsMargins(20, 12, 20, 10);
    heroLayout->setSpacing(4);

    auto *mapHead = new QHBoxLayout;
    mapHead->setSpacing(12);
    mapHead->addWidget(label(QCoreApplication::translate("Window", "КАРТА ПЕРИМЕТРА"), "cardTitle"));

    auto *filterCap = new QFrame;
    filterCap->setObjectName("mapFilterCapsule");
    auto *fcl = new QHBoxLayout(filterCap);
    fcl->setContentsMargins(2, 2, 2, 2);
    fcl->setSpacing(2);
    auto *mfGroup = new QButtonGroup(this);
    mfGroup->setExclusive(true);
    const QList<QPair<QString, QString>> mapFilters = {
        {QCoreApplication::translate("Window", "Все"), "all"},
        {QCoreApplication::translate("Window", "Угрозы"), "threats"},
        {QCoreApplication::translate("Window", "Узлы"), "hosts"},
        {QCoreApplication::translate("Window", "Потоки"), "flows"},
    };
    for (int fi = 0; fi < mapFilters.size(); ++fi) {
        auto *fb = button(mapFilters[fi].first, "mapFilterBtn");
        fb->setFixedHeight(24);
        fb->setCheckable(true);
        fb->setChecked(fi == 0);
        mfGroup->addButton(fb, fi);
        fcl->addWidget(fb);
        connect(fb, &QPushButton::clicked, this, [this, cat = mapFilters[fi].second] {
            if (threatMap_)
                threatMap_->setCategoryFilter(cat);
        });
    }
    mapHead->addWidget(filterCap);
    mapHead->addStretch();

    heroStatusPill_ = label(
        QCoreApplication::translate("Window", "●  Мониторинг периметра · готов"), "heroStatusPill");
    heroStatusPill_->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
    mapHead->addWidget(heroStatusPill_);
    heroLayout->addLayout(mapHead);

    threatMap_ = new WorldThreatMapWidget;
    threatMap_->setMinimumHeight(198);
    auto *mapOverlay = new QVBoxLayout(threatMap_);
    mapOverlay->setContentsMargins(0, 0, 6, 2);
    mapOverlay->addStretch();
    auto *zoomRow = new QHBoxLayout;
    zoomRow->setSpacing(4);
    zoomRow->addStretch();
    auto *zoomOutBtn = button("−", "mapZoomBtn");
    zoomOutBtn->setFixedSize(26, 26);
    zoomOutBtn->setToolTip(QCoreApplication::translate("Window", "Уменьшить масштаб"));
    auto *zoomResetBtn = button("↺", "mapZoomBtn");
    zoomResetBtn->setFixedSize(26, 26);
    zoomResetBtn->setToolTip(QCoreApplication::translate("Window", "Сбросить масштаб"));
    auto *zoomInBtn = button("+", "mapZoomBtn");
    zoomInBtn->setFixedSize(26, 26);
    zoomInBtn->setToolTip(QCoreApplication::translate("Window", "Увеличить масштаб"));
    connect(zoomOutBtn, &QPushButton::clicked, threatMap_, &WorldThreatMapWidget::zoomOut);
    connect(zoomResetBtn, &QPushButton::clicked, threatMap_, &WorldThreatMapWidget::resetView);
    connect(zoomInBtn, &QPushButton::clicked, threatMap_, &WorldThreatMapWidget::zoomIn);
    zoomRow->addWidget(zoomOutBtn);
    zoomRow->addWidget(zoomResetBtn);
    zoomRow->addWidget(zoomInBtn);
    mapOverlay->addLayout(zoomRow);

    connect(threatMap_, &WorldThreatMapWidget::nodeActivated, this,
            [this](int targetPage, const QString &filter) {
                if (search_ && !filter.isEmpty())
                    search_->setText(filter);
                else if (search_ && targetPage != 3)
                    search_->clear();
                navigate(targetPage);
            });
    heroLayout->addWidget(threatMap_, 1);
    layout->addWidget(heroCard);

    // ==========================================
    // ROW 2: ICONIC ASYMMETRIC BENTO (Left 47% Wave Card / Right 53% Bars + 2 Ring KPI Cards)
    // ==========================================
    auto *bentoRow = new QHBoxLayout;
    bentoRow->setSpacing(12);

    // Left: STATS card with smooth dual-layer wave + VIEW DETAILS pill button
    auto *chartCard = new QFrame;
    chartCard->setObjectName("chartCard");
    chartCard->setMinimumHeight(312);
    chartCard->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto *cl = new QVBoxLayout(chartCard);
    cl->setContentsMargins(0, 0, 0, 0);
    cl->setSpacing(0);

    auto *chHeaderWrap = new QWidget;
    auto *chHeadCol = new QVBoxLayout(chHeaderWrap);
    chHeadCol->setContentsMargins(20, 14, 18, 4);
    chHeadCol->setSpacing(5);
    chHeadCol->addWidget(label(QCoreApplication::translate("Window", "СТАТИСТИКА"), "cardTitle"));

    heroDesc_ = label(
        QCoreApplication::translate(
            "Window", "Непрерывная нормализация событий, правила Sigma и телеметрия сети активны."),
        "heroDesc");
    heroDesc_->setWordWrap(true);
    chHeadCol->addWidget(heroDesc_);
    cl->addWidget(chHeaderWrap);

    chart_ = new Chart;
    chart_->setMinimumHeight(185);
    auto *chartOverlay = new QVBoxLayout(chart_);
    chartOverlay->setContentsMargins(18, 8, 18, 14);
    chartOverlay->addStretch();
    auto *ctaRow = new QHBoxLayout;
    ctaRow->addStretch();
    auto *viewDetailsBtn = button(QCoreApplication::translate("Window", "ПОДРОБНЕЕ  →"), "viewDetailsBtn");
    viewDetailsBtn->setFixedHeight(30);
    connect(viewDetailsBtn, &QPushButton::clicked, this, [this] { navigate(3); });
    ctaRow->addWidget(viewDetailsBtn);
    chartOverlay->addLayout(ctaRow);
    cl->addWidget(chart_, 1);

    bentoRow->addWidget(chartCard, 47);

    // Right column: Top horizontal Ring + Bars card, Bottom split 2 square Ring KPI cards
    auto *rightCol = new QVBoxLayout;
    rightCol->setSpacing(12);

    auto *topStatCard = new QFrame;
    topStatCard->setObjectName("kpiCard");
    topStatCard->setMinimumHeight(150);
    topStatCard->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto *tsl = new QHBoxLayout(topStatCard);
    tsl->setContentsMargins(20, 14, 20, 14);
    tsl->setSpacing(14);

    auto *tsLeft = new QVBoxLayout;
    tsLeft->setSpacing(2);
    ringTop_ = new RingGaugeWidget;
    tsLeft->addWidget(ringTop_, 0, Qt::AlignLeft);
    tsLeft->addStretch();
    QLabel *m0 = label("0", "kpiBigNum");
    tsLeft->addWidget(m0);
    tsLeft->addWidget(label(QCoreApplication::translate("Window", "СОБЫТИЯ ЗА ПЕРИОД"), "kpiToneRose"));
    highEvents_ = label(QString(QCoreApplication::translate("Window", "Критичных: %1")).arg(0), "cardSub");
    tsLeft->addWidget(highEvents_);
    tsl->addLayout(tsLeft, 44);

    vBars_ = new VerticalBarsWidget;
    vBars_->setMinimumHeight(110);
    tsl->addWidget(vBars_, 56);
    rightCol->addWidget(topStatCard, 1);

    auto *bottomKpiRow = new QHBoxLayout;
    bottomKpiRow->setSpacing(12);

    // Blue Ring Card (Active Hosts -> Assets)
    auto *blueCard = button("", "kpiCardButton");
    blueCard->setMinimumHeight(150);
    blueCard->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto *blCol = new QVBoxLayout(blueCard);
    blCol->setContentsMargins(20, 14, 20, 14);
    blCol->setSpacing(2);
    ringBlue_ = new RingGaugeWidget;
    ringBlue_->setRingColor(QColor("#539BE6"));
    ringBlue_->setProgress(0.68);
    ringBlue_->setAttribute(Qt::WA_TransparentForMouseEvents);
    blCol->addWidget(ringBlue_, 0, Qt::AlignLeft);
    blCol->addStretch();
    assetCount_ = label("0", "kpiBigNum");
    assetCount_->setAttribute(Qt::WA_TransparentForMouseEvents);
    blCol->addWidget(assetCount_);
    auto *blueTone = label(QCoreApplication::translate("Window", "АКТИВНЫЕ УЗЛЫ"), "kpiToneBlue");
    blueTone->setAttribute(Qt::WA_TransparentForMouseEvents);
    blCol->addWidget(blueTone);
    QLabel *m3 = label(QString(QCoreApplication::translate("Window", "Источников: %1")).arg(0), "cardSub");
    m3->setAttribute(Qt::WA_TransparentForMouseEvents);
    blCol->addWidget(m3);
    connect(blueCard, &QPushButton::clicked, this, [this] { navigate(4); });
    bottomKpiRow->addWidget(blueCard, 1);

    // Violet Ring Card (Open Incidents -> Incidents)
    auto *violetCard = button("", "kpiCardButton");
    violetCard->setMinimumHeight(150);
    violetCard->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto *vlCol = new QVBoxLayout(violetCard);
    vlCol->setContentsMargins(20, 14, 20, 14);
    vlCol->setSpacing(2);
    ringViolet_ = new RingGaugeWidget;
    ringViolet_->setRingColor(QColor("#947AE6"));
    ringViolet_->setProgress(0.42);
    ringViolet_->setAttribute(Qt::WA_TransparentForMouseEvents);
    vlCol->addWidget(ringViolet_, 0, Qt::AlignLeft);
    vlCol->addStretch();
    QLabel *m1 = label("0", "kpiBigNum");
    m1->setAttribute(Qt::WA_TransparentForMouseEvents);
    vlCol->addWidget(m1);
    auto *violetTone = label(QCoreApplication::translate("Window", "ИНЦИДЕНТЫ"), "kpiToneViolet");
    violetTone->setAttribute(Qt::WA_TransparentForMouseEvents);
    vlCol->addWidget(violetTone);
    focusIncidents_ = label("0", "cardSub");
    focusIncidents_->setAttribute(Qt::WA_TransparentForMouseEvents);
    vlCol->addWidget(focusIncidents_);
    connect(violetCard, &QPushButton::clicked, this, [this] { navigate(2); });
    bottomKpiRow->addWidget(violetCard, 1);

    rightCol->addLayout(bottomKpiRow, 1);
    bentoRow->addLayout(rightCol, 53);
    layout->addLayout(bentoRow);

    // ==========================================
    // ROW 3: CLASSIC STACKED HATCHED BAR CHART (65%) + NETWORK ENGINE CARD (35%)
    // ==========================================
    sparklines_.clear();
    moduleStates_.clear();
    for (int i = 0; i < 4; ++i)
        moduleStates_ << label("—", "tileSub");

    auto *analyticsRow = new QHBoxLayout;
    analyticsRow->setSpacing(12);

    auto *barChartCard = new QFrame;
    barChartCard->setObjectName("chartCard");
    barChartCard->setMinimumHeight(264);
    auto *bcl = new QVBoxLayout(barChartCard);
    bcl->setContentsMargins(20, 14, 20, 12);
    bcl->setSpacing(8);

    auto *chHead = new QHBoxLayout;
    chHead->setSpacing(10);
    auto *chTitleCol = new QVBoxLayout;
    chTitleCol->setSpacing(4);
    chTitleCol->addWidget(label(QCoreApplication::translate("Window", "Динамика событий безопасности"), "cardTitle"));
    auto *legRow = new QHBoxLayout;
    legRow->setSpacing(8);
    auto *dotThreat = label("", nullptr);
    dotThreat->setObjectName("legendAccentDot");
    dotThreat->setFixedSize(9, 9);
    dotThreat->setStyleSheet("background:" + accentColor(accentName_).name() + ";border-radius:4px;");
    auto *dotSys = label("", nullptr);
    dotSys->setFixedSize(9, 9);
    dotSys->setStyleSheet("background:#42445C;border-radius:4px;");
    legRow->addWidget(dotThreat);
    legRow->addWidget(label(QCoreApplication::translate("Window", "Сетевые и угрозы"), "cardSub"));
    legRow->addSpacing(8);
    legRow->addWidget(dotSys);
    legRow->addWidget(label(QCoreApplication::translate("Window", "Системные журналы"), "cardSub"));
    legRow->addStretch();
    chTitleCol->addLayout(legRow);
    chHead->addLayout(chTitleCol);
    chHead->addStretch();

    auto *seg = new QFrame;
    seg->setObjectName("segCapsule");
    seg->setFixedHeight(34);
    auto *segl = new QHBoxLayout(seg);
    segl->setContentsMargins(3, 3, 3, 3);
    segl->setSpacing(2);
    auto *pGroup = new QButtonGroup(this);
    pGroup->setExclusive(true);
    periodButtons_.clear();
    const QStringList pNames = {QCoreApplication::translate("Window", "24 часа"),
                                QCoreApplication::translate("Window", "7 дней"),
                                QCoreApplication::translate("Window", "30 дней")};
    for (int idx = 0; idx < pNames.size(); ++idx) {
        auto *pb = button(pNames[idx], "segBtn");
        pb->setFixedHeight(26);
        pb->setCheckable(true);
        pb->setChecked(idx == 0);
        pGroup->addButton(pb, idx);
        periodButtons_ << pb;
        segl->addWidget(pb);
        connect(pb, &QPushButton::clicked, this, [this, idx] { range_->setCurrentIndex(idx); });
    }
    chHead->addWidget(seg, 0, Qt::AlignVCenter);

    auto *recordBtn = button(QCoreApplication::translate("Window", "+  Импорт"), "darkPill");
    recordBtn->setFixedHeight(34);
    connect(recordBtn, &QPushButton::clicked, this, &Window::importEvents);
    chHead->addWidget(recordBtn, 0, Qt::AlignVCenter);
    bcl->addLayout(chHead);

    barChart_ = new StackedBarChart;
    barChart_->setMinimumHeight(186);
    bcl->addWidget(barChart_, 1);
    analyticsRow->addWidget(barChartCard, 65);

    QVBoxLayout *netCardLayout = nullptr;
    auto *netCard = card(&netCardLayout);
    netCardLayout->setContentsMargins(18, 14, 18, 14);
    netCardLayout->setSpacing(8);
    auto *netHead = new QHBoxLayout;
    auto *ntCol = new QVBoxLayout;
    ntCol->setSpacing(1);
    ntCol->addWidget(label(QCoreApplication::translate("Window", "СЕТЕВОЙ ДВИЖОК"), "cardTitle"));
    ntCol->addWidget(label("DPDK + FD.io VPP", "cardSub"));
    netHead->addLayout(ntCol);
    netHead->addStretch();
    auto *netGo = button("↗", "cardArrow");
    connect(netGo, &QPushButton::clicked, this, [this] { navigate(7); });
    netHead->addWidget(netGo);
    netCardLayout->addLayout(netHead);

    auto *badgesRow = new QHBoxLayout;
    badgesRow->setSpacing(6);
    dpdkBadge_ = label(QCoreApplication::translate("Window", "DPDK · стоп"), "engineBadge");
    vppBadge_ = label(QCoreApplication::translate("Window", "VPP · нет связи"), "engineBadge");
    badgesRow->addWidget(dpdkBadge_);
    badgesRow->addWidget(vppBadge_);
    badgesRow->addStretch();
    netCardLayout->addLayout(badgesRow);

    auto addNetRow = [&](const QString &cap, QLabel **valOut) {
        auto *r = new QHBoxLayout;
        r->addWidget(label(cap, "muted"));
        r->addStretch();
        *valOut = label("—", "stripValue");
        r->addWidget(*valOut);
        netCardLayout->addLayout(r);
    };
    addNetRow(QCoreApplication::translate("Window", "Пакетов обработано"), &dpdkPackets_);
    addNetRow(QCoreApplication::translate("Window", "Объём трафика"), &dpdkBytes_);
    addNetRow(QCoreApplication::translate("Window", "Отброшено по политике"), &dpdkDrops_);
    auto *dpdkStateRow = new QHBoxLayout;
    dpdkStateRow->addWidget(label(QCoreApplication::translate("Window", "Режим сенсора"), "muted"));
    dpdkStateRow->addStretch();
    dpdkStateRow->addWidget(moduleStates_[1]);
    netCardLayout->addLayout(dpdkStateRow);
    netCardLayout->addStretch();
    analyticsRow->addWidget(netCard, 35);

    layout->addLayout(analyticsRow);

    // ==========================================
    // ROW 4: FULL-WIDTH RECENT INCIDENTS TABLE + QUICK ACTION TILES
    // ==========================================
    QVBoxLayout *incCardLayout = nullptr;
    auto *incCard = card(&incCardLayout);
    incCardLayout->setContentsMargins(20, 14, 20, 14);
    incCardLayout->setSpacing(10);
    auto *incHead = new QHBoxLayout;
    incHead->addWidget(label(QCoreApplication::translate("Window", "ПОСЛЕДНИЕ ИНЦИДЕНТЫ"), "cardTitle"));
    incHead->addStretch();

    QLabel *m2 = label("0", "muted");
    auto *qLabel = label(QCoreApplication::translate("Window", "Карантин:"), "muted");
    incHead->addWidget(qLabel);
    incHead->addWidget(m2);
    incHead->addSpacing(10);
    auto *openIncGo = button("↗", "cardArrow");
    connect(openIncGo, &QPushButton::clicked, this, [this] { navigate(2); });
    incHead->addWidget(openIncGo);
    incCardLayout->addLayout(incHead);

    latest_ = table({QCoreApplication::translate("Window", "Угроза"),
                     QCoreApplication::translate("Window", "Узел"),
                     QCoreApplication::translate("Window", "Время"),
                     QCoreApplication::translate("Window", "Приоритет"),
                     QCoreApplication::translate("Window", "Статус")});
    latest_->setObjectName("recentTable");
    latest_->horizontalHeader()->show();
    latest_->horizontalHeader()->setStretchLastSection(false);
    latest_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    latest_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Fixed);
    latest_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Fixed);
    latest_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Fixed);
    latest_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Fixed);
    latest_->setColumnWidth(1, 150);
    latest_->setColumnWidth(2, 160);
    latest_->setColumnWidth(3, 130);
    latest_->setColumnWidth(4, 115);
    latest_->verticalHeader()->setDefaultSectionSize(34);
    latest_->setMinimumHeight(208);
    latest_->setMaximumHeight(214);
    latest_->setAlternatingRowColors(false);
    connect(latest_, &QTableWidget::cellDoubleClicked, this, [this](int, int) { navigate(2); });
    incCardLayout->addWidget(latest_);

    auto *quickRow = new QHBoxLayout;
    quickRow->setSpacing(12);
    auto addCompactAction = [&](int icoIdx, const QString &titleText, QLabel *subLbl, auto onClick) {
        auto *tile = button("", "actionTile");
        tile->setFixedHeight(56);
        tile->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        auto *tl = new QHBoxLayout(tile);
        tl->setContentsMargins(10, 9, 16, 9);
        tl->setSpacing(12);
        auto *ico = circleIcon(icoIdx, QColor("#DCE0F2"));
        ico->setFixedSize(36, 36);
        ico->setAttribute(Qt::WA_TransparentForMouseEvents);
        tl->addWidget(ico, 0, Qt::AlignVCenter);
        auto *col = new QVBoxLayout;
        col->setContentsMargins(0, 0, 0, 0);
        col->setSpacing(2);
        auto *t = label(titleText, "tileTitle");
        t->setAttribute(Qt::WA_TransparentForMouseEvents);
        subLbl->setAttribute(Qt::WA_TransparentForMouseEvents);
        col->addWidget(t);
        col->addWidget(subLbl);
        tl->addLayout(col, 1);
        connect(tile, &QPushButton::clicked, this, onClick);
        quickRow->addWidget(tile, 1);
    };
    addCompactAction(5, QCoreApplication::translate("Window", "Политика NGFW"), moduleStates_[3],
                     [this] { navigate(5); });
    addCompactAction(6, QCoreApplication::translate("Window", "Антивирус"), moduleStates_[0],
                     [this] { navigate(6); });
    addCompactAction(3, QCoreApplication::translate("Window", "Корреляция"), moduleStates_[2],
                     [this] { navigate(5); });
    addCompactAction(9, QCoreApplication::translate("Window", "Резервная копия"),
                     label(QCoreApplication::translate("Window", "PKI и дамп БД"), "tileSub"),
                     [this] { MaintenanceDialog(this).exec(); });
    incCardLayout->addLayout(quickRow);
    layout->addWidget(incCard);

    metrics_.clear();
    metrics_ << m0 << m1 << m2 << m3;
    return scrollArea(page);
}
QWidget *Window::eventsPage(bool alerts) {
    QVBoxLayout *l;
    auto *page = card(&l);
    auto *toolbar = new QHBoxLayout;
    toolbar->addWidget(label(alerts ? QCoreApplication::translate("Window", "Высокий и критический приоритет")
                                    : QCoreApplication::translate("Window", "Журнал событий"),
                             "cardTitle"));
    toolbar->addStretch();
    if (!alerts) {
        auto *filterBar = new QHBoxLayout;
        filterBar->setSpacing(8);
        eventHostFilter_ = new QLineEdit;
        eventHostFilter_->setPlaceholderText(QCoreApplication::translate("Window", "Узел / имя ПК…"));
        eventCodeFilter_ = new QLineEdit;
        eventCodeFilter_->setPlaceholderText(QCoreApplication::translate("Window", "Код события / EventID…"));
        eventUserFilter_ = new QLineEdit;
        eventUserFilter_->setPlaceholderText(QCoreApplication::translate("Window", "Пользователь…"));
        for (auto *f : {eventHostFilter_, eventCodeFilter_, eventUserFilter_}) {
            f->setClearButtonEnabled(true);
            filterBar->addWidget(f);
            connect(f, &QLineEdit::textChanged, this, [this] { searchDebounce_.start(); });
        }
        l->addLayout(filterBar);

        severity_ = new QComboBox;
        severity_->addItem(QCoreApplication::translate("Window", "Все приоритеты"), QString());
        severity_->addItem(severityLabel("critical"), QStringLiteral("critical"));
        severity_->addItem(severityLabel("high"), QStringLiteral("high"));
        severity_->addItem(severityLabel("medium"), QStringLiteral("medium"));
        severity_->addItem(severityLabel("low"), QStringLiteral("low"));
        severity_->addItem(severityLabel("info"), QStringLiteral("info"));
        toolbar->addWidget(severity_);
        connect(severity_, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] {
            eventPage_[0] = 0;
            dirty_ = true;
            refreshData();
        });
        if (collector_) {
            auto *load = button(QCoreApplication::translate("Window", "Импорт журналов"));
            toolbar->addWidget(load);
            connect(load, &QPushButton::clicked, this, &Window::importEvents);
        }
    }
    auto *exportBtn = button(QCoreApplication::translate("Window", "Экспорт страницы CSV"));
    toolbar->addWidget(exportBtn);
    connect(exportBtn, &QPushButton::clicked, this, &Window::exportEvents);
    l->addLayout(toolbar);
    auto *t = table({"ID", QCoreApplication::translate("Window", "Время"),
                     QCoreApplication::translate("Window", "Источник"),
                     QCoreApplication::translate("Window", "Узел"),
                     QCoreApplication::translate("Window", "Приоритет"),
                     QCoreApplication::translate("Window", "Сообщение")});
    t->setColumnWidth(0, 65);
    t->setColumnWidth(1, 170);
    t->setColumnWidth(2, 155);
    t->setColumnWidth(3, 160);
    t->setColumnWidth(4, 145);
    l->addWidget(t, 1);
    const int slot = alerts ? 1 : 0;
    auto *paging = new QHBoxLayout;
    pageLabels_[slot] = label("", "muted");
    previousPage_[slot] = button(QCoreApplication::translate("Window", "← Новее"));
    nextPage_[slot] = button(QCoreApplication::translate("Window", "Старее →"));
    paging->addWidget(pageLabels_[slot]);
    paging->addStretch();
    paging->addWidget(previousPage_[slot]);
    paging->addWidget(nextPage_[slot]);
    l->addLayout(paging);
    connect(previousPage_[slot], &QPushButton::clicked, this, [this, slot] {
        eventPage_[slot] = qMax(0, eventPage_[slot] - 1);
        refreshData();
    });
    connect(nextPage_[slot], &QPushButton::clicked, this, [this, slot] {
        ++eventPage_[slot];
        refreshData();
    });
    if (alerts)
        alerts_ = t;
    else
        events_ = t;
    connect(t, &QTableWidget::cellDoubleClicked, this, [this, t](int, int) { eventDialog(t); });
    return page;
}
QWidget *Window::incidentsPage() {
    QVBoxLayout *l;
    auto *page = card(&l);
    auto *bar = new QHBoxLayout;
    auto *incQueueTitle = label(QCoreApplication::translate("Window", "Очередь расследований и реагирования SOAR"), "cardTitle");
    bar->addWidget(incQueueTitle);
    l->addLayout(bar);
    auto *btnBar = new QHBoxLayout;
    btnBar->setSpacing(8);
    auto *isoBtn = button(QCoreApplication::translate("Window", "Изолировать узел"), "danger");
    auto *unisoBtn = button(QCoreApplication::translate("Window", "Снять изоляцию"));
    auto *triageBtn = button(QCoreApplication::translate("Window", "Собрать триаж"));
    auto *blockBtn = button(QCoreApplication::translate("Window", "Заблокировать IP…"));
    auto *open = button(QCoreApplication::translate("Window", "Карточка и таймлайн…"), "primary");
    for (auto *b : {isoBtn, unisoBtn, triageBtn, blockBtn, open}) {
        btnBar->addWidget(b);
        analystControls_ << b;
    }
    btnBar->addStretch();
    l->addLayout(btnBar);
    connect(open, &QPushButton::clicked, this, &Window::incidentDialog);
    connect(isoBtn, &QPushButton::clicked, this, [this] {
        const auto obj = selectedObject(incidents_);
        const QString host = obj.value("host").toString();
        if (host.isEmpty()) {
            notify(QCoreApplication::translate("Window", "Выберите инцидент"));
            return;
        }
        callApi("devices.list", {{"search", host}, {"limit", 10}}, [this, host](const QJsonObject &r, const QString &err) {
            if (!err.isEmpty()) {
                notify(err, true);
                return;
            }
            for (const auto &v : r.value("rows").toArray()) {
                const auto dev = v.toObject();
                if (dev.value("hostname").toString().compare(host, Qt::CaseInsensitive) == 0) {
                    if (QMessageBox::question(
                            this, QCoreApplication::translate("Window", "Изоляция узла"),
                            QString(QCoreApplication::translate("Window", "Изолировать узел %1 от сети (оставить только канал mTLS)?")).arg(host)) ==
                        QMessageBox::Yes) {
                        callApi("commands.isolate",
                                {{"identity", dev.value("identity").toString()},
                                 {"reason", QCoreApplication::translate("Window", "Изоляция по инциденту")}},
                                [this](const QJsonObject &, const QString &ce) {
                                    notify(ce.isEmpty() ? QCoreApplication::translate("Window", "Команда изоляции поставлена в очередь агенту") : ce,
                                           !ce.isEmpty());
                                    refreshData();
                                });
                    }
                    return;
                }
            }
            notify(QCoreApplication::translate("Window", "На этом узле не найден зарегистрированный агент Fleet"), true);
        });
    });
    connect(unisoBtn, &QPushButton::clicked, this, [this] {
        const auto obj = selectedObject(incidents_);
        const QString host = obj.value("host").toString();
        if (host.isEmpty())
            return;
        callApi("devices.list", {{"search", host}, {"limit", 10}}, [this, host](const QJsonObject &r, const QString &err) {
            if (!err.isEmpty()) {
                notify(err, true);
                return;
            }
            for (const auto &v : r.value("rows").toArray()) {
                const auto dev = v.toObject();
                if (dev.value("hostname").toString().compare(host, Qt::CaseInsensitive) == 0) {
                    callApi("commands.unisolate", {{"identity", dev.value("identity").toString()}},
                            [this](const QJsonObject &, const QString &ce) {
                                notify(ce.isEmpty() ? QCoreApplication::translate("Window", "Снятие изоляции отправлено агенту") : ce,
                                       !ce.isEmpty());
                                refreshData();
                            });
                    return;
                }
            }
            notify(QCoreApplication::translate("Window", "Агент для узла не найден"), true);
        });
    });
    connect(triageBtn, &QPushButton::clicked, this, [this] {
        const auto obj = selectedObject(incidents_);
        const QString host = obj.value("host").toString();
        if (host.isEmpty())
            return;
        callApi("devices.list", {{"search", host}, {"limit", 10}}, [this, host](const QJsonObject &r, const QString &err) {
            if (!err.isEmpty()) {
                notify(err, true);
                return;
            }
            for (const auto &v : r.value("rows").toArray()) {
                const auto dev = v.toObject();
                if (dev.value("hostname").toString().compare(host, Qt::CaseInsensitive) == 0) {
                    callApi("commands.triage", {{"identity", dev.value("identity").toString()}},
                            [this](const QJsonObject &, const QString &ce) {
                                notify(ce.isEmpty() ? QCoreApplication::translate("Window", "Запрос криминалистического триажа отправлен") : ce,
                                       !ce.isEmpty());
                                refreshData();
                            });
                    return;
                }
            }
            notify(QCoreApplication::translate("Window", "Агент для узла не найден"), true);
        });
    });
    connect(blockBtn, &QPushButton::clicked, this, [this] {
        const auto obj = selectedObject(incidents_);
        blockIpDialog({}, obj.value("id").toInteger());
    });
    incidents_ = table({"ID",
                        QCoreApplication::translate("Window", "Время"),
                        QCoreApplication::translate("Window", "Угроза"),
                        QCoreApplication::translate("Window", "Узел"),
                        QCoreApplication::translate("Window", "Приоритет"),
                        QCoreApplication::translate("Window", "Статус"),
                        QCoreApplication::translate("Window", "Ответственный"),
                        QCoreApplication::translate("Window", "SLA (до)")});
    incidents_->setColumnWidth(0, 54);
    incidents_->setColumnWidth(1, 164);
    incidents_->setColumnWidth(2, 265);
    incidents_->setColumnWidth(3, 135);
    incidents_->setColumnWidth(4, 128);
    incidents_->setColumnWidth(5, 118);
    incidents_->setColumnWidth(6, 125);
    incidents_->setColumnWidth(7, 155);
    l->addWidget(incidents_, 1);
    connect(incidents_, &QTableWidget::cellDoubleClicked, this, [this](int, int) { incidentDialog(); });
    return page;
}
QWidget *Window::assetsPage() {
    QVBoxLayout *l;
    auto *page = card(&l);
    assetsTabs_ = new QTabWidget;
    connect(assetsTabs_, &QTabWidget::currentChanged, this, [this] {
        dirty_ = true;
        refreshData();
    });

    // Tab 0: Assets & Criticality
    auto *assetsTab = new QWidget;
    auto *al = new QVBoxLayout(assetsTab);
    auto *bar = new QHBoxLayout;
    bar->addWidget(label(QCoreApplication::translate("Window", "Реестр активов, геоподсети и критичность"), "cardTitle"));
    bar->addStretch();
    auto *editAssetBtn = button(QCoreApplication::translate("Window", "Изменить критичность / владельца…"));
    analystControls_ << editAssetBtn;
    bar->addWidget(editAssetBtn);
    connect(editAssetBtn, &QPushButton::clicked, this, &Window::editAssetDialog);
    if (store_) {
        auto *local = button(QCoreApplication::translate("Window", "Добавить этот компьютер"), "primary");
        bar->addWidget(local);
        connect(local, &QPushButton::clicked, this, [this] {
            Event e;
            e.source = "Host";
            e.host = QHostInfo::localHostName();
            e.category = "inventory";
            e.message =
                QCoreApplication::translate("Window", "Локальный актив · ") + QSysInfo::prettyProductName();
            for (const auto &ip : QNetworkInterface::allAddresses())
                if (ip.protocol() == QAbstractSocket::IPv4Protocol && !ip.isLoopback()) {
                    e.ip = ip.toString();
                    break;
                }
            store_->ingest(e);
            notify(QCoreApplication::translate("Window", "Компьютер добавлен в инвентаризацию"));
        });
    }
    al->addLayout(bar);
    assets_ = table({QCoreApplication::translate("Window", "Узел"),
                     QCoreApplication::translate("Window", "IP-адрес"),
                     QCoreApplication::translate("Window", "Критичность"),
                     QCoreApplication::translate("Window", "Владелец"),
                     QCoreApplication::translate("Window", "Теги"),
                     QCoreApplication::translate("Window", "Последняя активность"),
                     QCoreApplication::translate("Window", "Источник")});
    assets_->setColumnWidth(0, 185);
    assets_->setColumnWidth(1, 140);
    assets_->setColumnWidth(2, 125);
    assets_->setColumnWidth(3, 135);
    assets_->setColumnWidth(4, 145);
    assets_->setColumnWidth(5, 190);
    al->addWidget(assets_, 1);
    assetsTabs_->addTab(assetsTab, QCoreApplication::translate("Window", "Активы и критичность"));

    // Tab 1: Managed Computers & Commands
    auto *fleetTab = new QWidget;
    auto *fl = new QVBoxLayout(fleetTab);
    auto *fbar = new QHBoxLayout;
    auto *enrollBtn = button(QCoreApplication::translate("Window", "Зарегистрировать ПК…"), "primary");
    auto *groupBtn = button(QCoreApplication::translate("Window", "Группа…"));
    auto *scanBtn = button(QCoreApplication::translate("Window", "Сканировать"));
    auto *triageBtn = button(QCoreApplication::translate("Window", "Собрать триаж"));
    auto *isoBtn = button(QCoreApplication::translate("Window", "Изолировать"), "danger");
    auto *unisoBtn = button(QCoreApplication::translate("Window", "Снять изоляцию"));
    auto *updBtn = button(QCoreApplication::translate("Window", "Обновление…"));
    auto *revBtn = button(QCoreApplication::translate("Window", "Отозвать"), "danger");
    for (auto *b : {enrollBtn, groupBtn, scanBtn, updBtn, revBtn})
        adminControls_ << b;
    for (auto *b : {triageBtn, isoBtn, unisoBtn})
        analystControls_ << b;
    for (auto *b : {enrollBtn, groupBtn, scanBtn, triageBtn, isoBtn, unisoBtn, updBtn, revBtn})
        fbar->addWidget(b);
    fbar->addStretch();
    fl->addLayout(fbar);
    connect(enrollBtn, &QPushButton::clicked, this, &Window::enrollDeviceDialog);
    connect(groupBtn, &QPushButton::clicked, this, &Window::assignDeviceGroupDialog);
    connect(scanBtn, &QPushButton::clicked, this, [this] { runDeviceCommand("commands.scan"); });
    connect(triageBtn, &QPushButton::clicked, this, [this] { runDeviceCommand("commands.triage"); });
    connect(isoBtn, &QPushButton::clicked, this, [this] {
        runDeviceCommand("commands.isolate",
                         QCoreApplication::translate("Window", "Изолировать выбранный компьютер от сети?"));
    });
    connect(unisoBtn, &QPushButton::clicked, this, [this] { runDeviceCommand("commands.unisolate"); });
    connect(updBtn, &QPushButton::clicked, this, &Window::assignUpdateDialog);
    connect(revBtn, &QPushButton::clicked, this, [this] {
        runDeviceCommand("devices.revoke",
                         QCoreApplication::translate("Window", "Отозвать сертификат и доступ этого компьютера?"));
    });
    fleetDevices_ = table({QCoreApplication::translate("Window", "Компьютер"),
                           QCoreApplication::translate("Window", "ОС"),
                           QCoreApplication::translate("Window", "Группа"),
                           QCoreApplication::translate("Window", "Последняя связь"),
                           QCoreApplication::translate("Window", "Доступ отозван"),
                           QCoreApplication::translate("Window", "Идентификатор")});
    fl->addWidget(fleetDevices_, 2);
    fl->addWidget(label(QCoreApplication::translate("Window", "Очередь команд и триажа"), "cardTitle"));
    fleetCommands_ = table({QCoreApplication::translate("Window", "Создано"),
                            QCoreApplication::translate("Window", "Компьютер"),
                            QCoreApplication::translate("Window", "Задание"),
                            QCoreApplication::translate("Window", "Статус"),
                            QCoreApplication::translate("Window", "Результат")});
    fl->addWidget(fleetCommands_, 1);
    assetsTabs_->addTab(fleetTab, QCoreApplication::translate("Window", "Управляемые ПК"));

    // Tab 2: LAN Discovery
    auto *discTab = new QWidget;
    auto *dl = new QVBoxLayout(discTab);
    discoveryTable_ = table({"IP", "MAC",
                             QCoreApplication::translate("Window", "Управляется"),
                             QCoreApplication::translate("Window", "Компьютер"),
                             QCoreApplication::translate("Window", "Впервые"),
                             QCoreApplication::translate("Window", "Последний раз"),
                             QCoreApplication::translate("Window", "Источник")});
    dl->addWidget(discoveryTable_, 1);
    assetsTabs_->addTab(discTab, QCoreApplication::translate("Window", "Обнаружение в сети"));

    l->addWidget(assetsTabs_, 1);
    return page;
}
QWidget *Window::rulesPage() {
    QVBoxLayout *l;
    auto *page = card(&l);
    rulesTabs_ = new QTabWidget;
    connect(rulesTabs_, &QTabWidget::currentChanged, this, [this] {
        dirty_ = true;
        refreshData();
    });
    l->addWidget(rulesTabs_);

    // Tab 0: Local Firewall / NGFW
    if (store_) {
        ngfw_ = new NgfwPage(*store_, demo_);
        rulesTabs_->addTab(ngfw_, QCoreApplication::translate("Window", "Межсетевой экран (NGFW)"));
        connect(ngfw_, &NgfwPage::notification, this, &Window::notify);
    } else {
        auto *fwPlaceholder = new QWidget;
        auto *fpl = new QVBoxLayout(fwPlaceholder);
        fpl->addWidget(label(QCoreApplication::translate(
            "Window", "В удалённом режиме редактирование политики NGFW выполняется во вкладке «Групповые политики и блок-лист».")));
        fpl->addStretch();
        rulesTabs_->addTab(fwPlaceholder, QCoreApplication::translate("Window", "Межсетевой экран (NGFW)"));
    }

    // Tab 1: Group Policies & Active SOAR IP Blocklist
    auto *polTab = new QWidget;
    auto *pl = new QVBoxLayout(polTab);
    auto *pbar = new QHBoxLayout;
    groupCombo_ = new QComboBox;
    groupCombo_->setMinimumWidth(180);
    groupCombo_->addItem("default");
    pbar->addWidget(groupCombo_);
    auto *editPolBtn = button(QCoreApplication::translate("Window", "Настроить политику группы…"), "primary");
    auto *newGrpBtn = button(QCoreApplication::translate("Window", "Создать группу"));
    adminControls_ << editPolBtn << newGrpBtn;
    pbar->addWidget(editPolBtn);
    pbar->addWidget(newGrpBtn);
    pbar->addStretch();
    auto *blockIpBtn = button(QCoreApplication::translate("Window", "Заблокировать IP…"), "danger");
    auto *unblockIpBtn = button(QCoreApplication::translate("Window", "Разблокировать IP"));
    analystControls_ << blockIpBtn << unblockIpBtn;
    pbar->addWidget(blockIpBtn);
    pbar->addWidget(unblockIpBtn);
    pl->addLayout(pbar);
    connect(editPolBtn, &QPushButton::clicked, this, &Window::editGroupPolicyDialog);
    connect(newGrpBtn, &QPushButton::clicked, this, [this] {
        bool ok = false;
        const QString name = QInputDialog::getText(
            this, QCoreApplication::translate("Window", "Новая группа"),
            QCoreApplication::translate("Window", "Имя группы (латиница, цифры, - и _):"),
            QLineEdit::Normal, {}, &ok);
        if (ok && !name.trimmed().isEmpty()) {
            callApi("groups.create", {{"group", name.trimmed()}}, [this](const QJsonObject &, const QString &e) {
                notify(e.isEmpty() ? QCoreApplication::translate("Window", "Группа создана") : e, !e.isEmpty());
                dirty_ = true;
                refreshData();
            });
        }
    });
    connect(blockIpBtn, &QPushButton::clicked, this, [this] { blockIpDialog(); });
    connect(unblockIpBtn, &QPushButton::clicked, this, &Window::unblockSelectedIp);
    blockedIpsTable_ = table({"IP",
                              QCoreApplication::translate("Window", "Причина"),
                              QCoreApplication::translate("Window", "Инцидент"),
                              QCoreApplication::translate("Window", "Создан"),
                              QCoreApplication::translate("Window", "Истекает"),
                              QCoreApplication::translate("Window", "Кем")});
    pl->addWidget(blockedIpsTable_, 1);
    rulesTabs_->addTab(polTab, QCoreApplication::translate("Window", "Политики групп и блок-лист"));

    // Tab 2: SIEM Threshold Correlation Rules
    auto *cor = new QWidget;
    auto *cl = new QVBoxLayout(cor);
    auto *cb = new QHBoxLayout;
    cb->addWidget(
        label(QCoreApplication::translate("Window", "Совпадение текста + порог за временное окно"), "muted"));
    cb->addStretch();
    auto *add = button(QCoreApplication::translate("Window", "Добавить правило"), "primary"),
         *edit = button(QCoreApplication::translate("Window", "Изменить")),
         *del = button(QCoreApplication::translate("Window", "Удалить"), "danger");
    adminControls_ << add << edit << del;
    for (auto *b : {add, edit, del})
        cb->addWidget(b);
    connect(add, &QPushButton::clicked, this, [this] { editCorrelation(false); });
    connect(edit, &QPushButton::clicked, this, [this] { editCorrelation(true); });
    connect(del, &QPushButton::clicked, this, [this] { deleteRow(rules_, "rules"); });
    cl->addLayout(cb);
    rules_ = table({"ID", QCoreApplication::translate("Window", "Название"),
                    QCoreApplication::translate("Window", "Содержит"),
                    QCoreApplication::translate("Window", "Порог"),
                    QCoreApplication::translate("Window", "Окно, сек."),
                    QCoreApplication::translate("Window", "Приоритет"),
                    QCoreApplication::translate("Window", "Состояние")});
    rules_->setColumnWidth(0, 55);
    rules_->setColumnWidth(1, 220);
    rules_->setColumnWidth(2, 180);
    cl->addWidget(rules_, 1);
    rulesTabs_->addTab(cor, QCoreApplication::translate("Window", "Корреляция SIEM"));

    // Tab 3: Sigma / MITRE Detections
    auto *detTab = new QWidget;
    auto *detL = new QVBoxLayout(detTab);
    auto *detBar = new QHBoxLayout;
    auto *toggleDetBtn = button(QCoreApplication::translate("Window", "Включить / выключить"));
    auto *impDetBtn = button(QCoreApplication::translate("Window", "Импорт JSON…"));
    auto *testDetBtn = button(QCoreApplication::translate("Window", "Проверить на событии…"), "primary");
    adminControls_ << toggleDetBtn << impDetBtn;
    detBar->addWidget(toggleDetBtn);
    detBar->addWidget(impDetBtn);
    detBar->addWidget(testDetBtn);
    detBar->addStretch();
    detL->addLayout(detBar);
    connect(toggleDetBtn, &QPushButton::clicked, this, &Window::toggleDetection);
    connect(impDetBtn, &QPushButton::clicked, this, &Window::importDetections);
    connect(testDetBtn, &QPushButton::clicked, this, &Window::testDetectionDialog);
    detectionsTable_ = table({"ID",
                              QCoreApplication::translate("Window", "Название"),
                              QCoreApplication::translate("Window", "Уровень"),
                              QCoreApplication::translate("Window", "Включено"),
                              QCoreApplication::translate("Window", "MITRE / теги")});
    detL->addWidget(detectionsTable_, 1);
    rulesTabs_->addTab(detTab, QCoreApplication::translate("Window", "Правила Sigma"));

    // Tab 4: Kill-Chain Sequence Correlation
    auto *seqTab = new QWidget;
    auto *seqL = new QVBoxLayout(seqTab);
    auto *seqBar = new QHBoxLayout;
    auto *toggleSeqBtn = button(QCoreApplication::translate("Window", "Включить / выключить"));
    adminControls_ << toggleSeqBtn;
    seqBar->addWidget(toggleSeqBtn);
    seqBar->addStretch();
    seqL->addLayout(seqBar);
    connect(toggleSeqBtn, &QPushButton::clicked, this, &Window::toggleSequence);
    sequencesTable_ = table({"ID",
                             QCoreApplication::translate("Window", "Сценарий атаки (Kill-Chain)"),
                             QCoreApplication::translate("Window", "Уровень"),
                             QCoreApplication::translate("Window", "Включено")});
    seqL->addWidget(sequencesTable_, 1);
    rulesTabs_->addTab(seqTab, QCoreApplication::translate("Window", "Цепочки атак"));

    // Tab 5: Threat Intel IOC
    auto *iocTab = new QWidget;
    auto *iocL = new QVBoxLayout(iocTab);
    auto *iocBar = new QHBoxLayout;
    auto *impIocBtn = button(QCoreApplication::translate("Window", "Импорт IOC…"), "primary");
    auto *delIocBtn = button(QCoreApplication::translate("Window", "Удалить"), "danger");
    adminControls_ << impIocBtn << delIocBtn;
    iocBar->addWidget(impIocBtn);
    iocBar->addWidget(delIocBtn);
    iocBar->addStretch();
    iocL->addLayout(iocBar);
    connect(impIocBtn, &QPushButton::clicked, this, &Window::importIoc);
    connect(delIocBtn, &QPushButton::clicked, this, &Window::deleteIoc);
    iocTable_ = table({QCoreApplication::translate("Window", "Тип"),
                       QCoreApplication::translate("Window", "Индикатор"),
                       QCoreApplication::translate("Window", "Источник"),
                       QCoreApplication::translate("Window", "Истекает"),
                       QCoreApplication::translate("Window", "Добавлен")});
    iocL->addWidget(iocTable_, 1);
    rulesTabs_->addTab(iocTab, QCoreApplication::translate("Window", "Индикаторы IOC"));

    return page;
}
QWidget *Window::antivirusPage() {
    QVBoxLayout *l;
    auto *page = card(&l);
    auto *path = new QHBoxLayout;
    scanPath_ = new QLineEdit;
    scanPath_->setPlaceholderText(
        QCoreApplication::translate("Window", "Выберите файл или папку для проверки"));
    path->addWidget(scanPath_, 1);
    auto *file = button(QCoreApplication::translate("Window", "Файл")),
         *dir = button(QCoreApplication::translate("Window", "Папка")),
         *start = button(QCoreApplication::translate("Window", "Проверить"), "primary"),
         *cancel = button(QCoreApplication::translate("Window", "Отмена"));
    for (auto *b : {file, dir, start, cancel})
        path->addWidget(b);
    l->addLayout(path);
    connect(file, &QPushButton::clicked, this, [this] {
        auto p = QFileDialog::getOpenFileName(this, QCoreApplication::translate("Window", "Выбрать файл"));
        if (!p.isEmpty())
            scanPath_->setText(p);
    });
    connect(dir, &QPushButton::clicked, this, [this] {
        auto p =
            QFileDialog::getExistingDirectory(this, QCoreApplication::translate("Window", "Выбрать папку"));
        if (!p.isEmpty())
            scanPath_->setText(p);
    });
    connect(start, &QPushButton::clicked, this, &Window::scan);
    connect(cancel, &QPushButton::clicked, &scanner_, &Scanner::cancel);
    auto *options = new QHBoxLayout;
    watchScan_ =
        new QCheckBox(QCoreApplication::translate("Window", "Проверять изменения в выбранной папке"));
    options->addWidget(watchScan_);
    options->addStretch();
    auto *hashes = button(QCoreApplication::translate("Window", "Импорт SHA-256"));
    options->addWidget(hashes);
    connect(hashes, &QPushButton::clicked, this, &Window::loadHashes);
    connect(watchScan_, &QCheckBox::toggled, this, [this](bool enabled) {
        auto dirs = watcher_.directories();
        if (!dirs.isEmpty())
            watcher_.removePaths(dirs);
        if (enabled) {
            if (!QFileInfo(scanPath_->text()).isDir() || !watcher_.addPath(scanPath_->text())) {
                watchScan_->setChecked(false);
                notify(QCoreApplication::translate("Window", "Выберите доступную папку"), true);
                return;
            }
            scan();
        }
    });
    connect(scanPath_, &QLineEdit::textChanged, this, [this] { watchScan_->setChecked(false); });
    l->addLayout(options);
    scanStatus_ =
        label(QCoreApplication::translate(
                  "Window", "Готов к проверке. EICAR и импортированные SHA-256 доступны сразу. ClamAV "
                            "подключается при наличии clamscan и его баз."),
              "muted");
    scanStatus_->setWordWrap(true);
    l->addWidget(scanStatus_);
    auto *tabs = new QTabWidget;
    l->addWidget(tabs, 1);
    auto *detected = new QWidget;
    auto *dl = new QVBoxLayout(detected);
    findings_ = table({QCoreApplication::translate("Window", "Файл"),
                       QCoreApplication::translate("Window", "Сигнатура"), "SHA-256"});
    findings_->setColumnWidth(0, 420);
    findings_->setColumnWidth(1, 220);
    dl->addWidget(findings_, 1);
    auto *isolateBtn =
        button(QCoreApplication::translate("Window", "Поместить выбранный файл в карантин"), "danger");
    dl->addWidget(isolateBtn, 0, Qt::AlignRight);
    connect(isolateBtn, &QPushButton::clicked, this, &Window::isolate);
    tabs->addTab(detected, QCoreApplication::translate("Window", "Обнаружения"));
    auto *q = new QWidget;
    auto *ql = new QVBoxLayout(q);
    quarantine_ = table({"ID", QCoreApplication::translate("Window", "Исходный файл"),
                         QCoreApplication::translate("Window", "Сигнатура"),
                         QCoreApplication::translate("Window", "Дата"),
                         QCoreApplication::translate("Window", "Состояние")});
    quarantine_->setColumnWidth(0, 55);
    quarantine_->setColumnWidth(1, 400);
    quarantine_->setColumnWidth(2, 200);
    ql->addWidget(quarantine_, 1);
    auto *restoreBtn = button(QCoreApplication::translate("Window", "Восстановить выбранный файл"));
    ql->addWidget(restoreBtn, 0, Qt::AlignRight);
    connect(restoreBtn, &QPushButton::clicked, this, &Window::restore);
    tabs->addTab(q, QCoreApplication::translate("Window", "Карантин"));
    l->addWidget(
        label(QCoreApplication::translate(
                  "Window", "Наблюдение: только изменения непосредственного содержимого папки; не является "
                            "перехватом файлов в ядре."),
              "muted"));
    return page;
}
QWidget *Window::enginesPage() {
    auto *page = new QWidget;
    auto *l = new QVBoxLayout(page);
    l->setContentsMargins(0, 0, 0, 0);
    if (engines_) {
        QVBoxLayout *dl;
        auto *dp = card(&dl);
        auto *dh = new QHBoxLayout;
        dh->addWidget(
            label(QCoreApplication::translate("Window", "DPDK · нативный пакетный сенсор"), "cardTitle"));
        dh->addStretch();
        dpdkState_ = label(QCoreApplication::translate("Window", "Не запущен"), "muted");
        dh->addWidget(dpdkState_);
        dl->addLayout(dh);
        auto *desc = label(QCoreApplication::translate(
                               "Window",
                               "PCAP можно анализировать без доступа к сетевой карте. Для живого трафика задайте "
                               "EAL-параметры и подготовьте интерфейсы вручную."),
                           "muted");
        desc->setWordWrap(true);
        dl->addWidget(desc);
        QString savedEal = settings_.value("dpdk/eal").toString().trimmed();
        const auto knownPorts = Engines::discoverPorts();
        for (const auto &bdf : Engines::pciAddresses(savedEal)) {
            bool known = false;
            for (const auto &port : knownPorts) {
                if (port.bdf == bdf) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                savedEal.clear();
                settings_.remove("dpdk/eal");
                break;
            }
        }
        ealArgs_ = new QLineEdit(savedEal);
        ealArgs_->setPlaceholderText(
            QCoreApplication::translate("Window", "например: -l 1 --no-telemetry -a 0000:04:00.0"));
        dl->addWidget(ealArgs_);
        portHint_ = label("", "muted");
        portHint_->setWordWrap(true);
        dl->addWidget(portHint_);
        auto *db = new QHBoxLayout;
        inlineMode_ = new QCheckBox(
            QCoreApplication::translate("Window", "Inline: 2 порта, блокировка L3/L4 + HTTP-сигнатур"));
        db->addWidget(inlineMode_);
        autostartEngines_ =
            new QCheckBox(QCoreApplication::translate("Window", "Автозапуск движков при старте"));
        autostartEngines_->setChecked(settings_.value("engines/autostart", true).toBool());
        autostartEngines_->setEnabled(!qApp->property("enginesDisabled").toBool());
        autostartEngines_->setToolTip(QCoreApplication::translate(
            "Window",
            "Подключиться к VPP и запустить DPDK-сенсор: PCAP-пример, если порт занят VPP, иначе живой захват."));
        db->addWidget(autostartEngines_);
        connect(autostartEngines_, &QCheckBox::toggled, this, [this](bool on) {
            settings_.setValue("engines/autostart", on);
            if (on)
                autoStartEngines();
        });
        db->addStretch();
        auto *pcap = button(QCoreApplication::translate("Window", "Открыть PCAP")),
             *run = button(QCoreApplication::translate("Window", "Запустить"), "primary"),
             *stop = button(QCoreApplication::translate("Window", "Остановить"));
        for (auto *b : {pcap, run, stop})
            db->addWidget(b);
        connect(pcap, &QPushButton::clicked, this, [this] { startSensor(true); });
        connect(run, &QPushButton::clicked, this, [this] { startSensor(false); });
        connect(stop, &QPushButton::clicked, engines_.get(), &Engines::stopDpdk);
        dl->addLayout(db);
        l->addWidget(dp);

        QVBoxLayout *vl;
        auto *vp = card(&vl);
        auto *vh = new QHBoxLayout;
        vh->addWidget(
            label(QCoreApplication::translate("Window", "FD.io VPP · интерфейсы и счётчики"), "cardTitle"));
        vh->addStretch();
        vppState_ = label(QCoreApplication::translate("Window", "Не подключён"), "muted");
        vh->addWidget(vppState_);
        vl->addLayout(vh);
        auto *vb = new QHBoxLayout;
        vppSocket_ = new QLineEdit(settings_.value("vpp/socket", "/run/vpp/cli.sock").toString());
        vb->addWidget(vppSocket_, 1);
        auto *poll = button(QCoreApplication::translate("Window", "Получить состояние"), "primary");
        vb->addWidget(poll);
        auto *raise = button(QCoreApplication::translate("Window", "Поднять интерфейсы"));
        vb->addWidget(raise);
        connect(poll, &QPushButton::clicked, this, [this] {
            settings_.setValue("vpp/socket", vppSocket_->text());
            if (engines_)
                engines_->startVppMonitoring(vppSocket_->text(), 15000);
        });
        connect(raise, &QPushButton::clicked, this, [this] {
            if (!engines_ || !engines_->vppConnected) {
                notify(QCoreApplication::translate("Window", "Сначала подключитесь к VPP"), true);
                return;
            }
            const auto summary = Engines::parseVppInterfaces(engines_->vppOutput);
            QStringList names;
            for (const auto &value : summary["names"].toArray()) {
                const auto name = value.toString();
                if (!name.isEmpty() && name != "local0")
                    names << name;
            }
            if (names.isEmpty()) {
                notify(QCoreApplication::translate("Window", "VPP не сообщил интерфейсов для изменения"),
                       true);
                return;
            }
            if (QMessageBox::question(this, "VPP",
                                      QCoreApplication::translate("Window", "Поднять интерфейсы VPP:\n") +
                                          names.join(", ") + "?") != QMessageBox::Yes)
                return;
            const auto bin = QStandardPaths::findExecutable("vppctl");
            if (bin.isEmpty()) {
                notify(QCoreApplication::translate("Window", "vppctl не найден"), true);
                return;
            }
            int changed = 0;
            for (const auto &name : names) {
                if (QProcess::execute(bin, {"-s", vppSocket_->text(), "set", "interface", "state", name, "up"}) ==
                    0)
                    ++changed;
            }
            notify(QString(QCoreApplication::translate("Window", "Поднято интерфейсов: %1 из %2"))
                       .arg(changed)
                       .arg(names.size()),
                   changed != names.size());
            engines_->startVppMonitoring(vppSocket_->text(), 15000);
        });
        vl->addLayout(vb);
        vppHint_ = label(
            QCoreApplication::translate("Window", "Состояние VPP обновляется автоматически каждые 15 секунд."),
            "muted");
        vppHint_->setWordWrap(true);
        vl->addWidget(vppHint_);
        vl->addWidget(label(
            QCoreApplication::translate(
                "Window", "VPP управляет собственными портами. Не назначайте один PCI-порт одновременно VPP и "
                          "отдельному DPDK-сенсору."),
            "muted"));
        l->addWidget(vp);
        engineLog_ = new QTextEdit;
        engineLog_->setReadOnly(true);
        engineLog_->setPlaceholderText(QCoreApplication::translate(
            "Window", "Здесь появятся реальные счётчики DPDK, вывод VPP и диагностика подключения."));
        engineLog_->setFontFamily("monospace");
        engineLog_->setMaximumHeight(160);
        l->addWidget(engineLog_);
    }

    QVBoxLayout *rl;
    auto *radarCard = card(&rl);
    rl->addWidget(label(QCoreApplication::translate("Window", "Сетевой радар (IPFIX / NetFlow v5)"), "cardTitle"));
    radarStatusLabel_ = label(
        QCoreApplication::translate("Window", "Ожидание статистики потоков NetFlow/IPFIX…"), "muted");
    radarStatusLabel_->setWordWrap(true);
    rl->addWidget(radarStatusLabel_);
    auto *radarTabs = new QTabWidget;
    radarFlowsTable_ = table({QCoreApplication::translate("Window", "Получено"),
                              QCoreApplication::translate("Window", "IP источника"),
                              QCoreApplication::translate("Window", "Узел (отчёт)"),
                              QCoreApplication::translate("Window", "Порт"),
                              QCoreApplication::translate("Window", "IP назначения"),
                              QCoreApplication::translate("Window", "Порт"),
                              QCoreApplication::translate("Window", "Протокол"),
                              QCoreApplication::translate("Window", "Пакеты"),
                              QCoreApplication::translate("Window", "Байты")});
    radarTopTable_ = table({QCoreApplication::translate("Window", "IP источника"),
                            QCoreApplication::translate("Window", "Байты"),
                            QCoreApplication::translate("Window", "Пакеты"),
                            QCoreApplication::translate("Window", "Потоки")});
    radarTabs->addTab(radarFlowsTable_, QCoreApplication::translate("Window", "Последние потоки"));
    radarTabs->addTab(radarTopTable_, QCoreApplication::translate("Window", "Ведущие источники"));
    rl->addWidget(radarTabs, 1);
    l->addWidget(radarCard, 1);
    return scrollArea(page);
}
QWidget *Window::reportsPage() {
    QVBoxLayout *l;
    auto *page = card(&l);
    auto *bar = new QHBoxLayout;
    bar->addWidget(label(QCoreApplication::translate("Window", "Отчёт центра безопасности, архив и аудит"),
                         "cardTitle"));
    bar->addStretch();
    auto *verifyAuditBtn = button(QCoreApplication::translate("Window", "Проверить цепь аудита")),
         *archiveBtn = button(QCoreApplication::translate("Window", "Холодный архив…")),
         *digestBtn = button(QCoreApplication::translate("Window", "Дайджест сейчас")),
         *json = button(QCoreApplication::translate("Window", "Экспорт JSON")),
         *html = button(QCoreApplication::translate("Window", "Сохранить отчёт HTML"), "primary");
    for (auto *b : {verifyAuditBtn, archiveBtn, digestBtn, json, html})
        bar->addWidget(b);
    connect(verifyAuditBtn, &QPushButton::clicked, this, [this] {
        callApi("audit.verify", {}, [this](const QJsonObject &r, const QString &e) {
            if (!e.isEmpty()) {
                notify(e, true);
                return;
            }
            const bool ok = r.value("ok").toBool();
            notify(ok ? QString(QCoreApplication::translate("Window", "Цепь хэшей аудита целостна (проверено записей: %1)"))
                            .arg(r.value("checked").toInteger())
                      : QString(QCoreApplication::translate("Window", "НАРУШЕНИЕ целостности аудита! Первая повреждённая запись: #%1"))
                            .arg(r.value("first_broken_id").toInteger()),
                   !ok);
        });
    });
    connect(archiveBtn, &QPushButton::clicked, this, &Window::coldArchiveDialog);
    connect(digestBtn, &QPushButton::clicked, this, &Window::generateDigestNow);
    connect(json, &QPushButton::clicked, this, [this] { saveReport(true); });
    connect(html, &QPushButton::clicked, this, [this] { saveReport(false); });
    l->addLayout(bar);
    reportPreview_ = new QTextEdit;
    reportPreview_->setReadOnly(true);
    reportPreview_->setMaximumHeight(190);
    l->addWidget(reportPreview_);
    l->addWidget(label(QCoreApplication::translate("Window", "Журнал аудита (цепочка SHA-256)"), "cardTitle"));
    audit_ = table({QCoreApplication::translate("Window", "Время"),
                    QCoreApplication::translate("Window", "Действие"),
                    QCoreApplication::translate("Window", "Подробности")});
    audit_->setColumnWidth(0, 175);
    audit_->setColumnWidth(1, 210);
    l->addWidget(audit_, 1);
    return page;
}
QWidget *Window::settingsPage() {
    auto *page = new QWidget;
    auto *root = new QVBoxLayout(page);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(14);
    const bool isEn = QLocale().language() == QLocale::English;

    auto *topRow = new QHBoxLayout;
    topRow->setSpacing(14);

    // Left Card: Appearance (Accent Colour + Glass Frost slider)
    auto *appCard = new QFrame;
    appCard->setObjectName("settingsCard");
    auto *al = new QVBoxLayout(appCard);
    al->setContentsMargins(22, 18, 22, 20);
    al->setSpacing(14);
    al->addWidget(label(QCoreApplication::translate("Window", "Внешний вид"), "cardTitle"));
    al->addWidget(label(QCoreApplication::translate("Window", "Цвет акцентов и плотность матового стекла"), "cardSub"));

    auto *swatchBlock = new QFrame;
    swatchBlock->setObjectName("settingRow");
    auto *sbl = new QHBoxLayout(swatchBlock);
    sbl->setContentsMargins(0, 12, 0, 0);
    sbl->setSpacing(12);
    auto *swText = new QVBoxLayout;
    swText->setSpacing(2);
    swText->addWidget(label(QCoreApplication::translate("Window", "Акцентный цвет"), "settingLabel"));
    swText->addWidget(label(QCoreApplication::translate("Window", "Используется в графиках, карточках и акцентах"), "settingHint"));
    sbl->addLayout(swText, 1);

    accentSwatches_.clear();
    const QList<QPair<QString, QString>> swatches = {
        {"coral", QCoreApplication::translate("Window", "Розовый коралл")},
        {"emerald", QCoreApplication::translate("Window", "Мягкий изумруд")},
        {"azure", QCoreApplication::translate("Window", "Небесный синий")},
        {"amber", QCoreApplication::translate("Window", "Тёплый янтарь")},
        {"violet", QCoreApplication::translate("Window", "Мягкий аметист")},
    };
    for (const auto &sw : swatches) {
        auto *btn = button("", "accentSwatch");
        btn->setFixedSize(30, 30);
        btn->setToolTip(sw.second);
        btn->setAccessibleName(sw.second);
        accentSwatches_[sw.first] = btn;
        sbl->addWidget(btn);
        connect(btn, &QPushButton::clicked, this, [this, key = sw.first] {
            applyAppearance(key, frostPercent_);
        });
    }
    al->addWidget(swatchBlock);

    auto *frostBlock = new QFrame;
    frostBlock->setObjectName("settingRow");
    auto *fbl = new QVBoxLayout(frostBlock);
    fbl->setContentsMargins(0, 12, 0, 0);
    fbl->setSpacing(8);
    frostValueLabel_ = label("", "settingLabel");
    fbl->addWidget(frostValueLabel_);
    fbl->addWidget(label(QCoreApplication::translate("Window", "Регулирует прозрачность и контрастность стеклянных панелей"), "settingHint"));
    frostSlider_ = new QSlider(Qt::Horizontal);
    frostSlider_->setRange(40, 100);
    frostSlider_->setValue(frostPercent_);
    connect(frostSlider_, &QSlider::valueChanged, this, [this](int val) {
        frostPercent_ = qBound(40, val, 100);
        if (frostValueLabel_)
            frostValueLabel_->setText(
                QString(QCoreApplication::translate("Window", "Плотность размытия панелей — %1%"))
                    .arg(frostPercent_));
        if (!frostApplyTimer_.isActive())
            frostApplyTimer_.start();
    });
    connect(frostSlider_, &QSlider::sliderReleased, this, [this] {
        frostApplyTimer_.stop();
        applyFrostOpacity(true);
    });
    fbl->addWidget(frostSlider_);
    al->addWidget(frostBlock);
    al->addStretch();
    topRow->addWidget(appCard, 1);

    // Right Card: Workspace Navigation, Language & Collector
    auto *wsCard = new QFrame;
    wsCard->setObjectName("settingsCard");
    auto *wl = new QVBoxLayout(wsCard);
    wl->setContentsMargins(22, 18, 22, 20);
    wl->setSpacing(12);
    wl->addWidget(label(QCoreApplication::translate("Window", "Рабочее пространство и сбор"), "cardTitle"));
    wl->addWidget(label(QCoreApplication::translate("Window", "Навигация, язык и локальный Syslog-коллектор"), "cardSub"));

    auto *sbRow = new QFrame;
    sbRow->setObjectName("settingRow");
    auto *srl = new QHBoxLayout(sbRow);
    srl->setContentsMargins(0, 12, 0, 0);
    auto *sbText = new QVBoxLayout;
    sbText->setSpacing(2);
    sbText->addWidget(label(QCoreApplication::translate("Window", "Боковая панель"), "settingLabel"));
    sbText->addWidget(label(QCoreApplication::translate("Window", "Полная с подписями или компактная панель иконок"), "settingHint"));
    srl->addLayout(sbText, 1);
    auto *sbSeg = new QFrame;
    sbSeg->setObjectName("segCapsule");
    sbSeg->setFixedHeight(34);
    auto *sbSegL = new QHBoxLayout(sbSeg);
    sbSegL->setContentsMargins(3, 3, 3, 3);
    sbSegL->setSpacing(2);
    auto *sbGroup = new QButtonGroup(this);
    sbGroup->setExclusive(true);
    sidebarOpenBtn_ = button(QCoreApplication::translate("Window", "Открыта"), "segBtn");
    sidebarDockBtn_ = button(QCoreApplication::translate("Window", "Компакт"), "segBtn");
    sidebarOpenBtn_->setFixedHeight(26);
    sidebarDockBtn_->setFixedHeight(26);
    sidebarOpenBtn_->setCheckable(true);
    sidebarDockBtn_->setCheckable(true);
    sbGroup->addButton(sidebarOpenBtn_);
    sbGroup->addButton(sidebarDockBtn_);
    sbSegL->addWidget(sidebarOpenBtn_);
    sbSegL->addWidget(sidebarDockBtn_);
    connect(sidebarOpenBtn_, &QPushButton::clicked, this, [this] { setSidebarOpen(true); });
    connect(sidebarDockBtn_, &QPushButton::clicked, this, [this] { setSidebarOpen(false); });
    srl->addWidget(sbSeg);
    wl->addWidget(sbRow);

    auto *langRow = new QFrame;
    langRow->setObjectName("settingRow");
    auto *lrl = new QHBoxLayout(langRow);
    lrl->setContentsMargins(0, 12, 0, 0);
    lrl->setSpacing(10);
    auto *langCol = new QVBoxLayout;
    langCol->setSpacing(2);
    langCol->addWidget(label(QCoreApplication::translate("Window", "Язык интерфейса"), "settingLabel"));
    auto *languageHint = label(
        QCoreApplication::translate("Window", "Изменение языка применяется после перезапуска приложения."),
        "settingHint");
    languageHint->setWordWrap(true);
    langCol->addWidget(languageHint);
    lrl->addLayout(langCol, 1);

    auto *language = new QComboBox;
    const auto languageOptions = LanguageManager::options(QLocale().name());
    for (const auto &option : languageOptions)
        language->addItem(option.label, option.preference);
    const auto storedLanguage = LanguageManager::storedPreference(settings_);
    const int languageIndex = language->findData(storedLanguage);
    language->setCurrentIndex(languageIndex >= 0 ? languageIndex : 0);
    connect(language, &QComboBox::currentIndexChanged, this, [this, language, languageHint] {
        LanguageManager::storePreference(settings_, language->currentData().toString());
        languageHint->setText(QCoreApplication::translate(
            "Window", "Язык сохранён. Перезапустите приложение, чтобы применить его ко всем разделам."));
    });
    lrl->addWidget(language);
    auto *restart = button(QCoreApplication::translate("Window", "Перезапуск"), "quietAction");
    connect(restart, &QPushButton::clicked, this, [this] {
        QStringList arguments;
        const auto current = QCoreApplication::arguments();
        for (int i = 1; i < current.size(); ++i) {
            if (current[i] == "--language") {
                ++i;
                continue;
            }
            if (!current[i].startsWith("--language="))
                arguments << current[i];
        }
        if (close())
            QProcess::startDetached(QCoreApplication::applicationFilePath(), arguments);
    });
    lrl->addWidget(restart);
    wl->addWidget(langRow);

    auto *colRow = new QFrame;
    colRow->setObjectName("settingRow");
    auto *crl = new QVBoxLayout(colRow);
    crl->setContentsMargins(0, 12, 0, 0);
    crl->setSpacing(8);
    auto *colTop = new QHBoxLayout;
    colTop->addWidget(label("Syslog UDP · 127.0.0.1", "settingLabel"));
    colTop->addStretch();
    syslogPort_ = new QSpinBox;
    syslogPort_->setRange(1024, 65535);
    syslogPort_->setValue(settings_.value("collector/port", 5514).toInt());
    colTop->addWidget(syslogPort_);
    auto *start = button(QCoreApplication::translate("Window", "Запустить"), "primary"),
         *stop = button(QCoreApplication::translate("Window", "Остановить"));
    colTop->addWidget(start);
    colTop->addWidget(stop);
    crl->addLayout(colTop);

    auto *colBottom = new QHBoxLayout;
    autoCollect_ = new QCheckBox(QCoreApplication::translate("Window", "Автозапуск при старте"));
    autoCollect_->setChecked(settings_.value("collector/enabled", false).toBool());
    colBottom->addWidget(autoCollect_);
    colBottom->addStretch();
    collectorState_ = label(QCoreApplication::translate("Window", "Остановлен"), "muted");
    colBottom->addWidget(collectorState_);
    crl->addLayout(colBottom);
    connect(start, &QPushButton::clicked, this, &Window::startCollector);
    connect(stop, &QPushButton::clicked, this, [this] {
        if (!collector_)
            return;
        collector_->stop();
        collectorState_->setText(QCoreApplication::translate("Window", "Остановлен"));
        if (store_)
            store_->audit("collector.stop", QCoreApplication::translate("Window", "Остановлен пользователем"));
    });
    if (!collector_)
        colRow->hide();
    connect(autoCollect_, &QCheckBox::toggled, this, [this](bool v) {
        if (!demo_)
            settings_.setValue("collector/enabled", v);
    });
    wl->addWidget(colRow);
    topRow->addWidget(wsCard, 1);
    root->addLayout(topRow);

    // Bottom Full-Width Card: Profile & Storage (Mockup 3 style)
    auto *profCard = new QFrame;
    profCard->setObjectName("settingsCard");
    auto *pl = new QVBoxLayout(profCard);
    pl->setContentsMargins(22, 18, 22, 20);
    pl->setSpacing(14);
    pl->addWidget(label(QCoreApplication::translate("Window", "Профиль и хранилище"), "cardTitle"));
    pl->addWidget(label(QCoreApplication::translate("Window", "Отображаемое имя рабочего пространства и активное подключение БД"), "cardSub"));

    auto *profRow = new QHBoxLayout;
    profRow->setSpacing(16);
    profileAvatar_ = label("SA", "profileAvatar");
    profileAvatar_->setFixedSize(48, 48);
    profileAvatar_->setAlignment(Qt::AlignCenter);
    profRow->addWidget(profileAvatar_, 0, Qt::AlignBottom);

    const QString savedName =
        settings_.value("ui/displayName", QCoreApplication::translate("Window", "Команда SOC")).toString();
    const QString savedContact = settings_.value("ui/contact", "soc@sentinel.local").toString();

    auto *c1 = new QVBoxLayout;
    c1->setSpacing(4);
    c1->addWidget(label(QCoreApplication::translate("Window", "Отображаемое имя"), "settingHint"));
    profileNameEdit_ = new QLineEdit(savedName);
    profileNameEdit_->setObjectName("profileInput");
    c1->addWidget(profileNameEdit_);
    profRow->addLayout(c1, 1);

    auto *c2 = new QVBoxLayout;
    c2->setSpacing(4);
    c2->addWidget(label(QCoreApplication::translate("Window", "Контакт / Роль"), "settingHint"));
    profileContactEdit_ = new QLineEdit(savedContact);
    profileContactEdit_->setObjectName("profileInput");
    c2->addWidget(profileContactEdit_);
    profRow->addLayout(c2, 1);

    auto *c3 = new QVBoxLayout;
    c3->setSpacing(4);
    c3->addWidget(label(QCoreApplication::translate("Window", "Хранилище SIEM"), "settingHint"));
    auto *dbPathEdit = new QLineEdit(
        store_ ? store_->path() : QCoreApplication::translate("Window", "Удалённый сервер Fleet (mTLS)"));
    dbPathEdit->setObjectName("profileInput");
    dbPathEdit->setReadOnly(true);
    c3->addWidget(dbPathEdit);
    profRow->addLayout(c3, 1);
    pl->addLayout(profRow);

    connect(profileNameEdit_, &QLineEdit::textChanged, this, [this](const QString &v) {
        if (!demo_)
            settings_.setValue("ui/displayName", v);
        syncProfileLabels();
    });
    connect(profileContactEdit_, &QLineEdit::textChanged, this, [this](const QString &v) {
        if (!demo_)
            settings_.setValue("ui/contact", v);
        syncProfileLabels();
    });

    auto *actionsBar = new QHBoxLayout;
    actionsBar->setSpacing(10);
    auto *setup = button(QCoreApplication::translate("Window", "Изменить роль и подключение…"));
    auto *maintenance = button(QCoreApplication::translate("Window", "Обслуживание…"));
    auto *open = button(QCoreApplication::translate("Window", "Открыть папку приложения"));
    actionsBar->addWidget(setup);
    actionsBar->addWidget(maintenance);
    actionsBar->addWidget(open);
    actionsBar->addStretch();
    actionsBar->addWidget(label("SENTINEL SIEM  0.4.0  ·  C++20 / Qt 6 / PostgreSQL", "muted"));
    pl->addLayout(actionsBar);

    connect(setup, &QPushButton::clicked, this, [this] {
        if (close())
            QProcess::startDetached(QCoreApplication::applicationFilePath(), {"--setup"});
    });
    connect(maintenance, &QPushButton::clicked, this, [this] { MaintenanceDialog(this).exec(); });
    connect(open, &QPushButton::clicked, this, [] {
        auto path = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        QDir().mkpath(path);
        QDesktopServices::openUrl(QUrl::fromLocalFile(path));
    });

    root->addWidget(profCard);
    root->addStretch();
    return scrollArea(page);
}

void Window::navigate(int i) {
    if (i < 0 || i >= stack_->count())
        return;
    stack_->setCurrentIndex(i);
    if (i == 0) {
        const QString teamName = profileNameEdit_ ? profileNameEdit_->text()
                                                  : settings_.value("ui/displayName").toString();
        title_->setText(greetingText(teamName));
        subtitle_->setText(dateSubtitle());
    } else {
        title_->setText(pageTitles()[i]);
        subtitle_->setText(pageSubtitles()[i]);
    }
    if (auto *btn = navByPage_.value(i, nullptr))
        btn->setChecked(true);
    for (auto it = navByPage_.cbegin(); it != navByPage_.cend(); ++it) {
        const bool active = (it.key() == i);
        it.value()->setIcon(icon(it.key(), QColor(active ? "#FFFFFF" : "#8E90A6")));
    }
    dirty_ = true;
    refreshData();
}

void Window::setSidebarOpen(bool open) {
    sidebarExpanded_ = open;
    if (sidebar_) {
        sidebar_->setFixedWidth(open ? 246 : 68);
        if (auto *sl = qobject_cast<QVBoxLayout *>(sidebar_->layout()))
            sl->setContentsMargins(open ? 16 : 12, open ? 20 : 18, open ? 16 : 12, open ? 18 : 16);
    }
    if (brandTextWrap_)
        brandTextWrap_->setVisible(open);
    if (profileTextWrap_)
        profileTextWrap_->setVisible(open);
    if (profileBtn_) {
        if (open) {
            profileBtn_->setMinimumSize(214, 46);
            profileBtn_->setMaximumSize(214, 46);
        } else {
            profileBtn_->setFixedSize(44, 44);
        }
        if (auto *pl = qobject_cast<QHBoxLayout *>(profileBtn_->layout())) {
            pl->setContentsMargins(open ? 6 : 4, 4, open ? 6 : 4, 4);
            pl->setSpacing(open ? 12 : 0);
        }
        profileBtn_->setProperty("docked", !open);
        profileBtn_->style()->unpolish(profileBtn_);
        profileBtn_->style()->polish(profileBtn_);
    }
    if (sidebarStatusNote_)
        sidebarStatusNote_->setVisible(open);
    if (cmdPillBtn_) {
        cmdPillBtn_->setText(open ? QCoreApplication::translate("Window", "Поиск событий…") : QString());
        cmdPillBtn_->setProperty("docked", !open);
        cmdPillBtn_->setFixedWidth(open ? 214 : 44);
        for (auto *child : cmdPillBtn_->findChildren<QLabel *>())
            child->setVisible(open);
        cmdPillBtn_->style()->unpolish(cmdPillBtn_);
        cmdPillBtn_->style()->polish(cmdPillBtn_);
    }
    for (auto *sec : sidebarSectionLabels_)
        sec->setVisible(open);
    for (auto it = navByPage_.cbegin(); it != navByPage_.cend(); ++it) {
        auto *btn = it.value();
        const QString fullTitle = btn->property("pageTitle").toString();
        btn->setText(open ? fullTitle : QString());
        btn->setProperty("docked", !open);
        btn->setFixedWidth(open ? 214 : 44);
        btn->style()->unpolish(btn);
        btn->style()->polish(btn);
    }
    if (incidentNavBadge_)
        incidentNavBadge_->setVisible(open && !incidentNavBadge_->text().isEmpty() && incidentNavBadge_->text() != "0");
    if (alertNavBadge_)
        alertNavBadge_->setVisible(open && !alertNavBadge_->text().isEmpty() && alertNavBadge_->text() != "0");
    if (dockToggleBtn_)
        dockToggleBtn_->setText(open ? "‹" : "›");
    if (sidebarOpenBtn_)
        sidebarOpenBtn_->setChecked(open);
    if (sidebarDockBtn_)
        sidebarDockBtn_->setChecked(!open);
    if (!demo_)
        settings_.setValue("ui/expandedNav", open);
}

void Window::syncProfileLabels() {
    const QString name =
        (profileNameEdit_ && !profileNameEdit_->text().trimmed().isEmpty())
            ? profileNameEdit_->text().trimmed()
            : settings_.value("ui/displayName", QCoreApplication::translate("Window", "Команда SOC")).toString();
    const QString role = (profileContactEdit_ && !profileContactEdit_->text().trimmed().isEmpty())
                             ? profileContactEdit_->text().trimmed()
                             : settings_.value("ui/contact", "soc@sentinel.local").toString();
    const QString init = initialsOf(name);
    if (sidebarName_)
        sidebarName_->setText(name.toUpper());
    if (sidebarRole_)
        sidebarRole_->setText(role);
    if (sidebarAvatar_)
        sidebarAvatar_->setText(init);
    if (profileAvatar_)
        profileAvatar_->setText(init);
    if (stack_ && stack_->currentIndex() == 0 && title_)
        title_->setText(greetingText(name));
}

void Window::applyFrostOpacity(bool persist) {
    frostPercent_ = qBound(40, frostPercent_, 100);
    if (surface_ && appliedFrost_ != frostPercent_) {
        surface_->setStyleSheet(surfaceFrostStyle(accentName_, frostPercent_));
        appliedFrost_ = frostPercent_;
    }
    if (persist && !demo_)
        settings_.setValue("ui/frost", frostPercent_);
}

void Window::applyAppearance(const QString &accent, int frostPercent) {
    const QString normAccent = normalizeAccent(accent);
    const int clampedFrost = qBound(40, frostPercent, 100);
    if (normAccent == appliedAccent_ && !appliedAccent_.isEmpty()) {
        frostPercent_ = clampedFrost;
        if (frostValueLabel_)
            frostValueLabel_->setText(
                QString(QCoreApplication::translate("Window", "Плотность размытия панелей — %1%"))
                    .arg(frostPercent_));
        if (frostSlider_ && frostSlider_->value() != frostPercent_) {
            QSignalBlocker block(frostSlider_);
            frostSlider_->setValue(frostPercent_);
        }
        applyFrostOpacity(true);
        return;
    }

    accentName_ = normAccent;
    frostPercent_ = clampedFrost;
    if (surface_)
        surface_->setStyleSheet({});
    qApp->setPalette(applicationPalette(accentName_));
    qApp->setStyleSheet(applicationStyle(accentName_, frostPercent_));
    appliedAccent_ = accentName_;
    appliedFrost_ = frostPercent_;

    const QColor ac = accentColor(accentName_);
    if (chart_)
        chart_->setAccentColor(ac);
    if (barChart_)
        barChart_->setAccentColor(ac);
    if (gauge_)
        gauge_->setAccentColor(ac);
    if (threatMap_)
        threatMap_->setAccentColor(ac);
    if (ringTop_)
        ringTop_->setRingColor(ac);
    if (vBars_)
        vBars_->setAccentColor(ac);
    for (auto *spark : sparklines_)
        spark->setAccentColor(ac);
    if (auto *dot = findChild<QLabel *>("legendAccentDot"))
        dot->setStyleSheet("background:" + ac.name() + ";border-radius:4px;");

    if (frostValueLabel_)
        frostValueLabel_->setText(
            QString(QCoreApplication::translate("Window", "Плотность размытия панелей — %1%")).arg(frostPercent_));
    if (frostSlider_ && frostSlider_->value() != frostPercent_) {
        QSignalBlocker block(frostSlider_);
        frostSlider_->setValue(frostPercent_);
    }

    for (auto it = accentSwatches_.cbegin(); it != accentSwatches_.cend(); ++it) {
        const bool active = (it.key() == accentName_);
        const QColor sw = accentColor(it.key());
        it.value()->setProperty("active", active);
        it.value()->setStyleSheet(QString("background:%1;border-radius:15px;border:%2;")
                                      .arg(sw.name(),
                                           active ? "3px solid #FFFFFF" : "2px solid rgba(255,255,255,0.28)"));
    }

    if (!demo_) {
        settings_.setValue("ui/accent", accentName_);
        settings_.setValue("ui/frost", frostPercent_);
    }
}

QString Window::since() const {
    return QDateTime::currentDateTimeUtc()
        .addDays(range_->currentIndex() == 0   ? -1
                 : range_->currentIndex() == 1 ? -7
                                               : -30)
        .toString(Qt::ISODateWithMs);
}
void Window::notify(const QString &message, bool error) {
    notice_->setText(message);
    notice_->setStyleSheet(error ? "background:rgba(230,92,130,0.18);color:#FFD0DC;border-color:rgba(230,92,130,0.52);" : "");
    notice_->show();
}
qint64 Window::selected(QTableWidget *t) const {
    if (!t || t->currentRow() < 0 || !t->item(t->currentRow(), 0))
        return 0;
    const auto v = t->item(t->currentRow(), 0)->data(Qt::UserRole);
    return v.toLongLong();
}
QJsonObject Window::selectedObject(QTableWidget *t) const {
    if (!t || t->currentRow() < 0 || !t->item(t->currentRow(), 0))
        return {};
    return t->item(t->currentRow(), 0)->data(Qt::UserRole + 1).toJsonObject();
}
void Window::refreshData() {
    dirty_ = false;
    if (fleetMode_) {
        if (!authenticated_) {
            callApi("session", {}, [this](const QJsonObject &r, const QString &error) {
                if (!error.isEmpty()) {
                    notify(error, true);
                    return;
                }
                authenticated_ = true;
                operatorRole_ = r.value("role").toString("analyst");
                operatorName_ = r.value("name").toString();
                const QString roleLabel =
                    operatorRole_ == "admin"
                        ? QCoreApplication::translate("Window", "Администратор")
                        : (operatorRole_ == "auditor"
                               ? QCoreApplication::translate("Window", "Аудитор")
                               : QCoreApplication::translate("Window", "Аналитик"));
                if (sidebarName_)
                    sidebarName_->setText(operatorName_.isEmpty() ? roleLabel : operatorName_);
                if (sidebarRole_)
                    sidebarRole_->setText(roleLabel);
                if (sidebarAvatar_)
                    sidebarAvatar_->setText(initialsOf(operatorName_.isEmpty() ? roleLabel : operatorName_));
                footer_->setText(
                    QString(QCoreApplication::translate("Window", "●  mTLS Fleet · %1")).arg(roleLabel));
                applyRolePermissions();
                refreshRemotePage(stack_->currentIndex());
            });
            return;
        }
        refreshRemotePage(stack_->currentIndex());
        return;
    }
    if (!store_)
        return;
    try {
        const int page = stack_->currentIndex();
        const auto start = since();
        const QString term = "%" + search_->text() + "%";
        if (page == 1 || page == 3) {
            const int slot = page == 1 ? 1 : 0;
            QString sql = "SELECT * FROM events WHERE time>=?";
            QVariantList args{start};
            if (!search_->text().isEmpty()) {
                sql += " AND (LOWER(message) LIKE LOWER(?) OR LOWER(host) LIKE LOWER(?) OR LOWER(source) "
                       "LIKE LOWER(?))";
                args << term << term << term;
            }
            if (page == 1)
                sql += " AND severity IN ('high','critical')";
            else {
                if (severity_->currentIndex() > 0) {
                    sql += " AND severity=?";
                    args << severity_->currentData().toString();
                }
                if (eventHostFilter_ && !eventHostFilter_->text().trimmed().isEmpty()) {
                    sql += " AND LOWER(host) LIKE LOWER(?)";
                    args << "%" + eventHostFilter_->text().trimmed() + "%";
                }
                if (eventCodeFilter_ && !eventCodeFilter_->text().trimmed().isEmpty()) {
                    sql += " AND LOWER(event_code) LIKE LOWER(?)";
                    args << "%" + eventCodeFilter_->text().trimmed() + "%";
                }
                if (eventUserFilter_ && !eventUserFilter_->text().trimmed().isEmpty()) {
                    sql += " AND LOWER(user_name) LIKE LOWER(?)";
                    args << "%" + eventUserFilter_->text().trimmed() + "%";
                }
            }
            sql += " ORDER BY time DESC,id DESC LIMIT 251 OFFSET ?";
            args << eventPage_[slot] * 250;
            auto records = store_->rows(sql, args);
            const bool more = records.size() > 250;
            if (more)
                records.removeLast();
            populate(page == 1 ? alerts_ : events_, records,
                     {"id", "time", "source", "host", "severity", "message"});
            pageLabels_[slot]->setText(
                records.isEmpty()
                    ? QCoreApplication::translate("Window", "Нет событий по выбранным условиям")
                    : QString(QCoreApplication::translate(
                                  "Window", "Страница %1 · %2 записей · двойной щелчок — подробности"))
                          .arg(eventPage_[slot] + 1)
                          .arg(records.size()));
            previousPage_[slot]->setEnabled(eventPage_[slot] > 0);
            nextPage_[slot]->setEnabled(more);
        } else if (page == 2) {
            populate(incidents_,
                     store_->rows("SELECT * FROM incidents WHERE time>=? AND (LOWER(title) LIKE LOWER(?) OR "
                                  "LOWER(host) LIKE LOWER(?)) ORDER BY id DESC LIMIT 1000",
                                  {start, term, term}),
                     {"id", "time", "title", "host", "severity", "status", "assignee", "sla_due"});
        } else if (page == 4) {
            const int sub = assetsTabs_ ? assetsTabs_->currentIndex() : 0;
            if (sub == 0) {
                populate(assets_,
                         store_->rows("SELECT * FROM assets WHERE LOWER(host) LIKE LOWER(?) OR ip LIKE ? ORDER BY "
                                      "last_seen DESC LIMIT 1000",
                                      {term, term}),
                         {"host", "ip", "criticality", "owner", "tags", "last_seen", "source"});
            } else if (sub == 1) {
                callApi("devices.list", {{"limit", 200}, {"search", search_->text()}},
                        [this](const QJsonObject &r, const QString &) {
                            populateJson(fleetDevices_, r.value("rows").toArray(),
                                         {"hostname", "platform", "group_name", "last_seen", "revoked", "identity"});
                        });
                callApi("commands.list", {{"limit", 50}}, [this](const QJsonObject &r, const QString &) {
                    populateJson(fleetCommands_, r.value("rows").toArray(),
                                 {"created", "device", "kind", "state", "result"});
                });
            } else if (sub == 2) {
                callApi("discovery.list", {{"limit", 200}, {"search", search_->text()}},
                        [this](const QJsonObject &r, const QString &) {
                            populateJson(discoveryTable_, r.value("rows").toArray(),
                                         {"ip", "mac", "managed", "hostname", "first_seen", "last_seen", "seen_by"});
                        });
            }
        } else if (page == 5) {
            const int sub = rulesTabs_ ? rulesTabs_->currentIndex() : 0;
            if (sub == 1) {
                callApi("groups.list", {}, [this](const QJsonObject &r, const QString &) {
                    if (!groupCombo_)
                        return;
                    const QString prev = groupCombo_->currentText();
                    QSignalBlocker blocker(groupCombo_);
                    groupCombo_->clear();
                    for (const auto &v : r.value("rows").toArray())
                        groupCombo_->addItem(v.toObject().value("name").toString());
                    const int idx = groupCombo_->findText(prev);
                    if (idx >= 0)
                        groupCombo_->setCurrentIndex(idx);
                });
                callApi("blocks.list", {{"limit", 100}}, [this](const QJsonObject &r, const QString &) {
                    populateJson(blockedIpsTable_, r.value("rows").toArray(),
                                 {"ip", "reason", "incident_id", "created", "expires", "created_by"});
                });
            } else if (sub == 2) {
                populate(rules_, store_->rows("SELECT * FROM rules ORDER BY id"),
                         {"id", "name", "pattern", "threshold", "window_seconds", "severity", "enabled"});
            } else if (sub == 3) {
                callApi("detections.list", {{"limit", 200}}, [this](const QJsonObject &r, const QString &) {
                    populateJson(detectionsTable_, r.value("rows").toArray(),
                                 {"id", "title", "level", "enabled", "tags"});
                });
            } else if (sub == 4) {
                callApi("sequences.list", {{"limit", 100}}, [this](const QJsonObject &r, const QString &) {
                    populateJson(sequencesTable_, r.value("rows").toArray(),
                                 {"id", "title", "level", "enabled"});
                });
            } else if (sub == 5) {
                callApi("ioc.list", {{"limit", 200}}, [this](const QJsonObject &r, const QString &) {
                    populateJson(iocTable_, r.value("rows").toArray(),
                                 {"type", "value", "source", "expires", "added"});
                });
            }
        } else if (page == 6) {
            populate(quarantine_, store_->rows("SELECT * FROM quarantine ORDER BY id DESC LIMIT 1000"),
                     {"id", "original", "signature", "time", "state"});
        } else if (page == 7) {
            callApi("radar.flows", {{"limit", 100}}, [this](const QJsonObject &r, const QString &) {
                populateJson(radarFlowsTable_, r.value("rows").toArray(),
                             {"seen", "source", "reported_device", "source_port", "destination",
                              "destination_port", "protocol", "packets", "bytes"});
            });
            callApi("radar.top", {{"limit", 50}}, [this](const QJsonObject &r, const QString &) {
                populateJson(radarTopTable_, r.value("rows").toArray(),
                             {"source", "bytes", "packets", "flows"});
            });
        }
        if (page != 0 && page != 8)
            return;
        const auto summary =
            store_
                ->rows("SELECT COUNT(*) AS total,COUNT(DISTINCT source) AS sources,SUM(CASE WHEN severity IN "
                       "('high','critical') THEN 1 ELSE 0 END) AS high FROM events WHERE time>=?",
                       {start})
                .value(0);
        const auto totalEvents = summary["total"].toLongLong(), highEvents = summary["high"].toLongLong();
        const auto openIncidents =
            store_->scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('open','investigating')").toLongLong();
        const auto resolvedIncidents =
            store_->scalar("SELECT COUNT(*) FROM incidents WHERE status='resolved'").toLongLong();
        const auto isolatedFiles =
            store_->scalar("SELECT COUNT(*) FROM quarantine WHERE state='isolated'").toLongLong();
        const auto sourceCount = summary["sources"].toLongLong();
        const int activeRulesCount = store_->scalar("SELECT COUNT(*) FROM rules WHERE enabled=1").toInt();

        metrics_[0]->setText(QLocale().toString(totalEvents));
        metrics_[1]->setText(QString::number(openIncidents));
        metrics_[2]->setText(QString::number(isolatedFiles));
        metrics_[3]->setText(QString(QCoreApplication::translate("Window", "Источников: %1")).arg(sourceCount));

        if (incidentNavBadge_) {
            incidentNavBadge_->setText(openIncidents > 0 ? QString::number(openIncidents) : QString());
            incidentNavBadge_->setVisible(sidebarExpanded_ && openIncidents > 0);
        }
        if (alertNavBadge_) {
            alertNavBadge_->setText(highEvents > 0 ? QString::number(highEvents) : QString());
            alertNavBadge_->setVisible(sidebarExpanded_ && highEvents > 0);
        }

        if (page == 8) {
            populate(audit_, store_->rows("SELECT * FROM audit ORDER BY id DESC LIMIT 500"),
                     {"time", "action", "detail"});
            reportPreview_->setHtml(
                QString(
                    QCoreApplication::translate(
                        "Window",
                        "<h2>Сводка за выбранный период</h2><p>%1 — %2</p><p><b>%3</b> событий &nbsp;&nbsp; "
                        "<b>%4</b> активных инцидентов &nbsp;&nbsp; <b>%5</b> файлов в карантине "
                        "&nbsp;&nbsp; <b>%6</b> источников</p><p>Хранилище: %7</p>"))
                    .arg(QDateTime::fromString(start, Qt::ISODateWithMs)
                             .toLocalTime()
                             .toString("dd.MM.yyyy HH:mm"),
                         QDateTime::currentDateTime().toString("dd.MM.yyyy HH:mm"), metrics_[0]->text(),
                         metrics_[1]->text(), metrics_[2]->text(), QString::number(sourceCount),
                         store_->path().toHtmlEscaped()));
            return;
        }

        if (gauge_)
            gauge_->setValues(totalEvents, highEvents);
        highEvents_->setText(
            QString(QCoreApplication::translate("Window", "Критичных: %1")).arg(QLocale().toString(highEvents)));
        focusIncidents_->setText(
            QString(QCoreApplication::translate("Window", "Правил: %1 · Закрыто: %2"))
                .arg(activeRulesCount)
                .arg(resolvedIncidents));
        if (heroRulesVal_)
            heroRulesVal_->setText(QString::number(activeRulesCount));
        if (heroProtectVal_)
            heroProtectVal_->setText(QString::number(resolvedIncidents));
        if (heroStatusPill_)
            heroStatusPill_->setText(
                QString(QCoreApplication::translate("Window", "●  Периметр активен · %1 источников"))
                    .arg(sourceCount));

        const int nodes = store_->scalar("SELECT COUNT(*) FROM assets").toInt();
        assetCount_->setText(QString::number(nodes));
        if (threatMap_) {
            const auto topInc = store_
                                    ->rows("SELECT host, title FROM incidents WHERE status IN ('open','investigating') "
                                           "ORDER BY id DESC LIMIT 1")
                                    .value(0);
            const auto topAsset =
                store_->rows("SELECT host, ip FROM assets ORDER BY last_seen DESC LIMIT 1").value(0);
            const auto topSrc = store_
                                    ->rows("SELECT source, COUNT(*) AS cnt FROM events WHERE time>=? "
                                           "GROUP BY source ORDER BY cnt DESC LIMIT 1",
                                           {start})
                                    .value(0);
            const QString incDetail =
                topInc.isEmpty()
                    ? QCoreApplication::translate("Window", "Нет открытых инцидентов")
                    : QString("%1 · %2").arg(topInc["host"].toString(), topInc["title"].toString());
            const QString hostDetail =
                topAsset.isEmpty()
                    ? QCoreApplication::translate("Window", "Инвентаризация активов")
                    : QString("%1 (%2)").arg(topAsset["host"].toString(), topAsset["ip"].toString());
            const QString flowDetail =
                topSrc.isEmpty()
                    ? QCoreApplication::translate("Window", "Ожидание входящего потока")
                    : QString("%1 · %2 %3").arg(topSrc["source"].toString(),
                                                QLocale().toString(topSrc["cnt"].toLongLong()),
                                                QCoreApplication::translate("Window", "событий"));
            const QString hint = QCoreApplication::translate("Window", "Нажмите для перехода →");
            const QLocale loc;
            QList<WorldThreatMapWidget::PerimeterNode> mapNodes = {
                {"flows", "flows", QCoreApplication::translate("Window", "События за период"),
                 loc.toString(totalEvents), flowDetail, hint,
                 topSrc.value("source").toString(), 0.17, 0.42, QColor("#58A8F5"), 3, totalEvents > 0},
                {"core", "core", QCoreApplication::translate("Window", "Центр защиты SOC"),
                 QString("%1").arg(activeRulesCount),
                 QString(QCoreApplication::translate("Window", "Активных правил корреляции: %1"))
                     .arg(activeRulesCount),
                 hint, QString(), 0.44, 0.62, QColor("#56C6A4"), 5, false},
                {"hosts", "hosts", QCoreApplication::translate("Window", "Активные узлы"),
                 QString::number(nodes), hostDetail, hint, QString(), 0.53, 0.22, QColor("#9D82F0"), 4, false},
                {"threats", "threats", QCoreApplication::translate("Window", "Открытые инциденты"),
                 QString::number(openIncidents), incDetail, hint,
                 topInc.value("host").toString(), 0.76, 0.40, QColor("#F2668B"), 2, openIncidents > 0},
                {"sensor", "flows", QCoreApplication::translate("Window", "Сетевой движок"),
                 engines_ && engines_->dpdkRunning ? QStringLiteral("ON") : QStringLiteral("DPDK"),
                 QString(QCoreApplication::translate("Window", "Источников телеметрии: %1 · Карантин: %2"))
                     .arg(sourceCount)
                     .arg(isolatedFiles),
                 hint, QString(), 0.79, 0.76, QColor("#E5A960"), 7, false},
            };
            threatMap_->setNodes(mapNodes);
        }
        if (ringTop_)
            ringTop_->setProgress(totalEvents > 0 ? qBound(0.28, 1.0 - double(highEvents) / double(totalEvents), 0.94)
                                                  : 0.72);
        if (ringBlue_)
            ringBlue_->setProgress(nodes > 0 ? qBound(0.28, double(sourceCount) / qMax(1, nodes) * 0.7 + 0.22, 0.92)
                                             : 0.56);
        if (ringViolet_)
            ringViolet_->setProgress(openIncidents > 0
                                         ? qBound(0.24, double(openIncidents) / double(openIncidents + resolvedIncidents + 2), 0.90)
                                         : 0.25);

        populate(latest_, store_->rows("SELECT * FROM incidents ORDER BY id DESC LIMIT 5"),
                 {"title", "host", "time", "severity", "status"});

        const int days = range_->currentIndex() == 0 ? 1 : range_->currentIndex() == 1 ? 7 : 30;
        const int count = days == 1 ? 24 : days, chars = days == 1 ? 13 : 10;
        const auto now = QDateTime::currentDateTimeUtc();
        QList<double> values(count, 0), accentVals(count, 0);
        QStringList labels;
        QMap<QString, qint64> groupedTotal, groupedAccent;
        const auto buckets = store_->rows(
            QString("SELECT substr(time,1,%1) AS bucket, COUNT(*) AS total, "
                    "SUM(CASE WHEN source='Suricata' OR severity IN ('medium','high','critical') THEN 1 ELSE 0 END) AS threat "
                    "FROM events WHERE time>=? GROUP BY substr(time,1,%1)")
                .arg(chars),
            {start});
        for (const auto &r : buckets) {
            groupedTotal[r["bucket"].toString()] = r["total"].toLongLong();
            groupedAccent[r["bucket"].toString()] = r["threat"].toLongLong();
        }
        for (int i = 0; i < count; ++i) {
            const auto stamp =
                days == 1 ? now.addSecs(-(count - 1 - i) * 3600) : now.addDays(-(count - 1 - i));
            const QString key = stamp.toString(Qt::ISODateWithMs).left(chars);
            values[i] = double(groupedTotal.value(key));
            accentVals[i] = double(groupedAccent.value(key));
            labels << stamp.toLocalTime().toString(days == 1 ? "HH:00" : "dd.MM");
        }
        chart_->setValues(values, labels);
        chart_->setAccentValues(accentVals);
        if (barChart_) {
            barChart_->setValues(values, labels);
            barChart_->setAccentValues(accentVals);
        }
        if (vBars_) {
            QList<int> quarterSums(4, 0);
            for (int i = 0; i < count; ++i) {
                const int qi = qMin(3, (i * 4) / qMax(1, count));
                quarterSums[qi] += qRound(values[i]);
            }
            const QStringList qLabels =
                days == 1 ? (QLocale().language() == QLocale::English
                                 ? QStringList{"00h", "06h", "12h", "18h"}
                                 : QStringList{"00ч", "06ч", "12ч", "18ч"})
                          : QStringList{"Q1", "Q2", "Q3", "Q4"};
            vBars_->setBars(quarterSums, qLabels);
        }
        if (sparklines_.size() >= 4) {
            sparklines_[0]->setValues(values.mid(qMax(0, count - 10)));
            sparklines_[1]->setValues(accentVals.mid(qMax(0, count - 10)));
        }

        moduleStates_[0]->setText(scanner_.busy() ? QCoreApplication::translate("Window", "Проверка…")
                                                  : QCoreApplication::translate("Window", "По запросу"));
        moduleStates_[1]->setText(engines_ && engines_->dpdkRunning
                                      ? (engines_->dpdkSource == "PCAP"
                                             ? QCoreApplication::translate("Window", "Активен · PCAP")
                                         : engines_->dpdkSource == "PCAP-probe"
                                             ? QCoreApplication::translate("Window", "Активен · демо")
                                             : QCoreApplication::translate("Window", "Активен"))
                                      : QCoreApplication::translate("Window", "Не запущен"));
        moduleStates_[2]->setText(
            QString(QCoreApplication::translate("Window", "%1 правил")).arg(activeRulesCount));
        moduleStates_[3]->setText(ngfw_ && ngfw_->wasAppliedHere()
                                      ? QCoreApplication::translate("Window", "Применялось")
                                      : QCoreApplication::translate("Window", "Настроить"));
    } catch (const std::exception &e) {
        notify(QCoreApplication::translate("Window", "Ошибка базы данных: ") + QString::fromUtf8(e.what()),
               true);
    }
}
void Window::refreshRemotePage(int page) {
    if (!authenticated_)
        return;
    callApi("overview", {}, [this](const QJsonObject &r, const QString &err) {
        if (!err.isEmpty())
            return;
        const int devices = r.value("devices").toInt();
        const int online = r.value("online").toInt();
        const qint64 events24 = qint64(r.value("events").toDouble());
        const int openInc = r.value("incidents").toInt();
        const int cov = r.value("coverage_percent").toInt(100);
        metrics_[0]->setText(QLocale().toString(events24));
        metrics_[1]->setText(QString::number(openInc));
        metrics_[2]->setText(QString("%1/%2").arg(online).arg(devices));
        metrics_[3]->setText(QString(QCoreApplication::translate("Window", "Покрытие: %1%")).arg(cov));
        if (focusIncidents_)
            focusIncidents_->setText(QString(QCoreApplication::translate("Window", "Онлайн: %1 / %2")).arg(online).arg(devices));
        if (assetCount_)
            assetCount_->setText(QString::number(devices));
        if (threatMap_) {
            const QString hint = QCoreApplication::translate("Window", "Нажмите для перехода →");
            const QLocale loc;
            QList<WorldThreatMapWidget::PerimeterNode> mapNodes = {
                {"flows", "flows", QCoreApplication::translate("Window", "События за период"),
                 loc.toString(events24),
                 QCoreApplication::translate("Window", "Поток событий mTLS-агентов"),
                 hint, QString(), 0.17, 0.42, QColor("#58A8F5"), 3, events24 > 0},
                {"core", "core", QCoreApplication::translate("Window", "Центр защиты SOC"),
                 QString("%1%").arg(cov),
                 QString(QCoreApplication::translate("Window", "Покрытие периметра: %1%")).arg(cov),
                 hint, QString(), 0.44, 0.62, QColor("#56C6A4"), 5, false},
                {"hosts", "hosts", QCoreApplication::translate("Window", "Активные узлы"),
                 QString::number(devices),
                 QString(QCoreApplication::translate("Window", "Онлайн: %1 / %2")).arg(online).arg(devices),
                 hint, QString(), 0.53, 0.22, QColor("#9D82F0"), 4, false},
                {"threats", "threats", QCoreApplication::translate("Window", "Открытые инциденты"),
                 QString::number(openInc),
                 QCoreApplication::translate("Window", "Инциденты парка агентов"),
                 hint, QString(), 0.76, 0.40, QColor("#F2668B"), 2, openInc > 0},
            };
            threatMap_->setNodes(mapNodes);
        }
        if (ringBlue_)
            ringBlue_->setProgress(devices > 0 ? qBound(0.20, double(online) / double(devices), 0.96) : 0.45);
        if (ringViolet_)
            ringViolet_->setProgress(openInc > 0 ? qBound(0.25, double(openInc) / double(openInc + 4), 0.92) : 0.20);
        if (heroStatusPill_)
            heroStatusPill_->setText(
                QString(QCoreApplication::translate("Window", "●  mTLS Fleet · онлайн %1 / %2"))
                    .arg(online)
                    .arg(devices));
        if (incidentNavBadge_) {
            incidentNavBadge_->setText(openInc > 0 ? QString::number(openInc) : QString());
            incidentNavBadge_->setVisible(sidebarExpanded_ && openInc > 0);
        }
    });
    if (page == 0) {
        callApi("incidents.list", {{"limit", 5}}, [this](const QJsonObject &r, const QString &) {
            populateJson(latest_, r.value("rows").toArray(), {"title", "host", "time", "severity", "status"});
        });
    } else if (page == 1 || page == 3) {
        const int slot = page == 1 ? 1 : 0;
        QJsonObject p{{"offset", eventPage_[slot] * 50}, {"limit", 50}, {"search", search_->text()}};
        if (page == 1)
            p["severity"] = "high";
        else {
            if (severity_ && severity_->currentIndex() > 0)
                p["severity"] = severity_->currentData().toString();
            if (eventHostFilter_ && !eventHostFilter_->text().trimmed().isEmpty())
                p["host"] = eventHostFilter_->text().trimmed();
            if (eventCodeFilter_ && !eventCodeFilter_->text().trimmed().isEmpty())
                p["event_code"] = eventCodeFilter_->text().trimmed();
            if (eventUserFilter_ && !eventUserFilter_->text().trimmed().isEmpty())
                p["user"] = eventUserFilter_->text().trimmed();
        }
        callApi("events.list", p, [this, page, slot](const QJsonObject &r, const QString &e) {
            if (!e.isEmpty())
                return;
            const auto rows = r.value("rows").toArray();
            populateJson(page == 1 ? alerts_ : events_, rows,
                         {"id", "time", "source", "host", "severity", "message"});
            if (pageLabels_[slot])
                pageLabels_[slot]->setText(
                    QString(QCoreApplication::translate("Window", "Страница %1 · %2 записей"))
                        .arg(eventPage_[slot] + 1)
                        .arg(rows.size()));
            if (previousPage_[slot])
                previousPage_[slot]->setEnabled(eventPage_[slot] > 0);
            if (nextPage_[slot])
                nextPage_[slot]->setEnabled(rows.size() == 50);
        });
    } else if (page == 2) {
        callApi("incidents.list", {{"limit", 200}, {"search", search_->text()}},
                [this](const QJsonObject &r, const QString &) {
                    populateJson(incidents_, r.value("rows").toArray(),
                                 {"id", "time", "title", "host", "severity", "status", "assignee", "sla_due"});
                });
    } else if (page == 4) {
        const int sub = assetsTabs_ ? assetsTabs_->currentIndex() : 0;
        if (sub == 0) {
            callApi("assets.list", {{"limit", 200}, {"search", search_->text()}},
                    [this](const QJsonObject &r, const QString &) {
                        populateJson(assets_, r.value("rows").toArray(),
                                     {"host", "ip", "criticality", "owner", "tags", "last_seen", "source"});
                    });
        } else if (sub == 1) {
            callApi("devices.list", {{"limit", 200}, {"search", search_->text()}},
                    [this](const QJsonObject &r, const QString &) {
                        populateJson(fleetDevices_, r.value("rows").toArray(),
                                     {"hostname", "platform", "group_name", "last_seen", "revoked", "identity"});
                    });
            callApi("commands.list", {{"limit", 50}}, [this](const QJsonObject &r, const QString &) {
                populateJson(fleetCommands_, r.value("rows").toArray(),
                             {"created", "device", "kind", "state", "result"});
            });
        } else if (sub == 2) {
            callApi("discovery.list", {{"limit", 200}, {"search", search_->text()}},
                    [this](const QJsonObject &r, const QString &) {
                        populateJson(discoveryTable_, r.value("rows").toArray(),
                                     {"ip", "mac", "managed", "hostname", "first_seen", "last_seen", "seen_by"});
                    });
        }
    } else if (page == 5) {
        const int sub = rulesTabs_ ? rulesTabs_->currentIndex() : 0;
        if (sub == 1) {
            callApi("groups.list", {}, [this](const QJsonObject &r, const QString &) {
                if (!groupCombo_)
                    return;
                const QString prev = groupCombo_->currentText();
                QSignalBlocker blocker(groupCombo_);
                groupCombo_->clear();
                for (const auto &v : r.value("rows").toArray())
                    groupCombo_->addItem(v.toObject().value("name").toString());
                const int idx = groupCombo_->findText(prev);
                if (idx >= 0)
                    groupCombo_->setCurrentIndex(idx);
            });
            callApi("blocks.list", {{"limit", 100}}, [this](const QJsonObject &r, const QString &) {
                populateJson(blockedIpsTable_, r.value("rows").toArray(),
                             {"ip", "reason", "incident_id", "created", "expires", "created_by"});
            });
        } else if (sub == 2) {
            callApi("rules.list", {{"limit", 200}}, [this](const QJsonObject &r, const QString &) {
                populateJson(rules_, r.value("rows").toArray(),
                             {"id", "name", "pattern", "threshold", "window_seconds", "severity", "enabled"});
            });
        } else if (sub == 3) {
            callApi("detections.list", {{"limit", 200}}, [this](const QJsonObject &r, const QString &) {
                populateJson(detectionsTable_, r.value("rows").toArray(),
                             {"id", "title", "level", "enabled", "tags"});
            });
        } else if (sub == 4) {
            callApi("sequences.list", {{"limit", 100}}, [this](const QJsonObject &r, const QString &) {
                populateJson(sequencesTable_, r.value("rows").toArray(),
                             {"id", "title", "level", "enabled"});
            });
        } else if (sub == 5) {
            callApi("ioc.list", {{"limit", 200}}, [this](const QJsonObject &r, const QString &) {
                populateJson(iocTable_, r.value("rows").toArray(),
                             {"type", "value", "source", "expires", "added"});
            });
        }
    } else if (page == 7) {
        callApi("radar.flows", {{"limit", 100}}, [this](const QJsonObject &r, const QString &) {
            populateJson(radarFlowsTable_, r.value("rows").toArray(),
                         {"seen", "source", "reported_device", "source_port", "destination",
                          "destination_port", "protocol", "packets", "bytes"});
            if (radarStatusLabel_ && r.contains("status")) {
                const auto s = r.value("status").toObject();
                radarStatusLabel_->setText(
                    QString(QCoreApplication::translate(
                                "Window", "Прослушивание: %1 · декод. ошибок: %2 · потерь: %3 · последняя запись: %4 с"))
                        .arg(s.value("listening").toBool() ? "да" : "нет")
                        .arg(s.value("decode_errors").toInteger())
                        .arg(s.value("dropped_records").toInteger())
                        .arg(s.value("last_record_age_seconds").toInteger(-1)));
            }
        });
        callApi("radar.top", {{"limit", 50}}, [this](const QJsonObject &r, const QString &) {
            populateJson(radarTopTable_, r.value("rows").toArray(),
                         {"source", "bytes", "packets", "flows"});
        });
    } else if (page == 8) {
        callApi("audit.list", {{"limit", 200}}, [this](const QJsonObject &r, const QString &) {
            populateJson(audit_, r.value("rows").toArray(), {"time", "action", "detail"});
        });
    }
}
void Window::refreshEngines() {
    if (!engines_ || !dpdkState_)
        return;
    dpdkState_->setText(engines_->dpdkStatus);
    vppState_->setText(engines_->vppStatus);
    dpdkBadge_->setText(engines_->dpdkRunning
                            ? (engines_->dpdkSource == "PCAP" ? "DPDK · PCAP"
                               : engines_->dpdkSource == "PCAP-probe"
                                   ? QCoreApplication::translate("Window", "DPDK · PCAP (демо)")
                               : engines_->dpdkSource == "inline"
                                   ? "DPDK · inline"
                                   : QCoreApplication::translate("Window", "DPDK · работает"))
                            : QCoreApplication::translate("Window", "DPDK · остановлен"));
    vppBadge_->setText(engines_->vppConnected ? QCoreApplication::translate("Window", "VPP · подключён")
                                              : QCoreApplication::translate("Window", "VPP · нет связи"));
    auto stats = engines_->stats;
    if (!stats.isEmpty()) {
        dpdkPackets_->setText(QLocale().toString(qint64(stats["packets"].toDouble())));
        dpdkBytes_->setText(QString(QCoreApplication::translate("Window", "%1 МБ"))
                                .arg(stats["bytes"].toDouble() / 1048576, 0, 'f', 2));
        dpdkDrops_->setText(QString::number(qint64(stats["dropped"].toDouble())));
    }
    const bool enginesDisabled = qApp->property("enginesDisabled").toBool();
    if (ealArgs_ && ealArgs_->text().trimmed().isEmpty() && !enginesDisabled) {
        const auto suggested = engines_->suggestedEalArgs();
        ealArgs_->setPlaceholderText(
            suggested.isEmpty()
                ? QCoreApplication::translate("Window", "например: -l 1 --no-telemetry -a 0000:04:00.0")
                : QCoreApplication::translate("Window", "Авто: ") + suggested);
    }
    if (vppHint_ && enginesDisabled) {
        vppHint_->setText(QCoreApplication::translate(
            "Window", "Автоподключение отключено (--no-engines). Нажмите «Получить состояние» для "
                      "разовой проверки."));
    } else if (vppHint_) {
        if (!engines_->vppConnected)
            vppHint_->setText(QCoreApplication::translate(
                "Window", "VPP не отвечает. Проверьте службу vpp, vppctl и путь к CLI-сокету."));
        else {
            const auto summary = Engines::parseVppInterfaces(engines_->vppOutput);
            if (summary["total"].toInt() > 0 && summary["up"].toInt() == 0)
                vppHint_->setText(QCoreApplication::translate(
                    "Window", "VPP подключён, но ни один интерфейс не имеет link up (carrier down). "
                              "Проверьте кабель/SPAN или поднимите интерфейс через vppctl."));
            else
                vppHint_->setText(QCoreApplication::translate(
                    "Window", "Состояние VPP обновляется автоматически каждые 15 секунд."));
        }
    }
    if (portHint_ && enginesDisabled) {
        portHint_->setText(
            QCoreApplication::translate("Window", "Автоподключение движков отключено (--no-engines)."));
    } else if (portHint_) {
        const auto busy = engines_->vppPorts();
        const auto signature = (engines_->vppConnected ? QString("1|") : QString("0|")) + busy.join(',');
        if (portHint_->property("signature").toString() != signature) {
            portHint_->setProperty("signature", signature);
            QStringList free;
            for (const auto &port : Engines::discoverPorts()) {
                if (port.driver == "vfio-pci" && port.iommu && !busy.contains(port.bdf))
                    free << port.bdf;
            }
            if (!free.isEmpty())
                portHint_->setText(
                    QCoreApplication::translate("Window", "Свободные DPDK-порты (vfio-pci): ") +
                    free.join(", "));
            else if (!busy.isEmpty())
                portHint_->setText(
                    QString(QCoreApplication::translate(
                                "Window", "Свободных DPDK-портов нет: %1 занят VPP. Используйте PCAP или "
                                          "остановите VPP."))
                        .arg(busy.join(", ")));
            else
                portHint_->setText(QCoreApplication::translate(
                    "Window",
                    "Нет Ethernet-портов на vfio-pci. Привяжите NIC к vfio-pci или используйте PCAP."));
        }
    }
    if (stats.isEmpty() && engines_->diagnostics.isEmpty() && engines_->vppOutput.isEmpty()) {
        engineLog_->setPlainText(
            QCoreApplication::translate("Window", "Движки не запущены. Для запуска используйте «Открыть PCAP» или укажите EAL-параметры.") +
            "\n" + vppState_->text());
    } else {
        engineLog_->setPlainText("DPDK\n" + QString::fromUtf8(QJsonDocument(stats).toJson()) + "\n" +
                                 engines_->diagnostics + "\nVPP\n" + engines_->vppOutput);
    }
    dirty_ = true;
}
void Window::importEvents() {
    if (!collector_) {
        notify(QCoreApplication::translate("Window", "Локальный импорт доступен в режиме базы данных сервера"),
               true);
        return;
    }
    auto path = QFileDialog::getOpenFileName(
        this, QCoreApplication::translate("Window", "Импорт журнала"), {},
        QCoreApplication::translate("Window", "Журналы (*.jsonl *.json *.log *.txt);;Все файлы (*)"));
    if (path.isEmpty())
        return;
    QString error;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    int count = 0;
    try {
        count = collector_->importFile(path, &error);
    } catch (const std::exception &e) {
        error = QString::fromUtf8(e.what());
    }
    QApplication::restoreOverrideCursor();
    notify(error.isEmpty()
               ? QString(QCoreApplication::translate("Window", "Импортировано %1 событий")).arg(count)
               : error,
           !error.isEmpty());
    dirty_ = true;
}
void Window::exportEvents() {
    auto *t = stack_->currentIndex() == 1 ? alerts_ : events_;
    auto path = QFileDialog::getSaveFileName(this, QCoreApplication::translate("Window", "Экспорт событий"),
                                             "events.csv", "CSV (*.csv)");
    if (path.isEmpty())
        return;
    QString out;
    auto quote = [](QString s) {
        if (!s.isEmpty() && QString("=+-@\t\r").contains(s[0]))
            s.prepend('\'');
        s.replace('"', "\"\"");
        return '"' + s + '"';
    };
    for (int row = -1; row < t->rowCount(); ++row) {
        QStringList cells;
        for (int col = 0; col < t->columnCount(); ++col)
            cells << quote(row < 0 ? t->horizontalHeaderItem(col)->text() : t->item(row, col)->text());
        out += cells.join(',') + '\n';
    }
    QString error;
    if (save(path, QByteArray::fromHex("efbbbf") + out.toUtf8(), &error)) {
        if (store_)
            store_->audit("events.export", path);
        notify(QCoreApplication::translate("Window", "Видимые события экспортированы"));
    } else
        notify(error, true);
}
void Window::eventDialog(QTableWidget *t) {
    const auto obj = selectedObject(t);
    if (obj.isEmpty())
        return;
    QDialog d(this);
    d.setWindowTitle(QString(QCoreApplication::translate("Window", "Событие #%1"))
                         .arg(obj.value("id").toInteger()));
    d.resize(780, 560);
    auto *l = new QVBoxLayout(&d);
    auto *text = new QTextEdit;
    text->setReadOnly(true);
    text->setPlainText(QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Indented)));
    l->addWidget(text);
    auto *close = new QDialogButtonBox(QDialogButtonBox::Close);
    l->addWidget(close);
    connect(close, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    d.exec();
}
void Window::incidentDialog() {
    const auto inc = selectedObject(incidents_);
    const qint64 id = inc.value("id").toInteger();
    if (!id) {
        notify(QCoreApplication::translate("Window", "Выберите инцидент"));
        return;
    }
    QDialog d(this);
    d.setWindowTitle(QString(QCoreApplication::translate("Window", "Карточка инцидента #%1")).arg(id));
    d.resize(920, 680);
    auto *l = new QVBoxLayout(&d);
    auto *heading = label(inc.value("title").toString(), "cardTitle");
    heading->setWordWrap(true);
    l->addWidget(heading);
    const QString metaStr = QString("%1 · %2 · SLA: %3 · %4")
                                .arg(inc.value("host").toString(),
                                     severityLabel(inc.value("severity").toString()),
                                     inc.value("sla_due").toString().isEmpty()
                                         ? QStringLiteral("—")
                                         : localTime(inc.value("sla_due").toString()),
                                     inc.value("tags").toString());
    l->addWidget(label(metaStr, "muted"));

    auto *ctrl = new QHBoxLayout;
    auto *status = combo({QCoreApplication::translate("Window", "Открыт"),
                          QCoreApplication::translate("Window", "Расследование"),
                          QCoreApplication::translate("Window", "Решён"),
                          QCoreApplication::translate("Window", "Ложное срабатывание")});
    const QStringList codes{"open", "investigating", "resolved", "false_positive"};
    status->setCurrentIndex(qMax(0, codes.indexOf(inc.value("status").toString())));
    ctrl->addWidget(label(QCoreApplication::translate("Window", "Статус:")));
    ctrl->addWidget(status);
    auto *assigneeEdit = new QLineEdit(inc.value("assignee").toString());
    assigneeEdit->setPlaceholderText(QCoreApplication::translate("Window", "Ответственный аналитик"));
    ctrl->addWidget(label(QCoreApplication::translate("Window", "Ответственный:")));
    ctrl->addWidget(assigneeEdit, 1);
    auto *assignBtn = button(QCoreApplication::translate("Window", "Назначить"));
    ctrl->addWidget(assignBtn);
    auto *blockBtn = button(QCoreApplication::translate("Window", "Блок IP…"), "danger");
    ctrl->addWidget(blockBtn);
    l->addLayout(ctrl);

    auto *note = new QTextEdit;
    note->setMaximumHeight(85);
    note->setPlaceholderText(
        QCoreApplication::translate("Window", "Заметка расследования / предпринятые действия"));
    note->setPlainText(inc.value("note").toString());
    l->addWidget(note);

    l->addWidget(label(QCoreApplication::translate("Window", "Лента событий узла (±15 минут)"), "cardTitle"));
    auto *tlTable = table({QCoreApplication::translate("Window", "Время"),
                           QCoreApplication::translate("Window", "Источник"),
                           QCoreApplication::translate("Window", "Код"),
                           QCoreApplication::translate("Window", "Пользователь"),
                           QCoreApplication::translate("Window", "Приоритет"),
                           QCoreApplication::translate("Window", "Сообщение")});
    l->addWidget(tlTable, 2);

    l->addWidget(label(QCoreApplication::translate("Window", "Комментарии расследования"), "cardTitle"));
    auto *commentsTable = table({QCoreApplication::translate("Window", "Время"),
                                 QCoreApplication::translate("Window", "Автор"),
                                 QCoreApplication::translate("Window", "Комментарий")});
    commentsTable->setMaximumHeight(140);
    l->addWidget(commentsTable, 1);

    auto *addComRow = new QHBoxLayout;
    auto *comInput = new QLineEdit;
    comInput->setPlaceholderText(QCoreApplication::translate("Window", "Добавить комментарий в карточку…"));
    auto *comBtn = button(QCoreApplication::translate("Window", "Добавить"));
    addComRow->addWidget(comInput, 1);
    addComRow->addWidget(comBtn);
    l->addLayout(addComRow);

    auto loadTimelineAndComments = [&] {
        callApi("incidents.timeline", {{"id", id}, {"window_minutes", 15}, {"limit", 100}},
                [&](const QJsonObject &r, const QString &) {
                    populateJson(tlTable, r.value("rows").toArray(),
                                 {"time", "source", "event_code", "user_name", "severity", "message"});
                });
        callApi("incidents.comments", {{"id", id}}, [&](const QJsonObject &r, const QString &) {
            populateJson(commentsTable, r.value("rows").toArray(), {"created", "author", "comment"});
        });
    };
    loadTimelineAndComments();

    connect(assignBtn, &QPushButton::clicked, &d, [&] {
        callApi("incidents.assign", {{"id", id}, {"assignee", assigneeEdit->text().trimmed()}},
                [&](const QJsonObject &, const QString &e) {
                    notify(e.isEmpty() ? QCoreApplication::translate("Window", "Ответственный назначен") : e,
                           !e.isEmpty());
                });
    });
    connect(comBtn, &QPushButton::clicked, &d, [&] {
        const QString msg = comInput->text().trimmed();
        if (msg.isEmpty())
            return;
        callApi("incidents.comment", {{"id", id}, {"comment", msg}},
                [&](const QJsonObject &, const QString &e) {
                    if (!e.isEmpty()) {
                        notify(e, true);
                        return;
                    }
                    comInput->clear();
                    loadTimelineAndComments();
                });
    });
    connect(blockBtn, &QPushButton::clicked, &d, [&] { blockIpDialog({}, id); });

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    l->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    if (d.exec() == QDialog::Accepted) {
        const QString newAssignee = assigneeEdit->text().trimmed();
        if (newAssignee != inc.value("assignee").toString())
            callApi("incidents.assign", {{"id", id}, {"assignee", newAssignee}});
        callApi("incidents.update",
                {{"id", id}, {"status", codes[status->currentIndex()]}, {"note", note->toPlainText()}},
                [this](const QJsonObject &, const QString &e) {
                    if (!e.isEmpty())
                        notify(e, true);
                    refreshData();
                });
    }
}
void Window::editAssetDialog() {
    const auto obj = selectedObject(assets_);
    const QString host = obj.value("host").toString();
    if (host.isEmpty()) {
        notify(QCoreApplication::translate("Window", "Выберите актив в таблице"));
        return;
    }
    QDialog d(this);
    d.setWindowTitle(QString(QCoreApplication::translate("Window", "Карточка актива: %1")).arg(host));
    auto *f = new QFormLayout(&d);
    auto *crit = new QComboBox;
    for (const auto &k : {"low", "medium", "high", "critical"})
        crit->addItem(criticalityLabel(k), QString::fromLatin1(k));
    const int critIdx = crit->findData(obj.value("criticality").toString("medium"));
    if (critIdx >= 0)
        crit->setCurrentIndex(critIdx);
    auto *owner = new QLineEdit(obj.value("owner").toString());
    auto *tags = new QLineEdit(obj.value("tags").toString());
    f->addRow(QCoreApplication::translate("Window", "Критичность (эскалация инцидентов)"), crit);
    f->addRow(QCoreApplication::translate("Window", "Владелец"), owner);
    f->addRow(QCoreApplication::translate("Window", "Теги"), tags);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    f->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    if (d.exec() == QDialog::Accepted) {
        callApi("assets.update",
                {{"host", host},
                 {"criticality", crit->currentData().toString()},
                 {"owner", owner->text().trimmed()},
                 {"tags", tags->text().trimmed()}},
                [this](const QJsonObject &, const QString &e) {
                    notify(e.isEmpty() ? QCoreApplication::translate("Window", "Карточка актива обновлена") : e,
                           !e.isEmpty());
                    refreshData();
                });
    }
}
void Window::editCorrelation(bool editing) {
    auto id = editing ? selected(rules_) : 0;
    if (editing && !id) {
        notify(QCoreApplication::translate("Window", "Выберите правило"));
        return;
    }
    QJsonObject r;
    if (id)
        r = selectedObject(rules_);
    QDialog d(this);
    d.setWindowTitle(editing ? QCoreApplication::translate("Window", "Изменить правило")
                             : QCoreApplication::translate("Window", "Новое правило корреляции"));
    d.setMinimumWidth(520);
    auto *f = new QFormLayout(&d);
    auto *name = new QLineEdit(r["name"].toString()), *pattern = new QLineEdit(r["pattern"].toString());
    auto *threshold = new QSpinBox;
    threshold->setRange(1, 100000);
    threshold->setValue(r.value("threshold").toInt(1));
    auto *window = new QSpinBox;
    window->setRange(1, 86400);
    window->setValue(r.value("window_seconds").toInt(300));
    auto *severity = new QComboBox;
    for (const auto &k : {"info", "low", "medium", "high", "critical"})
        severity->addItem(severityLabel(k), QString::fromLatin1(k));
    const int sevIdx = severity->findData(r.value("severity").toString("high"));
    if (sevIdx >= 0)
        severity->setCurrentIndex(sevIdx);
    auto *enabled = new QCheckBox(QCoreApplication::translate("Window", "Включено"));
    enabled->setChecked(r.value("enabled").toVariant().toInt() != 0);
    f->addRow(QCoreApplication::translate("Window", "Название"), name);
    f->addRow(QCoreApplication::translate("Window", "Текст содержит"), pattern);
    f->addRow(QCoreApplication::translate("Window", "Число событий"), threshold);
    f->addRow(QCoreApplication::translate("Window", "Окно, секунд"), window);
    f->addRow(QCoreApplication::translate("Window", "Приоритет"), severity);
    f->addRow("", enabled);
    auto *err = label("");
    err->setWordWrap(true);
    f->addRow(err);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    f->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &d, [&] {
        if (name->text().trimmed().isEmpty() || pattern->text().trimmed().isEmpty() ||
            name->text().size() > 100 || pattern->text().size() > 256) {
            err->setText(QCoreApplication::translate(
                "Window", "Укажите название (до 100) и непустой шаблон (до 256 символов)"));
            return;
        }
        d.accept();
    });
    if (d.exec() != QDialog::Accepted)
        return;
    if (store_) {
        QVariantList values = {name->text(),    pattern->text(),                  threshold->value(),
                               window->value(), severity->currentData().toString(), int(enabled->isChecked())};
        if (id) {
            values << id;
            store_->exec(
                "UPDATE rules SET name=?,pattern=?,threshold=?,window_seconds=?,severity=?,enabled=? WHERE id=?",
                values);
            store_->exec("DELETE FROM matches WHERE rule_id=?", {id});
        } else {
            store_->exec(
                "INSERT INTO rules(name,pattern,threshold,window_seconds,severity,enabled) VALUES(?,?,?,?,?,?)",
                values);
        }
        store_->audit("rule.save", name->text());
        dirty_ = true;
    } else {
        callApi("rules.save",
                {{"name", name->text()},
                 {"pattern", pattern->text()},
                 {"threshold", threshold->value()},
                 {"window_seconds", window->value()},
                 {"severity", severity->currentData().toString()},
                 {"enabled", enabled->isChecked()}},
                [this](const QJsonObject &, const QString &e) {
                    if (!e.isEmpty())
                        notify(e, true);
                    refreshData();
                });
    }
}
void Window::deleteRow(QTableWidget *t, const QString &name) {
    if (!store_)
        return;
    auto id = selected(t);
    if (!id)
        return;
    if (QMessageBox::question(
            this, QCoreApplication::translate("Window", "Удаление"),
            QString(QCoreApplication::translate("Window", "Удалить правило #%1?")).arg(id)) !=
        QMessageBox::Yes)
        return;
    if (name == "rules")
        store_->exec("DELETE FROM matches WHERE rule_id=?", {id});
    store_->exec(QString("DELETE FROM %1 WHERE id=?").arg(name), {id});
    store_->audit(name + ".delete", QString::number(id));
    dirty_ = true;
}
void Window::enrollDeviceDialog() {
    const auto file = QFileDialog::getOpenFileName(
        this, QCoreApplication::translate("Window", "Сертификат нового компьютера"), {},
        QCoreApplication::translate("Window", "Сертификаты (*.crt *.pem *.cer)"));
    if (file.isEmpty())
        return;
    QString id;
    try {
        id = fleet::certificateId(file);
    } catch (const std::exception &e) {
        notify(QString::fromUtf8(e.what()), true);
        return;
    }
    bool ok = false;
    const QString group = QInputDialog::getText(
        this, QCoreApplication::translate("Window", "Регистрация компьютера"),
        QCoreApplication::translate("Window", "Группа"), QLineEdit::Normal, "default", &ok);
    if (!ok)
        return;
    callApi("enrollment.create", {{"identity", id}, {"group", group}},
            [this](const QJsonObject &r, const QString &e) {
                if (!e.isEmpty()) {
                    notify(e, true);
                    return;
                }
                const auto dest = QFileDialog::getSaveFileName(
                    this, QCoreApplication::translate("Window", "Сохранить одноразовый код подключения"),
                    "enrollment.token");
                if (dest.isEmpty())
                    return;
                try {
                    fleet::writePrivate(dest, r.value("token").toString().toUtf8());
                    notify(QCoreApplication::translate(
                        "Window", "Одноразовый код сохранён (0600). Действует 1 час для выбранного сертификата."));
                } catch (const std::exception &ex) {
                    notify(QString::fromUtf8(ex.what()), true);
                }
            });
}
void Window::assignDeviceGroupDialog() {
    const auto row = selectedObject(fleetDevices_);
    if (row.isEmpty()) {
        notify(QCoreApplication::translate("Window", "Выберите компьютер"));
        return;
    }
    bool ok = false;
    const QString name = QInputDialog::getText(
        this, QCoreApplication::translate("Window", "Назначить группу"),
        QCoreApplication::translate("Window", "Имя существующей группы:"), QLineEdit::Normal,
        row.value("group_name").toString(), &ok);
    if (ok && !name.trimmed().isEmpty()) {
        callApi("devices.group", {{"identity", row.value("identity")}, {"group", name.trimmed()}},
                [this](const QJsonObject &, const QString &e) {
                    notify(e.isEmpty() ? QCoreApplication::translate("Window", "Группа обновлена") : e, !e.isEmpty());
                    refreshData();
                });
    }
}
void Window::runDeviceCommand(const QString &method, const QString &confirmMsg) {
    const auto row = selectedObject(fleetDevices_);
    if (row.isEmpty()) {
        notify(QCoreApplication::translate("Window", "Выберите управляемый компьютер"));
        return;
    }
    if (!confirmMsg.isEmpty() &&
        QMessageBox::question(this, "Sentinel SOAR", confirmMsg) != QMessageBox::Yes)
        return;
    callApi(method, {{"identity", row.value("identity")}}, [this](const QJsonObject &, const QString &e) {
        notify(e.isEmpty() ? QCoreApplication::translate("Window", "Команда выполнена / отправлена агенту") : e,
               !e.isEmpty());
        refreshData();
    });
}
void Window::assignUpdateDialog() {
    callApi("updates.list", {}, [this](const QJsonObject &r, const QString &e) {
        if (!e.isEmpty()) {
            notify(e, true);
            return;
        }
        const auto rows = r.value("rows").toArray();
        if (rows.isEmpty()) {
            notify(QCoreApplication::translate("Window", "Нет доступных подписанных пакетов обновления"));
            return;
        }
        QStringList items;
        for (const auto &v : rows)
            items << v.toObject().value("file").toString();
        bool ok = false;
        const QString file = QInputDialog::getItem(
            this, QCoreApplication::translate("Window", "Назначить обновление"),
            QCoreApplication::translate("Window", "Подписанный пакет:"), items, 0, false, &ok);
        if (!ok || file.isEmpty())
            return;
        const QString group = groupCombo_ ? groupCombo_->currentText() : QStringLiteral("default");
        callApi("updates.assign", {{"group", group}, {"platform", "linux"}, {"file", file}},
                [this](const QJsonObject &, const QString &ae) {
                    notify(ae.isEmpty() ? QCoreApplication::translate("Window", "Обновление назначено группе") : ae,
                           !ae.isEmpty());
                });
    });
}
void Window::blockIpDialog(const QString &defaultIp, qint64 incidentId) {
    QDialog d(this);
    d.setWindowTitle(QCoreApplication::translate("Window", "SOAR · Заблокировать IP по всему парку"));
    auto *f = new QFormLayout(&d);
    auto *ipEdit = new QLineEdit(defaultIp);
    ipEdit->setPlaceholderText("203.0.113.10");
    auto *reasonEdit = new QLineEdit(QCoreApplication::translate("Window", "Ручная блокировка SOAR"));
    auto *ttlSpin = new QSpinBox;
    ttlSpin->setRange(0, 8760);
    ttlSpin->setValue(24);
    f->addRow(QCoreApplication::translate("Window", "Внешний IPv4 / IPv6:"), ipEdit);
    f->addRow(QCoreApplication::translate("Window", "Причина:"), reasonEdit);
    f->addRow(QCoreApplication::translate("Window", "Срок (часов, 0 = бессрочно):"), ttlSpin);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    f->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    if (d.exec() != QDialog::Accepted)
        return;
    callApi("commands.block_ip",
            {{"ip", ipEdit->text().trimmed()},
             {"reason", reasonEdit->text().trimmed()},
             {"incident_id", incidentId},
             {"hours", ttlSpin->value()}},
            [this](const QJsonObject &, const QString &e) {
                notify(e.isEmpty() ? QCoreApplication::translate("Window", "IP добавлен в динамический drop-лист политик NGFW") : e,
                       !e.isEmpty());
                refreshData();
            });
}
void Window::unblockSelectedIp() {
    const auto row = selectedObject(blockedIpsTable_);
    const QString ip = row.value("ip").toString();
    if (ip.isEmpty()) {
        notify(QCoreApplication::translate("Window", "Выберите IP в таблице блокировок"));
        return;
    }
    callApi("commands.unblock_ip", {{"ip", ip}}, [this](const QJsonObject &, const QString &e) {
        notify(e.isEmpty() ? QCoreApplication::translate("Window", "IP удалён из блок-листа") : e, !e.isEmpty());
        refreshData();
    });
}
void Window::editGroupPolicyDialog() {
    const QString group = groupCombo_ ? groupCombo_->currentText() : QStringLiteral("default");
    callApi("policies.get", {{"group", group}}, [this](const QJsonObject &response, const QString &err) {
        if (!err.isEmpty()) {
            notify(err, true);
            return;
        }
        QDialog dialog(this);
        dialog.setWindowTitle(QString(QCoreApplication::translate("Window", "Политика группы «%1»"))
                                  .arg(response.value("group").toString()));
        dialog.resize(700, 560);
        auto value = response.value("policy").toObject();
        auto *layout = new QFormLayout(&dialog);
        auto *firewallBtn = new QPushButton(QCoreApplication::translate("Window", "Настроить firewall / NGFW…"));
        layout->addRow(firewallBtn);
        const auto av = value.value("antivirus").toObject();
        auto *enabled = new QCheckBox(QCoreApplication::translate("Window", "Проверять по расписанию"));
        enabled->setChecked(av.value("enabled").toBool());
        layout->addRow(enabled);
        auto *paths = new QPlainTextEdit, *exclusions = new QPlainTextEdit;
        QStringList list;
        for (const auto &v : av.value("paths").toArray())
            list << v.toString();
        paths->setPlainText(list.join('\n'));
        list.clear();
        for (const auto &v : av.value("exclusions").toArray())
            list << v.toString();
        exclusions->setPlainText(list.join('\n'));
        layout->addRow(QCoreApplication::translate("Window", "Папки для проверки"), paths);
        layout->addRow(QCoreApplication::translate("Window", "Исключения"), exclusions);
        auto *interval = new QSpinBox;
        interval->setRange(5, 43200);
        interval->setValue(av.value("interval_minutes").toInt(1440));
        layout->addRow(QCoreApplication::translate("Window", "Интервал, минут"), interval);
        connect(firewallBtn, &QPushButton::clicked, &dialog, [&] {
            QTemporaryDir temporary;
            Store drafts(temporary.filePath("draft.sqlite"));
            const auto fw = value.value("firewall").toObject();
            for (auto it = fw.begin(); it != fw.end(); ++it)
                drafts.exec("INSERT INTO meta(key,value) VALUES(?,?)",
                            {"ngfw." + it.key() + ".draft",
                             QString::fromUtf8(QJsonDocument(it.value().toObject()).toJson(QJsonDocument::Compact))});
            QDialog editor(&dialog);
            editor.setWindowTitle(QCoreApplication::translate("Window", "Firewall группы"));
            editor.resize(1120, 760);
            auto *box = new QVBoxLayout(&editor);
            auto *page = new NgfwPage(drafts, true);
            page->setPolicyEditorOnly();
            box->addWidget(page);
            auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
            box->addWidget(buttons);
            connect(buttons, &QDialogButtonBox::accepted, &editor, [&] {
                if (page->saveChanges())
                    editor.accept();
            });
            connect(buttons, &QDialogButtonBox::rejected, &editor, &QDialog::reject);
            if (editor.exec() == QDialog::Accepted) {
                QJsonObject profiles;
                for (const auto &backend : {"linux", "windows", "dpdk"}) {
                    const auto text = drafts.scalar("SELECT value FROM meta WHERE key=?",
                                                    {"ngfw." + QString(backend) + ".draft"}).toString();
                    if (!text.isEmpty())
                        profiles[backend] = QJsonDocument::fromJson(text.toUtf8()).object();
                }
                value["firewall"] = profiles;
            }
        });
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        layout->addRow(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() != QDialog::Accepted)
            return;
        QJsonArray dirs, excluded;
        for (const auto &line : paths->toPlainText().split('\n'))
            if (!line.trimmed().isEmpty())
                dirs.append(line.trimmed());
        for (const auto &line : exclusions->toPlainText().split('\n'))
            if (!line.trimmed().isEmpty())
                excluded.append(line.trimmed());
        value["antivirus"] = QJsonObject{{"enabled", enabled->isChecked()},
                                         {"paths", dirs},
                                         {"exclusions", excluded},
                                         {"interval_minutes", interval->value()}};
        callApi("policies.set",
                {{"group", response.value("group")},
                 {"expected_revision", response.value("revision")},
                 {"policy", value}},
                [this](const QJsonObject &, const QString &se) {
                    notify(se.isEmpty() ? QCoreApplication::translate("Window", "Политика группы сохранена") : se,
                           !se.isEmpty());
                });
    });
}
void Window::toggleDetection() {
    const auto obj = selectedObject(detectionsTable_);
    if (obj.isEmpty())
        return;
    const bool enabled = obj.value("enabled").toVariant().toInt() != 0;
    callApi("detections.toggle", {{"id", obj.value("id")}, {"enabled", !enabled}},
            [this](const QJsonObject &, const QString &e) {
                if (!e.isEmpty())
                    notify(e, true);
                refreshData();
            });
}
void Window::importDetections() {
    const auto file = QFileDialog::getOpenFileName(this, QCoreApplication::translate("Window", "Импорт правил Sigma (JSON)"),
                                                   {}, "JSON (*.json)");
    if (file.isEmpty())
        return;
    try {
        const auto bytes = fleet::readFile(file, 4 * 1024 * 1024);
        const auto doc = QJsonDocument::fromJson(bytes);
        QJsonArray arr;
        if (doc.isArray())
            arr = doc.array();
        else if (doc.isObject() && doc.object().value("rules").isArray())
            arr = doc.object().value("rules").toArray();
        else if (doc.isObject())
            arr = QJsonArray{doc.object()};
        callApi("detections.import", {{"rules", arr}}, [this](const QJsonObject &r, const QString &e) {
            if (!e.isEmpty()) {
                notify(e, true);
                return;
            }
            notify(QString(QCoreApplication::translate("Window", "Импортировано правил: %1, ошибок: %2"))
                       .arg(r.value("imported").toInt())
                       .arg(r.value("errors").toArray().size()));
            refreshData();
        });
    } catch (const std::exception &e) {
        notify(QString::fromUtf8(e.what()), true);
    }
}
void Window::testDetectionDialog() {
    QJsonObject initialRule = selectedObject(detectionsTable_).value("body").toObject();
    if (initialRule.isEmpty())
        initialRule = QJsonObject{{"id", "test-rule"},
                                  {"title", "Test rule"},
                                  {"level", "high"},
                                  {"detection", QJsonObject{{"selection", QJsonObject{{"EventID", "4625"}}},
                                                            {"condition", "selection"}}}};
    QDialog d(this);
    d.setWindowTitle(QCoreApplication::translate("Window", "Проверка правила Sigma на событии"));
    d.resize(760, 620);
    auto *l = new QVBoxLayout(&d);
    auto *ruleEdit = new QPlainTextEdit;
    ruleEdit->setPlainText(QString::fromUtf8(QJsonDocument(initialRule).toJson(QJsonDocument::Indented)));
    auto *eventEdit = new QPlainTextEdit;
    eventEdit->setPlainText(R"({"source":"Windows Event Log","host":"pc-01","message":"<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>10.0.0.5</Data></EventData></Event>"})");
    auto *resultLabel = new QLabel;
    resultLabel->setWordWrap(true);
    l->addWidget(label(QCoreApplication::translate("Window", "JSON правила:")));
    l->addWidget(ruleEdit, 1);
    l->addWidget(label(QCoreApplication::translate("Window", "JSON события:")));
    l->addWidget(eventEdit, 1);
    l->addWidget(resultLabel);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *runBtn = buttons->addButton(QCoreApplication::translate("Window", "Проверить"), QDialogButtonBox::ActionRole);
    l->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    connect(runBtn, &QPushButton::clicked, &d, [&] {
        const auto rDoc = QJsonDocument::fromJson(ruleEdit->toPlainText().toUtf8());
        const auto eDoc = QJsonDocument::fromJson(eventEdit->toPlainText().toUtf8());
        if (!rDoc.isObject() || !eDoc.isObject()) {
            resultLabel->setText(QCoreApplication::translate("Window", "Введите корректные JSON-объекты"));
            return;
        }
        callApi("detections.test", {{"rule", rDoc.object()}, {"event", eDoc.object()}},
                [&](const QJsonObject &res, const QString &err) {
                    if (!err.isEmpty()) {
                        resultLabel->setText(err);
                        return;
                    }
                    resultLabel->setText(
                        QString(QCoreApplication::translate(
                                    "Window", "Скомпилировано: %1 · Совпадение: %2 · Ключ: %3 · Причина: %4"))
                            .arg(res.value("compiled").toBool() ? QCoreApplication::translate("Window", "да")
                                                                : QCoreApplication::translate("Window", "нет"))
                            .arg(res.value("matched").toBool() ? QCoreApplication::translate("Window", "да")
                                                               : QCoreApplication::translate("Window", "нет"))
                                             .arg(res.value("group_key").toString())
                                             .arg(res.value("reason").toString()));
                });
    });
    d.exec();
}
void Window::toggleSequence() {
    const auto obj = selectedObject(sequencesTable_);
    if (obj.isEmpty())
        return;
    const bool enabled = obj.value("enabled").toVariant().toInt() != 0;
    callApi("sequences.toggle", {{"id", obj.value("id")}, {"enabled", !enabled}},
            [this](const QJsonObject &, const QString &e) {
                if (!e.isEmpty())
                    notify(e, true);
                refreshData();
            });
}
void Window::importIoc() {
    const auto file = QFileDialog::getOpenFileName(
        this, QCoreApplication::translate("Window", "Импорт IOC (JSON, TXT или CSV)"), {},
        "IOC (*.json *.txt *.csv)");
    if (file.isEmpty())
        return;
    try {
        const auto bytes = fleet::readFile(file, 4 * 1024 * 1024);
        QJsonArray arr;
        const auto doc = QJsonDocument::fromJson(bytes);
        if (doc.isObject() && doc.object().value("indicators").isArray()) {
            arr = doc.object().value("indicators").toArray();
        } else if (doc.isArray()) {
            arr = doc.array();
        } else {
            for (const auto &rawLine : QString::fromUtf8(bytes).split('\n', Qt::SkipEmptyParts)) {
                const QString line = rawLine.trimmed();
                if (line.isEmpty() || line.startsWith('#'))
                    continue;
                const QString tok = line.section(',', 0, 0).trimmed();
                QString t = "domain";
                if (tok.startsWith("http://") || tok.startsWith("https://"))
                    t = "url";
                else if (tok.contains('/') && !QHostAddress::parseSubnet(tok).first.isNull())
                    t = "cidr";
                else if (!QHostAddress(tok).isNull())
                    t = "ip";
                else if (QRegularExpression("^[0-9a-fA-F]{64}$").match(tok).hasMatch())
                    t = "sha256";
                arr.append(QJsonObject{{"type", t}, {"value", tok}, {"source", "console"}});
            }
        }
        callApi("ioc.import", {{"indicators", arr}}, [this](const QJsonObject &r, const QString &e) {
            if (!e.isEmpty()) {
                notify(e, true);
                return;
            }
            notify(QString(QCoreApplication::translate("Window", "Импортировано IOC: %1, ошибок: %2"))
                       .arg(r.value("imported").toInt())
                       .arg(r.value("errors").toArray().size()));
            refreshData();
        });
    } catch (const std::exception &e) {
        notify(QString::fromUtf8(e.what()), true);
    }
}
void Window::deleteIoc() {
    const auto row = selectedObject(iocTable_);
    if (row.isEmpty())
        return;
    callApi("ioc.delete", {{"type", row.value("type")}, {"value", row.value("value")}},
            [this](const QJsonObject &, const QString &e) {
                if (!e.isEmpty())
                    notify(e, true);
                refreshData();
            });
}
void Window::coldArchiveDialog() {
    const QString script = maintenanceHelperScript("sentinel-maintenance.py");
    if (script.isEmpty()) {
        notify(QCoreApplication::translate("Window", "Не найден помощник sentinel-maintenance.py"), true);
        return;
    }
    const QString outDir = QFileDialog::getExistingDirectory(
        this, QCoreApplication::translate("Window", "Выберите папку для холодного архива событий"));
    if (outDir.isEmpty())
        return;
    QStringList args{script, "archive-events", "--output", outDir, "--older-than-days", "0"};
    if (store_ && store_->path().endsWith(".sqlite"))
        args << "--db" << store_->path();
    else {
        const auto cfg = QFileDialog::getOpenFileName(
            this, QCoreApplication::translate("Window", "Выберите server.json для архивации PostgreSQL"),
            {}, "JSON (*.json)");
        if (cfg.isEmpty())
            return;
        args << "--config" << cfg;
    }
    QProcess proc;
    proc.start("python3", args);
    proc.waitForFinished(30000);
    const auto out = QString::fromUtf8(proc.readAllStandardOutput());
    notify(proc.exitCode() == 0
               ? QCoreApplication::translate("Window", "Холодный архив (events.jsonl.gz + manifest.json) создан")
               : QCoreApplication::translate("Window", "Ошибка архивации: ") + out,
           proc.exitCode() != 0);
}
void Window::generateDigestNow() {
    const QString script = maintenanceHelperScript("scheduled-report.py");
    if (script.isEmpty()) {
        notify(QCoreApplication::translate("Window", "Не найден скрипт scheduled-report.py"), true);
        return;
    }
    const QString outDir = QFileDialog::getExistingDirectory(
        this, QCoreApplication::translate("Window", "Папка для сохранения дайджеста (JSON + HTML)"));
    if (outDir.isEmpty())
        return;
    QStringList args{script, "--output", outDir, "--hours", "24"};
    if (store_ && store_->path().endsWith(".sqlite"))
        args << "--db" << store_->path();
    else {
        const auto cfg = QFileDialog::getOpenFileName(
            this, QCoreApplication::translate("Window", "Выберите server.json"), {}, "JSON (*.json)");
        if (cfg.isEmpty())
            return;
        args << "--config" << cfg;
    }
    QProcess proc;
    proc.start("python3", args);
    proc.waitForFinished(30000);
    const auto out = QString::fromUtf8(proc.readAllStandardOutput());
    if (reportPreview_)
        reportPreview_->setPlainText(out);
    notify(proc.exitCode() == 0 ? QCoreApplication::translate("Window", "Сводный дайджест сформирован")
                                : QCoreApplication::translate("Window", "Ошибка формирования дайджеста"),
           proc.exitCode() != 0);
}
void Window::scan() {
    if (scanner_.busy()) {
        notify(QCoreApplication::translate("Window", "Проверка уже выполняется"));
        return;
    }
    auto path = scanPath_->text().trimmed();
    if (path.isEmpty()) {
        notify(QCoreApplication::translate("Window", "Выберите файл или папку"));
        return;
    }
    if (scanner_.start(path, hashes_)) {
        scanStatus_->setText(QCoreApplication::translate(
            "Window", "Выполняется проверка… Можно продолжать работу или отменить её."));
        dirty_ = true;
    }
}
void Window::loadHashes() {
    auto path =
        QFileDialog::getOpenFileName(this, QCoreApplication::translate("Window", "Сигнатуры SHA-256"), {},
                                     QCoreApplication::translate("Window", "Текст (*.txt *.sha256)"));
    if (path.isEmpty())
        return;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly) || f.size() > 4 * 1024 * 1024) {
        notify(QCoreApplication::translate("Window", "Не удалось прочитать файл (лимит 4 МБ)"), true);
        return;
    }
    QMap<QString, QString> next;
    int invalid = 0;
    while (!f.atEnd()) {
        auto line = QString::fromUtf8(f.readLine()).trimmed();
        if (line.isEmpty() || line.startsWith('#'))
            continue;
        auto match = QRegularExpression("^([a-fA-F0-9]{64})(?:\\s+(.+))?$").match(line);
        if (!match.hasMatch()) {
            ++invalid;
            continue;
        }
        next.insert(match.captured(1).toLower(),
                    match.captured(2).isEmpty() ? "Custom-SHA256" : match.captured(2));
    }
    if (invalid) {
        notify(QString(QCoreApplication::translate("Window", "Импорт отменён: некорректных строк — %1"))
                   .arg(invalid),
               true);
        return;
    }
    hashes_ = next;
    if (store_)
        store_->audit("antivirus.signatures", QString::number(hashes_.size()));
    notify(
        QString(QCoreApplication::translate("Window", "Загружено SHA-256 сигнатур: %1 (на текущую сессию)"))
            .arg(hashes_.size()));
}
void Window::isolate() {
    if (!store_) {
        notify(QCoreApplication::translate("Window", "Локальный карантин доступен на этом узле"), true);
        return;
    }
    int row = findings_->currentRow();
    if (row < 0 || row >= scanFindings_.size()) {
        notify(QCoreApplication::translate("Window", "Выберите обнаруженный файл"));
        return;
    }
    auto finding = scanFindings_[row];
    if (QMessageBox::question(this, QCoreApplication::translate("Window", "Карантин"),
                              QCoreApplication::translate("Window", "Переместить файл в карантин?\n") +
                                  finding.path) != QMessageBox::Yes)
        return;
    QString error;
    auto root = demo_ ? QFileInfo(store_->path()).absolutePath()
                      : QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (Scanner::quarantine(*store_, finding, QDir(root).filePath("quarantine"), &error))
        notify(QCoreApplication::translate("Window",
                                           "Файл изолирован. Восстановление доступно во вкладке карантина."));
    else
        notify(error, true);
    dirty_ = true;
}
void Window::restore() {
    if (!store_)
        return;
    auto id = selected(quarantine_);
    if (!id)
        return;
    auto row = store_->rows("SELECT * FROM quarantine WHERE id=?", {id}).first();
    if (QMessageBox::warning(
            this, QCoreApplication::translate("Window", "Восстановление"),
            QCoreApplication::translate("Window", "Восстановленный файл может содержать угрозу. Продолжить?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    auto path = QFileDialog::getSaveFileName(this, QCoreApplication::translate("Window", "Восстановить файл"),
                                             row["original"].toString());
    if (path.isEmpty())
        return;
    QString error;
    if (Scanner::restore(*store_, id, path, &error))
        notify(QCoreApplication::translate("Window", "Файл восстановлен без разрешения на исполнение"));
    else
        notify(error, true);
    dirty_ = true;
}
void Window::saveReport(bool json) {
    auto path = QFileDialog::getSaveFileName(this, QCoreApplication::translate("Window", "Сохранить отчёт"),
                                             json ? "sentinel-report.json" : "sentinel-report.html",
                                             json ? "JSON (*.json)" : "HTML (*.html)");
    if (path.isEmpty())
        return;
    if (!store_) {
        QString out = reportPreview_ ? reportPreview_->toPlainText() : QStringLiteral("{}");
        QString error;
        if (save(path, out.toUtf8(), &error))
            notify(QCoreApplication::translate("Window", "Отчёт сохранён"));
        else
            notify(error, true);
        return;
    }
    QString content;
    if (json)
        content = store_->exportJson();
    else {
        content =
            "<!doctype html><html lang='ru'><meta charset='utf-8'><title>Sentinel "
            "SIEM</title><style>body{font:15px "
            "system-ui;margin:48px;color:#17213f}table{border-collapse:collapse;width:100%}td,th{padding:"
            "10px;border-bottom:1px solid #ddd;text-align:left}</style><h1>Sentinel SIEM</h1>" +
            reportPreview_->toHtml() +
            QCoreApplication::translate("Window", "<h2>Инциденты</h2><table><tr><th>Время</th><th>Угроза</"
                                                  "th><th>Узел</th><th>Статус</th></tr>");
        for (auto r :
             store_->rows("SELECT * FROM incidents WHERE time>=? ORDER BY id DESC LIMIT 1000", {since()}))
            content += "<tr><td>" + localTime(r["time"]) + "</td><td>" +
                       r["title"].toString().toHtmlEscaped() + "</td><td>" +
                       r["host"].toString().toHtmlEscaped() + "</td><td>" +
                       statusLabel(r["status"].toString()).toHtmlEscaped() + "</td></tr>";
        content += "</table></html>";
    }
    QString error;
    if (save(path, content.toUtf8(), &error)) {
        store_->audit("report.export", path);
        notify(QCoreApplication::translate("Window", "Отчёт сохранён"));
    } else
        notify(error, true);
}
void Window::startCollector() {
    if (!collector_)
        return;
    QString error;
    if (collector_->start(quint16(syslogPort_->value()), &error)) {
        collectorState_->setText(QString("●  127.0.0.1:%1/udp").arg(collector_->port()));
        if (!demo_)
            settings_.setValue("collector/port", syslogPort_->value());
        notify(QCoreApplication::translate("Window", "Коллектор принимает события"));
    } else
        notify(error, true);
}
QString Window::samplePcap() const {
    const QStringList candidates{QCoreApplication::applicationDirPath() + "/samples/http-lab.pcap",
                                 QDir::currentPath() + "/samples/http-lab.pcap",
                                 QCoreApplication::applicationDirPath() +
                                     "/../share/doc/sentinel-siem/samples/http-lab.pcap",
                                 QStringLiteral("/usr/share/doc/sentinel-siem/samples/http-lab.pcap")};
    for (const auto &candidate : candidates) {
        const QFileInfo info(candidate);
        if (info.exists() && info.isFile())
            return info.absoluteFilePath();
    }
    return {};
}
bool Window::launchSensor(const QStringList &args) {
    if (!engines_ || !ngfw_)
        return false;
    if (engines_->busy()) {
        notify(QCoreApplication::translate("Window",
                                           "DPDK-сенсор уже запущен. Остановите его перед сменой режима."),
               true);
        return false;
    }
    const auto policy = ngfw_->savedDpdkPolicy();
    const auto error = validateDpdkPolicy(policy);
    if (!error.isEmpty()) {
        notify(error, true);
        return false;
    }
    auto policyFile = std::make_unique<QTemporaryFile>();
    if (!policyFile->open()) {
        notify(policyFile->errorString(), true);
        return false;
    }
    const auto bytes = QJsonDocument(policy).toJson();
    if (policyFile->write(bytes) != bytes.size() || !policyFile->flush()) {
        notify(QCoreApplication::translate("Window", "Не удалось записать профиль сенсора"), true);
        return false;
    }
    QStringList full = args;
    full.prepend(policyFile->fileName());
    full.prepend("--policy");
    if (!engines_->startDpdk(full)) {
        notify(QCoreApplication::translate("Window", "Не удалось запустить DPDK-сенсор"), true);
        return false;
    }
    sensorPolicy_ = std::move(policyFile);
    return true;
}
void Window::autoStartEngines() {
    if (!engines_ || qApp->property("enginesDisabled").toBool())
        return;
    if (!settings_.value("engines/autostart", true).toBool())
        return;
    if (engines_->busy())
        return;
    // Wait until the first VPP poll has populated the list of busy PCI ports.
    if (engines_->vppPolling() && engineRetry_ < 20) {
        ++engineRetry_;
        QTimer::singleShot(400, this, &Window::autoStartEngines);
        return;
    }
    engineRetry_ = 0;
    const auto suggested = engines_->suggestedEalArgs();
    const auto pcap = samplePcap();
    if (demo_ || suggested.isEmpty()) {
        if (pcap.isEmpty()) {
            engines_->setStatus(QCoreApplication::translate("Window", "Автозапуск: PCAP-пример не найден"));
            return;
        }
        QStringList probe{"--pcap", pcap, "--seconds", "0"};
        if (!demo_)
            probe << "--no-events";
        launchSensor(probe);
        return;
    }
    QStringList args{"--"};
    args += QProcess::splitCommand(suggested);
    launchSensor(args);
}
void Window::startSensor(bool pcap) {
    if (!engines_)
        return;
    if (pcap) {
        auto path = QFileDialog::getOpenFileName(
            this, QCoreApplication::translate("Window", "Открыть захват"), {},
            QCoreApplication::translate("Window", "PCAP (*.pcap);;Все файлы (*)"));
        if (path.isEmpty())
            return;
        launchSensor({"--pcap", path, "--seconds", "0"});
        return;
    }
    if (engines_->busy()) {
        notify(QCoreApplication::translate("Window",
                                           "DPDK-сенсор уже запущен. Остановите его перед сменой режима."),
               true);
        return;
    }
    auto text = ealArgs_->text().trimmed();
    if (text.isEmpty())
        text = engines_->suggestedEalArgs();
    if (text.isEmpty()) {
        QMessageBox::information(
            this, QCoreApplication::translate("Window", "Нет свободного DPDK-порта"),
            QCoreApplication::translate(
                "Window",
                "Все Ethernet-порты, привязанные к vfio-pci, уже заняты (например, VPP).\n\n"
                "Остановите VPP и обновите список портов либо откройте PCAP для демонстрации сенсора."));
        return;
    }
    const auto parts = QProcess::splitCommand(text);
    QString used;
    if (engines_->portUsedByVpp(parts, &used)) {
        QMessageBox::warning(
            this, QCoreApplication::translate("Window", "Порт занят VPP"),
            QString(QCoreApplication::translate(
                        "Window",
                        "Порт %1 уже захвачен VPP. Один PCI-порт не может одновременно принадлежать VPP и "
                        "DPDK-сенсору. Остановите VPP или используйте PCAP."))
                .arg(used));
        return;
    }
    if (QMessageBox::warning(
            this, QCoreApplication::translate("Window", "Запуск DPDK"),
            inlineMode_->isChecked()
                ? QCoreApplication::translate(
                      "Window",
                      "Inline требует двух выделенных портов и перенаправляет трафик между ними. Сигнатуры "
                      "HTTP блокируются, правила берутся из сохранённого профиля DPDK. Запустить?")
                : QCoreApplication::translate(
                      "Window", "Мониторинг потребляет пакеты выбранных портов. Используйте выделенный "
                                "SPAN/TAP-интерфейс. Запустить?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    QStringList args;
    if (inlineMode_->isChecked())
        args << "--inline";
    args << "--";
    args += parts;
    if (!demo_)
        settings_.setValue("dpdk/eal", text);
    launchSensor(args);
}
void Window::closeEvent(QCloseEvent *event) {
    if (ngfw_ && ngfw_->isApplying()) {
        notify(QCoreApplication::translate("Window", "Дождитесь завершения применения NGFW перед закрытием."),
               true);
        event->ignore();
        return;
    }
    if (ngfw_ && ngfw_->hasUnsavedChanges()) {
        const auto answer = QMessageBox::question(
            this, QCoreApplication::translate("Window", "Несохранённый профиль NGFW"),
            QCoreApplication::translate("Window", "Сохранить изменения перед закрытием?"),
            QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel);
        if (answer == QMessageBox::Cancel || (answer == QMessageBox::Save && !ngfw_->saveChanges())) {
            event->ignore();
            return;
        }
    }
    event->accept();
}
bool Window::smokeTest(const QString &screenshot, int finalPage) {
    for (int i = 0; i < stack_->count(); ++i) {
        navigate(i);
        refreshData();
        QApplication::processEvents();
        if (stack_->currentIndex() != i)
            return false;
        if (i == 0) {
            if (auto *dash = stack_->widget(0)) {
                for (auto *btn : dash->findChildren<QPushButton *>()) {
                    if (btn->objectName() == QLatin1String("kpiCardButton") && btn->height() < 145)
                        return false;
                    if (btn->objectName() == QLatin1String("actionTile") && btn->height() < 52)
                        return false;
                }
            }
        }
    }
    navigate(finalPage);
    refreshData();
    QApplication::processEvents();
    if (!screenshot.isEmpty()) {
        if (qEnvironmentVariableIntValue("SIEM_SCREENSHOT_DOCKED") == 1) {
            setSidebarOpen(false);
            QApplication::processEvents();
        }
        const int scrollY = qEnvironmentVariableIntValue("SIEM_SCREENSHOT_SCROLL_Y");
        if (scrollY > 0) {
            if (auto *sa = qobject_cast<QScrollArea *>(stack_->currentWidget())) {
                sa->verticalScrollBar()->setValue(scrollY);
                QApplication::processEvents();
            }
        }
        return grab().save(screenshot);
    }
    return true;
}
} // namespace siem
