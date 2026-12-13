#include "window.h"
#include "ui_helpers.h"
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


namespace siem::ui_detail {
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
QString greetingText(const QString &teamName) {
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
QLabel *label(const QString &text, const char *name) {
    auto *l = new QLabel(text);
    l->setTextFormat(Qt::PlainText);
    if (name)
        l->setObjectName(name);
    return l;
}
QIcon icon(int index, const QColor &color) {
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
QLabel *circleIcon(int index, const QColor &color,
                   const char *objectName) {
    auto *l = new QLabel;
    l->setObjectName(objectName);
    l->setProperty("iconIndex", index);
    l->setFixedSize(34, 34);
    l->setAlignment(Qt::AlignCenter);
    l->setPixmap(icon(index, color).pixmap(17, 17));
    return l;
}
QPushButton *button(const QString &text, const char *style) {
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
QString assetRoleLabel(const QString &r) {
    const QString k = r.trimmed().toLower();
    if (k == "domain_controller")
        return QCoreApplication::translate("Window", "Контроллер домена");
    if (k == "database")
        return QCoreApplication::translate("Window", "Сервер БД");
    if (k == "server")
        return QCoreApplication::translate("Window", "Сервер");
    if (k == "gateway")
        return QCoreApplication::translate("Window", "Сетевой шлюз");
    if (k == "workstation")
        return QCoreApplication::translate("Window", "Рабочая станция");
    if (k == "endpoint" || k.isEmpty())
        return QCoreApplication::translate("Window", "Конечный узел");
    return r;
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
    if (st == "false_positive" || st == "false positive")
        return QColor("#9597AE");
    if (st == "open" || st == "new")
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
            if (k == "time" || k == "last_seen" || k == "sla_due" || k == "created_at" || k == "updated_at" ||
                k == "closed_at" || k == "changed_at")
                value = rawVal.isEmpty() ? QStringLiteral("—") : localTime(r[k]);
            else if (k == "severity")
                value = severityLabel(value);
            else if (k == "criticality")
                value = criticalityLabel(value);
            else if (k == "role")
                value = assetRoleLabel(value);
            else if (k == "status" || k == "old_status" || k == "new_status")
                value = rawVal.isEmpty() ? QStringLiteral("—") : statusLabel(value);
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
QWidget *badge(const QString &text, const QString &tone) {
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
                  const QStringList &labels) {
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
            if (k == "time" || k == "last_seen" || k == "seen" || k == "created" || k == "sla_due" ||
                k == "first_seen" || k == "created_at" || k == "updated_at" || k == "closed_at" ||
                k == "changed_at")
                text = rawVal.isEmpty() ? QStringLiteral("—") : (rawVal.contains('T') ? localTime(rawVal) : rawVal);
            else if (k == "severity" || k == "level")
                text = severityLabel(text);
            else if (k == "criticality")
                text = criticalityLabel(text);
            else if (k == "role")
                text = assetRoleLabel(text);
            else if (k == "status" || k == "old_status" || k == "new_status")
                text = rawVal.isEmpty() ? QStringLiteral("—") : statusLabel(text);
            else if (k == "enabled")
                text = val.toVariant().toInt() ? QCoreApplication::translate("Window", "Включено")
                                               : QCoreApplication::translate("Window", "Выключено");
            else if (k == "revoked" || k == "managed")
                text = val.toVariant().toInt() ? QCoreApplication::translate("Window", "Да")
                                               : QCoreApplication::translate("Window", "Нет");
            else if (k == "capabilities") {
                QJsonArray arr = val.isArray() ? val.toArray()
                                               : QJsonDocument::fromJson(rawVal.toUtf8()).array();
                QStringList mods;
                for (const auto &m : arr)
                    if (!m.toString().isEmpty())
                        mods << m.toString();
                text = mods.isEmpty() ? QStringLiteral("—") : mods.join(QStringLiteral(", "));
            } else if ((k == "assignee" || k == "owner" || k == "tags" || k == "expires") && text.trimmed().isEmpty())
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

} // namespace siem::ui_detail
