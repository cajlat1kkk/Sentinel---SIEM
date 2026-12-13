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


namespace siem {
using namespace ui_detail;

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
    const QString createdRaw = inc.value("created_at").toString().isEmpty()
                                   ? inc.value("time").toString()
                                   : inc.value("created_at").toString();
    const QString updatedRaw = inc.value("updated_at").toString();
    const QString closedRaw = inc.value("closed_at").toString();
    const QString metaStr = QString("%1 · %2 · SLA: %3 · %4")
                                .arg(inc.value("host").toString(),
                                     severityLabel(inc.value("severity").toString()),
                                     inc.value("sla_due").toString().isEmpty()
                                         ? QStringLiteral("—")
                                         : localTime(inc.value("sla_due").toString()),
                                     inc.value("tags").toString());
    l->addWidget(label(metaStr, "muted"));
    const QString lifecycleStr =
        QString("%1: %2   ·   %3: %4   ·   %5: %6")
            .arg(QCoreApplication::translate("Window", "Создан"),
                 createdRaw.isEmpty() ? QStringLiteral("—") : localTime(createdRaw),
                 QCoreApplication::translate("Window", "Обновлён"),
                 updatedRaw.isEmpty() ? QStringLiteral("—") : localTime(updatedRaw),
                 QCoreApplication::translate("Window", "Закрыт"),
                 closedRaw.isEmpty() ? QStringLiteral("—") : localTime(closedRaw));
    l->addWidget(label(lifecycleStr, "muted"));

    auto *ctrl = new QHBoxLayout;
    auto *status = combo({QCoreApplication::translate("Window", "Новый (New)"),
                          QCoreApplication::translate("Window", "В работе (In Progress)"),
                          QCoreApplication::translate("Window", "Решён (Resolved)"),
                          QCoreApplication::translate("Window", "Ложное срабатывание (False Positive)")});
    const QStringList codes{"New", "In Progress", "Resolved", "False Positive"};
    const QString curSt = inc.value("status").toString().trimmed();
    int stIdx = codes.indexOf(curSt);
    if (stIdx < 0) {
        if (curSt == "investigating" || curSt.compare("in_progress", Qt::CaseInsensitive) == 0)
            stIdx = 1;
        else if (curSt.compare("resolved", Qt::CaseInsensitive) == 0)
            stIdx = 2;
        else if (curSt == "false_positive" || curSt.compare("false positive", Qt::CaseInsensitive) == 0)
            stIdx = 3;
        else
            stIdx = 0;
    }
    status->setCurrentIndex(stIdx);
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

    auto *incTabs = new QTabWidget;
    auto *tlWrap = new QWidget;
    auto *tlLay = new QVBoxLayout(tlWrap);
    auto *tlTable = table({QCoreApplication::translate("Window", "Время"),
                           QCoreApplication::translate("Window", "Источник"),
                           QCoreApplication::translate("Window", "Код"),
                           QCoreApplication::translate("Window", "Пользователь"),
                           QCoreApplication::translate("Window", "Приоритет"),
                           QCoreApplication::translate("Window", "Сообщение")});
    tlLay->addWidget(tlTable, 1);
    incTabs->addTab(tlWrap, QCoreApplication::translate("Window", "Лента событий (±15 мин)"));

    auto *comWrap = new QWidget;
    auto *comLay = new QVBoxLayout(comWrap);
    auto *commentsTable = table({QCoreApplication::translate("Window", "Время"),
                                 QCoreApplication::translate("Window", "Автор"),
                                 QCoreApplication::translate("Window", "Комментарий")});
    comLay->addWidget(commentsTable, 1);
    auto *addComRow = new QHBoxLayout;
    auto *comInput = new QLineEdit;
    comInput->setPlaceholderText(QCoreApplication::translate("Window", "Добавить комментарий в карточку…"));
    auto *comBtn = button(QCoreApplication::translate("Window", "Добавить"));
    addComRow->addWidget(comInput, 1);
    addComRow->addWidget(comBtn);
    comLay->addLayout(addComRow);
    incTabs->addTab(comWrap, QCoreApplication::translate("Window", "Комментарии расследования"));

    auto *histWrap = new QWidget;
    auto *histLay = new QVBoxLayout(histWrap);
    auto *historyTable = table({QCoreApplication::translate("Window", "Время"),
                                QCoreApplication::translate("Window", "Оператор"),
                                QCoreApplication::translate("Window", "Прежний статус"),
                                QCoreApplication::translate("Window", "Новый статус"),
                                QCoreApplication::translate("Window", "Ответственный"),
                                QCoreApplication::translate("Window", "Заметка")});
    histLay->addWidget(historyTable, 1);
    incTabs->addTab(histWrap, QCoreApplication::translate("Window", "История статусов"));
    l->addWidget(incTabs, 2);

    auto loadTimelineAndComments = [&] {
        callApi("incidents.timeline", {{"id", id}, {"window_minutes", 15}, {"limit", 100}},
                [&](const QJsonObject &r, const QString &) {
                    populateJson(tlTable, r.value("rows").toArray(),
                                 {"time", "source", "event_code", "user_name", "severity", "message"});
                });
        callApi("incidents.comments", {{"id", id}}, [&](const QJsonObject &r, const QString &) {
            populateJson(commentsTable, r.value("rows").toArray(), {"created", "author", "comment"});
        });
        callApi("incidents.history", {{"id", id}}, [&](const QJsonObject &r, const QString &) {
            populateJson(historyTable, r.value("rows").toArray(),
                         {"changed_at", "actor", "old_status", "new_status", "assignee", "note"});
        });
    };
    loadTimelineAndComments();

    connect(assignBtn, &QPushButton::clicked, &d, [&] {
        callApi("incidents.assign", {{"id", id}, {"assignee", assigneeEdit->text().trimmed()}},
                [&](const QJsonObject &, const QString &e) {
                    notify(e.isEmpty() ? QCoreApplication::translate("Window", "Ответственный назначен") : e,
                           !e.isEmpty());
                    if (e.isEmpty())
                        loadTimelineAndComments();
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
        callApi("incidents.update",
                {{"id", id},
                 {"status", codes[status->currentIndex()]},
                 {"assignee", newAssignee},
                 {"note", note->toPlainText()}},
                [this](const QJsonObject &, const QString &e) {
                    if (!e.isEmpty())
                        notify(e, true);
                    refreshData();
                });
    }
}

} // namespace siem
