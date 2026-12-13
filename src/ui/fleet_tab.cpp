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
                     QCoreApplication::translate("Window", "Роль"),
                     QCoreApplication::translate("Window", "Критичность"),
                     QCoreApplication::translate("Window", "Владелец"),
                     QCoreApplication::translate("Window", "Теги"),
                     QCoreApplication::translate("Window", "Последняя активность"),
                     QCoreApplication::translate("Window", "Источник")});
    assets_->setColumnWidth(0, 175);
    assets_->setColumnWidth(1, 130);
    assets_->setColumnWidth(2, 145);
    assets_->setColumnWidth(3, 115);
    assets_->setColumnWidth(4, 130);
    assets_->setColumnWidth(5, 135);
    assets_->setColumnWidth(6, 175);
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
                           QCoreApplication::translate("Window", "Модули агента"),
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
    auto *roleCombo = new QComboBox;
    for (const auto &rk : {"endpoint", "workstation", "server", "domain_controller", "database", "gateway"})
        roleCombo->addItem(assetRoleLabel(QString::fromLatin1(rk)), QString::fromLatin1(rk));
    const int roleIdx = roleCombo->findData(obj.value("role").toString("endpoint"));
    if (roleIdx >= 0)
        roleCombo->setCurrentIndex(roleIdx);
    auto *crit = new QComboBox;
    for (const auto &k : {"low", "medium", "high", "critical"})
        crit->addItem(criticalityLabel(k), QString::fromLatin1(k));
    const int critIdx = crit->findData(obj.value("criticality").toString("medium"));
    if (critIdx >= 0)
        crit->setCurrentIndex(critIdx);
    auto *owner = new QLineEdit(obj.value("owner").toString());
    auto *tags = new QLineEdit(obj.value("tags").toString());
    f->addRow(QCoreApplication::translate("Window", "Роль узла"), roleCombo);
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
                 {"role", roleCombo->currentData().toString()},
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

} // namespace siem
