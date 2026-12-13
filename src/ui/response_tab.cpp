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
    arFleetModeCombo_ = new QComboBox;
    arFleetModeCombo_->addItem(QCoreApplication::translate("Window", "Режим: Audit-only (Dry-run)"), "audit");
    arFleetModeCombo_->addItem(QCoreApplication::translate("Window", "Режим: Enforce (Блокировка)"), "enforce");
    auto *allowlistBtn = button(QCoreApplication::translate("Window", "Allowlist…"));
    adminControls_ << arFleetModeCombo_ << allowlistBtn;
    pbar->addWidget(arFleetModeCombo_);
    pbar->addWidget(allowlistBtn);
    auto *blockIpBtn = button(QCoreApplication::translate("Window", "Заблокировать IP…"), "danger");
    auto *unblockIpBtn = button(QCoreApplication::translate("Window", "Разблокировать IP"));
    analystControls_ << blockIpBtn << unblockIpBtn;
    pbar->addWidget(blockIpBtn);
    pbar->addWidget(unblockIpBtn);
    pl->addLayout(pbar);
    connect(arFleetModeCombo_, &QComboBox::currentIndexChanged, this, [this](int) {
        if (!arFleetModeCombo_)
            return;
        const QString m = arFleetModeCombo_->currentData().toString();
        callApi("response.set_mode", {{"mode", m}}, [this, m](const QJsonObject &, const QString &e) {
            notify(e.isEmpty()
                       ? (m == "enforce"
                              ? QCoreApplication::translate("Window", "Active Response переведён в режим Enforce")
                              : QCoreApplication::translate("Window", "Active Response переведён в режим Audit-only"))
                       : e,
                   !e.isEmpty());
            dirty_ = true;
            refreshData();
        });
    });
    connect(allowlistBtn, &QPushButton::clicked, this, [this] {
        QDialog d(this);
        d.setWindowTitle(QCoreApplication::translate("Window", "Защищённый Allowlist (Anti-Lockout)"));
        d.resize(620, 400);
        auto *dl = new QVBoxLayout(&d);
        auto *tbl = table({QCoreApplication::translate("Window", "IP / Подсеть"),
                           QCoreApplication::translate("Window", "Назначение"),
                           QCoreApplication::translate("Window", "Системная защита")});
        dl->addWidget(tbl, 1);
        auto *btnRow = new QHBoxLayout;
        auto *entryEdit = new QLineEdit;
        entryEdit->setPlaceholderText("10.255.0.0/24");
        auto *labelEdit = new QLineEdit;
        labelEdit->setPlaceholderText(QCoreApplication::translate("Window", "Подсеть управления SOC"));
        auto *addBtn = button(QCoreApplication::translate("Window", "Добавить"), "primary");
        auto *remBtn = button(QCoreApplication::translate("Window", "Удалить"), "danger");
        btnRow->addWidget(entryEdit, 1);
        btnRow->addWidget(labelEdit, 1);
        btnRow->addWidget(addBtn);
        btnRow->addWidget(remBtn);
        dl->addLayout(btnRow);
        auto reloadAllow = [&] {
            callApi("response.allowlist.list", {}, [&](const QJsonObject &r, const QString &) {
                populateJson(tbl, r.value("rows").toArray(), {"entry", "label", "system_protected"});
            });
        };
        reloadAllow();
        connect(addBtn, &QPushButton::clicked, &d, [&] {
            callApi("response.allowlist.add",
                    {{"entry", entryEdit->text().trimmed()}, {"label", labelEdit->text().trimmed()}},
                    [&](const QJsonObject &, const QString &e) {
                        if (!e.isEmpty())
                            notify(e, true);
                        else {
                            entryEdit->clear();
                            labelEdit->clear();
                            reloadAllow();
                        }
                    });
        });
        connect(remBtn, &QPushButton::clicked, &d, [&] {
            const auto obj = selectedObject(tbl);
            const QString entry = obj.value("entry").toString();
            if (entry.isEmpty())
                return;
            callApi("response.allowlist.remove", {{"entry", entry}}, [&](const QJsonObject &, const QString &e) {
                if (!e.isEmpty())
                    notify(e, true);
                reloadAllow();
            });
        });
        d.exec();
    });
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
                              QCoreApplication::translate("Window", "Режим"),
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
    auto *reloadDetBtn = button(QCoreApplication::translate("Window", "Перезагрузить с диска"));
    auto *testDetBtn = button(QCoreApplication::translate("Window", "Проверить на событии…"), "primary");
    adminControls_ << toggleDetBtn << impDetBtn << reloadDetBtn;
    detBar->addWidget(toggleDetBtn);
    detBar->addWidget(impDetBtn);
    detBar->addWidget(reloadDetBtn);
    detBar->addWidget(testDetBtn);
    detBar->addStretch();
    detL->addLayout(detBar);
    connect(toggleDetBtn, &QPushButton::clicked, this, &Window::toggleDetection);
    connect(impDetBtn, &QPushButton::clicked, this, &Window::importDetections);
    connect(reloadDetBtn, &QPushButton::clicked, this, [this] {
        callApi("detections.reload", {}, [this](const QJsonObject &r, const QString &e) {
            if (!e.isEmpty()) {
                notify(e, true);
                return;
            }
            notify(QString(QCoreApplication::translate(
                               "Window", "Правила перезагружены: Sigma %1 · Kill-Chain %2"))
                       .arg(r.value("detections").toInt())
                       .arg(r.value("sequences").toInt()));
            dirty_ = true;
            refreshData();
        });
    });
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
            label(QCoreApplication::translate("Window", "NDR · пакетный сенсор (AF_PACKET / libpcap / DPDK)"),
                  "cardTitle"));
        dh->addStretch();
        dpdkState_ = label(QCoreApplication::translate("Window", "Не запущен"), "muted");
        dh->addWidget(dpdkState_);
        dl->addLayout(dh);
        auto *desc = label(QCoreApplication::translate(
                               "Window",
                               "Выберите сетевой интерфейс для стандартного захвата (AF_PACKET / libpcap) "
                               "или задайте EAL-параметры для высокоскоростного режима DPDK. Без прав захвата "
                               "автоматически используется безопасный режим анализа PCAP."),
                           "muted");
        desc->setWordWrap(true);
        dl->addWidget(desc);

        auto *ifaceRow = new QHBoxLayout;
        ifaceRow->addWidget(label(QCoreApplication::translate("Window", "Интерфейс захвата:"), "settingLabel"));
        captureIface_ = new QComboBox;
        captureIface_->addItem(QCoreApplication::translate("Window", "Не выбран (авто / демо PCAP)"), QString());
        const QString savedIface = settings_.value("capture/interface").toString().trimmed();
        bool foundSavedIface = savedIface.isEmpty();
        for (const auto &iface : QNetworkInterface::allInterfaces()) {
            const auto flags = iface.flags();
            if (flags.testFlag(QNetworkInterface::IsLoopBack) || iface.name().isEmpty())
                continue;
            const QString disp = iface.humanReadableName() == iface.name()
                                     ? iface.name()
                                     : QString("%1 (%2)").arg(iface.name(), iface.humanReadableName());
            captureIface_->addItem(disp, iface.name());
            if (iface.name() == savedIface)
                foundSavedIface = true;
        }
        if (!foundSavedIface)
            captureIface_->addItem(savedIface, savedIface);
        const int savedIdx = captureIface_->findData(savedIface);
        if (savedIdx >= 0)
            captureIface_->setCurrentIndex(savedIdx);
        connect(captureIface_, qOverload<int>(&QComboBox::currentIndexChanged), this, [this](int idx) {
            const QString val = captureIface_->itemData(idx).toString();
            if (!demo_)
                settings_.setValue("capture/interface", val);
            if (settingsCaptureIface_) {
                QSignalBlocker b(settingsCaptureIface_);
                const int sIdx = settingsCaptureIface_->findData(val);
                if (sIdx >= 0)
                    settingsCaptureIface_->setCurrentIndex(sIdx);
            }
            refreshEngines();
        });
        ifaceRow->addWidget(captureIface_, 1);
        dl->addLayout(ifaceRow);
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
void Window::refreshEngines() {
    if (!engines_ || !dpdkState_)
        return;
    dpdkState_->setText(engines_->dpdkStatus);
    vppState_->setText(engines_->vppStatus);
    const bool isCap = engines_->activeBackend == QLatin1String("capture");
    dpdkBadge_->setText(engines_->dpdkRunning
                            ? (engines_->dpdkSource == "PCAP"
                                   ? (isCap ? QStringLiteral("NDR · PCAP") : QStringLiteral("DPDK · PCAP"))
                               : engines_->dpdkSource == "PCAP-probe"
                                   ? QCoreApplication::translate("Window", "NDR · PCAP (демо)")
                               : engines_->dpdkSource == "capture"
                                   ? QCoreApplication::translate("Window", "NDR · захват")
                               : engines_->dpdkSource == "inline"
                                   ? QStringLiteral("DPDK · inline")
                                   : QCoreApplication::translate("Window", "DPDK · работает"))
                            : QCoreApplication::translate("Window", "NDR · остановлен"));
    vppBadge_->setText(engines_->vppConnected
                           ? QCoreApplication::translate("Window", "VPP · подключён")
                           : (Engines::vppCompiledIn()
                                  ? QCoreApplication::translate("Window", "VPP · нет связи")
                                  : QCoreApplication::translate("Window", "VPP · опционально")));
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
        const QString selIface = captureIface_ ? captureIface_->currentData().toString()
                                               : settings_.value("capture/interface").toString();
        const auto probe = engines_->probeCurrentBackend(selIface, ealArgs_ ? ealArgs_->text() : QString());
        portHint_->setText(QCoreApplication::translate("Window", "Режим NDR: ") + probe.reason);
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
    if (engines_->vppPolling() && engineRetry_ < 20) {
        ++engineRetry_;
        QTimer::singleShot(400, this, &Window::autoStartEngines);
        return;
    }
    engineRetry_ = 0;
    const QString selIface = captureIface_ ? captureIface_->currentData().toString()
                                           : settings_.value("capture/interface").toString();
    const auto choice =
        engines_->probeCurrentBackend(selIface, ealArgs_ ? ealArgs_->text().trimmed() : QString());
    if (!demo_ && choice.backend == QLatin1String("dpdk") && !choice.ealArgs.isEmpty()) {
        QStringList args{"--"};
        args += QProcess::splitCommand(choice.ealArgs);
        launchSensor(args);
        return;
    }
    if (!demo_ && choice.backend == QLatin1String("capture") && !choice.interfaceName.isEmpty()) {
        launchSensor({"--iface", choice.interfaceName, "--seconds", "0"});
        return;
    }
    const auto pcap = samplePcap();
    if (pcap.isEmpty()) {
        engines_->setStatus(QCoreApplication::translate("Window", "Автозапуск: PCAP-пример не найден"));
        return;
    }
    QStringList probe{"--pcap", pcap, "--seconds", "0"};
    if (!demo_)
        probe << "--no-events";
    launchSensor(probe);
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
                                           "Сенсор уже запущен. Остановите его перед сменой режима."),
               true);
        return;
    }
    auto text = ealArgs_ ? ealArgs_->text().trimmed() : QString();
    if (text.isEmpty() && !Engines::findDpdkBinary().isEmpty())
        text = engines_->suggestedEalArgs();

    const QString selIface = captureIface_ ? captureIface_->currentData().toString().trimmed()
                                           : settings_.value("capture/interface").toString().trimmed();

    if ((text.isEmpty() || Engines::findDpdkBinary().isEmpty()) && !selIface.isEmpty()) {
        if (inlineMode_ && inlineMode_->isChecked()) {
            notify(QCoreApplication::translate(
                       "Window", "Inline-мост поддерживается только в режиме DPDK; запускается пассивный мониторинг."),
                   false);
        }
        auto policy = ngfw_ ? ngfw_->savedDpdkPolicy() : defaultFirewallPolicy();
        auto policyFile = std::make_unique<QTemporaryFile>();
        if (!policyFile->open()) {
            notify(policyFile->errorString(), true);
            return;
        }
        const auto bytes = QJsonDocument(policy).toJson();
        policyFile->write(bytes);
        policyFile->flush();
        if (!engines_->startCapture({"--policy", policyFile->fileName(), "--iface", selIface, "--seconds", "0"})) {
            notify(QCoreApplication::translate("Window", "Не удалось запустить siem-capture"), true);
            return;
        }
        sensorPolicy_ = std::move(policyFile);
        return;
    }

    if (text.isEmpty() || Engines::findDpdkBinary().isEmpty()) {
        QMessageBox::information(
            this, QCoreApplication::translate("Window", "Выберите интерфейс захвата"),
            QCoreApplication::translate(
                "Window",
                "Выберите сетевой интерфейс в поле «Интерфейс захвата» (для режима AF_PACKET / libpcap), "
                "откройте файл PCAP или соберите проект с -DSENTINEL_ENABLE_DPDK=ON и привяжите NIC к vfio-pci."));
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

} // namespace siem
