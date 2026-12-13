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

    auto *capRow = new QFrame;
    capRow->setObjectName("settingRow");
    auto *capRl = new QHBoxLayout(capRow);
    capRl->setContentsMargins(0, 12, 0, 0);
    capRl->setSpacing(10);
    auto *capCol = new QVBoxLayout;
    capCol->setSpacing(2);
    capCol->addWidget(label(QCoreApplication::translate("Window", "Интерфейс захвата трафика (NDR)"), "settingLabel"));
    auto *capHint = label(
        QCoreApplication::translate("Window", "Используется сенсором AF_PACKET / libpcap при выключенном DPDK"),
        "settingHint");
    capHint->setWordWrap(true);
    capCol->addWidget(capHint);
    capRl->addLayout(capCol, 1);
    settingsCaptureIface_ = new QComboBox;
    settingsCaptureIface_->addItem(QCoreApplication::translate("Window", "Не выбран (демо PCAP)"), QString());
    const QString savedCapIface = settings_.value("capture/interface").toString().trimmed();
    bool hasSavedCap = savedCapIface.isEmpty();
    for (const auto &iface : QNetworkInterface::allInterfaces()) {
        if (iface.flags().testFlag(QNetworkInterface::IsLoopBack) || iface.name().isEmpty())
            continue;
        settingsCaptureIface_->addItem(iface.name(), iface.name());
        if (iface.name() == savedCapIface)
            hasSavedCap = true;
    }
    if (!hasSavedCap)
        settingsCaptureIface_->addItem(savedCapIface, savedCapIface);
    const int scIdx = settingsCaptureIface_->findData(savedCapIface);
    if (scIdx >= 0)
        settingsCaptureIface_->setCurrentIndex(scIdx);
    connect(settingsCaptureIface_, qOverload<int>(&QComboBox::currentIndexChanged), this, [this](int idx) {
        const QString val = settingsCaptureIface_->itemData(idx).toString();
        if (!demo_)
            settings_.setValue("capture/interface", val);
        if (captureIface_) {
            QSignalBlocker b(captureIface_);
            const int cIdx = captureIface_->findData(val);
            if (cIdx >= 0)
                captureIface_->setCurrentIndex(cIdx);
        }
        refreshEngines();
    });
    capRl->addWidget(settingsCaptureIface_);
    wl->addWidget(capRow);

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

} // namespace siem
