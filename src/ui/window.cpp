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
                         {"host", "ip", "role", "criticality", "owner", "tags", "last_seen", "source"});
            } else if (sub == 1) {
                callApi("devices.list", {{"limit", 200}, {"search", search_->text()}},
                        [this](const QJsonObject &r, const QString &) {
                            populateJson(fleetDevices_, r.value("rows").toArray(),
                                         {"hostname", "platform", "group_name", "capabilities", "last_seen",
                                          "revoked", "identity"});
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
                    if (arFleetModeCombo_ && r.contains("mode")) {
                        QSignalBlocker block(arFleetModeCombo_);
                        const int idx = arFleetModeCombo_->findData(r.value("mode").toString("audit"));
                        if (idx >= 0)
                            arFleetModeCombo_->setCurrentIndex(idx);
                    }
                    populateJson(blockedIpsTable_, r.value("rows").toArray(),
                                 {"ip", "mode", "reason", "incident_id", "created", "expires", "created_by"});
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
            store_->scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('open','investigating','New','In Progress')")
                .toLongLong();
        const auto resolvedIncidents =
            store_->scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('resolved','Resolved')").toLongLong();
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
                                    ->rows("SELECT host, title FROM incidents WHERE status IN ('open','investigating','New','In Progress') "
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
                                     {"host", "ip", "role", "criticality", "owner", "tags", "last_seen", "source"});
                    });
        } else if (sub == 1) {
            callApi("devices.list", {{"limit", 200}, {"search", search_->text()}},
                    [this](const QJsonObject &r, const QString &) {
                        populateJson(fleetDevices_, r.value("rows").toArray(),
                                     {"hostname", "platform", "group_name", "capabilities", "last_seen", "revoked",
                                      "identity"});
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
                if (arFleetModeCombo_ && r.contains("mode")) {
                    QSignalBlocker block(arFleetModeCombo_);
                    const int idx = arFleetModeCombo_->findData(r.value("mode").toString("audit"));
                    if (idx >= 0)
                        arFleetModeCombo_->setCurrentIndex(idx);
                }
                populateJson(blockedIpsTable_, r.value("rows").toArray(),
                             {"ip", "mode", "reason", "incident_id", "created", "expires", "created_by"});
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
