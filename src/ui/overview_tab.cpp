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

} // namespace siem
