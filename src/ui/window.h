#pragma once
#include "core/collector.h"
#include "core/scanner.h"
#include "core/store.h"
#include "fleet/repository.h"
#include "fleet/transport.h"
#include "network/engines.h"
#include <QCheckBox>
#include <QComboBox>
#include <QFileSystemWatcher>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMap>
#include <QPushButton>
#include <QSettings>
#include <QSlider>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryFile>
#include <QTextEdit>
#include <QTimer>
#include <functional>
#include <memory>

namespace siem {
class NgfwPage;
class Chart;
class StackedBarChart;
class GaugeWidget;
class RingGaugeWidget;
class SparklineWidget;
class VerticalBarsWidget;
class WorldThreatMapWidget;

class Window : public QMainWindow {
    Q_OBJECT
  public:
    Window(Store &store, bool demo = false);
    explicit Window(const QJsonObject &fleetConfig, QWidget *parent = nullptr);
    ~Window() override;
    void navigate(int index);
    bool smokeTest(const QString &screenshot, int finalPage = 0);
    bool authenticated() const { return authenticated_; }

  protected:
    void closeEvent(QCloseEvent *event) override;

  private:
    using RpcCallback = std::function<void(const QJsonObject &, const QString &)>;
    struct QueuedRpc {
        QString method;
        QJsonObject params;
        RpcCallback callback;
    };

    Store *store_ = nullptr;
    bool demo_ = false;
    bool fleetMode_ = false;
    bool authenticated_ = true;
    QString operatorRole_ = QStringLiteral("admin");
    QString operatorName_;

    std::unique_ptr<fleet::Repository> localRepo_;
    std::unique_ptr<fleet::RpcClient> rpcClient_;
    QList<QueuedRpc> rpcQueue_;

    std::unique_ptr<Collector> collector_;
    Scanner scanner_;
    std::unique_ptr<Engines> engines_;
    QSettings settings_;
    QStackedWidget *stack_ = nullptr;
    QLabel *title_ = nullptr, *subtitle_ = nullptr, *notice_ = nullptr, *collectorState_ = nullptr,
           *scanStatus_ = nullptr, *dpdkState_ = nullptr, *vppState_ = nullptr, *footer_ = nullptr;
    QLineEdit *search_ = nullptr, *scanPath_ = nullptr, *vppSocket_ = nullptr, *ealArgs_ = nullptr;
    QComboBox *range_ = nullptr, *severity_ = nullptr, *captureIface_ = nullptr,
              *settingsCaptureIface_ = nullptr;
    QLineEdit *eventHostFilter_ = nullptr, *eventCodeFilter_ = nullptr, *eventUserFilter_ = nullptr;
    QTableWidget *events_ = nullptr, *alerts_ = nullptr, *incidents_ = nullptr, *assets_ = nullptr,
                 *latest_ = nullptr, *rules_ = nullptr, *findings_ = nullptr, *quarantine_ = nullptr,
                 *audit_ = nullptr;

    // Unified Enterprise & Fleet views
    QTableWidget *fleetDevices_ = nullptr, *fleetCommands_ = nullptr, *discoveryTable_ = nullptr;
    QTableWidget *blockedIpsTable_ = nullptr, *detectionsTable_ = nullptr, *sequencesTable_ = nullptr,
                 *iocTable_ = nullptr;
    QTableWidget *radarFlowsTable_ = nullptr, *radarTopTable_ = nullptr;
    QComboBox *groupCombo_ = nullptr, *arFleetModeCombo_ = nullptr;
    QLabel *radarStatusLabel_ = nullptr;
    QTabWidget *assetsTabs_ = nullptr, *rulesTabs_ = nullptr;
    QList<QWidget *> adminControls_, analystControls_;

    QList<QLabel *> metrics_, moduleStates_;
    QLabel *dpdkPackets_ = nullptr, *dpdkBytes_ = nullptr, *dpdkDrops_ = nullptr, *dpdkBadge_ = nullptr,
           *vppBadge_ = nullptr, *portHint_ = nullptr, *vppHint_ = nullptr;
    Chart *chart_ = nullptr;
    StackedBarChart *barChart_ = nullptr;
    QTextEdit *engineLog_ = nullptr, *reportPreview_ = nullptr;
    QSpinBox *syslogPort_ = nullptr;
    QCheckBox *watchScan_ = nullptr, *inlineMode_ = nullptr, *autoCollect_ = nullptr,
              *autostartEngines_ = nullptr;

    // Glass workspace navigation & customization controls
    QWidget *sidebar_ = nullptr, *brandTextWrap_ = nullptr, *profileTextWrap_ = nullptr;
    QPushButton *dockToggleBtn_ = nullptr, *cmdPillBtn_ = nullptr, *profileBtn_ = nullptr;
    QPushButton *sidebarOpenBtn_ = nullptr, *sidebarDockBtn_ = nullptr;
    QMap<int, QPushButton *> navByPage_;
    QList<QWidget *> sidebarSectionLabels_;
    QLabel *incidentNavBadge_ = nullptr, *alertNavBadge_ = nullptr, *sidebarStatusNote_ = nullptr;
    QLabel *sidebarAvatar_ = nullptr, *sidebarName_ = nullptr, *sidebarRole_ = nullptr,
           *profileAvatar_ = nullptr;
    QLineEdit *profileNameEdit_ = nullptr, *profileContactEdit_ = nullptr;
    QMap<QString, QPushButton *> accentSwatches_;
    QList<QPushButton *> periodButtons_;
    QSlider *frostSlider_ = nullptr;
    QLabel *frostValueLabel_ = nullptr;
    QFrame *surface_ = nullptr;
    QString accentName_ = QStringLiteral("coral");
    QString appliedAccent_;
    int frostPercent_ = 85;
    int appliedFrost_ = -1;
    bool sidebarExpanded_ = true;

    // Dashboard live labels & visuals
    QLabel *heroStatusPill_ = nullptr, *heroDesc_ = nullptr, *heroRulesVal_ = nullptr,
           *heroProtectVal_ = nullptr, *schedIncCount_ = nullptr;
    QLabel *focusIncidents_ = nullptr, *highEvents_ = nullptr, *assetCount_ = nullptr;
    GaugeWidget *gauge_ = nullptr;
    WorldThreatMapWidget *threatMap_ = nullptr;
    RingGaugeWidget *ringTop_ = nullptr, *ringBlue_ = nullptr, *ringViolet_ = nullptr;
    VerticalBarsWidget *vBars_ = nullptr;
    QList<SparklineWidget *> sparklines_;

    NgfwPage *ngfw_ = nullptr;
    QTimer searchDebounce_, externalRefresh_, frostApplyTimer_;
    int eventPage_[2] = {0, 0};
    QLabel *pageLabels_[2] = {nullptr, nullptr};
    QPushButton *previousPage_[2] = {nullptr, nullptr};
    QPushButton *nextPage_[2] = {nullptr, nullptr};
    QList<Finding> scanFindings_;
    QMap<QString, QString> hashes_;
    QFileSystemWatcher watcher_;
    QTimer refresh_, watchDebounce_;
    bool dirty_ = true;
    int engineRetry_ = 0;
    std::unique_ptr<QTemporaryFile> sensorPolicy_;

    void buildUi();
    void callApi(const QString &method, const QJsonObject &params = {}, RpcCallback callback = {});
    void pumpRpcQueue();
    void applyRolePermissions();

    QWidget *dashboard();
    QWidget *eventsPage(bool alerts);
    QWidget *incidentsPage();
    QWidget *assetsPage();
    QWidget *rulesPage();
    QWidget *antivirusPage();
    QWidget *enginesPage();
    QWidget *reportsPage();
    QWidget *settingsPage();
    void refreshData();
    void refreshRemotePage(int page);
    void refreshEngines();
    void applyAppearance(const QString &accent, int frostPercent);
    void applyFrostOpacity(bool persist);
    void setSidebarOpen(bool open);
    void syncProfileLabels();
    void importEvents();
    void exportEvents();
    void incidentDialog();
    void eventDialog(QTableWidget *table);
    void editAssetDialog();
    void editCorrelation(bool editing);
    void deleteRow(QTableWidget *table, const QString &tableName);
    void enrollDeviceDialog();
    void assignDeviceGroupDialog();
    void runDeviceCommand(const QString &method, const QString &confirmMsg = {});
    void assignUpdateDialog();
    void blockIpDialog(const QString &defaultIp = {}, qint64 incidentId = 0);
    void unblockSelectedIp();
    void editGroupPolicyDialog();
    void toggleDetection();
    void importDetections();
    void testDetectionDialog();
    void toggleSequence();
    void importIoc();
    void deleteIoc();
    void coldArchiveDialog();
    void generateDigestNow();
    void scan();
    void loadHashes();
    void isolate();
    void restore();
    void saveReport(bool json);
    void startCollector();
    void startSensor(bool pcap);
    bool launchSensor(const QStringList &args);
    void autoStartEngines();
    QString samplePcap() const;
    QString since() const;
    void notify(const QString &message, bool error = false);
    qint64 selected(QTableWidget *table) const;
    QJsonObject selectedObject(QTableWidget *table) const;
};
} // namespace siem
