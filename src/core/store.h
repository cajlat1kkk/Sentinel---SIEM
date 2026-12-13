#pragma once
#include "detection.h"
#include "enrich.h"
#include <QDateTime>
#include <QElapsedTimer>
#include <QFileSystemWatcher>
#include <QHash>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QSqlDatabase>
#include <QVariantMap>
#include <functional>

namespace siem {
struct DatabaseConfig {
    QString host = "127.0.0.1", name = "sentinel", user = "sentinel", password;
    QString sslMode, sslRootCert;
    int port = 5432;
};
struct Event {
    QDateTime time = QDateTime::currentDateTimeUtc();
    QString source, host, category = "system", severity = "info", message, ip;
    QJsonObject raw;
    QJsonObject fields;
};
class Store : public QObject {
    Q_OBJECT
  public:
    using IocCache = IocFeedSet;
    static QString normalizeIncidentStatus(const QString &status);
    static bool isOpenIncidentStatus(const QString &status);
    static bool isClosedIncidentStatus(const QString &status);
    explicit Store(const QString &path, QObject *parent = nullptr);
    explicit Store(const DatabaseConfig &config, QObject *parent = nullptr);
    ~Store() override;
    QList<QVariantMap> rows(const QString &sql, const QVariantList &args = {}) const;
    QVariant scalar(const QString &sql, const QVariantList &args = {}) const;
    qint64 exec(const QString &sql, const QVariantList &args = {});
    qint64 ingest(const Event &event, const QString &deliveryId = {});
    int ingestBatch(const QList<QPair<Event, QString>> &batch);
    void invalidateRules();
    void invalidateIoc();
    void atomic(const std::function<void()> &operation);
    int retainEvents(int days, int batchSize = 5000);
    void recordPolicyApplication(const QString &keyPrefix, const QJsonObject &policy, const QString &detail);
    bool compareAndSetMeta(const QString &key, const QString &expected, const QString &value);
    void audit(const QString &action, const QString &detail);
    QJsonObject verifyAuditChain() const;
    void setIncidentStatus(qint64 id, const QString &status, const QString &note);
    void updateIncidentWorkflow(qint64 id, const QString &status, const QString &assignee,
                                const QString &note, const QString &actor = QStringLiteral("local"),
                                bool updateAssignee = false);
    QList<QVariantMap> incidentHistory(qint64 id) const;
    void setRulesDirectory(const QString &dirPath);
    QString rulesDirectory() const {
        return rulesDir_;
    }
    QJsonObject reloadRulesFromDisk(bool force = false);
    int loadAssetDirectory(const QJsonArray &assets);
    int loadAssetDirectoryFile(const QString &filePath);
    QString activeResponseMode() const;
    void setActiveResponseMode(const QString &mode, const QString &actor = QStringLiteral("local"));
    QStringList protectedAllowlist() const;
    void addAllowlistEntry(const QString &ipOrCidr, const QString &label, bool systemProtected = false,
                           const QString &actor = QStringLiteral("local"));
    void removeAllowlistEntry(const QString &ipOrCidr, const QString &actor = QStringLiteral("local"));
    QJsonObject triggerIpBlock(const QString &ip, int ttlMinutes, const QString &reason,
                               qint64 incidentId = 0, const QString &actor = QStringLiteral("local"),
                               bool automatic = false, const QString &explicitMode = {});
    void unblockIp(const QString &ip, const QString &actor = QStringLiteral("local"));
    int expireActiveBlocks();
    void seedDemo();
    QString path() const {
        return path_;
    }
    QString exportJson() const;
  signals:
    void changed();

  private:
    QSqlDatabase db_;
    QString connection_, path_;
    mutable QList<QVariantMap> cachedRules_;
    mutable QElapsedTimer rulesLoaded_;
    mutable bool rulesDirty_ = true;
    mutable QList<DetectionRule> cachedDetections_;
    mutable QList<SequenceRule> cachedSequences_;
    mutable QString detectionRev_;
    mutable QElapsedTimer detectionsLoaded_;
    mutable bool detectionsDirty_ = true;
    mutable IocCache cachedIoc_;
    mutable QString iocRev_;
    mutable QElapsedTimer iocLoaded_;
    mutable bool iocDirty_ = true;
    QString rulesDir_;
    mutable QString rulesFingerprint_;
    mutable QElapsedTimer rulesDirChecked_;
    QFileSystemWatcher rulesWatcher_;
    bool inTransaction_ = false;
    void refreshRulesWatcher();
    void initialize();
    void auditInTransaction(const QString &action, const QString &detail);
    qint64 insertResponseEventInTransaction(const QString &host, const QString &ip, const QString &severity,
                                            const QString &action, const QString &message,
                                            const QJsonObject &extraFields = {});
    QJsonObject triggerIpBlockInTransaction(const QString &ip, int ttlMinutes, const QString &reason,
                                            qint64 incidentId, const QString &actor, bool automatic,
                                            const QString &explicitMode);
    void executeRuleResponseInTransaction(const ActiveResponseSpec &spec, const Event &event,
                                          const QString &ruleId, const QString &ruleTitle,
                                          const QString &incHost, qint64 incidentId);
    QList<QVariantMap> activeRules() const;
    QList<DetectionRule> activeDetections() const;
    QList<SequenceRule> activeSequences() const;
    IocCache activeIoc() const;
    qint64 ingestInTransaction(Event event, const QString &deliveryId, const QList<QVariantMap> &rules,
                               const QList<DetectionRule> &detections, const QList<SequenceRule> &sequences,
                               const IocCache &ioc);
};
QString severityLabel(const QString &value);
QString statusLabel(const QString &value);
} // namespace siem
