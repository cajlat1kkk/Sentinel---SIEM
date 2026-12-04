#pragma once
#include "detection.h"
#include <QDateTime>
#include <QElapsedTimer>
#include <QHash>
#include <QHostAddress>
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
    struct IocCache {
        struct CidrEntry {
            QHostAddress net;
            int prefix = 0;
            QString text;
            QString source;
        };
        QHash<QString, QString> ips;
        QHash<QString, QString> domains;
        QHash<QString, QString> sha256;
        QHash<QString, QString> urls;
        QList<CidrEntry> cidrs;
    };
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
    bool inTransaction_ = false;
    void initialize();
    void auditInTransaction(const QString &action, const QString &detail);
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
