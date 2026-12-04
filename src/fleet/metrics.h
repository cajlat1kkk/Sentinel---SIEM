#pragma once

#include <QElapsedTimer>
#include <QHostAddress>
#include <QJsonObject>
#include <QTcpServer>

namespace siem::fleet {

QString prometheusConfigurationError(const QJsonObject &configuration);

// Runtime counters live in the server's main thread. Database-derived gauges are
// refreshed asynchronously by server_main so an HTTP scrape can never block the
// mutual-TLS RPC listener on PostgreSQL.
class MetricsRegistry final {
  public:
    MetricsRegistry();
    void recordRpcRequest();
    void recordRpcResult(bool failed);
    void setDatabaseSnapshot(const QJsonObject &snapshot);
    void setDatabaseDown();
    void setRpcPending(int pending);
    void recordScrape(bool failed);
    void recordNotification(bool sent);
    QByteArray render() const;
    void setRadarSnapshot(const QJsonObject &snapshot) { radar_ = snapshot; }
    void setSyslogSnapshot(const QJsonObject &snapshot) { syslog_ = snapshot; }
    void setServerCertExpirySeconds(qint64 seconds) { serverCertExpirySeconds_ = seconds; }

  private:
    QElapsedTimer uptime_;
    QJsonObject database_;
    QJsonObject radar_;
    QJsonObject syslog_;
    quint64 rpcRequests_ = 0;
    quint64 rpcErrors_ = 0;
    quint64 scrapes_ = 0;
    quint64 scrapeErrors_ = 0;
    quint64 notificationsSent_ = 0;
    quint64 notificationsFailed_ = 0;
    qint64 serverCertExpirySeconds_ = -1;
    int rpcPending_ = 0;
    bool databaseUp_ = false;
};

// Minimal read-only HTTP/1.x endpoint. It deliberately supports only
// GET /metrics, closes every connection, caps request size and never exposes
// configuration, identities, host names or event contents.
class PrometheusServer final : public QTcpServer {
    Q_OBJECT
  public:
    explicit PrometheusServer(MetricsRegistry &registry, QObject *parent = nullptr);
    bool listenConfigured(const QJsonObject &configuration, QString *error = nullptr);

  private:
    MetricsRegistry &registry_;
    int connections_ = 0;
    void acceptPending();
};

} // namespace siem::fleet
