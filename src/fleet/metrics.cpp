#include "metrics.h"
#include "common.h"
#include <QCoreApplication>
#include <QJsonValue>
#include <QTcpSocket>
#include <QTimer>
#include <memory>

namespace siem::fleet {
namespace {
void metric(QByteArray &out, const char *name, const char *type, const char *help, qint64 value,
            const QByteArray &labels = {}) {
    out += "# HELP ";
    out += name;
    out += ' ';
    out += help;
    out += "\n# TYPE ";
    out += name;
    out += ' ';
    out += type;
    out += '\n';
    out += name;
    out += labels;
    out += ' ';
    out += QByteArray::number(value);
    out += '\n';
}

void gaugeFamily(QByteArray &out, const char *name, const char *help, const QJsonObject &values,
                 const QList<QPair<QString, QString>> &members) {
    out += "# HELP ";
    out += name;
    out += ' ';
    out += help;
    out += "\n# TYPE ";
    out += name;
    out += " gauge\n";
    for (const auto &[key, label] : members) {
        out += name;
        out += "{state=\"";
        out += label.toUtf8();
        out += "\"} ";
        out += QByteArray::number(values.value(key).toVariant().toLongLong());
        out += '\n';
    }
}
} // namespace

QString prometheusConfigurationError(const QJsonObject &configuration) {
    if (!configuration.value("enabled").toBool(false))
        return {};
    const auto addressText = configuration.value("listen").toString("127.0.0.1");
    const QHostAddress address(addressText);
    const int port = configuration.value("port").toInt(9108);
    if (address.isNull() || port < 1 || port > 65535)
        return "Invalid Prometheus metrics listen address";
    if (!address.isLoopback() && !configuration.value("allow_remote").toBool(false))
        return "Remote Prometheus bind requires metrics.allow_remote=true";
    return {};
}

MetricsRegistry::MetricsRegistry() {
    uptime_.start();
}
void MetricsRegistry::recordRpcRequest() {
    ++rpcRequests_;
}
void MetricsRegistry::recordRpcResult(bool failed) {
    if (failed)
        ++rpcErrors_;
}
void MetricsRegistry::setDatabaseSnapshot(const QJsonObject &snapshot) {
    database_ = snapshot;
    databaseUp_ = true;
}
void MetricsRegistry::setDatabaseDown() {
    databaseUp_ = false;
}
void MetricsRegistry::setRpcPending(int pending) {
    rpcPending_ = qMax(0, pending);
}
void MetricsRegistry::recordScrape(bool failed) {
    ++scrapes_;
    if (failed)
        ++scrapeErrors_;
}
void MetricsRegistry::recordNotification(bool sent) {
    if (sent)
        ++notificationsSent_;
    else
        ++notificationsFailed_;
}
QByteArray MetricsRegistry::render() const {
    QByteArray out;
    out.reserve(4096);
    metric(out, "sentinel_radar_listening", "gauge", "Local IPFIX receiver bound; does not imply traffic visibility.", radar_["listening"].toBool());
    metric(out, "sentinel_radar_last_record_age_seconds", "gauge", "Age of latest decoded flow; -1 means no records received.", radar_["last_record_age_seconds"].toInteger(-1));
    metric(out, "sentinel_radar_last_persist_unixtime", "gauge", "Unix timestamp of last successful flow batch persistence.", radar_["last_persist_unixtime"].toInteger());
    for (const auto &key : {"datagrams", "records", "packets", "bytes", "decode_errors", "unknown_templates",
                            "duplicate_datagrams", "skipped_records", "dropped_records", "storage_errors", "scan_alerts", "volume_alerts"}) {
        const auto name = QByteArray("sentinel_radar_") + key + "_total";
        metric(out, name.constData(), "counter", "Radar process counter; flow-derived traffic is measured at export reception.", radar_[key].toInteger());
    }
    out += "# HELP sentinel_server_build_info Sentinel SIEM server build information.\n";
    out += "# TYPE sentinel_server_build_info gauge\n";
    out += "sentinel_server_build_info{version=\"";
    out += QCoreApplication::applicationVersion().toUtf8();
    out += "\"} 1\n";
    metric(out, "sentinel_server_uptime_seconds", "gauge", "Seconds since the server process started.",
           uptime_.elapsed() / 1000);
    if (serverCertExpirySeconds_ >= 0)
        metric(out, "sentinel_server_certificate_expiry_seconds", "gauge",
               "Seconds remaining until the server TLS certificate expires.", serverCertExpirySeconds_);
    metric(out, "sentinel_database_up", "gauge",
           "Whether the latest PostgreSQL health and fleet snapshot refresh succeeded.", databaseUp_ ? 1 : 0);
    metric(out, "sentinel_rpc_requests_total", "counter", "Accepted mutual-TLS RPC requests.",
           qint64(rpcRequests_));
    metric(out, "sentinel_rpc_errors_total", "counter", "RPC requests completed with an error.",
           qint64(rpcErrors_));
    metric(out, "sentinel_rpc_pending", "gauge", "RPC requests currently waiting for database work.",
           rpcPending_);
    metric(out, "sentinel_metrics_scrapes_total", "counter",
           "HTTP requests accepted by the metrics endpoint.", qint64(scrapes_));
    metric(out, "sentinel_metrics_scrape_errors_total", "counter",
           "Invalid or rejected HTTP requests to the metrics endpoint.", qint64(scrapeErrors_));

    gaugeFamily(out, "sentinel_fleet_devices", "Fleet devices by bounded state.", database_,
                {{"devices_active", "active"}, {"devices_online", "online"}, {"devices_revoked", "revoked"}});
    metric(out, "sentinel_fleet_events", "gauge", "Events currently retained in PostgreSQL.",
           database_.value("events").toVariant().toLongLong());
    metric(out, "sentinel_fleet_events_24h", "gauge", "Events received during the last 24 hours.",
           database_.value("events_24h").toVariant().toLongLong());
    gaugeFamily(out, "sentinel_fleet_incidents", "Incidents by bounded workflow state.", database_,
                {{"incidents_open", "open"},
                 {"incidents_investigating", "investigating"},
                 {"incidents_resolved", "resolved"},
                 {"incidents_false_positive", "false_positive"}});
    gaugeFamily(out, "sentinel_fleet_commands", "Remote commands by bounded state.", database_,
                {{"commands_queued", "queued"}, {"commands_complete", "complete"}});
    metric(out, "sentinel_fleet_deliveries", "gauge", "Delivery receipts retained for de-duplication.",
           database_.value("deliveries").toVariant().toLongLong());
    metric(out, "sentinel_fleet_groups", "gauge", "Configured endpoint groups.",
           database_.value("groups").toVariant().toLongLong());
    metric(out, "sentinel_fleet_operators", "gauge", "Non-revoked operator identities.",
           database_.value("operators").toVariant().toLongLong());
    out += "# HELP sentinel_notifications_total Incident notifications processed by delivery outcome.\n";
    out += "# TYPE sentinel_notifications_total counter\n";
    out += "sentinel_notifications_total{result=\"sent\"} " + QByteArray::number(notificationsSent_) + "\n";
    out += "sentinel_notifications_total{result=\"failed\"} " + QByteArray::number(notificationsFailed_) + "\n";
    out += "# HELP sentinel_syslog_received_total Agentless syslog messages accepted by transport.\n";
    out += "# TYPE sentinel_syslog_received_total counter\n";
    for (const char *tr : {"udp", "tcp", "tls"}) {
        out += "sentinel_syslog_received_total{transport=\"";
        out += tr;
        out += "\"} ";
        out += QByteArray::number(syslog_.value(QString("received_") + tr).toInteger());
        out += '\n';
    }
    out += "# HELP sentinel_syslog_dropped_total Agentless syslog messages dropped by reason.\n";
    out += "# TYPE sentinel_syslog_dropped_total counter\n";
    for (const char *rs : {"denied", "rate", "queue", "oversize"}) {
        out += "sentinel_syslog_dropped_total{reason=\"";
        out += rs;
        out += "\"} ";
        out += QByteArray::number(syslog_.value(QString("dropped_") + rs).toInteger());
        out += '\n';
    }
    return out;
}

PrometheusServer::PrometheusServer(MetricsRegistry &registry, QObject *parent)
    : QTcpServer(parent), registry_(registry) {
    connect(this, &QTcpServer::newConnection, this, &PrometheusServer::acceptPending);
}

bool PrometheusServer::listenConfigured(const QJsonObject &configuration, QString *error) {
    const auto configurationError = prometheusConfigurationError(configuration);
    if (!configurationError.isEmpty()) {
        if (error)
            *error = configurationError;
        return false;
    }
    const auto addressText = configuration.value("listen").toString("127.0.0.1");
    const QHostAddress address(addressText);
    const int port = configuration.value("port").toInt(9108);
    if (!listen(address, quint16(port))) {
        if (error)
            *error = errorString();
        return false;
    }
    return true;
}

void PrometheusServer::acceptPending() {
    while (auto *socket = nextPendingConnection()) {
        if (connections_ >= 16) {
            socket->abort();
            socket->deleteLater();
            registry_.recordScrape(true);
            continue;
        }
        ++connections_;
        connect(socket, &QObject::destroyed, this, [this] { --connections_; });
        socket->setReadBufferSize(8193);
        auto *timer = new QTimer(socket);
        timer->setSingleShot(true);
        timer->start(5000);
        connect(timer, &QTimer::timeout, socket, [socket] {
            socket->abort();
            socket->deleteLater();
        });
        connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
        connect(socket, &QTcpSocket::errorOccurred, socket, [socket] { socket->deleteLater(); });
        auto buffer = std::make_shared<QByteArray>();
        connect(socket, &QTcpSocket::readyRead, socket, [this, socket, buffer] {
            buffer->append(socket->readAll());
            if (buffer->size() > 8192) {
                registry_.recordScrape(true);
                socket->write("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n"
                              "Content-Length: 0\r\n\r\n");
                socket->disconnectFromHost();
                return;
            }
            const int end = buffer->indexOf("\r\n\r\n");
            if (end < 0)
                return;
            const auto requestLine = buffer->left(buffer->indexOf("\r\n"));
            const bool metrics =
                requestLine == "GET /metrics HTTP/1.0" || requestLine == "GET /metrics HTTP/1.1";
            registry_.recordScrape(!metrics);
            if (!metrics) {
                static const QByteArray body = "Not found\n";
                socket->write("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\n"
                              "Connection: close\r\nContent-Length: " +
                              QByteArray::number(body.size()) + "\r\n\r\n" + body);
                socket->disconnectFromHost();
                return;
            }
            const auto body = registry_.render();
            socket->write("HTTP/1.1 200 OK\r\n"
                          "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                          "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: " +
                          QByteArray::number(body.size()) + "\r\n\r\n" + body);
            socket->disconnectFromHost();
        });
    }
}

} // namespace siem::fleet
