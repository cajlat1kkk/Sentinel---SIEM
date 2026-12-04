#pragma once
#include <QElapsedTimer>
#include <QHash>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QUdpSocket>
#include <QTimer>

namespace siem {
QString radarConfigurationError(const QJsonObject &config);

struct FlowRecord {
    QString source, destination;
    quint16 sourcePort = 0, destinationPort = 0;
    quint8 protocol = 0;
    quint64 packets = 0, bytes = 0;
};

// Fixed-width IPFIX v10 decoder. Templates are scoped by transport endpoint + ODID.
class IpfixDecoder {
  public:
    QList<FlowRecord> decode(const QByteArray &message, const QString &peer, qint64 seconds);
    int templateCount() const { return templates_.size(); }
    quint64 unknownTemplates = 0, duplicates = 0, skipped = 0;
  private:
    struct Field { quint16 id, length; bool enterprise; };
    struct Template { QList<Field> fields; int width = 0; qint64 seen = 0; };
    QHash<QString, Template> templates_;
    QHash<QByteArray, qint64> recent_;
};

// Main-thread receiver and bounded observation-window detector. SQL is handled by
// the server's database worker; this class never blocks on PostgreSQL.
class NetworkRadar final : public QObject {
    Q_OBJECT
  public:
    explicit NetworkRadar(const QJsonObject &config, QObject *parent = nullptr);
    void start();
    QJsonObject status() const;
    QJsonArray takeFlows();
    QJsonArray takeAlerts();
    void persistenceResult(bool success, int records);
    // Public to test detector behavior without binding a host socket.
    void observe(const FlowRecord &flow, const QString &sensor, qint64 seconds);
  private:
    struct SourceWindow {
        qint64 start = 0;
        QSet<int> ports;
        QSet<QString> hosts;
        quint64 bytes = 0;
        bool scan = false, burst = false;
    };
    QJsonObject config_;
    QUdpSocket socket_;
    QElapsedTimer clock_;
    IpfixDecoder decoder_;
    QList<QPair<QHostAddress, int>> allowedExporters_;
    QHash<QString, SourceWindow> sources_;
    QHash<QString, QJsonObject> pending_;
    QJsonArray alerts_;
    quint64 datagrams_ = 0, records_ = 0, packets_ = 0, bytes_ = 0;
    quint64 errors_ = 0, dropped_ = 0, scans_ = 0, bursts_ = 0, storageErrors_ = 0;
    qint64 lastRecord_ = -1;
    qint64 lastPrune_ = -1;
    qint64 lastPersist_ = 0;
    void drain();
};
} // namespace siem
