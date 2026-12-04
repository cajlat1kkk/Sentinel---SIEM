#pragma once
#include "core/store.h"
#include <QElapsedTimer>
#include <QHash>
#include <QHostAddress>
#include <QJsonObject>
#include <QObject>
#include <QSslConfiguration>
#include <QTcpServer>
#include <QUdpSocket>

namespace siem::fleet {

QString syslogConfigurationError(const QJsonObject &config);

class SyslogServer final : public QObject {
    Q_OBJECT
  public:
    SyslogServer(const QJsonObject &config, const QSslConfiguration &tlsConfig, QObject *parent = nullptr);
    bool start(QString *error = nullptr);
    void stop();
    bool enabled() const {
        return enabled_;
    }
    quint16 udpPort() const {
        return udpSocket_.state() == QAbstractSocket::BoundState ? udpSocket_.localPort() : 0;
    }
    quint16 tcpPort() const;
    quint16 tlsPort() const;
    QList<Event> takeEvents(int maxBatch = 500);
    QJsonObject stats() const;

  private:
    class StreamServer;
    struct Bucket {
        double tokens = 0.0;
        qint64 lastMs = 0;
    };

    QJsonObject config_;
    QSslConfiguration tlsConfig_;
    bool enabled_ = false;
    QHostAddress listenAddr_{QHostAddress::LocalHost};
    int udpPortCfg_ = 514;
    int tcpPortCfg_ = 514;
    int tlsPortCfg_ = 6514;
    bool tlsRequireClientCert_ = false;
    int rateLimitEps_ = 500;
    int maxMessage_ = 8192;
    int maxTcpConnections_ = 256;
    QList<QPair<QHostAddress, int>> allowedSubnets_;

    QUdpSocket udpSocket_;
    StreamServer *tcpServer_ = nullptr;
    StreamServer *tlsServer_ = nullptr;
    int tcpConnections_ = 0;
    QElapsedTimer clock_;
    QHash<QString, Bucket> buckets_;
    QList<Event> queue_;

    quint64 receivedUdp_ = 0;
    quint64 receivedTcp_ = 0;
    quint64 receivedTls_ = 0;
    quint64 droppedDenied_ = 0;
    quint64 droppedRate_ = 0;
    quint64 droppedQueue_ = 0;
    quint64 droppedOversize_ = 0;

    static QHostAddress normalizeAddress(const QHostAddress &addr);
    bool isAllowed(const QHostAddress &addr) const;
    bool consumeToken(const QString &ip);
    void handleMessage(const QByteArray &data, const QString &senderIp, const QString &transport);
    bool processStreamBuffer(QByteArray &buf, const QString &senderIp, const QString &transport);
    void drainUdp();
    void attachStreamSocket(QTcpSocket *socket, const QString &transport);
};

} // namespace siem::fleet
