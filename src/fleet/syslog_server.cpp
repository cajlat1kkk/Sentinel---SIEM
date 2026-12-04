#include "syslog_server.h"
#include "common.h"
#include "core/collector.h"
#include <QJsonArray>
#include <QNetworkDatagram>
#include <QSslSocket>
#include <QTimer>

namespace siem::fleet {
namespace {
constexpr int kMaxQueue = 20000;
constexpr int kMaxTcpBuffer = 65536;
} // namespace

class SyslogServer::StreamServer final : public QTcpServer {
  public:
    StreamServer(bool useTls, const QSslConfiguration &tls, bool requireClientCert,
                 std::function<void(QTcpSocket *)> onSocket, QObject *parent = nullptr)
        : QTcpServer(parent), useTls_(useTls), tls_(tls), requireClientCert_(requireClientCert),
          onSocket_(std::move(onSocket)) {}

  protected:
    void incomingConnection(qintptr descriptor) override {
        QTcpSocket *sock = nullptr;
        if (useTls_) {
            auto *ssl = new QSslSocket(this);
            auto cfg = tls_;
            cfg.setPeerVerifyMode(requireClientCert_ ? QSslSocket::VerifyPeer : QSslSocket::VerifyNone);
            ssl->setSslConfiguration(cfg);
            if (!ssl->setSocketDescriptor(descriptor)) {
                ssl->deleteLater();
                return;
            }
            ssl->startServerEncryption();
            sock = ssl;
        } else {
            auto *tcp = new QTcpSocket(this);
            if (!tcp->setSocketDescriptor(descriptor)) {
                tcp->deleteLater();
                return;
            }
            sock = tcp;
        }
        onSocket_(sock);
    }

  private:
    bool useTls_;
    QSslConfiguration tls_;
    bool requireClientCert_;
    std::function<void(QTcpSocket *)> onSocket_;
};

QString syslogConfigurationError(const QJsonObject &config) {
    if (!config.value("enabled").toBool(false))
        return {};
    const QHostAddress addr(config.value("listen").toString("127.0.0.1"));
    if (addr.isNull())
        return "Invalid syslog.listen address";
    for (const char *key : {"udp_port", "tcp_port", "tls_port"}) {
        const int def = QString(key) == "tls_port" ? 6514 : 514;
        const int port = config.value(key).toInt(def);
        if (port < 0 || port > 65535)
            return QString("Invalid syslog.%1").arg(key);
    }
    if (!config.contains("allowed_sources") || !config.value("allowed_sources").isArray() ||
        config.value("allowed_sources").toArray().isEmpty())
        return "syslog.allowed_sources must be a non-empty array of CIDRs when syslog is enabled";
    for (const auto &v : config.value("allowed_sources").toArray()) {
        const auto subnet = QHostAddress::parseSubnet(v.toString());
        if (subnet.first.isNull() || subnet.second < 0)
            return "Invalid CIDR in syslog.allowed_sources: " + v.toString();
    }
    const int rate = config.value("rate_limit_eps").toInt(500);
    if (rate < 1 || rate > 100000)
        return "Invalid syslog.rate_limit_eps";
    const int maxMsg = config.value("max_message").toInt(8192);
    if (maxMsg < 256 || maxMsg > 65536)
        return "Invalid syslog.max_message";
    const int maxConn = config.value("max_tcp_connections").toInt(256);
    if (maxConn < 1 || maxConn > 4096)
        return "Invalid syslog.max_tcp_connections";
    return {};
}

SyslogServer::SyslogServer(const QJsonObject &config, const QSslConfiguration &tlsConfig, QObject *parent)
    : QObject(parent), config_(config), tlsConfig_(tlsConfig) {
    const QString err = syslogConfigurationError(config_);
    require(err.isEmpty(), err);
    enabled_ = config_.value("enabled").toBool(false);
    listenAddr_ = QHostAddress(config_.value("listen").toString("127.0.0.1"));
    udpPortCfg_ = config_.value("udp_port").toInt(514);
    tcpPortCfg_ = config_.value("tcp_port").toInt(514);
    tlsPortCfg_ = config_.value("tls_port").toInt(6514);
    tlsRequireClientCert_ = config_.value("tls_require_client_cert").toBool(false);
    rateLimitEps_ = config_.value("rate_limit_eps").toInt(500);
    maxMessage_ = config_.value("max_message").toInt(8192);
    maxTcpConnections_ = config_.value("max_tcp_connections").toInt(256);
    for (const auto &v : config_.value("allowed_sources").toArray())
        allowedSubnets_ << QHostAddress::parseSubnet(v.toString());
    clock_.start();
    connect(&udpSocket_, &QUdpSocket::readyRead, this, &SyslogServer::drainUdp);
}

bool SyslogServer::start(QString *error) {
    stop();
    if (!enabled_)
        return true;
    if (udpPortCfg_ > 0) {
        if (!udpSocket_.bind(listenAddr_, quint16(udpPortCfg_), QUdpSocket::DontShareAddress)) {
            if (error)
                *error = "Syslog UDP bind failed: " + udpSocket_.errorString();
            stop();
            return false;
        }
    }
    if (tcpPortCfg_ > 0) {
        tcpServer_ = new StreamServer(
            false, {}, false, [this](QTcpSocket *s) { attachStreamSocket(s, "tcp"); }, this);
        if (!tcpServer_->listen(listenAddr_, quint16(tcpPortCfg_))) {
            if (error)
                *error = "Syslog TCP bind failed: " + tcpServer_->errorString();
            stop();
            return false;
        }
    }
    if (tlsPortCfg_ > 0) {
        tlsServer_ = new StreamServer(
            true, tlsConfig_, tlsRequireClientCert_,
            [this](QTcpSocket *s) { attachStreamSocket(s, "tls"); }, this);
        if (!tlsServer_->listen(listenAddr_, quint16(tlsPortCfg_))) {
            if (error)
                *error = "Syslog TLS bind failed: " + tlsServer_->errorString();
            stop();
            return false;
        }
    }
    return true;
}

void SyslogServer::stop() {
    udpSocket_.close();
    if (tcpServer_) {
        tcpServer_->close();
        tcpServer_->deleteLater();
        tcpServer_ = nullptr;
    }
    if (tlsServer_) {
        tlsServer_->close();
        tlsServer_->deleteLater();
        tlsServer_ = nullptr;
    }
}
quint16 SyslogServer::tcpPort() const {
    return tcpServer_ && tcpServer_->isListening() ? tcpServer_->serverPort() : 0;
}
quint16 SyslogServer::tlsPort() const {
    return tlsServer_ && tlsServer_->isListening() ? tlsServer_->serverPort() : 0;
}

QHostAddress SyslogServer::normalizeAddress(const QHostAddress &addr) {
    if (addr.protocol() == QAbstractSocket::IPv6Protocol) {
        bool ok = false;
        const quint32 v4 = addr.toIPv4Address(&ok);
        if (ok)
            return QHostAddress(v4);
    }
    return addr;
}

bool SyslogServer::isAllowed(const QHostAddress &addr) const {
    const QHostAddress norm = normalizeAddress(addr);
    for (const auto &subnet : allowedSubnets_) {
        if (norm.isInSubnet(subnet))
            return true;
    }
    return false;
}

bool SyslogServer::consumeToken(const QString &ip) {
    const qint64 nowMs = clock_.elapsed();
    if (buckets_.size() > 4096) {
        for (auto it = buckets_.begin(); it != buckets_.end();) {
            if (nowMs - it.value().lastMs > 60000)
                it = buckets_.erase(it);
            else
                ++it;
        }
        if (buckets_.size() > 4096)
            buckets_.clear();
    }
    auto it = buckets_.find(ip);
    if (it == buckets_.end()) {
        Bucket b{double(rateLimitEps_) - 1.0, nowMs};
        buckets_.insert(ip, b);
        return true;
    }
    const double elapsedSec = qMax<qint64>(0, nowMs - it->lastMs) / 1000.0;
    it->tokens = qMin(double(rateLimitEps_), it->tokens + elapsedSec * rateLimitEps_);
    it->lastMs = nowMs;
    if (it->tokens >= 1.0) {
        it->tokens -= 1.0;
        return true;
    }
    return false;
}

void SyslogServer::handleMessage(const QByteArray &data, const QString &senderIp, const QString &transport) {
    if (data.size() > maxMessage_) {
        ++droppedOversize_;
        return;
    }
    if (!consumeToken(senderIp)) {
        ++droppedRate_;
        return;
    }
    if (queue_.size() >= kMaxQueue) {
        ++droppedQueue_;
        return;
    }
    Event ev = Collector::parse(data, senderIp, "Syslog");
    ev.raw.insert("syslog_transport", transport);
    queue_.append(ev);
    if (transport == "udp")
        ++receivedUdp_;
    else if (transport == "tcp")
        ++receivedTcp_;
    else
        ++receivedTls_;
}

void SyslogServer::drainUdp() {
    for (int n = 0; n < 200 && udpSocket_.hasPendingDatagrams(); ++n) {
        const auto d = udpSocket_.receiveDatagram(maxMessage_ + 256);
        const QHostAddress sender = normalizeAddress(d.senderAddress());
        if (!isAllowed(sender)) {
            ++droppedDenied_;
            continue;
        }
        const QByteArray data = d.data();
        if (data.size() > maxMessage_) {
            ++droppedOversize_;
            continue;
        }
        handleMessage(data, sender.toString(), "udp");
    }
    if (udpSocket_.hasPendingDatagrams())
        QTimer::singleShot(0, this, &SyslogServer::drainUdp);
}

bool SyslogServer::processStreamBuffer(QByteArray &buf, const QString &senderIp, const QString &transport) {
    while (!buf.isEmpty()) {
        while (!buf.isEmpty() && (buf.front() == '\r' || buf.front() == '\n'))
            buf.remove(0, 1);
        if (buf.isEmpty())
            break;
        if (buf.front() >= '0' && buf.front() <= '9') {
            int sp = -1;
            bool allDigits = true;
            const int probe = qMin(10, int(buf.size()));
            for (int i = 0; i < probe; ++i) {
                if (buf[i] == ' ') {
                    sp = i;
                    break;
                }
                if (buf[i] < '0' || buf[i] > '9') {
                    allDigits = false;
                    break;
                }
            }
            if (sp > 0 && allDigits) {
                bool ok = false;
                const int frameLen = buf.left(sp).toInt(&ok);
                if (!ok || frameLen <= 0 || frameLen > maxMessage_) {
                    ++droppedOversize_;
                    buf.clear();
                    return false;
                }
                if (buf.size() < sp + 1 + frameLen)
                    return buf.size() <= kMaxTcpBuffer;
                const QByteArray msg = buf.mid(sp + 1, frameLen);
                buf.remove(0, sp + 1 + frameLen);
                handleMessage(msg, senderIp, transport);
                continue;
            }
        }
        const int nl = buf.indexOf('\n');
        if (nl < 0) {
            if (buf.size() > kMaxTcpBuffer) {
                ++droppedOversize_;
                buf.clear();
                return false;
            }
            return true;
        }
        QByteArray line = buf.left(nl);
        if (line.endsWith('\r'))
            line.chop(1);
        buf.remove(0, nl + 1);
        if (!line.isEmpty())
            handleMessage(line, senderIp, transport);
    }
    return true;
}

void SyslogServer::attachStreamSocket(QTcpSocket *socket, const QString &transport) {
    const QHostAddress sender = normalizeAddress(socket->peerAddress());
    if (!isAllowed(sender) || tcpConnections_ >= maxTcpConnections_) {
        if (!isAllowed(sender))
            ++droppedDenied_;
        socket->abort();
        socket->deleteLater();
        return;
    }
    ++tcpConnections_;
    connect(socket, &QObject::destroyed, this, [this] { --tcpConnections_; });
    socket->setReadBufferSize(kMaxTcpBuffer + 1);
    const QString senderIp = sender.toString();
    auto buf = std::make_shared<QByteArray>();
    auto *idle = new QTimer(socket);
    idle->setSingleShot(true);
    idle->start(600000);
    connect(idle, &QTimer::timeout, socket, [socket] {
        socket->abort();
        socket->deleteLater();
    });
    connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
    connect(socket, &QTcpSocket::errorOccurred, socket, [socket] {
        socket->abort();
        socket->deleteLater();
    });
    if (auto *ssl = qobject_cast<QSslSocket *>(socket)) {
        connect(ssl, &QSslSocket::sslErrors, ssl, [ssl] {
            ssl->abort();
            ssl->deleteLater();
        });
    }
    connect(socket, &QTcpSocket::readyRead, socket, [this, socket, buf, idle, senderIp, transport] {
        idle->start(600000);
        buf->append(socket->readAll());
        if (buf->size() > kMaxTcpBuffer) {
            ++droppedOversize_;
            socket->abort();
            socket->deleteLater();
            return;
        }
        if (!processStreamBuffer(*buf, senderIp, transport)) {
            socket->abort();
            socket->deleteLater();
        }
    });
}

QList<Event> SyslogServer::takeEvents(int maxBatch) {
    if (queue_.isEmpty() || maxBatch <= 0)
        return {};
    const int n = qMin(maxBatch, int(queue_.size()));
    QList<Event> out = queue_.mid(0, n);
    queue_.remove(0, n);
    return out;
}

QJsonObject SyslogServer::stats() const {
    return {{"received_udp", qint64(receivedUdp_)},
            {"received_tcp", qint64(receivedTcp_)},
            {"received_tls", qint64(receivedTls_)},
            {"dropped_denied", qint64(droppedDenied_)},
            {"dropped_rate", qint64(droppedRate_)},
            {"dropped_queue", qint64(droppedQueue_)},
            {"dropped_oversize", qint64(droppedOversize_)},
            {"queue_size", int(queue_.size())}};
}

} // namespace siem::fleet
