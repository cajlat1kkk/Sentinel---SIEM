#include "radar.h"
#include <QCryptographicHash>
#include <QDateTime>
#include <QNetworkDatagram>
#include <QtEndian>
#include <stdexcept>

namespace siem {
namespace {
constexpr quint64 MaxCounter = 9007199254740991ULL; // JSON exact integer limit
void ensure(bool ok, const char *error) { if (!ok) throw std::runtime_error(error); }
quint16 u16(const QByteArray &b, int p) { return qFromBigEndian<quint16>(b.constData() + p); }
quint32 u32(const QByteArray &b, int p) { return qFromBigEndian<quint32>(b.constData() + p); }
quint64 number(const QByteArray &b, int p, int n) {
    ensure(n >= 1 && n <= 8, "Invalid IPFIX integer width");
    quint64 value = 0;
    for (int i = 0; i < n; ++i) value = (value << 8) | quint8(b[p + i]);
    ensure(value <= MaxCounter, "IPFIX counter exceeds supported range");
    return value;
}
quint64 add(quint64 a, quint64 b) { return qMin(MaxCounter, a + b); }
QString address(const QByteArray &b, int p, int n) {
    if (n == 4) return QHostAddress(u32(b, p)).toString();
    Q_IPV6ADDR v;
    memcpy(v.c, b.constData() + p, 16);
    return QHostAddress(v).toString();
}
bool zeroPadding(const QByteArray &b, int start, int end) {
    if (end - start > 3) return false;
    for (int i = start; i < end; ++i) if (b[i] != 0) return false;
    return true;
}
}

QString radarConfigurationError(const QJsonObject &c) {
    if (c.contains("enabled") && !c["enabled"].isBool()) return "radar.enabled must be boolean";
    if (!c["enabled"].toBool()) return {};
    const QHostAddress listen(c["listen"].toString("127.0.0.1"));
    const QHostAddress exporter(c["exporter"].toString("127.0.0.1"));
    const bool hasAllowList = c.contains("allowed_exporters");
    if (hasAllowList) {
        if (!c["allowed_exporters"].isArray() || c["allowed_exporters"].toArray().isEmpty())
            return "radar.allowed_exporters must be a non-empty CIDR array";
        for (const auto &v : c["allowed_exporters"].toArray()) {
            const auto sub = QHostAddress::parseSubnet(v.toString().trimmed());
            if (sub.first.isNull() || sub.second < 0)
                return "Invalid CIDR in radar.allowed_exporters";
        }
        if (listen.isNull() || listen.isMulticast())
            return "Invalid radar listen address";
    } else if (!listen.isLoopback() || !exporter.isLoopback()) {
        return "Radar requires a local loopback IPFIX exporter";
    }
    for (const auto &key : {"port", "window_seconds", "scan_ports", "scan_hosts"}) {
        const int fallback = QString(key) == "port" ? 4740 : QString(key) == "window_seconds" ? 60 : QString(key) == "scan_ports" ? 30 : 10;
        const int v = c[key].toInt(fallback);
        if (c.contains(key) && (!c[key].isDouble() || c[key].toDouble() != v)) return "Invalid radar integer option";
        const int max = QString(key) == "port" ? 65535 : QString(key) == "window_seconds" ? 300 : 1000;
        if (v < (QString(key) == "window_seconds" ? 10 : 1) || v > max) return "Radar option out of range";
    }
    const double burst = c["burst_bytes"].toDouble(100 * 1024 * 1024);
    if (burst < 1 || burst > 1e12 || (c.contains("burst_bytes") && !c["burst_bytes"].isDouble())) return "Invalid radar burst_bytes";
    return {};
}

QList<FlowRecord> IpfixDecoder::decode(const QByteArray &b, const QString &peer, qint64 now) {
    ensure(b.size() >= 16 && b.size() <= 65535, "Invalid flow datagram size");
    const quint16 ver = u16(b, 0);
    if (ver == 5) {
        ensure(b.size() >= 24, "Truncated NetFlow v5 header");
        const int count = int(u16(b, 2));
        ensure(count >= 1 && count <= 30 && b.size() == 24 + count * 48, "Invalid NetFlow v5 length");
        const auto fingerprint = QCryptographicHash::hash(peer.toUtf8() + b, QCryptographicHash::Sha256);
        for (auto it = recent_.begin(); it != recent_.end();) {
            if (now - it.value() > 10) it = recent_.erase(it); else ++it;
        }
        if (recent_.contains(fingerprint)) { ++duplicates; return {}; }
        QList<FlowRecord> result;
        for (int i = 0; i < count; ++i) {
            const int rec = 24 + i * 48;
            FlowRecord f;
            f.source = address(b, rec + 0, 4);
            f.destination = address(b, rec + 4, 4);
            f.packets = qMin(MaxCounter, quint64(u32(b, rec + 16)));
            f.bytes = qMin(MaxCounter, quint64(u32(b, rec + 20)));
            f.sourcePort = u16(b, rec + 32);
            f.destinationPort = u16(b, rec + 34);
            f.protocol = quint8(b[rec + 38]);
            if (f.packets == 0 && f.bytes == 0) { ++skipped; continue; }
            result << f;
        }
        if (recent_.size() >= 4096) recent_.erase(recent_.begin());
        recent_.insert(fingerprint, now);
        return result;
    }
    ensure(ver == 10 && u16(b, 2) == b.size(), "Invalid IPFIX header/length");
    const auto fingerprint = QCryptographicHash::hash(peer.toUtf8() + b, QCryptographicHash::Sha256);
    for (auto it = recent_.begin(); it != recent_.end();) {
        if (now - it.value() > 10) it = recent_.erase(it); else ++it;
    }
    if (recent_.contains(fingerprint)) { ++duplicates; return {}; }
    for (auto it = templates_.begin(); it != templates_.end();) {
        if (now - it->seen > 1800) it = templates_.erase(it); else ++it;
    }
    auto templates = templates_; // Malformed datagrams cannot partially update templates.
    const auto scope = peer + "/" + QString::number(u32(b, 12)) + "/";
    QList<FlowRecord> result;
    for (int set = 16; set < b.size();) {
        ensure(set + 4 <= b.size(), "Truncated IPFIX set");
        const auto id = u16(b, set), length = u16(b, set + 2);
        ensure(length >= 4 && set + length <= b.size(), "Invalid IPFIX set length");
        int p = set + 4;
        const int end = set + length;
        if (id == 2) {
            while (p < end && !zeroPadding(b, p, end)) {
                ensure(p + 4 <= end, "Truncated template");
                const auto tid = u16(b, p), count = u16(b, p + 2);
                p += 4;
                ensure(tid >= 256 && count <= 64, "Unsupported IPFIX template");
                const auto key = scope + QString::number(tid);
                if (!count) { templates.remove(key); continue; }
                Template t;
                t.seen = now;
                QSet<int> standard;
                for (int i = 0; i < count; ++i) {
                    ensure(p + 4 <= end, "Truncated template field");
                    const auto field = u16(b, p), size = u16(b, p + 2);
                    p += 4;
                    const bool enterprise = field & 0x8000;
                    const int ie = field & 0x7fff;
                    if (enterprise) { ensure(p + 4 <= end, "Truncated enterprise field"); p += 4; }
                    ensure(size > 0 && size <= 1024, "Variable/oversize IPFIX fields are unsupported");
                    if (!enterprise) {
                        ensure(!standard.contains(ie), "Duplicate IPFIX field");
                        standard.insert(ie);
                        if (ie == 8 || ie == 12) ensure(size == 4, "Invalid IPv4 field");
                        if (ie == 27 || ie == 28) ensure(size == 16, "Invalid IPv6 field");
                        if (ie == 7 || ie == 11) ensure(size == 2, "Invalid port field");
                        if (ie == 4 || ie == 61) ensure(size == 1, "Invalid protocol/direction field");
                        if (ie == 1 || ie == 2) ensure(size <= 8, "Invalid counter field");
                    }
                    t.fields.append({quint16(ie), size, enterprise});
                    t.width += size;
                }
                ensure(t.width <= 4096, "Template record too large");
                ensure(templates.contains(key) || templates.size() < 256, "Template limit reached");
                templates.insert(key, t);
            }
        } else if (id >= 256) {
            const auto it = templates.constFind(scope + QString::number(id));
            if (it == templates.cend()) { ++unknownTemplates; set = end; continue; }
            const auto &t = it.value();
            while (p + t.width <= end) {
                FlowRecord flow;
                bool src = false, dst = false, bytes = false, packets = false, protocol = false;
                int direction = 0; // Missing direction accepted as ingress.
                for (const auto &f : t.fields) {
                    if (!f.enterprise) switch (f.id) {
                    case 8: case 27: flow.source = address(b, p, f.length); src = true; break;
                    case 12: case 28: flow.destination = address(b, p, f.length); dst = true; break;
                    case 7: flow.sourcePort = u16(b, p); break;
                    case 11: flow.destinationPort = u16(b, p); break;
                    case 4: flow.protocol = quint8(b[p]); protocol = true; break;
                    case 61: direction = quint8(b[p]); break;
                    case 1: flow.bytes = number(b, p, f.length); bytes = true; break;
                    case 2: flow.packets = number(b, p, f.length); packets = true; break;
                    default: break;
                    }
                    p += f.length;
                }
                if (src && dst && packets && bytes && protocol && flow.packets && direction == 0) result.append(flow);
                else ++skipped;
                ensure(result.size() <= 2048, "Too many IPFIX records");
            }
            ensure(zeroPadding(b, p, end), "Truncated IPFIX data record");
        } else {
            ensure(id == 3, "Reserved IPFIX set ID"); // Options templates aren't flow records.
        }
        set = end;
    }
    templates_ = templates;
    if (recent_.size() >= 4096) recent_.erase(recent_.begin());
    recent_.insert(fingerprint, now);
    return result;
}

NetworkRadar::NetworkRadar(const QJsonObject &config, QObject *parent) : QObject(parent), config_(config) {
    const auto error = radarConfigurationError(config);
    if (!error.isEmpty()) throw std::runtime_error(error.toStdString());
    if (config_.contains("allowed_exporters")) {
        for (const auto &v : config_["allowed_exporters"].toArray())
            allowedExporters_.append(QHostAddress::parseSubnet(v.toString().trimmed()));
    }
    clock_.start();
    connect(&socket_, &QUdpSocket::readyRead, this, &NetworkRadar::drain);
}
void NetworkRadar::start() {
    if (!config_["enabled"].toBool()) return;
    ensure(socket_.bind(QHostAddress(config_["listen"].toString("127.0.0.1")), quint16(config_["port"].toInt(4740)), QUdpSocket::DontShareAddress), "Cannot bind radar UDP listener");
}
void NetworkRadar::drain() {
    for (int i = 0; i < 64 && socket_.hasPendingDatagrams(); ++i) {
        const auto d = socket_.receiveDatagram(65535);
        ++datagrams_;
        bool allowed = false;
        if (!allowedExporters_.isEmpty()) {
            for (const auto &sub : allowedExporters_) {
                if (d.senderAddress().isInSubnet(sub.first, sub.second)) { allowed = true; break; }
            }
        } else {
            allowed = (d.senderAddress() == QHostAddress(config_["exporter"].toString("127.0.0.1")));
        }
        if (!allowed) { ++errors_; continue; }
        try {
            const auto peer = d.senderAddress().toString() + ":" + QString::number(d.senderPort());
            const auto records = decoder_.decode(d.data(), peer, clock_.elapsed() / 1000);
            const quint32 domain = d.data().size() >= 16 ? u32(d.data(), 12) : 0;
            const auto sensor = d.senderAddress().toString() + "/" + QString::number(domain);
            for (const auto &flow : records) observe(flow, sensor, clock_.elapsed() / 1000);
        } catch (const std::exception &) { ++errors_; }
    }
    if (socket_.hasPendingDatagrams()) QTimer::singleShot(1, this, &NetworkRadar::drain);
}
void NetworkRadar::observe(const FlowRecord &f, const QString &sensor, qint64 seconds) {
    ++records_; packets_ = add(packets_, f.packets); bytes_ = add(bytes_, f.bytes); lastRecord_ = seconds;
    const auto time = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    const auto bucket = QDateTime::currentSecsSinceEpoch() / 60;
    const auto tuple = sensor + "|" + f.source + "|" + f.destination + "|" + QString::number(f.sourcePort) + "|" + QString::number(f.destinationPort) + "|" + QString::number(f.protocol);
    const auto id = QString::fromLatin1(QCryptographicHash::hash((tuple + "|" + QString::number(bucket)).toUtf8(), QCryptographicHash::Sha256).toHex());
    if (pending_.contains(id) || pending_.size() < 2000) {
        auto &row = pending_[id];
        const auto packets = add(row["packets"].toInteger(), f.packets), bytes = add(row["bytes"].toInteger(), f.bytes);
        row = {{"id", id}, {"seen", time}, {"sensor", sensor}, {"source", f.source}, {"destination", f.destination},
               {"source_port", f.sourcePort}, {"destination_port", f.destinationPort}, {"protocol", f.protocol},
               {"packets", qint64(packets)}, {"bytes", qint64(bytes)}};
    } else ++dropped_;
    const int window = config_["window_seconds"].toInt(60);
    if (lastPrune_ != seconds) {
        lastPrune_ = seconds;
        for (auto it = sources_.begin(); it != sources_.end();) {
            if (seconds - it->start >= window) it = sources_.erase(it); else ++it;
        }
    }
    const auto key = sensor + "|" + f.source;
    if (!sources_.contains(key)) {
        if (sources_.size() >= 4096) { ++dropped_; return; }
        SourceWindow w; w.start = seconds; sources_.insert(key, w);
    }
    auto &w = sources_[key];
    if (f.protocol == 6 || f.protocol == 17) {
        if (w.ports.size() < 1000) w.ports.insert(f.destinationPort);
        if (w.hosts.size() < 1000) w.hosts.insert(f.destination);
    }
    w.bytes = add(w.bytes, f.bytes);
    auto alert = [&](const QString &kind, const QString &message) {
        if (alerts_.size() >= 256) { ++dropped_; return; }
        alerts_.append(QJsonObject{{"kind", kind}, {"source", f.source}, {"sensor", sensor}, {"time", time},
                                  {"message", message}, {"ports", w.ports.size()}, {"hosts", w.hosts.size()},
                                  {"bytes", qint64(w.bytes)}, {"window_seconds", window}});
    };
    if (!w.scan && (w.ports.size() >= config_["scan_ports"].toInt(30) || w.hosts.size() >= config_["scan_hosts"].toInt(10))) {
        w.scan = true; ++scans_;
        alert("scan", QString("Network radar: possible scan by %1; %2 destination ports, %3 hosts in a %4s receive window").arg(f.source).arg(w.ports.size()).arg(w.hosts.size()).arg(window));
    }
    if (!w.burst && w.bytes >= quint64(config_["burst_bytes"].toDouble(100 * 1024 * 1024))) {
        w.burst = true; ++bursts_;
        alert("volume", QString("Network radar: high traffic volume from %1; %2 bytes in a %3s receive window").arg(f.source).arg(w.bytes).arg(window));
    }
}
QJsonArray NetworkRadar::takeFlows() { QJsonArray result; for (const auto &r : pending_) result.append(r); pending_.clear(); return result; }
QJsonArray NetworkRadar::takeAlerts() { auto result = alerts_; alerts_ = {}; return result; }
void NetworkRadar::persistenceResult(bool success, int records) {
    if (success) lastPersist_ = QDateTime::currentSecsSinceEpoch();
    else { ++storageErrors_; dropped_ += records; }
}
QJsonObject NetworkRadar::status() const {
    return {{"enabled", config_["enabled"].toBool()}, {"listening", socket_.state() == QAbstractSocket::BoundState},
            {"last_record_age_seconds", lastRecord_ < 0 ? -1 : clock_.elapsed() / 1000 - lastRecord_},
            {"last_persist_unixtime", lastPersist_}, {"templates", decoder_.templateCount()}, {"datagrams", qint64(datagrams_)},
            {"records", qint64(records_)}, {"packets", qint64(packets_)}, {"bytes", qint64(bytes_)},
            {"decode_errors", qint64(errors_)}, {"unknown_templates", qint64(decoder_.unknownTemplates)},
            {"duplicate_datagrams", qint64(decoder_.duplicates)}, {"skipped_records", qint64(decoder_.skipped)},
            {"dropped_records", qint64(dropped_)}, {"storage_errors", qint64(storageErrors_)},
            {"scan_alerts", qint64(scans_)}, {"volume_alerts", qint64(bursts_)}, {"pending_records", pending_.size()}};
}
} // namespace siem
