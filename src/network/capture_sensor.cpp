#include "core/firewall.h"
#include "network/packet.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QThread>
#include <csignal>
#include <cstdio>
#include <cstring>

#if defined(SENTINEL_WITH_PCAP) && SENTINEL_WITH_PCAP
#include <pcap/pcap.h>
#endif

#ifdef Q_OS_LINUX
#include <arpa/inet.h>
#include <cerrno>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {
volatile std::sig_atomic_t gStopping = 0;

void handleStopSignal(int) {
    gStopping = 1;
}

void emitJson(const QJsonObject &obj) {
    const QByteArray line = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    std::fwrite(line.constData(), 1, size_t(line.size()), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

int emitFailure(const QString &msg) {
    emitJson({{"type", "error"}, {"message", msg}});
    return 2;
}

quint32 readU32(const uchar *p, bool swap) {
    quint32 v = 0;
    std::memcpy(&v, p, 4);
    if (swap)
        v = ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) | ((v & 0x00FF0000u) >> 8) |
            ((v & 0xFF000000u) >> 24);
    return v;
}

quint16 readU16(const uchar *p, bool swap) {
    quint16 v = 0;
    std::memcpy(&v, p, 2);
    if (swap)
        v = quint16(((v & 0x00FFu) << 8) | ((v & 0xFF00u) >> 8));
    return v;
}

struct CaptureCounters {
    quint64 packets = 0;
    quint64 bytes = 0;
    quint64 drops = 0;
    quint64 alerts = 0;
    quint64 suppressed = 0;
    int emittedInWindow = 0;
};

void processFrame(const QByteArray &frame, const QJsonObject &configuration, const QJsonObject &inspection,
                  bool noEvents, CaptureCounters &c) {
    ++c.packets;
    c.bytes += quint64(frame.size());
    const auto packet = siem::inspectPacket(frame, inspection);
    QString reason;
    const bool wouldBlock = siem::packetBlocked(packet, configuration, &reason);
    if (!packet.signature.isEmpty())
        ++c.alerts;
    if (wouldBlock)
        ++c.drops;
    if (packet.valid) {
        if (!noEvents && c.emittedInWindow < 500) {
            auto ev = siem::packetEvent(packet);
            ev["source"] = QStringLiteral("NDR Capture");
            ev["blocked"] = false;
            if (wouldBlock && !reason.isEmpty())
                ev["policy_reason"] = reason;
            emitJson(ev);
            ++c.emittedInWindow;
        } else {
            ++c.suppressed;
        }
    }
}

void emitStats(const CaptureCounters &c, qint64 elapsedMs) {
    emitJson({{"type", "stats"},
              {"packets", double(c.packets)},
              {"bytes", double(c.bytes)},
              {"dropped", double(c.drops)},
              {"alerts", double(c.alerts)},
              {"forwarded", 0.0},
              {"suppressed", double(c.suppressed)},
              {"elapsed_ms", double(elapsedMs)}});
}

bool readBuiltinPcapFile(const QString &path, const QJsonObject &configuration,
                         const QJsonObject &inspection, bool noEvents, CaptureCounters &counters,
                         QString *errorOut) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (errorOut)
            *errorOut = QStringLiteral("Cannot open PCAP file: ") + f.errorString();
        return false;
    }
    const QByteArray globalHdr = f.read(24);
    if (globalHdr.size() < 24) {
        if (errorOut)
            *errorOut = QStringLiteral("Invalid PCAP global header (truncated)");
        return false;
    }
    const auto *gh = reinterpret_cast<const uchar *>(globalHdr.constData());
    quint32 magic = 0;
    std::memcpy(&magic, gh, 4);
    bool swap = false;
    if (magic == 0xa1b2c3d4u || magic == 0xa1b23c4du) {
        swap = false;
    } else if (magic == 0xd4c3b2a1u || magic == 0x4d3cb2a1u) {
        swap = true;
    } else {
        if (errorOut)
            *errorOut = QStringLiteral("Unsupported capture format (classic .pcap required)");
        return false;
    }
    const quint16 major = readU16(gh + 4, swap);
    const quint32 linkType = readU32(gh + 20, swap);
    if (major != 2 || linkType != 1) {
        if (errorOut)
            *errorOut = QStringLiteral("Unsupported PCAP version or link-layer type (Ethernet DLT_EN10MB required)");
        return false;
    }
    while (!f.atEnd() && !gStopping) {
        const QByteArray pktHdr = f.read(16);
        if (pktHdr.isEmpty())
            break;
        if (pktHdr.size() < 16) {
            if (errorOut)
                *errorOut = QStringLiteral("Truncated PCAP packet header");
            return false;
        }
        const auto *ph = reinterpret_cast<const uchar *>(pktHdr.constData());
        const quint32 inclLen = readU32(ph + 8, swap);
        if (inclLen > 262144u) {
            if (errorOut)
                *errorOut = QStringLiteral("PCAP packet exceeds 256 KiB sanity limit");
            return false;
        }
        const QByteArray payload = f.read(inclLen);
        if (quint32(payload.size()) < inclLen)
            break;
        processFrame(payload, configuration, inspection, noEvents, counters);
    }
    return true;
}
} // namespace

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const QStringList args = app.arguments();
    QString pcapPath, ifaceName, policyPath;
    bool noEvents = false;
    bool once = false;
    bool promisc = false;
    int seconds = 0;

    for (int i = 1; i < args.size(); ++i) {
        const QString &a = args[i];
        if (a == "--no-events") {
            noEvents = true;
        } else if (a == "--once") {
            once = true;
        } else if (a == "--promisc") {
            promisc = true;
        } else if (a == "--pcap" && i + 1 < args.size()) {
            pcapPath = args[++i];
        } else if (a == "--iface" && i + 1 < args.size()) {
            ifaceName = args[++i].trimmed();
        } else if (a == "--policy" && i + 1 < args.size()) {
            policyPath = args[++i];
        } else if (a == "--seconds" && i + 1 < args.size()) {
            bool ok = false;
            seconds = args[++i].toInt(&ok);
            if (!ok || seconds < 0)
                return emitFailure("Invalid --seconds value");
        } else {
            return emitFailure(
                "Usage: siem-capture [--iface <ifname> | --pcap <file>] [--policy rules.json] [--seconds N] [--once] [--no-events]");
        }
    }

    if (pcapPath.isEmpty() == ifaceName.isEmpty())
        return emitFailure("Specify exactly one of --iface <ifname> or --pcap <file>");

    auto configuration = siem::defaultFirewallPolicy();
    configuration["stateful"] = false;
    auto defaultInsp = configuration["inspection"].toObject();
    defaultInsp["mode"] = "alert";
    for (const auto &flag : {"sql_injection", "xss", "path_traversal"})
        defaultInsp[flag] = true;
    configuration["inspection"] = defaultInsp;

    if (!policyPath.isEmpty()) {
        QFile f(policyPath);
        if (!f.open(QIODevice::ReadOnly) || f.size() > 2 * 1024 * 1024)
            return emitFailure("Cannot read policy (max 2 MiB)");
        QJsonParseError parseError{};
        const auto doc = QJsonDocument::fromJson(f.readAll(), &parseError);
        if (parseError.error != QJsonParseError::NoError || (!doc.isArray() && !doc.isObject()))
            return emitFailure("Invalid policy JSON");
        QString normErr;
        configuration = siem::normalizeFirewallPolicy(
            doc.isArray() ? QJsonValue(doc.array()) : QJsonValue(doc.object()), &normErr);
        if (doc.isArray())
            configuration["inspection"] = defaultInsp;
        if (!normErr.isEmpty())
            return emitFailure(normErr);
    }
    const auto inspection = configuration["inspection"].toObject();

    std::signal(SIGINT, handleStopSignal);
    std::signal(SIGTERM, handleStopSignal);

    CaptureCounters counters;
    QElapsedTimer clock;
    clock.start();

    if (!pcapPath.isEmpty()) {
        if (!QFile::exists(pcapPath))
            return emitFailure("PCAP file does not exist: " + pcapPath);

        bool handledByLibpcap = false;
#if defined(SENTINEL_WITH_PCAP) && SENTINEL_WITH_PCAP
        char errbuf[PCAP_ERRBUF_SIZE] = {};
        if (pcap_t *handle = pcap_open_offline(pcapPath.toLocal8Bit().constData(), errbuf)) {
            if (pcap_datalink(handle) == DLT_EN10MB) {
                handledByLibpcap = true;
                emitJson({{"type", "ready"},
                          {"backend", "libpcap-file"},
                          {"ports", 1},
                          {"mode", "monitor"}});
                pcap_pkthdr *hdr = nullptr;
                const u_char *data = nullptr;
                while (!gStopping) {
                    const int rc = pcap_next_ex(handle, &hdr, &data);
                    if (rc == 1 && hdr && data && hdr->caplen <= 262144u) {
                        processFrame(QByteArray(reinterpret_cast<const char *>(data), int(hdr->caplen)),
                                     configuration, inspection, noEvents, counters);
                    } else {
                        break;
                    }
                }
            }
            pcap_close(handle);
        }
#endif
        if (!handledByLibpcap) {
            emitJson({{"type", "ready"},
                      {"backend", "builtin-pcap"},
                      {"ports", 1},
                      {"mode", "monitor"}});
            QString err;
            if (!readBuiltinPcapFile(pcapPath, configuration, inspection, noEvents, counters, &err))
                return emitFailure(err);
        }

        emitStats(counters, clock.elapsed());
        if (once)
            return 0;

        qint64 lastReport = clock.elapsed();
        while (!gStopping && (seconds == 0 || clock.elapsed() < qint64(seconds) * 1000)) {
            QThread::msleep(50);
            if (clock.elapsed() - lastReport >= 1000) {
                emitStats(counters, clock.elapsed());
                lastReport = clock.elapsed();
            }
        }
        return 0;
    }

    // Live passive interface capture (requires explicit --iface; never auto-selects NICs)
    if (ifaceName.compare(QLatin1String("any"), Qt::CaseInsensitive) == 0)
        return emitFailure("Wildcard 'any' capture is disabled; select a specific interface");

#if defined(SENTINEL_WITH_PCAP) && SENTINEL_WITH_PCAP
    {
        char errbuf[PCAP_ERRBUF_SIZE] = {};
        pcap_t *handle = pcap_create(ifaceName.toLocal8Bit().constData(), errbuf);
        if (handle) {
            const bool cfgOk = (pcap_set_snaplen(handle, 65535) == 0) &&
                               (pcap_set_promisc(handle, promisc ? 1 : 0) == 0) &&
                               (pcap_set_timeout(handle, 100) == 0) &&
                               (pcap_set_immediate_mode(handle, 1) == 0);
            const int act = cfgOk ? pcap_activate(handle) : PCAP_ERROR;
            if (act >= 0 && pcap_datalink(handle) == DLT_EN10MB) {
                emitJson({{"type", "ready"},
                          {"backend", "libpcap"},
                          {"interface", ifaceName},
                          {"ports", 1},
                          {"mode", "monitor"}});
                qint64 lastReport = 0;
                while (!gStopping && (seconds == 0 || clock.elapsed() < qint64(seconds) * 1000)) {
                    pcap_pkthdr *hdr = nullptr;
                    const u_char *data = nullptr;
                    const int rc = pcap_next_ex(handle, &hdr, &data);
                    if (rc == 1 && hdr && data && hdr->caplen <= 262144u) {
                        processFrame(QByteArray(reinterpret_cast<const char *>(data), int(hdr->caplen)),
                                     configuration, inspection, noEvents, counters);
                    } else if (rc == PCAP_ERROR || rc == PCAP_ERROR_BREAK) {
                        break;
                    }
                    if (clock.elapsed() - lastReport >= 1000) {
                        emitStats(counters, clock.elapsed());
                        lastReport = clock.elapsed();
                        counters.emittedInWindow = 0;
                    }
                }
                emitStats(counters, clock.elapsed());
                pcap_close(handle);
                return 0;
            }
            const QString pcapErr = QString::fromLocal8Bit(pcap_statustostr(act));
            pcap_close(handle);
#ifndef Q_OS_LINUX
            return emitFailure(QStringLiteral("libpcap (%1): %2").arg(ifaceName, pcapErr));
#else
            Q_UNUSED(pcapErr);
#endif
        }
    }
#endif

#ifdef Q_OS_LINUX
    const int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        const int err = errno;
        if (err == EPERM || err == EACCES)
            return emitFailure(QStringLiteral("Недостаточно прав для захвата %1 (требуется CAP_NET_RAW у siem-capture)")
                                   .arg(ifaceName));
        return emitFailure(QStringLiteral("AF_PACKET socket failed: %1").arg(QString::fromLocal8Bit(std::strerror(err))));
    }

    ifreq ifr{};
    const QByteArray ifBytes = ifaceName.toLocal8Bit();
    if (ifBytes.isEmpty() || size_t(ifBytes.size()) >= IFNAMSIZ) {
        ::close(fd);
        return emitFailure("Invalid interface name: " + ifaceName);
    }
    std::memcpy(ifr.ifr_name, ifBytes.constData(), size_t(ifBytes.size()));
    if (::ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        const QString errStr = QString::fromLocal8Bit(std::strerror(errno));
        ::close(fd);
        return emitFailure(QStringLiteral("Interface '%1' not found: %2").arg(ifaceName, errStr));
    }

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifr.ifr_ifindex;
    if (::bind(fd, reinterpret_cast<sockaddr *>(&sll), sizeof(sll)) < 0) {
        const QString errStr = QString::fromLocal8Bit(std::strerror(errno));
        ::close(fd);
        return emitFailure(QStringLiteral("AF_PACKET bind(%1) failed: %2").arg(ifaceName, errStr));
    }

    if (promisc) {
        packet_mreq mreq{};
        mreq.mr_ifindex = ifr.ifr_ifindex;
        mreq.mr_type = PACKET_MR_PROMISC;
        ::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    }

    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 100000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    emitJson({{"type", "ready"},
              {"backend", "af_packet"},
              {"interface", ifaceName},
              {"ports", 1},
              {"mode", "monitor"}});

    QByteArray rxBuf(65536, Qt::Uninitialized);
    qint64 lastReport = 0;
    while (!gStopping && (seconds == 0 || clock.elapsed() < qint64(seconds) * 1000)) {
        const ssize_t n = ::recv(fd, rxBuf.data(), size_t(rxBuf.size()), 0);
        if (n > 0) {
            processFrame(QByteArray(rxBuf.constData(), int(n)), configuration, inspection, noEvents,
                         counters);
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            break;
        }
        if (clock.elapsed() - lastReport >= 1000) {
            emitStats(counters, clock.elapsed());
            lastReport = clock.elapsed();
            counters.emittedInWindow = 0;
        }
    }
    emitStats(counters, clock.elapsed());
    ::close(fd);
    return 0;
#else
    return emitFailure("No live packet capture backend compiled for this platform");
#endif
}
