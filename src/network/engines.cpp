#include "engines.h"
#include "core/collector.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QStandardPaths>

#if defined(SENTINEL_WITH_PCAP) && SENTINEL_WITH_PCAP
#include <pcap/pcap.h>
#endif

#ifdef Q_OS_LINUX
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#endif

namespace siem {
namespace {
QString normalizeBdf(QString value) {
    value = value.trimmed().toLower();
    const int dot = value.lastIndexOf('.');
    if (dot > 0 && value.size() - dot > 2)
        value = value.left(dot + 2);
    return value;
}

QStringList allowedPciAddresses(const QStringList &args) {
    return Engines::pciAddresses(args.join(' '));
}

QString findHelperBinary(const QString &name) {
#ifdef Q_OS_WIN
    const QString exeName = name + QStringLiteral(".exe");
#else
    const QString &exeName = name;
#endif
    const QString sibling = QDir(QCoreApplication::applicationDirPath()).filePath(exeName);
    if (QFileInfo::exists(sibling))
        return sibling;
    return QStandardPaths::findExecutable(name);
}
} // namespace

Engines::Engines(Store &s, QObject *p) : QObject(p), store_(s) {
#if !defined(SENTINEL_WITH_VPP) || !SENTINEL_WITH_VPP
    vppStatus = QCoreApplication::translate("Engines", "Отключён при сборке (опционально)");
#endif
    connect(&dpdk_, &QProcess::readyReadStandardError, this, [this] {
        diagnostics = (diagnostics + QString::fromLocal8Bit(dpdk_.readAllStandardError())).right(16000);
        emit changed();
    });
    connect(&dpdk_, &QProcess::readyReadStandardOutput, this, [this] {
        buffer_ += dpdk_.readAllStandardOutput();
        while (buffer_.contains('\n')) {
            auto line = buffer_.left(buffer_.indexOf('\n'));
            buffer_.remove(0, line.size() + 1);
            auto j = QJsonDocument::fromJson(line).object();
            auto type = j["type"].toString();
            if (type == "ready") {
                dpdkRunning = true;
                const auto mode = j["mode"].toString();
                const auto backend = j["backend"].toString();
                const auto iface = j["interface"].toString();
                QString suffix;
                if (dpdkSource == "PCAP")
                    suffix = " · PCAP";
                else if (dpdkSource == "PCAP-probe")
                    suffix = " · PCAP · демо (без записи)";
                else if (!iface.isEmpty())
                    suffix = QString(" · %1 (%2)").arg(iface, backend.isEmpty() ? QStringLiteral("AF_PACKET") : backend);
                else if (!backend.isEmpty())
                    suffix = " · " + backend;
                dpdkStatus = QString("Работает · %1%2").arg(mode.isEmpty() ? dpdkSource : mode, suffix);
            } else if (type == "stats")
                stats = j;
            else if (type == "event") {
                try {
                    const QString srcName =
                        (activeBackend == QLatin1String("capture")) ? QStringLiteral("NDR Capture")
                                                                    : QStringLiteral("DPDK");
                    store_.ingest(Collector::parse(line, "sensor", srcName));
                } catch (const std::exception &e) {
                    diagnostics += QString::fromUtf8(e.what());
                }
            } else if (type == "error") {
                dpdkStatus = "Ошибка";
                diagnostics += j["message"].toString() + '\n';
            }
            emit changed();
        }
        if (buffer_.size() > 1024 * 1024)
            buffer_.clear();
    });
    connect(&dpdk_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
        dpdkRunning = false;
        dpdkStatus = "Ошибка запуска";
        diagnostics += dpdk_.errorString() + '\n';
        emit changed();
    });
    connect(&dpdk_, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this](int code, QProcess::ExitStatus) {
                dpdkRunning = false;
                dpdkStatus = code == 0 ? "Остановлен" : "Завершён с ошибкой";
                store_.audit(activeBackend == QLatin1String("capture") ? "capture.stop" : "dpdk.stop",
                             QString::number(code));
                emit changed();
            });
    vppTimeout_.setSingleShot(true);
    connect(&vppTimeout_, &QTimer::timeout, this, [this] {
        vpp_.kill();
        vppStatus = "Тайм-аут подключения";
        vppConnected = false;
        emit changed();
    });
    connect(&vpp_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
        vppTimeout_.stop();
        vppConnected = false;
        vppStatus = "VPP недоступен";
        vppOutput = vpp_.errorString();
        emit changed();
    });
    connect(&vpp_, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this](int code, QProcess::ExitStatus status) {
                vppTimeout_.stop();
                vppOutput = QString::fromLocal8Bit(vpp_.readAllStandardOutput()) +
                            QString::fromLocal8Bit(vpp_.readAllStandardError());
                vppConnected = code == 0 && status == QProcess::NormalExit &&
                               !vppOutput.contains("unknown input", Qt::CaseInsensitive) &&
                               !vppOutput.contains("failed", Qt::CaseInsensitive);
                if (vppConnected) {
                    const auto summary = parseVppInterfaces(vppOutput);
                    vppPorts_ = vppPciAddresses(vppOutput);
                    const int total = summary["total"].toInt();
                    const int up = summary["up"].toInt();
                    vppStatus = QString("Подключён · %1 интерфейс(ов), %2 link up").arg(total).arg(up);
                } else {
                    vppPorts_.clear();
                    vppStatus = vppOutput.isEmpty() ? "Ошибка подключения"
                                                    : "VPP: " + vppOutput.trimmed().left(160).replace('\n', ' ');
                }
                emit changed();
            });
    connect(&vppRefresh_, &QTimer::timeout, this, [this] {
        if (vpp_.state() == QProcess::NotRunning)
            pollVpp(vppSocket_);
    });
}

Engines::~Engines() {
    vppRefresh_.stop();
    dpdk_.terminate();
    if (!dpdk_.waitForFinished(1500)) {
        dpdk_.kill();
        dpdk_.waitForFinished(1000);
    }
    vpp_.kill();
    vpp_.waitForFinished(1000);
}

bool Engines::dpdkCompiledIn() {
#if defined(SENTINEL_WITH_DPDK) && SENTINEL_WITH_DPDK
    return true;
#else
    return false;
#endif
}

bool Engines::vppCompiledIn() {
#if defined(SENTINEL_WITH_VPP) && SENTINEL_WITH_VPP
    return true;
#else
    return false;
#endif
}

bool Engines::pcapCompiledIn() {
#if defined(SENTINEL_WITH_PCAP) && SENTINEL_WITH_PCAP
    return true;
#else
    return false;
#endif
}

QString Engines::findDpdkBinary() {
    return findHelperBinary(QStringLiteral("siem-dpdk"));
}

QString Engines::findCaptureBinary() {
    return findHelperBinary(QStringLiteral("siem-capture"));
}

int Engines::hugepagesTotal(const QString &meminfoPath) {
    QFile f(meminfoPath);
    if (!f.open(QIODevice::ReadOnly))
        return 0;
    const auto lines = QString::fromUtf8(f.read(65536)).split('\n');
    for (const auto &line : lines) {
        if (line.startsWith(QLatin1String("HugePages_Total:"))) {
            const auto parts = line.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
            if (parts.size() >= 2)
                return parts[1].toInt();
        }
    }
    return 0;
}

bool Engines::canCaptureLiveInterface(const QString &ifname) {
    const QString trimmed = ifname.trimmed();
    if (trimmed.isEmpty() || trimmed.compare(QLatin1String("any"), Qt::CaseInsensitive) == 0)
        return false;
#if defined(SENTINEL_WITH_PCAP) && SENTINEL_WITH_PCAP
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    if (pcap_t *h = pcap_create(trimmed.toLocal8Bit().constData(), errbuf)) {
        const bool cfgOk = (pcap_set_snaplen(h, 256) == 0) && (pcap_set_promisc(h, 0) == 0) &&
                           (pcap_set_timeout(h, 10) == 0);
        const int rc = cfgOk ? pcap_activate(h) : -1;
        pcap_close(h);
        if (rc >= 0)
            return true;
    }
#endif
#ifdef Q_OS_LINUX
    const int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd >= 0) {
        ifreq ifr{};
        const QByteArray b = trimmed.toLocal8Bit();
        bool ok = false;
        if (size_t(b.size()) < IFNAMSIZ) {
            std::memcpy(ifr.ifr_name, b.constData(), size_t(b.size()));
            ok = (::ioctl(fd, SIOCGIFINDEX, &ifr) == 0);
        }
        ::close(fd);
        return ok;
    }
#endif
    return false;
}

Engines::BackendSelection Engines::selectBackend(const BackendProbeOptions &opts) {
    BackendSelection out;
    const int huge = hugepagesTotal(opts.meminfoPath);
    const auto ports = discoverPorts(opts.sysfsRoot);

    QString freeVfioBdf;
    for (const auto &port : ports) {
        if (port.driver == QLatin1String("vfio-pci") && port.iommu && !opts.busyPciBdfs.contains(port.bdf)) {
            freeVfioBdf = port.bdf;
            break;
        }
    }

    QString dpdkBlockReason;
    if (!opts.dpdkBinaryAvailable) {
        dpdkBlockReason = QStringLiteral("сенсор siem-dpdk не собран/не установлен");
    } else if (huge <= 0) {
        dpdkBlockReason = QStringLiteral("не выделены hugepages (HugePages_Total=0)");
    } else if (!opts.explicitEalArgs.trimmed().isEmpty()) {
        const auto requestedBdfs = pciAddresses(opts.explicitEalArgs);
        bool conflict = false;
        for (const auto &bdf : requestedBdfs) {
            if (opts.busyPciBdfs.contains(bdf)) {
                dpdkBlockReason = QStringLiteral("PCI-порт %1 занят VPP").arg(bdf);
                conflict = true;
                break;
            }
        }
        if (!conflict) {
            out.backend = QStringLiteral("dpdk");
            out.ealArgs = opts.explicitEalArgs.trimmed();
            out.reason = QStringLiteral("DPDK активен (явные EAL-параметры, hugepages=%1)").arg(huge);
            return out;
        }
    } else if (!freeVfioBdf.isEmpty()) {
        out.backend = QStringLiteral("dpdk");
        out.ealArgs = QStringLiteral("-l 1 --no-telemetry -a %1").arg(freeVfioBdf);
        out.reason = QStringLiteral("DPDK активен (%1 на vfio-pci + IOMMU, hugepages=%2)")
                         .arg(freeVfioBdf)
                         .arg(huge);
        return out;
    } else {
        dpdkBlockReason = QStringLiteral("нет свободного NIC на vfio-pci с IOMMU");
    }

    const QString iface = opts.captureInterface.trimmed();
    if (!iface.isEmpty() && opts.captureBinaryAvailable && opts.canOpenRawSocket) {
        out.backend = QStringLiteral("capture");
        out.interfaceName = iface;
        out.reason = QStringLiteral("Авто-fallback на стандартный захват (%1): %2")
                         .arg(iface, dpdkBlockReason);
        return out;
    }

    out.backend = QStringLiteral("pcap-fallback");
    if (iface.isEmpty()) {
        out.reason = QStringLiteral("%1; интерфейс живого захвата не выбран → безопасный режим PCAP")
                         .arg(dpdkBlockReason);
    } else if (!opts.captureBinaryAvailable) {
        out.reason = QStringLiteral("%1; siem-capture не найден → безопасный режим PCAP").arg(dpdkBlockReason);
    } else {
        out.reason = QStringLiteral("%1; нет прав CAP_NET_RAW для %2 → безопасный режим PCAP")
                         .arg(dpdkBlockReason, iface);
    }
    return out;
}

Engines::BackendSelection Engines::probeCurrentBackend(const QString &captureInterface,
                                                       const QString &explicitEalArgs) const {
    BackendProbeOptions opts;
    opts.captureInterface = captureInterface.trimmed();
    opts.explicitEalArgs = explicitEalArgs.trimmed();
    opts.busyPciBdfs = vppPciAddresses(vppOutput);
    opts.dpdkBinaryAvailable = !findDpdkBinary().isEmpty();
    opts.captureBinaryAvailable = !findCaptureBinary().isEmpty();
    opts.canOpenRawSocket = !opts.captureInterface.isEmpty() && canCaptureLiveInterface(opts.captureInterface);
    return selectBackend(opts);
}

QList<Engines::PciPort> Engines::discoverPorts(const QString &sysfs) {
    QList<PciPort> ports;
    QDir dir(sysfs);
    const auto entries = dir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const auto &entry : entries) {
        QFile classFile(dir.filePath(entry + "/class"));
        if (!classFile.open(QIODevice::ReadOnly))
            continue;
        const auto deviceClass = classFile.readAll().trimmed();
        if (!deviceClass.startsWith("0x0200"))
            continue;
        PciPort port;
        port.bdf = entry.toLower();
        const QFileInfo driver(dir.filePath(entry + "/driver"));
        if (driver.isSymLink())
            port.driver = QFileInfo(driver.symLinkTarget()).fileName();
        port.iommu = QFileInfo::exists(dir.filePath(entry + "/iommu_group"));
        ports << port;
    }
    return ports;
}

QJsonObject Engines::parseVppInterfaces(const QString &output) {
    int total = 0, up = 0;
    QStringList names;
    const auto lines = output.split('\n');
    for (const auto &raw : lines) {
        const auto line = raw.trimmed();
        const auto fields = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        if (fields.size() < 3)
            continue;
        bool indexOk = false;
        fields[1].toInt(&indexOk);
        if (!indexOk)
            continue;
        const auto state = fields[2].toLower();
        if (state != "up" && state != "down" && state != "disabled" && state != "deleted")
            continue;
        ++total;
        if (state == "up")
            ++up;
        names << fields[0];
    }
    return {{"total", total}, {"up", up}, {"names", QJsonArray::fromStringList(names)}};
}

QStringList Engines::pciAddresses(const QString &text) {
    static const QRegularExpression option(
        R"((?:^|\s)(?:-a|--allow|-w|--pci-whitelist)[=\s]*([0-9a-fA-F:.]{7,}))");
    QStringList out;
    auto match = option.globalMatch(text);
    while (match.hasNext()) {
        auto value = normalizeBdf(match.next().captured(1));
        if (!value.isEmpty() && !out.contains(value))
            out << value;
    }
    return out;
}

QStringList Engines::vppPciAddresses(const QString &output) {
    static const QRegularExpression address(
        R"(\baddress\s+([0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]{1,2})\b)");
    QStringList out;
    auto match = address.globalMatch(output);
    while (match.hasNext()) {
        auto bdf = normalizeBdf(match.next().captured(1));
        if (!bdf.isEmpty() && !out.contains(bdf))
            out << bdf;
    }
    return out;
}

QString Engines::suggestedEalArgs() const {
    if (hugepagesTotal() <= 0 || findDpdkBinary().isEmpty())
        return {};
    const auto busy = vppPciAddresses(vppOutput);
    const auto ports = discoverPorts();
    for (const auto &port : ports) {
        if (port.driver != "vfio-pci" || !port.iommu || busy.contains(port.bdf))
            continue;
        return QStringLiteral("-l 1 --no-telemetry -a %1").arg(port.bdf);
    }
    return {};
}

bool Engines::portUsedByVpp(const QStringList &args, QString *bdf) const {
    const auto busy = vppPciAddresses(vppOutput);
    for (const auto &used : allowedPciAddresses(args)) {
        if (busy.contains(used)) {
            if (bdf)
                *bdf = used;
            return true;
        }
    }
    return false;
}

void Engines::startVppMonitoring(const QString &socket, int intervalMs) {
#if !defined(SENTINEL_WITH_VPP) || !SENTINEL_WITH_VPP
    Q_UNUSED(socket);
    Q_UNUSED(intervalMs);
    vppConnected = false;
    vppStatus = QStringLiteral("Отключён при сборке (SENTINEL_ENABLE_VPP=OFF)");
    emit changed();
    return;
#else
    vppSocket_ = socket.trimmed().isEmpty() ? QStringLiteral("/run/vpp/cli.sock") : socket.trimmed();
    vppRefresh_.setInterval(qBound(5000, intervalMs, 300000));
    if (!vppRefresh_.isActive())
        vppRefresh_.start();
    pollVpp(vppSocket_);
#endif
}

void Engines::setStatus(const QString &text) {
    dpdkStatus = text;
    emit changed();
}

void Engines::stopVppMonitoring() {
    vppRefresh_.stop();
    vppTimeout_.stop();
    if (vpp_.state() != QProcess::NotRunning) {
        vpp_.kill();
        vpp_.waitForFinished(1000);
    }
}

bool Engines::launchPacketProcess(const QString &bin, const QString &backendTag, const QStringList &args) {
    if (dpdk_.state() != QProcess::NotRunning)
        return false;
    activeBackend = backendTag;
    if (args.contains("--iface"))
        dpdkSource = "capture";
    else if (args.contains("--pcap"))
        dpdkSource = args.contains("--no-events") ? "PCAP-probe" : "PCAP";
    else if (args.contains("--inline"))
        dpdkSource = "inline";
    else
        dpdkSource = args.contains("--no-events") ? "probe" : "live";

    stats = {};
    buffer_.clear();
    diagnostics.clear();
    dpdkStatus = "Запуск…";
    dpdk_.start(bin, args);
    store_.audit(backendTag == QLatin1String("capture") ? "capture.start" : "dpdk.start", args.join(' '));
    emit changed();
    return true;
}

bool Engines::startCapture(const QStringList &args) {
    if (dpdk_.state() != QProcess::NotRunning)
        return false;
    const QString bin = findCaptureBinary();
    if (bin.isEmpty()) {
        dpdkStatus = "Сенсор siem-capture не установлен";
        emit changed();
        return false;
    }
    return launchPacketProcess(bin, QStringLiteral("capture"), args);
}

bool Engines::startDpdk(const QStringList &args) {
    if (dpdk_.state() != QProcess::NotRunning)
        return false;
    const QString bin = findDpdkBinary();
    if (!bin.isEmpty())
        return launchPacketProcess(bin, QStringLiteral("dpdk"), args);

    // Seamless fallback to siem-capture when DPDK is disabled/unavailable and PCAP or --iface is requested
    if (args.contains("--pcap") || args.contains("--iface")) {
        QStringList cleanArgs;
        for (int i = 0; i < args.size(); ++i) {
            if (args[i] == "--")
                break;
            if (args[i] == "--inline")
                continue;
            cleanArgs << args[i];
        }
        return startCapture(cleanArgs);
    }

    dpdkStatus = "DPDK-сенсор не собран (используйте стандартный интерфейс захвата или PCAP)";
    emit changed();
    return false;
}

void Engines::stopDpdk() {
    if (dpdk_.state() == QProcess::NotRunning)
        return;
    dpdk_.terminate();
    QTimer::singleShot(3000, &dpdk_, [this] {
        if (dpdk_.state() != QProcess::NotRunning)
            dpdk_.kill();
    });
}

void Engines::pollVpp(const QString &socket) {
    if (vpp_.state() != QProcess::NotRunning)
        return;
    vppSocket_ = socket.trimmed().isEmpty() ? QStringLiteral("/run/vpp/cli.sock") : socket.trimmed();
    auto bin = QStandardPaths::findExecutable("vppctl");
    if (bin.isEmpty()) {
        vppConnected = false;
        vppStatus = "vppctl не установлен";
        emit changed();
        return;
    }
    if (!vppConnected)
        vppStatus = "Подключение…";
    vpp_.start(bin, {"-s", vppSocket_, "show", "hardware-interfaces"});
    vppTimeout_.start(5000);
    emit changed();
}
} // namespace siem
