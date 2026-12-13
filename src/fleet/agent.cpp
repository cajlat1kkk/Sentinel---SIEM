#include "agent.h"
#include "core/collector.h"
#include "update.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostInfo>
#include <QJsonDocument>
#include <QNetworkDatagram>
#include <QNetworkInterface>
#include <QSslCertificate>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QSysInfo>
#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <winevt.h>
#else
#include <sys/stat.h>
#endif

namespace siem::fleet {
Agent::Agent(const QJsonObject &c, const QString &path, QObject *parent)
    : QObject(parent), config_(c), capabilities_(parseAgentCapabilities(c)),
      queue_(QDir(c["state_dir"].toString()).filePath("spool.sqlite"), c["queue_max_events"].toInt(100000),
             qint64(c["queue_max_mib"].toInt(256)) * 1024 * 1024),
      client_(c["server"].toObject(), this), policy_(c, path, this), scanner_(this) {
    const auto registration = queue_.state("registration");
    enrolled_ = registration["enrolled"].toBool() && registration["identity"].toString() ==
        certificateId(c["server"].toObject()["certificate"].toString());
    refreshCertExpiry();
    const QString resultPath = QDir(c["state_dir"].toString()).filePath("update/result.json");
    if (QFileInfo::exists(resultPath)) {
        try {
            const auto res = readObject(resultPath);
            auto st = queue_.state("update_state");
            if (res["ok"].toBool() && res["sequence"].toInteger(0) > st["installed_sequence"].toInteger(0)) {
                st["installed_sequence"] = res["sequence"];
                st["status"] = "idle";
                st["last_error"] = "";
                queue_.setState("update_state", st);
            } else if (!res["ok"].toBool()) {
                updateStatus_ = "failed";
                updateError_ = res["error"].toString();
            }
            QFile::remove(resultPath);
        } catch (const std::exception &) {
        }
    }
    poll_.setSingleShot(true);
    connect(&poll_, &QTimer::timeout, this, &Agent::synchronize);
    connect(&sources_, &QTimer::timeout, this, &Agent::sourceTick);
    connect(&schedule_, &QTimer::timeout, this, [this] {
        if (!capabilities_.antivirus)
            return;
        const auto av = policy_.activePolicy()["antivirus"].toObject();
        const auto last =
            QDateTime::fromString(queue_.state("last_scan")["time"].toString(), Qt::ISODateWithMs);
        if (av["enabled"].toBool() && (!last.isValid() || last.addSecs(av["interval_minutes"].toInt(1440) *
                                                                       60) < QDateTime::currentDateTimeUtc()))
            scan();
    });
    connect(&syslog_, &QUdpSocket::readyRead, this, [this] {
        for (int n = 0; n < 100 && syslog_.hasPendingDatagrams(); ++n) {
            auto packet = syslog_.receiveDatagram(8192);
            enqueue(Collector::parse(packet.data(), QHostInfo::localHostName(), "Syslog"));
        }
        if (syslog_.hasPendingDatagrams())
            QMetaObject::invokeMethod(&syslog_, "readyRead", Qt::QueuedConnection);
    });
    connect(&journal_, &QProcess::readyReadStandardOutput, this, [this] {
        journalBuffer_ += journal_.readAllStandardOutput();
        if (journalBuffer_.size() > 2 * MaxFrame) {
            sourceError_ = "journald output exceeded limit";
            journal_.kill();
            journalBuffer_.clear();
            return;
        }
        while (journalBuffer_.contains('\n')) {
            const auto end = journalBuffer_.indexOf('\n');
            const auto line = journalBuffer_.left(end);
            journalBuffer_.remove(0, end + 1);
            auto j = QJsonDocument::fromJson(line).object();
            if (j.isEmpty())
                continue;
            Event event;
            event.source = "journald";
            event.host = QHostInfo::localHostName();
            event.category = "system";
            event.message = j["MESSAGE"].toString().left(8192);
            const auto priority = j["PRIORITY"].toString().toInt();
            event.severity = priority <= 2   ? "critical"
                             : priority == 3 ? "high"
                             : priority == 4 ? "medium"
                                             : "info";
            event.raw = {{"unit", j["_SYSTEMD_UNIT"]},
                         {"cursor", j["__CURSOR"]},
                         {"ident", j["SYSLOG_IDENTIFIER"]},
                         {"comm", j["_COMM"]},
                         {"pid", j["_PID"]},
                         {"exe", j["_EXE"]}};
            auto stamp = j["__REALTIME_TIMESTAMP"].toString().toLongLong();
            if (stamp > 0)
                event.time = QDateTime::fromMSecsSinceEpoch(stamp / 1000).toUTC();
            if (!enqueue(event)) {
                journal_.kill();
                journalBuffer_.clear();
                return;
            }
            queue_.setState("journal_cursor", {{"cursor", j["__CURSOR"]}});
        }
    });
    connect(&journal_, &QProcess::readyReadStandardError, this, [this] {
        auto error = QString::fromUtf8(journal_.readAllStandardError()).trimmed();
        if (!error.isEmpty())
            sourceError_ = error.left(1024);
    });
    connect(&scanner_, &Scanner::finished, this, [this](const ScanResult &result) {
        scanSummary_["scanned"] = scanSummary_["scanned"].toInt() + result.scanned;
        scanSummary_["findings"] = scanSummary_["findings"].toInt() + int(result.findings.size());
        scanSummary_["errors"] = scanSummary_["errors"].toInt() + int(result.errors.size());
        scanSummary_["clam_used"] = scanSummary_["clam_used"].toBool() || result.clamUsed;
        scanSummary_["engine"] = result.engineUsed;
        for (const auto &finding : result.findings) {
            Event event;
            event.source = "Antivirus";
            event.category = "malware";
            event.severity = "critical";
            event.message = "malware: " + finding.signature + " — " + finding.path;
            event.raw = {
                {"path", finding.path}, {"sha256", finding.sha256}, {"signature", finding.signature}};
            enqueue(event);
        }
        if (!result.errors.isEmpty()) {
            Event event;
            event.source = "Antivirus";
            event.category = "health";
            event.severity = "medium";
            event.message = result.errors.join("; ").left(8192);
            enqueue(event);
        }
        scanNext();
    });
}
Agent::~Agent() {
    scanner_.cancel();
    journal_.kill();
    journal_.waitForFinished(2000);
}
bool Agent::enqueue(Event event) {
    try {
        event.message = event.message.left(8192);
        if (event.host.isEmpty())
            event.host = QHostInfo::localHostName();
        queue_.enqueue(event);
        return true;
    } catch (const std::exception &e) {
        ++rejected_;
        sourceError_ = QString::fromUtf8(e.what());
        qWarning("Event not queued: %s", e.what());
        return false;
    }
}
void Agent::start() {
    policy_.recover();
    const int port = config_["syslog_port"].toInt(5514);
    require(port >= 0 && port <= 65535, "Invalid syslog port");
    if (port && !syslog_.bind(QHostAddress::LocalHost, quint16(port), QUdpSocket::DontShareAddress))
        sourceError_ = syslog_.errorString();
    Event event;
    event.source = "Sentinel Agent";
    event.message = "Background agent started";
    enqueue(event);
    poll_.start(0);
    sources_.start(5000);
    schedule_.start(60000);
    sourceTick();
}
QJsonObject Agent::health() const {
    auto h = policy_.health();
    h["version"] = QCoreApplication::applicationVersion();
    QJsonArray addresses;
    for (const auto &address : QNetworkInterface::allAddresses()) {
        if (addresses.size() >= 32) break;
        if (!address.isLoopback() && !address.isNull() && !address.isMulticast() && !address.isLinkLocal())
            addresses.append(address.toString());
    }
    h["addresses"] = addresses;
    h["os"] = QSysInfo::prettyProductName();
    h["queue_events"] = queue_.count();
    h["queue_bytes"] = double(queue_.bytes());
    h["rejected_events"] = double(rejected_);
    h["source_error"] = sourceError_;
    h["scan_running"] = scanner_.busy();
    h["last_scan"] = queue_.state("last_scan");
    h["clamav_installed"] = !QStandardPaths::findExecutable("clamdscan").isEmpty() ||
                            !QStandardPaths::findExecutable("clamscan").isEmpty();
    h["clamd_installed"] = !QStandardPaths::findExecutable("clamdscan").isEmpty();
    h["capabilities"] = capabilities_.toJson();
    h["active_modules"] = capabilities_.activeModules();
    h["disk_free_bytes"] = double(QStorageInfo(config_["state_dir"].toString()).bytesAvailable());
    if (hasTimeOffset_)
        h["time_offset_ms"] = double(timeOffsetMs_);
    if (certNotAfter_.isValid())
        h["cert_not_after"] = certNotAfter_.toString(Qt::ISODateWithMs);
    h["installed_sequence"] = queue_.state("update_state")["installed_sequence"].toInteger(0);
    h["update_status"] = updateStatus_;
    if (!updateError_.isEmpty())
        h["update_error"] = updateError_;
    const auto isoState = queue_.state("isolation");
    if (isoState["isolated"].toBool(false))
        h["isolated"] = true;
    QJsonArray neighbors;
#ifdef Q_OS_WIN
    PMIB_IPNET_TABLE2 table = nullptr;
    if (GetIpNetTable2(AF_UNSPEC, &table) == NO_ERROR && table) {
        for (ULONG i = 0; i < table->NumEntries && neighbors.size() < 256; ++i) {
            const auto &row = table->Table[i];
            if (row.State == NlnsUnreachable || row.PhysicalAddressLength != 6)
                continue;
            const QHostAddress addr(reinterpret_cast<const sockaddr *>(&row.Address));
            if (addr.isNull() || addr.isLoopback() || addr.isMulticast() || addr.isLinkLocal())
                continue;
            QStringList bytes;
            for (ULONG j = 0; j < row.PhysicalAddressLength; ++j)
                bytes << QString("%1").arg(row.PhysicalAddress[j], 2, 16, QChar('0'));
            const QString mac = bytes.join(':');
            if (mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff")
                neighbors.append(QJsonObject{{"ip", addr.toString()}, {"mac", mac}});
        }
        FreeMibTable(table);
    }
#else
    QFile arp("/proc/net/arp");
    if (arp.open(QIODevice::ReadOnly)) {
        const auto lines = QString::fromUtf8(arp.read(131072)).split('\n', Qt::SkipEmptyParts);
        for (int i = 1; i < lines.size() && neighbors.size() < 256; ++i) {
            const auto cols = lines[i].split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
            if (cols.size() < 4)
                continue;
            bool ok = false;
            const int flags = cols[2].toInt(&ok, 16);
            if (!ok || (flags & 0x2) == 0)
                continue;
            const QHostAddress addr(cols[0]);
            const QString mac = cols[3].toLower();
            if (addr.isNull() || addr.isLoopback() || addr.isMulticast() || addr.isLinkLocal())
                continue;
            if (mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff")
                continue;
            neighbors.append(QJsonObject{{"ip", addr.toString()}, {"mac", mac}});
        }
    }
#endif
    if (!neighbors.isEmpty())
        h["neighbors"] = neighbors;
    return h;
}
void Agent::startUpdateDownload(const QJsonObject &target) {
    if (downloadingUpdate_)
        return;
    downloadingUpdate_ = true;
    targetUpdate_ = target;
    downloadOffset_ = 0;
    updateStatus_ = "downloading";
    updateError_.clear();
    const QString partPath = QDir(config_["state_dir"].toString()).filePath("update/" + target["file"].toString() + ".part");
    QDir().mkpath(QFileInfo(partPath).absolutePath());
    QFile::remove(partPath);
    QTimer::singleShot(0, this, &Agent::downloadNextChunk);
}
void Agent::downloadNextChunk() {
    if (client_.busy()) {
        QTimer::singleShot(500, this, &Agent::downloadNextChunk);
        return;
    }
    const QString file = targetUpdate_["file"].toString();
    const qint64 seq = targetUpdate_["sequence"].toInteger(0);
    client_.call("agent.update_chunk", {{"file", file}, {"offset", downloadOffset_}},
                 [this, file, seq](const QJsonObject &r, const QString &err) {
                     auto fail = [&](const QString &msg) {
                         downloadingUpdate_ = false;
                         failedSeq_ = seq;
                         updateStatus_ = "failed";
                         updateError_ = msg;
                         qWarning("Agent update failed: %s", qPrintable(msg));
                     };
                     if (!err.isEmpty()) {
                         fail(err);
                         return;
                     }
                     try {
                         const QByteArray chunk = QByteArray::fromBase64(r["data_b64"].toString().toLatin1());
                         const QString updDir = QDir(config_["state_dir"].toString()).filePath("update");
                         QDir().mkpath(updDir);
                         const QString partPath = QDir(updDir).filePath(file + ".part");
                         QFile f(partPath);
                         require(f.open(QIODevice::Append), "Cannot open staging update file");
                         require(f.write(chunk) == chunk.size(), "Cannot write update chunk");
                         f.close();
                         downloadOffset_ += chunk.size();
                         if (!r["eof"].toBool()) {
                             QTimer::singleShot(0, this, &Agent::downloadNextChunk);
                             return;
                         }
                         const QString pkgPath = QDir(updDir).filePath(file);
                         QFile::remove(pkgPath);
                         require(QFile::rename(partPath, pkgPath), "Cannot finalize staged update");
                         const QString mp = pkgPath + ".manifest.json";
                         const QString sp = pkgPath + ".manifest.json.sig";
                         writePrivate(mp, QByteArray::fromBase64(targetUpdate_["manifest_b64"].toString().toLatin1()));
                         writePrivate(sp, QByteArray::fromBase64(targetUpdate_["signature_b64"].toString().toLatin1()));
                         const qint64 installedSeq = queue_.state("update_state")["installed_sequence"].toInteger(0);
                         verifyRelease(mp, sp, config_["update_public_key"].toString(), pkgPath, installedSeq);
                         downloadingUpdate_ = false;
#ifdef Q_OS_WIN
                         if (file.endsWith(".msi", Qt::CaseInsensitive)) {
                             auto st = queue_.state("update_state");
                             st["installed_sequence"] = seq;
                             queue_.setState("update_state", st);
                             stagedSeq_ = seq;
                             updateStatus_ = "staged";
                             QProcess::startDetached("msiexec.exe", {"/i", pkgPath, "/qn", "/norestart"});
                         } else {
                             fail("Unsupported Windows update package extension");
                         }
#else
                         const QJsonObject readyObj{
                             {"package", pkgPath},
                             {"manifest", mp},
                             {"signature", sp},
                             {"sequence", seq},
                             {"version", targetUpdate_["version"]},
                         };
                         writePrivate(QDir(updDir).filePath("ready.json"),
                                      QJsonDocument(readyObj).toJson(QJsonDocument::Indented));
                         stagedSeq_ = seq;
                         updateStatus_ = "staged";
#endif
                     } catch (const std::exception &e) {
                         fail(QString::fromUtf8(e.what()));
                     }
                 });
}
void Agent::refreshCertExpiry() {
    const auto certs = QSslCertificate::fromData(readFile(config_["server"].toObject()["certificate"].toString()));
    if (!certs.isEmpty())
        certNotAfter_ = certs.first().expiryDate().toUTC();
}
void Agent::renewCertificate() {
    if (client_.busy()) {
        QTimer::singleShot(500, this, &Agent::renewCertificate);
        return;
    }
    client_.call("agent.renew", {}, [this](const QJsonObject &r, const QString &error) {
        if (!error.isEmpty()) {
            qWarning("Certificate renewal failed: %s", qPrintable(error));
            renewing_ = false;
            return;
        }
        try {
            auto serverCfg = config_["server"].toObject();
            const QString keyPath = serverCfg["private_key"].toString();
            const QString certPath = serverCfg["certificate"].toString();
            writePrivate(keyPath + ".bak", readFile(keyPath));
            writePrivate(certPath + ".bak", readFile(certPath));
            writePrivate(keyPath, r["private_key"].toString().toUtf8());
            writePrivate(certPath, r["certificate"].toString().toUtf8());
            client_.setTlsConfiguration(tlsConfiguration(serverCfg));
            queue_.setState("registration", {{"enrolled", true}, {"identity", r["fingerprint"]}});
            refreshCertExpiry();
            renewing_ = false;
            poll_.start(0);
        } catch (const std::exception &e) {
            qWarning("Failed to save renewed identity: %s", e.what());
            renewing_ = false;
        }
    });
}
void Agent::synchronize() {
    if (client_.busy()) {
        poll_.start(1000);
        return;
    }
    try {
        if (!enrolled_) {
            const auto token =
                QString::fromUtf8(readFile(config_["enrollment_token_file"].toString(), 4096)).trimmed();
            client_.call(
                "agent.enroll",
                {{"token", token},
                 {"hostname", QHostInfo::localHostName()},
                 {"platform", nativeBackend()},
                 {"capabilities", capabilities_.activeModules()}},
                [this](const QJsonObject &r, const QString &error) {
                    if (error.isEmpty() && r["enrolled"].toBool()) {
                        enrolled_ = true;
                        queue_.setState("registration", {{"enrolled", true}, {"identity", r["identity"]}});
                        failures_ = 0;
                    } else {
                        connectionError_ = error;
                        ++failures_;
                        qWarning("Enrollment: %s", qPrintable(error));
                    }
                    poll_.start(enrolled_ ? 0 : qMin(60000, 2000 * (1 << qMin(failures_, 5))));
                });
            return;
        }
        const auto batch = queue_.batch();
        const auto results = queue_.state("command_results")["outbox"].toArray();
        client_.call("agent.poll", {{"events", batch}, {"health", health()}, {"results", results}},
                     [this, batch, results](const QJsonObject &r, const QString &error) {
                         try {
                             if (!error.isEmpty()) {
                                 connectionError_ = error;
                                 ++failures_;
                                 qWarning("Server: %s", qPrintable(error));
                             } else {
                                 failures_ = 0;
                                 connectionError_.clear();
                                 const auto serverDt =
                                     QDateTime::fromString(r["server_time"].toString(), Qt::ISODateWithMs);
                                 if (serverDt.isValid()) {
                                     timeOffsetMs_ = QDateTime::currentDateTimeUtc().toMSecsSinceEpoch() -
                                                     serverDt.toMSecsSinceEpoch();
                                     hasTimeOffset_ = true;
                                 }
                                 QSet<QString> sent;
                                 for (auto v : batch)
                                     sent.insert(v.toObject()["id"].toString());
                                 for (auto v : r["ack"].toArray())
                                     require(sent.contains(v.toString()),
                                             "Server acknowledged an unsent event");
                                 queue_.acknowledge(r["ack"].toArray());
                                 auto state = queue_.state("command_results");
                                 auto outbox = state["outbox"].toArray();
                                 QJsonArray remaining;
                                 QSet<QString> delivered;
                                 for (auto v : results)
                                     delivered.insert(v.toObject()["id"].toString());
                                 for (auto v : outbox)
                                     if (!delivered.contains(v.toObject()["id"].toString()))
                                         remaining.append(v);
                                 state["outbox"] = remaining;
                                 queue_.setState("command_results", state);
                                 policy_.accept(r["policy"].toObject(), r["confirm"].toString());
                                 const QString updDir =
                                     QDir(config_["state_dir"].toString()).filePath("update");
                                 if (QDir(updDir).exists()) {
                                     QFile hf(QDir(updDir).filePath("healthy"));
                                     if (hf.open(QIODevice::WriteOnly | QIODevice::Truncate))
                                         hf.write("ok\n");
                                 }
                                 const auto targetUpd = r["update"].toObject();
                                 const qint64 installedSeq =
                                     queue_.state("update_state")["installed_sequence"].toInteger(0);
                                 const qint64 targetSeq = targetUpd["sequence"].toInteger(0);
                                 if (!targetUpd.isEmpty() && !config_["update_public_key"].toString().isEmpty() &&
                                     targetSeq > installedSeq && targetSeq != stagedSeq_ &&
                                     targetSeq != failedSeq_ && !downloadingUpdate_) {
                                     startUpdateDownload(targetUpd);
                                 }
                                 if (r["renew"].toBool() && !renewing_) {
                                     renewing_ = true;
                                     QTimer::singleShot(0, this, &Agent::renewCertificate);
                                 }
                                 for (auto v : r["commands"].toArray()) {
                                     auto command = v.toObject();
                                     auto id = command["id"].toString();
                                     const QString kind = command["kind"].toString();
                                     const auto payload =
                                         QJsonDocument::fromJson(command["payload"].toString().toUtf8()).object();
                                     auto done = queue_.state("command_results")["completed"].toObject();
                                     if (done.contains(id)) {
                                         commandResult(id, done[id].toObject());
                                     } else if (kind == "scan" && !scanner_.busy() && scanPaths_.isEmpty()) {
                                         if (!capabilities_.antivirus) {
                                             commandResult(id, {{"ok", false},
                                                                {"error", "Antivirus capability is disabled on this agent"}});
                                         } else {
                                             scan(id, payload);
                                         }
                                     } else if (kind == "triage") {
                                         collectTriage(id);
                                     } else if (kind == "isolate") {
                                         setIsolated(id, true, payload.value("reason").toString());
                                     } else if (kind == "unisolate") {
                                         setIsolated(id, false, payload.value("reason").toString());
                                     }
                                 }
                             }
                         } catch (const std::exception &e) {
                             connectionError_ = QString::fromUtf8(e.what());
                             qWarning("Sync: %s", e.what());
                             ++failures_;
                         }
                         poll_.start(failures_            ? qMin(60000, 2000 * (1 << qMin(failures_, 5)))
                                     : queue_.count() > 0 ? 100
                                                          : 10000);
                     });
    } catch (const std::exception &e) {
        qWarning("Agent: %s", e.what());
        poll_.start(10000);
    }
}
int Agent::pollJsonlFiles(Queue &queue, const QJsonArray &files, const QString &hostname, int maxQueueEvents,
                          QString *errorOut) {
    int ingested = 0;
    constexpr qint64 kMaxLineBytes = 64 * 1024;
    for (const auto &entry : files) {
        if (queue.count() >= maxQueueEvents)
            break;
        QString path, source = "jsonl";
        if (entry.isObject()) {
            const auto obj = entry.toObject();
            path = obj["path"].toString().trimmed();
            if (!obj["source"].toString().trimmed().isEmpty())
                source = obj["source"].toString().trimmed();
        } else {
            path = entry.toString().trimmed();
        }
        if (path.isEmpty())
            continue;
        QFileInfo fi(path);
        if (!fi.exists())
            continue;
        QString fileId;
        qint64 fileSize = fi.size();
#ifdef Q_OS_WIN
        fileId = QString::number(fi.birthTime().toMSecsSinceEpoch());
#else
        struct stat st{};
        if (::stat(QFile::encodeName(path).constData(), &st) != 0)
            continue;
        fileId = QString("%1:%2").arg(qulonglong(st.st_dev)).arg(qulonglong(st.st_ino));
        fileSize = qint64(st.st_size);
#endif
        const QString stateKey = "jsonl:" + path;
        const auto prev = queue.state(stateKey);
        const QString prevId = prev["file_id"].toString();
        qint64 offset = prev["offset"].toInteger(0);
        if (prevId != fileId || offset < 0 || fileSize < offset)
            offset = 0;
        if (fileSize == offset && prevId == fileId)
            continue;
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) {
            if (errorOut)
                *errorOut = QString("Cannot open JSONL %1: %2").arg(path, f.errorString());
            continue;
        }
        if (!f.seek(offset)) {
            if (errorOut)
                *errorOut = QString("Cannot seek JSONL %1").arg(path);
            continue;
        }
        const qint64 initialOffset = offset;
        while (!f.atEnd() && queue.count() < maxQueueEvents) {
            const qint64 lineStart = f.pos();
            QByteArray line = f.readLine(kMaxLineBytes + 2);
            if (!line.endsWith('\n')) {
                if (line.size() > kMaxLineBytes) {
                    while (!f.atEnd() && !line.endsWith('\n'))
                        line = f.readLine(kMaxLineBytes);
                    offset = f.pos();
                    continue;
                }
                break;
            }
            const qint64 nextOffset = f.pos();
            line = line.trimmed();
            if (line.isEmpty()) {
                offset = nextOffset;
                continue;
            }
            Event ev = Collector::parse(line, hostname, source);
            try {
                queue.enqueue(ev);
                offset = nextOffset;
                ++ingested;
            } catch (const std::exception &e) {
                offset = lineStart;
                if (errorOut)
                    *errorOut = QString::fromUtf8(e.what());
                break;
            }
        }
        if (offset != initialOffset || prevId != fileId)
            queue.setState(stateKey, {{"file_id", fileId}, {"offset", offset}});
    }
    return ingested;
}

void Agent::sourceTick() {
    if (config_["jsonl_files"].isArray() && !config_["jsonl_files"].toArray().isEmpty()) {
        QString jErr;
        pollJsonlFiles(queue_, config_["jsonl_files"].toArray(), QHostInfo::localHostName(),
                       config_["queue_max_events"].toInt(100000), &jErr);
        if (!jErr.isEmpty())
            sourceError_ = jErr;
    }
    if (!capabilities_.collector)
        return;
#ifdef Q_OS_WIN
    windowsEvents();
#else
    if (journal_.state() == QProcess::NotRunning &&
        queue_.count() < config_["queue_max_events"].toInt(100000))
        startJournal();
#endif
}
void Agent::startJournal() {
    const auto executable = QStandardPaths::findExecutable("journalctl");
    if (executable.isEmpty()) {
        sourceError_ = "journalctl unavailable";
        return;
    }
    QStringList args{"--follow", "--output=json", "--no-pager", "--all"};
    const auto cursor = queue_.state("journal_cursor")["cursor"].toString();
    if (cursor.isEmpty())
        args << "--since=now";
    else
        args << "--after-cursor=" + cursor;
    journalBuffer_.clear();
    journal_.start(executable, args);
}
void Agent::windowsEvents() {
#ifdef Q_OS_WIN
    for (const auto &channel :
         {QString("System"), QString("Application"), QString("Security"),
          QString("Microsoft-Windows-Sysmon/Operational"), QString("Microsoft-Windows-PowerShell/Operational"),
          QString("Windows PowerShell")}) {
        auto cursor = queue_.state("eventlog_" + channel)["record"].toString().toULongLong();
        // First enrollment starts at the current tail; subsequent starts resume persisted record IDs.
        if (!cursor) {
            auto latest = EvtQuery(nullptr, reinterpret_cast<LPCWSTR>(channel.utf16()), L"*",
                                   EvtQueryChannelPath | EvtQueryReverseDirection);
            if (latest) {
                EVT_HANDLE event = nullptr;
                DWORD returned = 0;
                if (EvtNext(latest, 1, &event, 0, 0, &returned)) {
                    auto context = EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem);
                    DWORD bytes = 0, count = 0;
                    EvtRender(context, event, EvtRenderEventValues, 0, nullptr, &bytes, &count);
                    QByteArray buffer(int(bytes), '\0');
                    if (EvtRender(context, event, EvtRenderEventValues, bytes, buffer.data(), &bytes,
                                  &count)) {
                        auto values = reinterpret_cast<EVT_VARIANT *>(buffer.data());
                        cursor = values[EvtSystemEventRecordId].UInt64Val;
                        queue_.setState("eventlog_" + channel, {{"record", QString::number(cursor)}});
                    }
                    EvtClose(context);
                    EvtClose(event);
                }
                EvtClose(latest);
            }
        }
        const auto expression = QString("*[System[EventRecordID > %1]]").arg(cursor);
        auto query = EvtQuery(nullptr, reinterpret_cast<LPCWSTR>(channel.utf16()),
                              reinterpret_cast<LPCWSTR>(expression.utf16()),
                              EvtQueryChannelPath | EvtQueryForwardDirection);
        if (!query) {
            const DWORD err = GetLastError();
            if (err != ERROR_EVT_CHANNEL_NOT_FOUND)
                sourceError_ =
                    "Windows Event Log access failed: " + channel + " (" + QString::number(err) + ")";
            continue;
        }
        EVT_HANDLE events[16];
        DWORD returned = 0;
        if (EvtNext(query, 16, events, 0, 0, &returned))
            for (DWORD n = 0; n < returned; ++n) {
                auto context = EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem);
                DWORD bytes = 0, count = 0;
                EvtRender(context, events[n], EvtRenderEventValues, 0, nullptr, &bytes, &count);
                QByteArray valuesBuffer(int(bytes), '\0');
                if (EvtRender(context, events[n], EvtRenderEventValues, bytes, valuesBuffer.data(), &bytes,
                              &count)) {
                    auto values = reinterpret_cast<EVT_VARIANT *>(valuesBuffer.data());
                    Event event;
                    event.source = "Windows Event Log";
                    event.category = channel;
                    const auto level = values[EvtSystemLevel].ByteVal;
                    event.severity = level == 1   ? "critical"
                                     : level == 2 ? "high"
                                     : level == 3 ? "medium"
                                                  : "info";
                    event.raw = {{"event_id", int(values[EvtSystemEventID].UInt16Val)},
                                 {"record_id", QString::number(values[EvtSystemEventRecordId].UInt64Val)}};
                    DWORD xmlBytes = 0, xmlCount = 0;
                    EvtRender(nullptr, events[n], EvtRenderEventXml, 0, nullptr, &xmlBytes, &xmlCount);
                    QByteArray xml(int(xmlBytes), '\0');
                    if (EvtRender(nullptr, events[n], EvtRenderEventXml, xmlBytes, xml.data(), &xmlBytes,
                                  &xmlCount))
                        event.message =
                            QString::fromWCharArray(reinterpret_cast<const wchar_t *>(xml.constData()))
                                .left(8192);
                    if (enqueue(event))
                        queue_.setState(
                            "eventlog_" + channel,
                            {{"record", QString::number(values[EvtSystemEventRecordId].UInt64Val)}});
                    else {
                        for (DWORD j = n + 1; j < returned; ++j)
                            EvtClose(events[j]);
                        EvtClose(context);
                        EvtClose(events[n]);
                        break;
                    }
                }
                EvtClose(context);
                EvtClose(events[n]);
            }
        EvtClose(query);
    }
#endif
}
void Agent::commandResult(const QString &id, const QJsonObject &value) {
    if (id.isEmpty())
        return;
    auto state = queue_.state("command_results");
    auto result = value;
    result["id"] = id;
    auto completed = state["completed"].toObject();
    completed[id] = result;
    while (completed.size() > 128)
        completed.remove(completed.begin().key());
    auto outbox = state["outbox"].toArray();
    bool found = false;
    for (auto v : outbox)
        if (v.toObject()["id"] == id)
            found = true;
    if (!found)
        outbox.append(result);
    state["completed"] = completed;
    state["outbox"] = outbox;
    queue_.setState("command_results", state);
}
void Agent::scan(const QString &command, const QJsonObject &payload) {
    if (!capabilities_.antivirus) {
        if (!command.isEmpty())
            commandResult(command, {{"ok", false}, {"error", "Antivirus capability is disabled on this agent"}});
        return;
    }
    if (scanner_.busy() || !scanPaths_.isEmpty())
        return;
    const QString requestedPath = payload.value("path").toString().trimmed();
    const qint64 incidentId = payload.value("incident_id").toInteger(0);
    const auto allowed = config_["scan_roots"].toArray();
    auto isPathPermitted = [&](const QString &canonical) {
        if (canonical.isEmpty())
            return false;
        for (auto root : allowed) {
            const auto base = QFileInfo(root.toString()).canonicalFilePath();
            if (!base.isEmpty() &&
                (canonical == base || canonical.startsWith(base.endsWith('/') ? base : base + '/')))
                return true;
        }
        return false;
    };

    if (!requestedPath.isEmpty()) {
        const QString canonical = QFileInfo(requestedPath).canonicalFilePath();
        if (!isPathPermitted(canonical)) {
            QJsonObject errRes{{"ok", false},
                               {"path", requestedPath},
                               {"error", "Scan path missing or outside locally approved scan_roots"}};
            if (incidentId > 0)
                errRes.insert("incident_id", incidentId);
            commandResult(command, errRes);
            return;
        }
        scanPaths_ << canonical;
    } else {
        const auto av = policy_.activePolicy()["antivirus"].toObject();
        if (!av["enabled"].toBool()) {
            commandResult(command, {{"ok", false}, {"error", "Antivirus disabled by policy"}});
            return;
        }
        for (auto v : av["paths"].toArray()) {
            const auto path = QFileInfo(v.toString()).canonicalFilePath();
            if (!isPathPermitted(path)) {
                scanPaths_.clear();
                commandResult(command, {{"ok", false},
                                        {"error", "Scan path missing or outside locally approved scan_roots"}});
                return;
            }
            scanPaths_ << path;
        }
    }
    if (scanPaths_.isEmpty()) {
        commandResult(command, {{"ok", false}, {"error", "No scan paths configured"}});
        return;
    }
    scanCommand_ = command;
    scanSummary_ = {{"scanned", 0}, {"findings", 0}, {"errors", 0}};
    if (!requestedPath.isEmpty())
        scanSummary_.insert("path", requestedPath);
    if (incidentId > 0)
        scanSummary_.insert("incident_id", incidentId);
    scanNext();
}
void Agent::scanNext() {
    if (scanPaths_.isEmpty()) {
        scanSummary_["time"] = now();
        scanSummary_["ok"] = scanSummary_["errors"].toInt() == 0;
        queue_.setState("last_scan", scanSummary_);
        commandResult(scanCommand_, scanSummary_);
        scanCommand_.clear();
        return;
    }
    QStringList exclusions;
    for (auto v : policy_.activePolicy()["antivirus"].toObject()["exclusions"].toArray())
        exclusions << v.toString();
    scanner_.startWithEngine(scanPaths_.takeFirst(), {}, Scanner::parseEngine(capabilities_.antivirusEngine),
                             exclusions);
}

void Agent::collectTriage(const QString &commandId) {
    QJsonArray procs;
    QJsonArray sockets;
#ifndef Q_OS_WIN
    QDir procDir("/proc");
    for (const auto &entry : procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        bool isNum = false;
        const qint64 pid = entry.toLongLong(&isNum);
        if (!isNum)
            continue;
        QString comm, cmdline;
        QFile fComm(QString("/proc/%1/comm").arg(pid));
        if (fComm.open(QIODevice::ReadOnly))
            comm = QString::fromUtf8(fComm.read(256)).trimmed();
        QFile fCmd(QString("/proc/%1/cmdline").arg(pid));
        if (fCmd.open(QIODevice::ReadOnly)) {
            QByteArray raw = fCmd.read(512);
            raw.replace('\0', ' ');
            cmdline = QString::fromUtf8(raw).trimmed();
        }
        if (!comm.isEmpty())
            procs.append(QJsonObject{{"pid", pid}, {"name", comm}, {"cmdline", cmdline}});
        if (procs.size() >= 60)
            break;
    }
    QFile tcp("/proc/net/tcp");
    if (tcp.open(QIODevice::ReadOnly)) {
        const auto lines = QString::fromUtf8(tcp.read(131072)).split('\n', Qt::SkipEmptyParts);
        for (int i = 1; i < lines.size() && sockets.size() < 60; ++i) {
            const auto cols = lines[i].split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
            if (cols.size() >= 4 && cols[3] == "0A") {
                const QString portHex = cols[1].section(':', 1, 1);
                bool ok = false;
                const int port = portHex.toInt(&ok, 16);
                if (ok)
                    sockets.append(QJsonObject{{"proto", "tcp"}, {"listen_port", port}});
            }
        }
    }
#endif
    const QJsonObject triage{{"ok", true},
                             {"hostname", QHostInfo::localHostName()},
                             {"collected_at", now()},
                             {"processes", procs},
                             {"listening_sockets", sockets}};
    Event ev;
    ev.source = "Agent SOAR";
    ev.host = QHostInfo::localHostName();
    ev.category = "forensics.triage";
    ev.severity = "info";
    ev.message = QString("Собран живой триаж узла %1: %2 процессов, %3 прослушивающих портов")
                     .arg(QHostInfo::localHostName())
                     .arg(procs.size())
                     .arg(sockets.size());
    ev.raw = triage;
    ev.fields = {{"event.action", "forensics.triage"}};
    enqueue(ev);
    commandResult(commandId, triage);
}

void Agent::setIsolated(const QString &commandId, bool isolated, const QString &reason) {
    queue_.setState("isolation",
                    {{"isolated", isolated}, {"reason", reason}, {"updated", now()}});
    if (isolated && capabilities_.firewall) {
        QJsonObject lockPolicy = policy_.activePolicy();
        QJsonObject fw = lockPolicy.value("firewall").toObject();
        QJsonObject defs = fw.value("defaults").toObject();
        defs["input"] = "drop";
        defs["output"] = "drop";
        fw["defaults"] = defs;
        QJsonArray rules = fw.value("rules").toArray();
        const QString srvHost = config_["server"].toObject().value("host").toString();
        const int srvPort = config_["server"].toObject().value("port").toInt(7443);
        const QHostAddress srvAddr(srvHost);
        QJsonObject allowSrv{
            {"name", "Sentinel containment mTLS"},
            {"direction", "output"},
            {"protocol", "tcp"},
            {"source", "any"},
            {"destination", srvAddr.isNull() ? QString("any") : srvAddr.toString()},
            {"port", srvPort},
            {"action", "accept"},
            {"enabled", true},
        };
        rules.prepend(allowSrv);
        fw["rules"] = rules;
        lockPolicy["firewall"] = fw;
        policy_.accept(
            {{"group", "isolation"}, {"revision", 999999}, {"token", "isolation"}, {"policy", lockPolicy}},
            {});
    } else if (!isolated && capabilities_.firewall) {
        policy_.accept(
            {{"group", "default"}, {"revision", 0}, {"token", ""}, {"policy", policy_.activePolicy()}},
            {});
    }
    Event ev;
    ev.source = "Agent SOAR";
    ev.host = QHostInfo::localHostName();
    ev.category = "fleet.isolation";
    ev.severity = isolated ? "high" : "info";
    ev.message = isolated ? QString("Узел %1 переведён в режим изоляции (%2)")
                                .arg(QHostInfo::localHostName(), reason)
                          : QString("Изоляция с узла %1 снята").arg(QHostInfo::localHostName());
    ev.fields = {{"event.action", isolated ? "host.isolated" : "host.unisolated"}};
    enqueue(ev);
    commandResult(commandId, {{"ok", true}, {"isolated", isolated}, {"reason", reason}});
}
} // namespace siem::fleet
