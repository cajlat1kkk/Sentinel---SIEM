#include "repo_internal.h"
#include "core/collector.h"
#include "issuer.h"
#include "update.h"
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QRandomGenerator>

namespace siem::fleet {
using detail::fingerprintValid;
using detail::json;
using detail::records;

void Repository::checkDeviceHealth(int offlineMinutes) {
    if (offlineMinutes <= 0)
        return;
    const QString cutoff =
        QDateTime::currentDateTimeUtc().addSecs(-qint64(offlineMinutes) * 60).toString(Qt::ISODateWithMs);
    const auto stale = store_.rows(
        "SELECT identity,hostname,last_seen FROM fleet_devices WHERE revoked=0 AND offline_alerted=0 AND last_seen<?",
        {cutoff});
    for (const auto &d : stale) {
        store_.exec("UPDATE fleet_devices SET offline_alerted=1 WHERE identity=?", {d["identity"]});
        Event e;
        e.source = "Sentinel Server";
        e.host = d["hostname"].toString();
        e.category = "fleet.health";
        e.severity = "medium";
        e.message = QString("Агент не выходил на связь более %1 мин (последняя связь %2)")
                        .arg(offlineMinutes)
                        .arg(d["last_seen"].toString());
        e.fields = {{"event.action", "device.offline"}, {"event.outcome", "failure"}};
        store_.ingest(e);
    }
}

QJsonObject Repository::enroll(const QString &id, const QJsonObject &p) {
    auto sanitizeCaps = [](const QJsonValue &raw) -> QString {
        if (!raw.isArray())
            return QStringLiteral("[]");
        QJsonArray clean;
        for (const auto &v : raw.toArray()) {
            const QString s = v.toString().trimmed().toLower();
            if (QStringList{"collector", "firewall", "antivirus"}.contains(s) && !clean.contains(s))
                clean.append(s);
        }
        return QString::fromUtf8(QJsonDocument(clean).toJson(QJsonDocument::Compact));
    };
    const QString capsJson = sanitizeCaps(p.value("capabilities"));

    auto device = store_.rows("SELECT revoked FROM fleet_devices WHERE identity=?", {id});
    if (!device.isEmpty()) {
        require(!device[0]["revoked"].toBool(), "Device revoked");
        if (p.contains("capabilities"))
            store_.exec("UPDATE fleet_devices SET capabilities=? WHERE identity=?", {capsJson, id});
        return {{"enrolled", true}, {"identity", id}};
    }
    require(!store_.scalar("SELECT identity FROM fleet_operators WHERE identity=?", {id}).isValid(),
            "Operator certificate cannot enroll as a device");
    const auto token = p["token"].toString();
    const auto host = p["hostname"].toString();
    const auto platform = p["platform"].toString();
    require(token.size() == 64 && !host.isEmpty() && host.size() <= 256 &&
                QStringList{"linux", "windows"}.contains(platform),
            "Invalid enrollment");
    QString assetRole = p.value("role").toString("endpoint").trimmed().toLower();
    if (!QStringList{"endpoint", "workstation", "server", "domain_controller", "database", "gateway"}.contains(assetRole))
        assetRole = QStringLiteral("endpoint");
    QString assetCrit = p.value("criticality").toString("medium").trimmed().toLower();
    if (!QStringList{"low", "medium", "high", "critical"}.contains(assetCrit))
        assetCrit = QStringLiteral("medium");
    const QString assetOwner = p.value("owner").toString().trimmed().left(128);
    store_.atomic([&] {
        const auto rows = store_.rows("UPDATE fleet_enrollments SET used=1 WHERE token_hash=? AND identity=? "
                                      "AND used=0 AND expires>? RETURNING group_name",
                                      {digest(token.toUtf8()), id, now()});
        require(!rows.isEmpty(), "Enrollment denied: token expired, used or bound to another certificate");
        store_.exec("INSERT INTO fleet_devices(identity,hostname,platform,group_name,enrolled,last_seen,capabilities) "
                    "VALUES(?,?,?,?,?,?,?)",
                    {id, host, platform, rows[0]["group_name"], now(), now(), capsJson});
        store_.exec("INSERT INTO assets(host,ip,last_seen,source,role,criticality,owner) VALUES(?,'',?,'fleet',?,?,?) "
                    "ON CONFLICT(host) DO UPDATE SET last_seen=excluded.last_seen,"
                    "role=CASE WHEN assets.role='' OR assets.role IS NULL THEN excluded.role ELSE assets.role END",
                    {host, now(), assetRole, assetCrit, assetOwner});
        audit(id, "device.enroll", {{"hostname", host}, {"platform", platform}, {"capabilities", p.value("capabilities")}});
    });
    return {{"enrolled", true}, {"identity", id}};
}

QJsonObject Repository::poll(const QString &id, const QJsonObject &p) {
    auto devices = store_.rows("SELECT * FROM fleet_devices WHERE identity=? AND revoked=0", {id});
    if (devices.isEmpty()) {
        const auto pending = store_.rows(
            "SELECT old_identity FROM fleet_renewals WHERE new_identity=? AND completed=0", {id});
        if (!pending.isEmpty()) {
            const QString oldId = pending.first()["old_identity"].toString();
            const auto oldDevices =
                store_.rows("SELECT * FROM fleet_devices WHERE identity=? AND revoked=0", {oldId});
            if (!oldDevices.isEmpty()) {
                const auto oldDev = oldDevices.first();
                store_.atomic([&] {
                    store_.exec(
                        "INSERT INTO fleet_devices(identity,hostname,platform,group_name,enrolled,last_seen,"
                        "revoked,health,offline_alerted,clock_skew_alerted,capabilities) VALUES(?,?,?,?,?,?,0,?,0,?,?)",
                        {id, oldDev["hostname"], oldDev["platform"], oldDev["group_name"], oldDev["enrolled"],
                         now(), oldDev["health"], oldDev["clock_skew_alerted"],
                         oldDev.value("capabilities", QStringLiteral("[]"))});
                    store_.exec("UPDATE fleet_commands SET device=? WHERE device=?", {id, oldId});
                    store_.exec("DELETE FROM fleet_device_addresses WHERE identity=?", {oldId});
                    store_.exec("UPDATE fleet_devices SET revoked=1 WHERE identity=?", {oldId});
                    store_.exec("UPDATE fleet_renewals SET completed=1 WHERE new_identity=?", {id});
                    audit(id, "device.renew",
                          {{"old_identity", oldId},
                           {"new_identity", id},
                           {"hostname", oldDev["hostname"].toString()}});
                });
                devices = store_.rows("SELECT * FROM fleet_devices WHERE identity=? AND revoked=0", {id});
            }
        }
    }
    require(!devices.isEmpty(), "Device not enrolled or revoked");
    const auto device = devices[0];
    const auto events = p["events"].toArray();
    require(events.size() <= BatchSize, "Too many events");
    const auto health = p["health"].toObject();
    require(json(health).size() <= 16384, "Health report too large");
    QJsonArray ack;
    QList<QPair<Event, QString>> batch;
    batch.reserve(events.size());
    for (const auto &v : events) {
        require(v.isObject(), "Invalid event record");
        auto r = v.toObject();
        auto key = r["id"].toString();
        require(QRegularExpression("^[0-9a-f-]{36}$").match(key).hasMatch() && r["event"].isObject(),
                "Invalid event id");
        const auto bytes = QJsonDocument(r["event"].toObject()).toJson(QJsonDocument::Compact);
        require(bytes.size() < 16384, "Event too large");
        auto e = Collector::parse(bytes);
        e.raw.insert("device_identity", id);
        e.raw.insert("reported_host", e.host);
        e.host = device["hostname"].toString();
        batch.append({e, id + ":" + key});
        ack.append(key);
    }
    store_.ingestBatch(batch);
    require(p["results"].toArray().size() <= 16, "Too many command results");
    for (const auto &v : p["results"].toArray()) {
        auto result = v.toObject();
        require(json(result).size() < 8192, "Command result too large");
        auto rows = store_.rows("UPDATE fleet_commands SET state='complete',result=? WHERE id=? AND device=? "
                                "AND state='queued' RETURNING id,kind,payload",
                                {json(result), result["id"].toString(), id});
        if (!rows.isEmpty()) {
            audit(id, "command.result", result);
            const QString cmdKind = rows.first()["kind"].toString();
            const QJsonObject cmdPayload =
                QJsonDocument::fromJson(rows.first()["payload"].toString().toUtf8()).object();
            qint64 incId = result.value("incident_id").toInteger(0);
            if (incId <= 0)
                incId = cmdPayload.value("incident_id").toInteger(0);
            if (cmdKind == "scan" && (incId > 0 || cmdPayload.value("auto").toBool(false))) {
                const bool ok = result.value("ok").toBool(false);
                const int scanned = result.value("scanned").toInt(0);
                const int findings = result.value("findings").toInt(0);
                const QString scanPath = result.value("path").toString(cmdPayload.value("path").toString());
                const QString summaryMsg =
                    ok ? QString("[Active Response] Завершено AV-сканирование на %1 (%2): проверено %3, угроз %4")
                             .arg(device["hostname"].toString(),
                                  scanPath.isEmpty() ? QStringLiteral("политика") : scanPath)
                             .arg(scanned)
                             .arg(findings)
                       : QString("[Active Response] Ошибка AV-сканирования на %1: %2")
                             .arg(device["hostname"].toString(), result.value("error").toString());
                Event respEv;
                respEv.source = QStringLiteral("Active Response");
                respEv.host = device["hostname"].toString();
                respEv.category = QStringLiteral("active_response");
                respEv.severity = findings > 0 ? QStringLiteral("medium") : QStringLiteral("info");
                respEv.message = summaryMsg;
                respEv.raw = result;
                respEv.fields = {{"event.action", "active_response.scan_completed"},
                                 {"event.code", "active_response.scan_completed"},
                                 {"file.path", scanPath},
                                 {"scan.findings", findings},
                                 {"incident.id", incId}};
                store_.ingest(respEv);
                if (incId > 0 && store_.scalar("SELECT 1 FROM incidents WHERE id=?", {incId}).isValid()) {
                    store_.exec("INSERT INTO incident_comments(incident_id,author,created,comment) VALUES(?,?,?,?)",
                                {incId, QStringLiteral("Active Response"), now(), summaryMsg});
                    const QString curSt = store_.scalar("SELECT status FROM incidents WHERE id=?", {incId}).toString();
                    store_.exec(
                        "INSERT INTO incident_history(incident_id,changed_at,actor,old_status,new_status,assignee,note) "
                        "VALUES(?,?,?,?,?,?,?)",
                        {incId, now(), QStringLiteral("Active Response"), curSt, curSt, QStringLiteral(""),
                         summaryMsg});
                }
            }
        }
    }
    if (health.contains("active_modules") && health["active_modules"].isArray()) {
        QJsonArray clean;
        for (const auto &v : health["active_modules"].toArray()) {
            const QString s = v.toString().trimmed().toLower();
            if (QStringList{"collector", "firewall", "antivirus"}.contains(s) && !clean.contains(s))
                clean.append(s);
        }
        const QString capsStr = QString::fromUtf8(QJsonDocument(clean).toJson(QJsonDocument::Compact));
        store_.exec("UPDATE fleet_devices SET last_seen=?,health=?,capabilities=?,offline_alerted=0 WHERE identity=?",
                    {now(), json(health), capsStr, id});
    } else {
        store_.exec("UPDATE fleet_devices SET last_seen=?,health=?,offline_alerted=0 WHERE identity=?",
                    {now(), json(health), id});
    }
    if (health.contains("time_offset_ms")) {
        const qint64 offsetMs = qint64(health["time_offset_ms"].toDouble());
        if (qAbs(offsetMs) > 120000) {
            const auto lastAlert =
                QDateTime::fromString(device["clock_skew_alerted"].toString(), Qt::ISODateWithMs);
            if (!lastAlert.isValid() || lastAlert.addDays(1) < QDateTime::currentDateTimeUtc()) {
                store_.exec("UPDATE fleet_devices SET clock_skew_alerted=? WHERE identity=?", {now(), id});
                Event skew;
                skew.source = "Sentinel Server";
                skew.host = device["hostname"].toString();
                skew.category = "fleet.health";
                skew.severity = "low";
                skew.message = QString("Расхождение часов на %1: %2 мс")
                                   .arg(device["hostname"].toString())
                                   .arg(offsetMs);
                skew.fields = {{"event.action", "device.clock_skew"}, {"time_offset_ms", offsetMs}};
                store_.ingest(skew);
            }
        }
    }
    store_.atomic([&] {
        store_.exec("DELETE FROM fleet_device_addresses WHERE identity=?", {id});
        const auto addresses = health["addresses"].toArray();
        QString primaryIp;
        for (int i = 0; i < qMin(32, int(addresses.size())); ++i) {
            const QHostAddress address(addresses[i].toString());
            if (address.isNull() || address.isLoopback() || address.isMulticast() || address.isLinkLocal())
                continue;
            if (primaryIp.isEmpty())
                primaryIp = address.toString();
            store_.exec(
                "INSERT INTO fleet_device_addresses(identity,address) VALUES(?,?) ON CONFLICT(identity,address) DO NOTHING",
                {id, address.toString()});
        }
        if (!primaryIp.isEmpty()) {
            store_.exec("UPDATE assets SET ip=? WHERE host=? AND (ip='' OR ip IS NULL)",
                        {primaryIp, device["hostname"].toString()});
        }
    });
    for (const auto &a : health["addresses"].toArray())
        observeHost(a.toString(), {}, "agent:" + device["hostname"].toString());
    const auto neighbors = health["neighbors"].toArray();
    for (int i = 0; i < qMin(256, int(neighbors.size())); ++i) {
        const auto n = neighbors[i].toObject();
        observeHost(n["ip"].toString(), n["mac"].toString(), "arp:" + device["hostname"].toString());
    }
    auto desired = policy(device["group_name"].toString());
    auto commands = records(store_.rows("SELECT id,kind,payload FROM fleet_commands WHERE device=? AND "
                                        "state='queued' ORDER BY created LIMIT 8",
                                        {id}));
    bool renewDue = false;
    if (renewalConfig_.value("enabled").toBool(false) && health.contains("cert_not_after")) {
        const auto notAfter = QDateTime::fromString(health["cert_not_after"].toString(), Qt::ISODateWithMs);
        const int beforeDays = renewalConfig_.value("renew_before_days").toInt(30);
        if (notAfter.isValid() && QDateTime::currentDateTimeUtc().secsTo(notAfter) < qint64(beforeDays) * 86400)
            renewDue = true;
    }
    QJsonObject res{{"ack", ack},
                    {"policy", desired},
                    {"commands", commands},
                    {"confirm", health["policy_state"].toString() == "pending" &&
                                        health["policy_token"].toString() == desired["token"].toString()
                                    ? desired["token"]
                                    : QJsonValue("")},
                    {"server_time", now()}};
    if (renewDue)
        res["renew"] = true;
    const auto grpRows =
        store_.rows("SELECT agent_update FROM fleet_groups WHERE name=?", {device["group_name"].toString()});
    if (!grpRows.isEmpty()) {
        const auto allUpd = QJsonDocument::fromJson(grpRows.first()["agent_update"].toString().toUtf8()).object();
        const auto targetUpd = allUpd.value(device["platform"].toString()).toObject();
        if (!targetUpd.isEmpty())
            res["update"] = targetUpd;
    }
    return res;
}

QJsonObject Repository::updateChunk(const QString &id, const QJsonObject &p) {
    const auto devices =
        store_.rows("SELECT group_name,platform FROM fleet_devices WHERE identity=? AND revoked=0", {id});
    require(!devices.isEmpty(), "Device not enrolled or revoked");
    const QString dir = updatesConfig_.value("directory").toString();
    require(!dir.isEmpty(), "Agent updates are not configured on server");
    const QString file = p.value("file").toString();
    require(!file.isEmpty() && !file.contains('/') && !file.contains('\\') && !file.contains(".."),
            "Invalid update filename");
    const auto grpRows =
        store_.rows("SELECT agent_update FROM fleet_groups WHERE name=?", {devices.first()["group_name"].toString()});
    require(!grpRows.isEmpty(), "Group not found");
    const auto allUpd = QJsonDocument::fromJson(grpRows.first()["agent_update"].toString().toUtf8()).object();
    const auto targetUpd = allUpd.value(devices.first()["platform"].toString()).toObject();
    require(targetUpd.value("file").toString() == file, "Requested update is not assigned to this device's group");
    const qint64 offset = p.value("offset").toInteger(-1);
    require(offset >= 0, "Invalid chunk offset");
    QFile f(QDir(dir).filePath(file));
    require(f.open(QIODevice::ReadOnly), "Update package unavailable");
    const qint64 totalSize = f.size();
    require(offset <= totalSize, "Offset past end of file");
    require(f.seek(offset), "Seek failed");
    const QByteArray chunk = f.read(524288);
    return {{"offset", offset},
            {"data_b64", QString::fromLatin1(chunk.toBase64())},
            {"eof", offset + chunk.size() >= totalSize},
            {"total_size", totalSize}};
}

QJsonObject Repository::renew(const QString &id) {
    const auto devices = store_.rows("SELECT hostname FROM fleet_devices WHERE identity=? AND revoked=0", {id});
    require(!devices.isEmpty(), "Device not enrolled or revoked");
    require(renewalConfig_.value("enabled").toBool(false), "Certificate renewal is disabled");
    const QString hostname = devices.first()["hostname"].toString();
    const auto issued = issueClientCertificate(renewalConfig_, hostname);
    store_.atomic([&] {
        store_.exec("INSERT INTO fleet_renewals(old_identity,new_identity,hostname,created,completed) "
                    "VALUES(?,?,?,?,0)",
                    {id, issued.fingerprint, hostname, now()});
        audit(id, "device.renew.issued", {{"new_identity", issued.fingerprint}, {"hostname", hostname}});
    });
    return {{"private_key", QString::fromUtf8(issued.privateKeyPem)},
            {"certificate", QString::fromUtf8(issued.certificatePem)},
            {"fingerprint", issued.fingerprint}};
}

bool Repository::dispatchAgentsDomain(const QString &id, const QString &method, const QJsonObject &p,
                                      int limit, int offset, QJsonObject &out) {
    if (method == "discovery.list") {
        const auto activeSince = QDateTime::currentDateTimeUtc().addDays(-1).toString(Qt::ISODateWithMs);
        const QString filter = p.value("filter").toString("all");
        const auto rows = store_.rows("SELECT * FROM discovered_hosts ORDER BY last_seen DESC LIMIT 500");
        QJsonArray arr;
        for (const auto &r : rows) {
            const auto dev = store_.rows(
                "SELECT d.hostname FROM fleet_device_addresses a JOIN fleet_devices d ON d.identity=a.identity "
                "WHERE a.address=? AND d.revoked=0 AND d.last_seen>? LIMIT 1",
                {r["ip"], activeSince});
            const bool managed = !dev.isEmpty();
            if (filter == "managed" && !managed)
                continue;
            if (filter == "unmanaged" && managed)
                continue;
            auto obj = QJsonObject::fromVariantMap(r);
            obj["managed"] = managed;
            obj["hostname"] = managed ? dev.first()["hostname"].toString() : QString();
            arr.append(obj);
        }
        out = {{"rows", arr}};
        return true;
    }
    if (method == "devices.list") {
        out = {{"rows", records(store_.rows(
                            "SELECT * FROM fleet_devices ORDER BY hostname,identity LIMIT ? OFFSET ?",
                            {limit, offset}))}};
        return true;
    }
    if (method == "commands.list") {
        out = {{"rows", records(store_.rows(
                            "SELECT * FROM fleet_commands ORDER BY created DESC LIMIT ? OFFSET ?",
                            {limit, offset}))}};
        return true;
    }
    if (method == "enrollment.create") {
        const auto target = p["identity"].toString();
        const auto group = p["group"].toString("default");
        const int ttlHours = p.value("ttl_hours").toInt(1);
        require(ttlHours >= 1 && ttlHours <= 720, "ttl_hours must be 1..720");
        require(fingerprintValid(target), "Certificate SHA-256 fingerprint required");
        policy(group);
        QByteArray bytes(32, '\0');
        for (int n = 0; n < 32; n += 4) {
            auto word = QRandomGenerator::system()->generate();
            for (int j = 0; j < 4; ++j)
                bytes[n + j] = char(word >> (j * 8));
        }
        const auto token = QString::fromLatin1(bytes.toHex());
        const auto expires =
            QDateTime::currentDateTimeUtc().addSecs(qint64(ttlHours) * 3600).toString(Qt::ISODateWithMs);
        store_.atomic([&] {
            store_.exec("INSERT INTO fleet_enrollments(token_hash,identity,group_name,expires) VALUES(?,?,?,?)",
                        {digest(token.toUtf8()), target, group, expires});
            audit(id, method, {{"identity", target}, {"group", group}, {"expires", expires}});
        });
        out = {{"token", token}, {"expires", expires}};
        return true;
    }
    if (method == "devices.group" || method == "devices.revoke" || method == "operators.revoke") {
        const auto target = p["identity"].toString();
        require(fingerprintValid(target), "Invalid identity");
        if (method == "operators.revoke")
            require(target != id, "Cannot revoke own session");
        store_.atomic([&] {
            QList<QVariantMap> r;
            if (method == "devices.group") {
                policy(p["group"].toString());
                r = store_.rows(
                    "UPDATE fleet_devices SET group_name=? WHERE identity=? AND revoked=0 RETURNING identity",
                    {p["group"].toString(), target});
            } else if (method == "devices.revoke")
                r = store_.rows("UPDATE fleet_devices SET revoked=1 WHERE identity=? RETURNING identity",
                                {target});
            else
                r = store_.rows("UPDATE fleet_operators SET revoked=1 WHERE identity=? RETURNING identity",
                                {target});
            require(!r.isEmpty(), "Identity not found");
            audit(id, method, p);
        });
        store_.invalidateRules();
        out = {{"updated", true}};
        return true;
    }
    if (method == "commands.scan" || method == "commands.isolate" ||
        method == "commands.unisolate" || method == "commands.triage") {
        auto device = p["identity"].toString();
        require(store_.scalar("SELECT identity FROM fleet_devices WHERE identity=? AND revoked=0", {device}).isValid(),
                "Device unavailable");
        require(store_.scalar("SELECT COUNT(*) FROM fleet_commands WHERE device=? AND state='queued'", {device}).toInt() < 8,
                "Device already has pending commands");
        const QString kind = method.section('.', 1, 1);
        QJsonObject payload;
        if (kind == "scan") {
            if (!p["path"].toString().trimmed().isEmpty())
                payload.insert("path", p["path"].toString().trimmed().left(1024));
            if (p["incident_id"].toInteger(0) > 0)
                payload.insert("incident_id", p["incident_id"].toInteger(0));
        } else if (kind == "isolate" || kind == "unisolate") {
            payload.insert("reason", p["reason"].toString().left(256));
            if (kind == "isolate") {
                const int ttlMins = qBound(5, p.value("ttl_minutes").toInt(60), 10080);
                payload.insert("expires", QDateTime::currentDateTimeUtc()
                                              .addSecs(qint64(ttlMins) * 60)
                                              .toString(Qt::ISODateWithMs));
            }
        }
        auto command = uuid();
        store_.atomic([&] {
            store_.exec("INSERT INTO fleet_commands(id,device,kind,payload,created) VALUES(?,?,?,?,?)",
                        {command, device, kind, json(payload), now()});
            if (kind == "isolate" || kind == "unisolate") {
                store_.exec(
                    "INSERT INTO endpoint_isolation(identity,isolated,updated,expires,reason) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(identity) DO UPDATE SET isolated=excluded.isolated,updated=excluded.updated,"
                    "expires=excluded.expires,reason=excluded.reason",
                    {device, kind == "isolate" ? 1 : 0, now(),
                     payload.value("expires").toString(), payload.value("reason").toString()});
            }
            audit(id, method, {{"id", command}, {"device", device}, {"kind", kind}});
        });
        out = {{"id", command}, {"kind", kind}};
        return true;
    }
    if (method == "updates.list") {
        const QString dirPath = updatesConfig_.value("directory").toString();
        const QString pubKey = updatesConfig_.value("public_key").toString();
        if (dirPath.isEmpty() || pubKey.isEmpty()) {
            out = {{"rows", QJsonArray{}}};
            return true;
        }
        QJsonArray rows;
        for (const auto &fi : QDir(dirPath).entryInfoList(QDir::Files, QDir::Name)) {
            const QString fname = fi.fileName();
            if (fname.endsWith(".manifest.json") || fname.endsWith(".manifest.json.sig"))
                continue;
            const QString mp = fi.absoluteFilePath() + ".manifest.json";
            const QString sp = fi.absoluteFilePath() + ".manifest.json.sig";
            if (!QFileInfo::exists(mp) || !QFileInfo::exists(sp))
                continue;
            try {
                auto v = verifyRelease(mp, sp, pubKey, fi.absoluteFilePath(), 0, QString());
                v["file"] = fname;
                rows.append(v);
            } catch (const std::exception &) {
            }
        }
        out = {{"rows", rows}};
        return true;
    }
    if (method == "updates.assign") {
        const QString group = p.value("group").toString("default");
        const QString platform = p.value("platform").toString();
        const QString file = p.value("file").toString();
        require(platform == "linux" || platform == "windows", "platform must be linux or windows");
        require(!file.isEmpty() && !file.contains('/') && !file.contains('\\') && !file.contains(".."),
                "Invalid update filename");
        const QString dirPath = updatesConfig_.value("directory").toString();
        const QString pubKey = updatesConfig_.value("public_key").toString();
        require(!dirPath.isEmpty() && !pubKey.isEmpty(), "Server updates directory not configured");
        policy(group);
        const QString pkgPath = QDir(dirPath).filePath(file);
        const QString mp = pkgPath + ".manifest.json";
        const QString sp = pkgPath + ".manifest.json.sig";
        const auto verified = verifyRelease(mp, sp, pubKey, pkgPath, 0,
                                            platform == "linux" ? QString("linux-x64") : QString("windows-x64"));
        const QByteArray manifestB64 = readFile(mp, 65536).toBase64();
        const QByteArray sigB64 = readFile(sp, 1024).toBase64();
        const QJsonObject entry{
            {"file", file},
            {"version", verified["version"]},
            {"sequence", verified["sequence"]},
            {"sha256", verified["sha256"]},
            {"size", verified["size"]},
            {"manifest_b64", QString::fromLatin1(manifestB64)},
            {"signature_b64", QString::fromLatin1(sigB64)},
        };
        store_.atomic([&] {
            const auto grpRows = store_.rows("SELECT agent_update FROM fleet_groups WHERE name=?", {group});
            auto allUpd = QJsonDocument::fromJson(grpRows.first()["agent_update"].toString().toUtf8()).object();
            allUpd.insert(platform, entry);
            store_.exec("UPDATE fleet_groups SET agent_update=? WHERE name=?", {json(allUpd), group});
            audit(id, method, {{"group", group}, {"platform", platform}, {"file", file}, {"sequence", verified["sequence"]}});
        });
        out = {{"assigned", true}, {"group", group}, {"platform", platform}, {"update", entry}};
        return true;
    }
    return false;
}

} // namespace siem::fleet
