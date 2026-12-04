#include "repository.h"
#include "core/collector.h"
#include "core/detection.h"
#include "core/normalize.h"
#include "issuer.h"
#include "update.h"
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonDocument>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QHostAddress>

namespace siem::fleet {
static QString json(const QJsonObject &o) {
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
}
static QJsonArray records(const QList<QVariantMap> &rows) {
    QJsonArray a;
    for (const auto &r : rows)
        a.append(QJsonObject::fromVariantMap(r));
    return a;
}
static bool fingerprintValid(const QString &id) {
    return QRegularExpression("^[0-9a-f]{64}$").match(id).hasMatch();
}
Repository::Repository(Store &s) : store_(s) {
    store_.atomic([&] {
        store_.exec("CREATE TABLE IF NOT EXISTS fleet_operators(identity TEXT PRIMARY KEY,name TEXT NOT "
                    "NULL,role TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0)");
        store_.exec("CREATE TABLE IF NOT EXISTS fleet_groups(name TEXT PRIMARY KEY,revision INTEGER NOT NULL "
                    "DEFAULT 0,policy TEXT NOT NULL)");
        store_.exec("CREATE TABLE IF NOT EXISTS fleet_devices(identity TEXT PRIMARY KEY,hostname TEXT NOT "
                    "NULL,platform TEXT NOT NULL,group_name TEXT NOT NULL REFERENCES "
                    "fleet_groups(name),enrolled TEXT NOT NULL,last_seen TEXT NOT NULL,revoked INTEGER NOT "
                    "NULL DEFAULT 0,health TEXT NOT NULL DEFAULT '{}')");
        store_.exec("CREATE TABLE IF NOT EXISTS fleet_enrollments(token_hash TEXT PRIMARY KEY,identity TEXT "
                    "NOT NULL,group_name TEXT NOT NULL REFERENCES fleet_groups(name),expires TEXT NOT "
                    "NULL,used INTEGER NOT NULL DEFAULT 0)");
        store_.exec("CREATE TABLE IF NOT EXISTS fleet_commands(id TEXT PRIMARY KEY,device TEXT NOT NULL "
                    "REFERENCES fleet_devices(identity),kind TEXT NOT NULL,payload TEXT NOT NULL,state TEXT "
                    "NOT NULL DEFAULT 'queued',created TEXT NOT NULL,result TEXT NOT NULL DEFAULT '{}')");
        store_.exec(
            "CREATE INDEX IF NOT EXISTS fleet_commands_pending ON fleet_commands(device,state,created)");
        store_.exec("INSERT INTO fleet_groups(name,revision,policy) VALUES('default',0,?) ON CONFLICT(name) "
                    "DO NOTHING",
                    {json(defaultEndpointPolicy())});
        store_.exec(
            "INSERT INTO schema_migrations(version,applied) VALUES(2,?) ON CONFLICT(version) DO NOTHING",
            {now()});
        store_.exec(
            "INSERT INTO schema_migrations(version,applied) VALUES(3,?) ON CONFLICT(version) DO NOTHING",
            {now()});
        // Version 3 briefly created a shared device/operator role. Remove those stale identities before
        // enforcing the original separation between endpoint and operator certificates.
        store_.exec("DELETE FROM fleet_operators WHERE role='user'");
        store_.exec(
            "INSERT INTO schema_migrations(version,applied) VALUES(4,?) ON CONFLICT(version) DO NOTHING",
            {now()});
        store_.exec("CREATE TABLE IF NOT EXISTS radar_flows(id TEXT PRIMARY KEY,seen TEXT NOT NULL,"
                    "sensor TEXT NOT NULL,source TEXT NOT NULL,destination TEXT NOT NULL,"
                    "source_port INTEGER NOT NULL,destination_port INTEGER NOT NULL,protocol INTEGER NOT NULL,"
                    "packets BIGINT NOT NULL,bytes BIGINT NOT NULL)");
        store_.exec("CREATE INDEX IF NOT EXISTS radar_flows_seen ON radar_flows(seen)");
        store_.exec("CREATE INDEX IF NOT EXISTS radar_flows_source ON radar_flows(source,seen)");
        store_.exec("CREATE TABLE IF NOT EXISTS fleet_device_addresses(identity TEXT NOT NULL REFERENCES fleet_devices(identity),"
                    "address TEXT NOT NULL,PRIMARY KEY(identity,address))");
        store_.exec("CREATE INDEX IF NOT EXISTS fleet_device_addresses_ip ON fleet_device_addresses(address)");
        store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(5,?) ON CONFLICT(version) DO NOTHING", {now()});
        if (!store_.scalar("SELECT 1 FROM schema_migrations WHERE version=8").isValid()) {
            store_.exec("CREATE TABLE IF NOT EXISTS notifications("
                        "id INTEGER PRIMARY KEY, incident_id BIGINT NOT NULL, channel INTEGER NOT NULL, "
                        "state TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0, "
                        "next_attempt TEXT NOT NULL, last_error TEXT DEFAULT '', created TEXT NOT NULL)");
            store_.exec("CREATE INDEX IF NOT EXISTS notifications_due ON notifications(state,next_attempt)");
            store_.exec("ALTER TABLE fleet_devices ADD COLUMN offline_alerted INTEGER NOT NULL DEFAULT 0");
            store_.exec("ALTER TABLE fleet_devices ADD COLUMN clock_skew_alerted TEXT DEFAULT ''");
            store_.exec("INSERT INTO meta(key,value) VALUES('notify.last_incident_id','0') ON CONFLICT(key) DO NOTHING");
            store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(8,?) ON CONFLICT(version) DO NOTHING",
                        {now()});
        }
        if (!store_.scalar("SELECT 1 FROM schema_migrations WHERE version=9").isValid()) {
            store_.exec("CREATE TABLE IF NOT EXISTS fleet_renewals("
                        "old_identity TEXT NOT NULL, new_identity TEXT PRIMARY KEY, "
                        "hostname TEXT NOT NULL, created TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0)");
            store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(9,?) ON CONFLICT(version) DO NOTHING",
                        {now()});
        }
        if (!store_.scalar("SELECT 1 FROM schema_migrations WHERE version=10").isValid()) {
            store_.exec("ALTER TABLE fleet_groups ADD COLUMN agent_update TEXT NOT NULL DEFAULT '{}'");
            store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(10,?) ON CONFLICT(version) DO NOTHING",
                        {now()});
        }
        if (!store_.scalar("SELECT 1 FROM schema_migrations WHERE version=11").isValid()) {
            store_.exec("CREATE TABLE IF NOT EXISTS discovered_hosts("
                        "ip TEXT PRIMARY KEY, mac TEXT NOT NULL DEFAULT '', "
                        "first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, seen_by TEXT NOT NULL DEFAULT '')");
            store_.exec("INSERT INTO meta(key,value) VALUES('discovery.started_at',?) ON CONFLICT(key) DO NOTHING",
                        {now()});
            store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(11,?) ON CONFLICT(version) DO NOTHING",
                        {now()});
        }
        if (!store_.scalar("SELECT 1 FROM schema_migrations WHERE version=15").isValid()) {
            store_.exec("CREATE TABLE IF NOT EXISTS blocked_ips("
                        "ip TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '', "
                        "incident_id BIGINT NOT NULL DEFAULT 0, created TEXT NOT NULL, "
                        "expires TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '')");
            store_.exec("CREATE TABLE IF NOT EXISTS endpoint_isolation("
                        "identity TEXT PRIMARY KEY, isolated INTEGER NOT NULL DEFAULT 0, "
                        "updated TEXT NOT NULL, expires TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '')");
            store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(15,?) ON CONFLICT(version) DO NOTHING",
                        {now()});
        }
    });
}
namespace {
int severityRank(const QString &s) {
    if (s == "critical")
        return 4;
    if (s == "high")
        return 3;
    if (s == "medium")
        return 2;
    if (s == "low")
        return 1;
    return 0;
}
} // namespace
bool Repository::isAdmin(const QString &identity) const {
    if (!fingerprintValid(identity))
        return false;
    const auto r = store_.rows("SELECT role FROM fleet_operators WHERE identity=? AND revoked=0", {identity});
    return !r.isEmpty() && r.first()["role"].toString() == "admin";
}
QJsonArray Repository::prepareNotifications(const QString &minSeverity, int channelCount, int ratePerMinute) {
    if (channelCount <= 0)
        return {};
    const int minRank = severityRank(minSeverity);
    const QString stamp = now();
    QJsonArray out;
    store_.atomic([&] {
        const qint64 lastId = store_.scalar("SELECT value FROM meta WHERE key='notify.last_incident_id'").toLongLong();
        const auto newIncs =
            store_.rows("SELECT id,severity FROM incidents WHERE id>? ORDER BY id ASC LIMIT 200", {lastId});
        qint64 maxId = lastId;
        for (const auto &inc : newIncs) {
            const qint64 iid = inc["id"].toLongLong();
            if (iid > maxId)
                maxId = iid;
            if (severityRank(inc["severity"].toString()) >= minRank) {
                for (int ch = 0; ch < channelCount; ++ch) {
                    store_.exec("INSERT INTO notifications(incident_id,channel,state,attempts,next_attempt,created) "
                                "VALUES(?,?,'queued',0,?,?)",
                                {iid, ch, stamp, stamp});
                }
            }
        }
        if (maxId > lastId) {
            store_.exec("INSERT INTO meta(key,value) VALUES('notify.last_incident_id',?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        {QString::number(maxId)});
        }
        const QString oneMinAgo = QDateTime::currentDateTimeUtc().addSecs(-60).toString(Qt::ISODateWithMs);
        const int sentRecent =
            store_.scalar("SELECT COUNT(*) FROM notifications WHERE state='sent' AND next_attempt>=?", {oneMinAgo})
                .toInt();
        const auto due = store_.rows(
            "SELECT n.id,n.incident_id,n.channel,n.attempts,i.time,i.title,i.host,i.severity,i.detection_id,i.tags "
            "FROM notifications n JOIN incidents i ON i.id=n.incident_id "
            "WHERE n.state='queued' AND n.next_attempt<=? ORDER BY n.id ASC LIMIT 64",
            {stamp});
        if (due.isEmpty())
            return;
        const int allowed = qMax(0, ratePerMinute - sentRecent);
        if (due.size() <= allowed) {
            for (const auto &r : due) {
                out.append(QJsonObject{
                    {"ids", QJsonArray{r["id"].toLongLong()}},
                    {"channel", r["channel"].toInt()},
                    {"incident", QJsonObject{{"id", r["incident_id"].toLongLong()},
                                             {"time", r["time"].toString()},
                                             {"title", r["title"].toString()},
                                             {"host", r["host"].toString()},
                                             {"severity", r["severity"].toString()},
                                             {"detection_id", r["detection_id"].toString()},
                                             {"tags", r["tags"].toString()}}}});
            }
            return;
        }
        const int individualCount = qMax(0, allowed - 1);
        for (int i = 0; i < individualCount && i < due.size(); ++i) {
            const auto &r = due[i];
            out.append(QJsonObject{
                {"ids", QJsonArray{r["id"].toLongLong()}},
                {"channel", r["channel"].toInt()},
                {"incident", QJsonObject{{"id", r["incident_id"].toLongLong()},
                                         {"time", r["time"].toString()},
                                         {"title", r["title"].toString()},
                                         {"host", r["host"].toString()},
                                         {"severity", r["severity"].toString()},
                                         {"detection_id", r["detection_id"].toString()},
                                         {"tags", r["tags"].toString()}}}});
        }
        QMap<int, QList<QVariantMap>> byChannel;
        for (int i = individualCount; i < due.size(); ++i)
            byChannel[due[i]["channel"].toInt()].append(due[i]);
        for (auto it = byChannel.begin(); it != byChannel.end(); ++it) {
            QJsonArray ids;
            QString maxSev = "info";
            for (const auto &r : it.value()) {
                ids.append(r["id"].toLongLong());
                if (severityRank(r["severity"].toString()) > severityRank(maxSev))
                    maxSev = r["severity"].toString();
            }
            const auto &first = it.value().first();
            const QString digestTitle =
                it.value().size() == 1
                    ? first["title"].toString()
                    : QString("Дайджест: ещё %1 инцидентов (первый: %2)")
                          .arg(it.value().size())
                          .arg(first["title"].toString().left(120));
            out.append(QJsonObject{
                {"ids", ids},
                {"channel", it.key()},
                {"incident", QJsonObject{{"id", first["incident_id"].toLongLong()},
                                         {"time", stamp},
                                         {"title", digestTitle},
                                         {"host", it.value().size() == 1 ? first["host"].toString() : QString("fleet")},
                                         {"severity", maxSev},
                                         {"detection_id", "digest"},
                                         {"tags", ""}}}});
        }
    });
    return out;
}
void Repository::recordNotificationResult(const QJsonArray &ids, bool ok, const QString &error) {
    if (ids.isEmpty())
        return;
    static const int kBackoffMinutes[] = {1, 5, 15, 60, 60, 60, 60, 60};
    const QString stamp = now();
    store_.atomic([&] {
        for (const auto &v : ids) {
            const qint64 nid = v.toInteger();
            if (ok) {
                store_.exec("UPDATE notifications SET state='sent',next_attempt=?,last_error='' WHERE id=?",
                            {stamp, nid});
            } else {
                const auto rows = store_.rows("SELECT attempts FROM notifications WHERE id=?", {nid});
                if (rows.isEmpty())
                    continue;
                const int nextAttempts = rows.first()["attempts"].toInt() + 1;
                if (nextAttempts >= 8) {
                    store_.exec("UPDATE notifications SET state='failed',attempts=?,last_error=? WHERE id=?",
                                {nextAttempts, error.left(512), nid});
                } else {
                    const int mins = kBackoffMinutes[qBound(0, nextAttempts - 1, 7)];
                    const QString nextAt =
                        QDateTime::currentDateTimeUtc().addSecs(mins * 60).toString(Qt::ISODateWithMs);
                    store_.exec("UPDATE notifications SET state='queued',attempts=?,next_attempt=?,last_error=? WHERE id=?",
                                {nextAttempts, nextAt, error.left(512), nid});
                }
            }
        }
    });
}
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
void Repository::ingestRadar(const QJsonArray &flows, const QJsonArray &alerts) {
    require(flows.size() <= 2000 && alerts.size() <= 256, "Radar batch too large");
    store_.atomic([&] {
        for (const auto &v : flows) {
            const auto r = v.toObject();
            store_.exec("INSERT INTO radar_flows(id,seen,sensor,source,destination,source_port,destination_port,protocol,packets,bytes) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET seen=excluded.seen,"
                        "packets=radar_flows.packets+excluded.packets,bytes=radar_flows.bytes+excluded.bytes",
                        {r["id"].toString(), r["seen"].toString(), r["sensor"].toString(), r["source"].toString(),
                         r["destination"].toString(), r["source_port"].toInt(), r["destination_port"].toInt(), r["protocol"].toInt(),
                         r["packets"].toInteger(), r["bytes"].toInteger()});
        }
    });
    for (const auto &v : alerts) {
        const auto a = v.toObject();
        Event e;
        e.source = "vpp-radar"; e.category = "network"; e.host = a["source"].toString(); e.ip = e.host;
        e.severity = a["kind"].toString() == "scan" ? "high" : "medium";
        e.message = a["message"].toString(); e.raw = a;
        store_.ingest(e);
    }
    for (const auto &v : flows)
        observeHost(v.toObject()["source"].toString(), {}, "radar");
    retainRadar();
}
void Repository::observeHost(const QString &rawIp, const QString &mac, const QString &seenBy) {
    const QHostAddress addr(rawIp.trimmed());
    if (addr.isNull() || addr.isLoopback() || addr.isMulticast() || addr.isLinkLocal())
        return;
    const QString ip = addr.toString();
    const QString cleanMac = mac.trimmed().isEmpty() ? QStringLiteral("") : mac.trimmed().toLower().left(32);
    const QString cleanSeen = seenBy.isEmpty() ? QStringLiteral("") : seenBy.left(128);
    const QString stamp = now();
    const auto existing = store_.rows("SELECT ip FROM discovered_hosts WHERE ip=?", {ip});
    if (!existing.isEmpty()) {
        store_.exec("UPDATE discovered_hosts SET last_seen=?,seen_by=?,mac=CASE WHEN ?='' THEN mac ELSE ? END WHERE ip=?",
                    {stamp, cleanSeen, cleanMac, cleanMac, ip});
        return;
    }
    store_.exec("INSERT INTO discovered_hosts(ip,mac,first_seen,last_seen,seen_by) VALUES(?,?,?,?,?) "
                "ON CONFLICT(ip) DO NOTHING",
                {ip, cleanMac, stamp, stamp, cleanSeen});
    if (!discoveryConfig_.value("alert_new_hosts").toBool(true))
        return;
    const int learningHours = qMax(0, discoveryConfig_.value("learning_hours").toInt(24));
    bool alertNow = (learningHours == 0);
    if (!alertNow) {
        const auto started =
            QDateTime::fromString(store_.scalar("SELECT value FROM meta WHERE key='discovery.started_at'").toString(),
                                  Qt::ISODateWithMs);
        if (started.isValid() && started.addSecs(qint64(learningHours) * 3600) <= QDateTime::currentDateTimeUtc())
            alertNow = true;
    }
    if (alertNow) {
        Event e;
        e.source = "Sentinel Discovery";
        e.host = ip;
        e.ip = ip;
        e.category = "fleet.discovery";
        e.severity = "medium";
        e.message = QString("Обнаружен новый узел %1 (MAC %2, источник %3)")
                        .arg(ip, cleanMac.isEmpty() ? QString("-") : cleanMac, seenBy);
        e.fields = {{"event.action", "discovery.new_host"}, {"source.ip", ip}};
        store_.ingest(e);
    }
}
void Repository::retainRadar() {
    store_.exec("DELETE FROM radar_flows WHERE seen<?", {QDateTime::currentDateTimeUtc().addDays(-1).toString(Qt::ISODateWithMs)});
    const auto excess = store_.scalar("SELECT COUNT(*) FROM radar_flows").toLongLong() - 100000;
    if (excess > 0)
        store_.exec("DELETE FROM radar_flows WHERE id IN (SELECT id FROM radar_flows ORDER BY seen,id LIMIT ?)", {excess});
}
void Repository::addOperator(const QString &id, const QString &name, const QString &role) {
    require(fingerprintValid(id) && !name.isEmpty() && name.size() <= 128 &&
                QStringList{"analyst", "admin", "auditor"}.contains(role),
            "Invalid operator");
    require(!store_.scalar("SELECT identity FROM fleet_devices WHERE identity=?", {id}).isValid(),
            "Device certificate cannot be an operator");
    store_.atomic([&] {
        store_.exec("INSERT INTO fleet_operators(identity,name,role) VALUES(?,?,?) ON CONFLICT(identity) DO "
                    "UPDATE SET name=excluded.name,role=excluded.role,revoked=0",
                    {id, name, role});
        audit("local-bootstrap", "operator.provision", {{"identity", id}, {"name", name}, {"role", role}});
    });
}
void Repository::audit(const QString &identity, const QString &action, const QJsonObject &detail) {
    store_.audit("fleet." + action, json({{"actor", identity}, {"detail", detail}}));
}
QJsonObject Repository::policy(const QString &group) const {
    auto r = store_.rows("SELECT name,revision,policy FROM fleet_groups WHERE name=?", {group});
    require(!r.isEmpty(), "Group not found");
    auto pol = QJsonDocument::fromJson(r[0]["policy"].toString().toUtf8()).object();
    QString token = group + ":" + r[0]["revision"].toString();
    const auto blocks = store_.rows(
        "SELECT ip,reason FROM blocked_ips WHERE expires='' OR expires>? ORDER BY ip", {now()});
    if (!blocks.isEmpty()) {
        auto fw = pol.value("firewall").toObject();
        auto rules = fw.value("rules").toArray();
        QByteArray blockMaterial;
        QJsonArray injected;
        for (const auto &b : blocks) {
            const QString ip = b["ip"].toString();
            blockMaterial += ip.toUtf8() + "|";
            injected.append(QJsonObject{{"name", "SOAR block in " + ip},
                                        {"direction", "input"},
                                        {"protocol", "any"},
                                        {"source", ip},
                                        {"destination", "any"},
                                        {"port", 0},
                                        {"action", "drop"},
                                        {"enabled", true}});
            injected.append(QJsonObject{{"name", "SOAR block out " + ip},
                                        {"direction", "output"},
                                        {"protocol", "any"},
                                        {"source", "any"},
                                        {"destination", ip},
                                        {"port", 0},
                                        {"action", "drop"},
                                        {"enabled", true}});
        }
        for (const auto &existing : rules)
            injected.append(existing);
        fw["rules"] = injected;
        pol["firewall"] = fw;
        token += ":b" + digest(blockMaterial).left(8);
    }
    return {{"group", group}, {"revision", r[0]["revision"].toInt()}, {"token", token}, {"policy", pol}};
}

QJsonObject Repository::monitoringSnapshot() const {
    const auto since = QDateTime::currentDateTimeUtc().addDays(-1).toString(Qt::ISODateWithMs);
    const auto onlineSince = QDateTime::currentDateTimeUtc().addSecs(-90).toString(Qt::ISODateWithMs);
    // Every label exposed by MetricsRegistry is fixed in source. Host names,
    // certificate fingerprints, messages and arbitrary group names are never
    // exported, avoiding both secret leakage and unbounded Prometheus series.
    return {
        {"devices_active", store_.scalar("SELECT COUNT(*) FROM fleet_devices WHERE revoked=0").toDouble()},
        {"devices_online",
         store_.scalar("SELECT COUNT(*) FROM fleet_devices WHERE revoked=0 AND last_seen>?", {onlineSince})
             .toDouble()},
        {"devices_revoked", store_.scalar("SELECT COUNT(*) FROM fleet_devices WHERE revoked<>0").toDouble()},
        {"events", store_.scalar("SELECT COUNT(*) FROM events").toDouble()},
        {"events_24h", store_.scalar("SELECT COUNT(*) FROM events WHERE received>?", {since}).toDouble()},
        {"incidents_open", store_.scalar("SELECT COUNT(*) FROM incidents WHERE status='open'").toDouble()},
        {"incidents_investigating",
         store_.scalar("SELECT COUNT(*) FROM incidents WHERE status='investigating'").toDouble()},
        {"incidents_resolved",
         store_.scalar("SELECT COUNT(*) FROM incidents WHERE status='resolved'").toDouble()},
        {"incidents_false_positive",
         store_.scalar("SELECT COUNT(*) FROM incidents WHERE status='false_positive'").toDouble()},
        {"commands_queued",
         store_.scalar("SELECT COUNT(*) FROM fleet_commands WHERE state='queued'").toDouble()},
        {"commands_complete",
         store_.scalar("SELECT COUNT(*) FROM fleet_commands WHERE state='complete'").toDouble()},
        {"deliveries", store_.scalar("SELECT COUNT(*) FROM deliveries").toDouble()},
        {"groups", store_.scalar("SELECT COUNT(*) FROM fleet_groups").toDouble()},
        {"operators", store_.scalar("SELECT COUNT(*) FROM fleet_operators WHERE revoked=0").toDouble()}};
}

QJsonObject Repository::enroll(const QString &id, const QJsonObject &p) {
    auto device = store_.rows("SELECT revoked FROM fleet_devices WHERE identity=?", {id});
    if (!device.isEmpty()) {
        require(!device[0]["revoked"].toBool(), "Device revoked");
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
    store_.atomic([&] {
        // Conditional UPDATE RETURNING makes a token single-use, even across server processes.
        const auto rows = store_.rows("UPDATE fleet_enrollments SET used=1 WHERE token_hash=? AND identity=? "
                                      "AND used=0 AND expires>? RETURNING group_name",
                                      {digest(token.toUtf8()), id, now()});
        require(!rows.isEmpty(), "Enrollment denied: token expired, used or bound to another certificate");
        store_.exec("INSERT INTO fleet_devices(identity,hostname,platform,group_name,enrolled,last_seen) "
                    "VALUES(?,?,?,?,?,?)",
                    {id, host, platform, rows[0]["group_name"], now(), now()});
        audit(id, "device.enroll", {{"hostname", host}, {"platform", platform}});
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
                        "revoked,health,offline_alerted,clock_skew_alerted) VALUES(?,?,?,?,?,?,0,?,0,?)",
                        {id, oldDev["hostname"], oldDev["platform"], oldDev["group_name"], oldDev["enrolled"],
                         now(), oldDev["health"], oldDev["clock_skew_alerted"]});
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
                                "AND state='queued' RETURNING id",
                                {json(result), result["id"].toString(), id});
        if (!rows.isEmpty())
            audit(id, "command.result", result);
    }
    store_.exec("UPDATE fleet_devices SET last_seen=?,health=?,offline_alerted=0 WHERE identity=?",
                {now(), json(health), id});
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
        for (int i = 0; i < qMin(32, int(addresses.size())); ++i) {
            const QHostAddress address(addresses[i].toString());
            if (address.isNull() || address.isLoopback() || address.isMulticast() || address.isLinkLocal()) continue;
            store_.exec("INSERT INTO fleet_device_addresses(identity,address) VALUES(?,?) ON CONFLICT(identity,address) DO NOTHING",
                        {id, address.toString()});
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
    const auto devices = store_.rows("SELECT group_name,platform FROM fleet_devices WHERE identity=? AND revoked=0", {id});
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
QJsonObject Repository::dispatch(const QString &id, const QString &method, const QJsonObject &p) {
    require(fingerprintValid(id), "Invalid peer identity");
    if (method == "agent.enroll")
        return enroll(id, p);
    if (method == "agent.poll")
        return poll(id, p);
    if (method == "agent.renew")
        return renew(id);
    if (method == "agent.update_chunk")
        return updateChunk(id, p);
    auto operators =
        store_.rows("SELECT name,role FROM fleet_operators WHERE identity=? AND revoked=0", {id});
    require(!operators.isEmpty(), "Operator access denied");
    const auto role = operators[0]["role"].toString();
    return dispatchAuthorized(id, role, operators[0]["name"].toString(), method, p);
}

QJsonObject Repository::dispatchLocalAdmin(const QString &method, const QJsonObject &p) {
    require(!method.startsWith("agent."), "Agent RPC not available in local console");
    return dispatchAuthorized(QStringLiteral("local-console"), QStringLiteral("admin"),
                              QStringLiteral("Локальная панель"), method, p);
}

QJsonObject Repository::dispatchAuthorized(const QString &id, const QString &role, const QString &name,
                                             const QString &method, const QJsonObject &p) {
    const QStringList readMethods{"session",          "devices.list",     "groups.list",      "policies.get",
                                  "events.list",      "incidents.list",   "incidents.comments", "incidents.timeline",
                                  "rules.list",       "audit.list",       "audit.verify",     "commands.list",
                                  "overview",         "incidents.update", "incidents.assign", "incidents.comment",
                                  "assets.list",      "assets.update",    "blocks.list",      "sequences.list",
                                  "commands.isolate", "commands.unisolate", "commands.triage", "commands.block_ip",
                                  "commands.unblock_ip", "radar.flows",   "radar.top",        "detections.list",
                                  "detections.test",  "notifications.list", "updates.list",   "discovery.list",
                                  "ioc.list"};
    const QStringList analystWriteMethods{"incidents.update",   "incidents.assign",  "incidents.comment",
                                          "assets.update",      "commands.isolate",  "commands.unisolate",
                                          "commands.triage",    "commands.block_ip", "commands.unblock_ip"};
    require(role == "admin" || (role == "analyst" && readMethods.contains(method)) ||
                (role == "auditor" && readMethods.contains(method) && !analystWriteMethods.contains(method)),
            "Operator role required");
    if (method == "session")
        return {{"name", name}, {"role", role}, {"identity", id}};
    if (method == "overview") {
        const auto activeSince = QDateTime::currentDateTimeUtc().addDays(-1).toString(Qt::ISODateWithMs);
        const int discovered = store_.scalar("SELECT COUNT(*) FROM discovered_hosts").toInt();
        const int managedDisc = store_.scalar(
            "SELECT COUNT(DISTINCT h.ip) FROM discovered_hosts h "
            "JOIN fleet_device_addresses a ON a.address=h.ip "
            "JOIN fleet_devices d ON d.identity=a.identity "
            "WHERE d.revoked=0 AND d.last_seen>?",
            {activeSince}).toInt();
        const int unmanaged = qMax(0, discovered - managedDisc);
        const int coverage = discovered > 0 ? int(qRound(100.0 * managedDisc / discovered)) : 100;
        return {
            {"devices", store_.scalar("SELECT COUNT(*) FROM fleet_devices WHERE revoked=0").toInt()},
            {"online", store_
                           .scalar("SELECT COUNT(*) FROM fleet_devices WHERE revoked=0 AND last_seen>?",
                                   {QDateTime::currentDateTimeUtc().addSecs(-90).toString(Qt::ISODateWithMs)})
                           .toInt()},
            {"events", store_
                           .scalar("SELECT COUNT(*) FROM events WHERE received>?", {activeSince})
                           .toDouble()},
            {"incidents",
             store_.scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('open','investigating')")
                 .toInt()},
            {"discovered", discovered},
            {"unmanaged", unmanaged},
            {"coverage_percent", coverage}};
    }
    if (method == "discovery.list") {
        const auto activeSince = QDateTime::currentDateTimeUtc().addDays(-1).toString(Qt::ISODateWithMs);
        const QString filter = p.value("filter").toString("all");
        const auto rows = store_.rows("SELECT * FROM discovered_hosts ORDER BY last_seen DESC LIMIT 500");
        QJsonArray out;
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
            out.append(obj);
        }
        return {{"rows", out}};
    }
    const int offset = qBound(0, p["offset"].toInt(), 10000000);
    const int limit = qBound(1, p["limit"].toInt(50), method == "events.list" ? 500 : 100);
    if (method == "radar.flows") {
        const auto search = "%" + p["search"].toString().left(128) + "%";
        auto rows = store_.rows("SELECT * FROM radar_flows WHERE source LIKE ? OR destination LIKE ? "
                               "ORDER BY seen DESC,id DESC LIMIT ? OFFSET ?", {search, search, limit, offset});
        const auto since = QDateTime::currentDateTimeUtc().addSecs(-90).toString(Qt::ISODateWithMs);
        for (auto &row : rows) {
            const auto candidates = store_.rows("SELECT d.hostname FROM fleet_device_addresses a JOIN fleet_devices d ON d.identity=a.identity "
                                                "WHERE a.address=? AND d.revoked=0 AND d.last_seen>? LIMIT 2", {row["source"], since});
            // Correlation hint only: a signed agent report is not proof of packet origin.
            row["reported_device"] = candidates.size() == 1 ? candidates[0]["hostname"].toString() : QString();
        }
        return {{"rows", records(rows)}};
    }
    if (method == "radar.top")
        return {{"rows", records(store_.rows("SELECT source,SUM(bytes) AS bytes,SUM(packets) AS packets,COUNT(*) AS flows "
                                            "FROM radar_flows WHERE seen>? GROUP BY source ORDER BY SUM(bytes) DESC LIMIT 20",
                                            {QDateTime::currentDateTimeUtc().addSecs(-300).toString(Qt::ISODateWithMs)}))}};
    if (method == "devices.list")
        return {{"rows", records(store_.rows(
                             "SELECT * FROM fleet_devices ORDER BY hostname,identity LIMIT ? OFFSET ?",
                             {limit, offset}))}};
    if (method == "groups.list")
        return {
            {"rows", records(store_.rows("SELECT name,revision FROM fleet_groups ORDER BY name LIMIT 500"))}};
    if (method == "policies.get")
        return policy(p["group"].toString("default"));
    if (method == "events.list") {
        QString where = " WHERE 1=1";
        QVariantList args;
        const auto search = p["search"].toString().left(256);
        if (!search.isEmpty()) {
            where += " AND (LOWER(message) LIKE ? OR LOWER(host) LIKE ?)";
            args << "%" + search.toLower() + "%" << "%" + search.toLower() + "%";
        }
        auto addEq = [&](const QString &param, const QString &col) {
            const auto val = p[param].toString().trimmed();
            if (!val.isEmpty()) {
                where += " AND " + col + "=?";
                args << val.left(256);
            }
        };
        addEq("severity", "severity");
        addEq("host", "host");
        addEq("source", "source");
        addEq("category", "category");
        addEq("event_code", "event_code");
        addEq("user", "user_name");
        addEq("ip", "ip");
        if (!p["since"].toString().trimmed().isEmpty()) {
            where += " AND time>=?";
            args << p["since"].toString().trimmed().left(64);
        }
        if (!p["until"].toString().trimmed().isEmpty()) {
            where += " AND time<=?";
            args << p["until"].toString().trimmed().left(64);
        }
        args << limit << offset;
        return {{"rows",
                 records(store_.rows("SELECT id,time,host,source,category,severity,event_code,user_name,outcome,message,ip FROM events" +
                                         where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                                     args))}};
    }
    if (method == "incidents.list")
        return {{"rows", records(store_.rows("SELECT * FROM incidents ORDER BY id DESC LIMIT ? OFFSET ?",
                                             {limit, offset}))}};
    if (method == "audit.list")
        return {{"rows", records(store_.rows("SELECT * FROM audit ORDER BY id DESC LIMIT ? OFFSET ?",
                                             {limit, offset}))}};
    if (method == "audit.verify")
        return store_.verifyAuditChain();
    if (method == "rules.list")
        return {{"rows", records(store_.rows("SELECT * FROM rules ORDER BY id LIMIT 500"))}};
    if (method == "detections.list") {
        auto rows = store_.rows(
            "SELECT id,title,level,enabled,builtin,body,updated FROM detection_rules ORDER BY builtin DESC,id LIMIT ? OFFSET ?",
            {limit, offset});
        QJsonArray out;
        for (const auto &r : rows) {
            auto obj = QJsonObject::fromVariantMap(r);
            const auto bodyObj = QJsonDocument::fromJson(r["body"].toString().toUtf8()).object();
            QStringList tags;
            for (const auto &t : bodyObj.value("tags").toArray())
                tags << t.toString();
            obj["tags"] = tags.join(", ");
            obj["body"] = bodyObj;
            out.append(obj);
        }
        return {{"rows", out}};
    }
    if (method == "detections.test") {
        const auto ruleObj = p.value("rule").toObject();
        QString err;
        const auto compiled = DetectionRule::compile(ruleObj, &err);
        if (!err.isEmpty())
            return {{"compiled", false}, {"matched", false}, {"reason", err}};
        const auto evBytes = QJsonDocument(p.value("event").toObject()).toJson(QJsonDocument::Compact);
        auto ev = Collector::parse(evBytes);
        normalize(ev);
        QString reason;
        const bool m = compiled.matches(ev, &reason);
        return {{"compiled", true}, {"matched", m}, {"reason", reason}, {"group_key", compiled.groupKey(ev)}};
    }
    if (method == "commands.list")
        return {{"rows",
                 records(store_.rows("SELECT * FROM fleet_commands ORDER BY created DESC LIMIT ? OFFSET ?",
                                     {limit, offset}))}};
    if (method == "notifications.list")
        return {{"rows",
                 records(store_.rows(
                     "SELECT n.id,n.incident_id,n.channel,n.state,n.attempts,n.next_attempt,n.last_error,"
                     "n.created,i.title,i.severity,i.host FROM notifications n "
                     "LEFT JOIN incidents i ON i.id=n.incident_id ORDER BY n.id DESC LIMIT ? OFFSET ?",
                     {limit, offset}))}};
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
            store_.exec(
                "INSERT INTO fleet_enrollments(token_hash,identity,group_name,expires) VALUES(?,?,?,?)",
                {digest(token.toUtf8()), target, group, expires});
            audit(id, method, {{"identity", target}, {"group", group}, {"expires", expires}});
        });
        return {{"token", token}, {"expires", expires}};
    }
    if (method == "groups.create") {
        const auto group = p["group"].toString();
        require(QRegularExpression("^[a-zA-Z0-9_-]{1,64}$").match(group).hasMatch(),
                "Group name: 1–64 letters, digits, '-' or '_'");
        store_.atomic([&] {
            store_.exec("INSERT INTO fleet_groups(name,policy) VALUES(?,?)",
                        {group, json(defaultEndpointPolicy())});
            audit(id, method, p);
        });
        return {{"group", group}};
    }
    if (method == "policies.set") {
        const auto group = p["group"].toString();
        auto value = p["policy"].toObject();
        auto error = validateEndpointPolicy(value);
        require(error.isEmpty(), error);
        require(json(value).size() < 256 * 1024, "Policy too large");
        store_.atomic([&] {
            auto r = store_.rows("UPDATE fleet_groups SET revision=revision+1,policy=? WHERE name=? AND "
                                 "revision=? RETURNING revision",
                                 {json(value), group, p["expected_revision"].toInt(-1)});
            require(!r.isEmpty(), "Policy changed by another administrator; reload before saving");
            audit(id, method,
                  {{"group", group},
                   {"revision", r[0]["revision"].toInt()},
                   {"sha256", digest(json(value).toUtf8())}});
        });
        return policy(group);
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
        return {{"updated", true}};
    }
    if (method == "commands.scan" || method == "commands.isolate" ||
        method == "commands.unisolate" || method == "commands.triage") {
        auto device = p["identity"].toString();
        require(store_.scalar("SELECT identity FROM fleet_devices WHERE identity=? AND revoked=0", {device})
                    .isValid(),
                "Device unavailable");
        require(
            store_.scalar("SELECT COUNT(*) FROM fleet_commands WHERE device=? AND state='queued'", {device})
                    .toInt() < 8,
            "Device already has pending commands");
        const QString kind = method.section('.', 1, 1);
        QJsonObject payload;
        if (kind == "isolate" || kind == "unisolate") {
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
            store_.exec(
                "INSERT INTO fleet_commands(id,device,kind,payload,created) VALUES(?,?,?,?,?)",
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
        return {{"id", command}, {"kind", kind}};
    }
    if (method == "commands.block_ip") {
        const QHostAddress addr(p["ip"].toString().trimmed());
        require(!addr.isNull() && !addr.isLoopback() && !addr.isMulticast() && !addr.isLinkLocal() &&
                    addr != QHostAddress(QHostAddress::AnyIPv4) &&
                    addr != QHostAddress(QHostAddress::AnyIPv6),
                "Valid non-local IP address required");
        const int ttlMins = qBound(1, p.value("ttl_minutes").toInt(60), 43200);
        const QString ipNorm = addr.toString();
        const QString expires =
            QDateTime::currentDateTimeUtc().addSecs(qint64(ttlMins) * 60).toString(Qt::ISODateWithMs);
        const QString reason = p["reason"].toString().left(256);
        const qint64 incId = p["incident_id"].toInteger(0);
        store_.atomic([&] {
            store_.exec("DELETE FROM blocked_ips WHERE expires!='' AND expires<=?", {now()});
            store_.exec(
                "INSERT INTO blocked_ips(ip,reason,incident_id,created,expires,created_by) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason,incident_id=excluded.incident_id,"
                "created=excluded.created,expires=excluded.expires,created_by=excluded.created_by",
                {ipNorm, reason, incId, now(), expires, id});
            audit(id, method, {{"ip", ipNorm}, {"expires", expires}, {"reason", reason}});
        });
        return {{"blocked", true}, {"ip", ipNorm}, {"expires", expires}};
    }
    if (method == "commands.unblock_ip") {
        const QString ipNorm = QHostAddress(p["ip"].toString().trimmed()).toString();
        require(!ipNorm.isEmpty(), "Valid IP address required");
        store_.atomic([&] {
            store_.exec("DELETE FROM blocked_ips WHERE ip=?", {ipNorm});
            audit(id, method, {{"ip", ipNorm}});
        });
        return {{"unblocked", true}, {"ip", ipNorm}};
    }
    if (method == "blocks.list") {
        store_.exec("DELETE FROM blocked_ips WHERE expires!='' AND expires<=?", {now()});
        return {{"rows", records(store_.rows("SELECT * FROM blocked_ips ORDER BY created DESC LIMIT ? OFFSET ?",
                                             {limit, offset}))}};
    }
    if (method == "assets.list") {
        const QString search = "%" + p["search"].toString().trimmed().left(128).toLower() + "%";
        return {{"rows", records(store_.rows(
                             "SELECT host,ip,last_seen,source,criticality,owner,tags,last_user "
                             "FROM assets WHERE LOWER(host) LIKE ? OR ip LIKE ? OR LOWER(tags) LIKE ? "
                             "ORDER BY last_seen DESC LIMIT ? OFFSET ?",
                             {search, search, search, limit, offset}))}};
    }
    if (method == "assets.update") {
        const QString host = p["host"].toString().trimmed().left(256);
        const QString crit = p["criticality"].toString("medium").trimmed().toLower();
        require(!host.isEmpty(), "host required");
        require(QStringList{"low", "medium", "high", "critical"}.contains(crit), "Invalid criticality");
        const QString owner = p["owner"].toString().trimmed().left(128);
        const QString tags = p["tags"].toString().trimmed().left(256);
        store_.atomic([&] {
            const auto rows = store_.rows(
                "UPDATE assets SET criticality=?,owner=?,tags=? WHERE host=? RETURNING host",
                {crit, owner, tags, host});
            require(!rows.isEmpty(), "Asset not found");
            audit(id, method, {{"host", host}, {"criticality", crit}, {"owner", owner}, {"tags", tags}});
        });
        return {{"updated", true}};
    }
    if (method == "incidents.update") {
        const auto status = p["status"].toString();
        require(QStringList{"open", "investigating", "resolved", "false_positive"}.contains(status),
                "Invalid incident status");
        store_.atomic([&] {
            auto rows = store_.rows("UPDATE incidents SET status=?,note=?,updated_at=? WHERE id=? RETURNING id",
                                    {status, p["note"].toString().left(4096), now(), p["id"].toVariant()});
            require(!rows.isEmpty(), "Incident not found");
            audit(id, method, p);
        });
        store_.invalidateRules();
        return {{"updated", true}};
    }
    if (method == "incidents.assign") {
        const qint64 incId = p["id"].toInteger(0);
        const QString assignee = p["assignee"].toString().trimmed().left(128);
        require(incId > 0, "Incident id required");
        store_.atomic([&] {
            auto rows = store_.rows("UPDATE incidents SET assignee=?,updated_at=? WHERE id=? RETURNING id",
                                    {assignee, now(), incId});
            require(!rows.isEmpty(), "Incident not found");
            audit(id, method, {{"id", incId}, {"assignee", assignee}});
        });
        return {{"assigned", true}, {"assignee", assignee}};
    }
    if (method == "incidents.comment") {
        const qint64 incId = p["id"].toInteger(0);
        const QString comment = p["comment"].toString().trimmed().left(4096);
        require(incId > 0 && !comment.isEmpty(), "Incident id and comment required");
        require(store_.scalar("SELECT 1 FROM incidents WHERE id=?", {incId}).isValid(), "Incident not found");
        const QString author = name;
        store_.atomic([&] {
            store_.exec("INSERT INTO incident_comments(incident_id,author,created,comment) VALUES(?,?,?,?)",
                        {incId, author, now(), comment});
            store_.exec("UPDATE incidents SET updated_at=? WHERE id=?", {now(), incId});
            audit(id, method, {{"id", incId}, {"author", author}});
        });
        return {{"commented", true}};
    }
    if (method == "incidents.comments") {
        const qint64 incId = p["id"].toInteger(0);
        require(incId > 0, "Incident id required");
        return {{"rows", records(store_.rows(
                             "SELECT id,incident_id,author,created,comment FROM incident_comments "
                             "WHERE incident_id=? ORDER BY id ASC LIMIT 200",
                             {incId}))}};
    }
    if (method == "incidents.timeline") {
        const qint64 incId = p["id"].toInteger(0);
        const int winMins = qBound(1, p.value("window_minutes").toInt(15), 1440);
        require(incId > 0, "Incident id required");
        const auto incRows = store_.rows("SELECT time,host,event_id FROM incidents WHERE id=?", {incId});
        require(!incRows.isEmpty(), "Incident not found");
        const QString incHost = incRows.first()["host"].toString();
        QDateTime pivot = QDateTime::fromString(incRows.first()["time"].toString(), Qt::ISODateWithMs);
        if (!pivot.isValid())
            pivot = QDateTime::currentDateTimeUtc();
        const QString tFrom = pivot.addSecs(-qint64(winMins) * 60).toString(Qt::ISODateWithMs);
        const QString tTo = pivot.addSecs(qint64(winMins) * 60).toString(Qt::ISODateWithMs);
        QString user;
        QString ip;
        if (incRows.first()["event_id"].toLongLong() > 0) {
            const auto ev = store_.rows("SELECT user_name,ip FROM events WHERE id=?",
                                        {incRows.first()["event_id"]}).value(0);
            user = ev["user_name"].toString();
            ip = ev["ip"].toString();
        }
        QString sql = "SELECT id,time,host,source,category,severity,event_code,user_name,outcome,message,ip "
                      "FROM events WHERE time>=? AND time<=? AND (host=?";
        QVariantList args{tFrom, tTo, incHost};
        if (!ip.isEmpty()) {
            sql += " OR ip=?";
            args << ip;
        }
        if (!user.isEmpty()) {
            sql += " OR user_name=?";
            args << user;
        }
        sql += ") ORDER BY time ASC, id ASC LIMIT 200";
        return {{"rows", records(store_.rows(sql, args))}, {"pivot", pivot.toString(Qt::ISODateWithMs)}};
    }
    if (method == "sequences.list") {
        auto rows = store_.rows(
            "SELECT id,title,level,enabled,builtin,body,updated FROM sequence_rules ORDER BY builtin DESC,id LIMIT ? OFFSET ?",
            {limit, offset});
        QJsonArray out;
        for (const auto &r : rows) {
            auto obj = QJsonObject::fromVariantMap(r);
            obj["body"] = QJsonDocument::fromJson(r["body"].toString().toUtf8()).object();
            out.append(obj);
        }
        return {{"rows", out}};
    }
    if (method == "sequences.toggle") {
        const QString sid = p["id"].toString().trimmed();
        const int en = p["enabled"].toBool(true) ? 1 : 0;
        require(!sid.isEmpty(), "Sequence rule id required");
        store_.atomic([&] {
            auto rows = store_.rows(
                "UPDATE sequence_rules SET enabled=?,updated=? WHERE id=? RETURNING id", {en, now(), sid});
            require(!rows.isEmpty(), "Sequence rule not found");
            store_.exec("INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        {uuid()});
            audit(id, method, {{"id", sid}, {"enabled", en == 1}});
        });
        store_.invalidateRules();
        return {{"id", sid}, {"enabled", en == 1}};
    }
    if (method == "sequences.save") {
        const auto ruleObj = p.value("rule").toObject();
        QString err;
        const auto compiled = SequenceRule::compile(ruleObj, &err);
        require(err.isEmpty(), err);
        const QString body = QString::fromUtf8(QJsonDocument(ruleObj).toJson(QJsonDocument::Compact));
        store_.atomic([&] {
            store_.exec(
                "INSERT INTO sequence_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,1,0,?,?) "
                "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,body=excluded.body,updated=excluded.updated",
                {compiled.id, compiled.title, compiled.level, body, now()});
            store_.exec("INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        {uuid()});
            audit(id, method, {{"id", compiled.id}, {"title", compiled.title}});
        });
        store_.invalidateRules();
        return {{"saved", true}, {"id", compiled.id}};
    }
    if (method == "rules.save") {
        require(!p["name"].toString().trimmed().isEmpty() && !p["pattern"].toString().isEmpty() &&
                    p["pattern"].toString().size() <= 256,
                "Rule name and pattern required");
        require(p["threshold"].toInt() > 0 && p["threshold"].toInt() <= 10000 &&
                    p["window_seconds"].toInt() > 0 && p["window_seconds"].toInt() <= 86400,
                "Invalid rule bounds");
        require(QStringList{"info", "low", "medium", "high", "critical"}.contains(p["severity"].toString()),
                "Invalid severity");
        store_.atomic([&] {
            QVariantList args{p["name"].toString().left(128), p["pattern"].toString(),
                              p["threshold"].toInt(),         p["window_seconds"].toInt(),
                              p["severity"].toString(),       p["enabled"].toBool(true) ? 1 : 0};
            if (p["id"].toInt() > 0) {
                args << p["id"].toInt();
                store_.exec("UPDATE rules SET "
                            "name=?,pattern=?,threshold=?,window_seconds=?,severity=?,enabled=? WHERE id=?",
                            args);
            } else
                store_.exec("INSERT INTO rules(name,pattern,threshold,window_seconds,severity,enabled) "
                            "VALUES(?,?,?,?,?,?)",
                            args);
            audit(id, method, p);
        });
        store_.invalidateRules();
        return {{"updated", true}};
    }
    if (method == "detections.save") {
        const auto ruleObj = p.contains("rule") ? p.value("rule").toObject() : p;
        QString err;
        const auto compiled = DetectionRule::compile(ruleObj, &err);
        require(err.isEmpty(), err);
        const auto existing = store_.rows("SELECT builtin FROM detection_rules WHERE id=?", {compiled.id});
        require(existing.isEmpty() || existing.first()["builtin"].toInt() == 0,
                "Builtin detection rules cannot be modified; use detections.toggle");
        const auto body = json(ruleObj);
        require(body.size() <= 65536, "Detection rule too large");
        const int enabled = p.value("enabled").toBool(true) ? 1 : 0;
        store_.atomic([&] {
            store_.exec("INSERT INTO detection_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,?,0,?,?) "
                        "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,"
                        "enabled=excluded.enabled,body=excluded.body,updated=excluded.updated",
                        {compiled.id, compiled.title, compiled.level, enabled, body, now()});
            store_.exec("INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        {uuid()});
            audit(id, method, {{"id", compiled.id}, {"title", compiled.title}, {"level", compiled.level}});
        });
        store_.invalidateRules();
        return {{"saved", true}, {"id", compiled.id}};
    }
    if (method == "detections.toggle") {
        const auto ruleId = p.value("id").toString();
        require(!ruleId.isEmpty() && p.contains("enabled"), "Rule id and enabled flag required");
        const int enabled = p.value("enabled").toBool() ? 1 : 0;
        store_.atomic([&] {
            const auto r = store_.rows("UPDATE detection_rules SET enabled=?,updated=? WHERE id=? RETURNING id",
                                       {enabled, now(), ruleId});
            require(!r.isEmpty(), "Detection rule not found");
            store_.exec("INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        {uuid()});
            audit(id, method, {{"id", ruleId}, {"enabled", bool(enabled)}});
        });
        store_.invalidateRules();
        return {{"id", ruleId}, {"enabled", bool(enabled)}};
    }
    if (method == "detections.delete") {
        const auto ruleId = p.value("id").toString();
        require(!ruleId.isEmpty(), "Rule id required");
        store_.atomic([&] {
            const auto existing = store_.rows("SELECT builtin FROM detection_rules WHERE id=?", {ruleId});
            require(!existing.isEmpty(), "Detection rule not found");
            require(existing.first()["builtin"].toInt() == 0, "Builtin detection rules cannot be deleted");
            store_.exec("DELETE FROM detection_rules WHERE id=?", {ruleId});
            store_.exec("INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        {uuid()});
            audit(id, method, {{"id", ruleId}});
        });
        store_.invalidateRules();
        return {{"deleted", true}, {"id", ruleId}};
    }
    if (method == "detections.import") {
        const auto arr = p.value("rules").toArray();
        require(arr.size() <= 500, "Too many rules in import batch (max 500)");
        QJsonArray errors;
        int imported = 0;
        store_.atomic([&] {
            for (int i = 0; i < arr.size(); ++i) {
                const auto obj = arr[i].toObject();
                QString err;
                const auto compiled = DetectionRule::compile(obj, &err);
                if (!err.isEmpty()) {
                    errors.append(QJsonObject{{"index", i}, {"id", obj.value("id")}, {"error", err}});
                    continue;
                }
                const auto existing = store_.rows("SELECT builtin FROM detection_rules WHERE id=?", {compiled.id});
                if (!existing.isEmpty() && existing.first()["builtin"].toInt() != 0) {
                    errors.append(QJsonObject{{"index", i}, {"id", compiled.id}, {"error", "Cannot overwrite builtin rule"}});
                    continue;
                }
                const auto body = json(obj);
                if (body.size() > 65536) {
                    errors.append(QJsonObject{{"index", i}, {"id", compiled.id}, {"error", "Rule too large"}});
                    continue;
                }
                store_.exec("INSERT INTO detection_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,1,0,?,?) "
                            "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,"
                            "body=excluded.body,updated=excluded.updated",
                            {compiled.id, compiled.title, compiled.level, body, now()});
                ++imported;
            }
            if (imported > 0) {
                store_.exec("INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            {uuid()});
                audit(id, method, {{"imported", imported}, {"errors", errors.size()}});
            }
        });
        if (imported > 0)
            store_.invalidateRules();
        return {{"imported", imported}, {"errors", errors}};
    }
    if (method == "updates.list") {
        const QString dirPath = updatesConfig_.value("directory").toString();
        const QString pubKey = updatesConfig_.value("public_key").toString();
        if (dirPath.isEmpty() || pubKey.isEmpty())
            return {{"rows", QJsonArray{}}};
        QJsonArray rows;
        for (const auto &fi : QDir(dirPath).entryInfoList(QDir::Files, QDir::Name)) {
            const QString name = fi.fileName();
            if (name.endsWith(".manifest.json") || name.endsWith(".manifest.json.sig"))
                continue;
            const QString mp = fi.absoluteFilePath() + ".manifest.json";
            const QString sp = fi.absoluteFilePath() + ".manifest.json.sig";
            if (!QFileInfo::exists(mp) || !QFileInfo::exists(sp))
                continue;
            try {
                auto v = verifyRelease(mp, sp, pubKey, fi.absoluteFilePath(), 0, QString());
                v["file"] = name;
                rows.append(v);
            } catch (const std::exception &) {
            }
        }
        return {{"rows", rows}};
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
        return {{"assigned", true}, {"group", group}, {"platform", platform}, {"update", entry}};
    }
    if (method == "ioc.list") {
        const QString search = "%" + p["search"].toString().trimmed().left(128).toLower() + "%";
        return {{"rows",
                 records(store_.rows(
                     "SELECT type,value,source,expires,added FROM ioc WHERE LOWER(value) LIKE ? OR LOWER(source) LIKE ? "
                     "ORDER BY added DESC,type,value LIMIT ? OFFSET ?",
                     {search, search, limit, offset}))}};
    }
    if (method == "ioc.import") {
        const auto arr = p.value("indicators").toArray();
        require(arr.size() <= 10000, "Too many indicators in batch (max 10000)");
        int imported = 0;
        QJsonArray errors;
        const QString stamp = now();
        store_.atomic([&] {
            for (int i = 0; i < arr.size(); ++i) {
                const auto o = arr[i].toObject();
                const QString type = o.value("type").toString().trimmed().toLower();
                QString val = o.value("value").toString().trimmed();
                const QString src = o.value("source").toString().trimmed().left(128);
                const QString exp = o.value("expires").toString().trimmed().left(64);
                if (!QStringList{"ip", "cidr", "domain", "sha256", "url"}.contains(type) || val.isEmpty()) {
                    errors.append(QJsonObject{{"index", i}, {"error", "Invalid indicator type or value"}});
                    continue;
                }
                if (type == "ip") {
                    const QHostAddress addr(val);
                    if (addr.isNull()) {
                        errors.append(QJsonObject{{"index", i}, {"error", "Invalid IP"}});
                        continue;
                    }
                    val = addr.toString();
                } else if (type == "cidr") {
                    const auto sub = QHostAddress::parseSubnet(val);
                    if (sub.first.isNull() || sub.second < 0) {
                        errors.append(QJsonObject{{"index", i}, {"error", "Invalid CIDR"}});
                        continue;
                    }
                    val = QString("%1/%2").arg(sub.first.toString()).arg(sub.second);
                } else if (type == "domain") {
                    val = val.toLower();
                    while (val.endsWith('.'))
                        val.chop(1);
                } else if (type == "sha256") {
                    val = val.toLower();
                    if (!QRegularExpression("^[0-9a-f]{64}$").match(val).hasMatch()) {
                        errors.append(QJsonObject{{"index", i}, {"error", "Invalid SHA-256"}});
                        continue;
                    }
                }
                store_.exec("INSERT INTO ioc(type,value,source,expires,added) VALUES(?,?,?,?,?) "
                            "ON CONFLICT(type,value) DO UPDATE SET source=excluded.source,expires=excluded.expires,added=excluded.added",
                            {type, val.left(512), src.isEmpty() ? QStringLiteral("") : src,
                             exp.isEmpty() ? QStringLiteral("") : exp, stamp});
                ++imported;
            }
            if (imported > 0) {
                store_.exec("INSERT INTO meta(key,value) VALUES('ioc_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            {uuid()});
                audit(id, method, {{"imported", imported}, {"errors", errors.size()}});
            }
        });
        if (imported > 0)
            store_.invalidateIoc();
        return {{"imported", imported}, {"errors", errors}};
    }
    if (method == "ioc.delete") {
        const QString type = p.value("type").toString().trimmed().toLower();
        QString val = p.value("value").toString().trimmed();
        if (type == "domain") {
            val = val.toLower();
            while (val.endsWith('.'))
                val.chop(1);
        } else if (type == "sha256") {
            val = val.toLower();
        }
        require(!type.isEmpty() && !val.isEmpty(), "type and value required");
        store_.atomic([&] {
            store_.exec("DELETE FROM ioc WHERE type=? AND value=?", {type, val});
            store_.exec("INSERT INTO meta(key,value) VALUES('ioc_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        {uuid()});
            audit(id, method, {{"type", type}, {"value", val}});
        });
        store_.invalidateIoc();
        return {{"deleted", true}};
    }
    throw std::runtime_error("Unknown method");
}
} // namespace siem::fleet
