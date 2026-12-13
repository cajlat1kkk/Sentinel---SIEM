#include "repo_internal.h"
#include <QMap>

namespace siem::fleet {
using detail::fingerprintValid;
using detail::json;
using detail::records;
using detail::severityRank;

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
        store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(5,?) ON CONFLICT(version) DO NOTHING",
                    {now()});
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
                        "expires TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '', "
                        "mode TEXT NOT NULL DEFAULT 'enforce', source TEXT NOT NULL DEFAULT 'manual', "
                        "ttl_minutes INTEGER NOT NULL DEFAULT 60)");
            store_.exec("CREATE TABLE IF NOT EXISTS endpoint_isolation("
                        "identity TEXT PRIMARY KEY, isolated INTEGER NOT NULL DEFAULT 0, "
                        "updated TEXT NOT NULL, expires TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '')");
            store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(15,?) ON CONFLICT(version) DO NOTHING",
                        {now()});
        }
        if (!store_.scalar("SELECT 1 FROM schema_migrations WHERE version=16").isValid()) {
            store_.exec("ALTER TABLE fleet_devices ADD COLUMN capabilities TEXT NOT NULL DEFAULT '[]'");
            store_.exec("INSERT INTO schema_migrations(version,applied) VALUES(16,?) ON CONFLICT(version) DO NOTHING",
                        {now()});
        }
    });
}

bool Repository::isAdmin(const QString &identity) const {
    if (!fingerprintValid(identity))
        return false;
    const auto r = store_.rows("SELECT role FROM fleet_operators WHERE identity=? AND revoked=0", {identity});
    return !r.isEmpty() && r.first()["role"].toString() == "admin";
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

QJsonObject Repository::monitoringSnapshot() const {
    const auto since = QDateTime::currentDateTimeUtc().addDays(-1).toString(Qt::ISODateWithMs);
    const auto onlineSince = QDateTime::currentDateTimeUtc().addSecs(-90).toString(Qt::ISODateWithMs);
    return {
        {"devices_active", store_.scalar("SELECT COUNT(*) FROM fleet_devices WHERE revoked=0").toDouble()},
        {"devices_online",
         store_.scalar("SELECT COUNT(*) FROM fleet_devices WHERE revoked=0 AND last_seen>?", {onlineSince})
             .toDouble()},
        {"devices_revoked", store_.scalar("SELECT COUNT(*) FROM fleet_devices WHERE revoked<>0").toDouble()},
        {"events", store_.scalar("SELECT COUNT(*) FROM events").toDouble()},
        {"events_24h", store_.scalar("SELECT COUNT(*) FROM events WHERE received>?", {since}).toDouble()},
        {"incidents_open",
         store_.scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('open','New')").toDouble()},
        {"incidents_investigating",
         store_.scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('investigating','In Progress')")
             .toDouble()},
        {"incidents_resolved",
         store_.scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('resolved','Resolved')").toDouble()},
        {"incidents_false_positive",
         store_.scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('false_positive','False Positive')")
             .toDouble()},
        {"commands_queued",
         store_.scalar("SELECT COUNT(*) FROM fleet_commands WHERE state='queued'").toDouble()},
        {"commands_complete",
         store_.scalar("SELECT COUNT(*) FROM fleet_commands WHERE state='complete'").toDouble()},
        {"deliveries", store_.scalar("SELECT COUNT(*) FROM deliveries").toDouble()},
        {"groups", store_.scalar("SELECT COUNT(*) FROM fleet_groups").toDouble()},
        {"operators", store_.scalar("SELECT COUNT(*) FROM fleet_operators WHERE revoked=0").toDouble()}};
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
                                  "events.list",      "incidents.list",   "incidents.comments", "incidents.history",
                                  "incidents.timeline", "rules.list",     "audit.list",       "audit.verify",
                                  "commands.list",    "overview",         "incidents.update", "incidents.assign",
                                  "incidents.comment", "assets.list",     "assets.update",    "blocks.list",
                                  "sequences.list",   "commands.isolate", "commands.unisolate", "commands.triage",
                                  "commands.block_ip", "commands.unblock_ip", "radar.flows",  "radar.top",
                                  "detections.list",  "detections.test",  "notifications.list", "updates.list",
                                  "discovery.list",   "ioc.list",         "response.config",  "response.allowlist.list"};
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
            {"events", store_.scalar("SELECT COUNT(*) FROM events WHERE received>?", {activeSince}).toDouble()},
            {"incidents",
             store_.scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('open','investigating','New','In Progress')")
                 .toInt()},
            {"discovered", discovered},
            {"unmanaged", unmanaged},
            {"coverage_percent", coverage}};
    }
    const int offset = qBound(0, p["offset"].toInt(), 10000000);
    const int limit = qBound(1, p["limit"].toInt(50), method == "events.list" ? 500 : 100);
    if (method == "audit.list")
        return {{"rows", records(store_.rows("SELECT * FROM audit ORDER BY id DESC LIMIT ? OFFSET ?",
                                             {limit, offset}))}};
    if (method == "audit.verify")
        return store_.verifyAuditChain();
    if (method == "notifications.list")
        return {{"rows", records(store_.rows(
                             "SELECT n.id,n.incident_id,n.channel,n.state,n.attempts,n.next_attempt,n.last_error,"
                             "n.created,i.title,i.severity,i.host FROM notifications n "
                             "LEFT JOIN incidents i ON i.id=n.incident_id ORDER BY n.id DESC LIMIT ? OFFSET ?",
                             {limit, offset}))}};

    QJsonObject out;
    if (dispatchEventsDomain(id, method, p, limit, offset, out) ||
        dispatchIncidentsDomain(id, name, method, p, limit, offset, out) ||
        dispatchAgentsDomain(id, method, p, limit, offset, out) ||
        dispatchPoliciesDomain(id, name, method, p, limit, offset, out)) {
        return out;
    }
    throw std::runtime_error("Unknown method");
}

} // namespace siem::fleet
