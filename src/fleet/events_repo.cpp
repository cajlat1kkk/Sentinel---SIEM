#include "repo_internal.h"
#include <QHostAddress>

namespace siem::fleet {
using detail::records;

void Repository::ingestRadar(const QJsonArray &flows, const QJsonArray &alerts) {
    require(flows.size() <= 2000 && alerts.size() <= 256, "Radar batch too large");
    store_.atomic([&] {
        for (const auto &v : flows) {
            const auto r = v.toObject();
            store_.exec(
                "INSERT INTO radar_flows(id,seen,sensor,source,destination,source_port,destination_port,protocol,packets,bytes) "
                "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET seen=excluded.seen,"
                "packets=radar_flows.packets+excluded.packets,bytes=radar_flows.bytes+excluded.bytes",
                {r["id"].toString(), r["seen"].toString(), r["sensor"].toString(), r["source"].toString(),
                 r["destination"].toString(), r["source_port"].toInt(), r["destination_port"].toInt(),
                 r["protocol"].toInt(), r["packets"].toInteger(), r["bytes"].toInteger()});
        }
    });
    for (const auto &v : alerts) {
        const auto a = v.toObject();
        Event e;
        e.source = "vpp-radar";
        e.category = "network";
        e.host = a["source"].toString();
        e.ip = e.host;
        e.severity = a["kind"].toString() == "scan" ? "high" : "medium";
        e.message = a["message"].toString();
        e.raw = a;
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
        store_.exec(
            "UPDATE discovered_hosts SET last_seen=?,seen_by=?,mac=CASE WHEN ?='' THEN mac ELSE ? END WHERE ip=?",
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
        const auto started = QDateTime::fromString(
            store_.scalar("SELECT value FROM meta WHERE key='discovery.started_at'").toString(),
            Qt::ISODateWithMs);
        if (started.isValid() &&
            started.addSecs(qint64(learningHours) * 3600) <= QDateTime::currentDateTimeUtc())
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
    store_.exec("DELETE FROM radar_flows WHERE seen<?",
                {QDateTime::currentDateTimeUtc().addDays(-1).toString(Qt::ISODateWithMs)});
    const auto excess = store_.scalar("SELECT COUNT(*) FROM radar_flows").toLongLong() - 100000;
    if (excess > 0)
        store_.exec("DELETE FROM radar_flows WHERE id IN (SELECT id FROM radar_flows ORDER BY seen,id LIMIT ?)",
                    {excess});
}

bool Repository::dispatchEventsDomain(const QString &id, const QString &method, const QJsonObject &p,
                                      int limit, int offset, QJsonObject &out) {
    if (method == "radar.flows") {
        const auto search = "%" + p["search"].toString().left(128) + "%";
        auto rows = store_.rows("SELECT * FROM radar_flows WHERE source LIKE ? OR destination LIKE ? "
                                "ORDER BY seen DESC,id DESC LIMIT ? OFFSET ?",
                                {search, search, limit, offset});
        const auto since = QDateTime::currentDateTimeUtc().addSecs(-90).toString(Qt::ISODateWithMs);
        for (auto &row : rows) {
            const auto candidates = store_.rows(
                "SELECT d.hostname FROM fleet_device_addresses a JOIN fleet_devices d ON d.identity=a.identity "
                "WHERE a.address=? AND d.revoked=0 AND d.last_seen>? LIMIT 2",
                {row["source"], since});
            row["reported_device"] = candidates.size() == 1 ? candidates[0]["hostname"].toString() : QString();
        }
        out = {{"rows", records(rows)}};
        return true;
    }
    if (method == "radar.top") {
        out = {{"rows", records(store_.rows(
                            "SELECT source,SUM(bytes) AS bytes,SUM(packets) AS packets,COUNT(*) AS flows "
                            "FROM radar_flows WHERE seen>? GROUP BY source ORDER BY SUM(bytes) DESC LIMIT 20",
                            {QDateTime::currentDateTimeUtc().addSecs(-300).toString(Qt::ISODateWithMs)}))}};
        return true;
    }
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
        out = {{"rows", records(store_.rows(
                            "SELECT id,time,host,source,category,severity,event_code,user_name,outcome,message,ip "
                            "FROM events" +
                                where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                            args))}};
        return true;
    }
    if (method == "ioc.list") {
        const QString search = "%" + p["search"].toString().trimmed().left(128).toLower() + "%";
        out = {{"rows", records(store_.rows(
                            "SELECT type,value,source,expires,added FROM ioc "
                            "WHERE LOWER(value) LIKE ? OR LOWER(source) LIKE ? "
                            "ORDER BY added DESC,type,value LIMIT ? OFFSET ?",
                            {search, search, limit, offset}))}};
        return true;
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
                store_.exec(
                    "INSERT INTO ioc(type,value,source,expires,added) VALUES(?,?,?,?,?) "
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
        out = {{"imported", imported}, {"errors", errors}};
        return true;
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
        out = {{"deleted", true}};
        return true;
    }
    return false;
}

} // namespace siem::fleet
