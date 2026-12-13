#include "repo_internal.h"

namespace siem::fleet {
using detail::records;

bool Repository::dispatchIncidentsDomain(const QString &id, const QString &name, const QString &method,
                                         const QJsonObject &p, int limit, int offset, QJsonObject &out) {
    if (method == "incidents.list") {
        const QString search = p["search"].toString().trimmed().left(128);
        if (!search.isEmpty()) {
            const QString pat = "%" + search.toLower() + "%";
            out = {{"rows", records(store_.rows(
                                "SELECT * FROM incidents WHERE LOWER(title) LIKE ? OR LOWER(host) LIKE ? "
                                "OR LOWER(assignee) LIKE ? ORDER BY id DESC LIMIT ? OFFSET ?",
                                {pat, pat, pat, limit, offset}))}};
        } else {
            out = {{"rows", records(store_.rows("SELECT * FROM incidents ORDER BY id DESC LIMIT ? OFFSET ?",
                                                {limit, offset}))}};
        }
        return true;
    }
    if (method == "incidents.update") {
        const qint64 incId = p["id"].toInteger(0);
        require(incId > 0, "Incident id required");
        QString normStatus;
        try {
            normStatus = Store::normalizeIncidentStatus(p["status"].toString());
        } catch (const std::exception &) {
            require(false, "Invalid incident status");
        }
        const bool hasAssignee = p.contains("assignee");
        const QString assignee = p["assignee"].toString().trimmed().left(128);
        const QString note = p["note"].toString().left(4096);
        store_.atomic([&] {
            store_.updateIncidentWorkflow(incId, normStatus, assignee, note, name, hasAssignee);
            audit(id, method, {{"id", incId}, {"status", normStatus}, {"assignee", assignee}, {"note", note}});
        });
        store_.invalidateRules();
        out = {{"updated", true}, {"status", normStatus}};
        return true;
    }
    if (method == "incidents.assign") {
        const qint64 incId = p["id"].toInteger(0);
        const QString assignee = p["assignee"].toString().trimmed().left(128);
        require(incId > 0, "Incident id required");
        store_.atomic([&] {
            auto rows = store_.rows("UPDATE incidents SET assignee=?,updated_at=? WHERE id=? RETURNING id,status",
                                    {assignee, now(), incId});
            require(!rows.isEmpty(), "Incident not found");
            const QString curStatus = rows.first()["status"].toString();
            store_.exec(
                "INSERT INTO incident_history(incident_id,changed_at,actor,old_status,new_status,assignee,note) "
                "VALUES(?,?,?,?,?,?,?)",
                {incId, now(), name, curStatus, curStatus, assignee,
                 QStringLiteral("Назначен ответственный: ") + assignee});
            audit(id, method, {{"id", incId}, {"assignee", assignee}});
        });
        out = {{"assigned", true}, {"assignee", assignee}};
        return true;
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
        out = {{"commented", true}};
        return true;
    }
    if (method == "incidents.comments") {
        const qint64 incId = p["id"].toInteger(0);
        require(incId > 0, "Incident id required");
        out = {{"rows", records(store_.rows(
                            "SELECT id,incident_id,author,created,comment FROM incident_comments "
                            "WHERE incident_id=? ORDER BY id ASC LIMIT 200",
                            {incId}))}};
        return true;
    }
    if (method == "incidents.history") {
        const qint64 incId = p["id"].toInteger(0);
        require(incId > 0, "Incident id required");
        out = {{"rows", records(store_.incidentHistory(incId))}};
        return true;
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
            const auto ev =
                store_.rows("SELECT user_name,ip FROM events WHERE id=?", {incRows.first()["event_id"]}).value(0);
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
        out = {{"rows", records(store_.rows(sql, args))}, {"pivot", pivot.toString(Qt::ISODateWithMs)}};
        return true;
    }
    return false;
}

} // namespace siem::fleet
