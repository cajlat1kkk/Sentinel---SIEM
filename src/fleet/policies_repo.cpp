#include "repo_internal.h"
#include "core/collector.h"
#include "core/detection.h"
#include "core/firewall.h"
#include "core/normalize.h"

namespace siem::fleet {
using detail::json;
using detail::records;

void Repository::protectServerAddress(const QString &ipOrCidr, const QString &label) {
    const QString trimmed = ipOrCidr.trimmed();
    if (trimmed.isEmpty() || trimmed == "0.0.0.0" || trimmed == "::" || !isValidIpOrCidr(trimmed, true))
        return;
    store_.addAllowlistEntry(trimmed, label, true, QStringLiteral("server-bootstrap"));
}

QJsonObject Repository::policy(const QString &group) const {
    auto r = store_.rows("SELECT name,revision,policy FROM fleet_groups WHERE name=?", {group});
    require(!r.isEmpty(), "Group not found");
    auto pol = QJsonDocument::fromJson(r[0]["policy"].toString().toUtf8()).object();
    QString token = group + ":" + r[0]["revision"].toString();
    const QStringList allowlist = store_.protectedAllowlist();
    const auto blocks = store_.rows(
        "SELECT ip,reason FROM blocked_ips WHERE mode='enforce' AND (expires='' OR expires>?) ORDER BY ip",
        {now()});
    QJsonArray dropRules;
    QByteArray blockMaterial;
    for (const auto &b : blocks) {
        const QString ip = canonicalizeIpOrCidr(b["ip"].toString());
        if (ip.isEmpty() || isProtectedIp(ip, allowlist))
            continue;
        blockMaterial += ip.toUtf8() + "|";
        dropRules.append(QJsonObject{{"name", "SOAR block in " + ip},
                                     {"direction", "input"},
                                     {"protocol", "any"},
                                     {"source", ip},
                                     {"destination", "any"},
                                     {"port", 0},
                                     {"action", "drop"},
                                     {"enabled", true}});
        dropRules.append(QJsonObject{{"name", "SOAR block out " + ip},
                                     {"direction", "output"},
                                     {"protocol", "any"},
                                     {"source", "any"},
                                     {"destination", ip},
                                     {"port", 0},
                                     {"action", "drop"},
                                     {"enabled", true}});
    }
    if (!dropRules.isEmpty()) {
        auto fw = pol.value("firewall").toObject();
        QJsonArray allowRules;
        for (const auto &entry : allowlist) {
            const QString canon = canonicalizeIpOrCidr(entry);
            if (canon.isEmpty() || canon.startsWith("127.") || canon == "::1/128" || canon == "::1" ||
                canon.startsWith("169.254.") || canon.startsWith("fe80:"))
                continue;
            blockMaterial += "allow:" + canon.toUtf8() + "|";
            allowRules.append(QJsonObject{{"name", "Allowlist in " + canon},
                                          {"direction", "input"},
                                          {"protocol", "any"},
                                          {"source", canon},
                                          {"destination", "any"},
                                          {"port", 0},
                                          {"action", "accept"},
                                          {"enabled", true}});
            allowRules.append(QJsonObject{{"name", "Allowlist out " + canon},
                                          {"direction", "output"},
                                          {"protocol", "any"},
                                          {"source", "any"},
                                          {"destination", canon},
                                          {"port", 0},
                                          {"action", "accept"},
                                          {"enabled", true}});
        }

        QJsonArray topSummary = dropRules;
        for (const auto &existing : fw.value("rules").toArray())
            topSummary.append(existing);
        fw["rules"] = topSummary;

        for (const QString &backend : {QStringLiteral("linux"), QStringLiteral("windows")}) {
            QJsonObject bp = fw.value(backend).isObject() ? fw.value(backend).toObject() : defaultFirewallPolicy();
            if (backend == QLatin1String("windows")) {
                bp["stateful"] = false;
                bp["log_drops"] = false;
                bp["nat"] = QJsonArray{};
            }
            QJsonArray mergedRules;
            for (const auto &ar : allowRules)
                mergedRules.append(ar);
            for (const auto &dr : dropRules)
                mergedRules.append(dr);
            for (const auto &er : bp.value("rules").toArray())
                mergedRules.append(er);
            bp["rules"] = mergedRules;
            fw[backend] = bp;
        }
        pol["firewall"] = fw;
        token += ":b" + digest(blockMaterial).left(8);
    }
    return {{"group", group}, {"revision", r[0]["revision"].toInt()}, {"token", token}, {"policy", pol}};
}

bool Repository::dispatchPoliciesDomain(const QString &id, const QString &name, const QString &method,
                                        const QJsonObject &p, int limit, int offset, QJsonObject &out) {
    if (method == "groups.list") {
        out = {{"rows", records(store_.rows("SELECT name,revision FROM fleet_groups ORDER BY name LIMIT 500"))}};
        return true;
    }
    if (method == "policies.get") {
        out = policy(p["group"].toString("default"));
        return true;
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
        out = {{"group", group}};
        return true;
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
        out = policy(group);
        return true;
    }
    if (method == "rules.list") {
        out = {{"rows", records(store_.rows("SELECT * FROM rules ORDER BY id LIMIT 500"))}};
        return true;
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
            } else {
                store_.exec("INSERT INTO rules(name,pattern,threshold,window_seconds,severity,enabled) "
                            "VALUES(?,?,?,?,?,?)",
                            args);
            }
            audit(id, method, p);
        });
        store_.invalidateRules();
        out = {{"updated", true}};
        return true;
    }
    if (method == "detections.list") {
        auto rows = store_.rows(
            "SELECT id,title,level,enabled,builtin,body,updated FROM detection_rules ORDER BY builtin DESC,id LIMIT ? OFFSET ?",
            {limit, offset});
        QJsonArray arr;
        for (const auto &r : rows) {
            auto obj = QJsonObject::fromVariantMap(r);
            const auto bodyObj = QJsonDocument::fromJson(r["body"].toString().toUtf8()).object();
            QStringList tags;
            for (const auto &t : bodyObj.value("tags").toArray())
                tags << t.toString();
            obj["tags"] = tags.join(", ");
            obj["body"] = bodyObj;
            arr.append(obj);
        }
        out = {{"rows", arr}};
        return true;
    }
    if (method == "detections.test") {
        const auto ruleObj = p.value("rule").toObject();
        QString err;
        const auto compiled = DetectionRule::compile(ruleObj, &err);
        if (!err.isEmpty()) {
            out = {{"compiled", false}, {"matched", false}, {"reason", err}};
            return true;
        }
        const auto evBytes = QJsonDocument(p.value("event").toObject()).toJson(QJsonDocument::Compact);
        auto ev = Collector::parse(evBytes);
        normalize(ev);
        QString reason;
        const bool m = compiled.matches(ev, &reason);
        out = {{"compiled", true}, {"matched", m}, {"reason", reason}, {"group_key", compiled.groupKey(ev)}};
        return true;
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
            store_.exec(
                "INSERT INTO detection_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,?,0,?,?) "
                "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,"
                "enabled=excluded.enabled,body=excluded.body,updated=excluded.updated",
                {compiled.id, compiled.title, compiled.level, enabled, body, now()});
            store_.exec(
                "INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                {uuid()});
            audit(id, method, {{"id", compiled.id}, {"title", compiled.title}, {"level", compiled.level}});
        });
        store_.invalidateRules();
        out = {{"saved", true}, {"id", compiled.id}};
        return true;
    }
    if (method == "detections.toggle") {
        const auto ruleId = p.value("id").toString();
        require(!ruleId.isEmpty() && p.contains("enabled"), "Rule id and enabled flag required");
        const int enabled = p.value("enabled").toBool() ? 1 : 0;
        store_.atomic([&] {
            const auto r = store_.rows("UPDATE detection_rules SET enabled=?,updated=? WHERE id=? RETURNING id",
                                       {enabled, now(), ruleId});
            require(!r.isEmpty(), "Detection rule not found");
            store_.exec(
                "INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                {uuid()});
            audit(id, method, {{"id", ruleId}, {"enabled", bool(enabled)}});
        });
        store_.invalidateRules();
        out = {{"id", ruleId}, {"enabled", bool(enabled)}};
        return true;
    }
    if (method == "detections.delete") {
        const auto ruleId = p.value("id").toString();
        require(!ruleId.isEmpty(), "Rule id required");
        store_.atomic([&] {
            const auto existing = store_.rows("SELECT builtin FROM detection_rules WHERE id=?", {ruleId});
            require(!existing.isEmpty(), "Detection rule not found");
            require(existing.first()["builtin"].toInt() == 0, "Builtin detection rules cannot be deleted");
            store_.exec("DELETE FROM detection_rules WHERE id=?", {ruleId});
            store_.exec(
                "INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                {uuid()});
            audit(id, method, {{"id", ruleId}});
        });
        store_.invalidateRules();
        out = {{"deleted", true}, {"id", ruleId}};
        return true;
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
                    errors.append(
                        QJsonObject{{"index", i}, {"id", compiled.id}, {"error", "Cannot overwrite builtin rule"}});
                    continue;
                }
                const auto body = json(obj);
                if (body.size() > 65536) {
                    errors.append(QJsonObject{{"index", i}, {"id", compiled.id}, {"error", "Rule too large"}});
                    continue;
                }
                store_.exec(
                    "INSERT INTO detection_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,1,0,?,?) "
                    "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,"
                    "body=excluded.body,updated=excluded.updated",
                    {compiled.id, compiled.title, compiled.level, body, now()});
                ++imported;
            }
            if (imported > 0) {
                store_.exec(
                    "INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    {uuid()});
                audit(id, method, {{"imported", imported}, {"errors", errors.size()}});
            }
        });
        if (imported > 0)
            store_.invalidateRules();
        out = {{"imported", imported}, {"errors", errors}};
        return true;
    }
    if (method == "detections.reload") {
        const auto res = store_.reloadRulesFromDisk(true);
        audit(id, method,
              {{"detections", res["detections"]}, {"sequences", res["sequences"]}, {"fallback", res["fallback"]}});
        out = res;
        return true;
    }
    if (method == "sequences.list") {
        auto rows = store_.rows(
            "SELECT id,title,level,enabled,builtin,body,updated FROM sequence_rules ORDER BY builtin DESC,id LIMIT ? OFFSET ?",
            {limit, offset});
        QJsonArray arr;
        for (const auto &r : rows) {
            auto obj = QJsonObject::fromVariantMap(r);
            obj["body"] = QJsonDocument::fromJson(r["body"].toString().toUtf8()).object();
            arr.append(obj);
        }
        out = {{"rows", arr}};
        return true;
    }
    if (method == "sequences.toggle") {
        const QString sid = p["id"].toString().trimmed();
        const int en = p["enabled"].toBool(true) ? 1 : 0;
        require(!sid.isEmpty(), "Sequence rule id required");
        store_.atomic([&] {
            auto rows = store_.rows("UPDATE sequence_rules SET enabled=?,updated=? WHERE id=? RETURNING id",
                                    {en, now(), sid});
            require(!rows.isEmpty(), "Sequence rule not found");
            store_.exec(
                "INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                {uuid()});
            audit(id, method, {{"id", sid}, {"enabled", en == 1}});
        });
        store_.invalidateRules();
        out = {{"id", sid}, {"enabled", en == 1}};
        return true;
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
            store_.exec(
                "INSERT INTO meta(key,value) VALUES('detection_rev',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                {uuid()});
            audit(id, method, {{"id", compiled.id}, {"title", compiled.title}});
        });
        store_.invalidateRules();
        out = {{"saved", true}, {"id", compiled.id}};
        return true;
    }
    if (method == "commands.block_ip") {
        const int ttlMins = p.contains("ttl_minutes") ? p.value("ttl_minutes").toInt(60)
                            : p.contains("hours")     ? qBound(1, p.value("hours").toInt(1), 720) * 60
                                                      : 60;
        const QString reason = p["reason"].toString().left(256);
        const qint64 incId = p["incident_id"].toInteger(0);
        const bool isAuto = p.value("auto").toBool(false);
        const QString explicitMode = p.value("mode").toString();
        auto res = store_.triggerIpBlock(p["ip"].toString(), ttlMins, reason, incId, name, isAuto, explicitMode);
        audit(id, method, res);
        out = res;
        return true;
    }
    if (method == "commands.unblock_ip") {
        const QString ipNorm = canonicalizeIpOrCidr(p["ip"].toString().trimmed());
        require(!ipNorm.isEmpty() && !ipNorm.contains('/'), "Valid IP address required");
        store_.unblockIp(ipNorm, name);
        audit(id, method, {{"ip", ipNorm}});
        out = {{"unblocked", true}, {"ip", ipNorm}};
        return true;
    }
    if (method == "blocks.list") {
        store_.expireActiveBlocks();
        out = {{"mode", store_.activeResponseMode()},
               {"rows", records(store_.rows("SELECT * FROM blocked_ips ORDER BY created DESC LIMIT ? OFFSET ?",
                                            {limit, offset}))}};
        return true;
    }
    if (method == "response.config") {
        store_.expireActiveBlocks();
        out = {{"mode", store_.activeResponseMode()},
               {"allowlist", records(store_.rows(
                                 "SELECT entry,label,system_protected,added FROM response_allowlist "
                                 "ORDER BY system_protected DESC, entry ASC LIMIT 500"))},
               {"active_blocks", store_.scalar("SELECT COUNT(*) FROM blocked_ips WHERE mode='enforce'").toInt()},
               {"audit_blocks", store_.scalar("SELECT COUNT(*) FROM blocked_ips WHERE mode='audit'").toInt()}};
        return true;
    }
    if (method == "response.set_mode") {
        const QString m = p["mode"].toString().trimmed().toLower();
        require(m == "audit" || m == "enforce", "mode must be 'audit' or 'enforce'");
        store_.setActiveResponseMode(m, name);
        audit(id, method, {{"mode", m}});
        out = {{"mode", m}};
        return true;
    }
    if (method == "response.allowlist.list") {
        out = {{"rows", records(store_.rows(
                            "SELECT entry,label,system_protected,added FROM response_allowlist "
                            "ORDER BY system_protected DESC, entry ASC LIMIT 500"))}};
        return true;
    }
    if (method == "response.allowlist.add") {
        store_.addAllowlistEntry(p["entry"].toString(), p["label"].toString(), false, name);
        audit(id, method, {{"entry", p["entry"].toString()}, {"label", p["label"].toString()}});
        out = {{"added", true}, {"entry", canonicalizeIpOrCidr(p["entry"].toString().trimmed())}};
        return true;
    }
    if (method == "response.allowlist.remove") {
        store_.removeAllowlistEntry(p["entry"].toString(), name);
        audit(id, method, {{"entry", p["entry"].toString()}});
        out = {{"removed", true}};
        return true;
    }
    if (method == "assets.list") {
        const QString search = "%" + p["search"].toString().trimmed().left(128).toLower() + "%";
        out = {{"rows", records(store_.rows(
                            "SELECT host,ip,last_seen,source,role,criticality,owner,tags,last_user "
                            "FROM assets WHERE LOWER(host) LIKE ? OR ip LIKE ? OR LOWER(tags) LIKE ? OR LOWER(role) LIKE ? "
                            "ORDER BY last_seen DESC LIMIT ? OFFSET ?",
                            {search, search, search, search, limit, offset}))}};
        return true;
    }
    if (method == "assets.update") {
        const QString host = p["host"].toString().trimmed().left(256);
        const QString crit = p["criticality"].toString("medium").trimmed().toLower();
        require(!host.isEmpty(), "host required");
        require(QStringList{"low", "medium", "high", "critical"}.contains(crit), "Invalid criticality");
        static const QStringList kRoles{"endpoint", "workstation", "server", "domain_controller", "database", "gateway"};
        const bool hasRole = p.contains("role") && !p["role"].toString().trimmed().isEmpty();
        const QString assetRole = hasRole ? p["role"].toString().trimmed().toLower() : QStringLiteral("endpoint");
        if (hasRole)
            require(kRoles.contains(assetRole), "Invalid asset role");
        const QString owner = p["owner"].toString().trimmed().left(128);
        const QString tags = p["tags"].toString().trimmed().left(256);
        const QString ip = p["ip"].toString().trimmed().left(64);
        const bool upsert = p.value("upsert").toBool(false);
        store_.atomic([&] {
            if (upsert) {
                store_.exec(
                    "INSERT INTO assets(host,ip,last_seen,source,role,criticality,owner,tags) VALUES(?,?,?,'directory',?,?,?,?) "
                    "ON CONFLICT(host) DO UPDATE SET "
                    "ip=CASE WHEN excluded.ip='' THEN assets.ip ELSE excluded.ip END,"
                    "role=excluded.role,criticality=excluded.criticality,owner=excluded.owner,tags=excluded.tags",
                    {host, ip, now(), assetRole, crit, owner, tags});
            } else {
                const auto rows = hasRole
                                      ? store_.rows("UPDATE assets SET role=?,criticality=?,owner=?,tags=? WHERE host=? RETURNING host",
                                                    {assetRole, crit, owner, tags, host})
                                      : store_.rows("UPDATE assets SET criticality=?,owner=?,tags=? WHERE host=? RETURNING host",
                                                    {crit, owner, tags, host});
                require(!rows.isEmpty(), "Asset not found");
            }
            audit(id, method, {{"host", host}, {"role", assetRole}, {"criticality", crit}, {"owner", owner}, {"tags", tags}});
        });
        out = {{"updated", true}};
        return true;
    }
    return false;
}

} // namespace siem::fleet
