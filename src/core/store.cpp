#include "store.h"
#include "enrich.h"
#include "normalize.h"
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QUrl>
#include <QUuid>
#include <stdexcept>

namespace siem {
static void check(bool ok, const QSqlQuery &q) {
    if (!ok)
        throw std::runtime_error(q.lastError().text().toStdString());
}
Store::Store(const QString &path, QObject *parent)
    : QObject(parent), connection_(QUuid::createUuid().toString()), path_(path) {
    QDir().mkpath(QFileInfo(path).absolutePath());
    db_ = QSqlDatabase::addDatabase("QSQLITE", connection_);
    db_.setDatabaseName(path);
    if (!db_.open())
        throw std::runtime_error(db_.lastError().text().toStdString());
    exec("PRAGMA journal_mode=WAL");
    exec("PRAGMA foreign_keys=ON");
    exec("PRAGMA busy_timeout=5000");
    initialize();
}
Store::Store(const DatabaseConfig &c, QObject *parent)
    : QObject(parent), connection_(QUuid::createUuid().toString()),
      path_(QString("PostgreSQL · %1:%2/%3").arg(c.host).arg(c.port).arg(c.name)) {
    db_ = QSqlDatabase::addDatabase("QPSQL", connection_);
    db_.setHostName(c.host);
    db_.setPort(c.port);
    db_.setDatabaseName(c.name);
    db_.setUserName(c.user);
    db_.setPassword(c.password);
    QString options = "connect_timeout=5;application_name=sentinel-siem";
    if (!c.sslMode.isEmpty())
        options += ";sslmode=" + c.sslMode;
    if (!c.sslRootCert.isEmpty())
        options += ";sslrootcert=" + c.sslRootCert;
    db_.setConnectOptions(options);
    if (!db_.open()) {
        auto error = db_.lastError().text();
        db_ = QSqlDatabase();
        QSqlDatabase::removeDatabase(connection_);
        throw std::runtime_error(error.toStdString());
    }
    exec("SET TIME ZONE 'UTC'");
    exec("SET statement_timeout = 5000");
    exec("SET lock_timeout = 2000");
    initialize();
}
void Store::initialize() {
    exec("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,time TEXT NOT NULL,received TEXT NOT "
         "NULL,source TEXT,host TEXT,category TEXT,severity TEXT,message TEXT,ip TEXT,raw TEXT)");
    exec("CREATE INDEX IF NOT EXISTS event_time ON events(time)");
    exec("CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY,event_id INTEGER REFERENCES "
         "events(id),time TEXT,title TEXT,host TEXT,severity TEXT,status TEXT DEFAULT 'open',rule_id "
         "INTEGER,note TEXT DEFAULT '')");
    exec("CREATE INDEX IF NOT EXISTS incident_status_time ON incidents(status,time)");
    exec("CREATE TABLE IF NOT EXISTS assets(host TEXT PRIMARY KEY,ip TEXT,last_seen TEXT,source TEXT)");
    exec("CREATE INDEX IF NOT EXISTS asset_last_seen ON assets(last_seen)");
    exec("CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY,name TEXT,pattern TEXT,threshold "
         "INTEGER,window_seconds INTEGER,severity TEXT,enabled INTEGER DEFAULT 1)");
    exec("CREATE TABLE IF NOT EXISTS matches(rule_id INTEGER,event_id INTEGER REFERENCES events(id),host "
         "TEXT,time TEXT)");
    exec("CREATE INDEX IF NOT EXISTS matches_lookup ON matches(rule_id,host,time)");
    exec("CREATE TABLE IF NOT EXISTS firewall(id INTEGER PRIMARY KEY,name TEXT,direction TEXT,source "
         "TEXT,destination TEXT,protocol TEXT,port INTEGER,action TEXT,enabled INTEGER DEFAULT 1)");
    exec("CREATE TABLE IF NOT EXISTS quarantine(id INTEGER PRIMARY KEY,original TEXT,stored TEXT,sha256 "
         "TEXT,signature TEXT,time TEXT,state TEXT DEFAULT 'isolated')");
    exec("CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,time TEXT,action TEXT,detail TEXT)");
    exec("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT)");
    exec("CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied TEXT NOT NULL)");
    atomic([&] {
        exec("CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY, received TEXT NOT NULL)");
        exec("CREATE INDEX IF NOT EXISTS event_received ON events(received)");
        exec("INSERT INTO schema_migrations(version,applied) VALUES(1,?) ON CONFLICT(version) DO NOTHING",
             {QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
        if (!scalar("SELECT 1 FROM schema_migrations WHERE version=6").isValid()) {
            exec("ALTER TABLE events ADD COLUMN fields TEXT DEFAULT '{}'");
            exec("ALTER TABLE events ADD COLUMN event_code TEXT DEFAULT ''");
            exec("ALTER TABLE events ADD COLUMN user_name TEXT DEFAULT ''");
            exec("ALTER TABLE events ADD COLUMN outcome TEXT DEFAULT ''");
            exec("CREATE INDEX IF NOT EXISTS events_host_id ON events(host,id)");
            exec("CREATE INDEX IF NOT EXISTS events_severity_id ON events(severity,id)");
            exec("CREATE INDEX IF NOT EXISTS events_code_idx ON events(event_code)");
            exec("CREATE INDEX IF NOT EXISTS events_user_idx ON events(user_name)");
            exec("CREATE INDEX IF NOT EXISTS events_ip_idx ON events(ip)");
            exec("INSERT INTO schema_migrations(version,applied) VALUES(6,?) ON CONFLICT(version) DO NOTHING",
                 {QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
        }
        if (!scalar("SELECT 1 FROM schema_migrations WHERE version=7").isValid()) {
            exec("CREATE TABLE IF NOT EXISTS detection_rules("
                 "id TEXT PRIMARY KEY, title TEXT NOT NULL, level TEXT NOT NULL, "
                 "enabled INTEGER NOT NULL DEFAULT 1, builtin INTEGER NOT NULL DEFAULT 0, "
                 "body TEXT NOT NULL, updated TEXT NOT NULL)");
            exec("CREATE TABLE IF NOT EXISTS detection_matches("
                 "rule_id TEXT NOT NULL, group_key TEXT NOT NULL, event_id BIGINT NOT NULL, time TEXT NOT NULL)");
            exec("CREATE INDEX IF NOT EXISTS detection_matches_lookup ON detection_matches(rule_id,group_key,time)");
            exec("ALTER TABLE incidents ADD COLUMN detection_id TEXT DEFAULT ''");
            exec("ALTER TABLE incidents ADD COLUMN tags TEXT DEFAULT ''");
            exec("ALTER TABLE incidents ADD COLUMN hits INTEGER DEFAULT 1");
            exec("ALTER TABLE incidents ADD COLUMN last_seen TEXT DEFAULT ''");
            exec("INSERT INTO meta(key,value) VALUES('detection_rev','1') ON CONFLICT(key) DO NOTHING");
            exec("INSERT INTO schema_migrations(version,applied) VALUES(7,?) ON CONFLICT(version) DO NOTHING",
                 {QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
        }
        if (!scalar("SELECT 1 FROM schema_migrations WHERE version=12").isValid()) {
            exec("CREATE TABLE IF NOT EXISTS ioc("
                 "type TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL DEFAULT '', "
                 "expires TEXT NOT NULL DEFAULT '', added TEXT NOT NULL, PRIMARY KEY(type,value))");
            exec("INSERT INTO meta(key,value) VALUES('ioc_rev','1') ON CONFLICT(key) DO NOTHING");
            exec("INSERT INTO schema_migrations(version,applied) VALUES(12,?) ON CONFLICT(version) DO NOTHING",
                 {QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
        }
        if (!scalar("SELECT 1 FROM schema_migrations WHERE version=13").isValid()) {
            exec("ALTER TABLE audit ADD COLUMN prev_hash TEXT DEFAULT ''");
            exec("ALTER TABLE audit ADD COLUMN hash TEXT DEFAULT ''");
            exec("INSERT INTO schema_migrations(version,applied) VALUES(13,?) ON CONFLICT(version) DO NOTHING",
                 {QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
        }
        if (!scalar("SELECT 1 FROM schema_migrations WHERE version=14").isValid()) {
            exec("ALTER TABLE assets ADD COLUMN criticality TEXT DEFAULT 'medium'");
            exec("ALTER TABLE assets ADD COLUMN owner TEXT DEFAULT ''");
            exec("ALTER TABLE assets ADD COLUMN tags TEXT DEFAULT ''");
            exec("ALTER TABLE assets ADD COLUMN last_user TEXT DEFAULT ''");
            exec("ALTER TABLE incidents ADD COLUMN assignee TEXT DEFAULT ''");
            exec("ALTER TABLE incidents ADD COLUMN sla_due TEXT DEFAULT ''");
            exec("ALTER TABLE incidents ADD COLUMN updated_at TEXT DEFAULT ''");
            exec("CREATE TABLE IF NOT EXISTS incident_comments("
                 "id INTEGER PRIMARY KEY, incident_id BIGINT NOT NULL, author TEXT NOT NULL, "
                 "created TEXT NOT NULL, comment TEXT NOT NULL)");
            exec("CREATE INDEX IF NOT EXISTS incident_comments_inc ON incident_comments(incident_id,id)");
            exec("CREATE TABLE IF NOT EXISTS sequence_rules("
                 "id TEXT PRIMARY KEY, title TEXT NOT NULL, level TEXT NOT NULL, "
                 "enabled INTEGER NOT NULL DEFAULT 1, builtin INTEGER NOT NULL DEFAULT 0, "
                 "body TEXT NOT NULL, updated TEXT NOT NULL)");
            exec("CREATE TABLE IF NOT EXISTS sequence_state("
                 "rule_id TEXT NOT NULL, group_key TEXT NOT NULL, stage INTEGER NOT NULL, "
                 "started TEXT NOT NULL, last_host TEXT NOT NULL DEFAULT '', PRIMARY KEY(rule_id,group_key))");
            exec("INSERT INTO schema_migrations(version,applied) VALUES(14,?) ON CONFLICT(version) DO NOTHING",
                 {QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
        }
        const QString stamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        for (const auto &v : builtinDetectionRules()) {
            const auto obj = v.toObject();
            const QString id = obj.value("id").toString();
            const QString title = obj.value("title").toString();
            const QString level = obj.value("level").toString("medium");
            const QString body = QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
            exec("INSERT INTO detection_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,1,1,?,?) "
                 "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,builtin=1,"
                 "body=excluded.body,updated=excluded.updated",
                 {id, title, level, body, stamp});
        }
        for (const auto &v : builtinSequenceRules()) {
            const auto obj = v.toObject();
            const QString id = obj.value("id").toString();
            const QString title = obj.value("title").toString();
            const QString level = obj.value("level").toString("high");
            const QString body = QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
            exec("INSERT INTO sequence_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,1,1,?,?) "
                 "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,builtin=1,"
                 "body=excluded.body,updated=excluded.updated",
                 {id, title, level, body, stamp});
        }
    });
    if (!scalar("SELECT value FROM meta WHERE key='initialized'").isValid()) {
        exec("INSERT INTO rules(name,pattern,threshold,window_seconds,severity) VALUES(?,?,?,?,?)",
             {"Подбор пароля", "failed password", 5, 300, "high"});
        exec("INSERT INTO rules(name,pattern,threshold,window_seconds,severity) VALUES(?,?,?,?,?)",
             {"Обнаружено вредоносное ПО", "malware", 1, 60, "critical"});
        exec("INSERT INTO meta VALUES('initialized','1')");
    }
    if (db_.driverName() == "QPSQL") {
        auto tryExec = [&](const QString &stmt, const char *label) {
            QSqlQuery q(db_);
            if (!q.exec(stmt))
                qWarning("%s skipped: %s", label, qPrintable(q.lastError().text()));
        };
        tryExec("CREATE EXTENSION IF NOT EXISTS pg_trgm", "pg_trgm extension");
        tryExec("CREATE INDEX IF NOT EXISTS events_message_trgm ON events USING gin (lower(message) gin_trgm_ops)",
                "events_message_trgm index");
        tryExec("CREATE INDEX IF NOT EXISTS events_received_brin ON events USING brin (received)",
                "events_received_brin index");
    }
}
Store::~Store() {
    db_.close();
    db_ = QSqlDatabase();
    QSqlDatabase::removeDatabase(connection_);
}
QList<QVariantMap> Store::rows(const QString &sql, const QVariantList &args) const {
    QSqlQuery q(db_);
    if (args.isEmpty()) {
        check(q.exec(sql), q);
    } else {
        check(q.prepare(sql), q);
        for (const auto &v : args)
            q.addBindValue(v);
        check(q.exec(), q);
    }
    QList<QVariantMap> out;
    while (q.next()) {
        QVariantMap row;
        for (int i = 0; i < q.record().count(); ++i)
            row.insert(q.record().fieldName(i), q.value(i));
        out << row;
    }
    return out;
}
QVariant Store::scalar(const QString &sql, const QVariantList &args) const {
    auto r = rows(sql, args);
    return r.isEmpty() ? QVariant() : r.first().first();
}
qint64 Store::exec(const QString &sql, const QVariantList &args) {
    QString statement = sql;
    bool returning = false;
    if (db_.driverName() == "QPSQL") {
        statement.replace("id INTEGER PRIMARY KEY", "id BIGSERIAL PRIMARY KEY");
        statement.replace("event_id INTEGER", "event_id BIGINT").replace("rule_id INTEGER", "rule_id BIGINT");
        returning = QRegularExpression(
                        "^INSERT INTO (events|incidents|incident_comments|rules|firewall|quarantine|audit|notifications)\\b",
                        QRegularExpression::CaseInsensitiveOption)
                        .match(statement)
                        .hasMatch();
        if (returning)
            statement += " RETURNING id";
    }
    QSqlQuery q(db_);
    // Qt 6.4's QPSQL uses SQL PREPARE, which cannot prepare SET/DDL.
    // Static statements without parameters execute directly; values remain bound.
    if (args.isEmpty()) {
        check(q.exec(statement), q);
    } else {
        check(q.prepare(statement), q);
        for (const auto &v : args)
            q.addBindValue(v);
        check(q.exec(), q);
    }
    if (statement.contains("rules", Qt::CaseInsensitive) &&
        QRegularExpression("^(INSERT|UPDATE|DELETE)\\b", QRegularExpression::CaseInsensitiveOption)
            .match(statement)
            .hasMatch())
        rulesDirty_ = true;
    if (returning)
        return q.next() ? q.value(0).toLongLong() : 0;
    // QPSQL::lastInsertId() issues SELECT lastval(), which aborts a transaction
    // if no sequence has been used (for example during schema migrations).
    if (db_.driverName() == "QPSQL")
        return 0;
    return q.lastInsertId().toLongLong();
}
namespace {
struct TxGuard {
    bool &flag;
    bool prev;
    explicit TxGuard(bool &f) : flag(f), prev(f) { flag = true; }
    ~TxGuard() { flag = prev; }
};
} // namespace
void Store::atomic(const std::function<void()> &operation) {
    if (!db_.transaction())
        throw std::runtime_error(db_.lastError().text().toStdString());
    TxGuard guard(inTransaction_);
    try {
        operation();
        if (!db_.commit())
            throw std::runtime_error(db_.lastError().text().toStdString());
    } catch (...) {
        db_.rollback();
        throw;
    }
}
int Store::retainEvents(int days, int batchSize) {
    if (days < 1 || batchSize < 1 || batchSize > 10000)
        throw std::runtime_error("Invalid retention bounds");
    const auto cutoff = QDateTime::currentDateTimeUtc().addDays(-days).toString(Qt::ISODateWithMs);
    QElapsedTimer timer;
    timer.start();
    int totalRemoved = 0;
    while (timer.elapsed() < 20000) {
        int batchRemoved = 0;
        atomic([&] {
            const auto candidates = rows("SELECT id FROM events WHERE received<? AND id NOT IN "
                                         "(SELECT event_id FROM incidents WHERE event_id IS NOT NULL) "
                                         "ORDER BY id LIMIT ?",
                                         {cutoff, batchSize});
            for (const auto &r : candidates) {
                exec("DELETE FROM matches WHERE event_id=?", {r["id"]});
                exec("DELETE FROM detection_matches WHERE event_id=?", {r["id"]});
                exec("DELETE FROM events WHERE id=?", {r["id"]});
            }
            batchRemoved = int(candidates.size());
        });
        totalRemoved += batchRemoved;
        if (batchRemoved < batchSize)
            break;
    }
    atomic([&] {
        const auto staleMatches = QDateTime::currentDateTimeUtc().addDays(-1).toString(Qt::ISODateWithMs);
        exec("DELETE FROM matches WHERE time<?", {staleMatches});
        exec("DELETE FROM detection_matches WHERE time<?", {staleMatches});
        if (scalar("SELECT 1 FROM schema_migrations WHERE version=14").isValid())
            exec("DELETE FROM sequence_state WHERE started<?", {staleMatches});
        exec("DELETE FROM deliveries WHERE received<?", {cutoff});
        if (scalar("SELECT 1 FROM schema_migrations WHERE version=8").isValid()) {
            const auto oldNotify = QDateTime::currentDateTimeUtc().addDays(-30).toString(Qt::ISODateWithMs);
            exec("DELETE FROM notifications WHERE state='sent' AND created<?", {oldNotify});
        }
        exec("DELETE FROM ioc WHERE expires<>'' AND expires<?",
             {QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
    });
    return totalRemoved;
}
void Store::invalidateRules() {
    rulesDirty_ = true;
    detectionsDirty_ = true;
}
void Store::invalidateIoc() {
    iocDirty_ = true;
}
Store::IocCache Store::activeIoc() const {
    if (iocDirty_ || !iocLoaded_.isValid() || iocLoaded_.elapsed() > 10000) {
        const QString rev = scalar("SELECT value FROM meta WHERE key='ioc_rev'").toString();
        if (iocDirty_ || rev != iocRev_ || !iocLoaded_.isValid()) {
            IocCache next;
            const QString nowStr = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
            for (const auto &r : rows("SELECT type,value,source FROM ioc WHERE expires='' OR expires>?", {nowStr})) {
                const QString t = r["type"].toString();
                const QString v = r["value"].toString();
                const QString src = r["source"].toString();
                if (t == "ip")
                    next.ips.insert(v, src);
                else if (t == "domain")
                    next.domains.insert(v, src);
                else if (t == "sha256")
                    next.sha256.insert(v, src);
                else if (t == "url")
                    next.urls.insert(v, src);
                else if (t == "cidr") {
                    const auto sub = QHostAddress::parseSubnet(v);
                    if (!sub.first.isNull() && sub.second >= 0)
                        next.cidrs.append({sub.first, sub.second, v, src});
                }
            }
            cachedIoc_ = std::move(next);
            iocRev_ = rev;
        }
        iocLoaded_.start();
        iocDirty_ = false;
    }
    return cachedIoc_;
}
namespace {
void matchIoc(Event &e, const Store::IocCache &ioc) {
    if (ioc.ips.isEmpty() && ioc.domains.isEmpty() && ioc.sha256.isEmpty() && ioc.urls.isEmpty() &&
        ioc.cidrs.isEmpty())
        return;
    QString matched, type, src;
    auto checkIp = [&](const QString &raw) {
        if (!matched.isEmpty() || raw.isEmpty())
            return;
        const QHostAddress addr(raw.trimmed());
        if (addr.isNull())
            return;
        const QString norm = addr.toString();
        if (ioc.ips.contains(norm)) {
            matched = norm;
            type = "ip";
            src = ioc.ips.value(norm);
            return;
        }
        for (const auto &c : ioc.cidrs) {
            if (addr.isInSubnet(c.net, c.prefix)) {
                matched = c.text;
                type = "cidr";
                src = c.source;
                return;
            }
        }
    };
    auto checkDomain = [&](const QString &raw) {
        if (!matched.isEmpty() || raw.isEmpty())
            return;
        QString d = raw.trimmed().toLower();
        while (d.endsWith('.'))
            d.chop(1);
        const QStringList labels = d.split('.', Qt::SkipEmptyParts);
        for (int i = 0; i + 1 <= labels.size(); ++i) {
            const QString cand = labels.mid(i).join('.');
            if (ioc.domains.contains(cand)) {
                matched = cand;
                type = "domain";
                src = ioc.domains.value(cand);
                return;
            }
        }
    };
    checkIp(e.fields.value("source.ip").toString());
    checkIp(e.fields.value("destination.ip").toString());
    checkIp(e.ip);
    const QString urlVal = e.fields.value("url.full").toString();
    if (matched.isEmpty() && !urlVal.isEmpty()) {
        if (ioc.urls.contains(urlVal)) {
            matched = urlVal;
            type = "url";
            src = ioc.urls.value(urlVal);
        } else {
            const QString host = QUrl(urlVal).host();
            if (!host.isEmpty())
                checkDomain(host);
        }
    }
    checkDomain(e.fields.value("dns.question.name").toString());
    const QString sha = e.fields.value("file.hash.sha256").toString().toLower();
    if (matched.isEmpty() && !sha.isEmpty() && ioc.sha256.contains(sha)) {
        matched = sha;
        type = "sha256";
        src = ioc.sha256.value(sha);
    }
    if (!matched.isEmpty()) {
        e.fields.insert("threat.indicator.matched", matched);
        e.fields.insert("threat.indicator.type", type);
        e.fields.insert("threat.indicator.source", src);
        auto tags = e.fields.value("tags").toArray();
        if (!tags.contains(QJsonValue("ioc")))
            tags.append("ioc");
        e.fields.insert("tags", tags);
    }
}
} // namespace
QList<QVariantMap> Store::activeRules() const {
    if (rulesDirty_ || !rulesLoaded_.isValid() || rulesLoaded_.elapsed() > 5000) {
        cachedRules_ = rows("SELECT * FROM rules WHERE enabled=1");
        rulesLoaded_.start();
        rulesDirty_ = false;
    }
    return cachedRules_;
}
QList<DetectionRule> Store::activeDetections() const {
    if (detectionsDirty_ || !detectionsLoaded_.isValid() || detectionsLoaded_.elapsed() > 5000) {
        const QString rev = scalar("SELECT value FROM meta WHERE key='detection_rev'").toString();
        if (detectionsDirty_ || rev != detectionRev_ || !detectionsLoaded_.isValid()) {
            QList<DetectionRule> compiled;
            for (const auto &r : rows("SELECT body FROM detection_rules WHERE enabled=1")) {
                const auto doc = QJsonDocument::fromJson(r["body"].toString().toUtf8());
                QString err;
                auto rule = DetectionRule::compile(doc.object(), &err);
                if (err.isEmpty())
                    compiled << rule;
                else
                    qWarning("Skipping invalid detection rule: %s", qPrintable(err));
            }
            cachedDetections_ = compiled;
            QList<SequenceRule> seqCompiled;
            for (const auto &r : rows("SELECT body FROM sequence_rules WHERE enabled=1")) {
                const auto doc = QJsonDocument::fromJson(r["body"].toString().toUtf8());
                QString err;
                auto seq = SequenceRule::compile(doc.object(), &err);
                if (err.isEmpty())
                    seqCompiled << seq;
                else
                    qWarning("Skipping invalid sequence rule: %s", qPrintable(err));
            }
            cachedSequences_ = seqCompiled;
            detectionRev_ = rev;
        }
        detectionsLoaded_.start();
        detectionsDirty_ = false;
    }
    return cachedDetections_;
}
QList<SequenceRule> Store::activeSequences() const {
    activeDetections();
    return cachedSequences_;
}
qint64 Store::ingest(const Event &e, const QString &deliveryId) {
    const auto rules = activeRules();
    const auto detections = activeDetections();
    const auto sequences = activeSequences();
    const auto ioc = activeIoc();
    if (!db_.transaction())
        throw std::runtime_error(db_.lastError().text().toStdString());
    TxGuard guard(inTransaction_);
    qint64 id = 0;
    try {
        id = ingestInTransaction(e, deliveryId, rules, detections, sequences, ioc);
        if (!db_.commit())
            throw std::runtime_error(db_.lastError().text().toStdString());
    } catch (...) {
        db_.rollback();
        throw;
    }
    if (id > 0)
        emit changed();
    return id;
}
int Store::ingestBatch(const QList<QPair<Event, QString>> &batch) {
    if (batch.isEmpty())
        return 0;
    const auto rules = activeRules();
    const auto detections = activeDetections();
    const auto sequences = activeSequences();
    const auto ioc = activeIoc();
    if (!db_.transaction())
        throw std::runtime_error(db_.lastError().text().toStdString());
    TxGuard guard(inTransaction_);
    int inserted = 0;
    try {
        for (const auto &item : batch) {
            if (ingestInTransaction(item.first, item.second, rules, detections, sequences, ioc) > 0)
                ++inserted;
        }
        if (!db_.commit())
            throw std::runtime_error(db_.lastError().text().toStdString());
    } catch (...) {
        db_.rollback();
        throw;
    }
    if (inserted > 0)
        emit changed();
    return inserted;
}
qint64 Store::ingestInTransaction(Event e, const QString &deliveryId, const QList<QVariantMap> &rules,
                                  const QList<DetectionRule> &detections,
                                  const QList<SequenceRule> &sequences, const IocCache &ioc) {
    const auto nowDt = QDateTime::currentDateTimeUtc();
    const QString now = nowDt.toString(Qt::ISODateWithMs);
    if (!deliveryId.isEmpty() &&
        rows("INSERT INTO deliveries(id,received) VALUES(?,?) ON CONFLICT(id) DO NOTHING RETURNING id",
             {deliveryId, now})
            .isEmpty()) {
        return 0;
    }
    normalize(e);
    matchIoc(e, ioc);

    // Offline geo/subnet classification & asset enrichment
    const QString ipForGeo = !e.ip.isEmpty() ? e.ip : e.fields.value("source.ip").toString();
    const QString geoLabel = classifyIpGeo(ipForGeo);
    if (!geoLabel.isEmpty() && !e.fields.contains("source.geo"))
        e.fields.insert("source.geo", geoLabel);

    const QString userName = e.fields.value("user.name").toString().left(256);
    QString assetCriticality = "medium";
    QString assetTags;
    if (!e.host.isEmpty()) {
        exec("INSERT INTO assets(host,ip,last_seen,source,last_user) VALUES(?,?,?,?,?) ON CONFLICT(host) DO UPDATE "
             "SET ip=CASE WHEN excluded.ip='' THEN assets.ip ELSE excluded.ip END,"
             "last_seen=excluded.last_seen,source=excluded.source,"
             "last_user=CASE WHEN excluded.last_user='' THEN assets.last_user ELSE excluded.last_user END",
             {e.host.left(256), e.ip.left(64), now, e.source.left(128), userName});
        const auto assetRow = rows("SELECT criticality,tags FROM assets WHERE host=?", {e.host.left(256)}).value(0);
        if (!assetRow.isEmpty()) {
            if (!assetRow["criticality"].toString().isEmpty())
                assetCriticality = assetRow["criticality"].toString();
            assetTags = assetRow["tags"].toString();
        }
    }
    e.fields.insert("asset.criticality", assetCriticality);
    if (!assetTags.isEmpty())
        e.fields.insert("asset.tags", assetTags);

    const QString stamp =
        (e.time.isValid() ? e.time : nowDt).toUTC().toString(Qt::ISODateWithMs);
    const qint64 id = exec(
        "INSERT INTO events(time,received,source,host,category,severity,message,ip,raw,fields,event_code,user_name,outcome) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        {stamp, now, e.source.left(128), e.host.left(256), e.category.left(64), e.severity,
         e.message.left(16384), e.ip.left(64),
         QString::fromUtf8(QJsonDocument(e.raw).toJson(QJsonDocument::Compact)),
         QString::fromUtf8(QJsonDocument(e.fields).toJson(QJsonDocument::Compact)),
         e.fields.value("event.code").toString().left(64),
         userName,
         e.fields.value("event.outcome").toString().left(32)});
    bool incident = false;
    auto raiseOrDeduplicate = [&](const QString &detId, const QString &title, const QString &incHost,
                                  const QString &rawLevel, const QString &tagsCsv, int windowSecs) {
        const QString effLevel = escalateSeverity(rawLevel, assetCriticality);
        const QString slaDue = computeSlaDue(effLevel, nowDt);
        const int dedupSecs = qMax(600, windowSecs);
        const auto dedupSince = nowDt.addSecs(-dedupSecs).toString(Qt::ISODateWithMs);
        const auto existing = rows(
            "SELECT id FROM incidents WHERE detection_id=? AND title=? AND host=? "
            "AND status IN ('open','investigating') AND (last_seen>=? OR time>=?) ORDER BY id DESC LIMIT 1",
            {detId, title.left(256), incHost, dedupSince, dedupSince});
        if (!existing.isEmpty()) {
            exec("UPDATE incidents SET hits=COALESCE(hits,1)+1, last_seen=?, updated_at=? WHERE id=?",
                 {now, now, existing.first()["id"]});
        } else {
            exec("INSERT INTO incidents(event_id,time,title,host,severity,detection_id,tags,hits,last_seen,sla_due,updated_at) "
                 "VALUES(?,?,?,?,?,?,?,1,?,?,?)",
                 {id, now, title.left(256), incHost, effLevel, detId, tagsCsv, now, slaDue, now});
        }
        incident = true;
    };
    for (const auto &r : rules) {
        if (!e.message.contains(r["pattern"].toString(), Qt::CaseInsensitive))
            continue;
        const auto rid = r["id"];
        exec("INSERT INTO matches VALUES(?,?,?,?)", {rid, id, e.host.left(256), now});
        const auto since = nowDt.addSecs(-r["window_seconds"].toInt()).toString(Qt::ISODateWithMs);
        const int count = scalar("SELECT COUNT(*) FROM matches WHERE rule_id=? AND host=? AND time>=?",
                                 {rid, e.host.left(256), since})
                              .toInt();
        if (count >= r["threshold"].toInt() &&
            !scalar("SELECT COUNT(*) FROM incidents WHERE rule_id=? AND host=? AND time>=?",
                    {rid, e.host.left(256), since})
                 .toInt()) {
            const QString effSev = escalateSeverity(r["severity"].toString(), assetCriticality);
            exec("INSERT INTO incidents(event_id,time,title,host,severity,rule_id,sla_due,updated_at) "
                 "VALUES(?,?,?,?,?,?,?,?)",
                 {id, now, r["name"], e.host.left(256), effSev, rid, computeSlaDue(effSev, nowDt), now});
            incident = true;
        }
    }
    for (const auto &dr : detections) {
        if (!dr.matches(e))
            continue;
        const QString gkey = dr.groupKey(e);
        bool triggered = (dr.thresholdCount <= 1);
        if (dr.thresholdCount > 1) {
            exec("INSERT INTO detection_matches(rule_id,group_key,event_id,time) VALUES(?,?,?,?)",
                 {dr.id, gkey, id, now});
            const auto since = nowDt.addSecs(-dr.thresholdWindowSeconds).toString(Qt::ISODateWithMs);
            const int cnt = scalar("SELECT COUNT(*) FROM detection_matches WHERE rule_id=? AND group_key=? AND time>=?",
                                   {dr.id, gkey, since})
                                .toInt();
            triggered = (cnt >= dr.thresholdCount);
        }
        if (!triggered)
            continue;
        const QString incHost = e.host.isEmpty() ? gkey : e.host.left(256);
        const QString title = (gkey == e.host || gkey.isEmpty()) ? dr.title : QString("%1 (%2)").arg(dr.title, gkey);
        raiseOrDeduplicate(dr.id, title, incHost, dr.level, dr.tags.join(','), dr.thresholdWindowSeconds);
    }
    for (const auto &sr : sequences) {
        if (sr.stages.size() < 2)
            continue;
        const QString gkey = sr.groupKey(e);
        const QString winStart = nowDt.addSecs(-sr.windowSeconds).toString(Qt::ISODateWithMs);
        const auto curRows = rows(
            "SELECT stage,started FROM sequence_state WHERE rule_id=? AND group_key=?", {sr.id, gkey});
        int curStage = -1;
        QString startedAt;
        if (!curRows.isEmpty()) {
            startedAt = curRows.first()["started"].toString();
            if (startedAt >= winStart)
                curStage = curRows.first()["stage"].toInt();
        }
        const int nextStage = curStage + 1;
        const QString seqHost = e.host.isEmpty() ? QStringLiteral("") : e.host.left(256);
        if (nextStage > 0 && nextStage < sr.stages.size() && sr.stages[nextStage].matches(e)) {
            if (nextStage + 1 >= sr.stages.size()) {
                exec("DELETE FROM sequence_state WHERE rule_id=? AND group_key=?", {sr.id, gkey});
                const QString incHost = e.host.isEmpty() ? gkey : seqHost;
                const QString title =
                    (gkey == e.host || gkey.isEmpty()) ? sr.title : QString("%1 (%2)").arg(sr.title, gkey);
                raiseOrDeduplicate(sr.id, title, incHost, sr.level, sr.tags.join(','), sr.windowSeconds);
            } else {
                exec("UPDATE sequence_state SET stage=?, last_host=? WHERE rule_id=? AND group_key=?",
                     {nextStage, seqHost, sr.id, gkey});
            }
        } else if (sr.stages[0].matches(e)) {
            exec("INSERT INTO sequence_state(rule_id,group_key,stage,started,last_host) VALUES(?,?,0,?,?) "
                 "ON CONFLICT(rule_id,group_key) DO UPDATE SET stage=0,started=excluded.started,last_host=excluded.last_host",
                 {sr.id, gkey, now, seqHost});
        }
    }
    if (!incident && (e.severity == "high" || e.severity == "critical") &&
        !scalar("SELECT COUNT(*) FROM incidents WHERE host=? AND title=? AND time>=?",
                {e.host.left(256), e.message.left(160), nowDt.addSecs(-60).toString(Qt::ISODateWithMs)})
             .toInt()) {
        const QString effSev = escalateSeverity(e.severity, assetCriticality);
        exec("INSERT INTO incidents(event_id,time,title,host,severity,sla_due,updated_at) VALUES(?,?,?,?,?,?,?)",
             {id, now, e.message.left(160), e.host.left(256), effSev, computeSlaDue(effSev, nowDt), now});
    }
    return id;
}
void Store::recordPolicyApplication(const QString &prefix, const QJsonObject &policy, const QString &detail) {
    if (!db_.transaction())
        throw std::runtime_error(db_.lastError().text().toStdString());
    TxGuard guard(inTransaction_);
    try {
        const auto previous = scalar("SELECT value FROM meta WHERE key=?", {prefix + ".applied"}).toString();
        auto put = [&](const QString &suffix, const QString &value) {
            exec(
                "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                {prefix + suffix, value});
        };
        if (!previous.isEmpty())
            put(".previous", previous);
        put(".applied", QString::fromUtf8(QJsonDocument(policy).toJson(QJsonDocument::Compact)));
        put(".applied_at", QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
        auditInTransaction("ngfw.applied", detail);
        if (!db_.commit())
            throw std::runtime_error(db_.lastError().text().toStdString());
    } catch (...) {
        db_.rollback();
        throw;
    }
    emit changed();
}
bool Store::compareAndSetMeta(const QString &key, const QString &expected, const QString &value) {
    QSqlQuery query(db_);
    if (expected.isEmpty()) {
        check(query.prepare("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING"), query);
        query.addBindValue(key);
        query.addBindValue(value);
    } else {
        check(query.prepare("UPDATE meta SET value=? WHERE key=? AND value=?"), query);
        query.addBindValue(value);
        query.addBindValue(key);
        query.addBindValue(expected);
    }
    check(query.exec(), query);
    return query.numRowsAffected() == 1;
}
void Store::auditInTransaction(const QString &action, const QString &detail) {
    if (db_.driverName() == "QPSQL")
        exec("SELECT pg_advisory_xact_lock(7391504)");
    QString prevHash =
        scalar("SELECT hash FROM audit WHERE hash IS NOT NULL AND hash<>'' ORDER BY id DESC LIMIT 1").toString();
    if (prevHash.isEmpty())
        prevHash = QString(64, '0');
    const QString stamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    const QByteArray payload = (prevHash + "|" + stamp + "|" + action + "|" + detail).toUtf8();
    const QString hash =
        QString::fromLatin1(QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex());
    exec("INSERT INTO audit(time,action,detail,prev_hash,hash) VALUES(?,?,?,?,?)",
         {stamp, action, detail, prevHash, hash});
}
void Store::audit(const QString &action, const QString &detail) {
    if (inTransaction_) {
        auditInTransaction(action, detail);
    } else {
        atomic([&] { auditInTransaction(action, detail); });
        emit changed();
    }
}
QJsonObject Store::verifyAuditChain() const {
    const auto entries = rows("SELECT id,time,action,detail,prev_hash,hash FROM audit ORDER BY id ASC");
    QString expectedPrev(64, '0');
    qint64 checked = 0;
    for (const auto &r : entries) {
        const QString hash = r["hash"].toString();
        if (hash.isEmpty())
            continue;
        const QString prevHash = r["prev_hash"].toString();
        const QByteArray payload =
            (prevHash + "|" + r["time"].toString() + "|" + r["action"].toString() + "|" + r["detail"].toString())
                .toUtf8();
        const QString computed =
            QString::fromLatin1(QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex());
        if (prevHash != expectedPrev || computed != hash) {
            return {{"ok", false}, {"checked", checked}, {"first_broken_id", r["id"].toLongLong()}};
        }
        expectedPrev = hash;
        ++checked;
    }
    return {{"ok", true}, {"checked", checked}, {"first_broken_id", 0}};
}
void Store::setIncidentStatus(qint64 id, const QString &status, const QString &note) {
    if (!QStringList{"open", "investigating", "resolved", "false_positive"}.contains(status))
        throw std::runtime_error("Invalid incident state");
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    exec("UPDATE incidents SET status=?,note=?,updated_at=? WHERE id=?", {status, note, now, id});
    audit("incident.update", QString("#%1 → %2: %3").arg(id).arg(status, note));
}
void Store::seedDemo() {
    const auto now = QDateTime::currentDateTimeUtc();
    for (int h = 23; h >= 0; --h)
        for (int n = 0; n < (8 + (h * 13) % 29); ++n) {
            Event e;
            e.time = now.addSecs(-h * 3600 - n * 71);
            e.source = (n % 2) ? "Syslog" : "Suricata";
            e.host = QString("ws-office-%1").arg(n % 12 + 1, 2, 10, QChar('0'));
            e.ip = QString("192.168.1.%1").arg(10 + n % 12);
            e.category = "network";
            e.message = "Соединение разрешено политикой";
            ingest(e);
        }
    for (const auto &pair : QList<QPair<QString, QString>>{{"malware · EICAR test signature", "critical"},
                                                           {"SQL injection · HTTP request", "high"},
                                                           {"Подозрительная активность DNS", "medium"},
                                                           {"Пять неудачных попыток входа", "high"}}) {
        Event e;
        e.source = "Демонстрация";
        e.host = "pc-office-01";
        e.ip = "192.168.1.45";
        e.category = "detection";
        e.message = pair.first;
        e.severity = pair.second;
        auto id = ingest(e);
        if (e.severity == "medium")
            exec("INSERT INTO incidents(event_id,time,title,host,severity) VALUES(?,?,?,?,?)",
                 {id, now.toString(Qt::ISODateWithMs), e.message, e.host, e.severity});
    }
    exec("INSERT INTO firewall(name,direction,source,destination,protocol,port,action) VALUES('Ограничить "
         "RDP','input','10.10.0.0/16','any','tcp',3389,'drop')");
    audit("demo.loaded", "Изолированные демонстрационные данные");
}
QString Store::exportJson() const {
    QJsonObject root;
    root["generated_at"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    root["schema_version"] = 2;
    for (auto name : {"events", "incidents", "assets", "rules", "firewall", "audit"}) {
        QJsonArray a;
        for (const auto &r : rows(QString("SELECT * FROM %1 ORDER BY %2 DESC LIMIT 100000")
                                      .arg(name, QString(name) == "assets" ? "last_seen" : "id")))
            a.append(QJsonObject::fromVariantMap(r));
        root[name] = a;
    }
    QJsonObject policies;
    for (const auto &r : rows("SELECT key,value FROM meta WHERE key LIKE 'ngfw.%'")) {
        const auto json = QJsonDocument::fromJson(r["value"].toString().toUtf8());
        policies[r["key"].toString()] =
            json.isObject() ? QJsonValue(json.object()) : QJsonValue(r["value"].toString());
    }
    root["ngfw_profiles"] = policies;
    root["row_limit_per_table"] = 100000;
    return QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented));
}
QString severityLabel(const QString &v) {
    if (v == "info")
        return QCoreApplication::translate("Store", "Информация");
    if (v == "low")
        return QCoreApplication::translate("Store", "Низкий");
    if (v == "medium")
        return QCoreApplication::translate("Store", "Средний");
    if (v == "high")
        return QCoreApplication::translate("Store", "Высокий");
    if (v == "critical")
        return QCoreApplication::translate("Store", "Критический");
    return v;
}
QString statusLabel(const QString &v) {
    if (v == "open")
        return QCoreApplication::translate("Store", "Открыт");
    if (v == "investigating")
        return QCoreApplication::translate("Store", "Расследование");
    if (v == "resolved")
        return QCoreApplication::translate("Store", "Решён");
    if (v == "false_positive")
        return QCoreApplication::translate("Store", "Ложное срабатывание");
    return v;
}
} // namespace siem
