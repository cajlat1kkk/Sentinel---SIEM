#include "store.h"
#include "enrich.h"
#include "firewall.h"
#include "normalize.h"
#include "rule_loader.h"
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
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
         "events(id),time TEXT,title TEXT,host TEXT,severity TEXT,status TEXT DEFAULT 'New',rule_id "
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
        if (!scalar("SELECT 1 FROM schema_migrations WHERE version=17").isValid()) {
            exec("ALTER TABLE assets ADD COLUMN role TEXT DEFAULT 'endpoint'");
            exec("ALTER TABLE incidents ADD COLUMN created_at TEXT DEFAULT ''");
            exec("ALTER TABLE incidents ADD COLUMN closed_at TEXT DEFAULT ''");
            exec("UPDATE incidents SET created_at=time WHERE created_at='' OR created_at IS NULL");
            exec("UPDATE incidents SET closed_at=CASE WHEN updated_at<>'' THEN updated_at ELSE time END "
                 "WHERE status IN ('resolved','false_positive','Resolved','False Positive') "
                 "AND (closed_at='' OR closed_at IS NULL)");
            exec("CREATE TABLE IF NOT EXISTS incident_history("
                 "id INTEGER PRIMARY KEY, incident_id BIGINT NOT NULL, changed_at TEXT NOT NULL, "
                 "actor TEXT NOT NULL DEFAULT '', old_status TEXT NOT NULL DEFAULT '', "
                 "new_status TEXT NOT NULL DEFAULT '', assignee TEXT NOT NULL DEFAULT '', "
                 "note TEXT NOT NULL DEFAULT '')");
            exec("CREATE INDEX IF NOT EXISTS incident_history_inc ON incident_history(incident_id,id)");
            exec("INSERT INTO schema_migrations(version,applied) VALUES(17,?) ON CONFLICT(version) DO NOTHING",
                 {QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
        }
        if (!scalar("SELECT 1 FROM schema_migrations WHERE version=18").isValid()) {
            const QString migNow = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
            if (scalar("SELECT 1 FROM schema_migrations WHERE version=15").isValid()) {
                exec("ALTER TABLE blocked_ips ADD COLUMN mode TEXT NOT NULL DEFAULT 'enforce'");
                exec("ALTER TABLE blocked_ips ADD COLUMN source TEXT NOT NULL DEFAULT 'manual'");
                exec("ALTER TABLE blocked_ips ADD COLUMN ttl_minutes INTEGER NOT NULL DEFAULT 60");
            } else {
                exec("CREATE TABLE IF NOT EXISTS blocked_ips("
                     "ip TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '', "
                     "incident_id BIGINT NOT NULL DEFAULT 0, created TEXT NOT NULL, "
                     "expires TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '', "
                     "mode TEXT NOT NULL DEFAULT 'enforce', source TEXT NOT NULL DEFAULT 'manual', "
                     "ttl_minutes INTEGER NOT NULL DEFAULT 60)");
            }
            exec("CREATE TABLE IF NOT EXISTS response_allowlist("
                 "entry TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', "
                 "system_protected INTEGER NOT NULL DEFAULT 0, added TEXT NOT NULL)");
            for (const auto &sys : QList<QPair<QString, QString>>{
                     {QStringLiteral("127.0.0.0/8"), QStringLiteral("Loopback IPv4")},
                     {QStringLiteral("::1/128"), QStringLiteral("Loopback IPv6")},
                     {QStringLiteral("169.254.0.0/16"), QStringLiteral("Link-Local IPv4")},
                     {QStringLiteral("fe80::/10"), QStringLiteral("Link-Local IPv6")},
                 }) {
                exec("INSERT INTO response_allowlist(entry,label,system_protected,added) VALUES(?,?,1,?) "
                     "ON CONFLICT(entry) DO NOTHING",
                     {sys.first, sys.second, migNow});
            }
            exec("INSERT INTO meta(key,value) VALUES('active_response.mode','audit') ON CONFLICT(key) DO NOTHING");
            exec("INSERT INTO schema_migrations(version,applied) VALUES(18,?) ON CONFLICT(version) DO NOTHING",
                 {migNow});
        }
    });
    rulesDir_ = defaultRulesDirectory();
    connect(&rulesWatcher_, &QFileSystemWatcher::directoryChanged, this, [this](const QString &) {
        if (!inTransaction_)
            reloadRulesFromDisk(false);
    });
    connect(&rulesWatcher_, &QFileSystemWatcher::fileChanged, this, [this](const QString &) {
        if (!inTransaction_)
            reloadRulesFromDisk(false);
    });
    reloadRulesFromDisk(true);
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
                        "^INSERT INTO (events|incidents|incident_comments|incident_history|rules|firewall|quarantine|audit|notifications)\\b",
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
void Store::refreshRulesWatcher() {
    const auto dirs = rulesWatcher_.directories();
    if (!dirs.isEmpty())
        rulesWatcher_.removePaths(dirs);
    const auto files = rulesWatcher_.files();
    if (!files.isEmpty())
        rulesWatcher_.removePaths(files);
    if (rulesDir_.trimmed().isEmpty() || !QDir(rulesDir_).exists())
        return;
    QStringList watchPaths{rulesDir_};
    QDirIterator dit(rulesDir_, QDir::Dirs | QDir::NoDotAndDotDot, QDirIterator::Subdirectories);
    while (dit.hasNext())
        watchPaths << dit.next();
    QDirIterator fit(rulesDir_, QStringList{"*.yml", "*.yaml", "*.json"}, QDir::Files,
                     QDirIterator::Subdirectories);
    while (fit.hasNext())
        watchPaths << fit.next();
    if (!watchPaths.isEmpty())
        rulesWatcher_.addPaths(watchPaths);
}

void Store::setRulesDirectory(const QString &dirPath) {
    rulesDir_ = dirPath.trimmed().isEmpty() ? QString() : QDir(dirPath).absolutePath();
    rulesFingerprint_.clear();
    reloadRulesFromDisk(true);
}

QJsonObject Store::reloadRulesFromDisk(bool force) {
    LoadedRuleBundle bundle;
    bool usedFallback = false;
    if (!rulesDir_.trimmed().isEmpty() && QDir(rulesDir_).exists())
        bundle = loadRulesFromDirectory(rulesDir_);
    rulesDirChecked_.start();
    if (!force && !bundle.fingerprint.isEmpty() && bundle.fingerprint == rulesFingerprint_) {
        return {{"reloaded", false},
                {"unchanged", true},
                {"directory", rulesDir_},
                {"detections", int(bundle.detections.size())},
                {"sequences", int(bundle.sequences.size())},
                {"fingerprint", rulesFingerprint_}};
    }
    QJsonArray detArr = bundle.detections;
    QJsonArray seqArr = bundle.sequences;
    if (detArr.isEmpty()) {
        detArr = fallbackDetectionRules();
        usedFallback = true;
    }
    if (seqArr.isEmpty())
        seqArr = fallbackSequenceRules();

    const QString stamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    auto applySync = [&] {
        QSet<QString> seenDetIds;
        for (const auto &v : detArr) {
            const auto obj = v.toObject();
            const QString id = obj.value("id").toString();
            if (id.isEmpty())
                continue;
            seenDetIds.insert(id);
            const QString title = obj.value("title").toString();
            const QString level = obj.value("level").toString("medium");
            const QString body = QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
            exec("INSERT INTO detection_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,1,1,?,?) "
                 "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,builtin=1,"
                 "body=excluded.body,updated=excluded.updated",
                 {id, title, level, body, stamp});
        }
        for (const auto &r : rows("SELECT id FROM detection_rules WHERE builtin=1")) {
            const QString existingId = r["id"].toString();
            if (!seenDetIds.contains(existingId))
                exec("DELETE FROM detection_rules WHERE id=? AND builtin=1", {existingId});
        }
        QSet<QString> seenSeqIds;
        for (const auto &v : seqArr) {
            const auto obj = v.toObject();
            const QString id = obj.value("id").toString();
            if (id.isEmpty())
                continue;
            seenSeqIds.insert(id);
            const QString title = obj.value("title").toString();
            const QString level = obj.value("level").toString("high");
            const QString body = QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
            exec("INSERT INTO sequence_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,1,1,?,?) "
                 "ON CONFLICT(id) DO UPDATE SET title=excluded.title,level=excluded.level,builtin=1,"
                 "body=excluded.body,updated=excluded.updated",
                 {id, title, level, body, stamp});
        }
        for (const auto &r : rows("SELECT id FROM sequence_rules WHERE builtin=1")) {
            const QString existingId = r["id"].toString();
            if (!seenSeqIds.contains(existingId))
                exec("DELETE FROM sequence_rules WHERE id=? AND builtin=1", {existingId});
        }
        const QString revToken = bundle.fingerprint.isEmpty()
                                     ? QUuid::createUuid().toString(QUuid::WithoutBraces)
                                     : bundle.fingerprint;
        exec("INSERT INTO meta(key,value) VALUES('detection_rev',?) "
             "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
             {revToken});
    };
    if (inTransaction_)
        applySync();
    else
        atomic(applySync);
    rulesFingerprint_ = bundle.fingerprint;
    invalidateRules();
    refreshRulesWatcher();
    QJsonArray errArr;
    for (const auto &e : bundle.errors)
        errArr.append(e);
    return {{"reloaded", true},
            {"fallback", usedFallback},
            {"directory", rulesDir_},
            {"detections", int(detArr.size())},
            {"sequences", int(seqArr.size())},
            {"fingerprint", rulesFingerprint_},
            {"errors", errArr}};
}

int Store::loadAssetDirectory(const QJsonArray &assets) {
    static const QStringList kAllowedCrit{"low", "medium", "high", "critical"};
    static const QStringList kAllowedRoles{"endpoint", "workstation", "server", "domain_controller", "database", "gateway"};
    const QString stamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    int count = 0;
    auto applyAssets = [&] {
        for (const auto &v : assets) {
            if (!v.isObject())
                continue;
            const auto o = v.toObject();
            const QString host = o.value("host").toString().trimmed().left(256);
            if (host.isEmpty())
                continue;
            const QString ip = o.value("ip").toString().trimmed().left(64);
            QString role = o.value("role").toString("endpoint").trimmed().toLower();
            if (!kAllowedRoles.contains(role))
                role = QStringLiteral("endpoint");
            QString crit = o.value("criticality").toString("medium").trimmed().toLower();
            if (!kAllowedCrit.contains(crit))
                crit = QStringLiteral("medium");
            const QString owner = o.value("owner").toString().trimmed().left(128);
            QString tags;
            if (o.value("tags").isArray()) {
                QStringList list;
                for (const auto &tv : o.value("tags").toArray())
                    if (!tv.toString().trimmed().isEmpty())
                        list << tv.toString().trimmed();
                tags = list.join(',').left(256);
            } else {
                tags = o.value("tags").toString().trimmed().left(256);
            }
            exec("INSERT INTO assets(host,ip,last_seen,source,role,criticality,owner,tags) VALUES(?,?,?,?,?,?,?,?) "
                 "ON CONFLICT(host) DO UPDATE SET "
                 "ip=CASE WHEN excluded.ip='' THEN assets.ip ELSE excluded.ip END,"
                 "role=excluded.role,criticality=excluded.criticality,owner=excluded.owner,tags=excluded.tags",
                 {host, ip, stamp, QStringLiteral("config"), role, crit, owner, tags});
            ++count;
        }
    };
    if (inTransaction_)
        applyAssets();
    else
        atomic(applyAssets);
    return count;
}

int Store::loadAssetDirectoryFile(const QString &filePath) {
    QFile f(filePath);
    if (!f.open(QIODevice::ReadOnly) || f.size() > 4 * 1024 * 1024)
        return 0;
    QJsonParseError pe{};
    const auto doc = QJsonDocument::fromJson(f.readAll(), &pe);
    if (pe.error != QJsonParseError::NoError)
        return 0;
    if (doc.isArray())
        return loadAssetDirectory(doc.array());
    if (doc.isObject() && doc.object().value("assets").isArray())
        return loadAssetDirectory(doc.object().value("assets").toArray());
    return 0;
}

QList<QVariantMap> Store::activeRules() const {
    if (rulesDirty_ || !rulesLoaded_.isValid() || rulesLoaded_.elapsed() > 5000) {
        cachedRules_ = rows("SELECT * FROM rules WHERE enabled=1");
        rulesLoaded_.start();
        rulesDirty_ = false;
    }
    return cachedRules_;
}
QList<DetectionRule> Store::activeDetections() const {
    if (!inTransaction_ && !rulesDir_.isEmpty() &&
        (!rulesDirChecked_.isValid() || rulesDirChecked_.elapsed() > 2000)) {
        const_cast<Store *>(this)->reloadRulesFromDisk(false);
    }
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
    enrichEventWithIoc(e, ioc);

    // Offline geo/subnet classification & asset enrichment
    const QString ipForGeo = !e.ip.isEmpty() ? e.ip : e.fields.value("source.ip").toString();
    const QString geoLabel = classifyIpGeo(ipForGeo);
    if (!geoLabel.isEmpty() && !e.fields.contains("source.geo"))
        e.fields.insert("source.geo", geoLabel);

    const QString userName = e.fields.value("user.name").toString().left(256);
    AssetProfile assetProfile;
    assetProfile.host = e.host.left(256);
    assetProfile.ip = e.ip.left(64);
    if (!e.host.isEmpty()) {
        exec("INSERT INTO assets(host,ip,last_seen,source,last_user) VALUES(?,?,?,?,?) ON CONFLICT(host) DO UPDATE "
             "SET ip=CASE WHEN excluded.ip='' THEN assets.ip ELSE excluded.ip END,"
             "last_seen=excluded.last_seen,source=excluded.source,"
             "last_user=CASE WHEN excluded.last_user='' THEN assets.last_user ELSE excluded.last_user END",
             {e.host.left(256), e.ip.left(64), now, e.source.left(128), userName});
        const auto assetRow =
            rows("SELECT role,criticality,owner,tags FROM assets WHERE host=?", {e.host.left(256)}).value(0);
        if (!assetRow.isEmpty()) {
            if (!assetRow["role"].toString().isEmpty())
                assetProfile.role = assetRow["role"].toString();
            if (!assetRow["criticality"].toString().isEmpty())
                assetProfile.criticality = assetRow["criticality"].toString();
            assetProfile.owner = assetRow["owner"].toString();
            assetProfile.tags = assetRow["tags"].toString();
        }
    }
    enrichEventWithAsset(e, assetProfile);
    const QString &assetCriticality = assetProfile.criticality;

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
                                  const QString &rawLevel, const QString &tagsCsv, int windowSecs) -> qint64 {
        const QString effLevel = escalateSeverity(rawLevel, assetCriticality);
        const QString slaDue = computeSlaDue(effLevel, nowDt);
        const int dedupSecs = qMax(600, windowSecs);
        const auto dedupSince = nowDt.addSecs(-dedupSecs).toString(Qt::ISODateWithMs);
        const auto existing = rows(
            "SELECT id FROM incidents WHERE detection_id=? AND title=? AND host=? "
            "AND status IN ('open','investigating','New','In Progress') AND (last_seen>=? OR time>=?) ORDER BY id DESC LIMIT 1",
            {detId, title.left(256), incHost, dedupSince, dedupSince});
        qint64 incId = 0;
        if (!existing.isEmpty()) {
            incId = existing.first()["id"].toLongLong();
            exec("UPDATE incidents SET hits=COALESCE(hits,1)+1, last_seen=?, updated_at=? WHERE id=?",
                 {now, now, incId});
        } else {
            incId = exec(
                "INSERT INTO incidents(event_id,time,title,host,severity,status,detection_id,tags,hits,last_seen,sla_due,created_at,updated_at,closed_at) "
                "VALUES(?,?,?,?,?,'New',?,?,1,?,?,?,?,'')",
                {id, now, title.left(256), incHost, effLevel, detId, tagsCsv, now, slaDue, now, now});
            if (incId > 0) {
                exec("INSERT INTO incident_history(incident_id,changed_at,actor,old_status,new_status,assignee,note) "
                     "VALUES(?,?,?,?,?,?,?)",
                     {incId, now, QStringLiteral("siem-engine"), QStringLiteral(""), QStringLiteral("New"),
                      QStringLiteral(""), detId});
            }
        }
        incident = true;
        return incId;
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
            const qint64 incId = exec(
                "INSERT INTO incidents(event_id,time,title,host,severity,status,rule_id,sla_due,created_at,updated_at,closed_at) "
                "VALUES(?,?,?,?,?,'New',?,?,?,?,'')",
                {id, now, r["name"], e.host.left(256), effSev, rid, computeSlaDue(effSev, nowDt), now, now});
            if (incId > 0) {
                exec("INSERT INTO incident_history(incident_id,changed_at,actor,old_status,new_status,assignee,note) "
                     "VALUES(?,?,?,?,?,?,?)",
                     {incId, now, QStringLiteral("siem-engine"), QStringLiteral(""), QStringLiteral("New"),
                      QStringLiteral(""), r["name"].toString()});
            }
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
        const qint64 incId = raiseOrDeduplicate(dr.id, title, incHost, dr.level, dr.tags.join(','), dr.thresholdWindowSeconds);
        if (dr.response.isActive())
            executeRuleResponseInTransaction(dr.response, e, dr.id, dr.title, incHost, incId);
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
                const qint64 incId = raiseOrDeduplicate(sr.id, title, incHost, sr.level, sr.tags.join(','), sr.windowSeconds);
                if (sr.response.isActive())
                    executeRuleResponseInTransaction(sr.response, e, sr.id, sr.title, incHost, incId);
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
        const qint64 incId = exec(
            "INSERT INTO incidents(event_id,time,title,host,severity,status,sla_due,created_at,updated_at,closed_at) "
            "VALUES(?,?,?,?,?,'New',?,?,?,'')",
            {id, now, e.message.left(160), e.host.left(256), effSev, computeSlaDue(effSev, nowDt), now, now});
        if (incId > 0) {
            exec("INSERT INTO incident_history(incident_id,changed_at,actor,old_status,new_status,assignee,note) "
                 "VALUES(?,?,?,?,?,?,?)",
                 {incId, now, QStringLiteral("siem-engine"), QStringLiteral(""), QStringLiteral("New"),
                  QStringLiteral(""), QStringLiteral("severity-escalation")});
        }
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
QString Store::normalizeIncidentStatus(const QString &status) {
    const QString s = status.trimmed();
    if (s == QLatin1String("open") || s == QLatin1String("investigating") ||
        s == QLatin1String("resolved") || s == QLatin1String("false_positive"))
        return s;
    if (s.compare(QLatin1String("New"), Qt::CaseInsensitive) == 0)
        return QStringLiteral("New");
    if (s.compare(QLatin1String("In Progress"), Qt::CaseInsensitive) == 0 ||
        s.compare(QLatin1String("in_progress"), Qt::CaseInsensitive) == 0)
        return QStringLiteral("In Progress");
    if (s == QLatin1String("Resolved"))
        return QStringLiteral("Resolved");
    if (s.compare(QLatin1String("False Positive"), Qt::CaseInsensitive) == 0)
        return QStringLiteral("False Positive");
    throw std::runtime_error("Invalid incident state");
}

bool Store::isClosedIncidentStatus(const QString &status) {
    const QString s = status.trimmed().toLower();
    return s == QLatin1String("resolved") || s == QLatin1String("false_positive") ||
           s == QLatin1String("false positive");
}

bool Store::isOpenIncidentStatus(const QString &status) {
    return !isClosedIncidentStatus(status);
}

void Store::updateIncidentWorkflow(qint64 id, const QString &status, const QString &assignee,
                                   const QString &note, const QString &actor, bool updateAssignee) {
    const QString normStatus = normalizeIncidentStatus(status);
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    const QString cleanNote = note.left(4096);
    const QString cleanAssignee = assignee.trimmed().left(128);
    const QString cleanActor = actor.trimmed().isEmpty() ? QStringLiteral("local") : actor.trimmed().left(128);

    auto applyUpdate = [&] {
        const auto curRows = rows("SELECT status,assignee,closed_at FROM incidents WHERE id=?", {id});
        if (curRows.isEmpty())
            throw std::runtime_error("Incident not found");
        const QString oldStatus = curRows.first()["status"].toString();
        const QString effAssignee = updateAssignee ? cleanAssignee : curRows.first()["assignee"].toString();
        QString closedAt = curRows.first()["closed_at"].toString();
        if (isClosedIncidentStatus(normStatus)) {
            if (closedAt.isEmpty() || !isClosedIncidentStatus(oldStatus))
                closedAt = now;
        } else {
            closedAt.clear();
        }
        exec("UPDATE incidents SET status=?,assignee=?,note=?,updated_at=?,closed_at=? WHERE id=?",
             {normStatus, effAssignee, cleanNote, now, closedAt, id});
        exec("INSERT INTO incident_history(incident_id,changed_at,actor,old_status,new_status,assignee,note) "
             "VALUES(?,?,?,?,?,?,?)",
             {id, now, cleanActor, oldStatus, normStatus, effAssignee, cleanNote});
        auditInTransaction("incident.update", QString("#%1 → %2: %3").arg(id).arg(normStatus, cleanNote));
    };
    if (inTransaction_) {
        applyUpdate();
    } else {
        atomic(applyUpdate);
        emit changed();
    }
}

QList<QVariantMap> Store::incidentHistory(qint64 id) const {
    return rows("SELECT id,incident_id,changed_at,actor,old_status,new_status,assignee,note "
                "FROM incident_history WHERE incident_id=? ORDER BY id ASC LIMIT 500",
                {id});
}

void Store::setIncidentStatus(qint64 id, const QString &status, const QString &note) {
    updateIncidentWorkflow(id, status, QString(), note, QStringLiteral("local"), false);
}

QString Store::activeResponseMode() const {
    const QString raw = scalar("SELECT value FROM meta WHERE key='active_response.mode'").toString().trimmed().toLower();
    return raw == QLatin1String("enforce") ? QStringLiteral("enforce") : QStringLiteral("audit");
}

void Store::setActiveResponseMode(const QString &mode, const QString &actor) {
    const QString m = mode.trimmed().toLower();
    if (m != QLatin1String("audit") && m != QLatin1String("enforce"))
        throw std::runtime_error("Active Response mode must be 'audit' or 'enforce'");
    auto applyMode = [&] {
        exec("INSERT INTO meta(key,value) VALUES('active_response.mode',?) "
             "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
             {m});
        auditInTransaction("response.set_mode", QString("%1 → %2").arg(actor, m));
    };
    if (inTransaction_)
        applyMode();
    else {
        atomic(applyMode);
        emit changed();
    }
}

QStringList Store::protectedAllowlist() const {
    QStringList out{
        QStringLiteral("127.0.0.0/8"),
        QStringLiteral("::1/128"),
        QStringLiteral("169.254.0.0/16"),
        QStringLiteral("fe80::/10"),
    };
    for (const auto &r : rows("SELECT entry FROM response_allowlist ORDER BY system_protected DESC, entry ASC")) {
        const QString e = r["entry"].toString().trimmed();
        if (!e.isEmpty() && !out.contains(e))
            out << e;
    }
    return out;
}

void Store::addAllowlistEntry(const QString &ipOrCidr, const QString &label, bool systemProtected,
                              const QString &actor) {
    const QString trimmed = ipOrCidr.trimmed();
    if (!isValidIpOrCidr(trimmed, true))
        throw std::runtime_error("Invalid IP or CIDR for protected allowlist");
    const QString canon = canonicalizeIpOrCidr(trimmed);
    const QString cleanLabel = label.trimmed().left(128);
    const QString stamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    auto applyAdd = [&] {
        exec("INSERT INTO response_allowlist(entry,label,system_protected,added) VALUES(?,?,?,?) "
             "ON CONFLICT(entry) DO UPDATE SET label=CASE WHEN excluded.label='' THEN response_allowlist.label ELSE excluded.label END,"
             "system_protected=CASE WHEN response_allowlist.system_protected=1 THEN 1 ELSE excluded.system_protected END",
             {canon, cleanLabel, systemProtected ? 1 : 0, stamp});
        // Purge any pre-existing block that falls inside the newly protected allowlist entry
        const QStringList allow{canon};
        for (const auto &b : rows("SELECT ip FROM blocked_ips")) {
            const QString bip = b["ip"].toString();
            if (isProtectedIp(bip, allow))
                exec("DELETE FROM blocked_ips WHERE ip=?", {bip});
        }
        auditInTransaction("response.allowlist.add", QString("%1: %2 (%3)").arg(actor, canon, cleanLabel));
    };
    if (inTransaction_)
        applyAdd();
    else {
        atomic(applyAdd);
        emit changed();
    }
}

void Store::removeAllowlistEntry(const QString &ipOrCidr, const QString &actor) {
    const QString canon = canonicalizeIpOrCidr(ipOrCidr.trimmed());
    if (canon.isEmpty())
        throw std::runtime_error("Invalid allowlist entry");
    auto applyRem = [&] {
        const auto cur = rows("SELECT system_protected FROM response_allowlist WHERE entry=?", {canon});
        if (cur.isEmpty())
            throw std::runtime_error("Allowlist entry not found");
        if (cur.first()["system_protected"].toInt() != 0)
            throw std::runtime_error("System-protected anti-lockout entry cannot be removed");
        exec("DELETE FROM response_allowlist WHERE entry=?", {canon});
        auditInTransaction("response.allowlist.remove", QString("%1: %2").arg(actor, canon));
    };
    if (inTransaction_)
        applyRem();
    else {
        atomic(applyRem);
        emit changed();
    }
}

qint64 Store::insertResponseEventInTransaction(const QString &host, const QString &ip, const QString &severity,
                                               const QString &action, const QString &message,
                                               const QJsonObject &extraFields) {
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QJsonObject fields = extraFields;
    fields.insert(QStringLiteral("event.action"), action);
    const QJsonObject rawObj{
        {"source", "Active Response"},
        {"action", action},
        {"message", message},
        {"timestamp", now},
    };
    return exec(
        "INSERT INTO events(time,received,source,host,category,severity,message,ip,raw,fields,event_code,user_name,outcome) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        {now, now, QStringLiteral("Active Response"), host.left(256), QStringLiteral("active_response"),
         severity, message.left(4096), ip.left(64),
         QString::fromUtf8(QJsonDocument(rawObj).toJson(QJsonDocument::Compact)),
         QString::fromUtf8(QJsonDocument(fields).toJson(QJsonDocument::Compact)),
         action.left(64), QStringLiteral("active-response"), QStringLiteral("success")});
}

QJsonObject Store::triggerIpBlockInTransaction(const QString &ip, int ttlMinutes, const QString &reason,
                                               qint64 incidentId, const QString &actor, bool automatic,
                                               const QString &explicitMode) {
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    exec("DELETE FROM blocked_ips WHERE expires<>'' AND expires<=?", {now});

    const QString trimmedIp = ip.trimmed();
    if (!isValidIpOrCidr(trimmedIp, false)) {
        if (!automatic)
            throw std::runtime_error("Valid non-local IP address required");
        return {{"blocked", false}, {"error", "invalid_ip"}};
    }
    const QString canonIp = canonicalizeIpOrCidr(trimmedIp);
    const QStringList allow = protectedAllowlist();
    if (isProtectedIp(canonIp, allow)) {
        if (!automatic)
            throw std::runtime_error("IP address is protected by anti-lockout allowlist");
        const QString msg = QString("[Anti-Lockout] Автоблокировка IP %1 отклонена: адрес защищён allowlist (%2)")
                                .arg(canonIp, reason.left(160));
        insertResponseEventInTransaction(QStringLiteral("sentinel-control"), canonIp, QStringLiteral("info"),
                                         QStringLiteral("active_response.allowlist_prevented"), msg,
                                         {{"target.ip", canonIp}, {"incident.id", incidentId}});
        if (incidentId > 0) {
            exec("INSERT INTO incident_comments(incident_id,author,created,comment) VALUES(?,?,?,?)",
                 {incidentId, QStringLiteral("Active Response"), now, msg});
        }
        return {{"blocked", false}, {"protected", true}, {"ip", canonIp}};
    }

    const int boundedTtl = qBound(1, ttlMinutes > 0 ? ttlMinutes : (automatic ? 30 : 60), 43200);
    const QString expires =
        QDateTime::currentDateTimeUtc().addSecs(qint64(boundedTtl) * 60).toString(Qt::ISODateWithMs);
    QString mode = explicitMode.trimmed().toLower();
    if (mode != QLatin1String("audit") && mode != QLatin1String("enforce"))
        mode = automatic ? activeResponseMode() : QStringLiteral("enforce");
    const QString srcKind = automatic ? QStringLiteral("auto") : QStringLiteral("manual");
    const QString cleanReason = reason.left(256);
    const QString cleanActor = actor.trimmed().isEmpty() ? QStringLiteral("active-response") : actor.left(128);

    // Avoid spamming duplicate auto-ban events while an active entry already exists with >= same mode
    if (automatic) {
        const auto existing = rows("SELECT mode,expires FROM blocked_ips WHERE ip=? AND expires>?", {canonIp, now});
        if (!existing.isEmpty() && (existing.first()["mode"].toString() == QLatin1String("enforce") ||
                                    existing.first()["mode"].toString() == mode)) {
            return {{"blocked", mode == QLatin1String("enforce")},
                    {"audit_only", mode == QLatin1String("audit")},
                    {"deduplicated", true},
                    {"ip", canonIp},
                    {"mode", mode},
                    {"expires", existing.first()["expires"].toString()}};
        }
    }

    exec("INSERT INTO blocked_ips(ip,reason,incident_id,created,expires,created_by,mode,source,ttl_minutes) "
         "VALUES(?,?,?,?,?,?,?,?,?) "
         "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason,incident_id=excluded.incident_id,"
         "created=excluded.created,expires=excluded.expires,created_by=excluded.created_by,"
         "mode=excluded.mode,source=excluded.source,ttl_minutes=excluded.ttl_minutes",
         {canonIp, cleanReason, incidentId, now, expires, cleanActor, mode, srcKind, boundedTtl});

    if (automatic) {
        const QString action = mode == QLatin1String("audit")
                                   ? QStringLiteral("active_response.would_block_ip")
                                   : QStringLiteral("active_response.block_ip");
        const QString msg =
            mode == QLatin1String("audit")
                ? QString("[Audit-only / Dry-run] Намерение автоблокировки IP %1 на %2 мин (%3) — трафик не блокируется")
                      .arg(canonIp)
                      .arg(boundedTtl)
                      .arg(cleanReason)
                : QString("[Enforce] Активная блокировка IP %1 на %2 мин (%3)")
                      .arg(canonIp)
                      .arg(boundedTtl)
                      .arg(cleanReason);
        insertResponseEventInTransaction(
            QStringLiteral("sentinel-control"), canonIp,
            mode == QLatin1String("enforce") ? QStringLiteral("medium") : QStringLiteral("info"), action, msg,
            {{"target.ip", canonIp},
             {"response.mode", mode},
             {"response.ttl_minutes", boundedTtl},
             {"incident.id", incidentId}});
        if (incidentId > 0) {
            exec("INSERT INTO incident_comments(incident_id,author,created,comment) VALUES(?,?,?,?)",
                 {incidentId, QStringLiteral("Active Response"), now, msg});
            const QString curSt = scalar("SELECT status FROM incidents WHERE id=?", {incidentId}).toString();
            exec("INSERT INTO incident_history(incident_id,changed_at,actor,old_status,new_status,assignee,note) "
                 "VALUES(?,?,?,?,?,?,?)",
                 {incidentId, now, QStringLiteral("Active Response"), curSt, curSt, QStringLiteral(""), msg});
        }
    }
    auditInTransaction(automatic ? "response.auto_block_ip" : "response.block_ip",
                       QString("%1 (%2, ttl=%3m)").arg(canonIp, mode).arg(boundedTtl));
    return {{"blocked", mode == QLatin1String("enforce")},
            {"audit_only", mode == QLatin1String("audit")},
            {"ip", canonIp},
            {"mode", mode},
            {"ttl_minutes", boundedTtl},
            {"expires", expires}};
}

QJsonObject Store::triggerIpBlock(const QString &ip, int ttlMinutes, const QString &reason,
                                  qint64 incidentId, const QString &actor, bool automatic,
                                  const QString &explicitMode) {
    QJsonObject res;
    if (inTransaction_) {
        res = triggerIpBlockInTransaction(ip, ttlMinutes, reason, incidentId, actor, automatic, explicitMode);
    } else {
        atomic([&] {
            res = triggerIpBlockInTransaction(ip, ttlMinutes, reason, incidentId, actor, automatic, explicitMode);
        });
        emit changed();
    }
    return res;
}

void Store::unblockIp(const QString &ip, const QString &actor) {
    const QString canon = canonicalizeIpOrCidr(ip.trimmed());
    if (canon.isEmpty() || canon.contains('/'))
        throw std::runtime_error("Valid IP address required");
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    auto applyUnblock = [&] {
        const auto cur = rows("SELECT incident_id,mode FROM blocked_ips WHERE ip=?", {canon});
        exec("DELETE FROM blocked_ips WHERE ip=?", {canon});
        if (!cur.isEmpty()) {
            const qint64 incId = cur.first()["incident_id"].toLongLong();
            const QString msg = QString("Блокировка IP %1 снята оператором %2").arg(canon, actor);
            insertResponseEventInTransaction(QStringLiteral("sentinel-control"), canon, QStringLiteral("info"),
                                             QStringLiteral("active_response.unblock_ip"), msg,
                                             {{"target.ip", canon}, {"incident.id", incId}});
            if (incId > 0) {
                exec("INSERT INTO incident_comments(incident_id,author,created,comment) VALUES(?,?,?,?)",
                     {incId, actor.left(128), now, msg});
            }
        }
        auditInTransaction("response.unblock_ip", QString("%1: %2").arg(actor, canon));
    };
    if (inTransaction_)
        applyUnblock();
    else {
        atomic(applyUnblock);
        emit changed();
    }
}

int Store::expireActiveBlocks() {
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    int expiredCount = 0;
    auto sweep = [&] {
        const auto expired =
            rows("SELECT ip,incident_id,mode,ttl_minutes FROM blocked_ips WHERE expires<>'' AND expires<=?", {now});
        for (const auto &b : expired) {
            const QString bip = b["ip"].toString();
            const qint64 incId = b["incident_id"].toLongLong();
            exec("DELETE FROM blocked_ips WHERE ip=?", {bip});
            const QString msg =
                QString("Автоматическое снятие блокировки IP %1 по истечении TTL (%2 мин)")
                    .arg(bip)
                    .arg(b["ttl_minutes"].toInt());
            insertResponseEventInTransaction(QStringLiteral("sentinel-control"), bip, QStringLiteral("info"),
                                             QStringLiteral("active_response.unblock_expired"), msg,
                                             {{"target.ip", bip}, {"incident.id", incId}});
            if (incId > 0 && scalar("SELECT 1 FROM incidents WHERE id=?", {incId}).isValid()) {
                exec("INSERT INTO incident_comments(incident_id,author,created,comment) VALUES(?,?,?,?)",
                     {incId, QStringLiteral("Active Response"), now, msg});
            }
            ++expiredCount;
        }
    };
    if (inTransaction_)
        sweep();
    else {
        atomic(sweep);
        if (expiredCount > 0)
            emit changed();
    }
    return expiredCount;
}

void Store::executeRuleResponseInTransaction(const ActiveResponseSpec &spec, const Event &e,
                                             const QString &ruleId, const QString &ruleTitle,
                                             const QString &incHost, qint64 incidentId) {
    if (!spec.isActive() || incidentId <= 0)
        return;
    if (e.source == QLatin1String("Active Response") || e.category == QLatin1String("active_response"))
        return;

    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    if (spec.action == QLatin1String("block_ip")) {
        QString candidateIp;
        if (!spec.targetField.isEmpty())
            candidateIp = e.fields.value(spec.targetField).toString().trimmed();
        if (candidateIp.isEmpty())
            candidateIp = e.fields.value(QStringLiteral("source.ip")).toString().trimmed();
        if (candidateIp.isEmpty())
            candidateIp = e.ip.trimmed();
        if (candidateIp.isEmpty())
            return;
        triggerIpBlockInTransaction(candidateIp, spec.ttlMinutes, QString("rule:%1").arg(ruleId),
                                    incidentId, QStringLiteral("active-response"), true, QString());
        return;
    }

    if (spec.action == QLatin1String("scan_path")) {
        QString targetPath;
        if (!spec.targetField.isEmpty())
            targetPath = e.fields.value(spec.targetField).toString().trimmed();
        if (targetPath.isEmpty())
            targetPath = e.fields.value(QStringLiteral("file.path")).toString().trimmed();
        if (targetPath.isEmpty())
            targetPath = e.raw.value(QStringLiteral("path")).toString().trimmed();

        const QString mode = activeResponseMode();
        if (mode == QLatin1String("audit")) {
            const QString msg =
                QString("[Audit-only / Dry-run] Намерение запуска AV-сканирования %1 на узле %2 (%3)")
                    .arg(targetPath.isEmpty() ? QStringLiteral("<policy paths>") : targetPath, incHost, ruleId);
            insertResponseEventInTransaction(
                incHost, e.ip, QStringLiteral("info"), QStringLiteral("active_response.would_scan_path"), msg,
                {{"file.path", targetPath}, {"response.mode", mode}, {"incident.id", incidentId}});
            exec("INSERT INTO incident_comments(incident_id,author,created,comment) VALUES(?,?,?,?)",
                 {incidentId, QStringLiteral("Active Response"), now, msg});
            return;
        }

        // Enforce mode: queue on-demand scan command if host is an active Fleet device
        if (!scalar("SELECT 1 FROM schema_migrations WHERE version=2").isValid())
            return;
        const auto devs = rows(
            "SELECT identity FROM fleet_devices WHERE LOWER(hostname)=LOWER(?) AND revoked=0 ORDER BY last_seen DESC LIMIT 1",
            {incHost});
        if (devs.isEmpty()) {
            const QString msg =
                QString("[Active Response] AV-сканирование пропущено: для узла %1 нет активного агента").arg(incHost);
            insertResponseEventInTransaction(incHost, e.ip, QStringLiteral("info"),
                                             QStringLiteral("active_response.scan_skipped"), msg,
                                             {{"file.path", targetPath}, {"incident.id", incidentId}});
            return;
        }
        const QString devId = devs.first()["identity"].toString();
        if (scalar("SELECT COUNT(*) FROM fleet_commands WHERE device=? AND state='queued'", {devId}).toInt() >= 8)
            return;
        const QString cmdId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const QJsonObject payload{
            {"path", targetPath},
            {"incident_id", incidentId},
            {"rule_id", ruleId},
            {"auto", true},
        };
        exec("INSERT INTO fleet_commands(id,device,kind,payload,created) VALUES(?,?,'scan',?,?)",
             {cmdId, devId, QString::fromUtf8(QJsonDocument(payload).toJson(QJsonDocument::Compact)), now});
        const QString msg =
            QString("[Enforce] Назначено on-demand AV-сканирование %1 на агенте %2 (команда %3)")
                .arg(targetPath.isEmpty() ? QStringLiteral("<policy paths>") : targetPath, incHost, cmdId.left(8));
        insertResponseEventInTransaction(
            incHost, e.ip, QStringLiteral("info"), QStringLiteral("active_response.scan_queued"), msg,
            {{"file.path", targetPath}, {"command.id", cmdId}, {"incident.id", incidentId}});
        exec("INSERT INTO incident_comments(incident_id,author,created,comment) VALUES(?,?,?,?)",
             {incidentId, QStringLiteral("Active Response"), now, msg});
        const QString curSt = scalar("SELECT status FROM incidents WHERE id=?", {incidentId}).toString();
        exec("INSERT INTO incident_history(incident_id,changed_at,actor,old_status,new_status,assignee,note) "
             "VALUES(?,?,?,?,?,?,?)",
             {incidentId, now, QStringLiteral("Active Response"), curSt, curSt, QStringLiteral(""), msg});
    }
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
        if (e.severity == "medium") {
            const QString nowIso = now.toString(Qt::ISODateWithMs);
            exec("INSERT INTO incidents(event_id,time,title,host,severity,status,created_at,updated_at,closed_at) "
                 "VALUES(?,?,?,?,?,'New',?,?,'')",
                 {id, nowIso, e.message, e.host, e.severity, nowIso, nowIso});
        }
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
    if (v == "New" || v.compare("new", Qt::CaseInsensitive) == 0)
        return QCoreApplication::translate("Store", "Новый");
    if (v == "In Progress" || v.compare("in progress", Qt::CaseInsensitive) == 0 || v == "in_progress")
        return QCoreApplication::translate("Store", "В работе");
    if (v == "open")
        return QCoreApplication::translate("Store", "Открыт");
    if (v == "investigating")
        return QCoreApplication::translate("Store", "Расследование");
    if (v == "resolved" || v == "Resolved")
        return QCoreApplication::translate("Store", "Решён");
    if (v == "false_positive" || v.compare("False Positive", Qt::CaseInsensitive) == 0)
        return QCoreApplication::translate("Store", "Ложное срабатывание");
    return v;
}
} // namespace siem
