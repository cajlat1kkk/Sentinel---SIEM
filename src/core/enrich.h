#pragma once
#include <QDateTime>
#include <QHash>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QString>

namespace siem {
struct Event;

struct AssetProfile {
    QString host;
    QString ip;
    QString role = QStringLiteral("endpoint"); // endpoint, workstation, server, domain_controller, database, gateway
    QString criticality = QStringLiteral("medium"); // low, medium, high, critical
    QString owner;
    QString tags;
};

struct IocFeedSet {
    struct CidrEntry {
        QHostAddress net;
        int prefix = 0;
        QString text;
        QString source;
    };
    QHash<QString, QString> ips;
    QHash<QString, QString> domains;
    QHash<QString, QString> sha256;
    QHash<QString, QString> urls;
    QList<CidrEntry> cidrs;

    bool isEmpty() const {
        return ips.isEmpty() && domains.isEmpty() && sha256.isEmpty() && urls.isEmpty() && cidrs.isEmpty();
    }
};

// Offline IP / subnet classifier: returns LAN, Loopback, Link-Local, CGNAT,
// Public-DNS, Test-Net, External, or a custom label from customSubnets.
QString classifyIpGeo(const QString &ip, const QJsonArray &customSubnets = {});

// Enrich normalized event with asset directory attributes (role, criticality, owner, tags & risk tags).
void enrichEventWithAsset(Event &event, const AssetProfile &asset);

// Match normalized event against active IOC feed (IP, CIDR, domain, URL, SHA-256) and attach risk tags.
bool enrichEventWithIoc(Event &event, const IocFeedSet &ioc);

// Escalate severity when target asset has criticality == "critical" (or "high" for medium->high).
QString escalateSeverity(const QString &severity, const QString &assetCriticality);

int slaMinutesForSeverity(const QString &severity);

QString computeSlaDue(const QString &severity,
                      const QDateTime &now = QDateTime::currentDateTimeUtc());
} // namespace siem
