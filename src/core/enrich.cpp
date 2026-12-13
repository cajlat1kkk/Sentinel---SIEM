#include "enrich.h"
#include "store.h"
#include <QUrl>

namespace siem {
namespace {
bool inCidr(const QHostAddress &addr, const char *cidr) {
    const auto sub = QHostAddress::parseSubnet(QString::fromLatin1(cidr));
    return !sub.first.isNull() && sub.second >= 0 && addr.isInSubnet(sub.first, sub.second);
}

void appendUniqueJsonTag(QJsonObject &fields, const QString &arrayKey, const QString &tag) {
    if (tag.isEmpty())
        return;
    auto arr = fields.value(arrayKey).toArray();
    if (!arr.contains(QJsonValue(tag))) {
        arr.append(tag);
        fields.insert(arrayKey, arr);
    }
}
} // namespace

QString classifyIpGeo(const QString &ip, const QJsonArray &customSubnets) {
    const QHostAddress addr(ip.trimmed());
    if (addr.isNull())
        return {};
    for (const auto &v : customSubnets) {
        const auto obj = v.toObject();
        const QString label = obj.value("label").toString().trimmed();
        const auto sub = QHostAddress::parseSubnet(obj.value("cidr").toString().trimmed());
        if (!label.isEmpty() && !sub.first.isNull() && sub.second >= 0 &&
            addr.isInSubnet(sub.first, sub.second))
            return label;
    }
    if (addr.isLoopback())
        return QStringLiteral("Loopback");
    if (inCidr(addr, "169.254.0.0/16") || inCidr(addr, "fe80::/10"))
        return QStringLiteral("Link-Local");
    if (inCidr(addr, "10.0.0.0/8") || inCidr(addr, "172.16.0.0/12") ||
        inCidr(addr, "192.168.0.0/16") || inCidr(addr, "fc00::/7"))
        return QStringLiteral("LAN");
    if (inCidr(addr, "100.64.0.0/10"))
        return QStringLiteral("CGNAT");
    if (inCidr(addr, "192.0.2.0/24") || inCidr(addr, "198.51.100.0/24") ||
        inCidr(addr, "203.0.113.0/24"))
        return QStringLiteral("Test-Net");
    const QString norm = addr.toString();
    if (norm == "1.1.1.1" || norm == "1.0.0.1" || norm == "8.8.8.8" ||
        norm == "8.8.4.4" || norm == "9.9.9.9")
        return QStringLiteral("Public-DNS");
    return QStringLiteral("External");
}

void enrichEventWithAsset(Event &e, const AssetProfile &asset) {
    const QString crit = asset.criticality.trimmed().isEmpty() ? QStringLiteral("medium")
                                                               : asset.criticality.trimmed().toLower();
    const QString role = asset.role.trimmed().isEmpty() ? QStringLiteral("endpoint")
                                                        : asset.role.trimmed().toLower();
    e.fields.insert(QStringLiteral("asset.criticality"), crit);
    e.fields.insert(QStringLiteral("asset.role"), role);
    if (!asset.owner.trimmed().isEmpty())
        e.fields.insert(QStringLiteral("asset.owner"), asset.owner.trimmed());
    if (!asset.tags.trimmed().isEmpty())
        e.fields.insert(QStringLiteral("asset.tags"), asset.tags.trimmed());

    appendUniqueJsonTag(e.fields, QStringLiteral("risk.tags"), QStringLiteral("role:") + role);
    if (crit == QLatin1String("critical") || crit == QLatin1String("high")) {
        appendUniqueJsonTag(e.fields, QStringLiteral("risk.tags"), QStringLiteral("asset:") + crit);
        appendUniqueJsonTag(e.fields, QStringLiteral("tags"), QStringLiteral("asset:") + crit);
    }
}

bool enrichEventWithIoc(Event &e, const IocFeedSet &ioc) {
    if (ioc.isEmpty())
        return false;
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
            type = QStringLiteral("ip");
            src = ioc.ips.value(norm);
            return;
        }
        for (const auto &c : ioc.cidrs) {
            if (addr.isInSubnet(c.net, c.prefix)) {
                matched = c.text;
                type = QStringLiteral("cidr");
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
                type = QStringLiteral("domain");
                src = ioc.domains.value(cand);
                return;
            }
        }
    };

    checkIp(e.fields.value(QStringLiteral("source.ip")).toString());
    checkIp(e.fields.value(QStringLiteral("destination.ip")).toString());
    checkIp(e.ip);

    const QString urlVal = e.fields.value(QStringLiteral("url.full")).toString();
    if (matched.isEmpty() && !urlVal.isEmpty()) {
        if (ioc.urls.contains(urlVal)) {
            matched = urlVal;
            type = QStringLiteral("url");
            src = ioc.urls.value(urlVal);
        } else {
            const QString host = QUrl(urlVal).host();
            if (!host.isEmpty())
                checkDomain(host);
        }
    }
    checkDomain(e.fields.value(QStringLiteral("dns.question.name")).toString());
    checkDomain(e.fields.value(QStringLiteral("http.host")).toString());

    QString sha = e.fields.value(QStringLiteral("file.hash.sha256")).toString().trimmed().toLower();
    if (sha.isEmpty())
        sha = e.raw.value(QStringLiteral("sha256")).toString().trimmed().toLower();
    if (matched.isEmpty() && !sha.isEmpty() && ioc.sha256.contains(sha)) {
        matched = sha;
        type = QStringLiteral("sha256");
        src = ioc.sha256.value(sha);
    }

    if (matched.isEmpty())
        return false;

    e.fields.insert(QStringLiteral("threat.indicator.matched"), matched);
    e.fields.insert(QStringLiteral("threat.indicator.type"), type);
    e.fields.insert(QStringLiteral("threat.indicator.source"), src);
    e.fields.insert(QStringLiteral("risk.level"), QStringLiteral("high"));

    for (const QString &tag :
         {QStringLiteral("ioc"), QStringLiteral("ioc:") + type, QStringLiteral("risk:high")}) {
        appendUniqueJsonTag(e.fields, QStringLiteral("tags"), tag);
        appendUniqueJsonTag(e.fields, QStringLiteral("risk.tags"), tag);
    }
    return true;
}

QString escalateSeverity(const QString &severity, const QString &assetCriticality) {
    const QString s = severity.trimmed().toLower();
    if (assetCriticality.trimmed().toLower() != "critical")
        return s.isEmpty() ? QStringLiteral("medium") : s;
    if (s == "info" || s == "low")
        return QStringLiteral("medium");
    if (s == "medium")
        return QStringLiteral("high");
    return QStringLiteral("critical");
}

int slaMinutesForSeverity(const QString &severity) {
    const QString s = severity.trimmed().toLower();
    if (s == "critical")
        return 15;
    if (s == "high")
        return 60;
    if (s == "medium")
        return 240;
    return 1440;
}

QString computeSlaDue(const QString &severity, const QDateTime &now) {
    const QDateTime base = now.isValid() ? now.toUTC() : QDateTime::currentDateTimeUtc();
    return base.addSecs(qint64(slaMinutesForSeverity(severity)) * 60).toString(Qt::ISODateWithMs);
}
} // namespace siem
