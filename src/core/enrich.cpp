#include "enrich.h"
#include <QHostAddress>
#include <QJsonObject>

namespace siem {
namespace {
bool inCidr(const QHostAddress &addr, const char *cidr) {
    const auto sub = QHostAddress::parseSubnet(QString::fromLatin1(cidr));
    return !sub.first.isNull() && sub.second >= 0 && addr.isInSubnet(sub.first, sub.second);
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
