#pragma once
#include <QDateTime>
#include <QJsonArray>
#include <QString>

namespace siem {
// Offline IP / subnet classifier: returns LAN, Loopback, Link-Local, CGNAT,
// Public-DNS, Test-Net, External, or a custom label from customSubnets.
QString classifyIpGeo(const QString &ip, const QJsonArray &customSubnets = {});

// Escalate severity one step when the target asset has criticality == "critical".
QString escalateSeverity(const QString &severity, const QString &assetCriticality);

int slaMinutesForSeverity(const QString &severity);

QString computeSlaDue(const QString &severity,
                      const QDateTime &now = QDateTime::currentDateTimeUtc());
} // namespace siem
