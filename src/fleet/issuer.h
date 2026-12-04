#pragma once
#include <QByteArray>
#include <QJsonObject>
#include <QString>

namespace siem::fleet {

struct IssuedIdentity {
    QByteArray privateKeyPem;
    QByteArray certificatePem;
    QString fingerprint;
};

QString renewalConfigurationError(const QJsonObject &config);
IssuedIdentity issueClientCertificate(const QJsonObject &config, const QString &commonName);

} // namespace siem::fleet

