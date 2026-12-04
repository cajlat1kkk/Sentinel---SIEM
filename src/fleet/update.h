#pragma once
#include <QJsonObject>
#include <QString>

namespace siem::fleet {

QString nativeReleasePlatform();
QString updatesConfigurationError(const QJsonObject &config);
QJsonObject verifyRelease(const QString &manifestPath, const QString &signaturePath,
                          const QString &publicKeyPath, const QString &packagePath,
                          qint64 minimumSequence = 0,
                          const QString &expectedPlatform = nativeReleasePlatform());

} // namespace siem::fleet

