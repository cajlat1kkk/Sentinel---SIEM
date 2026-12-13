#pragma once
#include "repository.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QVariantMap>

namespace siem::fleet::detail {

inline QString json(const QJsonObject &o) {
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
}

inline QJsonArray records(const QList<QVariantMap> &rows) {
    QJsonArray a;
    for (const auto &r : rows)
        a.append(QJsonObject::fromVariantMap(r));
    return a;
}

inline bool fingerprintValid(const QString &id) {
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(id).hasMatch();
}

inline int severityRank(const QString &s) {
    if (s == QLatin1String("critical"))
        return 4;
    if (s == QLatin1String("high"))
        return 3;
    if (s == QLatin1String("medium"))
        return 2;
    if (s == QLatin1String("low"))
        return 1;
    return 0;
}

} // namespace siem::fleet::detail
