#pragma once
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace siem {

struct LoadedRuleBundle {
    QJsonArray detections;
    QJsonArray sequences;
    QString fingerprint;
    QStringList errors;
};

QString defaultRulesDirectory();
QJsonObject parseSigmaYamlObject(const QString &yamlText, QString *error = nullptr);
LoadedRuleBundle loadRulesFromDirectory(const QString &directoryPath);
QJsonArray fallbackDetectionRules();
QJsonArray fallbackSequenceRules();

} // namespace siem
