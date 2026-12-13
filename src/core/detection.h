#pragma once
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>
#include <QRegularExpression>
#include <memory>

namespace siem {
struct Event;

struct ActiveResponseSpec {
    QString action; // "", "block_ip", "scan_path"
    QString targetField;
    int ttlMinutes = 30;
    bool isActive() const {
        return !action.isEmpty();
    }
};

struct DetectionRule {
    QString id;
    QString title;
    QString level; // info, low, medium, high, critical
    QStringList tags;
    QString product;
    QString service;
    QString category;
    int thresholdCount = 1;
    int thresholdWindowSeconds = 60;
    QStringList groupBy;
    bool hasOutsideHours = false;
    int outsideStart = 8;
    int outsideEnd = 20;
    ActiveResponseSpec response;
    QJsonObject rawBody;

    struct ConditionNode;
    std::shared_ptr<ConditionNode> conditionRoot;

    struct FieldMatcher {
        QString field;
        enum Mode { Exact, Contains, StartsWith, EndsWith, Regex, Cidr, Exists } mode = Exact;
        bool matchAll = false;
        QStringList values;
        QList<QRegularExpression> regexes;
        QList<QPair<QHostAddress, int>> subnets;
    };
    struct SelectionItem {
        bool isKeywords = false;
        QStringList keywords;
        QList<FieldMatcher> fieldMatchers;
    };
    struct Selection {
        QString name;
        QList<SelectionItem> alternatives;
    };
    QMap<QString, Selection> selections;

    static DetectionRule compile(const QJsonObject &json, QString *error = nullptr);
    bool matches(const Event &event, QString *reason = nullptr) const;
    QString groupKey(const Event &event) const;
};

QJsonArray builtinDetectionRules();

struct SequenceRule {
    QString id;
    QString title;
    QString level;
    QStringList tags;
    int windowSeconds = 600;
    QStringList groupBy;
    QList<DetectionRule> stages;
    ActiveResponseSpec response;
    QJsonObject rawBody;

    static SequenceRule compile(const QJsonObject &json, QString *error = nullptr);
    QString groupKey(const Event &event) const;
};

QJsonArray builtinSequenceRules();

} // namespace siem
