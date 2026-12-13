#include "detection.h"
#include "store.h"
#include <QMap>
#include <QRegularExpression>

namespace siem {
struct DetectionRule::ConditionNode {
    enum Type { And, Or, Not, Ref, Quantifier } type = Ref;
    QString name;
    bool quantAll = false;
    QString pattern; // prefix* or "them"
    std::shared_ptr<ConditionNode> left, right;
};

namespace {
QString normalizeLevel(const QString &lvl) {
    const QString l = lvl.trimmed().toLower();
    if (l == "informational")
        return "info";
    if (QStringList{"info", "low", "medium", "high", "critical"}.contains(l))
        return l;
    return {};
}

bool parseActiveResponseSpec(const QJsonObject &json, ActiveResponseSpec &spec, QString *error) {
    if (!json.contains("response") || json.value("response").isNull())
        return true;
    if (!json.value("response").isObject()) {
        if (error)
            *error = "response must be an object";
        return false;
    }
    const auto ro = json.value("response").toObject();
    const QString act = ro.value("action").toString().trimmed().toLower();
    if (act.isEmpty() || act == "none")
        return true;
    if (act == "block_ip") {
        spec.action = QStringLiteral("block_ip");
        spec.targetField = ro.value("target_field").toString("source.ip").trimmed();
        spec.ttlMinutes = ro.value("ttl_minutes").toInt(30);
        if (spec.ttlMinutes < 1 || spec.ttlMinutes > 43200) {
            if (error)
                *error = "response.ttl_minutes must be 1..43200";
            return false;
        }
        return true;
    }
    if (act == "scan_path" || act == "scan_file") {
        spec.action = QStringLiteral("scan_path");
        spec.targetField = ro.value("target_field").toString("file.path").trimmed();
        spec.ttlMinutes = 30;
        return true;
    }
    if (error)
        *error = "Unsupported response.action: " + act;
    return false;
}

QString mappedFieldName(const QString &sigmaField) {
    static const QMap<QString, QString> map{
        {"EventID", "event.code"},
        {"Image", "process.executable"},
        {"NewProcessName", "process.executable"},
        {"CommandLine", "process.command_line"},
        {"ParentImage", "process.parent_executable"},
        {"ParentProcessName", "process.parent_executable"},
        {"User", "user.name"},
        {"SubjectUserName", "user.name"},
        {"TargetUserName", "user.target"},
        {"IpAddress", "source.ip"},
        {"SourceIp", "source.ip"},
        {"DestinationIp", "destination.ip"},
        {"DestinationPort", "destination.port"},
        {"LogonType", "winlog.logon_type"},
        {"ServiceName", "service.name"},
        {"Channel", "log.channel"},
        {"Provider_Name", "event.provider"},
        {"TargetFilename", "file.path"},
        {"QueryName", "dns.question.name"},
        {"Hashes", "file.hash.sha256"},
        {"sha256", "file.hash.sha256"},
    };
    return map.value(sigmaField);
}

QStringList resolveField(const Event &e, const QString &field) {
    auto extractVal = [](const QJsonValue &v) -> QStringList {
        if (v.isUndefined() || v.isNull())
            return {};
        if (v.isArray()) {
            QStringList list;
            for (const auto &item : v.toArray())
                list << item.toVariant().toString();
            return list;
        }
        const QString s = v.toVariant().toString();
        return s.isEmpty() ? QStringList{} : QStringList{s};
    };

    const QString mapped = mappedFieldName(field);
    if (!mapped.isEmpty() && e.fields.contains(mapped)) {
        const auto res = extractVal(e.fields.value(mapped));
        if (!res.isEmpty())
            return res;
    }
    if (e.fields.contains(field)) {
        const auto res = extractVal(e.fields.value(field));
        if (!res.isEmpty())
            return res;
    }
    const auto winData = e.fields.value("winlog.event_data").toObject();
    if (winData.contains(field)) {
        const auto res = extractVal(winData.value(field));
        if (!res.isEmpty())
            return res;
    }
    if (field == "host")
        return e.host.isEmpty() ? QStringList{} : QStringList{e.host};
    if (field == "source")
        return e.source.isEmpty() ? QStringList{} : QStringList{e.source};
    if (field == "category")
        return e.category.isEmpty() ? QStringList{} : QStringList{e.category};
    if (field == "severity")
        return e.severity.isEmpty() ? QStringList{} : QStringList{e.severity};
    if (field == "message" || field == "Message")
        return e.message.isEmpty() ? QStringList{} : QStringList{e.message};
    if (field == "ip")
        return e.ip.isEmpty() ? QStringList{} : QStringList{e.ip};
    if (field.startsWith("raw.")) {
        const auto res = extractVal(e.raw.value(field.mid(4)));
        if (!res.isEmpty())
            return res;
    }
    return {};
}

bool matchSinglePattern(const DetectionRule::FieldMatcher &m, int idx, const QString &val) {
    switch (m.mode) {
    case DetectionRule::FieldMatcher::Exact:
        return val.compare(m.values[idx], Qt::CaseInsensitive) == 0;
    case DetectionRule::FieldMatcher::Contains:
        return val.contains(m.values[idx], Qt::CaseInsensitive);
    case DetectionRule::FieldMatcher::StartsWith:
        return val.startsWith(m.values[idx], Qt::CaseInsensitive);
    case DetectionRule::FieldMatcher::EndsWith:
        return val.endsWith(m.values[idx], Qt::CaseInsensitive);
    case DetectionRule::FieldMatcher::Regex:
        return m.regexes[idx].match(val).hasMatch();
    case DetectionRule::FieldMatcher::Cidr: {
        const QHostAddress addr(val);
        return !addr.isNull() && addr.isInSubnet(m.subnets[idx]);
    }
    case DetectionRule::FieldMatcher::Exists:
        return true;
    }
    return false;
}

bool matchFieldMatcher(const DetectionRule::FieldMatcher &m, const Event &e) {
    const QStringList vals = resolveField(e, m.field);
    if (m.mode == DetectionRule::FieldMatcher::Exists) {
        const bool wantExists = m.values.isEmpty() || m.values.first() != "false";
        return wantExists ? !vals.isEmpty() : vals.isEmpty();
    }
    if (vals.isEmpty())
        return false;
    const int count = m.mode == DetectionRule::FieldMatcher::Regex   ? m.regexes.size()
                    : m.mode == DetectionRule::FieldMatcher::Cidr    ? m.subnets.size()
                                                                     : m.values.size();
    if (m.matchAll) {
        for (int i = 0; i < count; ++i) {
            bool found = false;
            for (const auto &v : vals) {
                if (matchSinglePattern(m, i, v)) {
                    found = true;
                    break;
                }
            }
            if (!found)
                return false;
        }
        return true;
    }
    for (int i = 0; i < count; ++i) {
        for (const auto &v : vals) {
            if (matchSinglePattern(m, i, v))
                return true;
        }
    }
    return false;
}

bool matchSelection(const DetectionRule::Selection &sel, const Event &e) {
    for (const auto &item : sel.alternatives) {
        if (item.isKeywords) {
            for (const auto &kw : item.keywords) {
                if (!kw.isEmpty() && e.message.contains(kw, Qt::CaseInsensitive))
                    return true;
            }
        } else {
            bool allOk = true;
            for (const auto &fm : item.fieldMatchers) {
                if (!matchFieldMatcher(fm, e)) {
                    allOk = false;
                    break;
                }
            }
            if (allOk)
                return true;
        }
    }
    return false;
}

struct Token {
    enum Kind { Word, LParen, RParen, End } kind = Word;
    QString text;
};

QList<Token> tokenizeCondition(const QString &cond) {
    QList<Token> out;
    int i = 0;
    while (i < cond.size()) {
        const QChar ch = cond[i];
        if (ch.isSpace()) {
            ++i;
            continue;
        }
        if (ch == '(') {
            out.append(Token{Token::LParen, "("});
            ++i;
        } else if (ch == ')') {
            out.append(Token{Token::RParen, ")"});
            ++i;
        } else {
            const int start = i;
            while (i < cond.size() && !cond[i].isSpace() && cond[i] != '(' && cond[i] != ')')
                ++i;
            out.append(Token{Token::Word, cond.mid(start, i - start)});
        }
    }
    out.append(Token{Token::End, {}});
    return out;
}

class ConditionParser {
  public:
    ConditionParser(const QList<Token> &tokens, const QMap<QString, DetectionRule::Selection> &selections)
        : tokens_(tokens), selections_(selections) {}

    std::shared_ptr<DetectionRule::ConditionNode> parse(QString *error) {
        auto node = parseOr(error);
        if (!node)
            return nullptr;
        if (peek().kind != Token::End) {
            if (error)
                *error = "Unexpected token in condition: " + peek().text;
            return nullptr;
        }
        return node;
    }

  private:
    const QList<Token> &tokens_;
    const QMap<QString, DetectionRule::Selection> &selections_;
    int pos_ = 0;

    const Token &peek(int offset = 0) const {
        const int idx = pos_ + offset;
        return idx < tokens_.size() ? tokens_[idx] : tokens_.last();
    }
    Token take() {
        return pos_ < tokens_.size() ? tokens_[pos_++] : tokens_.last();
    }

    std::shared_ptr<DetectionRule::ConditionNode> parseOr(QString *error) {
        auto left = parseAnd(error);
        if (!left)
            return nullptr;
        while (peek().kind == Token::Word && peek().text.compare("or", Qt::CaseInsensitive) == 0) {
            take();
            auto right = parseAnd(error);
            if (!right)
                return nullptr;
            auto n = std::make_shared<DetectionRule::ConditionNode>();
            n->type = DetectionRule::ConditionNode::Or;
            n->left = left;
            n->right = right;
            left = n;
        }
        return left;
    }

    std::shared_ptr<DetectionRule::ConditionNode> parseAnd(QString *error) {
        auto left = parseNot(error);
        if (!left)
            return nullptr;
        while (peek().kind == Token::Word && peek().text.compare("and", Qt::CaseInsensitive) == 0) {
            take();
            auto right = parseNot(error);
            if (!right)
                return nullptr;
            auto n = std::make_shared<DetectionRule::ConditionNode>();
            n->type = DetectionRule::ConditionNode::And;
            n->left = left;
            n->right = right;
            left = n;
        }
        return left;
    }

    std::shared_ptr<DetectionRule::ConditionNode> parseNot(QString *error) {
        if (peek().kind == Token::Word && peek().text.compare("not", Qt::CaseInsensitive) == 0) {
            take();
            auto sub = parseNot(error);
            if (!sub)
                return nullptr;
            auto n = std::make_shared<DetectionRule::ConditionNode>();
            n->type = DetectionRule::ConditionNode::Not;
            n->left = sub;
            return n;
        }
        return parsePrimary(error);
    }

    std::shared_ptr<DetectionRule::ConditionNode> parsePrimary(QString *error) {
        if (peek().kind == Token::LParen) {
            take();
            auto sub = parseOr(error);
            if (!sub)
                return nullptr;
            if (peek().kind != Token::RParen) {
                if (error)
                    *error = "Missing ')' in condition";
                return nullptr;
            }
            take();
            return sub;
        }
        if (peek().kind != Token::Word) {
            if (error)
                *error = "Expected selection in condition";
            return nullptr;
        }
        const QString w = take().text;
        if ((w == "1" || w.compare("all", Qt::CaseInsensitive) == 0) && peek().kind == Token::Word &&
            peek().text.compare("of", Qt::CaseInsensitive) == 0) {
            take();
            if (peek().kind != Token::Word) {
                if (error)
                    *error = "Expected pattern after 'of'";
                return nullptr;
            }
            const QString pat = take().text;
            auto n = std::make_shared<DetectionRule::ConditionNode>();
            n->type = DetectionRule::ConditionNode::Quantifier;
            n->quantAll = w.compare("all", Qt::CaseInsensitive) == 0;
            n->pattern = pat;
            bool matchedAny = false;
            if (pat.compare("them", Qt::CaseInsensitive) == 0) {
                matchedAny = !selections_.isEmpty();
            } else if (pat.endsWith('*')) {
                const QString prefix = pat.left(pat.size() - 1);
                for (auto it = selections_.begin(); it != selections_.end(); ++it)
                    if (it.key().startsWith(prefix))
                        matchedAny = true;
            } else {
                matchedAny = selections_.contains(pat);
            }
            if (!matchedAny) {
                if (error)
                    *error = "No selections match quantifier: " + pat;
                return nullptr;
            }
            return n;
        }
        if (!selections_.contains(w)) {
            if (error)
                *error = "Unknown selection in condition: " + w;
            return nullptr;
        }
        auto n = std::make_shared<DetectionRule::ConditionNode>();
        n->type = DetectionRule::ConditionNode::Ref;
        n->name = w;
        return n;
    }
};

bool evalNode(const DetectionRule::ConditionNode &node,
              const QMap<QString, DetectionRule::Selection> &selections, const Event &e) {
    switch (node.type) {
    case DetectionRule::ConditionNode::And:
        return evalNode(*node.left, selections, e) && evalNode(*node.right, selections, e);
    case DetectionRule::ConditionNode::Or:
        return evalNode(*node.left, selections, e) || evalNode(*node.right, selections, e);
    case DetectionRule::ConditionNode::Not:
        return !evalNode(*node.left, selections, e);
    case DetectionRule::ConditionNode::Ref:
        return matchSelection(selections.value(node.name), e);
    case DetectionRule::ConditionNode::Quantifier: {
        QList<const DetectionRule::Selection *> targets;
        if (node.pattern.compare("them", Qt::CaseInsensitive) == 0) {
            for (auto it = selections.begin(); it != selections.end(); ++it)
                targets << &it.value();
        } else if (node.pattern.endsWith('*')) {
            const QString prefix = node.pattern.left(node.pattern.size() - 1);
            for (auto it = selections.begin(); it != selections.end(); ++it)
                if (it.key().startsWith(prefix))
                    targets << &it.value();
        } else if (const auto it = selections.constFind(node.pattern); it != selections.constEnd()) {
            targets << &it.value();
        }
        if (targets.isEmpty())
            return false;
        if (node.quantAll) {
            for (const auto *s : targets)
                if (!matchSelection(*s, e))
                    return false;
            return true;
        }
        for (const auto *s : targets)
            if (matchSelection(*s, e))
                return true;
        return false;
    }
    }
    return false;
}

bool compileFieldMatcher(const QString &key, const QJsonValue &val, int &totalValues,
                         DetectionRule::FieldMatcher &out, QString *error) {
    const QStringList parts = key.split('|');
    out.field = parts.first().trimmed();
    if (out.field.isEmpty()) {
        if (error)
            *error = "Empty field name in selection";
        return false;
    }
    for (int i = 1; i < parts.size(); ++i) {
        const QString mod = parts[i].trimmed().toLower();
        if (mod == "contains")
            out.mode = DetectionRule::FieldMatcher::Contains;
        else if (mod == "startswith")
            out.mode = DetectionRule::FieldMatcher::StartsWith;
        else if (mod == "endswith")
            out.mode = DetectionRule::FieldMatcher::EndsWith;
        else if (mod == "re")
            out.mode = DetectionRule::FieldMatcher::Regex;
        else if (mod == "cidr")
            out.mode = DetectionRule::FieldMatcher::Cidr;
        else if (mod == "exists")
            out.mode = DetectionRule::FieldMatcher::Exists;
        else if (mod == "all")
            out.matchAll = true;
        else {
            if (error)
                *error = "Unsupported modifier: " + mod;
            return false;
        }
    }

    QStringList rawVals;
    if (val.isArray()) {
        for (const auto &item : val.toArray())
            rawVals << item.toVariant().toString();
    } else if (!val.isNull() && !val.isUndefined()) {
        rawVals << val.toVariant().toString();
    }
    if (rawVals.isEmpty()) {
        if (error)
            *error = "Empty values for field: " + out.field;
        return false;
    }
    totalValues += rawVals.size();
    if (totalValues > 256) {
        if (error)
            *error = "Too many values in rule (limit 256)";
        return false;
    }
    if (out.mode == DetectionRule::FieldMatcher::Regex) {
        for (const auto &v : rawVals) {
            if (v.size() > 512) {
                if (error)
                    *error = "Regex exceeds 512 characters";
                return false;
            }
            QRegularExpression re(v);
            if (!re.isValid()) {
                if (error)
                    *error = "Invalid regex: " + re.errorString();
                return false;
            }
            out.regexes << re;
        }
    } else if (out.mode == DetectionRule::FieldMatcher::Cidr) {
        for (const auto &v : rawVals) {
            const auto subnet = QHostAddress::parseSubnet(v);
            if (subnet.first.isNull() || subnet.second < 0) {
                if (error)
                    *error = "Invalid CIDR: " + v;
                return false;
            }
            out.subnets << subnet;
        }
    } else {
        out.values = rawVals;
    }
    return true;
}
} // namespace

DetectionRule DetectionRule::compile(const QJsonObject &json, QString *error) {
    DetectionRule r;
    r.rawBody = json;
    r.id = json.value("id").toString().trimmed();
    r.title = json.value("title").toString().trimmed();
    r.level = normalizeLevel(json.value("level").toString("medium"));
    if (r.id.isEmpty() || r.id.size() > 128) {
        if (error)
            *error = "Rule id (1-128 chars) is required";
        return {};
    }
    if (r.title.isEmpty() || r.title.size() > 256) {
        if (error)
            *error = "Rule title (1-256 chars) is required";
        return {};
    }
    if (r.level.isEmpty()) {
        if (error)
            *error = "Invalid rule level";
        return {};
    }
    for (const auto &v : json.value("tags").toArray()) {
        const QString t = v.toString().trimmed();
        if (!t.isEmpty())
            r.tags << t;
    }
    const auto ls = json.value("logsource").toObject();
    r.product = ls.value("product").toString().trimmed();
    r.service = ls.value("service").toString().trimmed();
    r.category = ls.value("category").toString().trimmed();

    if (json.contains("threshold")) {
        if (!json.value("threshold").isObject()) {
            if (error)
                *error = "threshold must be an object";
            return {};
        }
        const auto th = json.value("threshold").toObject();
        r.thresholdCount = th.value("count").toInt(1);
        r.thresholdWindowSeconds = th.value("window_seconds").toInt(60);
        if (r.thresholdCount < 1 || r.thresholdCount > 10000 || r.thresholdWindowSeconds < 1 ||
            r.thresholdWindowSeconds > 86400) {
            if (error)
                *error = "Invalid threshold bounds";
            return {};
        }
        for (const auto &g : th.value("group_by").toArray())
            if (!g.toString().trimmed().isEmpty())
                r.groupBy << g.toString().trimmed();
    }
    if (json.contains("outside_hours")) {
        if (!json.value("outside_hours").isObject()) {
            if (error)
                *error = "outside_hours must be an object";
            return {};
        }
        const auto oh = json.value("outside_hours").toObject();
        r.hasOutsideHours = true;
        r.outsideStart = oh.value("start").toInt(8);
        r.outsideEnd = oh.value("end").toInt(20);
        if (r.outsideStart < 0 || r.outsideStart > 23 || r.outsideEnd < 0 || r.outsideEnd > 23) {
            if (error)
                *error = "outside_hours start/end must be 0..23";
            return {};
        }
    }
    if (!parseActiveResponseSpec(json, r.response, error))
        return {};

    const auto det = json.value("detection").toObject();
    if (det.isEmpty() || !det.contains("condition")) {
        if (error)
            *error = "detection object with condition is required";
        return {};
    }
    const QString condStr = det.value("condition").toString().trimmed();
    if (condStr.isEmpty()) {
        if (error)
            *error = "Empty detection condition";
        return {};
    }
    int totalValues = 0;
    for (auto it = det.begin(); it != det.end(); ++it) {
        if (it.key() == "condition")
            continue;
        if (r.selections.size() >= 64) {
            if (error)
                *error = "Too many selections (limit 64)";
            return {};
        }
        Selection sel;
        sel.name = it.key();
        if (it.value().isObject()) {
            SelectionItem item;
            const auto obj = it.value().toObject();
            for (auto fit = obj.begin(); fit != obj.end(); ++fit) {
                FieldMatcher fm;
                if (!compileFieldMatcher(fit.key(), fit.value(), totalValues, fm, error))
                    return {};
                item.fieldMatchers << fm;
            }
            if (item.fieldMatchers.isEmpty()) {
                if (error)
                    *error = "Empty selection object: " + sel.name;
                return {};
            }
            sel.alternatives << item;
        } else if (it.value().isArray()) {
            const auto arr = it.value().toArray();
            if (arr.isEmpty()) {
                if (error)
                    *error = "Empty selection array: " + sel.name;
                return {};
            }
            if (arr.first().isObject()) {
                for (const auto &v : arr) {
                    if (!v.isObject()) {
                        if (error)
                            *error = "Mixed selection array types: " + sel.name;
                        return {};
                    }
                    SelectionItem item;
                    const auto obj = v.toObject();
                    for (auto fit = obj.begin(); fit != obj.end(); ++fit) {
                        FieldMatcher fm;
                        if (!compileFieldMatcher(fit.key(), fit.value(), totalValues, fm, error))
                            return {};
                        item.fieldMatchers << fm;
                    }
                    sel.alternatives << item;
                }
            } else {
                SelectionItem item;
                item.isKeywords = true;
                for (const auto &v : arr) {
                    ++totalValues;
                    if (totalValues > 256) {
                        if (error)
                            *error = "Too many values in rule (limit 256)";
                        return {};
                    }
                    item.keywords << v.toVariant().toString();
                }
                sel.alternatives << item;
            }
        } else {
            if (error)
                *error = "Invalid selection type: " + sel.name;
            return {};
        }
        r.selections.insert(sel.name, sel);
    }

    const auto tokens = tokenizeCondition(condStr);
    ConditionParser parser(tokens, r.selections);
    r.conditionRoot = parser.parse(error);
    if (!r.conditionRoot)
        return {};
    return r;
}

bool DetectionRule::matches(const Event &e, QString *reason) const {
    if (!conditionRoot) {
        if (reason)
            *reason = "Rule not compiled";
        return false;
    }
    const QString provider = e.fields.value("event.provider").toString();
    const QString channel = e.fields.value("log.channel").toString();
    const bool isWin = !channel.isEmpty() || e.raw.contains("xml") || e.source == "Windows Event Log" ||
                       provider.contains("Windows", Qt::CaseInsensitive) ||
                       provider.contains("Sysmon", Qt::CaseInsensitive) ||
                       provider.contains("PowerShell", Qt::CaseInsensitive);
    if (!product.isEmpty()) {
        if (product.compare("windows", Qt::CaseInsensitive) == 0 && !isWin) {
            if (reason)
                *reason = "logsource.product != windows";
            return false;
        }
        if (product.compare("linux", Qt::CaseInsensitive) == 0 && isWin) {
            if (reason)
                *reason = "logsource.product == windows";
            return false;
        }
    }
    if (!service.isEmpty()) {
        const QStringList hay{provider, channel, e.source, e.raw.value("ident").toString(),
                              e.raw.value("unit").toString(), e.category};
        bool ok = false;
        for (const auto &h : hay) {
            if (!h.isEmpty() && h.contains(service, Qt::CaseInsensitive)) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            if (reason)
                *reason = "logsource.service mismatch";
            return false;
        }
    }
    if (!category.isEmpty()) {
        const QString action = e.fields.value("event.action").toString();
        bool ok = e.category.compare(category, Qt::CaseInsensitive) == 0 ||
                  action.compare(category, Qt::CaseInsensitive) == 0;
        if (!ok) {
            if ((category == "process_creation" && action == "process_create") ||
                (category == "network_connection" && action == "network_connect"))
                ok = true;
        }
        if (!ok) {
            if (reason)
                *reason = "logsource.category mismatch";
            return false;
        }
    }
    if (hasOutsideHours) {
        const int hour = (e.time.isValid() ? e.time.toLocalTime() : QDateTime::currentDateTime()).time().hour();
        const bool outside = outsideStart <= outsideEnd ? (hour < outsideStart || hour >= outsideEnd)
                                                        : (hour >= outsideEnd && hour < outsideStart);
        if (!outside) {
            if (reason)
                *reason = "within working hours";
            return false;
        }
    }
    const bool matched = evalNode(*conditionRoot, selections, e);
    if (reason)
        *reason = matched ? QStringLiteral("matched") : QStringLiteral("detection condition false");
    return matched;
}

QString DetectionRule::groupKey(const Event &e) const {
    if (groupBy.isEmpty())
        return e.host.isEmpty() ? QStringLiteral("unknown") : e.host.left(256);
    QStringList parts;
    for (const auto &f : groupBy) {
        const auto vals = resolveField(e, f);
        if (!vals.isEmpty())
            parts << vals.first();
    }
    if (parts.isEmpty())
        return e.host.isEmpty() ? QStringLiteral("unknown") : e.host.left(256);
    return parts.join('|').left(256);
}

SequenceRule SequenceRule::compile(const QJsonObject &json, QString *error) {
    SequenceRule sr;
    sr.id = json.value("id").toString().trimmed();
    sr.title = json.value("title").toString().trimmed();
    sr.level = json.value("level").toString("high").trimmed().toLower();
    sr.windowSeconds = qBound(10, json.value("window_seconds").toInt(600), 86400);
    sr.rawBody = json;
    if (sr.id.isEmpty() || sr.title.isEmpty()) {
        if (error)
            *error = "Missing id or title";
        return {};
    }
    for (const auto &v : json.value("tags").toArray())
        sr.tags << v.toString();
    for (const auto &v : json.value("group_by").toArray())
        sr.groupBy << v.toString().trimmed();
    if (!parseActiveResponseSpec(json, sr.response, error))
        return {};
    const auto stagesArr = json.value("stages").toArray();
    if (stagesArr.size() < 2) {
        if (error)
            *error = "Sequence rule requires at least 2 stages";
        return {};
    }
    for (int i = 0; i < stagesArr.size(); ++i) {
        QJsonObject stageRule = stagesArr[i].toObject();
        if (!stageRule.contains("id"))
            stageRule["id"] = sr.id + "#stage" + QString::number(i);
        if (!stageRule.contains("title"))
            stageRule["title"] = sr.title;
        if (!stageRule.contains("level"))
            stageRule["level"] = sr.level;
        QString stageErr;
        auto dr = DetectionRule::compile(stageRule, &stageErr);
        if (!stageErr.isEmpty()) {
            if (error)
                *error = QString("Stage %1: %2").arg(i).arg(stageErr);
            return {};
        }
        sr.stages << dr;
    }
    return sr;
}

QString SequenceRule::groupKey(const Event &e) const {
    if (groupBy.isEmpty())
        return e.host.isEmpty() ? QStringLiteral("unknown") : e.host.left(256);
    QStringList parts;
    for (const auto &f : groupBy) {
        const auto vals = resolveField(e, f);
        if (!vals.isEmpty())
            parts << vals.first();
    }
    if (parts.isEmpty())
        return e.host.isEmpty() ? QStringLiteral("unknown") : e.host.left(256);
    return parts.join('|').left(256);
}

} // namespace siem
