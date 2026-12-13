#include "rule_loader.h"
#include "detection.h"
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <algorithm>

namespace siem {
namespace {

struct YamlLine {
    int indent = 0;
    QString text;
    int lineNo = 0;
};

QString stripInlineComment(const QString &s) {
    bool inSingle = false;
    bool inDouble = false;
    for (int i = 0; i < s.size(); ++i) {
        const QChar ch = s[i];
        if (ch == '\\' && inDouble && i + 1 < s.size()) {
            ++i;
            continue;
        }
        if (ch == '\'' && !inDouble) {
            inSingle = !inSingle;
        } else if (ch == '"' && !inSingle) {
            inDouble = !inDouble;
        } else if (ch == '#' && !inSingle && !inDouble && (i == 0 || s[i - 1].isSpace())) {
            return s.left(i).trimmed();
        }
    }
    return s.trimmed();
}

QString unquoteScalar(const QString &raw, bool *wasQuoted = nullptr) {
    const QString t = raw.trimmed();
    if (wasQuoted)
        *wasQuoted = false;
    if (t.size() >= 2 && t.startsWith('"') && t.endsWith('"')) {
        if (wasQuoted)
            *wasQuoted = true;
        QString out;
        out.reserve(t.size() - 2);
        for (int i = 1; i < t.size() - 1; ++i) {
            if (t[i] == '\\' && i + 1 < t.size() - 1) {
                const QChar nxt = t[++i];
                if (nxt == 'n')
                    out.append('\n');
                else if (nxt == 'r')
                    out.append('\r');
                else if (nxt == 't')
                    out.append('\t');
                else if (nxt == '"' || nxt == '\\')
                    out.append(nxt);
                else {
                    out.append('\\');
                    out.append(nxt);
                }
            } else {
                out.append(t[i]);
            }
        }
        return out;
    }
    if (t.size() >= 2 && t.startsWith('\'') && t.endsWith('\'')) {
        if (wasQuoted)
            *wasQuoted = true;
        QString inner = t.mid(1, t.size() - 2);
        inner.replace(QStringLiteral("''"), QStringLiteral("'"));
        return inner;
    }
    return t;
}

QStringList splitTopLevel(const QString &inside, QChar sep) {
    QStringList parts;
    QString cur;
    bool inSingle = false;
    bool inDouble = false;
    int depth = 0;
    for (int i = 0; i < inside.size(); ++i) {
        const QChar ch = inside[i];
        if (ch == '\\' && inDouble && i + 1 < inside.size()) {
            cur.append(ch);
            cur.append(inside[++i]);
            continue;
        }
        if (ch == '\'' && !inDouble)
            inSingle = !inSingle;
        else if (ch == '"' && !inSingle)
            inDouble = !inDouble;
        else if (!inSingle && !inDouble) {
            if (ch == '[' || ch == '{')
                ++depth;
            else if (ch == ']' || ch == '}')
                --depth;
            else if (ch == sep && depth == 0) {
                parts.append(cur.trimmed());
                cur.clear();
                continue;
            }
        }
        cur.append(ch);
    }
    if (!cur.trimmed().isEmpty())
        parts.append(cur.trimmed());
    return parts;
}

int findKeyColon(const QString &s) {
    bool inSingle = false;
    bool inDouble = false;
    for (int i = 0; i < s.size(); ++i) {
        const QChar ch = s[i];
        if (ch == '\\' && inDouble && i + 1 < s.size()) {
            ++i;
            continue;
        }
        if (ch == '\'' && !inDouble)
            inSingle = !inSingle;
        else if (ch == '"' && !inSingle)
            inDouble = !inDouble;
        else if (ch == ':' && !inSingle && !inDouble && (i + 1 == s.size() || s[i + 1].isSpace()))
            return i;
    }
    return -1;
}

QJsonValue parseInlineValue(const QString &raw) {
    const QString t = raw.trimmed();
    if (t.isEmpty())
        return QJsonValue::Null;
    if (t.startsWith('[') && t.endsWith(']')) {
        QJsonArray arr;
        for (const auto &item : splitTopLevel(t.mid(1, t.size() - 2), ','))
            arr.append(parseInlineValue(item));
        return arr;
    }
    if (t.startsWith('{') && t.endsWith('}')) {
        QJsonObject obj;
        for (const auto &pair : splitTopLevel(t.mid(1, t.size() - 2), ',')) {
            const int c = findKeyColon(pair);
            if (c > 0) {
                const QString k = unquoteScalar(pair.left(c));
                obj.insert(k, parseInlineValue(pair.mid(c + 1)));
            }
        }
        return obj;
    }
    bool quoted = false;
    const QString val = unquoteScalar(t, &quoted);
    if (quoted)
        return val;
    if (val.compare(QLatin1String("true"), Qt::CaseInsensitive) == 0)
        return true;
    if (val.compare(QLatin1String("false"), Qt::CaseInsensitive) == 0)
        return false;
    if (val.compare(QLatin1String("null"), Qt::CaseInsensitive) == 0 || val == QLatin1String("~"))
        return QJsonValue::Null;
    bool intOk = false;
    const qint64 iv = val.toLongLong(&intOk);
    if (intOk)
        return iv;
    return val;
}

QJsonValue parseYamlNode(const QList<YamlLine> &lines, int &idx, int minIndent, QString *error);

QJsonObject parseYamlMap(const QList<YamlLine> &lines, int &idx, int mapIndent, QString *error) {
    QJsonObject obj;
    while (idx < lines.size()) {
        const auto &ln = lines[idx];
        if (ln.indent < mapIndent)
            break;
        if (ln.indent > mapIndent) {
            if (error)
                *error = QStringLiteral("Unexpected YAML indentation on line %1").arg(ln.lineNo);
            return {};
        }
        if (ln.text.startsWith(QLatin1String("- ")) || ln.text == QLatin1String("-"))
            break;
        const int colon = findKeyColon(ln.text);
        if (colon <= 0) {
            if (error)
                *error = QStringLiteral("Expected YAML key: value on line %1").arg(ln.lineNo);
            return {};
        }
        const QString key = unquoteScalar(ln.text.left(colon));
        const QString rest = ln.text.mid(colon + 1).trimmed();
        ++idx;
        if (!rest.isEmpty()) {
            obj.insert(key, parseInlineValue(rest));
        } else if (idx < lines.size() && lines[idx].indent > mapIndent) {
            obj.insert(key, parseYamlNode(lines, idx, lines[idx].indent, error));
            if (error && !error->isEmpty())
                return {};
        } else {
            obj.insert(key, QJsonObject{});
        }
    }
    return obj;
}

QJsonArray parseYamlSeq(const QList<YamlLine> &lines, int &idx, int seqIndent, QString *error) {
    QJsonArray arr;
    while (idx < lines.size()) {
        const auto &ln = lines[idx];
        if (ln.indent < seqIndent)
            break;
        if (ln.indent != seqIndent || (!ln.text.startsWith(QLatin1String("- ")) && ln.text != QLatin1String("-")))
            break;
        const QString afterDash = ln.text == QLatin1String("-") ? QString() : ln.text.mid(2).trimmed();
        ++idx;
        if (afterDash.isEmpty()) {
            if (idx < lines.size() && lines[idx].indent > seqIndent) {
                arr.append(parseYamlNode(lines, idx, lines[idx].indent, error));
                if (error && !error->isEmpty())
                    return {};
            } else {
                arr.append(QJsonValue::Null);
            }
            continue;
        }
        const int colon = findKeyColon(afterDash);
        if (colon > 0) {
            QJsonObject itemObj;
            const QString k = unquoteScalar(afterDash.left(colon));
            const QString v = afterDash.mid(colon + 1).trimmed();
            const int childIndent = ln.indent + 2;
            if (!v.isEmpty()) {
                itemObj.insert(k, parseInlineValue(v));
            } else if (idx < lines.size() && lines[idx].indent > seqIndent) {
                itemObj.insert(k, parseYamlNode(lines, idx, lines[idx].indent, error));
                if (error && !error->isEmpty())
                    return {};
            }
            if (idx < lines.size() && lines[idx].indent >= childIndent &&
                !lines[idx].text.startsWith(QLatin1String("- "))) {
                const QJsonObject extra = parseYamlMap(lines, idx, lines[idx].indent, error);
                if (error && !error->isEmpty())
                    return {};
                for (auto it = extra.begin(); it != extra.end(); ++it)
                    itemObj.insert(it.key(), it.value());
            }
            arr.append(itemObj);
        } else {
            arr.append(parseInlineValue(afterDash));
        }
    }
    return arr;
}

QJsonValue parseYamlNode(const QList<YamlLine> &lines, int &idx, int minIndent, QString *error) {
    if (idx >= lines.size())
        return QJsonObject{};
    const auto &ln = lines[idx];
    if (ln.text.startsWith(QLatin1String("- ")) || ln.text == QLatin1String("-"))
        return parseYamlSeq(lines, idx, minIndent, error);
    return parseYamlMap(lines, idx, minIndent, error);
}

QJsonObject normalizeSigmaRuleNumbersToStrings(QJsonObject rule) {
    // In Sigma YAML, EventID: 4625 parses as integer 4625; normalize selection scalars safely
    if (rule.value(QStringLiteral("level")).toString().trimmed().compare(QLatin1String("informational"),
                                                                         Qt::CaseInsensitive) == 0) {
        rule.insert(QStringLiteral("level"), QStringLiteral("info"));
    }
    return rule;
}

void appendValidatedRule(const QJsonObject &rawObj, bool forceSequence, LoadedRuleBundle &bundle,
                         const QString &sourcePath) {
    const QJsonObject obj = normalizeSigmaRuleNumbersToStrings(rawObj);
    if (forceSequence || obj.contains(QStringLiteral("stages"))) {
        QString err;
        SequenceRule::compile(obj, &err);
        if (err.isEmpty())
            bundle.sequences.append(obj);
        else
            bundle.errors.append(sourcePath + QStringLiteral(": ") + err);
    } else if (obj.contains(QStringLiteral("detection"))) {
        QString err;
        DetectionRule::compile(obj, &err);
        if (err.isEmpty())
            bundle.detections.append(obj);
        else
            bundle.errors.append(sourcePath + QStringLiteral(": ") + err);
    }
}

} // namespace

QJsonObject parseSigmaYamlObject(const QString &yamlText, QString *error) {
    if (error)
        error->clear();
    QList<YamlLine> lines;
    const auto rawLines = yamlText.split('\n');
    for (int i = 0; i < rawLines.size(); ++i) {
        QString raw = rawLines[i];
        if (raw.endsWith('\r'))
            raw.chop(1);
        const QString trimmedCheck = raw.trimmed();
        if (trimmedCheck.isEmpty() || trimmedCheck.startsWith('#') || trimmedCheck == QLatin1String("---"))
            continue;
        if (trimmedCheck == QLatin1String("..."))
            break;
        int indent = 0;
        while (indent < raw.size() && raw[indent] == ' ')
            ++indent;
        const QString cleaned = stripInlineComment(raw.mid(indent));
        if (cleaned.isEmpty())
            continue;
        lines.append({indent, cleaned, i + 1});
    }
    if (lines.isEmpty()) {
        if (error)
            *error = QStringLiteral("Empty YAML document");
        return {};
    }
    int idx = 0;
    const QJsonValue root = parseYamlNode(lines, idx, lines.first().indent, error);
    if (error && !error->isEmpty())
        return {};
    if (!root.isObject()) {
        if (error)
            *error = QStringLiteral("Top-level Sigma YAML must be a mapping");
        return {};
    }
    return root.toObject();
}

QString defaultRulesDirectory() {
    const QString envDir = qEnvironmentVariable("SIEM_RULES_DIR").trimmed();
    if (!envDir.isEmpty() && QDir(envDir).exists())
        return QDir(envDir).absolutePath();

    QStringList candidates;
    const QString appDir = QCoreApplication::applicationDirPath();
    if (!appDir.isEmpty()) {
        candidates << QDir(appDir).filePath(QStringLiteral("rules"))
                   << QDir(appDir).filePath(QStringLiteral("../rules"))
                   << QDir(appDir).filePath(QStringLiteral("../share/sentinel-siem/rules"))
                   << QDir(appDir).filePath(QStringLiteral("../share/doc/sentinel-siem/rules"));
    }
    candidates << QDir::current().filePath(QStringLiteral("rules"));
    for (const auto &cand : candidates) {
        const QFileInfo fi(cand);
        if (fi.exists() && fi.isDir())
            return fi.canonicalFilePath().isEmpty() ? fi.absoluteFilePath() : fi.canonicalFilePath();
    }
    return {};
}

LoadedRuleBundle loadRulesFromDirectory(const QString &directoryPath) {
    LoadedRuleBundle bundle;
    if (directoryPath.trimmed().isEmpty() || !QDir(directoryPath).exists())
        return bundle;

    QStringList files;
    QDirIterator it(directoryPath, QStringList{"*.yml", "*.yaml", "*.json"}, QDir::Files,
                    QDirIterator::Subdirectories);
    while (it.hasNext())
        files << it.next();
    std::sort(files.begin(), files.end());

    QCryptographicHash fp(QCryptographicHash::Sha256);
    for (const auto &filePath : files) {
        QFile f(filePath);
        if (!f.open(QIODevice::ReadOnly) || f.size() > 4 * 1024 * 1024)
            continue;
        const QByteArray raw = f.readAll();
        fp.addData(filePath.toUtf8());
        fp.addData(QByteArrayView("|", 1));
        fp.addData(raw);
        fp.addData(QByteArrayView("\n", 1));

        const QString lower = filePath.toLower();
        const bool inSeqDir = lower.contains(QLatin1String("/sequences/")) ||
                              lower.contains(QLatin1String("\\sequences\\"));

        if (lower.endsWith(QLatin1String(".json"))) {
            QJsonParseError pe{};
            const auto doc = QJsonDocument::fromJson(raw, &pe);
            if (pe.error != QJsonParseError::NoError) {
                bundle.errors.append(filePath + QStringLiteral(": ") + pe.errorString());
                continue;
            }
            if (doc.isArray()) {
                for (const auto &v : doc.array())
                    if (v.isObject())
                        appendValidatedRule(v.toObject(), inSeqDir, bundle, filePath);
            } else if (doc.isObject()) {
                const auto root = doc.object();
                if (root.contains(QStringLiteral("rules")) && root.value(QStringLiteral("rules")).isArray()) {
                    for (const auto &v : root.value(QStringLiteral("rules")).toArray())
                        if (v.isObject())
                            appendValidatedRule(v.toObject(), false, bundle, filePath);
                } else if (root.contains(QStringLiteral("sequences")) &&
                           root.value(QStringLiteral("sequences")).isArray()) {
                    for (const auto &v : root.value(QStringLiteral("sequences")).toArray())
                        if (v.isObject())
                            appendValidatedRule(v.toObject(), true, bundle, filePath);
                } else {
                    appendValidatedRule(root, inSeqDir, bundle, filePath);
                }
            }
        } else {
            QString yamlErr;
            const auto obj = parseSigmaYamlObject(QString::fromUtf8(raw), &yamlErr);
            if (!yamlErr.isEmpty()) {
                bundle.errors.append(filePath + QStringLiteral(": ") + yamlErr);
                continue;
            }
            if (obj.contains(QStringLiteral("rules")) && obj.value(QStringLiteral("rules")).isArray()) {
                for (const auto &v : obj.value(QStringLiteral("rules")).toArray())
                    if (v.isObject())
                        appendValidatedRule(v.toObject(), false, bundle, filePath);
            } else if (obj.contains(QStringLiteral("sequences")) &&
                       obj.value(QStringLiteral("sequences")).isArray()) {
                for (const auto &v : obj.value(QStringLiteral("sequences")).toArray())
                    if (v.isObject())
                        appendValidatedRule(v.toObject(), true, bundle, filePath);
            } else {
                appendValidatedRule(obj, inSeqDir, bundle, filePath);
            }
        }
    }
    bundle.fingerprint = QString::fromLatin1(fp.result().toHex());
    return bundle;
}

} // namespace siem
