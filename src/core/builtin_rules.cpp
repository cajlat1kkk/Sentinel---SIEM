#include "detection.h"
#include "rule_loader.h"
#include <QJsonDocument>

namespace siem {

// Minimal emergency fallback used ONLY when the external rules/ directory is missing or empty.
QJsonArray fallbackDetectionRules() {
    static constexpr const char *kMinimalFallbackJson = R"JSON([
  {
    "id": "sentinel-ssh-brute-force",
    "title": "Перебор паролей SSH",
    "level": "high",
    "tags": ["attack.credential_access", "attack.t1110"],
    "logsource": {"product": "linux"},
    "detection": {
      "selection": {"event.provider": "sshd", "event.outcome": "failure"},
      "condition": "selection"
    },
    "threshold": {"count": 10, "window_seconds": 300, "group_by": ["source.ip"]}
  },
  {
    "id": "sentinel-malware-detected",
    "title": "Обнаружено вредоносное ПО",
    "level": "critical",
    "tags": ["attack.execution", "attack.t1204"],
    "detection": {
      "selection": {"category": "malware"},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-ioc-match",
    "title": "Совпадение с индикатором угрозы (IOC)",
    "level": "high",
    "tags": ["attack.command_and_control", "attack.t1071"],
    "detection": {
      "selection": {"threat.indicator.matched|exists": "true"},
      "condition": "selection"
    }
  }
])JSON";
    return QJsonDocument::fromJson(QByteArray(kMinimalFallbackJson)).array();
}

QJsonArray fallbackSequenceRules() {
    static constexpr const char *kMinimalSeqJson = R"JSON([
  {
    "id": "sentinel-seq-bruteforce-then-success",
    "title": "Цепочка атаки: серия отказов входа с последующим успешным входом",
    "level": "high",
    "tags": ["attack.credential_access", "attack.t1110", "attack.t1078"],
    "window_seconds": 600,
    "group_by": ["host"],
    "stages": [
      {
        "detection": {
          "selection": {"event.outcome": "failure", "event.action": ["logon", "ssh_login", "user_auth", "kerberos.preauth_failed", "ntlm.auth"]},
          "condition": "selection"
        }
      },
      {
        "detection": {
          "selection": {"event.outcome": "success", "event.action": ["logon", "ssh_login", "user_login"]},
          "condition": "selection"
        }
      }
    ]
  }
])JSON";
    return QJsonDocument::fromJson(QByteArray(kMinimalSeqJson)).array();
}

QJsonArray builtinDetectionRules() {
    const auto loaded = loadRulesFromDirectory(defaultRulesDirectory());
    return loaded.detections.isEmpty() ? fallbackDetectionRules() : loaded.detections;
}

QJsonArray builtinSequenceRules() {
    const auto loaded = loadRulesFromDirectory(defaultRulesDirectory());
    return loaded.sequences.isEmpty() ? fallbackSequenceRules() : loaded.sequences;
}

} // namespace siem
