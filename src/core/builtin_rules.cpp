#include "detection.h"
#include <QJsonDocument>

namespace siem {
QJsonArray builtinDetectionRules() {
    static const char kRulesJson[] = R"JSON([
  {
    "id": "sentinel-win-brute-force",
    "title": "Перебор паролей Windows (4625)",
    "level": "high",
    "tags": ["attack.credential_access", "attack.t1110"],
    "logsource": {"product": "windows", "service": "security"},
    "detection": {
      "selection": {"EventID": "4625"},
      "condition": "selection"
    },
    "threshold": {"count": 10, "window_seconds": 300, "group_by": ["source.ip"]}
  },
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
    "id": "sentinel-win-password-spray",
    "title": "Распыление паролей Windows (4625)",
    "level": "high",
    "tags": ["attack.credential_access", "attack.t1110.003"],
    "logsource": {"product": "windows", "service": "security"},
    "detection": {
      "selection": {"EventID": "4625"},
      "condition": "selection"
    },
    "threshold": {"count": 20, "window_seconds": 600, "group_by": ["source.ip"]}
  },
  {
    "id": "sentinel-win-account-lockout",
    "title": "Блокировка учётной записи Windows (4740)",
    "level": "medium",
    "tags": ["attack.credential_access", "attack.t1110"],
    "logsource": {"product": "windows", "service": "security"},
    "detection": {
      "selection": {"EventID": "4740"},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-account-created",
    "title": "Создание новой учётной записи",
    "level": "medium",
    "tags": ["attack.persistence", "attack.t1136"],
    "detection": {
      "sel_win": {"EventID": "4720"},
      "sel_linux": {"event.action": "user_create"},
      "condition": "sel_win or sel_linux"
    }
  },
  {
    "id": "sentinel-priv-group-add",
    "title": "Добавление пользователя в привилегированную группу",
    "level": "high",
    "tags": ["attack.persistence", "attack.privilege_escalation", "attack.t1098"],
    "detection": {
      "sel_win": {
        "EventID": ["4728", "4732", "4756"],
        "TargetUserName|contains": ["admin", "Администраторы", "Domain Admins", "Enterprise Admins", "Schema Admins"]
      },
      "sel_linux_mod": {
        "event.action": "group_member_add",
        "group.name": ["sudo", "wheel", "admin"]
      },
      "sel_linux_cmd": {
        "CommandLine|re": "(?i)usermod\\s+.*-(aG|G)\\s+.*(sudo|wheel)"
      },
      "condition": "1 of sel_*"
    }
  },
  {
    "id": "sentinel-log-cleared",
    "title": "Очистка журнала событий безопасности",
    "level": "critical",
    "tags": ["attack.defense_evasion", "attack.t1070.001"],
    "logsource": {"product": "windows"},
    "detection": {
      "selection": {"EventID": ["1102", "104"]},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-win-service-install",
    "title": "Установка новой службы Windows (7045/4697)",
    "level": "medium",
    "tags": ["attack.persistence", "attack.t1543.003"],
    "logsource": {"product": "windows"},
    "detection": {
      "selection": {"EventID": ["7045", "4697"]},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-win-scheduled-task",
    "title": "Создание задачи планировщика Windows (4698)",
    "level": "medium",
    "tags": ["attack.persistence", "attack.t1053.005"],
    "logsource": {"product": "windows"},
    "detection": {
      "selection": {"EventID": "4698"},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-encoded-powershell",
    "title": "Запуск закодированного PowerShell",
    "level": "high",
    "tags": ["attack.execution", "attack.t1059.001"],
    "logsource": {"product": "windows"},
    "detection": {
      "selection": {
        "CommandLine|re": "(?i)(^|\\s)-(enc|encodedcommand)\\s|FromBase64String"
      },
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-powershell-suspicious",
    "title": "Подозрительный скрипт PowerShell (4104)",
    "level": "critical",
    "tags": ["attack.execution", "attack.t1059.001"],
    "logsource": {"product": "windows"},
    "detection": {
      "selection": {
        "EventID": "4104",
        "ScriptBlockText|re": "(?i)(Invoke-Mimikatz|sekurlsa|DownloadString|IEX\\s*\\()"
      },
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-sysmon-lsass-access",
    "title": "Подозрительный доступ к памяти LSASS (Sysmon 10)",
    "level": "critical",
    "tags": ["attack.credential_access", "attack.t1003.001"],
    "logsource": {"product": "windows", "service": "sysmon"},
    "detection": {
      "selection": {
        "EventID": "10",
        "TargetImage|endswith": "\\lsass.exe"
      },
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-mimikatz-cmdline",
    "title": "Признаки запуска Mimikatz в командной строке",
    "level": "critical",
    "tags": ["attack.credential_access", "attack.t1003"],
    "detection": {
      "selection": {
        "CommandLine|contains": ["mimikatz", "sekurlsa::", "lsadump::"]
      },
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-win-firewall-change",
    "title": "Изменение правил Windows Firewall",
    "level": "medium",
    "tags": ["attack.defense_evasion", "attack.t1562.004"],
    "logsource": {"product": "windows"},
    "detection": {
      "selection": {"EventID": ["4946", "4947", "4950"]},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-linux-sudo-fail",
    "title": "Неудачные попытки sudo",
    "level": "medium",
    "tags": ["attack.privilege_escalation", "attack.t1548.003"],
    "logsource": {"product": "linux"},
    "detection": {
      "selection": {"event.provider": "sudo", "event.outcome": "failure"},
      "condition": "selection"
    },
    "threshold": {"count": 3, "window_seconds": 300, "group_by": ["host", "user.name"]}
  },
  {
    "id": "sentinel-win-offhours-admin-logon",
    "title": "Вход администратора вне рабочего времени",
    "level": "medium",
    "tags": ["attack.initial_access", "attack.t1078"],
    "logsource": {"product": "windows", "service": "security"},
    "detection": {
      "selection": {
        "EventID": "4624",
        "LogonType": ["10", "2"],
        "user.name|re": "(?i)(admin|администратор)"
      },
      "condition": "selection"
    },
    "outside_hours": {"start": 8, "end": 20}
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
    "id": "sentinel-port-scan",
    "title": "Network radar: сканирование портов",
    "level": "high",
    "tags": ["attack.discovery", "attack.t1046"],
    "detection": {
      "selection": {"source": "vpp-radar", "raw.kind": "scan"},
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
  },
  {
    "id": "sentinel-agent-offline",
    "title": "Потеряна связь с агентом",
    "level": "medium",
    "tags": ["attack.impact", "attack.t1489"],
    "detection": {
      "selection": {"category": "fleet.health", "event.action": "device.offline"},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-discovery-new-host",
    "title": "Обнаружен новый неуправляемый узел в сети",
    "level": "medium",
    "tags": ["attack.discovery", "attack.t1018"],
    "detection": {
      "selection": {"category": "fleet.discovery", "event.action": "discovery.new_host"},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-ad-kerberoasting-rc4",
    "title": "Подозрение на Kerberoasting (RC4 TGS 4769)",
    "level": "high",
    "tags": ["attack.credential_access", "attack.t1558.003"],
    "logsource": {"product": "windows"},
    "detection": {
      "selection": {"event.code": "4769", "threat.hint": "kerberoast_rc4"},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-ad-dcsync",
    "title": "Подозрение на атаку DCSync (репликация AD 4662)",
    "level": "critical",
    "tags": ["attack.credential_access", "attack.t1003.006"],
    "logsource": {"product": "windows"},
    "detection": {
      "selection": {"event.code": "4662", "threat.hint": "dcsync"},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-web-sqli-or-traversal",
    "title": "Веб-атака (SQLi / Path Traversal / XSS) в журнале HTTP",
    "level": "high",
    "tags": ["attack.initial_access", "attack.t1190"],
    "detection": {
      "selection": {"threat.hint": "web_attack"},
      "condition": "selection"
    }
  },
  {
    "id": "sentinel-postgres-bruteforce",
    "title": "Подбор пароля PostgreSQL (неудачные попытки входа)",
    "level": "high",
    "tags": ["attack.credential_access", "attack.t1110"],
    "detection": {
      "selection": {"event.code": "postgres.auth_failed"},
      "condition": "selection",
      "threshold": {"count": 5, "window_seconds": 300, "group_by": ["host"]}
    }
  }
])JSON";
    return QJsonDocument::fromJson(QByteArray(kRulesJson)).array();
}

QJsonArray builtinSequenceRules() {
    static constexpr const char *kSeqJson = R"JSON([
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
  },
  {
    "id": "sentinel-seq-login-then-privesc",
    "title": "Цепочка атаки: вход в систему и повышение привилегий / установка службы",
    "level": "high",
    "tags": ["attack.privilege_escalation", "attack.t1078", "attack.t1548"],
    "window_seconds": 600,
    "group_by": ["host"],
    "stages": [
      {
        "detection": {
          "selection": {"event.outcome": "success", "event.action": ["logon", "ssh_login"]},
          "condition": "selection"
        }
      },
      {
        "detection": {
          "selection": {"event.action": ["sudo", "special_privileges", "service_install"]},
          "condition": "selection"
        }
      }
    ]
  },
  {
    "id": "sentinel-seq-web-exploit-then-shell",
    "title": "Критическая цепочка: веб-атака и запуск командной оболочки",
    "level": "critical",
    "tags": ["attack.execution", "attack.t1190", "attack.t1059"],
    "window_seconds": 300,
    "group_by": ["host"],
    "stages": [
      {
        "detection": {
          "selection": {"threat.hint": "web_attack"},
          "condition": "selection"
        }
      },
      {
        "detection": {
          "selection_shell": {"process.name": ["sh", "bash", "dash", "powershell.exe", "cmd.exe"]},
          "selection_tmp": {"process.executable|startswith": ["/tmp/", "/dev/shm/"]},
          "condition": "selection_shell or selection_tmp"
        }
      }
    ]
  }
])JSON";
    return QJsonDocument::fromJson(QByteArray(kSeqJson)).array();
}
} // namespace siem
