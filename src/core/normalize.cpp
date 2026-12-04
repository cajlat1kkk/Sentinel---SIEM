#include "normalize.h"
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QRegularExpression>
#include <QXmlStreamReader>

namespace siem {
namespace {
void setField(QJsonObject &f, const QString &key, const QString &val) {
    if (!val.isEmpty() && !f.contains(key))
        f.insert(key, val);
}
void setFieldInt(QJsonObject &f, const QString &key, qint64 val) {
    if (val > 0 && !f.contains(key))
        f.insert(key, val);
}
bool usableIp(const QString &ip) {
    if (ip.isEmpty() || ip == "-" || ip == "::1" || ip == "127.0.0.1")
        return false;
    return !QHostAddress(ip).isNull();
}
QString exeName(const QString &path) {
    if (path.isEmpty())
        return {};
    const int slash = qMax(path.lastIndexOf('\\'), path.lastIndexOf('/'));
    return slash >= 0 ? path.mid(slash + 1) : path;
}
qint64 parsePid(const QString &raw) {
    if (raw.isEmpty())
        return 0;
    bool ok = false;
    const qint64 v = raw.startsWith("0x", Qt::CaseInsensitive) ? raw.toLongLong(&ok, 16) : raw.toLongLong(&ok, 10);
    return ok ? v : 0;
}
QString extractSha256(const QString &hashes) {
    static const QRegularExpression re("SHA256=([0-9a-fA-F]{64})", QRegularExpression::CaseInsensitiveOption);
    const auto m = re.match(hashes);
    return m.hasMatch() ? m.captured(1).toLower() : QString();
}
void parseWindowsXml(Event &e, QJsonObject &f) {
    const QString trimmed = e.message.trimmed();
    if (!trimmed.startsWith("<Event"))
        return;
    if (!e.raw.contains("xml"))
        e.raw.insert("xml", e.message.left(16384));

    QXmlStreamReader xml(trimmed);
    QString provider, eventId, channel, computer, sysTime;
    QJsonObject eventData;
    bool inSystem = false, inEventData = false, inUserData = false;
    int userDataDepth = 0;
    int unnamedIdx = 0;

    while (!xml.atEnd()) {
        const auto token = xml.readNext();
        if (token == QXmlStreamReader::StartElement) {
            const auto name = xml.name();
            if (name == QStringLiteral("System")) {
                inSystem = true;
            } else if (name == QStringLiteral("EventData")) {
                inEventData = true;
            } else if (name == QStringLiteral("UserData")) {
                inUserData = true;
                userDataDepth = 0;
            } else if (inSystem) {
                if (name == QStringLiteral("Provider")) {
                    provider = xml.attributes().value("Name").toString();
                } else if (name == QStringLiteral("EventID")) {
                    eventId = xml.readElementText().trimmed();
                } else if (name == QStringLiteral("Channel")) {
                    channel = xml.readElementText().trimmed();
                } else if (name == QStringLiteral("Computer")) {
                    computer = xml.readElementText().trimmed();
                } else if (name == QStringLiteral("TimeCreated")) {
                    sysTime = xml.attributes().value("SystemTime").toString();
                }
            } else if (inEventData && name == QStringLiteral("Data")) {
                QString key = xml.attributes().value("Name").toString();
                const QString val = xml.readElementText();
                if (key.isEmpty())
                    key = QString("data_%1").arg(unnamedIdx++);
                eventData.insert(key, val);
            } else if (inUserData) {
                ++userDataDepth;
                if (userDataDepth >= 2) {
                    const QString val = xml.readElementText();
                    --userDataDepth;
                    if (!val.isEmpty())
                        eventData.insert(name.toString(), val);
                }
            }
        } else if (token == QXmlStreamReader::EndElement) {
            const auto name = xml.name();
            if (name == QStringLiteral("System"))
                inSystem = false;
            else if (name == QStringLiteral("EventData"))
                inEventData = false;
            else if (name == QStringLiteral("UserData"))
                inUserData = false;
            else if (inUserData && userDataDepth > 0)
                --userDataDepth;
        }
    }

    if (xml.hasError() && eventId.isEmpty())
        return;

    if (!sysTime.isEmpty() && !e.time.isValid()) {
        const auto dt = QDateTime::fromString(sysTime, Qt::ISODateWithMs);
        if (dt.isValid())
            e.time = dt.toUTC();
    }
    if (!computer.isEmpty() && (e.host.isEmpty() || e.host == "local"))
        e.host = computer.left(256);

    setField(f, "event.code", eventId);
    setField(f, "event.provider", provider);
    setField(f, "log.channel", channel);
    if (!eventData.isEmpty() && !f.contains("winlog.event_data"))
        f.insert("winlog.event_data", eventData);

    auto dataVal = [&](const QString &k) {
        const QString v = eventData.value(k).toString();
        return v == "-" ? QString() : v;
    };

    const QString subjUser = dataVal("SubjectUserName");
    const QString subjDomain = dataVal("SubjectDomainName");
    const QString targUser = dataVal("TargetUserName");
    const QString targDomain = dataVal("TargetDomainName");
    const QString sysmonUser = dataVal("User");
    const QString logonType = dataVal("LogonType");
    setField(f, "winlog.logon_type", logonType);

    const bool isLogon = (eventId == "4624" || eventId == "4625" || eventId == "4634" ||
                          eventId == "4768" || eventId == "4769" || eventId == "4771" || eventId == "4776");
    if (isLogon) {
        setField(f, "user.target", targUser);
        setField(f, "user.name", !targUser.isEmpty() ? targUser : subjUser);
        setField(f, "user.domain", !targDomain.isEmpty() ? targDomain : subjDomain);
    } else if (!sysmonUser.isEmpty()) {
        const int sep = sysmonUser.indexOf('\\');
        if (sep > 0) {
            setField(f, "user.domain", sysmonUser.left(sep));
            setField(f, "user.name", sysmonUser.mid(sep + 1));
        } else {
            setField(f, "user.name", sysmonUser);
        }
    } else {
        setField(f, "user.name", !subjUser.isEmpty() ? subjUser : targUser);
        setField(f, "user.target", targUser);
        setField(f, "user.domain", !subjDomain.isEmpty() ? subjDomain : targDomain);
    }

    const QString srcIp = !dataVal("IpAddress").isEmpty()
                              ? dataVal("IpAddress")
                              : (!dataVal("SourceIp").isEmpty() ? dataVal("SourceIp") : dataVal("SourceAddress"));
    if (usableIp(srcIp)) {
        setField(f, "source.ip", srcIp);
        if (e.ip.isEmpty())
            e.ip = srcIp;
    }
    const QString srcPort = !dataVal("IpPort").isEmpty()
                                ? dataVal("IpPort")
                                : (!dataVal("SourcePort").isEmpty() ? dataVal("SourcePort") : dataVal("SourcePort"));
    setFieldInt(f, "source.port", srcPort.toLongLong());
    const QString dstIp = !dataVal("DestinationIp").isEmpty() ? dataVal("DestinationIp") : dataVal("DestAddress");
    if (usableIp(dstIp))
        setField(f, "destination.ip", dstIp);
    const QString dstPort =
        !dataVal("DestinationPort").isEmpty() ? dataVal("DestinationPort") : dataVal("DestPort");
    setFieldInt(f, "destination.port", dstPort.toLongLong());

    const QString proc = !dataVal("NewProcessName").isEmpty() ? dataVal("NewProcessName") : dataVal("Image");
    setField(f, "process.executable", proc);
    setField(f, "process.name", exeName(proc));
    setField(f, "process.command_line", dataVal("CommandLine"));
    const QString parentProc =
        !dataVal("ParentProcessName").isEmpty() ? dataVal("ParentProcessName") : dataVal("ParentImage");
    setField(f, "process.parent_executable", parentProc);
    const qint64 pid = parsePid(!dataVal("NewProcessId").isEmpty() ? dataVal("NewProcessId") : dataVal("ProcessId"));
    setFieldInt(f, "process.pid", pid);

    setField(f, "service.name", dataVal("ServiceName"));
    setField(f, "file.path", dataVal("TargetFilename"));
    setField(f, "dns.question.name", dataVal("QueryName"));
    const QString sha = extractSha256(dataVal("Hashes"));
    setField(f, "file.hash.sha256", sha);

    const bool isSysmon = provider.contains("Sysmon", Qt::CaseInsensitive);
    const QString userLabel = f.value("user.name").toString();
    const QString hostLabel = e.host.isEmpty() ? QStringLiteral("host") : e.host;
    const QString ipLabel = f.value("source.ip").toString();

    if (isSysmon) {
        if (eventId == "1") {
            setField(f, "event.action", "process_create");
            setField(f, "event.outcome", "success");
            e.message = QString("Sysmon процесс: %1 (%2) [%3] (1)")
                            .arg(proc, dataVal("CommandLine").left(512), userLabel);
        } else if (eventId == "3") {
            setField(f, "event.action", "network_connect");
            setField(f, "event.outcome", "success");
            e.message = QString("Sysmon соединение: %1 -> %2:%3 (3)")
                            .arg(exeName(proc), dataVal("DestinationIp"), dataVal("DestinationPort"));
        } else if (eventId == "10") {
            setField(f, "event.action", "process_access");
            setField(f, "event.outcome", "success");
            setField(f, "process.executable", dataVal("SourceImage"));
            setField(f, "process.name", exeName(dataVal("SourceImage")));
            e.message = QString("Доступ к процессу: %1 -> %2 (Sysmon 10)")
                            .arg(dataVal("SourceImage"), dataVal("TargetImage"));
        } else if (eventId == "11") {
            setField(f, "event.action", "file_create");
            setField(f, "event.outcome", "success");
            e.message = QString("Sysmon файл создан: %1 (%2) (11)")
                            .arg(dataVal("TargetFilename"), exeName(proc));
        } else if (eventId == "22") {
            setField(f, "event.action", "dns_query");
            setField(f, "event.outcome", "success");
            e.message = QString("Sysmon DNS-запрос: %1 (%2) (22)")
                            .arg(dataVal("QueryName"), exeName(proc));
        }
        return;
    }

    if (eventId == "4624") {
        setField(f, "event.action", "logon");
        setField(f, "event.outcome", "success");
        e.message = QString("Успешный вход: %1@%2 [тип %3]%4 (4624)")
                        .arg(userLabel, hostLabel, logonType,
                             ipLabel.isEmpty() ? QString() : QString(" с ") + ipLabel);
    } else if (eventId == "4625") {
        setField(f, "event.action", "logon");
        setField(f, "event.outcome", "failure");
        e.message = QString("Неудачный вход: %1@%2 [тип %3]%4 (4625)")
                        .arg(userLabel, hostLabel, logonType,
                             ipLabel.isEmpty() ? QString() : QString(" с ") + ipLabel);
    } else if (eventId == "4634") {
        setField(f, "event.action", "logoff");
        setField(f, "event.outcome", "success");
        e.message = QString("Выход из системы: %1@%2 (4634)").arg(userLabel, hostLabel);
    } else if (eventId == "4648") {
        setField(f, "event.action", "explicit_logon");
        setField(f, "event.outcome", "success");
        e.message = QString("Явная передача учётных данных: %1 -> %2 (4648)").arg(subjUser, targUser);
    } else if (eventId == "4672") {
        setField(f, "event.action", "special_privileges");
        setField(f, "event.outcome", "success");
        e.message = QString("Назначены особые привилегии: %1@%2 (4672)").arg(userLabel, hostLabel);
    } else if (eventId == "4688") {
        setField(f, "event.action", "process_create");
        setField(f, "event.outcome", "success");
        e.message = QString("Запуск процесса: %1 (%2) [%3] (4688)")
                        .arg(proc, dataVal("CommandLine").left(512), userLabel);
    } else if (eventId == "4697" || eventId == "7045") {
        setField(f, "event.action", "service_install");
        setField(f, "event.outcome", "success");
        const QString img = !dataVal("ServiceFileName").isEmpty() ? dataVal("ServiceFileName") : dataVal("ImagePath");
        e.message = QString("Установка службы: %1 (%2) (%3)").arg(dataVal("ServiceName"), img, eventId);
    } else if (eventId == "4698") {
        setField(f, "event.action", "scheduled_task_create");
        setField(f, "event.outcome", "success");
        e.message = QString("Создана задача планировщика: %1 (%2) (4698)").arg(dataVal("TaskName"), userLabel);
    } else if (eventId == "4720") {
        setField(f, "event.action", "user_create");
        setField(f, "event.outcome", "success");
        e.message = QString("Создана учётная запись: %1 (инициатор %2) (4720)").arg(targUser, subjUser);
    } else if (eventId == "4722" || eventId == "4724" || eventId == "4725" || eventId == "4726") {
        setField(f, "event.action", eventId == "4722" ? "user_enable"
                                    : eventId == "4724" ? "password_reset"
                                    : eventId == "4725" ? "user_disable"
                                                        : "user_delete");
        setField(f, "event.outcome", "success");
        e.message = QString("Изменение учётной записи %1 (инициатор %2) (%3)").arg(targUser, subjUser, eventId);
    } else if (eventId == "4728" || eventId == "4732" || eventId == "4756") {
        setField(f, "event.action", "group_member_add");
        setField(f, "event.outcome", "success");
        const QString member = !dataVal("MemberName").isEmpty() ? dataVal("MemberName") : dataVal("MemberSid");
        e.message = QString("Добавление в группу %1: %2 (%3)").arg(targUser, member, eventId);
    } else if (eventId == "4740") {
        setField(f, "event.action", "account_lockout");
        setField(f, "event.outcome", "failure");
        e.message = QString("Блокировка учётной записи: %1 (4740)").arg(targUser);
    } else if (eventId == "1102" || eventId == "104") {
        setField(f, "event.action", "log_clear");
        setField(f, "event.outcome", "success");
        e.message = QString("Очистка журнала событий (%1/%2)").arg(channel, eventId);
    } else if (eventId == "4946" || eventId == "4947" || eventId == "4950") {
        setField(f, "event.action", "firewall_change");
        setField(f, "event.outcome", "success");
        e.message = QString("Изменение политики Windows Firewall (%1)").arg(eventId);
    } else if (eventId == "4768" || eventId == "4769" || eventId == "4771") {
        const QString enc = dataVal("TicketEncryptionType");
        const QString svc = dataVal("ServiceName");
        const QString st = dataVal("Status");
        setField(f, "kerberos.encryption", enc);
        setField(f, "kerberos.service", svc);
        if (eventId == "4768") {
            setField(f, "event.action", "kerberos.tgt_request");
            setField(f, "event.outcome", (st.isEmpty() || st == "0x0") ? "success" : "failure");
            e.message = QString("Kerberos TGT %1@%2 (%3)").arg(userLabel, hostLabel, enc);
        } else if (eventId == "4769") {
            setField(f, "event.action", "kerberos.service_ticket");
            setField(f, "event.outcome", (st.isEmpty() || st == "0x0") ? "success" : "failure");
            if ((enc.compare("0x17", Qt::CaseInsensitive) == 0 || enc.compare("0x18", Qt::CaseInsensitive) == 0) &&
                !svc.isEmpty() && !svc.endsWith('$')) {
                setField(f, "threat.hint", "kerberoast_rc4");
            }
            e.message = QString("Kerberos TGS %1 -> %2 (%3) (4769)").arg(userLabel, svc, enc);
        } else {
            setField(f, "event.action", "kerberos.preauth_failed");
            setField(f, "event.outcome", "failure");
            e.message = QString("Ошибка пред-аутентификации Kerberos: %1 (4771)").arg(userLabel);
        }
    } else if (eventId == "4776") {
        setField(f, "event.action", "ntlm.auth");
        const QString st = dataVal("Status");
        setField(f, "event.outcome", (st.isEmpty() || st == "0x0") ? "success" : "failure");
        const QString ws = dataVal("Workstation");
        if (!ws.isEmpty())
            setField(f, "host.workstation", ws);
        e.message = QString("NTLM проверка учётных данных: %1 (%2) (4776)").arg(userLabel, ws);
    } else if (eventId == "4662") {
        setField(f, "event.action", "ad.directory_access");
        setField(f, "event.outcome", "success");
        const QString props = dataVal("Properties");
        if (props.contains("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", Qt::CaseInsensitive) ||
            props.contains("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", Qt::CaseInsensitive) ||
            props.contains("89e95b76-444d-4c62-991a-0facbeda640c", Qt::CaseInsensitive)) {
            setField(f, "threat.hint", "dcsync");
        }
        e.message = QString("Доступ к объекту Active Directory: %1 (4662)").arg(userLabel);
    } else if (eventId == "5136") {
        setField(f, "event.action", "ad.object_modified");
        setField(f, "event.outcome", "success");
        setField(f, "ad.object_dn", dataVal("ObjectDN"));
        e.message = QString("Изменение объекта AD %1 (%2) (5136)").arg(dataVal("ObjectDN"), userLabel);
    } else if (eventId == "5156" || eventId == "5157") {
        setField(f, "event.action", eventId == "5156" ? "wfp.allow" : "wfp.block");
        setField(f, "event.outcome", eventId == "5156" ? "success" : "failure");
        e.message = QString("WFP %1 %2 -> %3:%4 (%5)")
                        .arg(eventId == "5156" ? "разрешено" : "заблокировано",
                             dataVal("SourceAddress"), dataVal("DestAddress"), dataVal("DestPort"), eventId);
    } else if (eventId == "4104") {
        setField(f, "event.action", "script_block");
        setField(f, "event.outcome", "success");
        const QString script = dataVal("ScriptBlockText");
        if (!script.isEmpty())
            e.message = QString("PowerShell ScriptBlock: %1 (4104)").arg(script.left(512));
    }
}

void parseApplications(Event &e, QJsonObject &f) {
    const QString msg = e.message;
    const QString prov = f.value("event.provider").toString();

    // Nginx / Apache combined access logs: IP - user [ts] "METHOD /path HTTP/x" STATUS BYTES
    static const QRegularExpression reHttp(
        R"(^([0-9a-fA-F:.]+)\s+\S+\s+(\S+)\s+\[[^\]]+\]\s+\"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+([^\s\"]+)\s+HTTP/[^\"]+\"\s+(\d{3})\s+(\d+|-))");
    if (const auto m = reHttp.match(msg.trimmed()); m.hasMatch()) {
        setField(f, "event.provider", e.source.contains("apache", Qt::CaseInsensitive) ? "apache" : "nginx");
        setField(f, "event.action", "http.access");
        if (usableIp(m.captured(1))) {
            setField(f, "source.ip", m.captured(1));
            if (e.ip.isEmpty())
                e.ip = m.captured(1);
        }
        if (m.captured(2) != "-")
            setField(f, "user.name", m.captured(2));
        setField(f, "http.method", m.captured(3));
        const QString path = m.captured(4);
        setField(f, "url.path", path);
        const int code = m.captured(5).toInt();
        setFieldInt(f, "http.status_code", code);
        setField(f, "event.outcome", code >= 400 ? "failure" : "success");
        const QString lowPath = path.toLower();
        if (lowPath.contains("../") || lowPath.contains("..\\") ||
            lowPath.contains("union select") || lowPath.contains("union%20select") ||
            lowPath.contains("<script") || lowPath.contains("/etc/passwd") || lowPath.contains("/.env")) {
            setField(f, "threat.hint", "web_attack");
        }
        return;
    }

    // PostgreSQL auth failures & fatal errors
    if (e.source.contains("postgres", Qt::CaseInsensitive) || msg.contains("password authentication failed") ||
        msg.contains("FATAL:") && msg.contains("database")) {
        static const QRegularExpression rePgAuth(R"(password authentication failed for user \"([^\"]+)\")");
        if (const auto m = rePgAuth.match(msg); m.hasMatch()) {
            setField(f, "event.provider", "postgresql");
            setField(f, "event.code", "postgres.auth_failed");
            setField(f, "event.action", "db.auth");
            setField(f, "event.outcome", "failure");
            setField(f, "user.name", m.captured(1));
            return;
        }
    }

    // Docker / containerd
    if (prov == "dockerd" || prov == "containerd" || e.raw.value("ident").toString() == "dockerd" ||
        msg.contains("dockerd") || msg.contains("containerd")) {
        setField(f, "event.provider", "docker");
        if (msg.contains("privileged", Qt::CaseInsensitive))
            setField(f, "event.action", "container.privileged");
        else if (msg.contains("exec", Qt::CaseInsensitive))
            setField(f, "event.action", "container.exec");
        else if (msg.contains("start", Qt::CaseInsensitive))
            setField(f, "event.action", "container.start");
        return;
    }

    // WireGuard / OpenVPN
    if (e.source.contains("vpn", Qt::CaseInsensitive) || msg.contains("openvpn", Qt::CaseInsensitive) ||
        msg.contains("wireguard", Qt::CaseInsensitive) || msg.contains("wg-quick", Qt::CaseInsensitive)) {
        setField(f, "event.provider", "vpn");
        if (msg.contains("AUTH_FAILED", Qt::CaseInsensitive) || msg.contains("failed", Qt::CaseInsensitive)) {
            setField(f, "event.action", "vpn.auth_failed");
            setField(f, "event.outcome", "failure");
        } else if (msg.contains("Peer", Qt::CaseInsensitive) || msg.contains("connected", Qt::CaseInsensitive)) {
            setField(f, "event.action", "vpn.connected");
            setField(f, "event.outcome", "success");
        }
        static const QRegularExpression reIp(R"(\b((?:\d{1,3}\.){3}\d{1,3})\b)");
        if (const auto mi = reIp.match(msg); mi.hasMatch() && usableIp(mi.captured(1))) {
            setField(f, "source.ip", mi.captured(1));
            if (e.ip.isEmpty())
                e.ip = mi.captured(1);
        }
    }
}

void parseLinux(Event &e, QJsonObject &f) {
    const QString msg = e.message;
    const QString unit = e.raw.value("unit").toString();
    const QString ident = e.raw.value("ident").toString();
    const QString prov = f.value("event.provider").toString();
    const bool maybeSsh = ident == "sshd" || prov == "sshd" || unit.contains("ssh") ||
                          msg.contains("sshd") || msg.contains("Failed password") ||
                          msg.contains("Accepted password") || msg.contains("Accepted publickey") ||
                          msg.contains("Invalid user ");
    if (maybeSsh) {
        static const QRegularExpression reFail(
            R"(Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+) port (\d+))");
        static const QRegularExpression reOk(
            R"(Accepted (?:password|publickey|keyboard-interactive[^\s]*) for (\S+) from ([0-9a-fA-F:.]+) port (\d+))");
        static const QRegularExpression reInv(
            R"(Invalid user (\S+) from ([0-9a-fA-F:.]+)(?: port (\d+))?)");
        if (const auto m = reFail.match(msg); m.hasMatch()) {
            setField(f, "event.provider", "sshd");
            setField(f, "event.action", "ssh_login");
            setField(f, "event.outcome", "failure");
            setField(f, "user.name", m.captured(1));
            if (usableIp(m.captured(2))) {
                setField(f, "source.ip", m.captured(2));
                if (e.ip.isEmpty())
                    e.ip = m.captured(2);
            }
            setFieldInt(f, "source.port", m.captured(3).toLongLong());
            return;
        }
        if (const auto m = reOk.match(msg); m.hasMatch()) {
            setField(f, "event.provider", "sshd");
            setField(f, "event.action", "ssh_login");
            setField(f, "event.outcome", "success");
            setField(f, "user.name", m.captured(1));
            if (usableIp(m.captured(2))) {
                setField(f, "source.ip", m.captured(2));
                if (e.ip.isEmpty())
                    e.ip = m.captured(2);
            }
            setFieldInt(f, "source.port", m.captured(3).toLongLong());
            return;
        }
        if (const auto m = reInv.match(msg); m.hasMatch()) {
            setField(f, "event.provider", "sshd");
            setField(f, "event.action", "ssh_login");
            setField(f, "event.outcome", "failure");
            setField(f, "user.name", m.captured(1));
            if (usableIp(m.captured(2))) {
                setField(f, "source.ip", m.captured(2));
                if (e.ip.isEmpty())
                    e.ip = m.captured(2);
            }
            setFieldInt(f, "source.port", m.captured(3).toLongLong());
            return;
        }
    }

    const bool maybeSudo = ident == "sudo" || prov == "sudo" || msg.contains("sudo:") ||
                           msg.contains("TTY=") || msg.contains("incorrect password attempts");
    if (maybeSudo) {
        static const QRegularExpression reSudoCmd(
            R"(([^\s:]+)\s*:\s*.*TTY=\S+\s*;\s*PWD=[^;]*;\s*USER=([^;\s]+)\s*;\s*COMMAND=(.+)$)");
        static const QRegularExpression reSudoFail(
            R"(([^\s:]+)\s*:\s*.*(\d+)\s+incorrect password attempts?)");
        if (const auto m = reSudoCmd.match(msg); m.hasMatch()) {
            setField(f, "event.provider", "sudo");
            setField(f, "event.action", "sudo");
            setField(f, "event.outcome", "success");
            setField(f, "user.name", m.captured(1));
            setField(f, "user.target", m.captured(2));
            const QString cmd = m.captured(3).trimmed();
            setField(f, "process.command_line", cmd);
            setField(f, "process.executable", cmd.section(' ', 0, 0));
            return;
        }
        if (const auto m = reSudoFail.match(msg); m.hasMatch()) {
            setField(f, "event.provider", "sudo");
            setField(f, "event.action", "sudo");
            setField(f, "event.outcome", "failure");
            setField(f, "user.name", m.captured(1));
            return;
        }
        if (msg.contains("authentication failure") && msg.contains("sudo")) {
            setField(f, "event.provider", "sudo");
            setField(f, "event.action", "sudo");
            setField(f, "event.outcome", "failure");
            static const QRegularExpression reUser(R"(\buser=([^\s]+))");
            if (const auto mu = reUser.match(msg); mu.hasMatch())
                setField(f, "user.name", mu.captured(1));
            return;
        }
    }

    // Account management utilities
    static const QRegularExpression reUserAdd(R"(new user:\s*name=([^,\s]+))");
    if (const auto m = reUserAdd.match(msg); m.hasMatch()) {
        setField(f, "event.provider", "useradd");
        setField(f, "event.action", "user_create");
        setField(f, "event.outcome", "success");
        setField(f, "user.target", m.captured(1));
        return;
    }
    static const QRegularExpression reUserDel(R"(delete user '([^']+)')");
    if (const auto m = reUserDel.match(msg); m.hasMatch()) {
        setField(f, "event.provider", "userdel");
        setField(f, "event.action", "user_delete");
        setField(f, "event.outcome", "success");
        setField(f, "user.target", m.captured(1));
        return;
    }
    static const QRegularExpression reGroupAdd(R"(new group:\s*name=([^,\s]+))");
    if (const auto m = reGroupAdd.match(msg); m.hasMatch()) {
        setField(f, "event.provider", "groupadd");
        setField(f, "event.action", "group_create");
        setField(f, "event.outcome", "success");
        setField(f, "group.name", m.captured(1));
        return;
    }
    static const QRegularExpression reUserMod(R"(add '([^']+)' to (?:shadow )?group '([^']+)')");
    if (const auto m = reUserMod.match(msg); m.hasMatch()) {
        setField(f, "event.provider", "usermod");
        setField(f, "event.action", "group_member_add");
        setField(f, "event.outcome", "success");
        setField(f, "user.target", m.captured(1));
        setField(f, "group.name", m.captured(2));
        return;
    }
    static const QRegularExpression rePasswd(R"(password changed for (\S+))");
    if (const auto m = rePasswd.match(msg); m.hasMatch()) {
        setField(f, "event.provider", "passwd");
        setField(f, "event.action", "password_change");
        setField(f, "event.outcome", "success");
        setField(f, "user.target", m.captured(1));
        return;
    }

    // auditd
    static const QRegularExpression reAuditType(R"(\btype=(EXECVE|USER_LOGIN|USER_AUTH)\b)");
    if (const auto mt = reAuditType.match(msg); mt.hasMatch()) {
        const QString kind = mt.captured(1);
        setField(f, "event.provider", "auditd");
        if (kind == "EXECVE") {
            setField(f, "event.action", "execve");
            setField(f, "event.outcome", "success");
            static const QRegularExpression reArg(R"(\ba(\d+)=\"([^\"]*)\")");
            QStringList args;
            auto it = reArg.globalMatch(msg);
            while (it.hasNext())
                args << it.next().captured(2);
            if (!args.isEmpty()) {
                setField(f, "process.executable", args.first());
                setField(f, "process.name", exeName(args.first()));
                setField(f, "process.command_line", args.join(' '));
            }
        } else {
            setField(f, "event.action", kind.toLower());
            static const QRegularExpression reAcct(R"(\bacct=\"?([^\"\s]+)\"?)");
            if (const auto ma = reAcct.match(msg); ma.hasMatch() && ma.captured(1) != "?")
                setField(f, "user.name", ma.captured(1));
            static const QRegularExpression reAddr(R"(\baddr=([0-9a-fA-F:.]+))");
            if (const auto mad = reAddr.match(msg); mad.hasMatch() && usableIp(mad.captured(1))) {
                setField(f, "source.ip", mad.captured(1));
                if (e.ip.isEmpty())
                    e.ip = mad.captured(1);
            }
            static const QRegularExpression reRes(R"(\bres=(success|failed)\b)");
            if (const auto mr = reRes.match(msg); mr.hasMatch())
                setField(f, "event.outcome", mr.captured(1) == "success" ? "success" : "failure");
        }
    }
}
} // namespace

void normalize(Event &e) {
    QJsonObject f = e.fields;
    if (e.message.trimmed().startsWith("<Event")) {
        parseWindowsXml(e, f);
    } else {
        parseLinux(e, f);
        parseApplications(e, f);
    }

    // Antivirus raw enrichment
    if (e.raw.contains("sha256"))
        setField(f, "file.hash.sha256", e.raw.value("sha256").toString().toLower());
    if (e.raw.contains("path"))
        setField(f, "file.path", e.raw.value("path").toString());
    if (e.category == "malware") {
        setField(f, "event.action", "malware_detected");
        setField(f, "event.outcome", "failure");
    }

    // Suricata EVE enrichment
    if (!e.raw.isEmpty()) {
        if (usableIp(e.raw.value("src_ip").toString())) {
            setField(f, "source.ip", e.raw.value("src_ip").toString());
            if (e.ip.isEmpty())
                e.ip = e.raw.value("src_ip").toString();
        }
        setFieldInt(f, "source.port", e.raw.value("src_port").toInteger());
        if (usableIp(e.raw.value("dest_ip").toString()))
            setField(f, "destination.ip", e.raw.value("dest_ip").toString());
        setFieldInt(f, "destination.port", e.raw.value("dest_port").toInteger());
        if (e.raw.value("dns").isObject()) {
            const auto dns = e.raw.value("dns").toObject();
            QString qname = dns.value("rrname").toString();
            if (qname.isEmpty() && dns.value("queries").isArray() && !dns.value("queries").toArray().isEmpty())
                qname = dns.value("queries").toArray().first().toObject().value("rrname").toString();
            setField(f, "dns.question.name", qname);
        }
        if (e.raw.value("http").isObject()) {
            const auto http = e.raw.value("http").toObject();
            const QString url = http.value("url").toString();
            const QString host = http.value("hostname").toString();
            if (!url.isEmpty())
                setField(f, "url.full",
                         url.startsWith("http", Qt::CaseInsensitive) || host.isEmpty() ? url
                                                                                       : ("http://" + host + url));
        }
        if (e.raw.value("alert").isObject()) {
            setField(f, "event.provider", "Suricata");
            setField(f, "event.action", "alert");
        }
    }

    if (usableIp(e.ip))
        setField(f, "source.ip", e.ip);

    e.fields = f;
}
} // namespace siem
