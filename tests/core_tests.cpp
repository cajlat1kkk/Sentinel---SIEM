#include "core/collector.h"
#include "core/detection.h"
#include "core/enrich.h"
#include "core/firewall.h"
#include "core/normalize.h"
#include "core/scanner.h"
#include "core/store.h"
#include "network/engines.h"
#include "network/packet.h"
#include <QFile>
#include <QJsonDocument>
#include <QNetworkDatagram>
#include <QTemporaryDir>
#include <QtTest>
using namespace siem;
static QByteArray frame(const QByteArray &payload) {
    QByteArray b(14 + 20 + 20, 0);
    b[12] = 8;
    b[13] = 0;
    b[14] = 0x45;
    int len = 40 + int(payload.size());
    b[16] = char(len >> 8);
    b[17] = char(len);
    b[23] = 6;
    b[26] = 10;
    b[29] = 1;
    b[30] = 10;
    b[33] = 2;
    b[34] = char(0xc3);
    b[35] = 0x50;
    b[36] = 0;
    b[37] = 80;
    b[46] = 0x50;
    return b + payload;
}
static QJsonObject rule() {
    return {{"name", "Block HTTP"}, {"direction", "forward"}, {"source", "10.0.0.0/8"},
            {"destination", "any"}, {"protocol", "tcp"},      {"port", 80},
            {"action", "drop"},     {"enabled", true}};
}
class CoreTests : public QObject {
    Q_OBJECT
  private slots:
    void persistenceAndCorrelation() {
        QTemporaryDir dir;
        auto path = dir.filePath("test.db");
        {
            Store s(path);
            Event e;
            e.source = "Syslog";
            e.host = "node-a";
            e.message = "Failed password for root";
            for (int i = 0; i < 4; ++i)
                s.ingest(e);
            QCOMPARE(s.scalar("SELECT COUNT(*) FROM incidents").toInt(), 0);
            s.ingest(e);
            QCOMPARE(s.scalar("SELECT COUNT(*) FROM incidents").toInt(), 1);
            s.ingest(e);
            QCOMPARE(s.scalar("SELECT COUNT(*) FROM incidents").toInt(), 1);
            auto id = s.scalar("SELECT id FROM incidents").toLongLong();
            s.setIncidentStatus(id, "investigating", "Inspect source");
            QCOMPARE(s.scalar("SELECT status FROM incidents WHERE id=?", {id}).toString(),
                     QString("investigating"));
            QVERIFY_EXCEPTION_THROWN(s.setIncidentStatus(id, "invalid", ""), std::runtime_error);
            QCOMPARE(s.scalar("SELECT COUNT(*) FROM assets").toInt(), 1);
        }
        Store reopened(path);
        QCOMPARE(reopened.scalar("SELECT COUNT(*) FROM events").toInt(), 6);
        QCOMPARE(reopened.scalar("SELECT COUNT(*) FROM rules").toInt(), 2);
        QVERIFY(QJsonDocument::fromJson(reopened.exportJson().toUtf8()).isObject());
    }
    void parsing() {
        auto e = Collector::parse(
            R"({"event_type":"alert","src_ip":"10.0.0.4","alert":{"signature":"SQL injection","severity":1}})");
        QCOMPARE(e.source, QString("Suricata"));
        QCOMPARE(e.host, QString("10.0.0.4"));
        QCOMPARE(e.severity, QString("critical"));
        auto s = Collector::parse("<34>1 2026-10-27T10:00:00Z gateway ssh 100 AUTH - failed password");
        QCOMPARE(s.host, QString("gateway"));
        QCOMPARE(s.severity, QString("critical"));
        QVERIFY(s.time.isValid());
        auto invalid = Collector::parse("{broken json");
        QCOMPARE(invalid.message, QString("{broken json"));
    }
    void udpAndImport() {
        QTemporaryDir dir;
        Store store(dir.filePath("db"));
        Collector c(store);
        QString error;
        QVERIFY2(c.start(0, &error), qPrintable(error));
        QUdpSocket sender;
        sender.writeDatagram("<14>hello from UDP", QHostAddress::LocalHost, c.port());
        QTRY_COMPARE(store.scalar("SELECT COUNT(*) FROM events").toInt(), 1);
        QFile file(dir.filePath("events.jsonl"));
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("{\"message\":\"imported\",\"host\":\"test\"}\n\nplain line\n");
        file.close();
        QCOMPARE(c.importFile(file.fileName(), &error), 2);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events").toInt(), 3);
        c.stop();
        QVERIFY(!c.active());
    }
    void firewallValidation() {
        auto r = rule();
        QVERIFY(validateFirewallRule(r).isEmpty());
        QString error;
        auto text = compileNft({r}, &error);
        QVERIFY(error.isEmpty());
        QVERIFY(text.contains("ip saddr 10.0.0.0/8"));
        QVERIFY(!text.contains("flush ruleset"));
        QVERIFY(text.contains("tcp dport 80 counter drop"));
        r["source"] = "any; flush ruleset";
        QVERIFY(!validateFirewallRule(r).isEmpty());
        r = rule();
        r["destination"] = "::1";
        QVERIFY(!validateFirewallRule(r).isEmpty());
        r = rule();
        r["port"] = 70000;
        QVERIFY(!validateFirewallRule(r).isEmpty());
        r = rule();
        r["port"] = 2.5;
        QVERIFY(!validateFirewallRule(r).isEmpty());
        r = rule();
        r["protocol"] = "any";
        QVERIFY(!validateFirewallRule(r).isEmpty());
        r = rule();
        r["enabled"] = false;
        text = compileNft({r}, &error);
        QVERIFY(!text.contains("dport"));
    }
    void expandedPolicies() {
        QString error;
        auto p = normalizeFirewallPolicy(QJsonObject{{"stateful", false}}, &error);
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(validateDpdkPolicy(p).isEmpty());
        auto r = rule();
        r["port"] = 0;
        r["source_ports"] = "49152-65535";
        r["destination_ports"] = "80,8000-8080";
        p["rules"] = QJsonArray{r};
        QVERIFY(packetBlocked(inspectPacket(frame("GET / HTTP/1.1\r\nHost: good.test\r\n\r\n")), p));
        r["source_ports"] = "1000-2000";
        p["rules"] = QJsonArray{r};
        QVERIFY(!packetBlocked(inspectPacket(frame("GET / HTTP/1.1\r\n\r\n")), p));
        auto i = p["inspection"].toObject();
        i["blocked_domains"] = QJsonArray{"*.bad.test"};
        i["mode"] = "block";
        p["inspection"] = i;
        auto packet = inspectPacket(frame("GET / HTTP/1.1\r\nHost: Sub.Bad.Test:80\r\n\r\n"), i);
        QVERIFY(packet.signature.contains("Blocked HTTP Host"));
        QVERIFY(packetBlocked(packet, p));
        QVERIFY(inspectPacket(frame("GET / HTTP/1.1\r\nHost: notbad.test\r\n\r\n"), i).signature.isEmpty());
        i["mode"] = "alert";
        p["inspection"] = i;
        QVERIFY(!packetBlocked(packet, p));
        QVERIFY(!validateNftPolicy(p).isEmpty());
        p = defaultFirewallPolicy();
        QVERIFY(!validateDpdkPolicy(p).isEmpty());
        r = rule();
        r["direction"] = "input";
        r["in_interface"] = "eth0\"; flush ruleset";
        p["rules"] = QJsonArray{r};
        QVERIFY(!validateNftPolicy(p).isEmpty());
        p = defaultFirewallPolicy();
        p["nat"] = QJsonArray{QJsonObject{{"name", "test"},
                                          {"type", "dnat"},
                                          {"to_address", "10.0.0.2"},
                                          {"protocol", "tcp"},
                                          {"port", 8080},
                                          {"to_port", 80}}};
        p = normalizeFirewallPolicy(p, &error);
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(compileNftPolicy(p, &error).contains("dnat to 10.0.0.2:80"));
        QVERIFY(error.isEmpty());
        QVERIFY(!validateDpdkPolicy(p).isEmpty());
        QVERIFY(!validateWindowsPolicy(p).isEmpty());
    }
    void policyHistoryTransaction() {
        QTemporaryDir dir;
        Store store(dir.filePath("history.db"));
        auto first = defaultFirewallPolicy(), second = first;
        second["stateful"] = false;
        const QString prefix = "ngfw.linux.host.test";
        store.recordPolicyApplication(prefix, first, "first");
        store.recordPolicyApplication(prefix, second, "second");
        const auto previous =
            store.scalar("SELECT value FROM meta WHERE key=?", {prefix + ".previous"}).toString();
        QCOMPARE(QJsonDocument::fromJson(previous.toUtf8()).object(), first);
        store.exec("DROP TABLE audit");
        QVERIFY_EXCEPTION_THROWN(store.recordPolicyApplication(prefix, first, "must rollback"),
                                 std::runtime_error);
        QCOMPARE(
            QJsonDocument::fromJson(
                store.scalar("SELECT value FROM meta WHERE key=?", {prefix + ".applied"}).toString().toUtf8())
                .object(),
            second);
        QCOMPARE(store.scalar("SELECT value FROM meta WHERE key=?", {prefix + ".previous"}).toString(),
                 previous);
    }
    void compareAndSetProfiles() {
        QTemporaryDir dir;
        Store s(dir.filePath("db"));
        QVERIFY(s.compareAndSetMeta("profile", "", "first"));
        QVERIFY(!s.compareAndSetMeta("profile", "", "lost insert"));
        QVERIFY(s.compareAndSetMeta("profile", "first", "second"));
        QVERIFY(!s.compareAndSetMeta("profile", "first", "lost update"));
        QCOMPARE(s.scalar("SELECT value FROM meta WHERE key='profile'").toString(), QString("second"));
    }
    void packetInspection() {
        auto bytes = frame("GET /?q=%27%20OR%201=1 HTTP/1.1\r\nHost: lab\r\n\r\n");
        auto p = inspectPacket(bytes);
        QVERIFY(p.valid);
        QCOMPARE(p.source, QString("10.0.0.1"));
        QCOMPARE(p.destinationPort, quint16(80));
        QVERIFY(p.signature.contains("SQL injection"));
        QVERIFY(packetBlocked(p, {}, true));
        QVERIFY(packetBlocked(p, {rule()}, false));
        auto allow = rule();
        allow["action"] = "accept";
        QVERIFY(!packetBlocked(p, {allow, rule()}, false));
        QVERIFY(!inspectPacket(bytes.left(30)).valid);
        QVERIFY(inspectPacket(frame("GET / HTTP/1.1\r\n\r\n")).signature.isEmpty());
        auto frag = bytes;
        frag[20] = 0x20;
        auto f = inspectPacket(frag);
        QVERIFY(f.fragmented);
        QVERIFY(f.signature.isEmpty());
        auto xss = inspectPacket(frame("GET /?q=%3Cscript%3E HTTP/1.1\r\n\r\n"));
        QVERIFY(xss.signature.contains("XSS"));
    }
    void dpdkAdapter() {
        const auto sensor = QCoreApplication::applicationDirPath() + "/siem-dpdk";
        if (!QFileInfo::exists(sensor))
            QSKIP("DPDK sensor not built on this platform");
        const auto capture = QFINDTESTDATA("../samples/http-lab.pcap");
        QVERIFY(!capture.isEmpty());
        QTemporaryDir dir;
        Store store(dir.filePath("adapter.db"));
        Engines engines(store);
        QVERIFY(engines.startDpdk({"--pcap", capture, "--seconds", "1"}));
        QTRY_VERIFY_WITH_TIMEOUT(!engines.stats.isEmpty(), 6000);
        QCOMPARE(engines.stats["packets"].toInt(), 3);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events WHERE source='DPDK'").toInt(), 3);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents").toInt(), 2);
        QTRY_VERIFY_WITH_TIMEOUT(!engines.dpdkRunning, 3000);
    }
    void vppAdapter() {
        const auto socket = qEnvironmentVariable("SIEM_TEST_VPP_SOCKET");
        if (socket.isEmpty())
            QSKIP("Set SIEM_TEST_VPP_SOCKET to a private running VPP lab");
        QTemporaryDir dir;
        Store store(dir.filePath("vpp.db"));
        Engines engines(store);
        engines.pollVpp(socket);
        QTRY_VERIFY_WITH_TIMEOUT(engines.vppConnected, 6000);
        QVERIFY(engines.vppOutput.contains("pg0"));
        QVERIFY(engines.vppOutput.contains("pg1"));
        QVERIFY(engines.vppOutput.contains("tx packets"));
    }
    void antivirusAndQuarantine() {
        QTemporaryDir dir;
        Store store(dir.filePath("db"));
        auto path = dir.filePath("sample.txt");
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write(QByteArray::fromBase64(
            "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="));
        file.close();
        std::atomic_bool cancel{false};
        auto result = Scanner::scan(path, {}, cancel, false);
        QCOMPARE(result.scanned, 1);
        QCOMPARE(result.findings.size(), 1);
        QCOMPARE(result.findings[0].signature, QString("EICAR-Test-File"));
        QString error;
        auto id = Scanner::quarantine(store, result.findings[0], dir.filePath("quarantine"), &error);
        QVERIFY2(id > 0, qPrintable(error));
        QVERIFY(!QFile::exists(path));
        QVERIFY(Scanner::restore(store, id, path, &error));
        QVERIFY(QFile::exists(path));
        QVERIFY(!Scanner::restore(store, id, path, &error));
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("clean changed file");
        file.close();
        QCOMPARE(Scanner::quarantine(store, result.findings[0], dir.filePath("quarantine"), &error),
                 qint64(0));
        auto clean = Scanner::scan(path, {}, cancel, false);
        QVERIFY(clean.findings.isEmpty());
        auto hash = Scanner::hashFile(path);
        auto custom = Scanner::scan(path, {{hash, "Test-Hash"}}, cancel, false);
        QCOMPARE(custom.findings.size(), 1);
    }
    void clamavIntegration() {
        if (qEnvironmentVariableIsEmpty("SIEM_TEST_CLAMAV"))
            QSKIP("Run scripts/test-clamav-container.sh with its harmless custom ClamAV signature");
        QTemporaryDir dir;
        QFile file(dir.filePath("harmless fixture with spaces.txt"));
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("SENTINEL-CLAMAV-INTEGRATION-FIXTURE-ONLY");
        file.close();
        std::atomic_bool cancel{false};
        const auto builtin = Scanner::scan(file.fileName(), {}, cancel, false);
        QVERIFY(builtin.findings.isEmpty());
        const auto result = Scanner::scan(file.fileName(), {}, cancel, true);
        QVERIFY(result.clamUsed);
        QVERIFY2(result.errors.isEmpty(), qPrintable(result.errors.join('\n')));
        QCOMPARE(result.findings.size(), 1);
        QVERIFY(result.findings.first().signature.contains("Sentinel.Integration"));
        QCOMPARE(result.findings.first().path, file.fileName());
        QCOMPARE(result.findings.first().sha256, Scanner::hashFile(file.fileName()));
    }
    void engineVppParsing() {
        const QString output = QStringLiteral(
            "              Name                Idx   Link  Hardware\n"
            "GigabitEthernet4/0/0               1    up    GigabitEthernet4/0/0\n"
            "  Ethernet address c0:18:50:fb:0e:36\n"
            "  ### UNKNOWN ###\n"
            "    pci: device 10ec:8168 subsystem 152d:1513 address 0000:04:00.00 numa 0\n"
            "    rx burst function: dummy_eth_rx_burst\n"
            "local0                             0    down  local0\n");
        const auto summary = Engines::parseVppInterfaces(output);
        QCOMPARE(summary["total"].toInt(), 2);
        QCOMPARE(summary["up"].toInt(), 1);
        QCOMPARE(Engines::vppPciAddresses(output), QStringList{"0000:04:00.0"});
        QCOMPARE(Engines::pciAddresses("-l 1 --no-telemetry -a 0000:04:00.0 -a0000:05:00.1"),
                 (QStringList{"0000:04:00.0", "0000:05:00.1"}));
        QTemporaryDir dir;
        Store store(dir.filePath("engine.db"));
        Engines engines(store);
        engines.vppOutput = output;
        QString used;
        QVERIFY(engines.portUsedByVpp({"-a", "0000:04:00.0"}, &used));
        QCOMPARE(used, QString("0000:04:00.0"));
        QVERIFY(!engines.portUsedByVpp({"-a", "0000:05:00.0"}));
    }
#ifndef Q_OS_WIN
    void enginePortDiscovery() {
        QTemporaryDir dir;
        QDir root(dir.path());
        QVERIFY(root.mkpath("0000:04:00.0/iommu_group"));
        QVERIFY(root.mkpath("vfio-pci"));
        QFile classFile(root.filePath("0000:04:00.0/class"));
        QVERIFY(classFile.open(QIODevice::WriteOnly));
        classFile.write("0x020000\n");
        classFile.close();
        QVERIFY(QFile::link(root.filePath("vfio-pci"), root.filePath("0000:04:00.0/driver")));
        const auto ports = Engines::discoverPorts(dir.path());
        QCOMPARE(ports.size(), 1);
        QCOMPARE(ports.first().bdf, QString("0000:04:00.0"));
        QCOMPARE(ports.first().driver, QString("vfio-pci"));
        QVERIFY(ports.first().iommu);
    }
#endif
    void postgres() {
        if (qEnvironmentVariableIsEmpty("SIEM_TEST_PG_PORT"))
            QSKIP("Set SIEM_TEST_PG_PORT for an isolated PostgreSQL integration test");
        DatabaseConfig c;
        c.port = qEnvironmentVariableIntValue("SIEM_TEST_PG_PORT");
        c.name = "sentinel_test";
        c.user = qEnvironmentVariable("USER");
        Store store(c);
        Event e;
        e.source = "Test";
        e.host = "pg-integration";
        e.message = "malware test fixture";
        e.severity = "critical";
        auto id = store.ingest(e);
        QVERIFY(id > 0);
        QCOMPARE(store.scalar("SELECT message FROM events WHERE id=?", {id}).toString(), e.message);
        QVERIFY(store.scalar("SELECT COUNT(*) FROM incidents WHERE event_id=?", {id}).toInt() > 0);
        QVERIFY(store.compareAndSetMeta("ngfw.pg-test.draft", "", "{\"version\":2}"));
        QVERIFY(!store.compareAndSetMeta("ngfw.pg-test.draft", "", "conflict"));
        QVERIFY(store.compareAndSetMeta("ngfw.pg-test.draft", "{\"version\":2}",
                                        "{\"version\":2,\"stateful\":false}"));
        QVERIFY(!store.compareAndSetMeta("ngfw.pg-test.draft", "stale", "lost-update"));
        QVERIFY(store.exportJson().contains("ngfw_profiles"));
        store.audit("test.complete", "PostgreSQL persistence and correlation verified");
    }
    void normalizationAndBatchIngest() {
        QTemporaryDir dir;
        Store store(dir.filePath("norm.db"));

        // 1. Windows 4625 XML
        Event e4625;
        e4625.source = "Windows Event Log";
        e4625.host = "win-01";
        e4625.message = QStringLiteral(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
            "<EventID>4625</EventID><Channel>Security</Channel><Computer>WIN-01</Computer></System>"
            "<EventData><Data Name='SubjectUserName'>-</Data><Data Name='TargetUserName'>alice</Data>"
            "<Data Name='TargetDomainName'>CORP</Data><Data Name='LogonType'>10</Data>"
            "<Data Name='IpAddress'>10.1.2.3</Data></EventData></Event>");
        const qint64 id1 = store.ingest(e4625, "d-4625");
        QVERIFY(id1 > 0);
        QCOMPARE(store.ingest(e4625, "d-4625"), qint64(0));
        auto r1 = store.rows("SELECT event_code,user_name,outcome,ip,fields,message FROM events WHERE id=?", {id1}).first();
        QCOMPARE(r1["event_code"].toString(), QString("4625"));
        QCOMPARE(r1["user_name"].toString(), QString("alice"));
        QCOMPARE(r1["outcome"].toString(), QString("failure"));
        QCOMPARE(r1["ip"].toString(), QString("10.1.2.3"));
        QVERIFY(r1["message"].toString().contains("4625"));
        auto f1 = QJsonDocument::fromJson(r1["fields"].toString().toUtf8()).object();
        QCOMPARE(f1["winlog.logon_type"].toString(), QString("10"));
        QCOMPARE(f1["user.target"].toString(), QString("alice"));

        // 2. Windows 4624, 4688, Sysmon 1
        Event e4624;
        e4624.message = "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4624</EventID><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>bob</Data><Data Name='LogonType'>2</Data><Data Name='IpAddress'>192.168.1.50</Data></EventData></Event>";
        normalize(e4624);
        QCOMPARE(e4624.fields["event.outcome"].toString(), QString("success"));
        QCOMPARE(e4624.fields["user.name"].toString(), QString("bob"));

        Event e4688;
        e4688.message = "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID><Channel>Security</Channel></System><EventData><Data Name='SubjectUserName'>bob</Data><Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data><Data Name='CommandLine'>cmd.exe /c whoami</Data><Data Name='ParentProcessName'>C:\\Windows\\explorer.exe</Data></EventData></Event>";
        normalize(e4688);
        QCOMPARE(e4688.fields["event.code"].toString(), QString("4688"));
        QCOMPARE(e4688.fields["process.name"].toString(), QString("cmd.exe"));
        QCOMPARE(e4688.fields["process.command_line"].toString(), QString("cmd.exe /c whoami"));
        QCOMPARE(e4688.fields["process.parent_executable"].toString(), QString("C:\\Windows\\explorer.exe"));

        Event eSys1;
        eSys1.message = "<Event><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name='User'>CORP\\carol</Data><Data Name='Image'>C:\\Tools\\tool.exe</Data><Data Name='CommandLine'>tool.exe -x</Data><Data Name='Hashes'>MD5=0000,SHA256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</Data></EventData></Event>";
        normalize(eSys1);
        QCOMPARE(eSys1.fields["user.name"].toString(), QString("carol"));
        QCOMPARE(eSys1.fields["user.domain"].toString(), QString("CORP"));
        QCOMPARE(eSys1.fields["file.hash.sha256"].toString(), QString(64, 'a'));

        // 3. RFC3164 + sshd + sudo + batch
        auto s3164 = Collector::parse("<34>Dec  3 12:34:56 fw-01 sshd[4242]: Failed password for invalid user admin from 203.0.113.5 port 55111 ssh2");
        QCOMPARE(s3164.host, QString("fw-01"));
        QCOMPARE(s3164.fields["event.provider"].toString(), QString("sshd"));
        QVERIFY(s3164.time.isValid());
        normalize(s3164);
        QCOMPARE(s3164.fields["event.outcome"].toString(), QString("failure"));
        QCOMPARE(s3164.fields["user.name"].toString(), QString("admin"));
        QCOMPARE(s3164.fields["source.ip"].toString(), QString("203.0.113.5"));

        Event eSudo;
        eSudo.message = "ilya : TTY=pts/0 ; PWD=/home/ilya ; USER=root ; COMMAND=/usr/bin/id";
        normalize(eSudo);
        QCOMPARE(eSudo.fields["event.provider"].toString(), QString("sudo"));
        QCOMPARE(eSudo.fields["user.name"].toString(), QString("ilya"));
        QCOMPARE(eSudo.fields["user.target"].toString(), QString("root"));
        QCOMPARE(eSudo.fields["process.command_line"].toString(), QString("/usr/bin/id"));

        QList<QPair<Event, QString>> batch{{e4624, "b1"}, {e4688, "b2"}, {e4624, "b1"}};
        QCOMPARE(store.ingestBatch(batch), 2);
        QCOMPARE(store.ingestBatch({{e4624, "b1"}}), 0);
    }
    void detectionEngineAndModifiers() {
        QString err;
        auto invalid = DetectionRule::compile(QJsonObject{{"id", "bad"}, {"title", "Bad"}}, &err);
        QVERIFY(!err.isEmpty());
        QVERIFY(!invalid.conditionRoot);

        const auto ruleObj = QJsonObject{
            {"id", "custom-net-cmd"},
            {"title", "Custom rule"},
            {"level", "high"},
            {"tags", QJsonArray{"attack.t1059"}},
            {"detection", QJsonObject{
                {"sel_proc", QJsonObject{{"CommandLine|contains|all", QJsonArray{"powershell", "http"}},
                                         {"Image|endswith", "\\powershell.exe"}}},
                {"sel_net", QJsonObject{{"SourceIp|cidr", "10.0.0.0/8"}}},
                {"filter_ok", QJsonObject{{"user.name|startswith", "svc_"}}},
                {"condition", "(1 of sel_*) and not filter_ok"}
            }}
        };
        err.clear();
        const auto r = DetectionRule::compile(ruleObj, &err);
        QVERIFY2(err.isEmpty(), qPrintable(err));

        Event match1;
        match1.fields = QJsonObject{
            {"process.executable", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
            {"process.command_line", "powershell -c Invoke-WebRequest http://bad.example"},
            {"user.name", "alice"}
        };
        QVERIFY(r.matches(match1));

        Event filtered = match1;
        filtered.fields.insert("user.name", "svc_deploy");
        QVERIFY(!r.matches(filtered));

        Event matchCidr;
        matchCidr.fields = QJsonObject{{"source.ip", "10.20.30.40"}, {"user.name", "bob"}};
        QVERIFY(r.matches(matchCidr));
        Event noCidr;
        noCidr.fields = QJsonObject{{"source.ip", "192.168.1.1"}, {"user.name", "bob"}};
        QVERIFY(!r.matches(noCidr));

        // Threshold + incident deduplication
        QTemporaryDir dir;
        Store store(dir.filePath("det.db"));
        const QString customRuleJson = QString::fromUtf8(QJsonDocument(QJsonObject{
            {"id", "custom-thresh"},
            {"title", "Thresh Test"},
            {"level", "high"},
            {"tags", QJsonArray{"attack.t1110"}},
            {"detection", QJsonObject{{"selection", QJsonObject{{"message|contains", "bad-login"}}},
                                      {"condition", "selection"}}},
            {"threshold", QJsonObject{{"count", 3}, {"window_seconds", 300}, {"group_by", QJsonArray{"source.ip"}}}}
        }).toJson(QJsonDocument::Compact));
        store.exec("INSERT INTO detection_rules(id,title,level,enabled,builtin,body,updated) VALUES(?,?,?,1,0,?,?)",
                   {"custom-thresh", "Thresh Test", "high", customRuleJson, "2026-01-01T00:00:00Z"});
        store.invalidateRules();
        for (int i = 0; i < 2; ++i) {
            Event ev;
            ev.host = "srv-1";
            ev.ip = "198.51.100.7";
            ev.message = "bad-login attempt";
            store.ingest(ev);
        }
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='custom-thresh'").toInt(), 0);
        Event ev3;
        ev3.host = "srv-1";
        ev3.ip = "198.51.100.7";
        ev3.message = "bad-login attempt";
        store.ingest(ev3);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='custom-thresh'").toInt(), 1);
        store.ingest(ev3);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='custom-thresh'").toInt(), 1);
        QCOMPARE(store.scalar("SELECT hits FROM incidents WHERE detection_id='custom-thresh'").toInt(), 2);
    }
    void builtinRulesTable() {
        const auto arr = builtinDetectionRules();
        QCOMPARE(arr.size(), 25);
        QMap<QString, DetectionRule> compiled;
        for (const auto &v : arr) {
            QString err;
            auto r = DetectionRule::compile(v.toObject(), &err);
            QVERIFY2(err.isEmpty(), qPrintable(v.toObject()["id"].toString() + ": " + err));
            compiled.insert(r.id, r);
        }
        auto mkWin = [](const QString &code, const QJsonObject &extraFields = {}) {
            Event e;
            e.source = "Windows Event Log";
            e.host = "win-01";
            e.fields = extraFields;
            e.fields.insert("event.code", code);
            e.fields.insert("log.channel", "Security");
            return e;
        };
        struct Case {
            QString id;
            Event pos;
            Event neg;
        };
        Event offPos = mkWin("4624", {{"winlog.logon_type", "10"}, {"user.name", "Administrator"}});
        offPos.time = QDateTime(QDate(2026, 12, 3), QTime(23, 0, 0)).toUTC();
        Event offNeg = mkWin("4624", {{"winlog.logon_type", "10"}, {"user.name", "Administrator"}});
        offNeg.time = QDateTime(QDate(2026, 12, 3), QTime(12, 0, 0)).toUTC();

        Event sysmonPos;
        sysmonPos.source = "Windows Event Log";
        sysmonPos.fields = {{"event.provider", "Microsoft-Windows-Sysmon"},
                            {"log.channel", "Microsoft-Windows-Sysmon/Operational"},
                            {"event.code", "10"},
                            {"winlog.event_data", QJsonObject{{"TargetImage", "C:\\Windows\\system32\\lsass.exe"}}}};
        Event sysmonNeg = sysmonPos;
        sysmonNeg.fields.insert("winlog.event_data", QJsonObject{{"TargetImage", "C:\\Windows\\system32\\notepad.exe"}});

        Event psPos = mkWin("4104", {{"winlog.event_data", QJsonObject{{"ScriptBlockText", "Invoke-Mimikatz -DumpCreds"}}}});
        Event psNeg = mkWin("4104", {{"winlog.event_data", QJsonObject{{"ScriptBlockText", "Get-Date"}}}});

        Event radarPos;
        radarPos.source = "vpp-radar";
        radarPos.raw = {{"kind", "scan"}};
        Event radarNeg;
        radarNeg.source = "vpp-radar";
        radarNeg.raw = {{"kind", "volume"}};

        Event iocPos;
        iocPos.fields = {{"threat.indicator.matched", "198.51.100.99"}};
        Event iocNeg;

        Event offlPos;
        offlPos.category = "fleet.health";
        offlPos.fields = {{"event.action", "device.offline"}};
        Event offlNeg;
        offlNeg.category = "fleet.health";

        Event discPos;
        discPos.category = "fleet.discovery";
        discPos.fields = {{"event.action", "discovery.new_host"}};
        Event discNeg;
        discNeg.category = "fleet.discovery";

        Event sshPos;
        sshPos.source = "journald";
        sshPos.fields = {{"event.provider", "sshd"}, {"event.outcome", "failure"}};
        Event sshNeg = sshPos;
        sshNeg.fields.insert("event.outcome", "success");

        Event sudoPos;
        sudoPos.source = "journald";
        sudoPos.fields = {{"event.provider", "sudo"}, {"event.outcome", "failure"}};
        Event sudoNeg = sudoPos;
        sudoNeg.fields.insert("event.outcome", "success");

        Event malPos;
        malPos.category = "malware";
        Event malNeg;
        malNeg.category = "system";

        const QList<Case> cases{
            {"sentinel-win-brute-force", mkWin("4625"), mkWin("4624")},
            {"sentinel-ssh-brute-force", sshPos, sshNeg},
            {"sentinel-win-password-spray", mkWin("4625"), mkWin("4624")},
            {"sentinel-win-account-lockout", mkWin("4740"), mkWin("4624")},
            {"sentinel-account-created", mkWin("4720"), mkWin("4724")},
            {"sentinel-priv-group-add", mkWin("4732", {{"user.target", "Domain Admins"}}),
             mkWin("4732", {{"user.target", "Users"}})},
            {"sentinel-log-cleared", mkWin("1102"), mkWin("4624")},
            {"sentinel-win-service-install", mkWin("7045"), mkWin("4624")},
            {"sentinel-win-scheduled-task", mkWin("4698"), mkWin("4624")},
            {"sentinel-encoded-powershell",
             mkWin("4688", {{"process.command_line", "powershell.exe -EncodedCommand SQBFAFgA"}}),
             mkWin("4688", {{"process.command_line", "powershell.exe -File test.ps1"}})},
            {"sentinel-powershell-suspicious", psPos, psNeg},
            {"sentinel-sysmon-lsass-access", sysmonPos, sysmonNeg},
            {"sentinel-mimikatz-cmdline",
             mkWin("4688", {{"process.command_line", "mimikatz.exe sekurlsa::logonpasswords"}}),
             mkWin("4688", {{"process.command_line", "whoami.exe"}})},
            {"sentinel-win-firewall-change", mkWin("4946"), mkWin("4624")},
            {"sentinel-linux-sudo-fail", sudoPos, sudoNeg},
            {"sentinel-win-offhours-admin-logon", offPos, offNeg},
            {"sentinel-malware-detected", malPos, malNeg},
            {"sentinel-port-scan", radarPos, radarNeg},
            {"sentinel-ioc-match", iocPos, iocNeg},
            {"sentinel-agent-offline", offlPos, offlNeg},
            {"sentinel-discovery-new-host", discPos, discNeg},
        };
        QCOMPARE(cases.size(), 21);
        for (const auto &c : cases) {
            QVERIFY(compiled.contains(c.id));
            QString reason;
            QVERIFY2(compiled[c.id].matches(c.pos, &reason),
                     qPrintable(c.id + " positive failed: " + reason));
            QVERIFY2(!compiled[c.id].matches(c.neg, &reason),
                     qPrintable(c.id + " negative unexpectedly matched"));
        }
    }
    void iocMatchingAndExpiry() {
        QTemporaryDir dir;
        Store store(dir.filePath("ioc.db"));
        const QString nowStr = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        store.exec("INSERT INTO ioc(type,value,source,expires,added) VALUES(?,?,?,?,?)",
                   {"ip", "198.51.100.77", "feodo", "", nowStr});
        store.exec("INSERT INTO ioc(type,value,source,expires,added) VALUES(?,?,?,?,?)",
                   {"cidr", "203.0.113.0/24", "tor-exit", "", nowStr});
        store.exec("INSERT INTO ioc(type,value,source,expires,added) VALUES(?,?,?,?,?)",
                   {"domain", "evil.example", "urlhaus", "", nowStr});
        store.exec("INSERT INTO ioc(type,value,source,expires,added) VALUES(?,?,?,?,?)",
                   {"url", "http://bad.test/payload.exe", "urlhaus", "", nowStr});
        const QString badHash(64, 'f');
        store.exec("INSERT INTO ioc(type,value,source,expires,added) VALUES(?,?,?,?,?)",
                   {"sha256", badHash, "malwarebazaar", "", nowStr});
        store.exec("INSERT INTO ioc(type,value,source,expires,added) VALUES(?,?,?,?,?)",
                   {"ip", "192.0.2.99", "expired-feed", "2000-01-01T00:00:00.000Z", nowStr});
        store.invalidateIoc();

        Event eIp;
        eIp.ip = "198.51.100.77";
        eIp.host = "h1";
        eIp.message = "outbound tcp";
        const qint64 idIp = store.ingest(eIp);
        QVERIFY(store.scalar("SELECT fields FROM events WHERE id=?", {idIp}).toString().contains("198.51.100.77"));

        Event eCidr;
        eCidr.fields = {{"destination.ip", "203.0.113.42"}};
        eCidr.host = "h2";
        eCidr.message = "conn";
        const qint64 idCidr = store.ingest(eCidr);
        QVERIFY(store.scalar("SELECT fields FROM events WHERE id=?", {idCidr}).toString().contains("203.0.113.0/24"));

        Event eDom;
        eDom.fields = {{"dns.question.name", "Sub.C2.Evil.Example."}};
        eDom.host = "h3";
        eDom.message = "dns";
        const qint64 idDom = store.ingest(eDom);
        QVERIFY(store.scalar("SELECT fields FROM events WHERE id=?", {idDom}).toString().contains("evil.example"));

        Event eUrl;
        eUrl.fields = {{"url.full", "http://bad.test/payload.exe"}};
        eUrl.host = "h4";
        eUrl.message = "http";
        const qint64 idUrl = store.ingest(eUrl);
        QVERIFY(store.scalar("SELECT fields FROM events WHERE id=?", {idUrl}).toString().contains("bad.test/payload.exe"));

        Event eHash;
        eHash.raw = {{"sha256", badHash}};
        eHash.host = "h5";
        eHash.message = "scan";
        const qint64 idHash = store.ingest(eHash);
        QVERIFY(store.scalar("SELECT fields FROM events WHERE id=?", {idHash}).toString().contains(badHash));

        Event eExp;
        eExp.ip = "192.0.2.99";
        eExp.host = "h6";
        eExp.message = "expired check";
        const qint64 idExp = store.ingest(eExp);
        QVERIFY(!store.scalar("SELECT fields FROM events WHERE id=?", {idExp}).toString().contains("threat.indicator.matched"));

        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='sentinel-ioc-match'").toInt(), 5);
        store.retainEvents(90);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM ioc WHERE value='192.0.2.99'").toInt(), 0);
    }
    void enterpriseEnrichmentParsersAndSequences() {
        QCOMPARE(classifyIpGeo("10.1.2.3"), QString("LAN"));
        QCOMPARE(classifyIpGeo("127.0.0.1"), QString("Loopback"));
        QCOMPARE(classifyIpGeo("100.64.1.5"), QString("CGNAT"));
        QCOMPARE(classifyIpGeo("8.8.8.8"), QString("Public-DNS"));
        QCOMPARE(classifyIpGeo("151.101.1.1"), QString("External"));

        // Windows AD Kerberos 4769 RC4 (Kerberoast) & 4662 DCSync
        Event kerb;
        kerb.source = "Windows Event Log";
        kerb.host = "dc-01";
        kerb.message =
            "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4769</EventID>"
            "<Channel>Security</Channel></System><EventData>"
            "<Data Name='TargetUserName'>svc_sql</Data><Data Name='ServiceName'>MSSQLSvc/db01</Data>"
            "<Data Name='TicketEncryptionType'>0x17</Data><Data Name='IpAddress'>10.20.0.15</Data>"
            "</EventData></Event>";
        normalize(kerb);
        QCOMPARE(kerb.fields.value("event.code").toString(), QString("4769"));
        QCOMPARE(kerb.fields.value("threat.hint").toString(), QString("kerberoast_rc4"));

        Event dcsync;
        dcsync.source = "Windows Event Log";
        dcsync.host = "dc-01";
        dcsync.message =
            "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4662</EventID>"
            "<Channel>Security</Channel></System><EventData>"
            "<Data Name='SubjectUserName'>attacker$</Data>"
            "<Data Name='Properties'>1131f6aa-9c07-11d1-f79f-00c04fc2dcd2</Data>"
            "</EventData></Event>";
        normalize(dcsync);
        QCOMPARE(dcsync.fields.value("threat.hint").toString(), QString("dcsync"));

        // Nginx SQLi + PostgreSQL auth failure
        Event web;
        web.source = "Nginx";
        web.host = "web-01";
        web.message = R"(203.0.113.55 - - [04/Dec/2026:12:00:00 +0000] "GET /login?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 512 "-" "curl/8.5")";
        normalize(web);
        QCOMPARE(web.fields.value("event.action").toString(), QString("http.access"));
        QCOMPARE(web.fields.value("http.status_code").toInt(), 200);
        QCOMPARE(web.fields.value("threat.hint").toString(), QString("web_attack"));

        Event pg;
        pg.source = "PostgreSQL";
        pg.host = "db-01";
        pg.message = R"(2026-12-04 12:00:01 UTC [42] FATAL:  password authentication failed for user "postgres" from 198.51.100.88)";
        normalize(pg);
        QCOMPARE(pg.fields.value("event.code").toString(), QString("postgres.auth_failed"));
        QCOMPARE(pg.fields.value("user.name").toString(), QString("postgres"));

        // Asset criticality escalation + SLA + geo enrichment + SequenceRule (4625 -> 4624)
        QTemporaryDir dir;
        Store store(dir.filePath("enterprise.sqlite"));
        const qint64 kerbId = store.ingest(kerb);
        QVERIFY(store.scalar("SELECT fields FROM events WHERE id=?", {kerbId}).toString().contains("\"source.geo\":\"LAN\""));
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='sentinel-ad-kerberoasting-rc4'").toInt(), 1);
        store.exec("UPDATE assets SET criticality='critical' WHERE host='dc-01'");
        store.ingest(dcsync);
        QCOMPARE(store.scalar("SELECT severity FROM incidents WHERE detection_id='sentinel-ad-dcsync'").toString(), QString("critical"));
        QVERIFY(!store.scalar("SELECT sla_due FROM incidents WHERE detection_id='sentinel-ad-dcsync'").toString().isEmpty());

        const qint64 webId = store.ingest(web);
        QVERIFY(store.scalar("SELECT fields FROM events WHERE id=?", {webId}).toString().contains("\"source.geo\":\"Test-Net\""));
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='sentinel-web-sqli-or-traversal'").toInt(), 1);
        for (int i = 0; i < 5; ++i)
            store.ingest(pg);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='sentinel-postgres-bruteforce'").toInt(), 1);

        Event failWin;
        failWin.source = "Windows Event Log";
        failWin.host = "ws-42";
        failWin.ip = "198.51.100.200";
        failWin.message = "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><Channel>Security</Channel></System><EventData><Data Name='IpAddress'>198.51.100.200</Data></EventData></Event>";
        Event okWin = failWin;
        okWin.message = "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4624</EventID><Channel>Security</Channel></System><EventData><Data Name='IpAddress'>198.51.100.200</Data></EventData></Event>";
        store.ingest(failWin);
        store.ingest(okWin);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='sentinel-seq-bruteforce-then-success'").toInt(), 1);
    }
};
QTEST_GUILESS_MAIN(CoreTests)
#include "core_tests.moc"
