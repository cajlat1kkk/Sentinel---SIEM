#include "core/scanner.h"
#include "fleet/agent.h"
#include "fleet/issuer.h"
#include "fleet/metrics.h"
#include "fleet/notifier.h"
#include "fleet/policy.h"
#include "fleet/queue.h"
#include "fleet/repository.h"
#include "fleet/syslog_server.h"
#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QtTest>
using namespace siem;
using namespace siem::fleet;
class FleetTests final : public QObject {
    Q_OBJECT
  private slots:
    void queueSurvivesRestartAndBackpressure() {
        QTemporaryDir dir;
        QString id;
        {
            Queue queue(dir.filePath("queue.sqlite"), 2, 1024 * 1024);
            Event e;
            e.message = "queued offline";
            id = queue.enqueue(e);
            queue.enqueue(e);
            QCOMPARE(queue.count(), 2);
            QVERIFY_EXCEPTION_THROWN(queue.enqueue(e), std::runtime_error);
        }
        {
            Queue queue(dir.filePath("queue.sqlite"), 2);
            QCOMPARE(queue.count(), 2);
            QCOMPARE(queue.batch()[0].toObject()["id"].toString(), id);
            queue.acknowledge({id});
            QCOMPARE(queue.count(), 1);
            queue.acknowledge({id});
            QCOMPARE(queue.count(), 1);
        }
    }
    void enrollmentAuthorizationReplayAndRevocation() {
        QTemporaryDir dir;
        Store store(dir.filePath("server.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), analyst(64, 'b'), device(64, 'c'), other(64, 'd');
        repo.addOperator(admin, "Administrator", "admin");
        repo.addOperator(analyst, "Analyst", "analyst");
        auto operatorTicket = repo.dispatch(admin, "enrollment.create", {{"identity", analyst}});
        auto operatorParams = QJsonObject{
            {"token", operatorTicket["token"]}, {"hostname", "operator-pc"}, {"platform", "linux"}};
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "agent.enroll", operatorParams), std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "enrollment.create", {{"identity", device}}),
                                 std::runtime_error);
        auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", device}});
        auto params = QJsonObject{{"token", ticket["token"]}, {"hostname", "test-pc"}, {"platform", "linux"}};
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(other, "agent.enroll", params), std::runtime_error);
        QVERIFY(repo.dispatch(device, "agent.enroll", params)["enrolled"].toBool());
        QVERIFY(repo.dispatch(device, "agent.enroll", params)["enrolled"].toBool());
        QVERIFY_EXCEPTION_THROWN(repo.addOperator(device, "Device as operator", "analyst"),
                                 std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(device, "events.list", {}), std::runtime_error);
        const auto eventId = uuid();
        Event event;
        event.message = "malware detected in test";
        event.severity = "high";
        event.host = "spoofed-host";
        auto batch = QJsonArray{QJsonObject{{"id", eventId}, {"event", eventJson(event)}}};
        auto response = repo.dispatch(device, "agent.poll", {{"events", batch}});
        QCOMPARE(response["ack"].toArray().size(), 1);
        repo.dispatch(device, "agent.poll", {{"events", batch}});
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events").toInt(), 1);
        QCOMPARE(store.scalar("SELECT host FROM events").toString(), QString("test-pc"));
        QVERIFY(repo.dispatch(analyst, "events.list", {})["rows"].toArray().size() == 1);
        repo.dispatch(admin, "devices.revoke", {{"identity", device}});
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(device, "agent.poll", {}), std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(device, "agent.enroll", params), std::runtime_error);
    }
    void policyRevisionAndAuditAreAtomic() {
        QTemporaryDir dir;
        Store store(dir.filePath("server.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a');
        repo.addOperator(admin, "Admin", "admin");
        auto request =
            QJsonObject{{"group", "default"}, {"expected_revision", 0}, {"policy", defaultEndpointPolicy()}};
        QCOMPARE(repo.dispatch(admin, "policies.set", request)["revision"].toInt(), 1);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(admin, "policies.set", request), std::runtime_error);
        store.exec("CREATE TRIGGER reject_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test audit "
                   "failure'); END");
        request["expected_revision"] = 1;
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(admin, "policies.set", request), std::runtime_error);
        QCOMPARE(repo.dispatch(admin, "policies.get", {{"group", "default"}})["revision"].toInt(), 1);
    }
    void deliveryReceiptRollsBackWithEvent() {
        QTemporaryDir dir;
        Store store(dir.filePath("server.sqlite"));
        store.exec("CREATE TRIGGER reject_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'test event "
                   "failure'); END");
        Event e;
        e.message = "retry me";
        QVERIFY_EXCEPTION_THROWN(store.ingest(e, "delivery-1"), std::runtime_error);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM deliveries").toInt(), 0);
        store.exec("DROP TRIGGER reject_event");
        QVERIFY(store.ingest(e, "delivery-1") > 0);
        QCOMPARE(store.ingest(e, "delivery-1"), qint64(0));
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events").toInt(), 1);
    }
    void prometheusMetricsAreBoundedAndContainNoFleetIdentity() {
        QTemporaryDir dir;
        Store store(dir.filePath("metrics.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), device(64, 'c');
        repo.addOperator(admin, "Administrator", "admin");
        const auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", device}});
        repo.dispatch(device, "agent.enroll",
                      {{"token", ticket["token"]}, {"hostname", "secret-hostname"}, {"platform", "linux"}});
        Event event;
        event.host = "must-not-leak";
        event.message = "private event contents";
        repo.dispatch(device, "agent.poll",
                      {{"events", QJsonArray{QJsonObject{{"id", uuid()}, {"event", eventJson(event)}}}}});

        MetricsRegistry metrics;
        metrics.recordRpcRequest();
        metrics.recordRpcResult(false);
        metrics.setDatabaseSnapshot(repo.monitoringSnapshot());
        const auto rendered = metrics.render();
        QVERIFY(rendered.contains("sentinel_database_up 1\n"));
        QVERIFY(rendered.contains("sentinel_rpc_requests_total 1\n"));
        QVERIFY(rendered.contains("sentinel_fleet_devices{state=\"active\"} 1\n"));
        QVERIFY(rendered.contains("sentinel_fleet_events 1\n"));
        QVERIFY(!rendered.contains(device.toUtf8()));
        QVERIFY(!rendered.contains("secret-hostname"));
        QVERIFY(!rendered.contains("private event contents"));
        metrics.setDatabaseDown();
        QVERIFY(metrics.render().contains("sentinel_database_up 0\n"));

        MetricsRegistry remoteRegistry;
        PrometheusServer remote(remoteRegistry);
        QString error;
        QVERIFY(!remote.listenConfigured(
            QJsonObject{{"enabled", true}, {"listen", "0.0.0.0"}, {"port", 9108}, {"allow_remote", false}},
            &error));
        QVERIFY(error.contains("allow_remote"));
    }
    void retentionPreservesIncidentEvidence() {
        QTemporaryDir dir;
        Store store(dir.filePath("server.sqlite"));
        Event normal;
        normal.message = "normal";
        store.ingest(normal);
        Event finding;
        finding.message = "malware";
        finding.severity = "critical";
        finding.host = "host";
        store.ingest(finding);
        store.exec("UPDATE events SET received='2000-01-01T00:00:00.000Z'");
        QCOMPARE(store.retainEvents(90), 1);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events").toInt(), 1);
        QCOMPARE(store.scalar("SELECT message FROM events").toString(), QString("malware"));
    }
    void scheduledScanExclusions() {
        QTemporaryDir dir;
        QFile f(dir.filePath("sample.txt"));
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("sample");
        f.close();
        std::atomic_bool cancel{false};
        QMap<QString, QString> hashes{{Scanner::hashFile(f.fileName()), "test signature"}};
        QCOMPARE(Scanner::scan(dir.path(), hashes, cancel, false).findings.size(), 1);
        QCOMPARE(Scanner::scan(dir.path(), hashes, cancel, false, {f.fileName()}).findings.size(), 0);
    }
    void firewallWatchdog() {
        if (!qEnvironmentVariableIsSet("SIEM_TEST_NFT"))
            QSKIP("Requires isolated network namespace; run test-firewall-container.sh");
#ifndef Q_OS_LINUX
        QSKIP("Linux nftables integration");
#else
        QTemporaryDir dir;
        const auto helper = QCoreApplication::applicationDirPath() + "/siem-firewall-helper";
        QJsonObject blocking{{"version", 2},
                             {"rules", QJsonArray{QJsonObject{{"name", "watchdog-test"},
                                                              {"direction", "output"},
                                                              {"source", "any"},
                                                              {"destination", "any"},
                                                              {"protocol", "tcp"},
                                                              {"port", 49999},
                                                              {"action", "drop"}}}}};
        auto candidate = dir.filePath("candidate.json");
        writePrivate(candidate, QJsonDocument(blocking).toJson());
        QCOMPARE(QProcess::execute(helper, {"--apply", candidate}), 0);
        QJsonObject state{
            {"active", QJsonObject{{"token", "default:0"}, {"policy", defaultEndpointPolicy()}}},
            {"pending", QJsonObject{{"token", "default:1"},
                                    {"applied", true},
                                    {"deadline", "2000-01-01T00:00:00.000Z"}}}};
        writePrivate(dir.filePath("policy-state.json"), QJsonDocument(state).toJson());
        QJsonObject config{{"state_dir", dir.path()}, {"manage_firewall", true}};
        QCOMPARE(PolicyController::watchdog(config, "default:1"), 0);
        auto restored = readObject(dir.filePath("policy-state.json"));
        QVERIFY(restored["pending"].toObject().isEmpty());
        QCOMPARE(restored["failed_token"].toString(), QString("default:1"));
        QProcess nft;
        nft.start("nft", {"list", "table", "inet", "sentinel_siem"});
        QVERIFY(nft.waitForFinished(5000));
        QVERIFY(!nft.readAllStandardOutput().contains("49999"));
#endif
    }
    void detectionRpcsAndPermissions() {
        QTemporaryDir dir;
        Store store(dir.filePath("det.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), analyst(64, 'b');
        repo.addOperator(admin, "Admin", "admin");
        repo.addOperator(analyst, "Analyst", "analyst");

        const auto listRes = repo.dispatch(analyst, "detections.list", {{"limit", 50}});
        QVERIFY(listRes["rows"].toArray().size() == 25);

        const QJsonObject custom{
            {"id", "custom-test-rule"},
            {"title", "Custom test rule"},
            {"level", "high"},
            {"tags", QJsonArray{"attack.t1059"}},
            {"detection", QJsonObject{{"selection", QJsonObject{{"message|contains", "evil-marker"}}},
                                      {"condition", "selection"}}}
        };
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "detections.save", custom), std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "detections.toggle", {{"id", "sentinel-log-cleared"}, {"enabled", false}}),
                                 std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "detections.import", {{"rules", QJsonArray{custom}}}),
                                 std::runtime_error);

        // Builtin cannot be modified or deleted, only toggled
        QVERIFY_EXCEPTION_THROWN(
            repo.dispatch(admin, "detections.save",
                          QJsonObject{{"id", "sentinel-log-cleared"},
                                      {"title", "Hacked"},
                                      {"level", "low"},
                                      {"detection", QJsonObject{{"selection", QJsonObject{{"message", "x"}}},
                                                                {"condition", "selection"}}}}),
            std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(admin, "detections.delete", {{"id", "sentinel-log-cleared"}}),
                                 std::runtime_error);
        QCOMPARE(repo.dispatch(admin, "detections.toggle", {{"id", "sentinel-log-cleared"}, {"enabled", false}})["enabled"].toBool(),
                 false);
        QCOMPARE(repo.dispatch(admin, "detections.toggle", {{"id", "sentinel-log-cleared"}, {"enabled", true}})["enabled"].toBool(),
                 true);

        // Save, test, import, delete custom
        QVERIFY(repo.dispatch(admin, "detections.save", custom)["saved"].toBool());
        const auto testMatch = repo.dispatch(analyst, "detections.test",
                                             {{"rule", custom},
                                              {"event", QJsonObject{{"message", "saw evil-marker here"}, {"host", "h1"}}}});
        QVERIFY(testMatch["compiled"].toBool());
        QVERIFY(testMatch["matched"].toBool());
        const auto imp = repo.dispatch(admin, "detections.import",
                                       {{"rules", QJsonArray{
                                            QJsonObject{{"id", "imp-1"}, {"title", "Imp 1"}, {"level", "low"},
                                                        {"detection", QJsonObject{{"s", QJsonObject{{"message", "a"}}}, {"condition", "s"}}}},
                                            QJsonObject{{"id", "bad-imp"}, {"title", "Bad"}}
                                        }}});
        QCOMPARE(imp["imported"].toInt(), 1);
        QCOMPARE(imp["errors"].toArray().size(), 1);
        QVERIFY(repo.dispatch(admin, "detections.delete", {{"id", "custom-test-rule"}})["deleted"].toBool());
    }
    void notificationsWebhookSmtpBackoffAndHealth() {
        QVERIFY(!notificationsConfigurationError(
                     QJsonObject{{"channels", QJsonArray{QJsonObject{{"type", "webhook"},
                                                                     {"url", "http://example.com/hook"}}}}})
                     .isEmpty());

        // Fake HTTP webhook receiver
        QTcpServer httpServer;
        QVERIFY(httpServer.listen(QHostAddress::LocalHost, 0));
        QByteArray httpBody;
        QObject::connect(&httpServer, &QTcpServer::newConnection, &httpServer, [&] {
            while (auto *s = httpServer.nextPendingConnection()) {
                auto buf = std::make_shared<QByteArray>();
                QObject::connect(s, &QTcpSocket::readyRead, s, [s, buf, &httpBody] {
                    buf->append(s->readAll());
                    if (buf->contains("\r\n\r\n")) {
                        const int idx = buf->indexOf("\r\n\r\n");
                        httpBody = buf->mid(idx + 4);
                        s->write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                        s->disconnectFromHost();
                    }
                });
                QObject::connect(s, &QTcpSocket::disconnected, s, &QObject::deleteLater);
            }
        });

        // Fake SMTP server
        QTcpServer smtpServer;
        QVERIFY(smtpServer.listen(QHostAddress::LocalHost, 0));
        QByteArray smtpTranscript;
        QObject::connect(&smtpServer, &QTcpServer::newConnection, &smtpServer, [&] {
            while (auto *s = smtpServer.nextPendingConnection()) {
                s->write("220 mock.smtp Ready\r\n");
                auto inData = std::make_shared<bool>(false);
                auto buf = std::make_shared<QByteArray>();
                QObject::connect(s, &QTcpSocket::readyRead, s, [s, inData, buf, &smtpTranscript] {
                    buf->append(s->readAll());
                    smtpTranscript.append(buf->constData(), buf->size());
                    if (*inData) {
                        if (buf->contains("\r\n.\r\n")) {
                            *inData = false;
                            buf->clear();
                            s->write("250 OK queued\r\n");
                        }
                        return;
                    }
                    while (buf->contains("\r\n")) {
                        const int nl = buf->indexOf("\r\n");
                        const QByteArray line = buf->left(nl);
                        buf->remove(0, nl + 2);
                        if (line.startsWith("DATA")) {
                            *inData = true;
                            s->write("354 End data with <CR><LF>.<CR><LF>\r\n");
                            break;
                        } else if (line.startsWith("QUIT")) {
                            s->write("221 Bye\r\n");
                            s->disconnectFromHost();
                            break;
                        } else {
                            s->write("250 OK\r\n");
                        }
                    }
                });
                QObject::connect(s, &QTcpSocket::disconnected, s, &QObject::deleteLater);
            }
        });

        const QJsonObject cfg{
            {"min_severity", "high"},
            {"rate_per_minute", 2},
            {"channels",
             QJsonArray{
                 QJsonObject{{"type", "webhook"},
                             {"url", QString("http://127.0.0.1:%1/hook").arg(httpServer.serverPort())}},
                 QJsonObject{{"type", "smtp"},
                             {"host", "127.0.0.1"},
                             {"port", int(smtpServer.serverPort())},
                             {"security", "none"},
                             {"from", "siem@sentinel.local"},
                             {"to", QJsonArray{"soc@sentinel.local"}}},
             }}};
        Notifier notifier(cfg);
        QCOMPARE(notifier.channelCount(), 2);

        bool hookOk = false, hookDone = false;
        notifier.send(0, QJsonObject{{"title", "Hook test"}, {"severity", "high"}, {"host", "h1"}},
                      [&](bool ok, const QString &) {
                          hookOk = ok;
                          hookDone = true;
                      });
        QTRY_VERIFY_WITH_TIMEOUT(hookDone, 5000);
        QVERIFY(hookOk);
        QVERIFY(httpBody.contains("Hook test"));

        bool smtpOk = false, smtpDone = false;
        notifier.send(1, QJsonObject{{"title", "SMTP test"}, {"severity", "critical"}, {"host", "h2"}},
                      [&](bool ok, const QString &) {
                          smtpOk = ok;
                          smtpDone = true;
                      });
        QTRY_VERIFY_WITH_TIMEOUT(smtpDone, 5000);
        QVERIFY(smtpOk);
        QVERIFY(smtpTranscript.contains("MAIL FROM:<siem@sentinel.local>"));
        QVERIFY(smtpTranscript.contains("SMTP test"));

        // Digest & backoff & health check
        QTemporaryDir dir;
        Store store(dir.filePath("notify.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), device(64, 'c');
        repo.addOperator(admin, "Admin", "admin");
        for (int i = 0; i < 4; ++i) {
            Event e;
            e.host = QString("h-%1").arg(i);
            e.severity = "high";
            e.message = QString("critical event %1").arg(i);
            store.ingest(e);
        }
        const auto batch = repo.prepareNotifications("high", 1, 2);
        QCOMPARE(batch.size(), 2);
        const auto digestIds = batch[1].toObject()["ids"].toArray();
        QCOMPARE(digestIds.size(), 3);
        const qint64 firstId = batch[0].toObject()["ids"].toArray().first().toInteger();
        for (int attempt = 0; attempt < 8; ++attempt)
            repo.recordNotificationResult({firstId}, false, "down");
        QCOMPARE(store.scalar("SELECT state FROM notifications WHERE id=?", {firstId}).toString(),
                 QString("failed"));
        repo.recordNotificationResult(digestIds, true, {});
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM notifications WHERE state='sent'").toInt(), 3);

        const auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", device}});
        repo.dispatch(device, "agent.enroll",
                      {{"token", ticket["token"]}, {"hostname", "edge-01"}, {"platform", "linux"}});
        store.exec("UPDATE fleet_devices SET last_seen='2020-01-01T00:00:00.000Z' WHERE identity=?", {device});
        repo.checkDeviceHealth(15);
        QCOMPARE(store.scalar("SELECT offline_alerted FROM fleet_devices WHERE identity=?", {device}).toInt(), 1);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='sentinel-agent-offline'").toInt(), 1);

        // Poll resets offline_alerted and checks clock skew
        repo.dispatch(device, "agent.poll", {{"health", QJsonObject{{"time_offset_ms", 250000}}}});
        QCOMPARE(store.scalar("SELECT offline_alerted FROM fleet_devices WHERE identity=?", {device}).toInt(), 0);
        QVERIFY(store.scalar("SELECT COUNT(*) FROM events WHERE message LIKE '%Расхождение часов%'").toInt() >= 1);
    }
    void agentlessSyslogCidrFramingAndRateLimit() {
        QVERIFY(!syslogConfigurationError(QJsonObject{{"enabled", true}}).isEmpty());

        auto freePorts = []() -> QPair<quint16, quint16> {
            QUdpSocket u;
            u.bind(QHostAddress::LocalHost, 0);
            QTcpServer t;
            t.listen(QHostAddress::LocalHost, 0);
            return {u.localPort(), t.serverPort()};
        };
        const auto [uPort, tPort] = freePorts();
        SyslogServer srv(QJsonObject{{"enabled", true},
                                     {"listen", "127.0.0.1"},
                                     {"udp_port", int(uPort)},
                                     {"tcp_port", int(tPort)},
                                     {"tls_port", 0},
                                     {"allowed_sources", QJsonArray{"127.0.0.1/32"}},
                                     {"rate_limit_eps", 3}},
                         QSslConfiguration{});
        QString err;
        QVERIFY2(srv.start(&err), qPrintable(err));

        QUdpSocket udp;
        udp.writeDatagram("<34>Dec  3 12:00:00 rtr-1 tag[7]: udp-msg", QHostAddress::LocalHost, uPort);

        QTcpSocket tcp;
        tcp.connectToHost(QHostAddress::LocalHost, tPort);
        QVERIFY(tcp.waitForConnected(2000));
        const QByteArray body = "<14>tcp-octet-msg";
        const QByteArray framed = QByteArray::number(body.size()) + " " + body;
        tcp.write(framed.left(6));
        tcp.flush();
        QTest::qWait(50);
        tcp.write(framed.mid(6) + "<14>tcp-lf-msg\n");
        tcp.flush();

        QTRY_COMPARE_WITH_TIMEOUT(srv.stats()["received_udp"].toInt() + srv.stats()["received_tcp"].toInt(), 3, 2000);
        const auto evs = srv.takeEvents(10);
        QCOMPARE(evs.size(), 3);
        QCOMPARE(evs[0].host, QString("rtr-1"));

        // Rate limit check
        for (int i = 0; i < 10; ++i)
            udp.writeDatagram("<14>burst", QHostAddress::LocalHost, uPort);
        QTRY_VERIFY_WITH_TIMEOUT(srv.stats()["dropped_rate"].toInteger() >= 7, 2000);
        srv.stop();

        // Denied CIDR check
        const auto [uPort2, tPort2] = freePorts();
        SyslogServer deniedSrv(QJsonObject{{"enabled", true},
                                           {"listen", "127.0.0.1"},
                                           {"udp_port", int(uPort2)},
                                           {"tcp_port", 0},
                                           {"tls_port", 0},
                                           {"allowed_sources", QJsonArray{"10.99.0.0/16"}}},
                               QSslConfiguration{});
        QVERIFY(deniedSrv.start(&err));
        udp.writeDatagram("<14>blocked", QHostAddress::LocalHost, uPort2);
        QTRY_VERIFY_WITH_TIMEOUT(deniedSrv.stats()["dropped_denied"].toInteger() >= 1, 2000);
        QVERIFY(deniedSrv.takeEvents().isEmpty());
        deniedSrv.stop();
    }
    void eventFiltersAndRetentionCleanup() {
        QTemporaryDir dir;
        Store store(dir.filePath("scale.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a');
        repo.addOperator(admin, "Admin", "admin");

        Event e1;
        e1.source = "Windows Event Log";
        e1.host = "win-ws-1";
        e1.message = "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>alice</Data><Data Name='IpAddress'>10.0.0.8</Data></EventData></Event>";
        store.ingest(e1, "deliv-old");

        Event e2;
        e2.source = "Syslog";
        e2.host = "gw-1";
        e2.message = "normal traffic";
        store.ingest(e2, "deliv-old-2");

        QCOMPARE(repo.dispatch(admin, "events.list", {{"event_code", "4625"}, {"user", "alice"}})["rows"].toArray().size(), 1);
        QCOMPARE(repo.dispatch(admin, "events.list", {{"host", "gw-1"}})["rows"].toArray().size(), 1);
        QCOMPARE(repo.dispatch(admin, "events.list", {{"ip", "10.0.0.8"}})["rows"].toArray().size(), 1);

        store.exec("UPDATE events SET received='2000-01-01T00:00:00.000Z'");
        store.exec("UPDATE deliveries SET received='2000-01-01T00:00:00.000Z'");
        QCOMPARE(store.retainEvents(90), 2);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM deliveries").toInt(), 0);
    }
    void certificateRenewalAndCommandMigration() {
#ifndef SIEM_HAVE_OPENSSL
        QSKIP("Certificate renewal requires OpenSSL");
#else
        QTemporaryDir dir;
        QProcess openssl;
        openssl.start("openssl", {"req", "-x509", "-newkey", "rsa:2048", "-nodes",
                                  "-keyout", dir.filePath("ca.key"), "-out", dir.filePath("ca.crt"),
                                  "-subj", "/CN=Renewal Test CA", "-days", "10",
                                  "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                                  "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                                  "-addext", "subjectKeyIdentifier=hash",
                                  "-addext", "authorityKeyIdentifier=keyid:always"});
        QVERIFY(openssl.waitForFinished(15000) && openssl.exitCode() == 0);

        Store store(dir.filePath("renew.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), oldDev(64, 'e');
        repo.addOperator(admin, "Admin", "admin");
        const auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", oldDev}, {"ttl_hours", 24}});
        repo.dispatch(oldDev, "agent.enroll",
                      {{"token", ticket["token"]}, {"hostname", "renew-pc"}, {"platform", "linux"}});

        // Disabled by default -> agent.renew fails
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(oldDev, "agent.renew", {}), std::runtime_error);

        const QJsonObject renewalCfg{
            {"enabled", true},
            {"issuing_ca_cert", dir.filePath("ca.crt")},
            {"issuing_ca_key", dir.filePath("ca.key")},
            {"renew_before_days", 30},
            {"validity_days", 365},
        };
        QVERIFY(renewalConfigurationError(renewalCfg).isEmpty());
        repo.setRenewalConfig(renewalCfg);

        const QString cmdId = repo.dispatch(admin, "commands.scan", {{"identity", oldDev}})["id"].toString();
        const QString soon = QDateTime::currentDateTimeUtc().addDays(5).toString(Qt::ISODateWithMs);
        const auto pollResp = repo.dispatch(oldDev, "agent.poll", {{"health", QJsonObject{{"cert_not_after", soon}}}});
        QVERIFY(pollResp["renew"].toBool());

        const auto renewed = repo.dispatch(oldDev, "agent.renew", {});
        const QString newDev = renewed["fingerprint"].toString();
        QCOMPARE(newDev.size(), 64);
        QVERIFY(newDev != oldDev);
        QVERIFY(renewed["certificate"].toString().contains("BEGIN CERTIFICATE"));
        QVERIFY(renewed["private_key"].toString().contains("BEGIN PRIVATE KEY"));

        // First poll with new identity migrates device and queued commands
        const auto newPoll = repo.dispatch(newDev, "agent.poll", {{"health", QJsonObject{}}});
        QCOMPARE(newPoll["commands"].toArray().size(), 1);
        QCOMPARE(newPoll["commands"].toArray().first().toObject()["id"].toString(), cmdId);
        QCOMPARE(store.scalar("SELECT revoked FROM fleet_devices WHERE identity=?", {oldDev}).toInt(), 1);
        QCOMPARE(store.scalar("SELECT revoked FROM fleet_devices WHERE identity=?", {newDev}).toInt(), 0);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(oldDev, "agent.poll", {}), std::runtime_error);
#endif
    }
    void agentUpdatesAssignAndChunkDownload() {
        QTemporaryDir dir;
        const QString priv = dir.filePath("release.key");
        const QString pub = dir.filePath("release.pub");
        QCOMPARE(QProcess::execute("openssl", {"genpkey", "-algorithm", "RSA", "-pkeyopt",
                                               "rsa_keygen_bits:2048", "-out", priv}),
                 0);
        QCOMPARE(QProcess::execute("openssl", {"pkey", "-in", priv, "-pubout", "-out", pub}), 0);

        const QString updDir = dir.filePath("updates");
        QDir().mkpath(updDir);
        const QString pkgPath = updDir + "/sentinel-agent_0.4.0.deb";
        QFile pkg(pkgPath);
        QVERIFY(pkg.open(QIODevice::WriteOnly));
        const QByteArray payload(700000, 'U'); // > 512 KiB so multiple chunks are exercised
        pkg.write(payload);
        pkg.close();

        const QString signScript = QFINDTESTDATA("../scripts/sign-release.py");
        QVERIFY(!signScript.isEmpty());
        QCOMPARE(QProcess::execute("python3", {signScript, pkgPath, "--private-key", priv,
                                               "--version", "0.4.0", "--sequence", "5", "--platform", "linux-x64"}),
                 0);

        Store store(dir.filePath("upd.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), analyst(64, 'b'), device(64, 'c');
        repo.addOperator(admin, "Admin", "admin");
        repo.addOperator(analyst, "Analyst", "analyst");
        const auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", device}});
        repo.dispatch(device, "agent.enroll",
                      {{"token", ticket["token"]}, {"hostname", "upd-pc"}, {"platform", "linux"}});

        const QJsonObject updCfg{{"directory", updDir}, {"public_key", pub}};
        repo.setUpdatesConfig(updCfg);

        const auto listRes = repo.dispatch(analyst, "updates.list", {});
        QCOMPARE(listRes["rows"].toArray().size(), 1);
        QCOMPARE(listRes["rows"].toArray().first().toObject()["sequence"].toInteger(), qint64(5));

        QVERIFY_EXCEPTION_THROWN(
            repo.dispatch(analyst, "updates.assign",
                          {{"group", "default"}, {"platform", "linux"}, {"file", "sentinel-agent_0.4.0.deb"}}),
            std::runtime_error);
        QVERIFY(repo.dispatch(admin, "updates.assign",
                              {{"group", "default"}, {"platform", "linux"}, {"file", "sentinel-agent_0.4.0.deb"}})
                    ["assigned"]
                    .toBool());

        const auto poll = repo.dispatch(device, "agent.poll", {});
        QCOMPARE(poll["update"].toObject()["sequence"].toInteger(), qint64(5));

        QByteArray downloaded;
        qint64 offset = 0;
        while (true) {
            const auto ch = repo.dispatch(
                device, "agent.update_chunk", {{"file", "sentinel-agent_0.4.0.deb"}, {"offset", offset}});
            const auto chunk = QByteArray::fromBase64(ch["data_b64"].toString().toLatin1());
            downloaded.append(chunk);
            offset += chunk.size();
            if (ch["eof"].toBool())
                break;
        }
        QCOMPARE(downloaded, payload);

        QVERIFY_EXCEPTION_THROWN(
            repo.dispatch(device, "agent.update_chunk", {{"file", "../release.key"}, {"offset", 0}}),
            std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(
            repo.dispatch(device, "agent.update_chunk", {{"file", "other.deb"}, {"offset", 0}}),
            std::runtime_error);
    }
    void networkDiscoveryAndCoverage() {
        QTemporaryDir dir;
        Store store(dir.filePath("disc.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), analyst(64, 'b'), device(64, 'c');
        repo.addOperator(admin, "Admin", "admin");
        repo.addOperator(analyst, "Analyst", "analyst");
        const auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", device}});
        repo.dispatch(device, "agent.enroll",
                      {{"token", ticket["token"]}, {"hostname", "ws-disc"}, {"platform", "linux"}});

        // During learning period (default 24h) -> host recorded, no alert yet
        repo.dispatch(device, "agent.poll",
                      {{"health", QJsonObject{
                                      {"addresses", QJsonArray{"192.168.10.10"}},
                                      {"neighbors", QJsonArray{QJsonObject{{"ip", "192.168.10.55"}, {"mac", "aa:bb:cc:dd:ee:01"}}}},
                                  }}});
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='sentinel-discovery-new-host'").toInt(), 0);
        const auto ov1 = repo.dispatch(analyst, "overview", {});
        QCOMPARE(ov1["discovered"].toInt(), 2);
        QCOMPARE(ov1["unmanaged"].toInt(), 1);
        QCOMPARE(ov1["coverage_percent"].toInt(), 50);

        const auto unm = repo.dispatch(analyst, "discovery.list", {{"filter", "unmanaged"}})["rows"].toArray();
        QCOMPARE(unm.size(), 1);
        QCOMPARE(unm.first().toObject()["ip"].toString(), QString("192.168.10.55"));

        // With learning_hours=0 -> new unmanaged IP raises incident via sentinel-discovery-new-host
        repo.setDiscoveryConfig({{"alert_new_hosts", true}, {"learning_hours", 0}});
        repo.dispatch(device, "agent.poll",
                      {{"health", QJsonObject{
                                      {"neighbors", QJsonArray{QJsonObject{{"ip", "192.168.10.99"}, {"mac", "aa:bb:cc:dd:ee:02"}}}},
                                  }}});
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM incidents WHERE detection_id='sentinel-discovery-new-host'").toInt(), 1);
    }
    void auditHashChainAndAuditorRole() {
        QTemporaryDir dir;
        Store store(dir.filePath("server.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), auditor(64, 'e');
        repo.addOperator(admin, "Admin", "admin");
        repo.addOperator(auditor, "Auditor", "auditor");

        Event ev;
        ev.host = "pc-audit";
        ev.source = "linux:sshd";
        ev.severity = "high";
        ev.message = "Failed password for root from 10.0.0.9 port 22 ssh2";
        ev.fields = QJsonObject{{"event", QJsonObject{{"code", "sshd.failed"}}}};
        store.ingest(ev);

        repo.dispatch(admin, "groups.create", {{"group", "auditors"}});
        const qint64 incId = store.scalar("SELECT id FROM incidents LIMIT 1").toLongLong();
        QVERIFY_EXCEPTION_THROWN(
            repo.dispatch(auditor, "incidents.update", {{"id", incId}, {"status", "resolved"}}),
            std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(auditor, "groups.create", {{"group", "blocked"}}),
                                 std::runtime_error);

        QVERIFY(repo.dispatch(auditor, "audit.list", {})["rows"].toArray().size() > 0);
        const auto okVerify = repo.dispatch(auditor, "audit.verify", {});
        QVERIFY(okVerify["ok"].toBool());
        QVERIFY(okVerify["checked"].toInteger() >= 2);
        QCOMPARE(okVerify["first_broken_id"].toInteger(), 0);

        const qint64 targetId = store.scalar("SELECT id FROM audit WHERE hash != '' ORDER BY id ASC LIMIT 1").toLongLong();
        store.exec("UPDATE audit SET detail='tampered' WHERE id=?", {targetId});
        const auto badVerify = repo.dispatch(auditor, "audit.verify", {});
        QVERIFY(!badVerify["ok"].toBool());
        QCOMPARE(badVerify["first_broken_id"].toInteger(), targetId);
    }
    void jsonlFileTailingAndRotation() {
        QTemporaryDir dir;
        Queue queue(dir.filePath("spool.sqlite"), 10, 1024 * 1024);
        const QString jsonlPath = dir.filePath("sensor.jsonl");
        {
            QFile f(jsonlPath);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write("{\"message\":\"flow 1\",\"severity\":\"info\",\"fields\":{\"event\":{\"code\":\"flow.1\"}}}\n");
            f.write("{\"message\":\"flow 2\",\"severity\":\"high\",\"fields\":{\"event\":{\"code\":\"flow.2\"}}}\n");
        }
        const QJsonArray spec{QJsonObject{{"path", jsonlPath}, {"source", "dpdk-sensor"}}};
        QString err;
        QCOMPARE(Agent::pollJsonlFiles(queue, spec, "sensor-host", 10, &err), 2);
        QVERIFY(err.isEmpty());
        QCOMPARE(queue.count(), 2);
        // Second poll with no new data reads 0 lines
        QCOMPARE(Agent::pollJsonlFiles(queue, spec, "sensor-host", 10, &err), 0);
        // Append incomplete line -> must not ingest until newline arrives
        {
            QFile f(jsonlPath);
            QVERIFY(f.open(QIODevice::Append));
            f.write("{\"message\":\"partial\"");
        }
        QCOMPARE(Agent::pollJsonlFiles(queue, spec, "sensor-host", 10, &err), 0);
        {
            QFile f(jsonlPath);
            QVERIFY(f.open(QIODevice::Append));
            f.write(",\"severity\":\"medium\"}\n");
        }
        QCOMPARE(Agent::pollJsonlFiles(queue, spec, "sensor-host", 10, &err), 1);
        QCOMPARE(queue.count(), 3);
        // Truncate/rotate file -> resets offset and reads new lines
        {
            QFile f(jsonlPath);
            QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
            f.write("{\"message\":\"rotated\",\"severity\":\"info\"}\n");
        }
        QCOMPARE(Agent::pollJsonlFiles(queue, spec, "sensor-host", 10, &err), 1);
        QCOMPARE(queue.count(), 4);
    }
    void soarCaseManagementAndTimeline() {
        QTemporaryDir dir;
        Store store(dir.filePath("soar.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), analyst(64, 'b'), auditor(64, 'c'), dev(64, 'd');
        repo.addOperator(admin, "Admin", "admin");
        repo.addOperator(analyst, "Analyst", "analyst");
        repo.addOperator(auditor, "Auditor", "auditor");

        const auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", dev}});
        repo.dispatch(dev, "agent.enroll", {{"token", ticket["token"]}, {"hostname", "soar-pc"}, {"platform", "linux"}});

        // Seed event + incident and verify case management RPCs + ±15m timeline
        Event ev;
        ev.source = "Windows Event Log";
        ev.host = "soar-pc";
        ev.ip = "203.0.113.55";
        ev.severity = "high";
        ev.message = "attack beacon";
        store.ingest(ev);
        const qint64 incId = store.scalar("SELECT id FROM incidents LIMIT 1").toLongLong();
        QVERIFY(incId > 0);

        repo.dispatch(analyst, "incidents.assign", {{"id", incId}, {"assignee", "alice"}});
        repo.dispatch(analyst, "incidents.comment", {{"id", incId}, {"comment", "Investigating beacon"}});
        const auto comments = repo.dispatch(auditor, "incidents.comments", {{"id", incId}})["rows"].toArray();
        QCOMPARE(comments.size(), 1);
        QCOMPARE(comments[0].toObject()["comment"].toString(), QString("Investigating beacon"));
        const auto timeline = repo.dispatch(auditor, "incidents.timeline", {{"id", incId}, {"window_minutes", 15}})["rows"].toArray();
        QVERIFY(timeline.size() >= 1);

        // Asset criticality & owner update
        repo.dispatch(analyst, "assets.update", {{"host", "soar-pc"}, {"criticality", "critical"}, {"owner", "secops"}, {"tags", "tier0"}});
        const auto assets = repo.dispatch(auditor, "assets.list", {{"search", "soar-pc"}})["rows"].toArray();
        QCOMPARE(assets[0].toObject()["criticality"].toString(), QString("critical"));

        // SOAR IP block rejects loopback, injects external drop rule into policy & token, unblocks cleanly
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "commands.block_ip", {{"ip", "127.0.0.1"}}), std::runtime_error);
        const QString baseTok = repo.dispatch(dev, "agent.poll", {})["policy"].toObject()["token"].toString();
        repo.dispatch(analyst, "commands.block_ip", {{"ip", "203.0.113.55"}, {"reason", "C2"}, {"incident_id", incId}, {"hours", 4}});
        const auto polAfterBlock = repo.dispatch(dev, "agent.poll", {})["policy"].toObject();
        QVERIFY(polAfterBlock["token"].toString() != baseTok);
        const auto rules = polAfterBlock["policy"].toObject()["firewall"].toObject()["rules"].toArray();
        QCOMPARE(rules.size(), 2);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(auditor, "commands.unblock_ip", {{"ip", "203.0.113.55"}}), std::runtime_error);
        repo.dispatch(analyst, "commands.unblock_ip", {{"ip", "203.0.113.55"}});
        QCOMPARE(repo.dispatch(auditor, "blocks.list", {})["rows"].toArray().size(), 0);

        // SOAR isolation & triage queue + Auditor write block
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(auditor, "commands.isolate", {{"identity", dev}}), std::runtime_error);
        repo.dispatch(analyst, "commands.triage", {{"identity", dev}});
        repo.dispatch(analyst, "commands.isolate", {{"identity", dev}, {"reason", "Containment test"}});
        QCOMPARE(store.scalar("SELECT isolated FROM endpoint_isolation WHERE identity=?", {dev}).toInt(), 1);
        const auto cmds = repo.dispatch(dev, "agent.poll", {})["commands"].toArray();
        QCOMPARE(cmds.size(), 2);

        // Sequence rules RPC & RBAC
        const auto seqs = repo.dispatch(auditor, "sequences.list", {})["rows"].toArray();
        QCOMPARE(seqs.size(), 3);
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "sequences.toggle", {{"id", "sentinel-seq-bruteforce-then-success"}, {"enabled", false}}),
                                 std::runtime_error);
        repo.dispatch(admin, "sequences.toggle", {{"id", "sentinel-seq-bruteforce-then-success"}, {"enabled", false}});
        QCOMPARE(store.scalar("SELECT enabled FROM sequence_rules WHERE id='sentinel-seq-bruteforce-then-success'").toInt(), 0);
    }

    void agentCapabilitiesAndOptionalModules() {
        // Legacy manage_firewall / collect_system backward compatibility
        const auto legacy = parseAgentCapabilities({{"manage_firewall", true}, {"collect_system", false}});
        QVERIFY(!legacy.collector);
        QVERIFY(legacy.firewall);
        QVERIFY(legacy.antivirus);
        QCOMPARE(legacy.antivirusEngine, QString("auto"));
        QCOMPARE(legacy.activeModules(), (QJsonArray{"firewall", "antivirus"}));

        // Explicit capabilities block with ClamAV/AV disabled
        const auto minimal = parseAgentCapabilities(
            {{"capabilities", QJsonObject{{"collector", true},
                                          {"firewall", false},
                                          {"antivirus", QJsonObject{{"enabled", false}, {"engine", "off"}}}}}});
        QVERIFY(minimal.collector);
        QVERIFY(!minimal.firewall);
        QVERIFY(!minimal.antivirus);
        QCOMPARE(minimal.activeModules(), (QJsonArray{"collector"}));

        // Builtin AV mode works with zero external ClamAV dependency
        QTemporaryDir dir;
        QFile eicarFile(dir.filePath("eicar.txt"));
        QVERIFY(eicarFile.open(QIODevice::WriteOnly));
        eicarFile.write(QByteArray::fromBase64(
            "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="));
        eicarFile.close();
        std::atomic_bool cancel{false};
        const auto res = Scanner::scanWithEngine(eicarFile.fileName(), {}, cancel, AvEngine::Builtin);
        QCOMPARE(res.engineUsed, QString("builtin"));
        QVERIFY(!res.clamUsed);
        QVERIFY(res.errors.isEmpty());
        QCOMPARE(res.findings.size(), 1);

        const auto offRes = Scanner::scanWithEngine(eicarFile.fileName(), {}, cancel, AvEngine::Off);
        QCOMPARE(offRes.engineUsed, QString("off"));
        QVERIFY(!offRes.errors.isEmpty());

        // Enrollment persists reported agent capabilities on server
        Store store(dir.filePath("caps.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), dev(64, 'e');
        repo.addOperator(admin, "Admin", "admin");
        const auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", dev}});
        repo.dispatch(dev, "agent.enroll",
                      {{"token", ticket["token"]},
                       {"hostname", "light-endpoint"},
                       {"platform", "linux"},
                       {"capabilities", QJsonArray{"collector", "antivirus"}}});
        const auto devices = repo.dispatch(admin, "devices.list", {})["rows"].toArray();
        QCOMPARE(devices.size(), 1);
        QCOMPARE(devices[0].toObject()["capabilities"].toString(), QString("[\"collector\",\"antivirus\"]"));
    }

    void incidentWorkflowHistoryAndRulesReloadRpc() {
        QTemporaryDir dir;
        Store store(dir.filePath("wf_rpc.sqlite"));
        Repository repo(store);
        const QString admin(64, '1'), analyst(64, '2'), auditor(64, '3');
        repo.addOperator(admin, "AdminOp", "admin");
        repo.addOperator(analyst, "AnalystOp", "analyst");
        repo.addOperator(auditor, "AuditorOp", "auditor");

        // Pre-register asset role via upsert
        repo.dispatch(analyst, "assets.update",
                      {{"host", "db-prod-01"},
                       {"ip", "10.0.10.50"},
                       {"role", "database"},
                       {"criticality", "critical"},
                       {"owner", "dba-team"},
                       {"tags", "pci"},
                       {"upsert", true}});
        const auto assets = repo.dispatch(auditor, "assets.list", {{"search", "database"}})["rows"].toArray();
        QCOMPARE(assets.size(), 1);
        QCOMPARE(assets[0].toObject()["role"].toString(), QString("database"));

        // Trigger incident and exercise New -> In Progress -> Resolved via RPC
        Event ev;
        ev.host = "db-prod-01";
        ev.source = "PostgreSQL";
        ev.severity = "high";
        ev.message = "Unauthorized dump attempt";
        store.ingest(ev);

        const auto incs = repo.dispatch(auditor, "incidents.list", {})["rows"].toArray();
        QCOMPARE(incs.size(), 1);
        const qint64 incId = incs[0].toObject()["id"].toInteger();
        QCOMPARE(incs[0].toObject()["status"].toString(), QString("New"));
        QCOMPARE(repo.dispatch(auditor, "overview", {})["incidents"].toInt(), 1);

        repo.dispatch(analyst, "incidents.update",
                      {{"id", incId}, {"status", "In Progress"}, {"assignee", "AnalystOp"}, {"note", "Investigating DB logs"}});
        QCOMPARE(repo.dispatch(auditor, "overview", {})["incidents"].toInt(), 1);

        repo.dispatch(analyst, "incidents.update",
                      {{"id", incId}, {"status", "Resolved"}, {"assignee", "AnalystOp"}, {"note", "Session terminated"}});
        QCOMPARE(repo.dispatch(auditor, "overview", {})["incidents"].toInt(), 0);

        const auto updatedInc = repo.dispatch(auditor, "incidents.list", {})["rows"].toArray()[0].toObject();
        QCOMPARE(updatedInc["status"].toString(), QString("Resolved"));
        QVERIFY(!updatedInc["closed_at"].toString().isEmpty());

        const auto hist = repo.dispatch(auditor, "incidents.history", {{"id", incId}})["rows"].toArray();
        QCOMPARE(hist.size(), 3);
        QCOMPARE(hist[1].toObject()["new_status"].toString(), QString("In Progress"));
        QCOMPARE(hist[2].toObject()["new_status"].toString(), QString("Resolved"));

        // Hot-reload rules RPC (admin only)
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "detections.reload", {}), std::runtime_error);
        const auto reloadRes = repo.dispatch(admin, "detections.reload", {});
        QVERIFY(reloadRes["reloaded"].toBool());
        QCOMPARE(reloadRes["detections"].toInt(), 25);
        QCOMPARE(reloadRes["sequences"].toInt(), 3);
    }

    void activeResponsePipelineAuditEnforceAllowlistTtlAndScan() {
        QTemporaryDir dir;
        Store store(dir.filePath("active_resp.sqlite"));
        Repository repo(store);
        const QString admin(64, 'a'), analyst(64, 'b'), auditor(64, 'c'), dev(64, 'd');
        repo.addOperator(admin, "Admin", "admin");
        repo.addOperator(analyst, "Analyst", "analyst");
        repo.addOperator(auditor, "Auditor", "auditor");

        repo.protectServerAddress("10.10.0.5", "SIEM Server IP");
        repo.dispatch(admin, "response.allowlist.add", {{"entry", "10.255.0.0/24"}, {"label", "Management VLAN"}});
        // System-protected SIEM server IP cannot be deleted from allowlist
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(admin, "response.allowlist.remove", {{"entry", "10.10.0.5"}}),
                                 std::runtime_error);

        const auto ticket = repo.dispatch(admin, "enrollment.create", {{"identity", dev}});
        repo.dispatch(dev, "agent.enroll",
                      {{"token", ticket["token"]},
                       {"hostname", "srv-web-01"},
                       {"platform", "linux"},
                       {"capabilities", QJsonArray{"collector", "firewall", "antivirus"}}});

        // Save custom detection rule with block_ip Active Response + one with scan_path Active Response
        repo.dispatch(admin, "detections.save",
                      {{"rule", QJsonObject{{"id", "custom-ar-block"},
                                            {"title", "Exploit attempt with auto-ban"},
                                            {"level", "high"},
                                            {"detection", QJsonObject{{"selection", QJsonObject{{"message|contains", "rce_payload"}}},
                                                                      {"condition", "selection"}}},
                                            {"response", QJsonObject{{"action", "block_ip"},
                                                                     {"target_field", "source.ip"},
                                                                     {"ttl_minutes", 15}}}}}});
        repo.dispatch(admin, "detections.save",
                      {{"rule", QJsonObject{{"id", "custom-ar-scan"},
                                            {"title", "Suspicious dropper written"},
                                            {"level", "high"},
                                            {"detection", QJsonObject{{"selection", QJsonObject{{"message|contains", "dropper_written"}}},
                                                                      {"condition", "selection"}}},
                                            {"response", QJsonObject{{"action", "scan_path"},
                                                                     {"target_field", "file.path"}}}}}});

        // 1. Default mode is Audit-only (Dry-run): logs intention, does NOT inject drop rules into policy
        QCOMPARE(repo.dispatch(auditor, "response.config", {})["mode"].toString(), QString("audit"));
        Event eAudit;
        eAudit.host = "srv-web-01";
        eAudit.ip = "198.51.100.44";
        eAudit.source = "Nginx";
        eAudit.message = "GET /?q=rce_payload";
        eAudit.fields = {{"source.ip", "198.51.100.44"}};
        store.ingest(eAudit);

        const auto auditBlocks = repo.dispatch(auditor, "blocks.list", {})["rows"].toArray();
        QCOMPARE(auditBlocks.size(), 1);
        QCOMPARE(auditBlocks[0].toObject()["mode"].toString(), QString("audit"));
        const auto polInAudit = repo.dispatch(dev, "agent.poll", {})["policy"].toObject()["policy"].toObject();
        QVERIFY(!polInAudit["firewall"].toObject().contains("rules")); // zero traffic dropped in Audit-only!
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events WHERE event_code='active_response.would_block_ip'").toInt(), 1);

        // 2. Switch to Enforce mode -> test Anti-Lockout protection on management CIDR & SIEM Server IP
        repo.dispatch(admin, "response.set_mode", {{"mode", "enforce"}});
        QCOMPARE(repo.dispatch(auditor, "response.config", {})["mode"].toString(), QString("enforce"));
        QVERIFY_EXCEPTION_THROWN(repo.dispatch(analyst, "commands.block_ip", {{"ip", "10.10.0.5"}}),
                                 std::runtime_error);

        Event eProtected;
        eProtected.host = "srv-web-01";
        eProtected.ip = "10.255.0.77";
        eProtected.source = "Nginx";
        eProtected.message = "GET /?q=rce_payload from admin box";
        eProtected.fields = {{"source.ip", "10.255.0.77"}};
        store.ingest(eProtected);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM blocked_ips WHERE ip='10.255.0.77'").toInt(), 0);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events WHERE event_code='active_response.allowlist_prevented'").toInt(), 1);

        // 3. Real attacker IP in Enforce mode -> drop rule injected BELOW Protected Allowlist accept rules
        Event eAttack;
        eAttack.host = "srv-web-01";
        eAttack.ip = "198.51.100.200";
        eAttack.source = "Nginx";
        eAttack.message = "GET /?q=rce_payload from attacker";
        eAttack.fields = {{"source.ip", "198.51.100.200"}};
        store.ingest(eAttack);

        const auto polEnforce = repo.dispatch(dev, "agent.poll", {})["policy"].toObject()["policy"].toObject();
        QVERIFY(validateEndpointPolicy(polEnforce).isEmpty());
        const auto linuxRules = polEnforce["firewall"].toObject()["linux"].toObject()["rules"].toArray();
        QVERIFY(linuxRules.size() >= 6); // 2 allow (10.10.0.5) + 2 allow (10.255.0.0/24) + 2 drop (198.51.100.200)
        QCOMPARE(linuxRules[0].toObject()["action"].toString(), QString("accept"));
        QCOMPARE(linuxRules.last().toObject()["action"].toString(), QString("drop"));

        // 4. Mandatory TTL auto-expiration removes ban and logs unban event + incident comment
        store.exec("UPDATE blocked_ips SET expires='2000-01-01T00:00:00.000Z' WHERE ip='198.51.100.200'");
        QCOMPARE(store.expireActiveBlocks(), 1);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM blocked_ips WHERE ip='198.51.100.200'").toInt(), 0);
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events WHERE event_code='active_response.unblock_expired'").toInt(), 1);

        // 5. Detection -> AV scan_path command -> Agent scan result -> Event stream & Incident card
        Event eDropper;
        eDropper.host = "srv-web-01";
        eDropper.source = "Syslog";
        eDropper.message = "dropper_written to /var/tmp/evil.bin";
        eDropper.fields = {{"file.path", "/var/tmp/evil.bin"}};
        store.ingest(eDropper);

        const qint64 scanIncId =
            store.scalar("SELECT id FROM incidents WHERE detection_id='custom-ar-scan'").toLongLong();
        QVERIFY(scanIncId > 0);
        const auto pollCmds = repo.dispatch(dev, "agent.poll", {})["commands"].toArray();
        QCOMPARE(pollCmds.size(), 1);
        const QString cmdId = pollCmds[0].toObject()["id"].toString();
        QCOMPARE(pollCmds[0].toObject()["kind"].toString(), QString("scan"));

        repo.dispatch(dev, "agent.poll",
                      {{"results", QJsonArray{QJsonObject{{"id", cmdId},
                                                          {"ok", true},
                                                          {"path", "/var/tmp/evil.bin"},
                                                          {"scanned", 1},
                                                          {"findings", 1},
                                                          {"incident_id", scanIncId}}}}});
        QCOMPARE(store.scalar("SELECT COUNT(*) FROM events WHERE event_code='active_response.scan_completed'").toInt(), 1);
        const auto scanComments = repo.dispatch(auditor, "incidents.comments", {{"id", scanIncId}})["rows"].toArray();
        QVERIFY(scanComments.size() >= 2); // queued + completed
    }
};
QTEST_GUILESS_MAIN(FleetTests)
#include "fleet_tests.moc"
