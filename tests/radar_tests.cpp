#include "network/radar.h"
#include "fleet/repository.h"
#include "fleet/metrics.h"
#include <QTemporaryDir>
#include <QtTest>
using namespace siem;
using namespace siem::fleet;
namespace {
void put(QByteArray &b, quint64 v, int bytes) { for (int i = bytes - 1; i >= 0; --i) b.append(char(v >> (8 * i))); }
QByteArray message(int set, const QByteArray &payload, int sequence = 0, int domain = 1) {
    QByteArray b;
    put(b, 10, 2); put(b, 20 + payload.size(), 2); put(b, 1700000000, 4); put(b, sequence, 4); put(b, domain, 4);
    put(b, set, 2); put(b, payload.size() + 4, 2); b += payload; return b;
}
QList<QPair<int, int>> fields(bool ipv6 = false) {
    return {{10, 4}, {14, 4}, {61, 1}, {2, 8}, {156, 8}, {157, 8}, {56, 6}, {80, 6}, {256, 2},
            {ipv6 ? 27 : 8, ipv6 ? 16 : 4}, {ipv6 ? 28 : 12, ipv6 ? 16 : 4}, {4, 1}, {1, 8}, {7, 2}, {11, 2}, {6, 2}};
}
QByteArray schema(bool ipv6 = false, int domain = 1) {
    QByteArray b; put(b, 256, 2); put(b, fields(ipv6).size(), 2);
    for (const auto &[id, width] : fields(ipv6)) { put(b, id, 2); put(b, width, 2); }
    return message(2, b, 0, domain);
}
QByteArray data(bool ipv6 = false, int seq = 1, int port = 443, quint64 bytes = 4096, int direction = 0) {
    QByteArray b;
    for (const auto &[id, width] : fields(ipv6)) {
        if (id == 27 || id == 28) { b += QByteArray::fromHex(id == 27 ? "20010db8000000000000000000000001" : "20010db8000000000000000000000002"); continue; }
        const quint64 value = id == 8 ? 0xc0000201 : id == 12 ? 0xc0000202 : id == 61 ? direction : id == 2 ? 4 : id == 1 ? bytes : id == 4 ? 6 : id == 7 ? 12345 : id == 11 ? port : 0;
        put(b, value, width);
    }
    return message(256, b, seq);
}
}
class RadarTests : public QObject {
    Q_OBJECT
  private slots:
    void vppTemplatesAndScope() {
        IpfixDecoder d;
        QCOMPARE(d.decode(schema(), "127.0.0.1:5000", 0).size(), 0);
        const auto flows = d.decode(data(), "127.0.0.1:5000", 1);
        QCOMPARE(flows.size(), 1);
        QCOMPARE(flows[0].source, QString("192.0.2.1"));
        QCOMPARE(flows[0].destinationPort, 443);
        QCOMPARE(flows[0].packets, 4ULL);
        QCOMPARE(flows[0].bytes, 4096ULL);
        QVERIFY(d.decode(data(), "127.0.0.1:5000", 2).isEmpty());
        QCOMPARE(d.duplicates, 1ULL);
        QVERIFY(d.decode(data(), "127.0.0.1:5001", 2).isEmpty());
        QCOMPARE(d.unknownTemplates, 1ULL);
        d.decode(schema(true), "127.0.0.1:5001", 3);
        QCOMPARE(d.decode(data(true), "127.0.0.1:5001", 4)[0].source, QString("2001:db8::1"));
        QVERIFY(d.decode(data(false, 2, 443, 4096, 1), "127.0.0.1:5000", 5).isEmpty());
        QCOMPARE(d.skipped, 1ULL);
        QVERIFY(d.decode(data(false, 3), "127.0.0.1:5000", 1801).isEmpty());
    }
    void malformedCannotPoisonTemplates() {
        IpfixDecoder d;
        auto bad = schema(); bad[3] = char(bad.size() - 1);
        QVERIFY_EXCEPTION_THROWN(d.decode(bad, "p", 0), std::runtime_error);
        QCOMPARE(d.templateCount(), 0);
        d.decode(schema(), "p", 0);
        const auto record = data();
        for (int length = 0; length < record.size(); ++length)
            QVERIFY_EXCEPTION_THROWN(d.decode(record.left(length), "p", 1), std::runtime_error);
        QVERIFY_EXCEPTION_THROWN(d.decode(data(false, 10, 80, ~quint64(0)), "p", 1), std::runtime_error);
        QCOMPARE(d.decode(record, "p", 2).size(), 1);
        // Template cache bounded even when transport endpoints change.
        for (int i = 1; i < 256; ++i) d.decode(schema(), QString::number(i), 3);
        QVERIFY_EXCEPTION_THROWN(d.decode(schema(), "overflow", 4), std::runtime_error);
        QCOMPARE(d.templateCount(), 256);
    }
    void detectorsAndBounds() {
        NetworkRadar r({{"scan_ports", 3}, {"scan_hosts", 10}, {"burst_bytes", 1000}});
        FlowRecord f{"192.0.2.1", "192.0.2.2", 1000, 80, 6, 1, 100};
        for (int i = 0; i < 5; ++i) r.observe(f, "local", 0);
        QVERIFY(r.takeAlerts().isEmpty());
        f.destinationPort = 81; r.observe(f, "local", 1);
        f.destinationPort = 82; r.observe(f, "local", 2);
        auto alerts = r.takeAlerts(); QCOMPARE(alerts.size(), 1); QCOMPARE(alerts[0].toObject()["kind"].toString(), QString("scan"));
        for (int i = 0; i < 5; ++i) r.observe(f, "local", 3);
        alerts = r.takeAlerts(); QCOMPARE(alerts.size(), 1); QCOMPARE(alerts[0].toObject()["kind"].toString(), QString("volume"));
        r.observe(f, "local", 61); QVERIFY(r.takeAlerts().isEmpty());
        for (int i = 0; i < 2100; ++i) { f.destinationPort = quint16(i); r.observe(f, "local", 62); }
        QCOMPARE(r.takeFlows().size(), 2000);
        QVERIFY(r.status()["dropped_records"].toInteger() > 0);
    }
    void persistenceAndRbac() {
        Store store(":memory:"); Repository repository(store);
        const QString analyst(64, 'a'), unknown(64, 'b');
        repository.addOperator(analyst, "analyst", "analyst");
        NetworkRadar r({{"scan_ports", 2}});
        FlowRecord f{"192.0.2.1", "192.0.2.2", 1000, 80, 6, 2, 200};
        r.observe(f, "local", 0); f.destinationPort = 81; r.observe(f, "local", 1);
        repository.ingestRadar(r.takeFlows(), r.takeAlerts());
        r.observe(f, "local", 2); repository.ingestRadar(r.takeFlows(), r.takeAlerts());
        QCOMPARE(repository.dispatch(analyst, "radar.flows", {})["rows"].toArray().size(), 2);
        QCOMPARE(repository.dispatch(analyst, "radar.top", {})["rows"].toArray()[0].toObject()["bytes"].toInteger(), 600);
        QCOMPARE(store.scalar("SELECT count(*) FROM events WHERE source='vpp-radar'").toInt(), 1);
        QCOMPARE(store.scalar("SELECT count(*) FROM incidents").toInt(), 1);
        store.exec("INSERT INTO fleet_devices(identity,hostname,platform,group_name,enrolled,last_seen) VALUES(?,?,?,?,?,?)",
                   {unknown, "endpoint-01", "linux", "default", now(), now()});
        repository.dispatch(unknown, "agent.poll", {{"health", QJsonObject{{"addresses", QJsonArray{"192.0.2.1"}}}}});
        QCOMPARE(repository.dispatch(analyst, "radar.flows", {})["rows"].toArray()[0].toObject()["reported_device"].toString(), QString("endpoint-01"));
        store.exec("UPDATE fleet_devices SET revoked=1 WHERE identity=?", {unknown});
        QVERIFY(repository.dispatch(analyst, "radar.flows", {})["rows"].toArray()[0].toObject()["reported_device"].toString().isEmpty());
        QVERIFY_EXCEPTION_THROWN(repository.dispatch(unknown, "radar.flows", {}), std::runtime_error);
        QVERIFY(repository.dispatch(analyst, "radar.flows", {{"search", "' OR 1=1 --"}})["rows"].toArray().isEmpty());
        store.exec("UPDATE radar_flows SET seen='2000-01-01T00:00:00.000Z'");
        repository.retainRadar(); QCOMPARE(store.scalar("SELECT count(*) FROM radar_flows").toInt(), 0);
    }
    void realUdpAndMetrics() {
        QUdpSocket probe; QVERIFY(probe.bind(QHostAddress(QHostAddress::LocalHost), quint16(0)));
        const auto port = probe.localPort(); probe.close();
        NetworkRadar r({{"enabled", true}, {"port", port}}); r.start();
        QUdpSocket sender;
        sender.writeDatagram(schema(), QHostAddress::LocalHost, port);
        sender.writeDatagram(data(), QHostAddress::LocalHost, port);
        QTRY_COMPARE(r.status()["records"].toInteger(), 1);
        sender.writeDatagram("bad", QHostAddress::LocalHost, port);
        QTRY_COMPARE(r.status()["decode_errors"].toInteger(), 1);
        MetricsRegistry metrics; metrics.setRadarSnapshot(r.status());
        const auto rendered = metrics.render();
        QVERIFY(rendered.contains("sentinel_radar_packets_total 4\n"));
        QVERIFY(!rendered.contains("192.0.2"));
        QVERIFY(!radarConfigurationError({{"enabled", true}, {"listen", "0.0.0.0"}}).isEmpty());
    }
    void netflowV5AndAllowedExporters() {
        QUdpSocket probe; QVERIFY(probe.bind(QHostAddress(QHostAddress::LocalHost), quint16(0)));
        const auto port = probe.localPort(); probe.close();
        NetworkRadar r({{"enabled", true}, {"port", port}, {"allowed_exporters", QJsonArray{"127.0.0.0/8"}}});
        r.start();
        QByteArray nf5(72, 0);
        nf5[0] = 0; nf5[1] = 5; // version 5
        nf5[2] = 0; nf5[3] = 1; // count 1
        // record starts at byte 24: src 192.0.2.10, dst 198.51.100.20, dPkts=5, dOctets=500, sport=12345, dport=443, prot=6
        nf5[24] = char(192); nf5[25] = 0; nf5[26] = 2; nf5[27] = 10;
        nf5[28] = char(198); nf5[29] = 51; nf5[30] = 100; nf5[31] = 20;
        nf5[24 + 19] = 5;
        nf5[24 + 22] = 1; nf5[24 + 23] = char(244); // 500 = 0x01F4
        nf5[24 + 32] = 0x30; nf5[24 + 33] = 0x39;   // 12345
        nf5[24 + 34] = 0x01; nf5[24 + 35] = char(0xBB); // 443
        nf5[24 + 38] = 6;                           // TCP
        QUdpSocket sender;
        sender.writeDatagram(nf5, QHostAddress::LocalHost, port);
        QTRY_COMPARE(r.status()["records"].toInteger(), 1);
        const auto flows = r.takeFlows();
        QCOMPARE(flows.size(), 1);
        QCOMPARE(flows[0].toObject()["source"].toString(), QString("192.0.2.10"));
        QCOMPARE(flows[0].toObject()["destination"].toString(), QString("198.51.100.20"));
        QCOMPARE(flows[0].toObject()["bytes"].toInteger(), qint64(500));

        // Disallowed exporter CIDR drops packets gracefully
        QUdpSocket probe2; QVERIFY(probe2.bind(QHostAddress(QHostAddress::LocalHost), quint16(0)));
        const auto port2 = probe2.localPort(); probe2.close();
        NetworkRadar strict({{"enabled", true}, {"port", port2}, {"allowed_exporters", QJsonArray{"10.99.0.0/16"}}});
        strict.start();
        sender.writeDatagram(nf5, QHostAddress::LocalHost, port2);
        QTest::qWait(50);
        QCOMPARE(strict.status()["records"].toInteger(), qint64(0));
        QVERIFY(!radarConfigurationError({{"enabled", true}, {"listen", "0.0.0.0"}, {"allowed_exporters", QJsonArray{"10.0.0.0/8"}}}).isEmpty() == false);
    }
};
QTEST_GUILESS_MAIN(RadarTests)
#include "radar_tests.moc"
