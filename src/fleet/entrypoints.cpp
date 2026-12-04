#include "fleet/entrypoints.h"
#include "fleet/agent.h"
#include "fleet/common.h"
#include "fleet/issuer.h"
#include "fleet/metrics.h"
#include "fleet/notifier.h"
#include "fleet/repository.h"
#include "fleet/service.h"
#include "fleet/syslog_server.h"
#include "fleet/transport.h"
#include "fleet/update.h"
#include "network/radar.h"
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonDocument>
#include <QLockFile>
#include <QPointer>
#include <QSslCertificate>
#include <QTextStream>
#include <QThread>
#include <QTimer>

namespace siem::fleet {

int runServerMain(int argc, char **argv) {
    return runService(argc, argv, "SentinelServer", [&] {
        QCoreApplication app(argc, argv);
        app.setApplicationName("siem-server");
        app.setApplicationVersion("0.4.0");
        QCommandLineParser parser;
        parser.addHelpOption();
        parser.addVersionOption();
        parser.addOption({"config", "Server configuration JSON", "file"});
        parser.addOption({"service", "Run under Windows Service Control Manager"});
        parser.addOption({"check-config", "Validate TLS and PostgreSQL, then exit"});
        parser.addOption(
            {"add-operator", "Provision operator certificate (local administration)", "certificate"});
        parser.addOption({"name", "Operator name", "name"});
        parser.addOption({"role", "admin, analyst, or auditor", "role", "analyst"});
        parser.addOption({"ready-file", "Write bound port after startup", "path"});
        parser.process(app);
        QThread databaseThread;
        QObject worker;
        worker.moveToThread(&databaseThread);
        std::unique_ptr<Store> store;
        std::unique_ptr<Repository> repository;
        MetricsRegistry metrics;
        std::unique_ptr<PrometheusServer> metricsServer;
        int result = 1;
        try {
            auto config = readObject(parser.value("config"));
            require(!config.contains("radar") || config["radar"].isObject(), "radar must be an object");
            NetworkRadar radar(config["radar"].toObject());
            const auto metricsConfiguration = config["metrics"].toObject();
            const auto metricsConfigurationError = prometheusConfigurationError(metricsConfiguration);
            require(metricsConfigurationError.isEmpty(), metricsConfigurationError);
            const auto notificationsConfig = config["notifications"].toObject();
            const auto notificationsError = notificationsConfigurationError(notificationsConfig);
            require(notificationsError.isEmpty(), notificationsError);
            const auto syslogConfig = config["syslog"].toObject();
            const auto syslogConfigError = syslogConfigurationError(syslogConfig);
            require(syslogConfigError.isEmpty(), syslogConfigError);
            const auto renewalConfig = config["renewal"].toObject();
            const auto renewalError = renewalConfigurationError(renewalConfig);
            require(renewalError.isEmpty(), renewalError);
            const auto updatesConfig = config["updates"].toObject();
            const auto updatesError = updatesConfigurationError(updatesConfig);
            require(updatesError.isEmpty(), updatesError);
            const auto discoveryConfig = config["discovery"].toObject();
            const int offlineMinutes = config["alerts"].toObject().value("device_offline_minutes").toInt(15);
            require(offlineMinutes >= 0 && offlineMinutes <= 10080, "Invalid alerts.device_offline_minutes");
            auto tls = tlsConfiguration(config);
            auto updateCertMetric = [&] {
                const auto chain = tls.localCertificateChain();
                if (!chain.isEmpty() && chain.first().expiryDate().isValid())
                    metrics.setServerCertExpirySeconds(
                        qMax<qint64>(0, QDateTime::currentDateTimeUtc().secsTo(chain.first().expiryDate().toUTC())));
            };
            updateCertMetric();
            const auto db = databaseConfig(config["database"].toObject());
            auto ensureRepo = [&] {
                if (!store) {
                    store = std::make_unique<Store>(db);
                    repository = std::make_unique<Repository>(*store);
                    repository->setRenewalConfig(renewalConfig);
                    repository->setUpdatesConfig(updatesConfig);
                    repository->setDiscoveryConfig(discoveryConfig);
                }
            };
            Notifier notifier(notificationsConfig);
            SyslogServer syslogServer(syslogConfig, tls);
            QString initError;
            databaseThread.start();
            QMetaObject::invokeMethod(
                &worker,
                [&] {
                    try {
                        ensureRepo();
                    } catch (const std::exception &e) {
                        initError = QString::fromUtf8(e.what());
                    }
                },
                Qt::BlockingQueuedConnection);
            require(initError.isEmpty(), initError);
            if (parser.isSet("add-operator")) {
                const auto fingerprint = certificateId(parser.value("add-operator"));
                QMetaObject::invokeMethod(
                    &worker,
                    [&] {
                        try {
                            repository->addOperator(fingerprint, parser.value("name"), parser.value("role"));
                        } catch (const std::exception &e) {
                            initError = QString::fromUtf8(e.what());
                        }
                    },
                    Qt::BlockingQueuedConnection);
                require(initError.isEmpty(), initError);
                QTextStream(stdout) << "Operator provisioned: " << fingerprint << '\n';
                result = 0;
            } else if (parser.isSet("check-config")) {
                QTextStream(stdout) << "TLS and PostgreSQL ready\n";
                result = 0;
            } else {
                int pending = 0;
                radar.start();
                bool radarPending = false;
                QTimer radarFlush;
                QObject::connect(&radarFlush, &QTimer::timeout, &app, [&] {
                    metrics.setRadarSnapshot(radar.status());
                    if (radarPending || pending >= 64)
                        return;
                    const auto flows = radar.takeFlows(), alerts = radar.takeAlerts();
                    if (flows.isEmpty() && alerts.isEmpty())
                        return;
                    radarPending = true;
                    QMetaObject::invokeMethod(&worker, [&, flows, alerts] {
                        bool success = false;
                        try {
                            ensureRepo();
                            repository->ingestRadar(flows, alerts);
                            success = true;
                        } catch (const std::exception &e) {
                            qWarning("Radar persistence failed: %s", e.what());
                            repository.reset();
                            store.reset();
                        }
                        QMetaObject::invokeMethod(&app, [&, success, count = flows.size() + alerts.size()] {
                            radarPending = false;
                            radar.persistenceResult(success, count);
                            metrics.setRadarSnapshot(radar.status());
                        }, Qt::QueuedConnection);
                    }, Qt::QueuedConnection);
                });
                QString syslogErr;
                require(syslogServer.start(&syslogErr), syslogErr);
                bool syslogPending = false;
                QTimer syslogFlush;
                QObject::connect(&syslogFlush, &QTimer::timeout, &app, [&] {
                    metrics.setSyslogSnapshot(syslogServer.stats());
                    if (syslogPending || pending >= 64)
                        return;
                    const auto events = syslogServer.takeEvents(500);
                    if (events.isEmpty())
                        return;
                    syslogPending = true;
                    QList<QPair<Event, QString>> batch;
                    batch.reserve(events.size());
                    for (const auto &ev : events)
                        batch.append({ev, QString()});
                    QMetaObject::invokeMethod(&worker, [&, batch] {
                        try {
                            ensureRepo();
                            store->ingestBatch(batch);
                            for (const auto &ev : events) {
                                if (!ev.ip.isEmpty())
                                    repository->observeHost(ev.ip, {}, "syslog");
                            }
                        } catch (const std::exception &e) {
                            qWarning("Syslog ingest failed: %s", e.what());
                            repository.reset();
                            store.reset();
                        }
                        QMetaObject::invokeMethod(&app, [&] {
                            syslogPending = false;
                            metrics.setSyslogSnapshot(syslogServer.stats());
                        }, Qt::QueuedConnection);
                    }, Qt::QueuedConnection);
                });
                if (syslogServer.enabled())
                    syslogFlush.start(1000);

                radarFlush.start(5000);
                bool notifyPending = false;
                QTimer notifyTimer;
                QObject::connect(&notifyTimer, &QTimer::timeout, &app, [&] {
                    if (notifyPending || notifier.channelCount() == 0 || pending >= 64)
                        return;
                    notifyPending = true;
                    QPointer<QObject> alive(&app);
                    QMetaObject::invokeMethod(
                        &worker,
                        [&, alive] {
                            QJsonArray items;
                            try {
                                ensureRepo();
                                items = repository->prepareNotifications(
                                    notifier.minSeverity(), notifier.channelCount(), notifier.ratePerMinute());
                            } catch (const std::exception &e) {
                                qWarning("Notification prepare failed: %s", e.what());
                            }
                            if (alive)
                                QMetaObject::invokeMethod(
                                    alive,
                                    [&, items] {
                                        if (items.isEmpty()) {
                                            notifyPending = false;
                                            return;
                                        }
                                        auto remaining = std::make_shared<int>(items.size());
                                        for (const auto &v : items) {
                                            const auto item = v.toObject();
                                            const auto ids = item["ids"].toArray();
                                            const int ch = item["channel"].toInt();
                                            const auto inc = item["incident"].toObject();
                                            notifier.send(ch, inc, [&, ids, remaining](bool ok, const QString &err) {
                                                metrics.recordNotification(ok);
                                                QMetaObject::invokeMethod(&worker, [&, ids, ok, err] {
                                                    try {
                                                        if (repository)
                                                            repository->recordNotificationResult(ids, ok, err);
                                                    } catch (const std::exception &e) {
                                                        qWarning("Notification result save failed: %s", e.what());
                                                    }
                                                });
                                                if (--(*remaining) == 0)
                                                    notifyPending = false;
                                            });
                                        }
                                    },
                                    Qt::QueuedConnection);
                        },
                        Qt::QueuedConnection);
                });
                if (notifier.channelCount() > 0)
                    notifyTimer.start(5000);

                QTimer healthTimer;
                QObject::connect(&healthTimer, &QTimer::timeout, &worker, [&, offlineMinutes] {
                    try {
                        if (repository && offlineMinutes > 0)
                            repository->checkDeviceHealth(offlineMinutes);
                    } catch (const std::exception &e) {
                        qWarning("Device health check failed: %s", e.what());
                    }
                });
                if (offlineMinutes > 0)
                    healthTimer.start(60000);

                RpcServer server(tls, [&](const QString &identity, const QString &method,
                                          const QJsonObject &params, RpcServer::Reply reply) {
                    metrics.recordRpcRequest();
                    if (pending >= 128) {
                        metrics.recordRpcResult(true);
                        reply({}, "Server busy; retry");
                        return;
                    }
                    ++pending;
                    metrics.setRpcPending(pending);
                    QPointer<QObject> alive(&app);
                    if (method == "notifications.test") {
                        QMetaObject::invokeMethod(
                            &worker,
                            [&, identity, reply, alive] {
                                bool adminOk = false;
                                QString error;
                                try {
                                    ensureRepo();
                                    adminOk = repository->isAdmin(identity);
                                    if (!adminOk)
                                        error = "Operator role required";
                                } catch (const std::exception &e) {
                                    error = QString::fromUtf8(e.what());
                                    repository.reset();
                                    store.reset();
                                }
                                if (alive)
                                    QMetaObject::invokeMethod(
                                        alive,
                                        [&, adminOk, error, reply] {
                                            if (!adminOk) {
                                                --pending;
                                                metrics.setRpcPending(pending);
                                                metrics.recordRpcResult(true);
                                                reply({}, error);
                                                return;
                                            }
                                            notifier.sendTest([&, reply](const QJsonArray &results) {
                                                --pending;
                                                metrics.setRpcPending(pending);
                                                metrics.recordRpcResult(false);
                                                reply({{"results", results}}, {});
                                            });
                                        },
                                        Qt::QueuedConnection);
                            },
                            Qt::QueuedConnection);
                        return;
                    }
                    const auto radarStatus = radar.status();
                    QMetaObject::invokeMethod(
                        &worker,
                        [&, identity, method, params, reply, alive, radarStatus] {
                            QJsonObject response;
                            QString error;
                            try {
                                ensureRepo();
                                store->scalar("SELECT 1");
                                response = repository->dispatch(identity, method, params);
                                if (method == "radar.flows" || method == "radar.top")
                                    response["status"] = radarStatus;
                            } catch (const std::exception &e) {
                                error = QString::fromUtf8(e.what());
                                repository.reset();
                                store.reset();
                            }
                            if (alive)
                                QMetaObject::invokeMethod(
                                    alive,
                                    [&, response, error, reply] {
                                        --pending;
                                        metrics.setRpcPending(pending);
                                        metrics.recordRpcResult(!error.isEmpty());
                                        reply(response, error);
                                    },
                                    Qt::QueuedConnection);
                        },
                        Qt::QueuedConnection);
                });
                const auto address = QHostAddress(config["listen"].toString("127.0.0.1"));
                const int port = config["port"].toInt(7443);
                require(!address.isNull() && port >= 0 && port <= 65535, "Invalid listen address");
                require(server.listen(address, quint16(port)), server.errorString());
                if (metricsConfiguration["enabled"].toBool(false)) {
                    metricsServer = std::make_unique<PrometheusServer>(metrics);
                    QString metricsError;
                    require(metricsServer->listenConfigured(metricsConfiguration, &metricsError),
                            metricsError);
                }
                if (parser.isSet("ready-file"))
                    writePrivate(parser.value("ready-file"), QByteArray::number(server.serverPort()));
                QTextStream(stdout) << "Sentinel server listening on " << server.serverAddress().toString()
                                    << ':' << server.serverPort() << " (mutual TLS)\n";
                if (metricsServer)
                    QTextStream(stdout)
                        << "Prometheus metrics listening on " << metricsServer->serverAddress().toString()
                        << ':' << metricsServer->serverPort() << " (HTTP, local by default)\n";
                bool metricsRefreshPending = false;
                auto refreshMetrics = [&] {
                    updateCertMetric();
                    if (!metricsServer || metricsRefreshPending)
                        return;
                    metricsRefreshPending = true;
                    QPointer<QObject> alive(&app);
                    QMetaObject::invokeMethod(
                        &worker,
                        [&, alive] {
                            QJsonObject snapshot;
                            QString error;
                            try {
                                ensureRepo();
                                store->scalar("SELECT 1");
                                snapshot = repository->monitoringSnapshot();
                            } catch (const std::exception &e) {
                                error = QString::fromUtf8(e.what());
                                repository.reset();
                                store.reset();
                            }
                            if (alive)
                                QMetaObject::invokeMethod(
                                    alive,
                                    [&, snapshot, error] {
                                        metricsRefreshPending = false;
                                        if (error.isEmpty())
                                            metrics.setDatabaseSnapshot(snapshot);
                                        else
                                            metrics.setDatabaseDown();
                                    },
                                    Qt::QueuedConnection);
                        },
                        Qt::QueuedConnection);
                };
                QTimer metricsRefresh;
                QObject::connect(&metricsRefresh, &QTimer::timeout, &app, refreshMetrics);
                if (metricsServer) {
                    metricsRefresh.start(15000);
                    refreshMetrics();
                }
                QTimer retention;
                const int retentionDays = config["retention_days"].toInt(90);
                require(retentionDays >= 1 && retentionDays <= 36500, "Invalid event retention period");
                QObject::connect(&retention, &QTimer::timeout, &worker, [&, retentionDays] {
                    try {
                        if (store) {
                            store->retainEvents(retentionDays);
                            repository->retainRadar();
                        }
                    } catch (const std::exception &e) {
                        qWarning("Retention failed: %s", e.what());
                    }
                });
                retention.start(60000);
                installStopHandlers();
                serviceReady();
                result = app.exec();
                server.close();
                syslogServer.stop();
                syslogFlush.stop();
                radarFlush.stop();
                notifyTimer.stop();
                healthTimer.stop();
                QMetaObject::invokeMethod(&worker, [] {}, Qt::BlockingQueuedConnection);
            }
        } catch (const std::exception &e) {
            QTextStream(stderr) << e.what() << '\n';
        }
        if (databaseThread.isRunning()) {
            QMetaObject::invokeMethod(
                &worker,
                [&] {
                    repository.reset();
                    store.reset();
                    worker.moveToThread(app.thread());
                },
                Qt::BlockingQueuedConnection);
            databaseThread.quit();
            databaseThread.wait();
        }
        return result;
    });
}

int runAgentMain(int argc, char **argv) {
    return runService(argc, argv, "SentinelAgent", [&] {
        QCoreApplication app(argc, argv);
        app.setApplicationName("siem-agent");
        app.setApplicationVersion("0.4.0");
        QCommandLineParser p;
        p.addHelpOption();
        p.addVersionOption();
        p.addOption({"config", "Agent configuration JSON", "file"});
        p.addOption({"service", "Run as Windows service"});
        p.addOption({"check-config", "Validate configuration and TLS, then exit"});
        p.addOption({"watchdog", "Internal firewall rollback watchdog", "policy-token"});
        p.process(app);
        try {
            auto c = readObject(p.value("config"));
            const auto dir = c["state_dir"].toString();
            require(QDir::isAbsolutePath(dir) && QDir::cleanPath(dir) != QDir::rootPath(),
                    "An absolute private state_dir is required");
            require(QDir().mkpath(dir), "Cannot create agent state directory");
            require(QFile::setPermissions(dir, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner),
                    "Cannot protect agent state directory");
            tlsConfiguration(c["server"].toObject());
            if (p.isSet("check-config")) {
                QTextStream(stdout) << "Agent TLS configuration valid\n";
                return 0;
            }
            if (p.isSet("watchdog"))
                return PolicyController::watchdog(c, p.value("watchdog"));
            QLockFile lock(dir + "/agent.lock");
            require(lock.tryLock(0), "Another agent already uses this state directory");
            Agent agent(c, QFileInfo(p.value("config")).absoluteFilePath());
            installStopHandlers();
            agent.start();
            serviceReady();
            return app.exec();
        } catch (const std::exception &e) {
            QTextStream(stderr) << e.what() << '\n';
            return 1;
        }
    });
}

int runFleetCtlMain(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    app.setApplicationName("siem-fleetctl");
    app.setApplicationVersion("0.4.0");
    QCommandLineParser p;
    p.addHelpOption();
    p.addVersionOption();
    p.addOption({"config", "Connection configuration JSON", "file"});
    p.addOption({"params", "Request parameters JSON file (never put secrets in command arguments)", "file"});
    p.addOption({"output", "Save response to private file", "file"});
    p.addOption({"fingerprint", "Print certificate fingerprint and exit", "certificate"});
    p.addPositionalArgument("method", "API method, for example devices.list");
    p.process(app);
    try {
        if (p.isSet("fingerprint")) {
            QTextStream(stdout) << certificateId(p.value("fingerprint")) << '\n';
            return 0;
        }
        require(p.positionalArguments().size() == 1, "Exactly one API method required");
        RpcClient client(readObject(p.value("config")));
        const auto params = p.isSet("params") ? readObject(p.value("params")) : QJsonObject{};
        QTimer::singleShot(0, &client, [&] {
            client.call(p.positionalArguments()[0], params,
                        [&](const QJsonObject &result, const QString &error) {
                            if (!error.isEmpty()) {
                                QTextStream(stderr) << error << '\n';
                                app.exit(1);
                                return;
                            }
                            auto bytes = QJsonDocument(result).toJson();
                            if (p.isSet("output")) {
                                try {
                                    writePrivate(p.value("output"), bytes);
                                } catch (const std::exception &e) {
                                    QTextStream(stderr) << e.what() << '\n';
                                    app.exit(1);
                                    return;
                                }
                            } else
                                QTextStream(stdout) << QString::fromUtf8(bytes);
                            app.exit(0);
                        });
        });
        return app.exec();
    } catch (const std::exception &e) {
        QTextStream(stderr) << e.what() << '\n';
        return 1;
    }
}

int runUpdateVerifyMain(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    app.setApplicationName("siem-update-verify");
    app.setApplicationVersion("0.4.0");
    QCommandLineParser p;
    p.addHelpOption();
    p.addVersionOption();
    p.addOption({"manifest", "Signed release manifest", "file"});
    p.addOption({"signature", "Detached RSA/SHA-256 signature", "file"});
    p.addOption({"public-key", "Locally pinned release public key (not supplied by the downloaded manifest)",
                 "file"});
    p.addOption({"package", "Downloaded package in a protected staging directory", "file"});
    p.addOption({"report", "Write a machine-readable verification result", "file"});
    p.addOption(
        {"minimum-sequence", "Last installed release sequence; reject replay/downgrade", "number", "0"});
    p.process(app);
    try {
        bool sequenceOk = false;
        const auto minimum = p.value("minimum-sequence").toLongLong(&sequenceOk);
        require(sequenceOk && minimum >= 0, "Release sequence is stale or invalid");
        const auto verified = verifyRelease(p.value("manifest"), p.value("signature"),
                                            p.value("public-key"), p.value("package"), minimum);
        QTextStream(stdout) << "Verified release " << verified["version"].toString() << ", sequence "
                            << verified["sequence"].toInteger() << '\n';
        if (p.isSet("report"))
            writePrivate(p.value("report"),
                         QJsonDocument(QJsonObject{{"ok", true},
                                                   {"version", verified["version"]},
                                                   {"sequence", verified["sequence"]}})
                             .toJson());
        return 0;
    } catch (const std::exception &e) {
        QTextStream(stderr) << e.what() << '\n';
        if (p.isSet("report")) {
            try {
                writePrivate(p.value("report"),
                             QJsonDocument(QJsonObject{{"ok", false}, {"error", QString::fromUtf8(e.what())}})
                                 .toJson());
            } catch (...) {
            }
        }
        return 1;
    }
}

} // namespace siem::fleet
