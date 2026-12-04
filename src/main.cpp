#include "fleet/common.h"
#include "fleet/entrypoints.h"
#include "ui/language.h"
#include "ui/maintenance_dialog.h"
#include "ui/setup_wizard.h"
#include "ui/theme.h"
#include "ui/window.h"
#include <QApplication>
#include <QCommandLineParser>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHostInfo>
#include <QLabel>
#include <QMessageBox>
#include <QPalette>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTextEdit>
#include <QTimer>
#include <QVBoxLayout>
#include <cstdio>
#include <vector>
#ifdef Q_OS_WIN
#include <windows.h>
#include <shellapi.h>
#endif

class Application final : public QApplication {
  public:
    using QApplication::QApplication;
    bool notify(QObject *receiver, QEvent *event) override {
        try {
            return QApplication::notify(receiver, event);
        } catch (const std::exception &e) {
            QMessageBox::critical(
                nullptr, QCoreApplication::translate("Main", "Ошибка операции"),
                QString::fromUtf8(e.what()));
            return false;
        }
    }
};

namespace {
QString uiText(const char *source) {
    return QCoreApplication::translate("Main", source);
}

QString roleKey(siem::DeploymentRole role) {
    switch (role) {
    case siem::DeploymentRole::MainServer:
        return "main";
    case siem::DeploymentRole::ManagedEndpoint:
        return "endpoint";
    case siem::DeploymentRole::OperatorConsole:
        return "operator";
    case siem::DeploymentRole::LocalConsole:
        return "local";
    }
    return {};
}

QString supportScript(const QString &name) {
    const QDir application(QCoreApplication::applicationDirPath());
    const QStringList candidates{
        application.filePath("../libexec/sentinel-siem/" + name),
        application.filePath("../lib/sentinel-siem/" + name),
        application.filePath("../share/doc/sentinel-siem/scripts/" + name),
    };
    for (const auto &candidate : candidates) {
        const QFileInfo info(candidate);
        if (info.isFile() && info.isReadable())
            return info.canonicalFilePath();
    }
    return {};
}

bool installService(const siem::DeploymentSetup &setup,
                    const siem::DeploymentSetupResult &result, QString *error) {
    const bool server = result.role == siem::DeploymentRole::MainServer;
    const auto role = server ? QStringLiteral("server") : QStringLiteral("agent");
    const auto configuration = server ? result.serverConfiguration : result.agentConfiguration;
#ifdef Q_OS_WIN
    const auto script = supportScript("install-service.ps1");
    if (script.isEmpty()) {
        *error = uiText(QT_TRANSLATE_NOOP("Main", "Не найден привилегированный установщик службы Windows."));
        return false;
    }
    auto quote = [](const QString &value) {
        auto native = QDir::toNativeSeparators(value);
        native.replace('"', QStringLiteral("\\\""));
        return '"' + native + '"';
    };
    QString parameters = "-NoProfile -ExecutionPolicy Bypass -File " + quote(script) +
                         " -Role " + role + " -ConfigPath " + quote(configuration);
    if (server)
        parameters += " -OperatorCertificate " + quote(setup.operatorCertificatePath) +
                      " -OperatorName Administrator -OperatorRole admin";
    SHELLEXECUTEINFOW execution{};
    execution.cbSize = sizeof(execution);
    execution.fMask = SEE_MASK_NOCLOSEPROCESS;
    execution.lpVerb = L"runas";
    execution.lpFile = L"powershell.exe";
    execution.lpParameters = reinterpret_cast<LPCWSTR>(parameters.utf16());
    execution.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&execution)) {
        *error = uiText(QT_TRANSLATE_NOOP(
            "Main", "Windows отклонила или не смогла запустить установщик с повышением прав."));
        return false;
    }
    WaitForSingleObject(execution.hProcess, INFINITE);
    DWORD exitCode = 1;
    GetExitCodeProcess(execution.hProcess, &exitCode);
    CloseHandle(execution.hProcess);
    if (exitCode != 0) {
        *error = uiText(QT_TRANSLATE_NOOP("Main", "Установщик службы Windows завершился с ошибкой."));
        return false;
    }
    return true;
#else
    const auto script = supportScript("install-fleet-service.py");
    const auto python = QStandardPaths::findExecutable("python3");
    const auto pkexec = QStandardPaths::findExecutable("pkexec");
    if (script.isEmpty() || python.isEmpty() || pkexec.isEmpty()) {
        *error = uiText(QT_TRANSLATE_NOOP(
            "Main", "Для установки службы нужны пакетный helper, Python 3 и pkexec."));
        return false;
    }
    QStringList arguments{python, script, role, configuration};
    if (server)
        arguments << "--operator-certificate" << setup.operatorCertificatePath
                  << "--operator-name" << "Administrator" << "--operator-role" << "admin";
    QProcess process;
    process.setProcessChannelMode(QProcess::MergedChannels);
    process.start(pkexec, arguments);
    if (!process.waitForStarted(10000)) {
        *error = process.errorString();
        return false;
    }
    QEventLoop installerLoop;
    QObject::connect(&process, &QProcess::finished, &installerLoop, &QEventLoop::quit);
    if (process.state() != QProcess::NotRunning)
        installerLoop.exec(QEventLoop::ExcludeUserInputEvents);
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
        auto detail = QString::fromLocal8Bit(process.readAll()).trimmed().left(8000);
        *error = detail.isEmpty()
                     ? uiText(QT_TRANSLATE_NOOP(
                           "Main", "Привилегированный установщик службы завершился с ошибкой."))
                                 : detail;
        return false;
    }
    return true;
#endif
}
} // namespace

int runEndpointStatusDialog(QWidget *parent, const QString &profilePath, bool serviceConfigured,
                              const QString &languagePref) {
    QDialog d(parent);
    d.setWindowTitle(uiText(QT_TRANSLATE_NOOP("Main", "Управляемый компьютер Sentinel SIEM")));
    d.setMinimumWidth(620);
    auto *l = new QVBoxLayout(&d);
    l->setContentsMargins(24, 22, 24, 22);
    l->setSpacing(12);
    auto *heading = new QLabel(uiText(QT_TRANSLATE_NOOP("Main", "Узел работает в роли управляемого компьютера")));
    heading->setObjectName("title");
    l->addWidget(heading);

    QString serverAddr = QStringLiteral("—");
    QString stateDir = QStringLiteral("—");
    try {
        const auto cfg = siem::fleet::readObject(profilePath);
        const auto srv = cfg.value("server").toObject();
        serverAddr = srv.value("host").toString() + ":" + QString::number(srv.value("port").toInt(7443));
        stateDir = cfg.value("state_dir").toString();
    } catch (...) {
    }

    auto *form = new QFormLayout;
    form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Компьютер:")), new QLabel(QHostInfo::localHostName()));
    form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Главный сервер:")), new QLabel(serverAddr));
    form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Профиль агента:")), new QLabel(profilePath));
    form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Каталог состояния:")), new QLabel(stateDir));
    form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Статус службы:")),
                 new QLabel(serviceConfigured
                                ? uiText(QT_TRANSLATE_NOOP("Main", "Установлена и проверена"))
                                : uiText(QT_TRANSLATE_NOOP("Main", "Профиль создан (требуется проверка/установка службы)"))));
    l->addLayout(form);

    auto *diagOutput = new QTextEdit;
    diagOutput->setReadOnly(true);
    diagOutput->setMaximumHeight(170);
    diagOutput->setPlaceholderText(uiText(QT_TRANSLATE_NOOP(
        "Main", "Нажмите «Проверить связь с главным компьютером» для проверки mTLS-канала и сертификатов.")));
    l->addWidget(diagOutput);

    auto *btns = new QHBoxLayout;
    auto *checkBtn = new QPushButton(uiText(QT_TRANSLATE_NOOP("Main", "Проверить связь с главным компьютером")));
    checkBtn->setObjectName("primary");
    auto *maintBtn = new QPushButton(uiText(QT_TRANSLATE_NOOP("Main", "Обслуживание…")));
    auto *reconfigBtn = new QPushButton(uiText(QT_TRANSLATE_NOOP("Main", "Сменить роль компьютера…")));
    auto *closeBtn = new QPushButton(uiText(QT_TRANSLATE_NOOP("Main", "Закрыть")));
    btns->addWidget(checkBtn);
    btns->addWidget(maintBtn);
    btns->addWidget(reconfigBtn);
    btns->addStretch();
    btns->addWidget(closeBtn);
    l->addLayout(btns);

    QObject::connect(checkBtn, &QPushButton::clicked, &d, [&] {
        const auto script = supportScript("sentinel-maintenance.py");
        if (script.isEmpty()) {
            diagOutput->setPlainText(
                uiText(QT_TRANSLATE_NOOP("Main", "Помощник sentinel-maintenance.py не найден.")));
            return;
        }
        QProcess p;
        p.start("python3", {script, "diagnose", "--config", profilePath});
        p.waitForFinished(15000);
        diagOutput->setPlainText(QString::fromUtf8(p.readAllStandardOutput() + p.readAllStandardError()));
    });
    QObject::connect(maintBtn, &QPushButton::clicked, &d, [&] {
        siem::MaintenanceDialog md(&d, languagePref);
        md.exec();
    });
    bool relaunchSetup = false;
    QObject::connect(reconfigBtn, &QPushButton::clicked, &d, [&] {
        relaunchSetup = true;
        d.accept();
    });
    QObject::connect(closeBtn, &QPushButton::clicked, &d, &QDialog::accept);
    d.exec();
    if (relaunchSetup)
        QProcess::startDetached(QCoreApplication::applicationFilePath(), {"--setup"});
    return serviceConfigured || relaunchSetup ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc >= 2) {
        const QString mode = QString::fromLocal8Bit(argv[1]);
        auto dispatchSubcommand = [&](auto fn) {
            std::vector<char *> shifted;
            shifted.reserve(size_t(argc));
            shifted.push_back(argv[0]);
            for (int i = 2; i < argc; ++i)
                shifted.push_back(argv[i]);
            return fn(int(shifted.size()), shifted.data());
        };
        if (mode == "--server-daemon")
            return dispatchSubcommand(siem::fleet::runServerMain);
        if (mode == "--agent-daemon")
            return dispatchSubcommand(siem::fleet::runAgentMain);
        if (mode == "--ctl")
            return dispatchSubcommand(siem::fleet::runFleetCtlMain);
        if (mode == "--verify-update")
            return dispatchSubcommand(siem::fleet::runUpdateVerifyMain);
    }
    Application app(argc, argv);
    QCoreApplication::setApplicationName("Sentinel SIEM");
    QCoreApplication::setOrganizationName("Sentinel");
    QCoreApplication::setApplicationVersion("0.4.0");
    app.setStyle("Fusion");
    QFont font(QFontDatabase::families().contains("Google Sans") ? "Google Sans"
               : QFontDatabase::families().contains("Open Sans") ? "Open Sans"
                                                                 : "Segoe UI");
    font.setPixelSize(13);
    app.setFont(font);
    QSettings settings;
    QString languageError;
    const auto languageOverride =
        siem::LanguageManager::commandLineOverride(app.arguments(), &languageError);
    if (!languageError.isEmpty()) {
        std::fprintf(stderr, "%s\n", languageError.toUtf8().constData());
        return 2;
    }
    siem::LanguageManager languageManager;
    const auto languagePreference = languageOverride.isEmpty()
                                        ? siem::LanguageManager::storedPreference(settings)
                                        : languageOverride;
    languageManager.apply(app, languagePreference);
    QCommandLineParser parser;
    parser.setApplicationDescription(uiText(QT_TRANSLATE_NOOP(
        "Main", "Sentinel SIEM — нативная консоль центра безопасности")));
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addOption({"demo", uiText(QT_TRANSLATE_NOOP("Main", "Изолированный деморежим (без PostgreSQL)"))});
    parser.addOption({"connect-env", uiText(QT_TRANSLATE_NOOP(
                                         "Main", "Подключиться к PostgreSQL из SIEM_DB_* без диалога"))});
    parser.addOption({"fleet", uiText(QT_TRANSLATE_NOOP(
                                   "Main", "Подключиться к серверу управления парком ПК")),
                      "configuration.json"});
    parser.addOption({"fleet-connect", uiText(QT_TRANSLATE_NOOP(
                                           "Main", "Выбрать профиль подключения к серверу управления"))});
    parser.addOption({"setup", uiText(QT_TRANSLATE_NOOP(
                                   "Main", "Настроить роль этого компьютера и создать профили"))});
    parser.addOption({"server-daemon", "Run embedded main server daemon (--config server.json)"});
    parser.addOption({"agent-daemon", "Run embedded managed endpoint agent daemon (--config agent.json)"});
    parser.addOption({"ctl", "Run embedded fleet control CLI (--config console.json <method>)"});
    parser.addOption({"verify-update", "Run embedded signed release verification tool"});
    parser.addOption(
        {"language", uiText(QT_TRANSLATE_NOOP(
                         "Main", "Язык интерфейса: system, ru_RU, en_US или установленный пакет")),
         "locale"});
    parser.addOption({"smoke-test", uiText(QT_TRANSLATE_NOOP(
                                        "Main", "Проверить все страницы и завершить"))});
    parser.addOption({"screenshot", uiText(QT_TRANSLATE_NOOP(
                                        "Main", "Сохранить снимок окна и завершить")),
                      "file"});
    parser.addOption({"theme", uiText(QT_TRANSLATE_NOOP(
                                   "Main", "Акцент темы Glass: glass, coral, emerald, azure, amber или violet")),
                      "name"});
    parser.addOption({"no-engines", uiText(QT_TRANSLATE_NOOP(
                                        "Main", "Не подключаться к VPP и не запускать DPDK автоматически"))});
    parser.addOption({"page",
                      uiText(QT_TRANSLATE_NOOP(
                          "Main", "Открыть раздел: overview, alerts, incidents, events, assets, ngfw, "
                                  "antivirus, network, reports, settings")),
                      "name", "overview"});
    parser.process(app);
    qApp->setProperty("enginesDisabled", parser.isSet("no-engines"));
    const QStringList pageNames{"overview", "alerts",    "incidents", "events",  "assets",
                                "ngfw",     "antivirus", "network",   "reports", "settings"};
    const int initialPage = pageNames.indexOf(parser.value("page"));
    if (initialPage < 0)
        parser.showHelp(2);
    if (parser.isSet("theme")) {
        const auto val = parser.value("theme").trimmed().toLower();
        if (val != "glass" && !siem::accentNames().contains(val))
            parser.showHelp(2);
        qApp->setProperty("themeOverride", siem::normalizeAccent(val));
    }
    const auto theme = siem::normalizeAccent(
        parser.isSet("theme") ? parser.value("theme") : QSettings().value("ui/accent", "coral").toString());
    app.setPalette(siem::applicationPalette(theme));
    app.setStyleSheet(siem::applicationStyle(theme));
    const bool demo = parser.isSet("demo");
    QTemporaryDir demoDir;
    std::unique_ptr<siem::Store> store;
    try {
        QString automaticFleetProfile;
        const bool explicitMode = demo || parser.isSet("connect-env") || parser.isSet("fleet") ||
                                  parser.isSet("fleet-connect") || parser.isSet("smoke-test") ||
                                  parser.isSet("screenshot");
        const bool setupMissing = !settings.value("deployment/setupComplete", false).toBool();
        if (parser.isSet("setup") || (!explicitMode && setupMissing)) {
            siem::SetupWizard wizard(nullptr, languageManager.state().requestedLocale);
            if (wizard.exec() != QDialog::Accepted)
                return 0;
            const auto setup = wizard.deploymentSetup();
            const auto result = wizard.setupResult();
            siem::LanguageManager::storePreference(settings, result.language);
            languageManager.apply(app, result.language);
            settings.setValue("deployment/setupComplete", true);
            settings.setValue("deployment/role", roleKey(result.role));
            settings.setValue("deployment/profile", result.primaryConfiguration);
            if (result.role == siem::DeploymentRole::LocalConsole) {
                settings.setValue("db/host", setup.databaseHost);
                settings.setValue("db/port", setup.databasePort);
                settings.setValue("db/name", setup.databaseName);
                settings.setValue("db/user", setup.databaseUser);
            }
            bool serviceInstalled = !result.serviceInstallationRequired;
            if (result.serviceInstallationRequired) {
                const auto answer = QMessageBox::question(
                    nullptr, uiText(QT_TRANSLATE_NOOP("Main", "Установка службы Sentinel")),
                    uiText(QT_TRANSLATE_NOOP(
                        "Main", "Профиль готов. Проверить его и установить фоновую службу сейчас? "
                                "Операционная система запросит права администратора.")),
                    QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes);
                if (answer == QMessageBox::Yes) {
                    QString installError;
                    QApplication::setOverrideCursor(Qt::WaitCursor);
                    serviceInstalled = installService(setup, result, &installError);
                    QApplication::restoreOverrideCursor();
                    if (!serviceInstalled)
                        QMessageBox::critical(
                            nullptr,
                            uiText(QT_TRANSLATE_NOOP("Main", "Не удалось установить службу")),
                            installError);
                    else
                        QMessageBox::information(
                            nullptr, uiText(QT_TRANSLATE_NOOP("Main", "Sentinel настроен")),
                            uiText(QT_TRANSLATE_NOOP(
                                "Main", "Служба проверена, установлена и запущена.")));
                }
            }
            settings.setValue("deployment/serviceConfigured", serviceInstalled);
            settings.sync();
            if (result.role == siem::DeploymentRole::ManagedEndpoint)
                return runEndpointStatusDialog(nullptr, result.primaryConfiguration, serviceInstalled,
                                               result.language);
            if (result.role == siem::DeploymentRole::MainServer ||
                result.role == siem::DeploymentRole::OperatorConsole)
                automaticFleetProfile = result.consoleConfiguration;
        } else if (!explicitMode && settings.value("deployment/setupComplete").toBool()) {
            const auto role = settings.value("deployment/role").toString();
            const auto profile = settings.value("deployment/profile").toString();
            if ((role == "main" || role == "operator") && QFileInfo::exists(profile))
                automaticFleetProfile = profile;
            else if (role == "endpoint") {
                const bool configured =
                    settings.value("deployment/serviceConfigured", false).toBool();
                return runEndpointStatusDialog(nullptr, profile, configured,
                                               languageManager.state().effectiveLocale);
            }
        }
        if (parser.isSet("fleet") || parser.isSet("fleet-connect") ||
            !automaticFleetProfile.isEmpty()) {
            auto path = parser.isSet("fleet") ? parser.value("fleet") : automaticFleetProfile;
            if (path.isEmpty())
                path = QFileDialog::getOpenFileName(
                    nullptr,
                    uiText(QT_TRANSLATE_NOOP(
                        "Main", "Профиль подключения к серверу Sentinel")),
                    {}, "JSON (*.json)");
            if (path.isEmpty())
                return 0;
            siem::Window window(siem::fleet::readObject(path));
            window.show();
            if (parser.isSet("smoke-test")) {
                auto *timer = new QTimer(&window);
                int elapsed = 0;
                QObject::connect(timer, &QTimer::timeout, &window, [&] {
                    elapsed += 150;
                    if (window.authenticated()) {
                        timer->stop();
                        app.exit(window.smokeTest({}, initialPage) ? 0 : 3);
                    } else if (elapsed >= 10000) {
                        timer->stop();
                        app.exit(3);
                    }
                });
                timer->start(150);
            }
            return app.exec();
        }
        if (demo) {
            if (!demoDir.isValid())
                throw std::runtime_error("Cannot create demo directory");
            store = std::make_unique<siem::Store>(demoDir.filePath("demo.sqlite"));
            store->seedDemo();
        } else {
            siem::DatabaseConfig config;
            config.host =
                qEnvironmentVariable("SIEM_DB_HOST", settings.value("db/host", "127.0.0.1").toString());
            config.name =
                qEnvironmentVariable("SIEM_DB_NAME", settings.value("db/name", "sentinel").toString());
            config.user =
                qEnvironmentVariable("SIEM_DB_USER", settings.value("db/user", "sentinel").toString());
            config.port =
                qEnvironmentVariable("SIEM_DB_PORT", settings.value("db/port", 5432).toString()).toInt();
            config.password = qEnvironmentVariable("SIEM_DB_PASSWORD");
            if (parser.isSet("connect-env"))
                store = std::make_unique<siem::Store>(config);
            else {
                QDialog dialog;
                dialog.setWindowTitle("Sentinel SIEM · PostgreSQL");
                dialog.setMinimumWidth(510);
                auto *form = new QFormLayout(&dialog);
                form->setContentsMargins(28, 24, 28, 24);
                form->setSpacing(14);
                auto *title = new QLabel(uiText(QT_TRANSLATE_NOOP(
                    "Main", "Подключение к PostgreSQL")));
                title->setObjectName("title");
                form->addRow(title);
                auto *help = new QLabel(uiText(QT_TRANSLATE_NOOP(
                    "Main", "Укажите адрес сервера и данные учётной записи PostgreSQL.\nСобытия "
                            "и настройки будут храниться в выбранной базе.")));
                help->setObjectName("muted");
                help->setWordWrap(true);
                form->addRow(help);
                auto *host = new QLineEdit(config.host), *name = new QLineEdit(config.name),
                     *user = new QLineEdit(config.user), *password = new QLineEdit(config.password);
                password->setEchoMode(QLineEdit::Password);
                auto *port = new QSpinBox;
                port->setRange(1, 65535);
                port->setValue(config.port);
                form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Сервер")), host);
                form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Порт")), port);
                form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "База данных")), name);
                form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Пользователь")), user);
                form->addRow(uiText(QT_TRANSLATE_NOOP("Main", "Пароль")), password);
                auto *error = new QLabel;
                error->setWordWrap(true);
                error->setTextFormat(Qt::PlainText);
                error->setStyleSheet("color:#cf4d68");
                form->addRow(error);
                auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
                buttons->button(QDialogButtonBox::Ok)->setText(
                    uiText(QT_TRANSLATE_NOOP("Main", "Подключиться")));
                buttons->button(QDialogButtonBox::Ok)->setObjectName("primary");
                form->addRow(buttons);
                QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
                QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
                    config.host = host->text().trimmed();
                    config.name = name->text().trimmed();
                    config.user = user->text().trimmed();
                    config.port = port->value();
                    config.password = password->text();
                    QApplication::setOverrideCursor(Qt::WaitCursor);
                    try {
                        store = std::make_unique<siem::Store>(config);
                        QApplication::restoreOverrideCursor();
                        settings.setValue("db/host", config.host);
                        settings.setValue("db/port", config.port);
                        settings.setValue("db/name", config.name);
                        settings.setValue("db/user", config.user);
                        dialog.accept();
                    } catch (const std::exception &e) {
                        QApplication::restoreOverrideCursor();
                        error->setText(QString::fromUtf8(e.what()));
                    }
                });
                if (dialog.exec() != QDialog::Accepted)
                    return 0;
            }
            siem::Event e;
            e.source = "Sentinel";
            e.host = QHostInfo::localHostName();
            e.message = uiText(QT_TRANSLATE_NOOP("Main", "Консоль подключена к PostgreSQL"));
            store->ingest(e);
        }
        siem::Window window(*store, demo);
        window.show();
        window.navigate(initialPage);
        if (parser.isSet("smoke-test") || parser.isSet("screenshot"))
            QTimer::singleShot(parser.isSet("screenshot") ? 1800 : 400, &window, [&] {
                bool ok = window.smokeTest(parser.value("screenshot"), initialPage);
                app.exit(ok ? 0 : 3);
            });
        return app.exec();
    } catch (const std::exception &e) {
        if (parser.isSet("smoke-test") || parser.isSet("connect-env")) {
            std::fprintf(stderr, "%s\n", e.what());
            return 1;
        }
        QMessageBox::critical(nullptr,
                              uiText(QT_TRANSLATE_NOOP("Main", "Не удалось открыть SIEM")),
                              QString::fromUtf8(e.what()));
        return 1;
    }
}
