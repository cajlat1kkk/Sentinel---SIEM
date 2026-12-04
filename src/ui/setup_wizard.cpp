#include "setup_wizard.h"
#include "maintenance_dialog.h"

#include <QAbstractButton>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHostAddress>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSpinBox>
#include <QStandardPaths>
#include <QVBoxLayout>
#include <QWizardPage>
#include <initializer_list>
#include <utility>

namespace siem {
namespace {

QString cleanPath(const QString &path) {
    return QDir::cleanPath(QFileInfo(path.trimmed()).absoluteFilePath());
}

QJsonObject databaseObject(const DeploymentSetup &setup, bool includePasswordFile) {
    QJsonObject database{{"host", setup.databaseHost.trimmed()},
                         {"port", setup.databasePort},
                         {"name", setup.databaseName.trimmed()},
                         {"user", setup.databaseUser.trimmed()}};
    if (includePasswordFile)
        database["password_file"] = cleanPath(setup.databasePasswordFile);
    return database;
}

QJsonObject identityObject(const QString &host, int port, const QString &ca,
                           const QString &certificate, const QString &privateKey) {
    return {{"host", host.trimmed()},
            {"port", port},
            {"ca", cleanPath(ca)},
            {"certificate", cleanPath(certificate)},
            {"private_key", cleanPath(privateKey)}};
}

bool validHost(const QString &value) {
    const auto host = value.trimmed();
    if (host.isEmpty() || host.contains('/') || host.contains(':') && !QHostAddress(host).isNull())
        return !QHostAddress(host).isNull();
    QHostAddress address;
    if (address.setAddress(host))
        return true;
    static const QRegularExpression dns(
        R"(^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$)");
    return dns.match(host).hasMatch();
}

QString invalidPrivateFile(const QString &path, const QString &name) {
    const QFileInfo info(path.trimmed());
    if (!info.isAbsolute())
        return name + " must use an absolute path";
    if (!info.isFile() || !info.isReadable())
        return name + " is not a readable file";
    return {};
}

bool writeJson(const QString &path, const QJsonObject &object, QString *error) {
    QSaveFile output(path);
    if (!output.open(QIODevice::WriteOnly)) {
        *error = output.errorString();
        return false;
    }
    if (!output.setPermissions(QFile::ReadOwner | QFile::WriteOwner)) {
        *error = QString("Cannot restrict permissions: %1").arg(path);
        return false;
    }
    const auto bytes = QJsonDocument(object).toJson(QJsonDocument::Indented);
    if (output.write(bytes) != bytes.size() || !output.commit()) {
        *error = output.errorString();
        return false;
    }
    return true;
}

QWidget *fileRow(SetupWizard *wizard, QLineEdit **field, const QString &captionRu,
                 const QString &captionEn) {
    auto *container = new QWidget;
    auto *layout = new QHBoxLayout(container);
    layout->setContentsMargins(0, 0, 0, 0);
    *field = new QLineEdit;
    auto *browse = new QPushButton("…");
    browse->setFixedWidth(36);
    layout->addWidget(*field, 1);
    layout->addWidget(browse);
    QObject::connect(browse, &QPushButton::clicked, wizard,
                     [wizard, field, captionRu, captionEn] {
                         wizard->browseFile(*field, captionRu, captionEn);
                     });
    return container;
}

QWidget *directoryRow(SetupWizard *wizard, QLineEdit **field, const QString &captionRu,
                      const QString &captionEn) {
    auto *container = new QWidget;
    auto *layout = new QHBoxLayout(container);
    layout->setContentsMargins(0, 0, 0, 0);
    *field = new QLineEdit;
    auto *browse = new QPushButton("…");
    browse->setFixedWidth(36);
    layout->addWidget(*field, 1);
    layout->addWidget(browse);
    QObject::connect(browse, &QPushButton::clicked, wizard,
                     [wizard, field, captionRu, captionEn] {
                         wizard->browseDirectory(*field, captionRu, captionEn);
                     });
    return container;
}

QLabel *formLabel(SetupWizard *wizard, const QString &russian, const QString &english) {
    auto *label = new QLabel;
    wizard->bindText(label, russian, english);
    return label;
}

} // namespace

QJsonObject buildServerConfiguration(const DeploymentSetup &setup) {
    return {{"listen", setup.listenAddress.trimmed()},
            {"port", setup.serverPort},
            {"metrics", QJsonObject{{"enabled", true},
                                    {"listen", "127.0.0.1"},
                                    {"port", 9108}}},
            {"ca", cleanPath(setup.caPath)},
            {"certificate", cleanPath(setup.certificatePath)},
            {"private_key", cleanPath(setup.privateKeyPath)},
            {"retention_days", setup.retentionDays},
            {"radar", QJsonObject{{"enabled", setup.radarEnabled}, {"listen", "127.0.0.1"}, {"port", 4740},
                                   {"exporter", "127.0.0.1"}, {"window_seconds", 60}, {"scan_ports", 30},
                                   {"scan_hosts", 10}, {"burst_bytes", 104857600}}},
            {"database", databaseObject(setup, true)}};
}

QJsonObject buildAgentConfiguration(const DeploymentSetup &setup) {
    QJsonArray roots;
    for (const auto &root : setup.scanRoots)
        roots.append(QDir::cleanPath(root.trimmed()));
    return {{"server", identityObject(setup.serverHost, setup.serverPort, setup.caPath,
                                      setup.certificatePath, setup.privateKeyPath)},
            {"state_dir", QDir::cleanPath(setup.stateDirectory.trimmed())},
            {"enrollment_token_file", cleanPath(setup.enrollmentTokenFile)},
            {"manage_firewall", setup.manageFirewall},
            {"collect_system", setup.collectSystem},
            {"syslog_port", 5514},
            {"queue_max_events", 100000},
            {"queue_max_mib", 256},
            {"scan_roots", roots}};
}

QJsonObject buildConsoleConfiguration(const DeploymentSetup &setup) {
    const bool main = setup.role == DeploymentRole::MainServer;
    return identityObject(setup.serverHost, setup.serverPort,
                          main ? setup.operatorCaPath : setup.caPath,
                          main ? setup.operatorCertificatePath : setup.certificatePath,
                          main ? setup.operatorPrivateKeyPath : setup.privateKeyPath);
}

QJsonObject buildLocalConsoleConfiguration(const DeploymentSetup &setup) {
    return {{"mode", "local-console"}, {"database", databaseObject(setup, false)}};
}

QString validateDeploymentSetup(const DeploymentSetup &setup) {
    const auto problem = [&](const QString &russian, const QString &english) {
        return setup.language == "en_US" ? english : russian;
    };
    if (setup.language != "ru_RU" && setup.language != "en_US")
        return "Unsupported UI language";
    const auto outputDirectory = QDir::cleanPath(setup.outputDirectory.trimmed());
    if (!QFileInfo(outputDirectory).isAbsolute())
        return problem("Каталог профилей должен быть задан абсолютным путём",
                       "Configuration directory must use an absolute path");
    if (outputDirectory == QDir::rootPath() || outputDirectory == QDir::cleanPath(QDir::homePath()))
        return problem("Выберите отдельный каталог профилей, а не корень файловой системы или домашний каталог",
                       "Choose a dedicated configuration subdirectory, not the filesystem root or home directory");
    if (setup.databasePort < 1 || setup.databasePort > 65535 || setup.serverPort < 1 ||
        setup.serverPort > 65535)
        return problem("Порт должен быть в диапазоне 1–65535",
                       "Port must be between 1 and 65535");

    const bool needsServer = setup.role != DeploymentRole::LocalConsole;
    if (needsServer && !validHost(setup.serverHost))
        return problem("Некорректное DNS-имя или IP главного сервера",
                       "Invalid server DNS name or IP address");

    const bool needsDatabase = setup.role == DeploymentRole::MainServer ||
                               setup.role == DeploymentRole::LocalConsole;
    if (needsDatabase) {
        if (!validHost(setup.databaseHost))
            return problem("Некорректное DNS-имя или IP PostgreSQL",
                           "Invalid PostgreSQL DNS name or IP address");
        if (setup.databaseName.trimmed().isEmpty() || setup.databaseUser.trimmed().isEmpty())
            return problem("Укажите базу данных и пользователя PostgreSQL",
                           "PostgreSQL database and user are required");
    }

    if (setup.role == DeploymentRole::LocalConsole)
        return {};

    for (const auto &[path, name] :
         std::initializer_list<std::pair<QString, QString>>{{setup.caPath, "CA certificate"},
                                                            {setup.certificatePath, "Certificate"},
                                                            {setup.privateKeyPath, "Private key"}}) {
        const auto error = invalidPrivateFile(path, name);
        if (!error.isEmpty())
            return problem("Не найден или недоступен обязательный файл: " + path, error);
    }

    if (setup.role == DeploymentRole::MainServer) {
        QHostAddress listen;
        if (!listen.setAddress(setup.listenAddress.trimmed()) || listen.isMulticast())
            return problem("Адрес приёма должен быть обычным IP-адресом (не multicast)",
                           "Server listen address must be a non-multicast IP address");
        const auto passwordError =
            invalidPrivateFile(setup.databasePasswordFile, "PostgreSQL password file");
        if (!passwordError.isEmpty())
            return problem("Не найден или недоступен файл пароля PostgreSQL", passwordError);
        for (const auto &[path, name] : std::initializer_list<std::pair<QString, QString>>{
                 {setup.operatorCaPath, "Operator CA certificate"},
                 {setup.operatorCertificatePath, "Operator certificate"},
                 {setup.operatorPrivateKeyPath, "Operator private key"}}) {
            const auto error = invalidPrivateFile(path, name);
            if (!error.isEmpty())
                return problem("Не найден или недоступен обязательный файл: " + path, error);
        }
        if (cleanPath(setup.certificatePath) == cleanPath(setup.operatorCertificatePath) ||
            cleanPath(setup.privateKeyPath) == cleanPath(setup.operatorPrivateKeyPath))
            return problem("Сервер и оператор должны использовать разные сертификаты и ключи",
                           "Server and operator must use different identities");
        if (setup.retentionDays < 1 || setup.retentionDays > 36500)
            return problem("Срок хранения должен быть в диапазоне 1–36500 дней",
                           "Retention must be between 1 and 36500 days");
    }

    if (setup.role == DeploymentRole::ManagedEndpoint) {
        const auto tokenError =
            invalidPrivateFile(setup.enrollmentTokenFile, "Enrollment token file");
        if (!tokenError.isEmpty())
            return problem("Не найден или недоступен файл одноразового кода", tokenError);
        const auto state = QDir::cleanPath(setup.stateDirectory.trimmed());
        if (!QFileInfo(state).isAbsolute() || state == QDir::rootPath())
            return problem("Каталог состояния агента должен быть абсолютным и не корневым",
                           "Agent state directory must be an absolute non-root path");
        if (setup.scanRoots.isEmpty())
            return problem("Укажите хотя бы один каталог антивирусной проверки",
                           "At least one antivirus scan root is required");
        for (const auto &root : setup.scanRoots)
            if (!QFileInfo(root.trimmed()).isAbsolute())
                return problem("Каталоги антивирусной проверки должны быть абсолютными",
                               "Antivirus scan roots must use absolute paths");
    }
    return {};
}

bool writeDeploymentSetup(const DeploymentSetup &setup, DeploymentSetupResult *result,
                          QString *error) {
    if (!result || !error)
        return false;
    *error = validateDeploymentSetup(setup);
    if (!error->isEmpty())
        return false;

    const auto output = QDir::cleanPath(setup.outputDirectory);
    if (!QDir().mkpath(output) ||
        !QFile::setPermissions(output, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner)) {
        *error = setup.language == "en_US"
                     ? QString("Cannot create a private configuration directory: %1").arg(output)
                     : QString("Не удалось создать приватный каталог профилей: %1").arg(output);
        return false;
    }
    DeploymentSetupResult generated;
    generated.role = setup.role;
    generated.language = setup.language;
    auto save = [&](const QString &name, const QJsonObject &object, QString *target) {
        const auto path = QDir(output).filePath(name);
        if (QFileInfo::exists(path)) {
            *error = setup.language == "en_US"
                         ? QString("Profile already exists: %1. Choose a new profile directory.").arg(path)
                         : QString("Профиль уже существует: %1. Выберите новый каталог профилей.").arg(path);
            return false;
        }
        if (!writeJson(path, object, error))
            return false;
        *target = path;
        generated.generatedFiles.append(path);
        return true;
    };

    switch (setup.role) {
    case DeploymentRole::MainServer:
        if (!save("server.json", buildServerConfiguration(setup),
                  &generated.serverConfiguration) ||
            !save("console.json", buildConsoleConfiguration(setup),
                  &generated.consoleConfiguration))
            return false;
        generated.primaryConfiguration = generated.consoleConfiguration;
        generated.serviceInstallationRequired = true;
        save("workstation.json",
             QJsonObject{{"role", "main"},
                         {"server_config", generated.serverConfiguration},
                         {"console_config", generated.consoleConfiguration},
                         {"primary_config", generated.consoleConfiguration}},
             &generated.localConfiguration);
        break;
    case DeploymentRole::ManagedEndpoint:
        if (!save("agent.json", buildAgentConfiguration(setup), &generated.agentConfiguration))
            return false;
        generated.primaryConfiguration = generated.agentConfiguration;
        generated.serviceInstallationRequired = true;
        save("workstation.json",
             QJsonObject{{"role", "endpoint"},
                         {"agent_config", generated.agentConfiguration},
                         {"primary_config", generated.agentConfiguration}},
             &generated.localConfiguration);
        break;
    case DeploymentRole::OperatorConsole:
        if (!save("console.json", buildConsoleConfiguration(setup),
                  &generated.consoleConfiguration))
            return false;
        generated.primaryConfiguration = generated.consoleConfiguration;
        break;
    case DeploymentRole::LocalConsole:
        if (!save("local-console.json", buildLocalConsoleConfiguration(setup),
                  &generated.localConfiguration))
            return false;
        generated.primaryConfiguration = generated.localConfiguration;
        break;
    }
    *result = generated;
    return true;
}

SetupWizard::SetupWizard(QWidget *parent, const QString &initialLanguage) : QWizard(parent) {
    setMinimumSize(720, 620);
    setOption(QWizard::NoBackButtonOnStartPage);

    welcomePage_ = new QWizardPage;
    auto *welcomeLayout = new QVBoxLayout(welcomePage_);
    auto *intro = new QLabel;
    intro->setWordWrap(true);
    bindText(intro,
             "Выберите роль этого компьютера. Мастер создаёт совместимые приватные профили, но "
             "не меняет службы, firewall, маршруты или PostgreSQL без отдельного подтверждения.",
             "Choose this computer's role. The wizard creates compatible private profiles, but "
             "does not change services, firewall, routes, or PostgreSQL without separate approval.");
    welcomeLayout->addWidget(intro);
    auto *welcomeForm = new QFormLayout;
    language_ = new QComboBox;
    language_->addItem("Русский", "ru_RU");
    language_->addItem("English", "en_US");
    const auto requested = initialLanguage.startsWith("en") ? "en_US" : "ru_RU";
    language_->setCurrentIndex(language_->findData(requested));
    role_ = new QComboBox;
    role_->addItem({}, int(DeploymentRole::MainServer));
    role_->addItem({}, int(DeploymentRole::ManagedEndpoint));
    welcomeForm->addRow(formLabel(this, "Язык", "Language"), language_);
    welcomeForm->addRow(formLabel(this, "Роль компьютера", "Computer role"), role_);
    welcomeLayout->addLayout(welcomeForm);
    auto *roleHelp = new QLabel;
    roleHelp->setWordWrap(true);
    bindText(roleHelp,
             "Единое приложение Sentinel SIEM настраивается в одну из двух ролей:\n"
             "• Главный компьютер (админ-панель) — сервер сбора, корреляции, SOAR и веб-/десктоп-управления всей сетью.\n"
             "• Управляемый компьютер — фоновый защитный агент (журналы, антивирус, NGFW и изоляция), подключающийся к главному компьютеру по mTLS.",
             "The single Sentinel SIEM application configures into one of two roles:\n"
             "• Main computer (admin panel) — central ingestion, correlation, SOAR, and management console for the whole LAN.\n"
             "• Managed computer — background endpoint sensor/agent (logs, AV, NGFW, containment) connecting to the main computer via mTLS.");
    welcomeLayout->addWidget(roleHelp);
    welcomeLayout->addStretch();
    addPage(welcomePage_);

    connectionPage_ = new QWizardPage;
    auto *connectionLayout = new QVBoxLayout(connectionPage_);
    connectionForm_ = new QFormLayout;
    serverHost_ = new QLineEdit("127.0.0.1");
    serverPort_ = new QSpinBox;
    serverPort_->setRange(1, 65535);
    serverPort_->setValue(7443);
    listenAddress_ = new QLineEdit("0.0.0.0");
    connectionForm_->addRow(formLabel(this, "Стабильный DNS или IP сервера", "Stable server DNS or IP"),
                            serverHost_);
    connectionForm_->addRow(formLabel(this, "Порт Fleet RPC", "Fleet RPC port"), serverPort_);
    connectionForm_->addRow(formLabel(this, "Адрес приёма подключений", "Listen address"),
                            listenAddress_);
    connectionLayout->addLayout(connectionForm_);

    databaseGroup_ = new QGroupBox;
    bindText(databaseGroup_, "PostgreSQL", "PostgreSQL");
    databaseForm_ = new QFormLayout(databaseGroup_);
    databaseHost_ = new QLineEdit("127.0.0.1");
    databasePort_ = new QSpinBox;
    databasePort_->setRange(1, 65535);
    databasePort_->setValue(5432);
    databaseName_ = new QLineEdit("sentinel");
    databaseUser_ = new QLineEdit("sentinel");
    databaseForm_->addRow(formLabel(this, "Сервер", "Host"), databaseHost_);
    databaseForm_->addRow(formLabel(this, "Порт", "Port"), databasePort_);
    databaseForm_->addRow(formLabel(this, "База данных", "Database"), databaseName_);
    databaseForm_->addRow(formLabel(this, "Пользователь", "User"), databaseUser_);
    databasePasswordRow_ = fileRow(this, &databasePasswordFile_,
                                   "Выберите файл пароля PostgreSQL",
                                   "Select PostgreSQL password file");
    if (auto *rowLayout = qobject_cast<QHBoxLayout *>(databasePasswordRow_->layout())) {
        auto *createPassBtn = new QPushButton;
        bindText(createPassBtn, "Создать…", "Create…");
        rowLayout->addWidget(createPassBtn);
        connect(createPassBtn, &QPushButton::clicked, this, [this] {
            bool ok = false;
            const QString pass = QInputDialog::getText(
                this, text("Пароль PostgreSQL", "PostgreSQL password"),
                text("Введите пароль пользователя PostgreSQL (будет сохранён в файл с правами 0600):",
                     "Enter PostgreSQL user password (saved to a 0600 private file):"),
                QLineEdit::Password, {}, &ok);
            if (!ok || pass.isEmpty())
                return;
            const QString defaultDir = outputDirectory_ && !outputDirectory_->text().trimmed().isEmpty()
                                           ? outputDirectory_->text().trimmed()
                                           : QDir::homePath();
            QDir().mkpath(defaultDir);
            const QString dest = QFileDialog::getSaveFileName(
                this, text("Сохранить файл пароля (0600)", "Save password file (0600)"),
                QDir(defaultDir).filePath("pgpass.txt"));
            if (dest.isEmpty())
                return;
            QSaveFile f(dest);
            if (!f.open(QIODevice::WriteOnly)) {
                QMessageBox::warning(this, text("Ошибка", "Error"), f.errorString());
                return;
            }
            f.write((pass + "\n").toUtf8());
            if (!f.commit()) {
                QMessageBox::warning(this, text("Ошибка", "Error"), f.errorString());
                return;
            }
            QFile::setPermissions(dest, QFile::ReadOwner | QFile::WriteOwner);
            databasePasswordFile_->setText(dest);
        });
    }
    databaseForm_->addRow(
        formLabel(this, "Файл пароля (только главный сервер)", "Password file (main server only)"),
        databasePasswordRow_);
    retentionDays_ = new QSpinBox;
    retentionDays_->setRange(1, 36500);
    retentionDays_->setValue(90);
    databaseForm_->addRow(formLabel(this, "Хранение событий, дней", "Event retention, days"),
                          retentionDays_);
    connectionLayout->addWidget(databaseGroup_);
    radarEnabled_ = new QCheckBox;
    bindText(radarEnabled_, "Включить сетевой радар (нужны VPP-экспортёр и SPAN/TAP)",
                            "Enable network radar (requires VPP exporter and SPAN/TAP)");
    connectionLayout->addWidget(radarEnabled_);
    connectionLayout->addStretch();
    addPage(connectionPage_);

    identityPage_ = new QWizardPage;
    auto *identityLayout = new QVBoxLayout(identityPage_);
    identityGroup_ = new QGroupBox;
    auto *identityForm = new QFormLayout(identityGroup_);
    identityForm->addRow(formLabel(this, "CA-сертификат", "CA certificate"),
                         fileRow(this, &caPath_, "Выберите CA-сертификат",
                                 "Select CA certificate"));
    identityForm->addRow(formLabel(this, "Сертификат", "Certificate"),
                         fileRow(this, &certificatePath_, "Выберите сертификат",
                                 "Select certificate"));
    identityForm->addRow(formLabel(this, "Закрытый ключ", "Private key"),
                         fileRow(this, &privateKeyPath_, "Выберите закрытый ключ",
                                 "Select private key"));
    identityLayout->addWidget(identityGroup_);

    operatorIdentityGroup_ = new QGroupBox;
    bindText(operatorIdentityGroup_, "Отдельная личность оператора", "Separate operator identity");
    auto *operatorForm = new QFormLayout(operatorIdentityGroup_);
    auto *issue = new QPushButton;
    bindText(issue, "Выпустить CA и сертификаты автоматически…", "Issue CA and certificates automatically…");
    operatorForm->addRow(issue);
    connect(issue, &QPushButton::clicked, this, [this] {
        MaintenanceDialog dialog(this, language_->currentData().toString(), serverHost_->text().trimmed());
        dialog.exec();
        const auto identities = dialog.issuedDeployment()["identities"].toObject();
        if (identities.isEmpty())
            return;
        const auto server = identities["server"].toObject();
        const auto op = identities["operator"].toObject();
        caPath_->setText(server["ca"].toString());
        certificatePath_->setText(server["certificate"].toString());
        privateKeyPath_->setText(server["private_key"].toString());
        operatorCaPath_->setText(op["ca"].toString());
        operatorCertificatePath_->setText(op["certificate"].toString());
        operatorPrivateKeyPath_->setText(op["private_key"].toString());
    });
    operatorForm->addRow(formLabel(this, "CA-сертификат", "CA certificate"),
                         fileRow(this, &operatorCaPath_, "Выберите CA-сертификат оператора",
                                 "Select operator CA certificate"));
    operatorForm->addRow(formLabel(this, "Сертификат оператора", "Operator certificate"),
                         fileRow(this, &operatorCertificatePath_, "Выберите сертификат оператора",
                                 "Select operator certificate"));
    operatorForm->addRow(formLabel(this, "Закрытый ключ оператора", "Operator private key"),
                         fileRow(this, &operatorPrivateKeyPath_, "Выберите ключ оператора",
                                 "Select operator private key"));
    identityLayout->addWidget(operatorIdentityGroup_);

    agentGroup_ = new QGroupBox;
    bindText(agentGroup_, "Параметры агента", "Agent settings");
    auto *agentForm = new QFormLayout(agentGroup_);
    agentForm->addRow(formLabel(this, "Файл одноразового кода", "One-time enrollment token file"),
                      fileRow(this, &enrollmentTokenFile_, "Выберите файл кода подключения",
                              "Select enrollment token file"));
    stateDirectory_ = new QLineEdit;
#ifdef Q_OS_WIN
    stateDirectory_->setText("C:/ProgramData/Sentinel/agent/state");
#else
    stateDirectory_->setText("/var/lib/sentinel-agent");
#endif
    agentForm->addRow(formLabel(this, "Каталог состояния службы", "Service state directory"),
                      stateDirectory_);
    scanRoots_ = new QPlainTextEdit;
    scanRoots_->setMaximumHeight(80);
#ifdef Q_OS_WIN
    scanRoots_->setPlainText("C:/Users");
#else
    scanRoots_->setPlainText("/home");
#endif
    agentForm->addRow(formLabel(this, "Каталоги проверки (по одному в строке)",
                                "Scan roots (one per line)"),
                      scanRoots_);
    manageFirewall_ = new QCheckBox;
    bindText(manageFirewall_, "Разрешить управление firewall после проверки политики",
             "Allow firewall management after policy review");
    collectSystem_ = new QCheckBox;
    collectSystem_->setChecked(true);
    bindText(collectSystem_, "Собирать системные журналы", "Collect system journals");
    agentForm->addRow(manageFirewall_);
    agentForm->addRow(collectSystem_);
    identityLayout->addWidget(agentGroup_);
    identityLayout->addStretch();
    addPage(identityPage_);

    destinationPage_ = new QWizardPage;
    auto *destinationLayout = new QVBoxLayout(destinationPage_);
    auto *destinationHelp = new QLabel;
    destinationHelp->setWordWrap(true);
    bindText(destinationHelp,
             "Профили будут записаны атомарно с правами только владельца. Закрытые ключи и пароль "
             "не копируются и не сохраняются в QSettings. После завершения приложение отдельно "
             "предложит проверить профиль и установить службу с повышением прав.",
             "Profiles are written atomically with owner-only permissions. Private keys and the "
             "password are not copied or stored in QSettings. After completion, the application "
             "will separately offer to validate the profile and install the service with elevation.");
    destinationLayout->addWidget(destinationHelp);
    auto *destinationForm = new QFormLayout;
    destinationForm->addRow(formLabel(this, "Приватный каталог профилей", "Private profile directory"),
                            directoryRow(this, &outputDirectory_, "Выберите каталог профилей",
                                         "Select profile directory"));
    auto base = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    if (base.isEmpty())
        base = QDir::homePath() + "/.config/Sentinel SIEM";
    outputDirectory_->setText(QDir(base).filePath("deployment"));
    destinationLayout->addLayout(destinationForm);
    destinationLayout->addStretch();
    addPage(destinationPage_);

    connect(language_, &QComboBox::currentIndexChanged, this, [this] { retranslate(); });
    connect(role_, &QComboBox::currentIndexChanged, this, [this] { updateRoleUi(); });
    retranslate();
    updateRoleUi();
}

QString SetupWizard::text(const QString &russian, const QString &english) const {
    return language_ && language_->currentData().toString() == "en_US" ? english : russian;
}

void SetupWizard::bindText(QObject *object, const QString &russian, const QString &english) {
    object->setProperty("siemTextRu", russian);
    object->setProperty("siemTextEn", english);
}

void SetupWizard::retranslate() {
    setWindowTitle(text("Настройка Sentinel SIEM", "Sentinel SIEM setup"));
    for (auto *object : findChildren<QObject *>()) {
        const auto russian = object->property("siemTextRu");
        if (!russian.isValid())
            continue;
        const auto translated = text(russian.toString(), object->property("siemTextEn").toString());
        if (auto *label = qobject_cast<QLabel *>(object))
            label->setText(translated);
        else if (auto *button = qobject_cast<QAbstractButton *>(object))
            button->setText(translated);
        else if (auto *group = qobject_cast<QGroupBox *>(object))
            group->setTitle(translated);
    }
    welcomePage_->setTitle(text("Роль и язык", "Role and language"));
    welcomePage_->setSubTitle(text("Первичная настройка этого компьютера",
                                   "Initial setup for this computer"));
    connectionPage_->setTitle(text("Подключение", "Connection"));
    connectionPage_->setSubTitle(text("Адрес главного сервера и хранилище",
                                      "Main server address and storage"));
    identityPage_->setTitle(text("Взаимный TLS", "Mutual TLS"));
    identityPage_->setSubTitle(text("У каждого сервера, оператора и компьютера свой сертификат",
                                    "Every server, operator, and computer has a unique certificate"));
    destinationPage_->setTitle(text("Сохранение профиля", "Save profile"));
    destinationPage_->setSubTitle(text("Секреты не записываются в настройки интерфейса",
                                       "Secrets are never written to UI settings"));
    role_->setItemText(0, text("Главный компьютер (админ-панель)", "Main computer (admin panel)"));
    role_->setItemText(1, text("Управляемый компьютер", "Managed computer"));
    setButtonText(QWizard::BackButton, text("Назад", "Back"));
    setButtonText(QWizard::NextButton, text("Далее", "Next"));
    setButtonText(QWizard::FinishButton, text("Создать профиль", "Create profile"));
    setButtonText(QWizard::CancelButton, text("Отмена", "Cancel"));
    updateRoleUi();
}

void SetupWizard::updateRoleUi() {
    const auto role = DeploymentRole(role_->currentData().toInt());
    const bool main = role == DeploymentRole::MainServer;
    const bool endpoint = role == DeploymentRole::ManagedEndpoint;
    const bool local = role == DeploymentRole::LocalConsole;
    serverHost_->setEnabled(!local);
    serverPort_->setEnabled(!local);
    connectionForm_->setRowVisible(listenAddress_, main);
    databaseGroup_->setVisible(main || local);
    radarEnabled_->setVisible(main);
    databaseForm_->setRowVisible(databasePasswordRow_, main);
    databaseForm_->setRowVisible(retentionDays_, main);
    identityGroup_->setVisible(!local);
    bindText(identityGroup_, main ? "Личность сервера" : endpoint ? "Личность компьютера"
                                                              : "Личность оператора",
             main ? "Server identity" : endpoint ? "Computer identity" : "Operator identity");
    identityGroup_->setTitle(text(identityGroup_->property("siemTextRu").toString(),
                                  identityGroup_->property("siemTextEn").toString()));
    operatorIdentityGroup_->setVisible(main);
    agentGroup_->setVisible(endpoint);
}

DeploymentSetup SetupWizard::deploymentSetup() const {
    DeploymentSetup setup;
    setup.role = DeploymentRole(role_->currentData().toInt());
    setup.language = language_->currentData().toString();
    setup.outputDirectory = outputDirectory_->text().trimmed();
    setup.serverHost = serverHost_->text().trimmed();
    setup.serverPort = serverPort_->value();
    setup.listenAddress = listenAddress_->text().trimmed();
    setup.caPath = caPath_->text().trimmed();
    setup.certificatePath = certificatePath_->text().trimmed();
    setup.privateKeyPath = privateKeyPath_->text().trimmed();
    setup.operatorCaPath = operatorCaPath_->text().trimmed();
    setup.operatorCertificatePath = operatorCertificatePath_->text().trimmed();
    setup.operatorPrivateKeyPath = operatorPrivateKeyPath_->text().trimmed();
    setup.databaseHost = databaseHost_->text().trimmed();
    setup.databasePort = databasePort_->value();
    setup.databaseName = databaseName_->text().trimmed();
    setup.databaseUser = databaseUser_->text().trimmed();
    setup.databasePasswordFile = databasePasswordFile_->text().trimmed();
    setup.retentionDays = retentionDays_->value();
    setup.radarEnabled = radarEnabled_->isChecked();
    setup.enrollmentTokenFile = enrollmentTokenFile_->text().trimmed();
    setup.stateDirectory = stateDirectory_->text().trimmed();
    setup.scanRoots = scanRoots_->toPlainText().split('\n', Qt::SkipEmptyParts);
    for (auto &root : setup.scanRoots)
        root = root.trimmed();
    setup.manageFirewall = manageFirewall_->isChecked();
    setup.collectSystem = collectSystem_->isChecked();
    return setup;
}

void SetupWizard::accept() {
    QString error;
    if (!writeDeploymentSetup(deploymentSetup(), &result_, &error)) {
        QMessageBox::critical(this, text("Не удалось создать профиль", "Cannot create profile"),
                              error);
        return;
    }
    QWizard::accept();
}

int SetupWizard::nextId() const {
    if (currentPage() == connectionPage_ &&
        DeploymentRole(role_->currentData().toInt()) == DeploymentRole::LocalConsole) {
        for (const auto id : pageIds())
            if (page(id) == destinationPage_)
                return id;
    }
    return QWizard::nextId();
}

void SetupWizard::browseFile(QLineEdit *target, const QString &captionRu,
                             const QString &captionEn) {
    const auto selected = QFileDialog::getOpenFileName(this, text(captionRu, captionEn),
                                                       QFileInfo(target->text()).absolutePath());
    if (!selected.isEmpty())
        target->setText(selected);
}

void SetupWizard::browseDirectory(QLineEdit *target, const QString &captionRu,
                                  const QString &captionEn) {
    const auto selected = QFileDialog::getExistingDirectory(this, text(captionRu, captionEn),
                                                            target->text());
    if (!selected.isEmpty())
        target->setText(selected);
}

} // namespace siem
