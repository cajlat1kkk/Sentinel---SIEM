#pragma once

#include <QJsonObject>
#include <QStringList>
#include <QWizard>

class QCheckBox;
class QComboBox;
class QGroupBox;
class QFormLayout;
class QLineEdit;
class QPlainTextEdit;
class QSpinBox;
class QWizardPage;

namespace siem {

enum class DeploymentRole {
    MainServer,
    ManagedEndpoint,
    OperatorConsole,
    LocalConsole,
};

// This structure intentionally contains paths to secrets, never secret contents.  It is
// returned to main() in memory and is not persisted in QSettings.
struct DeploymentSetup {
    DeploymentRole role = DeploymentRole::OperatorConsole;
    QString language = "ru_RU";
    QString outputDirectory;

    QString serverHost = "127.0.0.1";
    int serverPort = 7443;
    QString listenAddress = "0.0.0.0";

    QString caPath;
    QString certificatePath;
    QString privateKeyPath;
    QString operatorCaPath;
    QString operatorCertificatePath;
    QString operatorPrivateKeyPath;

    QString databaseHost = "127.0.0.1";
    int databasePort = 5432;
    QString databaseName = "sentinel";
    QString databaseUser = "sentinel";
    QString databasePasswordFile;
    int retentionDays = 90;
    bool radarEnabled = false;

    QString enrollmentTokenFile;
    QString stateDirectory;
    QStringList scanRoots;
    bool manageFirewall = false;
    bool collectSystem = true;
};

struct DeploymentSetupResult {
    DeploymentRole role = DeploymentRole::OperatorConsole;
    QString language;
    QString primaryConfiguration;
    QString serverConfiguration;
    QString consoleConfiguration;
    QString agentConfiguration;
    QString localConfiguration;
    QStringList generatedFiles;
    bool serviceInstallationRequired = false;
};

// Pure builders are public so configuration compatibility can be covered without driving GUI.
QJsonObject buildServerConfiguration(const DeploymentSetup &setup);
QJsonObject buildAgentConfiguration(const DeploymentSetup &setup);
QJsonObject buildConsoleConfiguration(const DeploymentSetup &setup);
QJsonObject buildLocalConsoleConfiguration(const DeploymentSetup &setup);

// Returns an empty string when the setup is valid.  Validation checks paths and field shape,
// but the role binaries still perform authoritative TLS/PostgreSQL validation before install.
QString validateDeploymentSetup(const DeploymentSetup &setup);
bool writeDeploymentSetup(const DeploymentSetup &setup, DeploymentSetupResult *result,
                          QString *error);

class SetupWizard final : public QWizard {
  public:
    explicit SetupWizard(QWidget *parent = nullptr, const QString &initialLanguage = {});

    DeploymentSetup deploymentSetup() const;
    DeploymentSetupResult setupResult() const { return result_; }

    // Used by the small row factories in the implementation; not part of persistence.
    void bindText(QObject *object, const QString &russian, const QString &english);
    void browseFile(QLineEdit *target, const QString &captionRu, const QString &captionEn);
    void browseDirectory(QLineEdit *target, const QString &captionRu, const QString &captionEn);

  protected:
    void accept() override;
    int nextId() const override;

  private:
    QWizardPage *welcomePage_ = nullptr;
    QWizardPage *connectionPage_ = nullptr;
    QWizardPage *identityPage_ = nullptr;
    QWizardPage *destinationPage_ = nullptr;
    QComboBox *language_ = nullptr;
    QComboBox *role_ = nullptr;
    QLineEdit *serverHost_ = nullptr;
    QSpinBox *serverPort_ = nullptr;
    QLineEdit *listenAddress_ = nullptr;
    QFormLayout *connectionForm_ = nullptr;
    QGroupBox *databaseGroup_ = nullptr;
    QFormLayout *databaseForm_ = nullptr;
    QWidget *databasePasswordRow_ = nullptr;
    QLineEdit *databaseHost_ = nullptr;
    QSpinBox *databasePort_ = nullptr;
    QLineEdit *databaseName_ = nullptr;
    QLineEdit *databaseUser_ = nullptr;
    QLineEdit *databasePasswordFile_ = nullptr;
    QSpinBox *retentionDays_ = nullptr;
    QCheckBox *radarEnabled_ = nullptr;
    QGroupBox *identityGroup_ = nullptr;
    QLineEdit *caPath_ = nullptr;
    QLineEdit *certificatePath_ = nullptr;
    QLineEdit *privateKeyPath_ = nullptr;
    QGroupBox *operatorIdentityGroup_ = nullptr;
    QLineEdit *operatorCaPath_ = nullptr;
    QLineEdit *operatorCertificatePath_ = nullptr;
    QLineEdit *operatorPrivateKeyPath_ = nullptr;
    QGroupBox *agentGroup_ = nullptr;
    QLineEdit *enrollmentTokenFile_ = nullptr;
    QLineEdit *stateDirectory_ = nullptr;
    QPlainTextEdit *scanRoots_ = nullptr;
    QCheckBox *manageFirewall_ = nullptr;
    QCheckBox *collectSystem_ = nullptr;
    QLineEdit *outputDirectory_ = nullptr;
    DeploymentSetupResult result_;

    QString text(const QString &russian, const QString &english) const;
    void retranslate();
    void updateRoleUi();
};

} // namespace siem
