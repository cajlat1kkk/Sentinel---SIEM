#include "ui/setup_wizard.h"

#include <QComboBox>
#include <QFile>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QtTest>

using namespace siem;

namespace {
QString dummyFile(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write("test\n") < 0)
        return {};
    file.close();
    return path;
}
} // namespace

class SetupWizardTests : public QObject {
    Q_OBJECT
  private slots:
    void localProfileNeverStoresPassword() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        DeploymentSetup setup;
        setup.role = DeploymentRole::LocalConsole;
        setup.language = "en_US";
        setup.outputDirectory = directory.filePath("profiles");
        setup.databaseHost = "127.0.0.1";
        setup.databaseName = "sentinel";
        setup.databaseUser = "sentinel";
        setup.databasePasswordFile = directory.filePath("must-not-appear");
        QCOMPARE(validateDeploymentSetup(setup), QString());
        const auto database = buildLocalConsoleConfiguration(setup)["database"].toObject();
        QVERIFY(!database.contains("password"));
        QVERIFY(!database.contains("password_file"));
    }

    void refusesBroadConfigurationDirectory() {
        DeploymentSetup setup;
        setup.role = DeploymentRole::LocalConsole;
        setup.language = "en_US";
        setup.outputDirectory = QDir::rootPath();
        QVERIFY(validateDeploymentSetup(setup).contains("dedicated configuration subdirectory"));
        setup.outputDirectory = QDir::homePath();
        QVERIFY(validateDeploymentSetup(setup).contains("dedicated configuration subdirectory"));
    }

    void operatorProfileIsPrivateAndCompatible() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        DeploymentSetup setup;
        setup.role = DeploymentRole::OperatorConsole;
        setup.language = "en_US";
        setup.outputDirectory = directory.filePath("profiles");
        setup.serverHost = "siem.lan";
        setup.caPath = dummyFile(directory.filePath("ca.crt"));
        setup.certificatePath = dummyFile(directory.filePath("operator.crt"));
        setup.privateKeyPath = dummyFile(directory.filePath("operator.key"));
        DeploymentSetupResult result;
        QString error;
        QVERIFY2(writeDeploymentSetup(setup, &result, &error), qPrintable(error));
        QCOMPARE(result.primaryConfiguration, result.consoleConfiguration);
        QVERIFY(!result.serviceInstallationRequired);
        QFile profile(result.consoleConfiguration);
        QVERIFY(profile.open(QIODevice::ReadOnly));
        const auto object = QJsonDocument::fromJson(profile.readAll()).object();
        QCOMPARE(object["host"].toString(), QString("siem.lan"));
        QCOMPARE(object["port"].toInt(), 7443);
        QCOMPARE(object["certificate"].toString(), setup.certificatePath);
#ifndef Q_OS_WIN
        const auto permissions = QFileInfo(result.consoleConfiguration).permissions();
        QVERIFY(permissions.testFlag(QFile::ReadOwner));
        QVERIFY(permissions.testFlag(QFile::WriteOwner));
        QVERIFY(!(permissions & (QFile::ReadGroup | QFile::WriteGroup | QFile::ReadOther |
                                 QFile::WriteOther)));
#endif
    }

    void mainServerRequiresDifferentOperatorIdentity() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        DeploymentSetup setup;
        setup.role = DeploymentRole::MainServer;
        setup.language = "en_US";
        setup.outputDirectory = directory.filePath("profiles");
        setup.serverHost = "192.0.2.10";
        setup.caPath = dummyFile(directory.filePath("ca.crt"));
        setup.certificatePath = dummyFile(directory.filePath("server.crt"));
        setup.privateKeyPath = dummyFile(directory.filePath("server.key"));
        setup.operatorCaPath = setup.caPath;
        setup.operatorCertificatePath = setup.certificatePath;
        setup.operatorPrivateKeyPath = setup.privateKeyPath;
        setup.databasePasswordFile = dummyFile(directory.filePath("postgres-password"));
        QVERIFY(validateDeploymentSetup(setup).contains("different identities"));
    }

    void wizardExposesTwoUnifiedRoles() {
        SetupWizard wizard(nullptr, "ru_RU");
        const auto combos = wizard.findChildren<QComboBox *>();
        QComboBox *roleCombo = nullptr;
        for (auto *c : combos) {
            if (c->count() == 2 && c->itemData(0).metaType().id() == QMetaType::Int &&
                c->itemData(0).toInt() == int(DeploymentRole::MainServer)) {
                roleCombo = c;
                break;
            }
        }
        QVERIFY(roleCombo != nullptr);
        QCOMPARE(roleCombo->count(), 2);
        QCOMPARE(roleCombo->itemData(1).toInt(), int(DeploymentRole::ManagedEndpoint));
    }
};

QTEST_MAIN(SetupWizardTests)
#include "setup_wizard_tests.moc"
