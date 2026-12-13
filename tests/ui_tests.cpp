#include "core/store.h"
#include "ui/ngfw_page.h"
#include "ui/theme.h"
#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QJsonDocument>
#include <QLineEdit>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>
using namespace siem;
class UiTests : public QObject {
    Q_OBJECT
  private slots:
    void profilesPersistIndependently() {
        QTemporaryDir dir;
        Store store(dir.filePath("profiles.sqlite"));
        NgfwPage page(store, true);
        page.resize(1200, 760);
        page.show();
        auto *backend = page.findChild<QComboBox *>("ngfwBackend");
        auto *input = page.findChild<QComboBox *>("ngfwDefaultInput");
        auto *forward = page.findChild<QComboBox *>("ngfwDefaultForward");
        auto *save = page.findChild<QPushButton *>("ngfwSave");
        QVERIFY(backend && input && forward && save);
        backend->setCurrentIndex(backend->findData("linux"));
        input->setCurrentIndex(input->findData("drop"));
        save->click();
        auto linuxPolicy =
            QJsonDocument::fromJson(
                store.scalar("SELECT value FROM meta WHERE key='ngfw.linux.draft'").toString().toUtf8())
                .object();
        QCOMPARE(linuxPolicy["defaults"].toObject()["input"].toString(), QString("drop"));
        QVERIFY(!store.scalar("SELECT value FROM meta WHERE key='ngfw.linux.applied'").isValid());
        backend->setCurrentIndex(backend->findData("dpdk"));
        QVERIFY(!input->isEnabled());
        forward->setCurrentIndex(forward->findData("drop"));
        save->click();
        QCOMPARE(page.savedDpdkPolicy()["defaults"].toObject()["forward"].toString(), QString("drop"));
        QVERIFY(!page.savedDpdkPolicy()["stateful"].toBool());
        backend->setCurrentIndex(backend->findData("linux"));
        QCOMPARE(input->currentData().toString(), QString("drop"));
        QCOMPARE(forward->currentData().toString(), QString("accept"));
        NgfwPage restored(store, true);
        QCOMPARE(restored.savedDpdkPolicy()["defaults"].toObject()["forward"].toString(), QString("drop"));
    }
    void ruleEditorSavesActualPolicy() {
        QTemporaryDir dir;
        Store store(dir.filePath("rules.sqlite"));
        NgfwPage page(store, true);
        page.resize(1200, 760);
        page.show();
        auto *backend = page.findChild<QComboBox *>("ngfwBackend");
        backend->setCurrentIndex(backend->findData("linux"));
        bool edited = false;
        QTimer::singleShot(30, &page, [&] {
            auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
            if (!dialog)
                return;
            auto *name = dialog->findChild<QLineEdit *>("ngfwRuleName");
            auto *buttons = dialog->findChild<QDialogButtonBox *>();
            if (!name || !buttons) {
                dialog->reject();
                return;
            }
            name->setText("UI: блокировать TCP");
            buttons->button(QDialogButtonBox::Save)->click();
            edited = dialog->result() == QDialog::Accepted;
            if (!edited)
                dialog->reject();
        });
        page.findChild<QPushButton *>("ngfwAddRule")->click();
        QVERIFY(edited);
        QCOMPARE(page.findChild<QTableWidget *>("ngfwRules")->rowCount(), 1);
        page.findChild<QPushButton *>("ngfwSave")->click();
        const auto policy =
            QJsonDocument::fromJson(
                store.scalar("SELECT value FROM meta WHERE key='ngfw.linux.draft'").toString().toUtf8())
                .object();
        const auto rule = policy["rules"].toArray().first().toObject();
        QCOMPARE(rule["name"].toString(), QString("UI: блокировать TCP"));
        QCOMPARE(rule["action"].toString(), QString("drop"));
        QCOMPARE(rule["protocol"].toString(), QString("tcp"));
        QVERIFY(!page.hasUnsavedChanges());
    }
    void glassThemeIncludesNativeControlsAndAccents() {
        const auto palette = applicationPalette("coral");
        QVERIFY(palette.color(QPalette::Base).lightness() < 80);
        QVERIFY(palette.color(QPalette::Text).lightness() > 180);
        qApp->setPalette(palette);
        const QString emeraldStyle = applicationStyle("emerald", 90);
        qApp->setStyleSheet(emeraldStyle);
        QVERIFY(qApp->styleSheet().contains("#surface"));
        QVERIFY(qApp->styleSheet().contains("#sidebar"));
        QVERIFY(qApp->styleSheet().contains("#heroCard"));
        QVERIFY(qApp->styleSheet().contains(accentColor("emerald").name(), Qt::CaseInsensitive));
        const QString frostLow = surfaceFrostStyle("emerald", 60);
        const QString frostHigh = surfaceFrostStyle("emerald", 95);
        QVERIFY(frostLow.contains("#surface"));
        QVERIFY(frostLow.contains("QPushButton#kpiCardButton"));
        QVERIFY(frostLow.contains("QPushButton#actionTile"));
        QVERIFY(frostLow != frostHigh);
        QTemporaryDir dir;
        Store store(dir.filePath("glass.sqlite"));
        NgfwPage page(store, true);
        page.show();
        QVERIFY(page.findChild<QComboBox *>("ngfwBackend")->palette().color(QPalette::Text).lightness() > 180);
    }
    void activeResponseUiModeAllowlistAndUnblock() {
        QTemporaryDir dir;
        Store store(dir.filePath("ar_ui.sqlite"));
        NgfwPage page(store, true);
        page.resize(1200, 760);
        page.show();

        auto *modeCombo = page.findChild<QComboBox *>("arModeCombo");
        auto *blocksTable = page.findChild<QTableWidget *>("arBlocksTable");
        auto *allowTable = page.findChild<QTableWidget *>("arAllowlistTable");
        auto *unblockBtn = page.findChild<QPushButton *>("arUnblockBtn");
        QVERIFY(modeCombo && blocksTable && allowTable && unblockBtn);

        // Default mode is Audit-only; system allowlist rows are populated
        QCOMPARE(modeCombo->currentData().toString(), QString("audit"));
        QVERIFY(allowTable->rowCount() >= 4);

        // Toggle Audit -> Enforce through UI combo
        modeCombo->setCurrentIndex(modeCombo->findData("enforce"));
        QCOMPARE(store.activeResponseMode(), QString("enforce"));

        // Add custom management subnet to allowlist and verify protected IP cannot be blocked
        store.addAllowlistEntry("10.255.0.0/24", "SOC Mgmt", false, "ui-test");
        QVERIFY_EXCEPTION_THROWN(store.triggerIpBlock("10.255.0.10", 30, "test", 0, "ui-test", false),
                                 std::runtime_error);

        // Trigger active block on external attacker IP -> appears in UI table -> unblock button removes it
        store.triggerIpBlock("198.51.100.99", 30, "Bruteforce", 0, "ui-test", false);
        QCOMPARE(blocksTable->rowCount(), 1);
        blocksTable->selectRow(0);
        unblockBtn->click();
        QCOMPARE(blocksTable->rowCount(), 0);
    }
};
QTEST_MAIN(UiTests)
#include "ui_tests.moc"
