#include "ui/language.h"

#include <QSettings>
#include <QTemporaryDir>
#include <QtTest>

using namespace siem;

class LanguageTests final : public QObject {
    Q_OBJECT

  private slots:
    void normalizesPreferencesAndSystemLocale() {
        QCOMPARE(LanguageManager::normalizePreference("auto"), QString("system"));
        QCOMPARE(LanguageManager::normalizePreference("ru"), QString("ru_RU"));
        QCOMPARE(LanguageManager::normalizePreference("en-US"), QString("en_US"));
        QCOMPARE(LanguageManager::requestedLocale("system", "en_GB"), QString("en_GB"));
        QCOMPARE(LanguageManager::requestedLocale("ru_RU", "en_US"), QString("ru_RU"));
    }

    void commandLineOverrideIsStrict() {
        QString error;
        QCOMPARE(LanguageManager::commandLineOverride({"sentinel-siem", "--language", "en"}, &error),
                 QString("en_US"));
        QVERIFY(error.isEmpty());
        QVERIFY(LanguageManager::commandLineOverride({"sentinel-siem", "--language"}, &error).isEmpty());
        QVERIFY(!error.isEmpty());
        QVERIFY(LanguageManager::commandLineOverride(
                    {"sentinel-siem", "--language=ru", "--language=en"}, &error)
                    .isEmpty());
        QVERIFY(error.contains("only be specified once"));
    }

    void settingsStoreOnlyThePreference() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings settings(directory.filePath("settings.ini"), QSettings::IniFormat);
        LanguageManager::storePreference(settings, "en");
        QCOMPARE(LanguageManager::storedPreference(settings), QString("en_US"));
        QCOMPARE(settings.allKeys(), QStringList{"ui/language"});
    }
};

QTEST_MAIN(LanguageTests)
#include "language_tests.moc"
