#pragma once

#include <QList>
#include <QObject>
#include <QStringList>
#include <QTranslator>

class QCoreApplication;
class QSettings;

namespace siem {

struct LanguageOption {
    QString preference;
    QString label;
};

struct LanguageState {
    QString preference;
    QString requestedLocale;
    QString effectiveLocale;
    QString applicationCatalog;
    bool applicationTranslationLoaded = false;
    bool qtTranslationLoaded = false;
    bool usedSourceLanguage = false;
    bool fellBack = false;
};

// Own one instance for the whole QApplication lifetime. Installing a translator
// after widgets exist sends LanguageChange events, but current handwritten
// widgets should still ask for a restart until they implement retranslateUi().
class LanguageManager final : public QObject {
    Q_OBJECT

  public:
    explicit LanguageManager(QObject *parent = nullptr);
    ~LanguageManager() override;

    static QString normalizePreference(const QString &preference);
    static QString commandLineOverride(const QStringList &arguments, QString *error = nullptr);
    static QString requestedLocale(const QString &preference, const QString &systemLocaleName);
    static QStringList localeCandidates(const QString &localeName);
    static QStringList translationDirectories();
    static QStringList discoveredLocales();
    static QList<LanguageOption> options(const QString &interfaceLocale = {});
    static QString storedPreference(const QSettings &settings);
    static void storePreference(QSettings &settings, const QString &preference);

    LanguageState apply(QCoreApplication &application, const QString &preference,
                        const QString &systemLocaleName = {});
    const LanguageState &state() const;

  signals:
    void languageChanged(const QString &localeName);

  private:
    QCoreApplication *application_ = nullptr;
    QTranslator applicationTranslator_;
    QTranslator qtTranslator_;
    LanguageState state_;

    void removeTranslators();
};

} // namespace siem
