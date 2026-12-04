#include "language.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QLibraryInfo>
#include <QLocale>
#include <QRegularExpression>
#include <QSettings>
#include <QStandardPaths>

namespace siem {
namespace {
constexpr auto settingKey = "ui/language";
constexpr qint64 maximumCatalogBytes = 16 * 1024 * 1024;

QString canonicalLocale(const QString &value) {
    auto candidate = value.trimmed();
    candidate.replace('-', '_');
    if (candidate.compare("ru", Qt::CaseInsensitive) == 0)
        return "ru_RU";
    if (candidate.compare("en", Qt::CaseInsensitive) == 0)
        return "en_US";
    const QLocale locale(candidate);
    return locale.language() == QLocale::C ? QString{} : locale.name();
}

bool usableCatalog(const QString &path) {
    const QFileInfo info(path);
    return info.isFile() && info.isReadable() && info.size() > 0 && info.size() <= maximumCatalogBytes;
}

QString loadApplicationCatalog(QTranslator &translator, const QString &localeName) {
    for (const auto &directory : LanguageManager::translationDirectories()) {
        for (const auto &candidate : LanguageManager::localeCandidates(localeName)) {
            const auto path = QDir(directory).filePath("sentinel_" + candidate + ".qm");
            if (usableCatalog(path) && translator.load(path))
                return QFileInfo(path).absoluteFilePath();
        }
    }
    return {};
}

bool loadQtCatalog(QTranslator &translator, const QString &localeName) {
    const auto directory = QLibraryInfo::path(QLibraryInfo::TranslationsPath);
    for (const auto &candidate : LanguageManager::localeCandidates(localeName)) {
        if (translator.load("qtbase_" + candidate, directory) ||
            translator.load("qt_" + candidate, directory))
            return true;
    }
    return false;
}

QString optionLabel(const QString &preference, const QString &interfaceLocale) {
    const bool russian = interfaceLocale.startsWith("ru", Qt::CaseInsensitive);
    if (preference == "system")
        return russian ? QStringLiteral("Системный язык") : QStringLiteral("System language");
    if (preference == "ru_RU")
        return russian ? QStringLiteral("Русский") : QStringLiteral("Russian");
    if (preference == "en_US")
        return russian ? QStringLiteral("Английский") : QStringLiteral("English");
    const QLocale locale(preference);
    auto label = locale.nativeLanguageName();
    if (label.isEmpty())
        label = preference;
    const auto territory = locale.nativeTerritoryName();
    if (!territory.isEmpty())
        label += " (" + territory + ')';
    return label;
}
} // namespace

LanguageManager::LanguageManager(QObject *parent) : QObject(parent) {}

LanguageManager::~LanguageManager() {
    removeTranslators();
}

QString LanguageManager::normalizePreference(const QString &preference) {
    const auto trimmed = preference.trimmed();
    if (trimmed.isEmpty() || trimmed.compare("system", Qt::CaseInsensitive) == 0 ||
        trimmed.compare("auto", Qt::CaseInsensitive) == 0)
        return "system";
    return canonicalLocale(trimmed);
}

QString LanguageManager::commandLineOverride(const QStringList &arguments, QString *error) {
    if (error)
        error->clear();
    QString value;
    for (int i = 1; i < arguments.size(); ++i) {
        const auto argument = arguments.at(i);
        QString candidate;
        if (argument == "--language") {
            if (++i >= arguments.size()) {
                if (error)
                    *error = "--language requires system, ru_RU, en_US or an installed language pack";
                return {};
            }
            candidate = arguments.at(i);
        } else if (argument.startsWith("--language=")) {
            candidate = argument.mid(QStringLiteral("--language=").size());
        } else {
            continue;
        }
        if (candidate.trimmed().isEmpty()) {
            if (error)
                *error = "--language requires a non-empty value";
            return {};
        }
        if (!value.isEmpty()) {
            if (error)
                *error = "--language may only be specified once";
            return {};
        }
        value = normalizePreference(candidate);
        if (value.isEmpty()) {
            if (error)
                *error = "Invalid language: " + candidate;
            return {};
        }
    }
    return value;
}

QString LanguageManager::requestedLocale(const QString &preference, const QString &systemLocaleName) {
    const auto normalized = normalizePreference(preference);
    if (normalized.isEmpty())
        return "ru_RU";
    if (normalized != "system")
        return normalized;
    const auto system = canonicalLocale(systemLocaleName.isEmpty() ? QLocale::system().name()
                                                                   : systemLocaleName);
    return system.isEmpty() ? QStringLiteral("ru_RU") : system;
}

QStringList LanguageManager::localeCandidates(const QString &localeName) {
    const auto locale = canonicalLocale(localeName);
    if (locale.isEmpty())
        return {};
    QStringList candidates{locale};
    const auto separator = locale.indexOf('_');
    if (separator > 0)
        candidates << locale.left(separator);
    if (locale.startsWith("en_") && locale != "en_US")
        candidates << "en_US";
    candidates.removeDuplicates();
    return candidates;
}

QStringList LanguageManager::translationDirectories() {
    QStringList directories;
    const auto userData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (!userData.isEmpty())
        directories << QDir(userData).filePath("translations");
    if (QCoreApplication::instance()) {
        const QDir executable(QCoreApplication::applicationDirPath());
        directories << executable.filePath("translations")
                    << executable.filePath("../Resources/translations")
                    << executable.filePath("../share/sentinel-siem/translations");
    }
    directories << QStandardPaths::locateAll(QStandardPaths::GenericDataLocation,
                                             "sentinel-siem/translations",
                                             QStandardPaths::LocateDirectory);
    QStringList result;
    for (const auto &directory : directories) {
        const auto clean = QDir::cleanPath(directory);
        if (!clean.isEmpty() && !result.contains(clean))
            result << clean;
    }
    return result;
}

QStringList LanguageManager::discoveredLocales() {
    QStringList locales;
    const QRegularExpression catalogName(
        QStringLiteral("^sentinel_([A-Za-z]{2,3}(?:[_-][A-Za-z0-9]{2,8})*)\\.qm$"));
    for (const auto &directory : translationDirectories()) {
        const QDir dir(directory);
        for (const auto &name : dir.entryList({"sentinel_*.qm"}, QDir::Files | QDir::Readable)) {
            const auto match = catalogName.match(name);
            if (!match.hasMatch() || !usableCatalog(dir.filePath(name)))
                continue;
            const auto locale = canonicalLocale(match.captured(1));
            if (!locale.isEmpty() && !locales.contains(locale))
                locales << locale;
        }
    }
    locales.sort(Qt::CaseInsensitive);
    return locales;
}

QList<LanguageOption> LanguageManager::options(const QString &interfaceLocale) {
    const auto uiLocale = canonicalLocale(interfaceLocale.isEmpty() ? QLocale::system().name()
                                                                    : interfaceLocale);
    QStringList preferences{"system", "ru_RU", "en_US"};
    preferences << discoveredLocales();
    preferences.removeDuplicates();
    QList<LanguageOption> result;
    result.reserve(preferences.size());
    for (const auto &preference : preferences)
        result.push_back({preference, optionLabel(preference, uiLocale)});
    return result;
}

QString LanguageManager::storedPreference(const QSettings &settings) {
    const auto normalized = normalizePreference(settings.value(settingKey, "system").toString());
    return normalized.isEmpty() ? QStringLiteral("system") : normalized;
}

void LanguageManager::storePreference(QSettings &settings, const QString &preference) {
    const auto normalized = normalizePreference(preference);
    if (!normalized.isEmpty())
        settings.setValue(settingKey, normalized);
}

LanguageState LanguageManager::apply(QCoreApplication &application, const QString &preference,
                                     const QString &systemLocaleName) {
    removeTranslators();
    application_ = &application;
    state_ = {};
    state_.preference = normalizePreference(preference);
    if (state_.preference.isEmpty()) {
        state_.preference = "system";
        state_.fellBack = true;
    }
    state_.requestedLocale = requestedLocale(state_.preference, systemLocaleName);

    // Russian is the source language. Every other locale must have a valid app
    // catalog; otherwise keep the whole interface in Russian rather than mixing
    // untranslated app text with translated Qt controls.
    if (state_.requestedLocale.startsWith("ru", Qt::CaseInsensitive)) {
        state_.effectiveLocale = "ru_RU";
        state_.usedSourceLanguage = true;
    } else {
        state_.applicationCatalog =
            loadApplicationCatalog(applicationTranslator_, state_.requestedLocale);
        state_.applicationTranslationLoaded = !state_.applicationCatalog.isEmpty();
        if (state_.applicationTranslationLoaded)
            state_.effectiveLocale = state_.requestedLocale;
        else {
            state_.effectiveLocale = "ru_RU";
            state_.usedSourceLanguage = true;
            state_.fellBack = true;
        }
    }

    state_.qtTranslationLoaded = loadQtCatalog(qtTranslator_, state_.effectiveLocale);
    QLocale::setDefault(QLocale(state_.effectiveLocale));
    if (state_.qtTranslationLoaded)
        application.installTranslator(&qtTranslator_);
    if (state_.applicationTranslationLoaded)
        application.installTranslator(&applicationTranslator_);
    emit languageChanged(state_.effectiveLocale);
    return state_;
}

const LanguageState &LanguageManager::state() const {
    return state_;
}

void LanguageManager::removeTranslators() {
    if (!application_)
        return;
    application_->removeTranslator(&applicationTranslator_);
    application_->removeTranslator(&qtTranslator_);
    application_ = nullptr;
}

} // namespace siem
