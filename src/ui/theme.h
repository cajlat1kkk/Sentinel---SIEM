#pragma once
#include <QColor>
#include <QPalette>
#include <QString>
#include <QStringList>

namespace siem {
// Accepted names are glass, coral, emerald, azure, amber, and violet.
QStringList accentNames();
QString normalizeAccent(const QString &name);
QColor accentColor(const QString &accent = {});
QColor accentLightColor(const QString &accent = {});
QColor accentDarkColor(const QString &accent = {});
QString applicationStyle(const QString &accent = {}, int frostPercent = -1);
QString surfaceFrostStyle(const QString &accent = {}, int frostPercent = -1);
QPalette applicationPalette(const QString &accent = {});
} // namespace siem
