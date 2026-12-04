#include "theme.h"
#include <QFile>
#include <QSettings>

namespace siem {
namespace {
struct AccentSpec {
    const char *name;
    const char *primary;
    const char *light;
    const char *dark;
    const char *soft;
};

constexpr AccentSpec kAccents[] = {
    {"coral", "#e65c3d", "#f27859", "#c84428", "rgba(230, 92, 61, 0.16)"},
    {"emerald", "#22b573", "#3fd08e", "#168f58", "rgba(34, 181, 115, 0.16)"},
    {"azure", "#3b82f6", "#60a5fa", "#2563eb", "rgba(59, 130, 246, 0.16)"},
    {"amber", "#ea9a28", "#f6b44f", "#c87b14", "rgba(234, 154, 40, 0.18)"},
    {"violet", "#8b5cf6", "#a78bfa", "#6d28d9", "rgba(139, 92, 246, 0.16)"},
};

const AccentSpec &findSpec(const QString &name) {
    const QString key = normalizeAccent(name);
    for (const auto &spec : kAccents)
        if (key == spec.name)
            return spec;
    return kAccents[0];
}
} // namespace

QStringList accentNames() {
    return {"coral", "emerald", "azure", "amber", "violet"};
}

QString normalizeAccent(const QString &name) {
    const QString lower = name.trimmed().toLower();
    if (accentNames().contains(lower))
        return lower;
    if (lower == "glass" || lower.isEmpty()) {
        const QString saved = QSettings().value("ui/accent", "coral").toString().trimmed().toLower();
        return accentNames().contains(saved) ? saved : QString("coral");
    }
    return QString("coral");
}

QColor accentColor(const QString &accent) {
    return QColor(findSpec(accent).primary);
}

QColor accentLightColor(const QString &accent) {
    return QColor(findSpec(accent).light);
}

QColor accentDarkColor(const QString &accent) {
    return QColor(findSpec(accent).dark);
}

QString applicationStyle(const QString &accent, int frostPercent) {
    QFile base(":/style.qss");
    if (!base.open(QIODevice::ReadOnly))
        return {};
    const auto &spec = findSpec(accent);
    const int frost = qBound(
        40, frostPercent >= 0 ? frostPercent : QSettings().value("ui/frost", 85).toInt(), 100);
    const double t = double(frost - 40) / 60.0;
    const QString boardA1 = QString::number(0.66 + 0.24 * t, 'f', 2);
    const QString boardA2 = QString::number(0.74 + 0.21 * t, 'f', 2);
    const QString cardAlpha = QString::number(0.46 + 0.28 * t, 'f', 2);

    QString style = QString::fromUtf8(base.readAll());
    style.replace("__ACCENT__", spec.primary);
    style.replace("__ACCENT_LIGHT__", spec.light);
    style.replace("__ACCENT_DARK__", spec.dark);
    style.replace("__ACCENT_SOFT__", spec.soft);
    style.replace("__BOARD_A1__", boardA1);
    style.replace("__BOARD_A2__", boardA2);
    style.replace("__CARD_ALPHA__", cardAlpha);
    return style;
}

QPalette applicationPalette(const QString &accent) {
    const QColor ac = accentColor(accent);
    QPalette p;
    p.setColor(QPalette::Window, QColor("#dfd0c5"));
    p.setColor(QPalette::WindowText, QColor("#1b1614"));
    p.setColor(QPalette::Base, QColor("#faf5f1"));
    p.setColor(QPalette::AlternateBase, QColor("#f3ebe4"));
    p.setColor(QPalette::Text, QColor("#1b1614"));
    p.setColor(QPalette::Button, QColor("#f5ede7"));
    p.setColor(QPalette::ButtonText, QColor("#1b1614"));
    p.setColor(QPalette::Highlight, ac);
    p.setColor(QPalette::HighlightedText, QColor("#ffffff"));
    p.setColor(QPalette::PlaceholderText, QColor("#8a7970"));
    p.setColor(QPalette::ToolTipBase, QColor("#241d1a"));
    p.setColor(QPalette::ToolTipText, QColor("#ffffff"));
    p.setColor(QPalette::Link, accentDarkColor(accent));
    p.setColor(QPalette::LinkVisited, ac);
    p.setColor(QPalette::Light, QColor("#ffffff"));
    p.setColor(QPalette::Midlight, QColor("#f5ede7"));
    p.setColor(QPalette::Mid, QColor("#d9c8bd"));
    p.setColor(QPalette::Dark, QColor("#7c685e"));
    p.setColor(QPalette::Shadow, QColor("#382821"));
    for (const auto role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText})
        p.setColor(QPalette::Disabled, role, QColor("#9a8b83"));
    p.setColor(QPalette::Disabled, QPalette::Highlight, QColor("#d4c3b8"));
    return p;
}
} // namespace siem
