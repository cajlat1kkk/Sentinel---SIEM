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
    const char *bg1;
    const char *bg2;
    const char *bg3;
    const char *bg4;
    const char *sb1;
    const char *sb2;
    const char *sb3;
    const char *sf1;
    const char *sf2;
    const char *dlgBg;
};

constexpr AccentSpec kAccents[] = {
    {"coral", "#E65C82", "#F08A86", "#B83E62", "rgba(230, 92, 130, 0.18)",
     "#444456", "#39394B", "#303040", "#282836",
     "rgba(56, 56, 72, 0.94)", "rgba(48, 48, 63, 0.96)", "rgba(41, 41, 55, 0.98)",
     "42, 42, 56", "37, 37, 50", "#303040"},
    {"emerald", "#56B89A", "#7FD4B8", "#3A8E74", "rgba(86, 184, 154, 0.18)",
     "#3B474B", "#323D42", "#2A3439", "#232C30",
     "rgba(48, 60, 64, 0.94)", "rgba(41, 52, 56, 0.96)", "rgba(35, 45, 49, 0.98)",
     "38, 48, 52", "33, 42, 46", "#2A3439"},
    {"azure", "#539BE6", "#7EB8F4", "#3977B8", "rgba(83, 155, 230, 0.18)",
     "#3D4457", "#333A4C", "#2A3040", "#232836",
     "rgba(50, 56, 74, 0.94)", "rgba(43, 49, 65, 0.96)", "rgba(37, 42, 56, 0.98)",
     "39, 44, 59", "34, 39, 52", "#2B3142"},
    {"amber", "#DCA05B", "#EAB980", "#B37B3C", "rgba(220, 160, 91, 0.18)",
     "#48424D", "#3D3842", "#322E37", "#29252E",
     "rgba(60, 55, 65, 0.94)", "rgba(51, 47, 56, 0.96)", "rgba(44, 40, 48, 0.98)",
     "46, 42, 51", "40, 36, 45", "#332F38"},
    {"violet", "#947AE6", "#B49DF2", "#7158BE", "rgba(148, 122, 230, 0.18)",
     "#454057", "#3A364B", "#302C40", "#272436",
     "rgba(57, 52, 74, 0.94)", "rgba(49, 45, 64, 0.96)", "rgba(42, 38, 56, 0.98)",
     "44, 40, 58", "38, 35, 51", "#312D41"},
};

const AccentSpec &findSpec(const QString &name) {
    const QString key = normalizeAccent(name);
    for (const auto &spec : kAccents)
        if (key == spec.name)
            return spec;
    return kAccents[0];
}
const QString &styleTemplate() {
    static const QString cached = []() -> QString {
        QFile base(":/style.qss");
        if (!base.open(QIODevice::ReadOnly))
            return {};
        return QString::fromUtf8(base.readAll());
    }();
    return cached;
}

void frostAlphas(int frostPercent, QString &boardA1, QString &boardA2, QString &cardAlpha) {
    const int frost = qBound(
        40, frostPercent >= 0 ? frostPercent : QSettings().value("ui/frost", 85).toInt(), 100);
    const double t = double(frost - 40) / 60.0;
    boardA1 = QString::number(0.84 + 0.14 * t, 'f', 2);
    boardA2 = QString::number(0.90 + 0.08 * t, 'f', 2);
    cardAlpha = QString::number(0.68 + 0.28 * t, 'f', 2);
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
    QString style = styleTemplate();
    if (style.isEmpty())
        return {};
    const auto &spec = findSpec(accent);
    QString boardA1, boardA2, cardAlpha;
    frostAlphas(frostPercent, boardA1, boardA2, cardAlpha);

    style.replace("__ACCENT__", spec.primary);
    style.replace("__ACCENT_LIGHT__", spec.light);
    style.replace("__ACCENT_DARK__", spec.dark);
    style.replace("__ACCENT_SOFT__", spec.soft);
    style.replace("__BG_1__", spec.bg1);
    style.replace("__BG_2__", spec.bg2);
    style.replace("__BG_3__", spec.bg3);
    style.replace("__BG_4__", spec.bg4);
    style.replace("__SB_1__", spec.sb1);
    style.replace("__SB_2__", spec.sb2);
    style.replace("__SB_3__", spec.sb3);
    style.replace("__SF_1__", spec.sf1);
    style.replace("__SF_2__", spec.sf2);
    style.replace("__DLG_BG__", spec.dlgBg);
    style.replace("__BOARD_A1__", boardA1);
    style.replace("__BOARD_A2__", boardA2);
    style.replace("__CARD_ALPHA__", cardAlpha);
    return style;
}

QString surfaceFrostStyle(const QString &accent, int frostPercent) {
    const auto &spec = findSpec(accent);
    QString boardA1, boardA2, cardAlpha;
    frostAlphas(frostPercent, boardA1, boardA2, cardAlpha);

    const QString sf1 = QString::fromLatin1(spec.sf1);
    const QString sf2 = QString::fromLatin1(spec.sf2);
    const QString boardGrad = QStringLiteral(
        "qlineargradient(x1: 0, y1: 0, x2: 1, y2: 1, stop: 0 rgba(%1, %2), stop: 1 rgba(%3, %4))")
                                  .arg(sf1, boardA1, sf2, boardA2);
    const QString cardGrad = QStringLiteral(
        "qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1, stop: 0 rgba(%1, %2), stop: 1 rgba(%3, %2))")
                                 .arg(sf1, cardAlpha, sf2);

    return QStringLiteral(
        "#surface { background: %1; border: 1px solid rgba(255, 255, 255, 0.06); "
        "border-top: 1px solid rgba(255, 255, 255, 0.10); border-radius: 14px; }\n"
        "#card, #kpiCard, #heroCard, #chartCard, #settingsCard, #metricCard { "
        "background: %2; border: 1px solid rgba(255, 255, 255, 0.075); border-radius: 16px; }\n"
        "QPushButton#kpiCardButton { background: %2; border: 1px solid rgba(255, 255, 255, 0.08); "
        "border-radius: 16px; min-height: 150px; text-align: left; padding: 0; }\n"
        "QPushButton#actionTile { background: %2; border: 1px solid rgba(255, 255, 255, 0.09); "
        "border-radius: 28px; min-height: 56px; max-height: 56px; text-align: left; padding: 0; }\n"
        "QPushButton#actionTile:hover, QPushButton#kpiCardButton:hover { "
        "background: rgba(56, 57, 77, 0.92); border: 1px solid rgba(255, 255, 255, 0.20); }\n")
        .arg(boardGrad, cardGrad);
}

QPalette applicationPalette(const QString &accent) {
    const QColor ac = accentColor(accent);
    QPalette p;
    p.setColor(QPalette::Window, QColor("#343445"));
    p.setColor(QPalette::WindowText, QColor("#ECEEF6"));
    p.setColor(QPalette::Base, QColor("#252534"));
    p.setColor(QPalette::AlternateBase, QColor("#2B2B3C"));
    p.setColor(QPalette::Text, QColor("#ECEEF6"));
    p.setColor(QPalette::Button, QColor("#343446"));
    p.setColor(QPalette::ButtonText, QColor("#ECEEF6"));
    p.setColor(QPalette::Highlight, ac);
    p.setColor(QPalette::HighlightedText, QColor("#FFFFFF"));
    p.setColor(QPalette::PlaceholderText, QColor("#7C7E96"));
    p.setColor(QPalette::ToolTipBase, QColor("#222230"));
    p.setColor(QPalette::ToolTipText, QColor("#ECEEF6"));
    p.setColor(QPalette::Link, accentLightColor(accent));
    p.setColor(QPalette::LinkVisited, ac);
    p.setColor(QPalette::Light, QColor("#48485E"));
    p.setColor(QPalette::Midlight, QColor("#3B3B4E"));
    p.setColor(QPalette::Mid, QColor("#303042"));
    p.setColor(QPalette::Dark, QColor("#21212E"));
    p.setColor(QPalette::Shadow, QColor("#181822"));
    for (const auto role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText})
        p.setColor(QPalette::Disabled, role, QColor("#6C6E85"));
    p.setColor(QPalette::Disabled, QPalette::Highlight, QColor("#3E3E52"));
    return p;
}
} // namespace siem
