#include "visuals.h"
#include <QCoreApplication>
#include <QGuiApplication>
#include <QLocale>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <cmath>
#include <numbers>

namespace siem {
namespace {
// 96x34 architectural world continent dot-matrix silhouette
constexpr int kWorldRows = 34;
constexpr int kWorldCols = 96;
constexpr const char *kWorldDots[kWorldRows] = {
    "................................................................................................",
    ".............................##########.........................................................",
    "...........................##############.......................................................",
    ".........######..........#################.............#########.............##########.........",
    "......#############......################.........################......#####################...",
    "....###################...#############..........###################..########################..",
    "...#######################..#########...........###############################################.",
    "...########################..#######...........################################################.",
    "....########################..#####...........#########.#######################################.",
    "....#########################................##########..#####################################..",
    ".....########################...............###########..####################################...",
    "......######################...............############...##################################....",
    ".......####################................###########....#################################.....",
    "........#################..................##########......###############################......",
    ".........###############....................########.......##############################.......",
    "...........###########.....................##########.......############################........",
    ".............########.....................#############......###################..#####.........",
    "...............####......................###############.....#################.....###..........",
    "................####....................#################.....###############.......#...........",
    "..................#####................##################......#############....................",
    "...................########...........###################........#########......................",
    "....................###########.......#################..........######..##.....................",
    ".....................############.....################.............####...###...................",
    ".....................#############....###############..............###.....###..##..............",
    "......................############.....#############................#.......#####...............",
    ".......................###########......##########...........................###................",
    ".......................##########........########.............................#.................",
    "........................########..........#######..##...................#########...............",
    "........................#######............#####...##..................###########..............",
    ".........................#####..............###........................###########..............",
    ".........................####...........................................########................",
    ".........................###.............................................######.......##........",
    "..........................#...........................................................#.........",
    "................................................................................................",
};
} // namespace

ArcGaugeWidget::ArcGaugeWidget(QWidget *parent) : QWidget(parent) {
    setMinimumSize(140, 108);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
}

void ArcGaugeWidget::setValue(double percent, const QString &displayValue, bool trendUp) {
    percent_ = qBound(0.0, percent, 100.0);
    displayValue_ = displayValue;
    trendUp_ = trendUp;
    update();
}

void ArcGaugeWidget::setSubtitle(const QString &subtitle) {
    subtitle_ = subtitle;
    update();
}

void ArcGaugeWidget::setAccentColor(const QColor &color) {
    if (color.isValid()) {
        accentColor_ = color;
        update();
    }
}

void ArcGaugeWidget::paintEvent(QPaintEvent *) {
    if (width() < 50 || height() < 40)
        return;
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    const double w = width();
    const double h = height();
    const double radius = qMin(w / 2.0 - 16.0, h - 22.0);
    if (radius <= 15.0)
        return;

    const QPointF center(w / 2.0, h - 14.0);
    const QRectF arcRect(center.x() - radius, center.y() - radius, radius * 2.0, radius * 2.0);

    for (int i = 0; i <= 24; ++i) {
        const double angle = std::numbers::pi - (double(i) / 24.0) * std::numbers::pi;
        const double r1 = radius + 5.0;
        const double r2 = radius + (i % 6 == 0 ? 9.0 : 7.0);
        p.setPen(QPen(QColor(236, 238, 246, i % 6 == 0 ? 75 : 32), 1.0));
        p.drawLine(QPointF(center.x() + r1 * std::cos(angle), center.y() - r1 * std::sin(angle)),
                   QPointF(center.x() + r2 * std::cos(angle), center.y() - r2 * std::sin(angle)));
    }

    p.setPen(QPen(QColor(255, 255, 255, 28), 4.0, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(arcRect, 0, 180 * 16);

    const double ratio = qBound(0.0, percent_ / 100.0, 1.0);
    if (ratio > 0.001) {
        p.setPen(QPen(accentColor_, 4.5, Qt::SolidLine, Qt::RoundCap));
        p.drawArc(arcRect, 180 * 16, -qRound(ratio * 180 * 16));

        const double tipAngle = std::numbers::pi - ratio * std::numbers::pi;
        const QPointF tip(center.x() + radius * std::cos(tipAngle),
                          center.y() - radius * std::sin(tipAngle));
        p.setPen(QPen(QColor("#ECEEF6"), 2.0));
        p.setBrush(accentColor_);
        p.drawEllipse(tip, 4.5, 4.5);
    }

    QString text = displayValue_;
    if (text.isEmpty())
        text = QString("%1 %2%").arg(trendUp_ ? "↗" : "↘").arg(QString::number(percent_, 'f', 1));

    auto font = p.font();
    font.setPixelSize(qBound(18, int(radius * 0.40), 30));
    font.setWeight(QFont::Bold);
    p.setFont(font);
    p.setPen(QColor("#ECEEF6"));
    p.drawText(QRectF(center.x() - radius, center.y() - radius * 0.56, radius * 2.0, radius * 0.48),
               Qt::AlignCenter, text);

    if (!subtitle_.isEmpty()) {
        font.setPixelSize(10);
        font.setWeight(QFont::Normal);
        p.setFont(font);
        p.setPen(QColor("#8C8EA6"));
        p.drawText(QRectF(center.x() - radius, center.y() - radius * 0.16, radius * 2.0, 16),
                   Qt::AlignCenter, subtitle_);
    }
}

GaugeWidget::GaugeWidget(QWidget *parent) : QWidget(parent) {
    setMinimumSize(164, 164);
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    setAccessibleName(
        QCoreApplication::translate("Visuals", "Доля событий высокого и критического приоритета"));
}

void GaugeWidget::setValues(qint64 total, qint64 high) {
    total_ = qMax(qint64(0), total);
    high_ = qBound(qint64(0), high, total_);
    setToolTip(
        QString(QCoreApplication::translate("Visuals", "Высокий и критический приоритет: %1 из %2 событий"))
            .arg(QLocale().toString(high_), QLocale().toString(total_)));
    update();
}

void GaugeWidget::setAccentColor(const QColor &color) {
    if (color.isValid()) {
        accentColor_ = color;
        update();
    }
}

void GaugeWidget::paintEvent(QPaintEvent *) {
    if (width() < 50 || height() < 50)
        return;
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    const double size = qMin(width(), height());
    const double thickness = qBound(6.0, size / 20.0, 9.0);
    const double radius = (size - thickness) / 2.0 - 18.0;
    if (radius <= 14.0)
        return;
    const QPointF center(width() / 2.0, height() / 2.0);
    const QRectF arc(center.x() - radius, center.y() - radius, radius * 2.0, radius * 2.0);
    const double ratio = total_ > 0 ? qBound(0.0, 1.0 - double(high_) / double(total_), 1.0) : 0.96;

    p.setPen(QPen(QColor(255, 255, 255, 28), thickness, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(arc, 0, 360 * 16);

    if (ratio > 0.001) {
        p.setPen(QPen(accentColor_, thickness, Qt::SolidLine, Qt::RoundCap));
        p.drawArc(arc, 90 * 16, -qRound(ratio * 360 * 16));
    }

    auto font = p.font();
    font.setPixelSize(qBound(22, int(radius * 0.56), 32));
    font.setWeight(QFont::Bold);
    p.setFont(font);
    p.setPen(QColor("#ECEEF6"));
    p.drawText(QRectF(center.x() - radius, center.y() - radius * 0.44, radius * 2.0, radius * 0.66),
               Qt::AlignCenter, QString::number(qRound(ratio * 100)) + "%");

    font.setPixelSize(11);
    font.setWeight(QFont::Medium);
    p.setFont(font);
    p.setPen(QColor("#8C8EA6"));
    p.drawText(QRectF(center.x() - radius, center.y() + radius * 0.16, radius * 2.0, 18),
               Qt::AlignCenter,
               total_ ? QCoreApplication::translate("Visuals", "защищено")
                      : QCoreApplication::translate("Visuals", "в норме"));
}

NetworkMapWidget::NetworkMapWidget(QWidget *parent) : QWidget(parent) {
    setMinimumSize(130, 120);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    setAccessibleName(QCoreApplication::translate("Visuals", "Узлы в инвентаризации"));
}

void NetworkMapWidget::setNodeCount(int count) {
    count_ = qMax(0, count);
    setAccessibleDescription(
        QString(QCoreApplication::translate("Visuals", "Учтено узлов: %1. Схематическая иллюстрация сети."))
            .arg(count_));
    setToolTip(QString(QCoreApplication::translate(
                           "Visuals", "В инвентаризации: %1 узлов. Схематическая иллюстрация сети."))
                   .arg(count_));
    update();
}

void NetworkMapWidget::setAccentColor(const QColor &color) {
    if (color.isValid()) {
        accentColor_ = color;
        update();
    }
}

void NetworkMapWidget::paintEvent(QPaintEvent *) {
    if (width() < 20 || height() < 20)
        return;
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const double w = width(), h = height();
    const QPointF hub(w * 0.59, h * 0.38);
    const QVector<QPointF> nodes = {{w * 0.12, h * 0.23},
                                    {w * 0.22, h * 0.60},
                                    {w * 0.86, h * 0.14},
                                    {w * 0.93, h * 0.64},
                                    {w * 0.43, h * 0.82}};
    p.setPen(QPen(QColor(236, 238, 246, 36), 2.0));
    for (const auto &node : nodes) {
        QPainterPath connection;
        connection.moveTo(hub);
        const double middle = (hub.x() + node.x()) / 2.0;
        connection.cubicTo(QPointF(middle, hub.y()), QPointF(middle, node.y()), node);
        p.drawPath(connection);
    }
    for (const auto &node : nodes) {
        p.setPen(QPen(QColor(236, 238, 246, 50), 1.0));
        p.setBrush(QColor("#2E2E3E"));
        p.drawEllipse(node, 6, 6);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor("#8C8EA6"));
        p.drawEllipse(node, 2, 2);
    }
    QColor soft = accentColor_;
    soft.setAlpha(45);
    p.setPen(Qt::NoPen);
    p.setBrush(soft);
    p.drawEllipse(hub, 28, 28);
    p.setBrush(accentColor_);
    p.drawEllipse(hub, 18, 18);
    p.setPen(QPen(QColor("#ffffff"), 1.4, Qt::SolidLine, Qt::RoundCap));
    p.setBrush(Qt::NoBrush);
    p.drawRoundedRect(QRectF(hub.x() - 6, hub.y() - 7, 12, 14), 2, 2);
    p.drawLine(QPointF(hub.x() - 3, hub.y() - 2), QPointF(hub.x() + 3, hub.y() - 2));
    p.drawLine(QPointF(hub.x() - 3, hub.y() + 3), QPointF(hub.x() + 1, hub.y() + 3));
}

SparklineWidget::SparklineWidget(QWidget *parent) : QWidget(parent) {
    setMinimumSize(70, 28);
    setMaximumHeight(36);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
}

void SparklineWidget::setTone(const QString &tone) {
    tone_ = tone;
    update();
}

void SparklineWidget::setAccentColor(const QColor &color) {
    if (color.isValid()) {
        accentColor_ = color;
        update();
    }
}

void SparklineWidget::setValues(const QList<double> &values) {
    values_ = values;
    update();
}

void SparklineWidget::paintEvent(QPaintEvent *) {
    if (width() < 20 || height() < 10)
        return;
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    QList<double> pts = values_;
    if (pts.size() < 2) {
        if (tone_ == "white")
            pts = {18, 13, 21, 16, 24, 15, 22, 19};
        else if (tone_ == "emerald")
            pts = {11, 14, 13, 18, 17, 22, 24, 28};
        else
            pts = {10, 15, 13, 20, 18, 24, 22, 27};
    }

    double minVal = pts[0], maxVal = pts[0];
    for (double v : pts) {
        minVal = qMin(minVal, v);
        maxVal = qMax(maxVal, v);
    }
    if (qFuzzyCompare(minVal, maxVal))
        maxVal = minVal + 1.0;

    const double padX = 4.0;
    const double padY = 5.0;
    const double plotW = width() - 2.0 * padX;
    const double plotH = height() - 2.0 * padY;
    const int n = int(pts.size());

    QVector<QPointF> points;
    points.reserve(n);
    for (int i = 0; i < n; ++i) {
        const double x = padX + (double(i) / (n - 1)) * plotW;
        const double norm = (pts[i] - minVal) / (maxVal - minVal);
        const double y = padY + (1.0 - norm) * plotH;
        points.append(QPointF(x, y));
    }

    QPainterPath line;
    line.moveTo(points[0]);
    for (int i = 1; i < n; ++i) {
        const auto p0 = points[i - 1], p1 = points[i];
        const double midX = (p0.x() + p1.x()) / 2.0;
        line.cubicTo(QPointF(midX, p0.y()), QPointF(midX, p1.y()), p1);
    }

    QPainterPath fill = line;
    fill.lineTo(points.last().x(), height());
    fill.lineTo(points.first().x(), height());
    fill.closeSubpath();

    const QColor baseColor = tone_ == "white"   ? QColor("#ECEEF6")
                           : tone_ == "emerald" ? QColor("#56B89A")
                                                : accentColor_;
    QLinearGradient grad(0, padY, 0, height());
    grad.setColorAt(0, QColor(baseColor.red(), baseColor.green(), baseColor.blue(), 68));
    grad.setColorAt(1, QColor(baseColor.red(), baseColor.green(), baseColor.blue(), 0));
    p.fillPath(fill, grad);

    p.setPen(QPen(baseColor, 2.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p.drawPath(line);

    p.setPen(QPen(QColor("#262635"), 1.8));
    p.setBrush(baseColor);
    p.drawEllipse(points.last(), 3.2, 3.2);
}

// =========================================================================
// Interactive Perimeter World Map (telemetry arcs, hover HUD, filter, zoom)
// =========================================================================
WorldThreatMapWidget::WorldThreatMapWidget(QWidget *parent) : QWidget(parent) {
    setMinimumHeight(205);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    setMouseTracking(true);
    setAccessibleName(QCoreApplication::translate("Visuals", "Карта периметра и источников угроз"));

    animTimer_.setInterval(50);
    connect(&animTimer_, &QTimer::timeout, this, [this] {
        if (!isVisible() || visibleRegion().isEmpty())
            return;
        if (auto *win = window(); win && !win->isActiveWindow())
            return;
        phase_ += 0.016;
        if (phase_ >= 1.0)
            phase_ -= 1.0;
        update();
    });
}

void WorldThreatMapWidget::showEvent(QShowEvent *e) {
    QWidget::showEvent(e);
    if (QGuiApplication::platformName() != QLatin1String("offscreen"))
        animTimer_.start();
}

void WorldThreatMapWidget::hideEvent(QHideEvent *e) {
    animTimer_.stop();
    QWidget::hideEvent(e);
}

void WorldThreatMapWidget::setStats(qint64 events, int hosts, qint64 incidents,
                                    const QString &eventsLabel, const QString &hostsLabel,
                                    const QString &incidentsLabel) {
    const QLocale loc;
    QList<PerimeterNode> fallback;
    fallback.append({"flows", "flows", eventsLabel, loc.toString(qMax(qint64(0), events)),
                     QCoreApplication::translate("Visuals", "Входящие события и потоки датчиков"),
                     QCoreApplication::translate("Visuals", "Нажмите для перехода →"), QString(),
                     0.17, 0.42, QColor("#58A8F5"), 3, true});
    fallback.append({"core", "core", QCoreApplication::translate("Visuals", "Центр защиты SOC"),
                     QStringLiteral("SOC"),
                     QCoreApplication::translate("Visuals", "Правила Sigma и корреляция"),
                     QCoreApplication::translate("Visuals", "Нажмите для перехода →"), QString(),
                     0.44, 0.62, QColor("#56C6A4"), 5, false});
    fallback.append({"hosts", "hosts", hostsLabel, loc.toString(qMax(0, hosts)),
                     QCoreApplication::translate("Visuals", "Инвентаризация управляемых узлов"),
                     QCoreApplication::translate("Visuals", "Нажмите для перехода →"), QString(),
                     0.53, 0.22, QColor("#9D82F0"), 4, false});
    fallback.append({"threats", "threats", incidentsLabel, loc.toString(qMax(qint64(0), incidents)),
                     QCoreApplication::translate("Visuals", "Активные инциденты безопасности"),
                     QCoreApplication::translate("Visuals", "Нажмите для перехода →"), QString(),
                     0.76, 0.40, QColor("#F2668B"), 2, incidents > 0});
    nodes_ = fallback;
    update();
}

void WorldThreatMapWidget::setNodes(const QList<PerimeterNode> &nodes) {
    nodes_ = nodes;
    if (hoverIndex_ >= nodes_.size())
        hoverIndex_ = -1;
    update();
}

void WorldThreatMapWidget::setCategoryFilter(const QString &category) {
    const QString next = category.isEmpty() ? QStringLiteral("all") : category;
    if (filter_ == next)
        return;
    filter_ = next;
    update();
}

void WorldThreatMapWidget::setAccentColor(const QColor &color) {
    if (color.isValid() && accentColor_ != color) {
        accentColor_ = color;
        backdropCache_ = QPixmap();
        update();
    }
}

void WorldThreatMapWidget::zoomIn() {
    zoom_ = qMin(1.80, zoom_ + 0.22);
    update();
}

void WorldThreatMapWidget::zoomOut() {
    zoom_ = qMax(1.0, zoom_ - 0.22);
    if (qFuzzyCompare(zoom_, 1.0))
        panNorm_ = QPointF(0.0, 0.0);
    update();
}

void WorldThreatMapWidget::resetView() {
    zoom_ = 1.0;
    panNorm_ = QPointF(0.0, 0.0);
    update();
}

WorldThreatMapWidget::MapGeom WorldThreatMapWidget::computeGeom() const {
    const double padX = 28.0;
    const double padTop = 8.0;
    const double padBot = 28.0;
    const double availW = qMax(120.0, width() - 2.0 * padX);
    const double availH = qMax(80.0, height() - padTop - padBot);

    double pitchY = (availH / double(kWorldRows - 1)) * zoom_;
    const double pitchX = qMin((availW * 0.86) / double(kWorldCols - 1) * zoom_, pitchY * 1.48);
    pitchY = qMin(pitchY, pitchX * 0.86);
    const double mapW = pitchX * (kWorldCols - 1);
    const double mapH = pitchY * (kWorldRows - 1);
    const double originX = (width() - mapW) / 2.0 + panNorm_.x() * width();
    const double originY = padTop + (availH - mapH) / 2.0 + panNorm_.y() * height();
    const double dotR = qBound(1.2, qMin(pitchX, pitchY) * 0.23, 2.5);
    return {originX, originY, mapW, mapH, pitchX, pitchY, dotR};
}

QPointF WorldThreatMapWidget::nodeScreenPos(const PerimeterNode &node, const MapGeom &g) const {
    return QPointF(g.originX + node.rx * g.mapW, g.originY + node.ry * g.mapH);
}

bool WorldThreatMapWidget::nodeMatchesFilter(const PerimeterNode &node) const {
    return filter_ == QLatin1String("all") || node.category == filter_ ||
           node.category == QLatin1String("core");
}

int WorldThreatMapWidget::hitTestNode(const QPointF &pos, const MapGeom &g) const {
    int best = -1;
    double bestDist = 20.0;
    for (int i = 0; i < nodes_.size(); ++i) {
        if (!nodeMatchesFilter(nodes_[i]))
            continue;
        const QPointF pt = nodeScreenPos(nodes_[i], g);
        const double d = std::hypot(pos.x() - pt.x(), pos.y() - pt.y());
        if (d < bestDist) {
            bestDist = d;
            best = i;
        }
    }
    return best;
}

void WorldThreatMapWidget::ensureBackdropCache(const MapGeom &g) {
    const double dpr = qMax(1.0, devicePixelRatioF());
    if (!backdropCache_.isNull() && cachedSize_ == size() && qFuzzyCompare(cachedDpr_, dpr) &&
        qFuzzyCompare(cachedZoom_, zoom_) && cachedPan_ == panNorm_ && cachedAccent_ == accentColor_)
        return;

    cachedSize_ = size();
    cachedDpr_ = dpr;
    cachedZoom_ = zoom_;
    cachedPan_ = panNorm_;
    cachedAccent_ = accentColor_;

    backdropCache_ = QPixmap(qRound(width() * dpr), qRound(height() * dpr));
    backdropCache_.setDevicePixelRatio(dpr);
    backdropCache_.fill(Qt::transparent);

    QPainter bp(&backdropCache_);
    bp.setRenderHint(QPainter::Antialiasing);

    const QPointF centerPt(width() * 0.5, height() * 0.46);
    QRadialGradient ambient(centerPt, qMax(width(), height()) * 0.48);
    QColor glowCol = accentColor_;
    glowCol.setAlpha(18);
    ambient.setColorAt(0.0, glowCol);
    ambient.setColorAt(0.55, QColor(88, 168, 245, 10));
    ambient.setColorAt(1.0, QColor(0, 0, 0, 0));
    bp.fillRect(rect(), ambient);

    bp.setClipRect(QRectF(0, 0, width(), height() - 24.0));

    bp.setPen(QPen(QColor(255, 255, 255, 7), 1.0, Qt::DashLine));
    for (double f : {0.26, 0.50, 0.74})
        bp.drawLine(QPointF(g.originX, g.originY + f * g.mapH),
                    QPointF(g.originX + g.mapW, g.originY + f * g.mapH));
    for (double f : {0.22, 0.50, 0.78})
        bp.drawLine(QPointF(g.originX + f * g.mapW, g.originY),
                    QPointF(g.originX + f * g.mapW, g.originY + g.mapH));

    bp.setPen(Qt::NoPen);
    for (int r = 0; r < kWorldRows; ++r) {
        const char *row = kWorldDots[r];
        const double cy = g.originY + r * g.pitchY;
        for (int c = 0; c < kWorldCols; ++c) {
            if (row[c] != '#')
                continue;
            const bool edge = (r == 0 || r == kWorldRows - 1 || c == 0 || c == kWorldCols - 1 ||
                               kWorldDots[r - 1][c] != '#' || kWorldDots[r + 1][c] != '#' ||
                               row[c - 1] != '#' || row[c + 1] != '#');
            bp.setBrush(edge ? QColor(156, 160, 198, 72) : QColor(124, 128, 166, 46));
            bp.drawEllipse(QPointF(g.originX + c * g.pitchX, cy), g.dotR, g.dotR);
        }
    }
}

void WorldThreatMapWidget::paintEvent(QPaintEvent *) {
    if (width() < 120 || height() < 80)
        return;

    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    const MapGeom g = computeGeom();
    ensureBackdropCache(g);
    p.drawPixmap(0, 0, backdropCache_);

    // Clip map geometry nicely above bottom micro-legend bar
    p.save();
    p.setClipRect(QRectF(0, 0, width(), height() - 24.0));

    // Locate central SOC Core hub for telemetry Bezier arcs
    QPointF corePt(g.originX + 0.51 * g.mapW, g.originY + 0.34 * g.mapH);
    for (const auto &n : nodes_) {
        if (n.category == QLatin1String("core")) {
            corePt = nodeScreenPos(n, g);
            break;
        }
    }

    // Draw curved telemetry arcs connecting nodes to SOC Core + travelling signal packets
    for (int i = 0; i < nodes_.size(); ++i) {
        const auto &n = nodes_[i];
        if (n.category == QLatin1String("core"))
            continue;
        const bool active = nodeMatchesFilter(n);
        const bool hovered = (i == hoverIndex_);
        const QPointF pt = nodeScreenPos(n, g);
        const QPointF mid((pt.x() + corePt.x()) * 0.5,
                          qMin(pt.y(), corePt.y()) - qMax(22.0, std::abs(pt.x() - corePt.x()) * 0.16));

        QPainterPath arc;
        arc.moveTo(pt);
        arc.quadTo(mid, corePt);

        QColor arcColor = n.color;
        arcColor.setAlpha(hovered ? 190 : (active ? 86 : 18));
        p.setPen(QPen(arcColor, hovered ? 1.8 : 1.15, Qt::SolidLine, Qt::RoundCap));
        p.setBrush(Qt::NoBrush);
        p.drawPath(arc);

        if (active) {
            const double t = std::fmod(phase_ + i * 0.23, 1.0);
            const double u = 1.0 - t;
            const QPointF packet = u * u * pt + 2.0 * u * t * mid + t * t * corePt;
            QColor pGlow = n.color;
            pGlow.setAlpha(110);
            p.setPen(Qt::NoPen);
            p.setBrush(pGlow);
            p.drawEllipse(packet, 4.4, 4.4);
            p.setBrush(QColor("#FFFFFF"));
            p.drawEllipse(packet, 1.9, 1.9);
        }
    }

    // Draw interactive hotspot beacons + inline counters/labels
    auto valFont = p.font();
    valFont.setPixelSize(13);
    valFont.setWeight(QFont::Bold);

    auto subFont = p.font();
    subFont.setPixelSize(10.5);
    subFont.setWeight(QFont::Medium);

    for (int i = 0; i < nodes_.size(); ++i) {
        const auto &n = nodes_[i];
        const bool active = nodeMatchesFilter(n);
        const bool hovered = (i == hoverIndex_);
        const QPointF pt = nodeScreenPos(n, g);
        const QColor c = n.color;

        p.save();
        if (!active)
            p.setOpacity(0.24);

        // Pulsing sonar ripple for threat nodes or hovered node
        if (n.pulsing || hovered) {
            const double rippleR = hovered ? 16.0 : (9.0 + 10.0 * phase_);
            QColor rip = c;
            rip.setAlpha(hovered ? 75 : int((1.0 - phase_) * 90));
            p.setPen(QPen(rip, hovered ? 1.6 : 1.2));
            p.setBrush(Qt::NoBrush);
            p.drawEllipse(pt, rippleR, rippleR);
        }

        // Translucent concentric halo + luminous center beacon
        QColor halo = c;
        halo.setAlpha(hovered ? 70 : 42);
        p.setPen(Qt::NoPen);
        p.setBrush(halo);
        p.drawEllipse(pt, 11.5, 11.5);

        halo.setAlpha(hovered ? 150 : 105);
        p.setBrush(halo);
        p.drawEllipse(pt, 6.2, 6.2);

        p.setPen(hovered ? QPen(QColor("#FFFFFF"), 1.5) : Qt::NoPen);
        p.setBrush(c);
        p.drawEllipse(pt, hovered ? 4.4 : 3.8, hovered ? 4.4 : 3.8);

        // Metric and title text placed right next to beacon (avoid clipping near right edge)
        const bool alignLeftSide = n.rx > 0.80;
        const double textW = 158.0;
        const double textX = alignLeftSide ? (pt.x() - 12.0 - textW) : (pt.x() + 12.0);
        const Qt::Alignment align = (alignLeftSide ? Qt::AlignRight : Qt::AlignLeft) | Qt::AlignVCenter;

        p.setFont(valFont);
        p.setPen(hovered ? QColor("#FFFFFF") : c);
        p.drawText(QRectF(textX, pt.y() - 11.0, textW, 17.0), align, n.metric);

        p.setFont(subFont);
        p.setPen(hovered ? QColor("#D8DAF0") : QColor("#9294AC"));
        p.drawText(QRectF(textX, pt.y() + 5.0, textW, 15.0), align, n.title);
        p.restore();
    }

    // Floating glassmorphic HUD tooltip over hovered node
    if (hoverIndex_ >= 0 && hoverIndex_ < nodes_.size() && nodeMatchesFilter(nodes_[hoverIndex_])) {
        const auto &hn = nodes_[hoverIndex_];
        const QPointF pt = nodeScreenPos(hn, g);

        const double tipW = 248.0;
        const double tipH = 74.0;
        double tx = pt.x() + 16.0;
        double ty = pt.y() - tipH - 10.0;
        if (tx + tipW > width() - 12.0)
            tx = pt.x() - tipW - 16.0;
        if (tx < 12.0)
            tx = 12.0;
        if (ty < 8.0)
            ty = pt.y() + 16.0;
        if (ty + tipH > height() - 28.0)
            ty = height() - 28.0 - tipH;

        const QRectF cardRect(tx, ty, tipW, tipH);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(12, 13, 22, 135));
        p.drawRoundedRect(cardRect.translated(0, 4), 10, 10);

        p.setPen(QPen(QColor(255, 255, 255, 36), 1.0));
        p.setBrush(QColor(28, 29, 43, 240));
        p.drawRoundedRect(cardRect, 10, 10);

        // Semantic left accent strip inside HUD
        p.setPen(Qt::NoPen);
        p.setBrush(hn.color);
        p.drawRoundedRect(QRectF(cardRect.left() + 8, cardRect.top() + 10, 3, cardRect.height() - 20), 1.5, 1.5);

        auto tFont = p.font();
        tFont.setPixelSize(11.5);
        tFont.setWeight(QFont::Bold);
        p.setFont(tFont);
        p.setPen(QColor("#ECEEF6"));
        p.drawText(QRectF(cardRect.left() + 18, cardRect.top() + 8, tipW - 26, 17),
                   Qt::AlignLeft | Qt::AlignVCenter,
                   QString("%1  ·  %2").arg(hn.title, hn.metric));

        auto dFont = p.font();
        dFont.setPixelSize(10.5);
        dFont.setWeight(QFont::Normal);
        p.setFont(dFont);
        p.setPen(QColor("#A4A6BE"));
        const QString elidedDetail =
            p.fontMetrics().elidedText(hn.detail, Qt::ElideRight, int(tipW - 28));
        p.drawText(QRectF(cardRect.left() + 18, cardRect.top() + 28, tipW - 26, 16),
                   Qt::AlignLeft | Qt::AlignVCenter, elidedDetail);

        auto hFont = p.font();
        hFont.setPixelSize(10);
        hFont.setWeight(QFont::DemiBold);
        p.setFont(hFont);
        p.setPen(hn.color.lighter(115));
        p.drawText(QRectF(cardRect.left() + 18, cardRect.top() + 47, tipW - 26, 16),
                   Qt::AlignLeft | Qt::AlignVCenter, hn.hint);
    }

    p.restore();

    // Crisp bottom-left semantic micro-legend + subtle zoom level indicator
    struct LegItem {
        QColor color;
        QString text;
    };
    const QList<LegItem> legend = {
        {QColor("#F2668B"), QCoreApplication::translate("Visuals", "Угрозы")},
        {QColor("#9D82F0"), QCoreApplication::translate("Visuals", "Узлы")},
        {QColor("#58A8F5"), QCoreApplication::translate("Visuals", "Телеметрия")},
        {QColor("#56C6A4"), QCoreApplication::translate("Visuals", "Защита SOC")},
    };
    auto legFont = p.font();
    legFont.setPixelSize(10);
    legFont.setWeight(QFont::Medium);
    p.setFont(legFont);
    const QFontMetrics lfm(legFont);

    double lx = 4.0;
    const double ly = height() - 10.0;
    for (const auto &item : legend) {
        p.setPen(Qt::NoPen);
        p.setBrush(item.color);
        p.drawEllipse(QPointF(lx + 4.0, ly), 3.0, 3.0);
        p.setPen(QColor("#82849C"));
        const int tw = lfm.horizontalAdvance(item.text);
        p.drawText(QRectF(lx + 11.0, ly - 8.0, tw + 4.0, 16.0), Qt::AlignLeft | Qt::AlignVCenter, item.text);
        lx += 11.0 + tw + 16.0;
    }

    if (zoom_ > 1.01) {
        const QString zTxt = QString("%1%").arg(qRound(zoom_ * 100.0));
        p.setPen(QColor("#9C9EB6"));
        p.drawText(QRectF(width() - 145.0, ly - 8.0, 42.0, 16.0), Qt::AlignRight | Qt::AlignVCenter, zTxt);
    }
}

void WorldThreatMapWidget::mouseMoveEvent(QMouseEvent *event) {
    const MapGeom g = computeGeom();
    if (dragging_ && zoom_ > 1.0) {
        const QPointF delta = event->position() - lastDragPos_;
        if ((event->position() - pressPos_).manhattanLength() > 5.0)
            dragged_ = true;
        panNorm_ += QPointF(delta.x() / qMax(1.0, double(width())),
                            delta.y() / qMax(1.0, double(height())));
        panNorm_.setX(qBound(-0.32, panNorm_.x(), 0.32));
        panNorm_.setY(qBound(-0.28, panNorm_.y(), 0.28));
        lastDragPos_ = event->position();
        update();
        return;
    }

    const int hit = hitTestNode(event->position(), g);
    if (hit != hoverIndex_) {
        hoverIndex_ = hit;
        setCursor(hit >= 0 ? Qt::PointingHandCursor : (zoom_ > 1.0 ? Qt::OpenHandCursor : Qt::ArrowCursor));
        update();
    }
}

void WorldThreatMapWidget::mousePressEvent(QMouseEvent *event) {
    if (event->button() == Qt::LeftButton) {
        dragging_ = true;
        dragged_ = false;
        pressPos_ = lastDragPos_ = event->position();
        if (zoom_ > 1.0 && hoverIndex_ < 0)
            setCursor(Qt::ClosedHandCursor);
    }
    QWidget::mousePressEvent(event);
}

void WorldThreatMapWidget::mouseReleaseEvent(QMouseEvent *event) {
    if (event->button() == Qt::LeftButton) {
        const bool wasDragged = dragged_;
        dragging_ = false;
        if (!wasDragged) {
            const MapGeom g = computeGeom();
            const int hit = hitTestNode(event->position(), g);
            if (hit >= 0 && hit < nodes_.size())
                emit nodeActivated(nodes_[hit].targetPage, nodes_[hit].searchFilter);
        }
        setCursor(hoverIndex_ >= 0 ? Qt::PointingHandCursor
                                   : (zoom_ > 1.0 ? Qt::OpenHandCursor : Qt::ArrowCursor));
    }
    QWidget::mouseReleaseEvent(event);
}

void WorldThreatMapWidget::mouseDoubleClickEvent(QMouseEvent *) {
    if (zoom_ > 1.1)
        resetView();
    else {
        zoom_ = 1.45;
        update();
    }
}

void WorldThreatMapWidget::leaveEvent(QEvent *) {
    if (hoverIndex_ != -1) {
        hoverIndex_ = -1;
        setCursor(Qt::ArrowCursor);
        update();
    }
}

// =========================================================================
// Precision Ring Gauge Widget (translucent glow + glowing tip dot)
// =========================================================================
RingGaugeWidget::RingGaugeWidget(QWidget *parent) : QWidget(parent) {
    setFixedSize(38, 38);
}

void RingGaugeWidget::setProgress(double ratio) {
    const double clamped = qBound(0.06, ratio, 1.0);
    if (qFuzzyCompare(ratio_, clamped))
        return;
    ratio_ = clamped;
    update();
}

void RingGaugeWidget::setRingColor(const QColor &color) {
    if (color.isValid() && ringColor_ != color) {
        ringColor_ = color;
        update();
    }
}

void RingGaugeWidget::paintEvent(QPaintEvent *) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    const double pad = 5.0;
    const QRectF arcRect(pad, pad, width() - 2.0 * pad, height() - 2.0 * pad);
    const double stroke = 2.8;
    const int span = -qRound(ratio_ * 360.0 * 16.0);

    // Recessed track ring
    p.setPen(QPen(QColor(255, 255, 255, 22), stroke, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(arcRect, 0, 360 * 16);

    // Subtle outer ambient glow under progress arc
    QColor glow = ringColor_;
    glow.setAlpha(46);
    p.setPen(QPen(glow, stroke + 3.6, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(arcRect, 90 * 16, span);

    // Crisp colored progress arc
    p.setPen(QPen(ringColor_, stroke, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(arcRect, 90 * 16, span);

    // Glowing endpoint bead
    const double tipAngle = std::numbers::pi * 0.5 - ratio_ * 2.0 * std::numbers::pi;
    const QPointF center(width() * 0.5, height() * 0.5);
    const double r = arcRect.width() * 0.5;
    const QPointF tip(center.x() + r * std::cos(tipAngle), center.y() - r * std::sin(tipAngle));
    p.setPen(QPen(ringColor_, 1.5));
    p.setBrush(QColor("#FFFFFF"));
    p.drawEllipse(tip, 2.2, 2.2);
}

// =========================================================================
// Slim Vertical Bars Widget (peak ambient glow + optional bottom captions)
// =========================================================================
VerticalBarsWidget::VerticalBarsWidget(QWidget *parent) : QWidget(parent) {
    setMinimumSize(170, 110);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
}

void VerticalBarsWidget::setBars(const QList<int> &values, const QStringList &labels) {
    const QList<int> normalized = values.isEmpty() ? QList<int>{0, 0, 0, 0} : values;
    if (values_ == normalized && labels_ == labels)
        return;
    values_ = normalized;
    labels_ = labels;
    update();
}

void VerticalBarsWidget::setAccentColor(const QColor &color) {
    if (color.isValid() && accentColor_ != color) {
        accentColor_ = color;
        update();
    }
}

void VerticalBarsWidget::paintEvent(QPaintEvent *) {
    const int n = int(values_.size());
    if (n <= 0 || width() < 60 || height() < 50)
        return;

    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    int maxVal = 1;
    int peakIdx = 0;
    for (int i = 0; i < n; ++i) {
        if (values_[i] >= values_[peakIdx])
            peakIdx = i;
        maxVal = qMax(maxVal, values_[i]);
    }

    const bool hasLabels = labels_.size() == n;
    const double topSpace = 22.0;
    const double bottomSpace = hasLabels ? 18.0 : 4.0;
    const double trackH = qMax(24.0, height() - topSpace - bottomSpace);
    const double slot = width() / double(n);
    const double barW = 5.5;

    auto numFont = p.font();
    numFont.setPixelSize(11);
    auto capFont = p.font();
    capFont.setPixelSize(9.5);

    for (int i = 0; i < n; ++i) {
        const double cx = slot * (i + 0.5);
        const double x = cx - barW / 2.0;
        const int v = qMax(0, values_[i]);
        const double norm = maxVal > 0 ? double(v) / double(maxVal) : 0.0;
        const double thisTrackH = trackH * (0.66 + 0.34 * (0.35 + 0.65 * norm));
        const double trackTop = height() - bottomSpace - thisTrackH;

        p.setPen(Qt::NoPen);
        p.setBrush(QColor(255, 255, 255, 18));
        p.drawRoundedRect(QRectF(x, trackTop, barW, thisTrackH), barW / 2.0, barW / 2.0);

        const double fillH = v > 0 ? qMax(barW * 2.0, thisTrackH * (0.30 + 0.70 * norm)) : barW;
        const double fillTop = height() - bottomSpace - fillH;
        const bool isPeak = (i == peakIdx && v > 0);
        if (isPeak) {
            QColor glow = accentColor_;
            glow.setAlpha(36);
            p.setBrush(glow);
            p.drawRoundedRect(QRectF(x - 3.5, fillTop - 2.0, barW + 7.0, fillH + 4.0),
                              (barW + 7.0) / 2.0, (barW + 7.0) / 2.0);

            QLinearGradient grad(x, fillTop, x, height() - bottomSpace);
            grad.setColorAt(0.0, accentColor_.lighter(122));
            grad.setColorAt(1.0, accentColor_);
            p.setBrush(grad);
        } else {
            p.setBrush(QColor("#555772"));
        }
        p.drawRoundedRect(QRectF(x, fillTop, barW, fillH), barW / 2.0, barW / 2.0);

        numFont.setWeight(isPeak ? QFont::Bold : QFont::Medium);
        p.setFont(numFont);
        p.setPen(isPeak ? QColor("#FFFFFF") : QColor("#8D8FA6"));
        const QString valText = v >= 1000 ? QString::number(double(v) / 1000.0, 'f', 1) + "K"
                                          : QString::number(v);
        p.drawText(QRectF(cx - slot / 2.0, qMax(0.0, trackTop - 19.0), slot, 16.0),
                   Qt::AlignCenter, valText);

        if (hasLabels) {
            p.setFont(capFont);
            p.setPen(isPeak ? QColor("#B4B6CC") : QColor("#74768E"));
            p.drawText(QRectF(cx - slot / 2.0, height() - 15.0, slot, 14.0),
                       Qt::AlignCenter, labels_[i]);
        }
    }
}
} // namespace siem
