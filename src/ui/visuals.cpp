#include "visuals.h"
#include <QCoreApplication>
#include <QLocale>
#include <QPainter>
#include <QPainterPath>
#include <cmath>
#include <numbers>

namespace siem {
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
        p.setPen(QPen(QColor(90, 70, 60, i % 6 == 0 ? 75 : 35), 1.0));
        p.drawLine(QPointF(center.x() + r1 * std::cos(angle), center.y() - r1 * std::sin(angle)),
                   QPointF(center.x() + r2 * std::cos(angle), center.y() - r2 * std::sin(angle)));
    }

    p.setPen(QPen(QColor(27, 22, 20, 26), 4.0, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(arcRect, 0, 180 * 16);

    const double ratio = qBound(0.0, percent_ / 100.0, 1.0);
    if (ratio > 0.001) {
        p.setPen(QPen(accentColor_, 4.5, Qt::SolidLine, Qt::RoundCap));
        p.drawArc(arcRect, 180 * 16, -qRound(ratio * 180 * 16));

        const double tipAngle = std::numbers::pi - ratio * std::numbers::pi;
        const QPointF tip(center.x() + radius * std::cos(tipAngle),
                          center.y() - radius * std::sin(tipAngle));
        p.setPen(QPen(QColor("#ffffff"), 2.0));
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
    p.setPen(QColor("#1b1614"));
    p.drawText(QRectF(center.x() - radius, center.y() - radius * 0.56, radius * 2.0, radius * 0.48),
               Qt::AlignCenter, text);

    if (!subtitle_.isEmpty()) {
        font.setPixelSize(10);
        font.setWeight(QFont::Normal);
        p.setFont(font);
        p.setPen(QColor("#6e5d54"));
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
    const double thickness = qBound(7.0, size / 18.0, 10.0);
    const double radius = (size - thickness) / 2.0 - 20.0;
    if (radius <= 14.0)
        return;
    const QPointF center(width() / 2.0, height() / 2.0);
    const QRectF arc(center.x() - radius, center.y() - radius, radius * 2.0, radius * 2.0);

    const double ratio = total_ > 0 ? qBound(0.0, 1.0 - double(high_) / double(total_), 1.0) : 0.96;

    // Translucent ring track on coral/accent hero background
    p.setPen(QPen(QColor(255, 255, 255, 76), thickness, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(arc, 0, 360 * 16);

    // Bright white progress arc
    if (ratio > 0.001) {
        p.setPen(QPen(QColor("#ffffff"), thickness, Qt::SolidLine, Qt::RoundCap));
        p.drawArc(arc, 90 * 16, -qRound(ratio * 360 * 16));
    }

    // 5 white circular module badges orbiting the ring (Mockup 1 style)
    const struct Chip {
        double angle;
        const char *label;
    } chips[] = {
        {0.34 * std::numbers::pi, "SOC"},
        {0.02 * std::numbers::pi, "FW"},
        {1.70 * std::numbers::pi, "VPP"},
        {1.22 * std::numbers::pi, "AV"},
        {0.82 * std::numbers::pi, "IOC"},
    };

    const double chipRadius = radius + thickness * 0.55;
    for (const auto &c : chips) {
        const QPointF pt(center.x() + chipRadius * std::cos(c.angle),
                         center.y() - chipRadius * std::sin(c.angle));
        const QRectF chipRect(pt.x() - 12.5, pt.y() - 12.5, 25.0, 25.0);

        p.setPen(Qt::NoPen);
        p.setBrush(QColor(0, 0, 0, 36));
        p.drawEllipse(pt + QPointF(0, 1.5), 13.0, 13.0);

        p.setPen(QPen(QColor("#ffffff"), 2.0));
        p.setBrush(QColor("#faf5f1"));
        p.drawEllipse(pt, 12.0, 12.0);

        auto chipFont = p.font();
        chipFont.setPixelSize(8);
        chipFont.setWeight(QFont::Bold);
        p.setFont(chipFont);
        p.setPen(accentColor_.darker(120));
        p.drawText(chipRect, Qt::AlignCenter, c.label);
    }

    auto font = p.font();
    font.setPixelSize(qBound(24, int(radius * 0.56), 34));
    font.setWeight(QFont::Bold);
    p.setFont(font);
    p.setPen(QColor("#ffffff"));
    const QString text = QString::number(qRound(ratio * 100)) + "%";
    p.drawText(QRectF(center.x() - radius, center.y() - radius * 0.44, radius * 2.0, radius * 0.66),
               Qt::AlignCenter, text);

    font.setPixelSize(11);
    font.setWeight(QFont::Medium);
    p.setFont(font);
    p.setPen(QColor(255, 250, 246, 225));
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
    p.setPen(QPen(QColor(27, 22, 20, 28), 2.0));
    for (const auto &node : nodes) {
        QPainterPath connection;
        connection.moveTo(hub);
        const double middle = (hub.x() + node.x()) / 2.0;
        connection.cubicTo(QPointF(middle, hub.y()), QPointF(middle, node.y()), node);
        p.drawPath(connection);
    }
    for (const auto &node : nodes) {
        p.setPen(QPen(QColor(27, 22, 20, 35), 1.0));
        p.setBrush(QColor("#faf5f1"));
        p.drawEllipse(node, 6, 6);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor("#8c7a70"));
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

    const QColor baseColor = tone_ == "white"   ? QColor("#ffffff")
                           : tone_ == "emerald" ? QColor("#18a06b")
                                                : accentColor_;
    QLinearGradient grad(0, padY, 0, height());
    grad.setColorAt(0, QColor(baseColor.red(), baseColor.green(), baseColor.blue(), tone_ == "white" ? 80 : 48));
    grad.setColorAt(1, QColor(baseColor.red(), baseColor.green(), baseColor.blue(), 0));
    p.fillPath(fill, grad);

    p.setPen(QPen(baseColor, 2.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p.drawPath(line);

    p.setPen(QPen(tone_ == "white" ? accentColor_ : QColor("#ffffff"), 1.8));
    p.setBrush(baseColor);
    p.drawEllipse(points.last(), 3.2, 3.2);
}
} // namespace siem
