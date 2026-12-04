#include "chart.h"
#include <QCoreApplication>
#include <QLocale>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QToolTip>
#include <algorithm>
#include <cmath>

namespace siem {
namespace {
QString compactAxis(double value) {
    if (value >= 1000000.0)
        return QString::number(value / 1000000.0, 'f', 1) + "M";
    if (value >= 1000.0)
        return QString::number(value / 1000.0, 'f', value >= 10000.0 ? 0 : 1) + "K";
    return QString::number(qRound(value));
}

QList<double> sanitizeSeries(QList<double> values) {
    for (auto &v : values)
        if (!std::isfinite(v) || v < 0)
            v = 0;
    return values;
}

QList<ChartBin> buildGroupedBins(const QList<double> &values, const QList<double> &accentValues,
                                 const QStringList &labels) {
    QList<ChartBin> bins;
    const int n = int(values.size());
    if (n == 0)
        return bins;
    const int target = 8;
    if (n <= 10) {
        bins.reserve(n);
        for (int i = 0; i < n; ++i) {
            const double tot = values[i];
            const double acc = qBound(0.0, accentValues.value(i, tot * 0.45), tot);
            bins.append({tot, acc, labels.value(i)});
        }
        return bins;
    }
    const int groupSize = qMax(1, (n + target - 1) / target);
    for (int i = 0; i < n; i += groupSize) {
        const int end = qMin(n, i + groupSize);
        double sumTot = 0, sumAcc = 0;
        for (int j = i; j < end; ++j) {
            const double tot = values[j];
            const double acc = qBound(0.0, accentValues.value(j, tot * 0.45), tot);
            sumTot += tot;
            sumAcc += acc;
        }
        bins.append({sumTot, sumAcc, labels.value(i)});
    }
    return bins;
}

void showBinTooltip(QWidget *w, const QPoint &globalPos, const ChartBin &bin) {
    QToolTip::showText(
        globalPos,
        QString(QCoreApplication::translate("Chart", "%1 · Всего: %2 · Сетевые/угрозы: %3"))
            .arg(bin.label, QLocale().toString(bin.total, 'f', 0), QLocale().toString(bin.accent, 'f', 0)),
        w);
}

QPainterPath smoothWavePath(const QVector<QPointF> &pts, bool closeToBottom, double bottomY) {
    QPainterPath path;
    if (pts.isEmpty())
        return path;
    path.moveTo(pts.first());
    const int n = int(pts.size());
    for (int i = 0; i < n - 1; ++i) {
        const QPointF p0 = pts[i];
        const QPointF p1 = pts[i + 1];
        const double dx = (p1.x() - p0.x()) * 0.46;
        path.cubicTo(QPointF(p0.x() + dx, p0.y()), QPointF(p1.x() - dx, p1.y()), p1);
    }
    if (closeToBottom) {
        path.lineTo(pts.last().x(), bottomY);
        path.lineTo(pts.first().x(), bottomY);
        path.closeSubpath();
    }
    return path;
}
} // namespace

// =========================================================================
// Smooth Dual-Layer Wave Area Chart (STATS hero card)
// =========================================================================
Chart::Chart(QWidget *parent) : QWidget(parent) {
    setMinimumHeight(185);
    setMouseTracking(true);
    setAccessibleName(QCoreApplication::translate("Chart", "График полученных событий безопасности"));
}

void Chart::setValues(const QList<double> &values, const QStringList &labels) {
    const auto sanitized = sanitizeSeries(values);
    if (values_ == sanitized && labels_ == labels)
        return;
    values_ = sanitized;
    labels_ = labels;
    hover_ = -1;
    rebuildBins();
    update();
}

void Chart::setAccentValues(const QList<double> &accentValues) {
    const auto sanitized = sanitizeSeries(accentValues);
    if (accentValues_ == sanitized)
        return;
    accentValues_ = sanitized;
    rebuildBins();
    update();
}

void Chart::setAccentColor(const QColor &color) {
    if (color.isValid() && accentColor_ != color) {
        accentColor_ = color;
        update();
    }
}

QRectF Chart::plotRect() const {
    return QRectF(0, 8, width(), qMax(0, height() - 8));
}

void Chart::rebuildBins() {
    bins_ = buildGroupedBins(values_, accentValues_, labels_);
}

void Chart::paintEvent(QPaintEvent *) {
    const auto plot = plotRect();
    if (plot.width() <= 20 || plot.height() <= 20)
        return;

    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    // Clip smoothly to parent card 16px bottom corner radius
    QPainterPath cardBottomClip;
    cardBottomClip.moveTo(0, 0);
    cardBottomClip.lineTo(width(), 0);
    cardBottomClip.lineTo(width(), height() - 16.0);
    cardBottomClip.quadTo(width(), height(), width() - 16.0, height());
    cardBottomClip.lineTo(16.0, height());
    cardBottomClip.quadTo(0, height(), 0, height() - 16.0);
    cardBottomClip.closeSubpath();
    p.setClipPath(cardBottomClip);

    // Faint reference hairlines for visual rhythm
    p.setPen(QPen(QColor(255, 255, 255, 8), 1.0));
    for (double f : {0.25, 0.55})
        p.drawLine(QPointF(0, plot.top() + plot.height() * f),
                   QPointF(width(), plot.top() + plot.height() * f));

    const auto &bins = bins_;
    const double bottomY = height();

    QList<double> backVals;
    QList<double> frontVals;
    if (bins.isEmpty()) {
        backVals = {0.42, 0.28, 0.58, 0.80, 0.48, 0.36};
        frontVals = {0.46, 0.22, 0.44, 0.76, 0.52, 0.28};
    } else {
        double minTot = bins[0].total, maxTot = bins[0].total;
        double minAcc = bins[0].accent, maxAcc = bins[0].accent;
        for (const auto &b : bins) {
            minTot = qMin(minTot, b.total);
            maxTot = qMax(maxTot, b.total);
            minAcc = qMin(minAcc, b.accent);
            maxAcc = qMax(maxAcc, b.accent);
        }
        const bool allZero = maxTot <= 0.0;
        const double spanTot = qMax(1.0, maxTot - minTot);
        const double spanAcc = qMax(1.0, maxAcc - minAcc);
        for (int i = 0; i < bins.size(); ++i) {
            const double t = double(i) / qMax(1, int(bins.size()) - 1);
            const double gentleMod = 0.08 * std::sin(t * 5.2 + 0.6);
            if (allZero) {
                backVals << (0.28 + 0.14 * std::sin(t * 4.5 + 0.8));
                frontVals << (0.22 + 0.12 * std::cos(t * 4.5));
            } else {
                const double normT = (maxTot > minTot) ? (bins[i].total - minTot) / spanTot : 0.45;
                const double normA = (maxAcc > minAcc) ? (bins[i].accent - minAcc) / spanAcc : 0.42;
                backVals << qBound(0.18, 0.32 + normT * 0.54 + gentleMod, 0.94);
                frontVals << qBound(0.14, 0.24 + normA * 0.58 - gentleMod * 0.8, 0.88);
            }
        }
    }

    const int n = int(frontVals.size());
    QVector<QPointF> backPts;
    QVector<QPointF> frontPts;
    backPts.reserve(n);
    frontPts.reserve(n);

    const double topY = plot.top() + 6.0;
    const double spanY = plot.height() - 16.0;
    for (int i = 0; i < n; ++i) {
        const double t = n > 1 ? double(i) / double(n - 1) : 0.0;
        const double x = t * width();
        const double by = bottomY - qBound(0.20, backVals[i] * 0.88 + 0.08, 0.96) * spanY - 14.0;
        const double fy = bottomY - frontVals[i] * spanY - 12.0;
        backPts.append(QPointF(x, qMax(topY, by)));
        frontPts.append(QPointF(x, qMax(topY, fy)));
    }

    const QPainterPath backFill = smoothWavePath(backPts, true, bottomY);
    QLinearGradient backGrad(0, topY, 0, bottomY);
    backGrad.setColorAt(0.0, QColor(96, 98, 134, 78));
    backGrad.setColorAt(1.0, QColor(40, 40, 56, 10));
    p.fillPath(backFill, backGrad);

    const QPainterPath frontFill = smoothWavePath(frontPts, true, bottomY);
    const QPainterPath frontStroke = smoothWavePath(frontPts, false, bottomY);
    QColor crestColor = accentColor_.lighter(132);
    QLinearGradient frontGrad(0, topY, width() * 0.38, bottomY);
    frontGrad.setColorAt(0.0, crestColor);
    frontGrad.setColorAt(0.55, accentColor_);
    frontGrad.setColorAt(1.0, accentColor_.darker(114));
    p.fillPath(frontFill, frontGrad);

    QColor rim = crestColor.lighter(115);
    rim.setAlpha(175);
    p.setPen(QPen(rim, 1.6));
    p.setBrush(Qt::NoBrush);
    p.drawPath(frontStroke);

    if (hover_ >= 0 && hover_ < frontPts.size()) {
        const QPointF hp = frontPts[hover_];
        p.setPen(QPen(QColor(255, 255, 255, 85), 1.0, Qt::DashLine));
        p.drawLine(QPointF(hp.x(), topY), QPointF(hp.x(), bottomY));

        p.setPen(QPen(QColor("#FFFFFF"), 2.0));
        p.setBrush(accentColor_);
        p.drawEllipse(hp, 4.6, 4.6);
    }
}

void Chart::mouseMoveEvent(QMouseEvent *event) {
    const auto plot = plotRect();
    if (bins_.isEmpty() || plot.width() <= 0 || !rect().contains(event->position().toPoint())) {
        if (hover_ != -1) {
            hover_ = -1;
            QToolTip::hideText();
            update();
        }
        return;
    }
    const double normX = qBound(0.0, event->position().x() / double(qMax(1, width())), 1.0);
    const int nextHover = qBound(0, qRound(normX * (bins_.size() - 1)), int(bins_.size()) - 1);
    if (nextHover != hover_) {
        hover_ = nextHover;
        showBinTooltip(this, event->globalPosition().toPoint(), bins_[hover_]);
        update();
    }
}

void Chart::leaveEvent(QEvent *) {
    if (hover_ != -1) {
        hover_ = -1;
        QToolTip::hideText();
        update();
    }
}

// =========================================================================
// Classic Hatched Stacked Bar Chart (dark twilight slate edition)
// =========================================================================
StackedBarChart::StackedBarChart(QWidget *parent) : QWidget(parent) {
    setMinimumHeight(185);
    setMouseTracking(true);
    setAccessibleName(QCoreApplication::translate("Chart", "График полученных событий безопасности"));
}

void StackedBarChart::setValues(const QList<double> &values, const QStringList &labels) {
    const auto sanitized = sanitizeSeries(values);
    if (values_ == sanitized && labels_ == labels)
        return;
    values_ = sanitized;
    labels_ = labels;
    hover_ = -1;
    rebuildBins();
    update();
}

void StackedBarChart::setAccentValues(const QList<double> &accentValues) {
    const auto sanitized = sanitizeSeries(accentValues);
    if (accentValues_ == sanitized)
        return;
    accentValues_ = sanitized;
    rebuildBins();
    update();
}

void StackedBarChart::setAccentColor(const QColor &color) {
    if (color.isValid() && accentColor_ != color) {
        accentColor_ = color;
        hatchTile_ = QPixmap();
        update();
    }
}

QRectF StackedBarChart::plotRect() const {
    return QRectF(42, 14, qMax(0, width() - 56), qMax(0, height() - 44));
}

void StackedBarChart::rebuildBins() {
    bins_ = buildGroupedBins(values_, accentValues_, labels_);
}

void StackedBarChart::ensureHatchTile() {
    const double dpr = qMax(1.0, devicePixelRatioF());
    if (!hatchTile_.isNull() && hatchColor_ == accentColor_ && qFuzzyCompare(hatchDpr_, dpr))
        return;

    hatchColor_ = accentColor_;
    hatchDpr_ = dpr;
    constexpr int tileSize = 14;
    constexpr int step = 7;

    hatchTile_ = QPixmap(qRound(tileSize * dpr), qRound(tileSize * dpr));
    hatchTile_.setDevicePixelRatio(dpr);
    hatchTile_.fill(accentColor_);

    QPainter hp(&hatchTile_);
    hp.setRenderHint(QPainter::Antialiasing);
    hp.setPen(QPen(QColor(255, 255, 255, 76), 2.0, Qt::SolidLine, Qt::SquareCap));
    for (int offset = -tileSize; offset <= tileSize; offset += step)
        hp.drawLine(QPointF(offset, tileSize), QPointF(offset + tileSize, 0));
}

void StackedBarChart::paintEvent(QPaintEvent *) {
    const auto plot = plotRect();
    if (plot.width() <= 20 || plot.height() <= 20)
        return;

    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    auto font = p.font();
    font.setPixelSize(11);
    p.setFont(font);

    const auto &bins = bins_;
    double maximum = 4.0;
    for (const auto &b : bins)
        maximum = qMax(maximum, b.total);
    const double unit = std::pow(10.0, std::floor(std::log10(maximum)));
    maximum = qMax(4.0, std::ceil(maximum / unit) * unit);

    const QColor mutedText("#85879F");
    for (int i = 0; i <= 4; ++i) {
        const double y = plot.bottom() - plot.height() * i / 4.0;
        p.setPen(QPen(QColor(255, 255, 255, i == 0 ? 34 : 16), 1.0,
                      i == 0 ? Qt::SolidLine : Qt::DashLine));
        p.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y));
        p.setPen(mutedText);
        p.drawText(QRectF(0, y - 9, plot.left() - 8, 18), Qt::AlignRight | Qt::AlignVCenter,
                   compactAxis(maximum * i / 4.0));
    }

    if (bins.isEmpty()) {
        p.setPen(mutedText);
        p.drawText(plot, Qt::AlignCenter,
                   QCoreApplication::translate("Chart", "События за период ещё не поступали"));
        return;
    }

    const int count = int(bins.size());
    const double slot = plot.width() / count;
    const double barW = qBound(22.0, slot * 0.44, 40.0);
    const double radius = qMin(8.0, barW * 0.28);
    const double gap = 3.5;
    const int highlightIdx = hover_ >= 0 ? hover_ : count - 1;

    for (int i = 0; i < count; ++i) {
        const auto &b = bins[i];
        const double cx = plot.left() + slot * (i + 0.5);
        const double x = cx - barW / 2.0;

        if (i == hover_) {
            p.setPen(Qt::NoPen);
            p.setBrush(QColor(255, 255, 255, 9));
            p.drawRoundedRect(QRectF(cx - slot * 0.44, plot.top(), slot * 0.88, plot.height()), 8.0, 8.0);
        }

        const double totalH = b.total > 0 ? qMax(14.0, (b.total / maximum) * plot.height()) : 0.0;
        double accH = b.total > 0 ? (b.accent / b.total) * totalH : 0.0;
        double baseH = qMax(0.0, totalH - accH);
        if (b.accent > 0 && accH < 10.0 && totalH >= 16.0) {
            accH = 10.0;
            baseH = qMax(4.0, totalH - accH);
        }

        if (i == highlightIdx && totalH > 0) {
            QColor glow = accentColor_;
            glow.setAlpha(42);
            p.setPen(Qt::NoPen);
            p.setBrush(glow);
            p.drawRoundedRect(QRectF(x - 5.0, plot.bottom() - totalH - gap - 5.0, barW + 10.0, totalH + gap + 10.0),
                              radius + 4.0, radius + 4.0);
        }

        double topY = plot.bottom();
        if (baseH > 1.0) {
            const QRectF baseRect(x, plot.bottom() - baseH, barW, baseH);
            p.setPen(Qt::NoPen);
            QLinearGradient bg(baseRect.topLeft(), baseRect.bottomLeft());
            bg.setColorAt(0.0, QColor("#4B4D69"));
            bg.setColorAt(1.0, QColor("#373950"));
            p.setBrush(bg);
            p.drawRoundedRect(baseRect, radius, radius);
            topY = baseRect.top() - gap;
        }

        if (accH > 1.0) {
            const QRectF accRect(x, qMax(plot.top(), topY - accH), barW, accH);
            ensureHatchTile();
            p.setPen(Qt::NoPen);
            p.setBrush(QBrush(hatchTile_));
            p.drawRoundedRect(accRect, radius, radius);
        }

        if (i == hover_ && totalH > 0) {
            const QString pill = QLocale().toString(b.total, 'f', 0);
            const QRectF pr(cx - 22.0, qMax(0.0, plot.bottom() - totalH - gap - 22.0), 44.0, 17.0);
            p.setPen(QPen(QColor(255, 255, 255, 34), 1.0));
            p.setBrush(QColor("#1F2030"));
            p.drawRoundedRect(pr, 6.0, 6.0);
            p.setPen(QColor("#ECEEF6"));
            auto pf = font;
            pf.setPixelSize(10);
            pf.setWeight(QFont::Bold);
            p.setFont(pf);
            p.drawText(pr, Qt::AlignCenter, pill);
            p.setFont(font);
        }

        p.setPen(i == highlightIdx ? QColor("#ECEEF6") : mutedText);
        auto lblFont = font;
        lblFont.setWeight(i == highlightIdx ? QFont::Bold : QFont::Normal);
        p.setFont(lblFont);
        p.drawText(QRectF(cx - slot / 2.0, plot.bottom() + 8, slot, 20), Qt::AlignCenter, b.label);
        p.setFont(font);
    }
}

void StackedBarChart::mouseMoveEvent(QMouseEvent *event) {
    const auto plot = plotRect();
    if (bins_.isEmpty() || plot.width() <= 0 || !plot.contains(event->position())) {
        if (hover_ != -1) {
            hover_ = -1;
            QToolTip::hideText();
            update();
        }
        return;
    }
    const int nextHover = qBound(0, int((event->position().x() - plot.left()) / plot.width() * bins_.size()),
                                 int(bins_.size()) - 1);
    if (nextHover != hover_) {
        hover_ = nextHover;
        showBinTooltip(this, event->globalPosition().toPoint(), bins_[hover_]);
        update();
    }
}

void StackedBarChart::leaveEvent(QEvent *) {
    if (hover_ != -1) {
        hover_ = -1;
        QToolTip::hideText();
        update();
    }
}
} // namespace siem
