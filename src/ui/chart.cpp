#include "chart.h"
#include <QCoreApplication>
#include <QLocale>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QToolTip>
#include <cmath>

namespace siem {
namespace {
QString compactAxis(double value) {
    if (value >= 1000000.0)
        return QString::number(value / 1000000.0, 'f', 1) + "M";
    if (value >= 1000.0)
        return QString::number(value / 1000.0, value >= 10000.0 ? 'f' : 'f', value >= 10000.0 ? 0 : 1) + "K";
    return QString::number(qRound(value));
}
} // namespace

Chart::Chart(QWidget *parent) : QWidget(parent) {
    setMinimumHeight(195);
    setMouseTracking(true);
    setAccessibleName(QCoreApplication::translate("Chart", "График полученных событий безопасности"));
}

void Chart::setValues(const QList<double> &values, const QStringList &labels) {
    values_ = values;
    for (auto &value : values_)
        if (!std::isfinite(value) || value < 0)
            value = 0;
    labels_ = labels;
    hover_ = -1;
    update();
}

void Chart::setAccentValues(const QList<double> &accentValues) {
    accentValues_ = accentValues;
    for (auto &value : accentValues_)
        if (!std::isfinite(value) || value < 0)
            value = 0;
    update();
}

void Chart::setAccentColor(const QColor &color) {
    if (color.isValid()) {
        accentColor_ = color;
        update();
    }
}

QRectF Chart::plotRect() const {
    return QRectF(44, 16, qMax(0, width() - 60), qMax(0, height() - 48));
}

QList<Chart::Bin> Chart::groupedBins() const {
    QList<Bin> bins;
    const int n = int(values_.size());
    if (n == 0)
        return bins;
    const int target = 8;
    if (n <= 10) {
        bins.reserve(n);
        for (int i = 0; i < n; ++i) {
            const double tot = values_[i];
            const double acc = qBound(0.0, accentValues_.value(i, tot * 0.45), tot);
            bins.append({tot, acc, labels_.value(i)});
        }
        return bins;
    }
    const int groupSize = qMax(1, (n + target - 1) / target);
    for (int i = 0; i < n; i += groupSize) {
        const int end = qMin(n, i + groupSize);
        double sumTot = 0, sumAcc = 0;
        for (int j = i; j < end; ++j) {
            const double tot = values_[j];
            const double acc = qBound(0.0, accentValues_.value(j, tot * 0.45), tot);
            sumTot += tot;
            sumAcc += acc;
        }
        bins.append({sumTot, sumAcc, labels_.value(i)});
    }
    return bins;
}

void Chart::paintEvent(QPaintEvent *) {
    const auto plot = plotRect();
    if (plot.width() <= 0 || plot.height() <= 0)
        return;

    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    auto font = p.font();
    font.setPixelSize(11);
    p.setFont(font);

    const auto bins = groupedBins();
    double maximum = 4.0;
    for (const auto &b : bins)
        maximum = qMax(maximum, b.total);
    const double unit = std::pow(10.0, std::floor(std::log10(maximum)));
    maximum = qMax(4.0, std::ceil(maximum / unit) * unit);

    const QColor mutedText("#7c6a61");
    for (int i = 0; i <= 4; ++i) {
        const double y = plot.bottom() - plot.height() * i / 4.0;
        p.setPen(QPen(QColor(90, 70, 60, i == 0 ? 45 : 22), 1.0, i == 0 ? Qt::SolidLine : Qt::DashLine));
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
    const double barW = qBound(22.0, slot * 0.44, 42.0);
    const double radius = qMin(9.0, barW * 0.28);
    const double gap = 3.5;
    const int highlightIdx = hover_ >= 0 ? hover_ : count - 1;

    for (int i = 0; i < count; ++i) {
        const auto &b = bins[i];
        const double cx = plot.left() + slot * (i + 0.5);
        const double x = cx - barW / 2.0;

        // Subtle baseline height even for low-traffic intervals so stacked bars stay crisp
        const double totalH = b.total > 0 ? qMax(14.0, (b.total / maximum) * plot.height()) : 0.0;
        double accH = b.total > 0 ? (b.accent / b.total) * totalH : 0.0;
        double baseH = qMax(0.0, totalH - accH);
        if (b.accent > 0 && accH < 10.0 && totalH >= 16.0) {
            accH = 10.0;
            baseH = qMax(4.0, totalH - accH);
        }

        // Glow behind active/latest bar
        if (i == highlightIdx && totalH > 0) {
            QColor glow = accentColor_;
            glow.setAlpha(48);
            p.setPen(Qt::NoPen);
            p.setBrush(glow);
            p.drawRoundedRect(QRectF(x - 5.0, plot.bottom() - totalH - gap - 5.0, barW + 10.0, totalH + gap + 10.0),
                              radius + 4.0, radius + 4.0);
        }

        double topY = plot.bottom();
        if (baseH > 1.0) {
            const QRectF baseRect(x, plot.bottom() - baseH, barW, baseH);
            p.setPen(Qt::NoPen);
            p.setBrush(QColor("#181514"));
            p.drawRoundedRect(baseRect, radius, radius);
            topY = baseRect.top() - gap;
        }

        if (accH > 1.0) {
            const QRectF accRect(x, qMax(plot.top(), topY - accH), barW, accH);
            QPainterPath clip;
            clip.addRoundedRect(accRect, radius, radius);

            p.save();
            p.setClipPath(clip);
            p.fillRect(accRect, accentColor_);

            // 45-degree diagonal light stripes (Mockup 2 aesthetic)
            QPen stripePen(QColor(255, 255, 255, 88), 2.1, Qt::SolidLine, Qt::RoundCap);
            p.setPen(stripePen);
            for (double sx = accRect.left() - accRect.height(); sx < accRect.right() + accRect.height(); sx += 6.5)
                p.drawLine(QPointF(sx, accRect.bottom() + 2.0),
                           QPointF(sx + accRect.height() + 4.0, accRect.top() - 2.0));
            p.restore();
        }

        p.setPen(i == highlightIdx ? QColor("#1b1614") : mutedText);
        auto lblFont = font;
        lblFont.setWeight(i == highlightIdx ? QFont::Bold : QFont::Normal);
        p.setFont(lblFont);
        p.drawText(QRectF(cx - slot / 2.0, plot.bottom() + 8, slot, 20), Qt::AlignCenter, b.label);
        p.setFont(font);
    }
}

void Chart::mouseMoveEvent(QMouseEvent *event) {
    const auto plot = plotRect();
    const auto bins = groupedBins();
    if (bins.isEmpty() || plot.width() <= 0 || !plot.contains(event->position())) {
        hover_ = -1;
        QToolTip::hideText();
        update();
        return;
    }
    hover_ = qBound(0, int((event->position().x() - plot.left()) / plot.width() * bins.size()),
                    int(bins.size()) - 1);
    const auto &b = bins[hover_];
    QToolTip::showText(
        event->globalPosition().toPoint(),
        QString(QCoreApplication::translate("Chart", "%1 · Всего: %2 · Сетевые/угрозы: %3"))
            .arg(b.label, QLocale().toString(b.total, 'f', 0), QLocale().toString(b.accent, 'f', 0)),
        this);
    update();
}

void Chart::leaveEvent(QEvent *) {
    hover_ = -1;
    QToolTip::hideText();
    update();
}
} // namespace siem
