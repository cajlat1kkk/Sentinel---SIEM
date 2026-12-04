#pragma once
#include <QColor>
#include <QPixmap>
#include <QWidget>

namespace siem {
struct ChartBin {
    double total = 0;
    double accent = 0;
    QString label;
};

class Chart : public QWidget {
  public:
    explicit Chart(QWidget *parent = nullptr);
    void setValues(const QList<double> &values, const QStringList &labels);
    void setAccentValues(const QList<double> &accentValues);
    void setAccentColor(const QColor &color);

  protected:
    void paintEvent(QPaintEvent *) override;
    void mouseMoveEvent(QMouseEvent *) override;
    void leaveEvent(QEvent *) override;

  private:
    QList<double> values_;
    QList<double> accentValues_;
    QStringList labels_;
    QList<ChartBin> bins_;
    QColor accentColor_ = QColor("#E65C82");
    int hover_ = -1;
    QRectF plotRect() const;
    void rebuildBins();
};

class StackedBarChart : public QWidget {
  public:
    explicit StackedBarChart(QWidget *parent = nullptr);
    void setValues(const QList<double> &values, const QStringList &labels);
    void setAccentValues(const QList<double> &accentValues);
    void setAccentColor(const QColor &color);

  protected:
    void paintEvent(QPaintEvent *) override;
    void mouseMoveEvent(QMouseEvent *) override;
    void leaveEvent(QEvent *) override;

  private:
    QList<double> values_;
    QList<double> accentValues_;
    QStringList labels_;
    QList<ChartBin> bins_;
    QColor accentColor_ = QColor("#E65C82");
    int hover_ = -1;
    QPixmap hatchTile_;
    QColor hatchColor_;
    double hatchDpr_ = 0.0;
    QRectF plotRect() const;
    void rebuildBins();
    void ensureHatchTile();
};
} // namespace siem
