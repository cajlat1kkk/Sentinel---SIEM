#pragma once
#include <QColor>
#include <QWidget>

namespace siem {
class ArcGaugeWidget : public QWidget {
    Q_OBJECT
  public:
    explicit ArcGaugeWidget(QWidget *parent = nullptr);
    void setValue(double percent, const QString &displayValue = QString(), bool trendUp = true);
    void setSubtitle(const QString &subtitle);
    void setAccentColor(const QColor &color);

  protected:
    void paintEvent(QPaintEvent *) override;

  private:
    double percent_ = 87.32;
    QString displayValue_;
    QString subtitle_;
    bool trendUp_ = true;
    QColor accentColor_ = QColor("#e65c3d");
};

class GaugeWidget : public QWidget {
  public:
    explicit GaugeWidget(QWidget *parent = nullptr);
    void setValues(qint64 total, qint64 high);
    void setAccentColor(const QColor &color);

  protected:
    void paintEvent(QPaintEvent *) override;

  private:
    qint64 total_ = 0, high_ = 0;
    QColor accentColor_ = QColor("#e65c3d");
};

class NetworkMapWidget : public QWidget {
  public:
    explicit NetworkMapWidget(QWidget *parent = nullptr);
    void setNodeCount(int count);
    void setAccentColor(const QColor &color);

  protected:
    void paintEvent(QPaintEvent *) override;

  private:
    int count_ = 0;
    QColor accentColor_ = QColor("#e65c3d");
};

class SparklineWidget : public QWidget {
    Q_OBJECT
  public:
    explicit SparklineWidget(QWidget *parent = nullptr);
    void setTone(const QString &tone);
    void setAccentColor(const QColor &color);
    void setValues(const QList<double> &values);

  protected:
    void paintEvent(QPaintEvent *) override;

  private:
    QList<double> values_;
    QString tone_ = "emerald";
    QColor accentColor_ = QColor("#e65c3d");
};
} // namespace siem
