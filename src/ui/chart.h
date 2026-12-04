#pragma once
#include <QColor>
#include <QWidget>

namespace siem {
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
    struct Bin {
        double total = 0;
        double accent = 0;
        QString label;
    };
    QList<double> values_;
    QList<double> accentValues_;
    QStringList labels_;
    QColor accentColor_ = QColor("#e65c3d");
    int hover_ = -1;
    QRectF plotRect() const;
    QList<Bin> groupedBins() const;
};
} // namespace siem
