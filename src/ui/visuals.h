#pragma once
#include <QColor>
#include <QList>
#include <QPixmap>
#include <QPointF>
#include <QSize>
#include <QStringList>
#include <QTimer>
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
    QColor accentColor_ = QColor("#E65C82");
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
    QColor accentColor_ = QColor("#E65C82");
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
    QColor accentColor_ = QColor("#E65C82");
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
    QColor accentColor_ = QColor("#E65C82");
};

class WorldThreatMapWidget : public QWidget {
    Q_OBJECT
  public:
    struct PerimeterNode {
        QString id;
        QString category; // "flows", "hosts", "threats", "core"
        QString title;
        QString metric;
        QString detail;
        QString hint;
        QString searchFilter;
        double rx = 0.5;
        double ry = 0.5;
        QColor color;
        int targetPage = 0;
        bool pulsing = false;
    };

    explicit WorldThreatMapWidget(QWidget *parent = nullptr);
    void setStats(qint64 events, int hosts, qint64 incidents, const QString &eventsLabel,
                  const QString &hostsLabel, const QString &incidentsLabel);
    void setNodes(const QList<PerimeterNode> &nodes);
    void setCategoryFilter(const QString &category);
    void setAccentColor(const QColor &color);
    void zoomIn();
    void zoomOut();
    void resetView();

  signals:
    void nodeActivated(int targetPage, const QString &filter);

  protected:
    void paintEvent(QPaintEvent *) override;
    void mouseMoveEvent(QMouseEvent *) override;
    void mousePressEvent(QMouseEvent *) override;
    void mouseReleaseEvent(QMouseEvent *) override;
    void mouseDoubleClickEvent(QMouseEvent *) override;
    void leaveEvent(QEvent *) override;
    void showEvent(QShowEvent *) override;
    void hideEvent(QHideEvent *) override;

  private:
    struct MapGeom {
        double originX = 0, originY = 0, mapW = 0, mapH = 0, pitchX = 0, pitchY = 0, dotR = 1.6;
    };
    MapGeom computeGeom() const;
    void ensureBackdropCache(const MapGeom &g);
    QPointF nodeScreenPos(const PerimeterNode &node, const MapGeom &g) const;
    int hitTestNode(const QPointF &pos, const MapGeom &g) const;
    bool nodeMatchesFilter(const PerimeterNode &node) const;

    QList<PerimeterNode> nodes_;
    QString filter_ = QStringLiteral("all");
    QColor accentColor_ = QColor("#E65C82");
    double zoom_ = 1.0;
    QPointF panNorm_{0.0, 0.0};
    bool dragging_ = false;
    bool dragged_ = false;
    QPointF pressPos_, lastDragPos_;
    int hoverIndex_ = -1;
    double phase_ = 0.35;
    QTimer animTimer_;
    QPixmap backdropCache_;
    QSize cachedSize_;
    double cachedDpr_ = 0.0;
    double cachedZoom_ = 0.0;
    QPointF cachedPan_;
    QColor cachedAccent_;
};

class RingGaugeWidget : public QWidget {
    Q_OBJECT
  public:
    explicit RingGaugeWidget(QWidget *parent = nullptr);
    void setProgress(double ratio);
    void setRingColor(const QColor &color);

  protected:
    void paintEvent(QPaintEvent *) override;

  private:
    double ratio_ = 0.72;
    QColor ringColor_ = QColor("#E65C82");
};

class VerticalBarsWidget : public QWidget {
    Q_OBJECT
  public:
    explicit VerticalBarsWidget(QWidget *parent = nullptr);
    void setBars(const QList<int> &values, const QStringList &labels = {});
    void setAccentColor(const QColor &color);

  protected:
    void paintEvent(QPaintEvent *) override;

  private:
    QList<int> values_{24, 18, 28, 25};
    QStringList labels_;
    QColor accentColor_ = QColor("#E65C82");
};
} // namespace siem
