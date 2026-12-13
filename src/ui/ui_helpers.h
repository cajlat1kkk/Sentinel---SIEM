#pragma once
#include "window.h"
#include <QBoxLayout>
#include <QColor>
#include <QComboBox>
#include <QFrame>
#include <QIcon>
#include <QJsonArray>
#include <QLabel>
#include <QPushButton>
#include <QStringList>
#include <QTableWidget>
#include <QVariantMap>

namespace siem::ui_detail {

QStringList pageTitles();
QStringList pageSubtitles();
QString greetingText(const QString &teamName = {});
QString initialsOf(const QString &name);
QString dateSubtitle();
QLabel *label(const QString &text, const char *name = nullptr);
QIcon icon(int index, const QColor &color = QColor("#aebcdb"));
QLabel *circleIcon(int index, const QColor &color = QColor("#E65C82"),
                   const char *objectName = "circleIcon");
QPushButton *button(const QString &text, const char *style = nullptr);
QFrame *card(QVBoxLayout **layout);
QWidget *scrollArea(QWidget *content);
QTableWidget *table(const QStringList &headers);
QString localTime(const QVariant &v);
QString criticalityLabel(const QString &c);
QString assetRoleLabel(const QString &r);
QColor pastelSeverityColor(const QString &s);
QColor pastelStatusColor(const QString &st);
void populate(QTableWidget *t, const QList<QVariantMap> &rows, const QStringList &keys);
QWidget *badge(const QString &text, const QString &tone = "green");
bool save(const QString &path, const QByteArray &content, QString *error);
QComboBox *combo(const QStringList &list);
void populateJson(QTableWidget *t, const QJsonArray &rows, const QStringList &keys,
                  const QStringList &labels = {});
QString maintenanceHelperScript(const QString &name);

} // namespace siem::ui_detail
