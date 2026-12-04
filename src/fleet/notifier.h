#pragma once
#include <QJsonArray>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QSslCertificate>
#include <functional>

namespace siem::fleet {

QString notificationsConfigurationError(const QJsonObject &config);

class Notifier final : public QObject {
    Q_OBJECT
  public:
    using Callback = std::function<void(bool ok, const QString &error)>;

    explicit Notifier(const QJsonObject &config, QObject *parent = nullptr);
    int channelCount() const {
        return channels_.size();
    }
    QString minSeverity() const {
        return minSeverity_;
    }
    int ratePerMinute() const {
        return ratePerMinute_;
    }
    void send(int channelIndex, const QJsonObject &incident, Callback callback);
    void sendTest(std::function<void(const QJsonArray &results)> callback);

  private:
    struct Channel {
        QString type;
        QString url;
        QString bearerToken;
        QList<QSslCertificate> caCerts;
        QString chatId;
        QString botToken;
        QString host;
        int port = 0;
        QString security;
        QString username;
        QString password;
        QString from;
        QStringList to;
        QString protocol;
    };
    QList<Channel> channels_;
    QString minSeverity_ = "high";
    int ratePerMinute_ = 30;
    QNetworkAccessManager nam_;

    void sendWebhook(const Channel &ch, const QJsonObject &incident, Callback cb);
    void sendTelegram(const Channel &ch, const QJsonObject &incident, Callback cb);
    void sendSmtp(const Channel &ch, const QJsonObject &incident, Callback cb);
    void sendSyslog(const Channel &ch, const QJsonObject &incident, Callback cb);
};

} // namespace siem::fleet

