#include "notifier.h"
#include "common.h"
#include <QHostAddress>
#include <QHostInfo>
#include <QJsonDocument>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QTcpSocket>
#include <QTimer>
#include <QUdpSocket>
#include <QUrl>

namespace siem::fleet {
namespace {
bool isPrivateOrLoopbackHost(const QString &host) {
    if (host.compare("localhost", Qt::CaseInsensitive) == 0)
        return true;
    const QHostAddress addr(host);
    if (addr.isNull())
        return false;
    if (addr.isLoopback())
        return true;
    if (addr.protocol() == QAbstractSocket::IPv4Protocol) {
        const quint32 ip = addr.toIPv4Address();
        if ((ip & 0xFF000000u) == 0x0A000000u) // 10.0.0.0/8
            return true;
        if ((ip & 0xFFF00000u) == 0xAC100000u) // 172.16.0.0/12
            return true;
        if ((ip & 0xFFFF0000u) == 0xC0A80000u) // 192.168.0.0/16
            return true;
    }
    return false;
}

QString formatIncidentText(const QJsonObject &inc) {
    return QString("[Sentinel %1] %2 (host: %3, time: %4)")
        .arg(inc.value("severity").toString("high").toUpper(),
             inc.value("title").toString(),
             inc.value("host").toString(),
             inc.value("time").toString());
}

int cefSeverity(const QString &sev) {
    if (sev == "critical")
        return 10;
    if (sev == "high")
        return 8;
    if (sev == "medium")
        return 5;
    if (sev == "low")
        return 3;
    return 1;
}

QString cefEscape(QString s) {
    s.replace('\\', "\\\\").replace('|', "\\|").replace('\n', ' ').replace('\r', ' ');
    return s;
}
} // namespace

QString notificationsConfigurationError(const QJsonObject &config) {
    if (config.isEmpty())
        return {};
    const QString minSev = config.value("min_severity").toString("high");
    if (!QStringList{"info", "low", "medium", "high", "critical"}.contains(minSev))
        return "notifications.min_severity must be info|low|medium|high|critical";
    const int rate = config.value("rate_per_minute").toInt(30);
    if (rate < 1 || rate > 1000)
        return "notifications.rate_per_minute must be 1..1000";
    if (config.contains("channels") && !config.value("channels").isArray())
        return "notifications.channels must be an array";
    const auto arr = config.value("channels").toArray();
    if (arr.size() > 32)
        return "Too many notification channels (max 32)";
    for (const auto &v : arr) {
        if (!v.isObject())
            return "Notification channel must be an object";
        const auto ch = v.toObject();
        const QString type = ch.value("type").toString();
        if (type == "webhook") {
            const QUrl url(ch.value("url").toString());
            if (!url.isValid() || url.host().isEmpty())
                return "Invalid webhook url";
            if (url.scheme() != "https" &&
                !(url.scheme() == "http" && isPrivateOrLoopbackHost(url.host())))
                return "HTTP webhook is only allowed for loopback or RFC1918 addresses; use HTTPS";
            if (ch.contains("bearer_token_file")) {
                try {
                    readFile(ch.value("bearer_token_file").toString(), 8192);
                } catch (const std::exception &e) {
                    return QString::fromUtf8(e.what());
                }
            }
            if (ch.contains("ca")) {
                try {
                    const auto certs = QSslCertificate::fromData(readFile(ch.value("ca").toString()));
                    if (certs.isEmpty())
                        return "Invalid webhook ca certificate";
                } catch (const std::exception &e) {
                    return QString::fromUtf8(e.what());
                }
            }
        } else if (type == "telegram") {
            if (ch.value("chat_id").toVariant().toString().trimmed().isEmpty())
                return "Telegram chat_id required";
            try {
                if (QString::fromUtf8(readFile(ch.value("bot_token_file").toString(), 4096)).trimmed().isEmpty())
                    return "Empty Telegram bot_token_file";
            } catch (const std::exception &e) {
                return QString::fromUtf8(e.what());
            }
        } else if (type == "smtp") {
            if (ch.value("host").toString().trimmed().isEmpty())
                return "SMTP host required";
            const int port = ch.value("port").toInt(0);
            if (port < 1 || port > 65535)
                return "Invalid SMTP port";
            const QString sec = ch.value("security").toString("starttls");
            if (!QStringList{"starttls", "tls", "none"}.contains(sec))
                return "SMTP security must be starttls|tls|none";
            if (ch.value("from").toString().trimmed().isEmpty() || !ch.value("to").isArray() ||
                ch.value("to").toArray().isEmpty())
                return "SMTP from and non-empty to array required";
            if (ch.contains("password_file")) {
                try {
                    readFile(ch.value("password_file").toString(), 4096);
                } catch (const std::exception &e) {
                    return QString::fromUtf8(e.what());
                }
            }
        } else if (type == "syslog") {
            if (ch.value("host").toString().trimmed().isEmpty())
                return "Syslog forwarding host required";
            const int port = ch.value("port").toInt(0);
            if (port < 1 || port > 65535)
                return "Invalid syslog forwarding port";
            const QString proto = ch.value("protocol").toString("udp");
            if (proto != "udp" && proto != "tcp")
                return "Syslog forwarding protocol must be udp|tcp";
        } else {
            return "Unknown notification channel type: " + type;
        }
    }
    return {};
}

Notifier::Notifier(const QJsonObject &config, QObject *parent) : QObject(parent) {
    const QString err = notificationsConfigurationError(config);
    require(err.isEmpty(), err);
    minSeverity_ = config.value("min_severity").toString("high");
    ratePerMinute_ = config.value("rate_per_minute").toInt(30);
    for (const auto &v : config.value("channels").toArray()) {
        const auto o = v.toObject();
        Channel ch;
        ch.type = o.value("type").toString();
        if (ch.type == "webhook") {
            ch.url = o.value("url").toString();
            if (o.contains("bearer_token_file"))
                ch.bearerToken = QString::fromUtf8(readFile(o.value("bearer_token_file").toString(), 8192)).trimmed();
            if (o.contains("ca"))
                ch.caCerts = QSslCertificate::fromData(readFile(o.value("ca").toString()));
        } else if (ch.type == "telegram") {
            ch.chatId = o.value("chat_id").toVariant().toString().trimmed();
            ch.botToken = QString::fromUtf8(readFile(o.value("bot_token_file").toString(), 4096)).trimmed();
        } else if (ch.type == "smtp") {
            ch.host = o.value("host").toString().trimmed();
            ch.port = o.value("port").toInt();
            ch.security = o.value("security").toString("starttls");
            ch.username = o.value("username").toString();
            if (o.contains("password_file"))
                ch.password = QString::fromUtf8(readFile(o.value("password_file").toString(), 4096)).trimmed();
            ch.from = o.value("from").toString().trimmed();
            for (const auto &t : o.value("to").toArray())
                if (!t.toString().trimmed().isEmpty())
                    ch.to << t.toString().trimmed();
        } else if (ch.type == "syslog") {
            ch.host = o.value("host").toString().trimmed();
            ch.port = o.value("port").toInt();
            ch.protocol = o.value("protocol").toString("udp");
        }
        channels_ << ch;
    }
}

void Notifier::send(int channelIndex, const QJsonObject &incident, Callback callback) {
    if (channelIndex < 0 || channelIndex >= channels_.size()) {
        callback(false, "Channel index out of range");
        return;
    }
    const Channel &ch = channels_[channelIndex];
    if (ch.type == "webhook")
        sendWebhook(ch, incident, std::move(callback));
    else if (ch.type == "telegram")
        sendTelegram(ch, incident, std::move(callback));
    else if (ch.type == "smtp")
        sendSmtp(ch, incident, std::move(callback));
    else if (ch.type == "syslog")
        sendSyslog(ch, incident, std::move(callback));
    else
        callback(false, "Unsupported channel type");
}

void Notifier::sendTest(std::function<void(const QJsonArray &results)> callback) {
    if (channels_.isEmpty()) {
        callback(QJsonArray{});
        return;
    }
    const QJsonObject sample{
        {"id", 0},
        {"title", "Sentinel SIEM test notification"},
        {"severity", "high"},
        {"host", "sentinel-server"},
        {"time", now()},
        {"tags", "test"},
    };
    auto remaining = std::make_shared<int>(channels_.size());
    auto results = std::make_shared<QJsonArray>(QJsonArray{});
    for (int i = 0; i < channels_.size(); ++i)
        results->append(QJsonObject{});
    for (int i = 0; i < channels_.size(); ++i) {
        const QString type = channels_[i].type;
        send(i, sample, [remaining, results, i, type, callback](bool ok, const QString &err) {
            (*results)[i] = QJsonObject{{"channel", i}, {"type", type}, {"ok", ok}, {"error", err}};
            if (--(*remaining) == 0)
                callback(*results);
        });
    }
}

void Notifier::sendWebhook(const Channel &ch, const QJsonObject &incident, Callback cb) {
    QNetworkRequest req{QUrl(ch.url)};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setTransferTimeout(8000);
    if (!ch.bearerToken.isEmpty())
        req.setRawHeader("Authorization", "Bearer " + ch.bearerToken.toUtf8());
    if (!ch.caCerts.isEmpty()) {
        auto ssl = QSslConfiguration::defaultConfiguration();
        ssl.setCaCertificates(ch.caCerts);
        req.setSslConfiguration(ssl);
    }
    const QByteArray body = QJsonDocument(incident).toJson(QJsonDocument::Compact);
    auto *reply = nam_.post(req, body);
    connect(reply, &QNetworkReply::finished, this, [reply, cb = std::move(cb)] {
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const bool ok = reply->error() == QNetworkReply::NoError && status >= 200 && status < 300;
        const QString err = ok ? QString()
                               : (status > 0 ? QString("HTTP %1: %2").arg(status).arg(reply->errorString())
                                             : reply->errorString());
        reply->deleteLater();
        cb(ok, err);
    });
}

void Notifier::sendTelegram(const Channel &ch, const QJsonObject &incident, Callback cb) {
    QNetworkRequest req{QUrl(QString("https://api.telegram.org/bot%1/sendMessage").arg(ch.botToken))};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setTransferTimeout(8000);
    const QByteArray body = QJsonDocument(
                                QJsonObject{{"chat_id", ch.chatId}, {"text", formatIncidentText(incident)}})
                                .toJson(QJsonDocument::Compact);
    auto *reply = nam_.post(req, body);
    connect(reply, &QNetworkReply::finished, this, [reply, cb = std::move(cb)] {
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const bool ok = reply->error() == QNetworkReply::NoError && status >= 200 && status < 300;
        const QString err = ok ? QString()
                               : (status > 0 ? QString("HTTP %1: %2").arg(status).arg(reply->errorString())
                                             : reply->errorString());
        reply->deleteLater();
        cb(ok, err);
    });
}

void Notifier::sendSyslog(const Channel &ch, const QJsonObject &incident, Callback cb) {
    const QString cef = QString("CEF:0|Sentinel|SIEM|0.4|%1|%2|%3|dhost=%4 rt=%5\n")
                            .arg(cefEscape(incident.value("detection_id").toString("incident")),
                                 cefEscape(incident.value("title").toString()),
                                 QString::number(cefSeverity(incident.value("severity").toString())),
                                 cefEscape(incident.value("host").toString()),
                                 cefEscape(incident.value("time").toString()));
    const QByteArray payload = cef.toUtf8();
    if (ch.protocol == "udp") {
        QHostAddress addr(ch.host);
        if (addr.isNull()) {
            const auto addrs = QHostInfo::fromName(ch.host).addresses();
            if (!addrs.isEmpty())
                addr = addrs.first();
        }
        if (addr.isNull()) {
            cb(false, "Cannot resolve syslog host: " + ch.host);
            return;
        }
        QUdpSocket udp;
        const qint64 n = udp.writeDatagram(payload, addr, quint16(ch.port));
        if (n == payload.size())
            cb(true, {});
        else
            cb(false, udp.errorString());
        return;
    }
    auto *tcp = new QTcpSocket(this);
    auto finished = std::make_shared<bool>(false);
    auto done = [tcp, finished, cb](bool ok, const QString &err) {
        if (*finished)
            return;
        *finished = true;
        tcp->abort();
        tcp->deleteLater();
        cb(ok, err);
    };
    auto *timer = new QTimer(tcp);
    timer->setSingleShot(true);
    timer->start(5000);
    connect(timer, &QTimer::timeout, tcp, [done] { done(false, "Syslog TCP timeout"); });
    connect(tcp, &QTcpSocket::errorOccurred, tcp, [tcp, done] { done(false, tcp->errorString()); });
    connect(tcp, &QTcpSocket::connected, tcp, [tcp, payload, done] {
        tcp->write(payload);
        tcp->flush();
        done(true, {});
    });
    tcp->connectToHost(ch.host, quint16(ch.port));
}

void Notifier::sendSmtp(const Channel &ch, const QJsonObject &incident, Callback cb) {
    auto *sock = new QSslSocket(this);
    enum class Step { Greeting, Ehlo1, StartTls, Ehlo2, Auth, MailFrom, RcptTo, DataCmd, DataBody, Quit };
    struct State {
        Step step = Step::Greeting;
        int rcptIdx = 0;
        QByteArray buf;
        bool finished = false;
    };
    auto st = std::make_shared<State>();
    auto finish = [sock, st, cb = std::move(cb)](bool ok, const QString &err) {
        if (st->finished)
            return;
        st->finished = true;
        sock->abort();
        sock->deleteLater();
        cb(ok, err);
    };
    auto *timer = new QTimer(sock);
    timer->setSingleShot(true);
    timer->start(8000);
    connect(timer, &QTimer::timeout, sock, [finish] { finish(false, "SMTP timeout"); });
    connect(sock, &QSslSocket::errorOccurred, sock, [sock, finish] { finish(false, sock->errorString()); });
    connect(sock, &QSslSocket::sslErrors, sock, [finish](const QList<QSslError> &errs) {
        finish(false, errs.isEmpty() ? QString("SMTP TLS error") : errs.first().errorString());
    });

    auto sendNextLine = [sock, ch, st, incident, finish]() {
        auto writeLine = [&](const QByteArray &line) { sock->write(line + "\r\n"); };
        switch (st->step) {
        case Step::Greeting:
            st->step = Step::Ehlo1;
            writeLine("EHLO sentinel.local");
            break;
        case Step::Ehlo1:
            if (ch.security == "starttls") {
                st->step = Step::StartTls;
                writeLine("STARTTLS");
            } else if (!ch.username.isEmpty()) {
                st->step = Step::Auth;
                const QByteArray auth = QByteArray(1, '\0') + ch.username.toUtf8() + '\0' + ch.password.toUtf8();
                writeLine("AUTH PLAIN " + auth.toBase64());
            } else {
                st->step = Step::MailFrom;
                writeLine("MAIL FROM:<" + ch.from.toUtf8() + ">");
            }
            break;
        case Step::StartTls:
            sock->startClientEncryption();
            break;
        case Step::Ehlo2:
            if (!ch.username.isEmpty()) {
                st->step = Step::Auth;
                const QByteArray auth = QByteArray(1, '\0') + ch.username.toUtf8() + '\0' + ch.password.toUtf8();
                writeLine("AUTH PLAIN " + auth.toBase64());
            } else {
                st->step = Step::MailFrom;
                writeLine("MAIL FROM:<" + ch.from.toUtf8() + ">");
            }
            break;
        case Step::Auth:
            st->step = Step::MailFrom;
            writeLine("MAIL FROM:<" + ch.from.toUtf8() + ">");
            break;
        case Step::MailFrom:
            st->step = Step::RcptTo;
            st->rcptIdx = 0;
            writeLine("RCPT TO:<" + ch.to[st->rcptIdx].toUtf8() + ">");
            break;
        case Step::RcptTo:
            ++st->rcptIdx;
            if (st->rcptIdx < ch.to.size()) {
                writeLine("RCPT TO:<" + ch.to[st->rcptIdx].toUtf8() + ">");
            } else {
                st->step = Step::DataCmd;
                writeLine("DATA");
            }
            break;
        case Step::DataCmd: {
            st->step = Step::DataBody;
            QString bodyText = formatIncidentText(incident) + "\r\n";
            if (bodyText.startsWith('.'))
                bodyText.prepend('.');
            bodyText.replace("\r\n.", "\r\n..");
            const QByteArray msg = "From: <" + ch.from.toUtf8() + ">\r\n" +
                                   "To: <" + ch.to.join(", ").toUtf8() + ">\r\n" +
                                   "Subject: [Sentinel SIEM] " +
                                   incident.value("title").toString().replace('\r', ' ').replace('\n', ' ').toUtf8() +
                                   "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
                                   bodyText.toUtf8() + "\r\n.\r\n";
            sock->write(msg);
            break;
        }
        case Step::DataBody:
            st->step = Step::Quit;
            writeLine("QUIT");
            break;
        case Step::Quit:
            finish(true, {});
            break;
        }
    };

    connect(sock, &QSslSocket::encrypted, sock, [sock, st] {
        if (st->step == Step::StartTls) {
            st->step = Step::Ehlo2;
            sock->write("EHLO sentinel.local\r\n");
        }
    });

    connect(sock, &QSslSocket::readyRead, sock, [sock, st, finish, sendNextLine] {
        st->buf.append(sock->readAll());
        while (st->buf.contains("\r\n")) {
            const int nl = st->buf.indexOf("\r\n");
            const QByteArray line = st->buf.left(nl);
            st->buf.remove(0, nl + 2);
            if (line.size() < 3)
                continue;
            const int code = line.left(3).toInt();
            const bool more = (line.size() >= 4 && line[3] == '-');
            if (more)
                continue;
            const bool expected354 = (st->step == Step::DataCmd);
            if ((expected354 && code != 354) || (!expected354 && code >= 400) || code == 0) {
                finish(false, "SMTP error: " + QString::fromUtf8(line));
                return;
            }
            sendNextLine();
            if (st->finished)
                return;
        }
    });

    if (ch.security == "tls")
        sock->connectToHostEncrypted(ch.host, quint16(ch.port));
    else
        sock->connectToHost(ch.host, quint16(ch.port));
}

} // namespace siem::fleet
