#pragma once
#include "core/scanner.h"
#include "policy.h"
#include "queue.h"
#include "transport.h"
#include <QProcess>
#include <QUdpSocket>

namespace siem::fleet {
class Agent final : public QObject {
    Q_OBJECT
  public:
    Agent(const QJsonObject &config, const QString &configPath, QObject *parent = nullptr);
    ~Agent() override;
    void start();
    static int pollJsonlFiles(Queue &queue, const QJsonArray &files, const QString &hostname, int maxQueueEvents,
                              QString *errorOut = nullptr);

  private:
    QJsonObject config_;
    AgentCapabilities capabilities_;
    Queue queue_;
    RpcClient client_;
    PolicyController policy_;
    Scanner scanner_;
    QUdpSocket syslog_;
    QProcess journal_;
    QTimer poll_, sources_, schedule_;
    QByteArray journalBuffer_;
    QString sourceError_, connectionError_, scanCommand_;
    QStringList scanPaths_;
    QJsonObject scanSummary_;
    int failures_ = 0;
    qint64 rejected_ = 0;
    qint64 timeOffsetMs_ = 0;
    bool hasTimeOffset_ = false;
    bool enrolled_ = false;
    bool renewing_ = false;
    bool downloadingUpdate_ = false;
    qint64 stagedSeq_ = 0;
    qint64 failedSeq_ = 0;
    qint64 downloadOffset_ = 0;
    QString updateStatus_ = "idle";
    QString updateError_;
    QJsonObject targetUpdate_;
    QDateTime certNotAfter_;
    void refreshCertExpiry();
    void renewCertificate();
    void startUpdateDownload(const QJsonObject &target);
    void downloadNextChunk();
    void synchronize();
    void sourceTick();
    void startJournal();
    void windowsEvents();
    bool enqueue(Event event);
    QJsonObject health() const;
    void scan(const QString &command = {}, const QJsonObject &payload = {});
    void scanNext();
    void collectTriage(const QString &commandId);
    void setIsolated(const QString &commandId, bool isolated, const QString &reason = {});
    void commandResult(const QString &id, const QJsonObject &result);
};
} // namespace siem::fleet
