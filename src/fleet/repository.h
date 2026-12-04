#pragma once
#include "common.h"

namespace siem::fleet {
class Repository final {
  public:
    explicit Repository(Store &store);
    void addOperator(const QString &fingerprint, const QString &name, const QString &role);
    QJsonObject dispatch(const QString &identity, const QString &method, const QJsonObject &params);
    QJsonObject dispatchLocalAdmin(const QString &method, const QJsonObject &params);
    QJsonObject monitoringSnapshot() const;
    void ingestRadar(const QJsonArray &flows, const QJsonArray &alerts);
    void retainRadar();
    bool isAdmin(const QString &identity) const;
    QJsonArray prepareNotifications(const QString &minSeverity, int channelCount, int ratePerMinute);
    void recordNotificationResult(const QJsonArray &ids, bool ok, const QString &error);
    void checkDeviceHealth(int offlineMinutes);
    void setRenewalConfig(const QJsonObject &config) {
        renewalConfig_ = config;
    }
    void setUpdatesConfig(const QJsonObject &config) {
        updatesConfig_ = config;
    }
    void setDiscoveryConfig(const QJsonObject &config) {
        discoveryConfig_ = config;
    }
    void observeHost(const QString &ip, const QString &mac, const QString &seenBy);

  private:
    Store &store_;
    QJsonObject renewalConfig_;
    QJsonObject updatesConfig_;
    QJsonObject discoveryConfig_;
    void audit(const QString &identity, const QString &action, const QJsonObject &detail);
    QJsonObject dispatchAuthorized(const QString &identity, const QString &role, const QString &name,
                                   const QString &method, const QJsonObject &params);
    QJsonObject enroll(const QString &identity, const QJsonObject &params);
    QJsonObject poll(const QString &identity, const QJsonObject &params);
    QJsonObject renew(const QString &identity);
    QJsonObject updateChunk(const QString &identity, const QJsonObject &params);
    QJsonObject policy(const QString &group) const;
};
} // namespace siem::fleet
