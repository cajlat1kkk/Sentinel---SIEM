#pragma once
#include <QDialog>
#include <QJsonObject>

namespace siem {
// Local operations run as the desktop user; never request elevation.
class MaintenanceDialog final : public QDialog {
  public:
    explicit MaintenanceDialog(QWidget *parent = nullptr, const QString &language = {},
                               const QString &serverHost = {});
    QJsonObject issuedDeployment() const { return issued_; }
    void reject() override;

  private:
    bool running_ = false;
    QJsonObject issued_;
};
} // namespace siem
