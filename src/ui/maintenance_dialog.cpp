#include "maintenance_dialog.h"
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QStandardPaths>
#include <QVBoxLayout>

namespace siem {
MaintenanceDialog::MaintenanceDialog(QWidget *parent, const QString &language, const QString &serverHost)
    : QDialog(parent) {
    const bool english = (language.isEmpty() ? QLocale().name() : language).startsWith("en");
    const auto text = [english](const char *ru, const char *en) { return QString::fromUtf8(english ? en : ru); };
    setWindowTitle(text("Обслуживание Sentinel", "Sentinel maintenance"));
    resize(780, 640);
    auto *layout = new QVBoxLayout(this);
    auto *help = new QLabel(text(
        "Выпуск сертификатов, проверка подключения и копирование БД выполняются на этом компьютере. "
        "Нужны Python 3.11+, OpenSSL; для БД — psql, pg_dump и pg_restore в PATH. "
        "Храните CA и копии в приватном каталоге (Windows: ограничьте ACL). Не передавайте ca.key агентам.",
        "Certificate issuance, diagnostics and database backups run on this computer. "
        "Requires Python 3.11+, OpenSSL; database tools: psql, pg_dump and pg_restore on PATH. "
        "Store CA and backups in a private directory (Windows: restrict ACLs). Never send ca.key to agents."));
    help->setWordWrap(true);
    layout->addWidget(help);
    auto *form = new QFormLayout;
    layout->addLayout(form);
    auto *action = new QComboBox;
    action->addItem(text("Новый сервер: CA + сервер + оператор", "New server: CA + server + operator"), "issue-deployment");
    action->addItem(text("Сертификат агента / оператора", "Agent / operator certificate"), "issue-identity");
    action->addItem(text("Диагностика подключения", "Connection diagnostics"), "diagnose");
    action->addItem(text("Резервная копия PostgreSQL", "PostgreSQL backup"), "backup");
    action->addItem(text("Проверить резервную копию", "Verify backup"), "verify-backup");
    form->addRow(text("Действие", "Action"), action);
    auto *host = new QLineEdit(serverHost);
    form->addRow(text("DNS / IP сервера (SAN)", "Server DNS / IP (SAN)"), host);
    auto *name = new QLineEdit("endpoint-01");
    form->addRow(text("Имя сертификата", "Certificate name"), name);
    auto pathRow = [&](const QString &caption, bool file, QLineEdit **field) {
        auto *row = new QWidget;
        auto *rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        *field = new QLineEdit;
        auto *edit = *field;
        rowLayout->addWidget(edit);
        auto *browse = new QPushButton(text("Выбрать…", "Browse…"));
        rowLayout->addWidget(browse);
        connect(browse, &QPushButton::clicked, this, [this, edit, caption, file] {
            const auto selected = file ? QFileDialog::getOpenFileName(this, caption, edit->text(), "JSON (*.json)")
                                       : QFileDialog::getExistingDirectory(this, caption, edit->text());
            if (!selected.isEmpty())
                edit->setText(selected);
        });
        form->addRow(caption, row);
        return row;
    };
    QLineEdit *ca, *config, *output;
    auto *caRow = pathRow(text("Каталог CA (пусто = новый)", "CA directory (empty = new)"), false, &ca);
    auto *configRow = pathRow(text("Профиль JSON", "JSON profile"), true, &config);
    config->setText(QSettings().value("deployment/profile").toString());
    const auto argv = QCoreApplication::arguments();
    const int fleet = argv.indexOf("--fleet");
    if (fleet >= 0 && fleet + 1 < argv.size())
        config->setText(argv[fleet + 1]);
    auto *outputRow = pathRow(text("Каталог результата", "Output directory"), false, &output);
    auto *pathHelp = new QLabel;
    pathHelp->setWordWrap(true);
    layout->addWidget(pathHelp);
    auto updateFields = [=] {
        const auto mode = action->currentData().toString();
        const bool issue = mode.startsWith("issue-");
        form->setRowVisible(host, mode == "issue-deployment");
        form->setRowVisible(name, mode == "issue-identity");
        form->setRowVisible(caRow, issue);
        form->setRowVisible(configRow, mode == "diagnose" || mode == "backup");
        form->setRowVisible(outputRow, mode != "diagnose");
        output->setText(QDir::homePath() + (issue ? "/Sentinel/identities-" + QDateTime::currentDateTimeUtc().toString("yyyyMMdd-HHmmss-zzz") : "/Sentinel/backups"));
        pathHelp->setText(issue ? text(
            "Укажите НОВЫЙ подкаталог результата: существующий каталог не перезаписывается. Для агента/оператора укажите существующий CA. Выпуск не регистрирует личность на сервере.",
            "Enter a NEW output subdirectory; existing directories are refused. Agent/operator issuance requires an existing CA. Issuance does not register the identity on the server.") : text(
            "Для копирования нужен server.json и доступ к его файлу пароля. Для проверки копии выберите backup-* с manifest.json. Проверка архива не заменяет пробное восстановление. Диагностика агента не подтверждает доставку событий.",
            "Backup requires server.json and access to its password file. To verify a backup select backup-* containing manifest.json. Archive verification is not a restore rehearsal. Agent diagnostics do not prove event delivery."));
    };
    connect(action, &QComboBox::currentIndexChanged, this, updateFields);
    updateFields();
    if (serverHost.isEmpty())
        action->setCurrentIndex(2);
    auto *result = new QPlainTextEdit;
    result->setReadOnly(true);
    layout->addWidget(result, 1);
    auto *buttons = new QHBoxLayout;
    auto *start = new QPushButton(text("Выполнить", "Run"));
    auto *close = new QPushButton(text("Закрыть", "Close"));
    buttons->addWidget(start);
    buttons->addWidget(close);
    layout->addLayout(buttons);
    connect(close, &QPushButton::clicked, this, &MaintenanceDialog::reject);
    auto *process = new QProcess(this);
    auto finished = [=, this](int exitCode, QProcess::ExitStatus status) {
        running_ = false;
        start->setEnabled(true);
        close->setEnabled(true);
        action->setEnabled(true);
        const auto data = process->readAllStandardOutput();
        const auto object = QJsonDocument::fromJson(data).object();
        result->setPlainText(QString::fromUtf8(data));
        if (status == QProcess::NormalExit && exitCode == 0 && object["ok"].toBool()) {
            result->appendPlainText(text("Завершено.", "Completed."));
            if (action->currentData() == "issue-deployment")
                issued_ = object;
        } else {
            result->appendPlainText(text("Операция не выполнена. ", "Operation failed. ") + process->errorString());
            result->appendPlainText(QString::fromUtf8(process->readAllStandardError()).left(4096));
        }
    };
    connect(process, &QProcess::finished, this, finished);
    connect(process, &QProcess::errorOccurred, this, [=](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            finished(-1, QProcess::CrashExit);
    });
    connect(start, &QPushButton::clicked, this, [=, this] {
        const QDir app(QCoreApplication::applicationDirPath());
        QString script;
        for (const auto &candidate : {app.filePath("../share/doc/sentinel-siem/scripts/sentinel-maintenance.py"),
                                     app.filePath("maintenance/sentinel-maintenance.py")})
            if (QFileInfo(candidate).isFile()) {
                script = QFileInfo(candidate).canonicalFilePath();
                break;
            }
        QString python = QStandardPaths::findExecutable("python3");
        if (python.isEmpty())
            python = QStandardPaths::findExecutable("python");
        if (script.isEmpty() || python.isEmpty()) {
            result->setPlainText(text("Не найден Python или sentinel-maintenance.py. Проверьте установку.",
                                      "Python or sentinel-maintenance.py not found. Check installation."));
            return;
        }
        const auto mode = action->currentData().toString();
        QStringList arguments{script, mode};
        if (mode == "diagnose" || mode == "backup")
            arguments << "--config" << config->text().trimmed();
        if (mode != "diagnose")
            arguments << "--output" << output->text().trimmed();
        if (mode.startsWith("issue-") && !ca->text().trimmed().isEmpty())
            arguments << "--ca-dir" << ca->text().trimmed();
        if (mode == "issue-deployment")
            arguments << "--server-name" << host->text().trimmed();
        if (mode == "issue-identity")
            arguments << "--name" << name->text().trimmed();
        running_ = true;
        start->setEnabled(false);
        close->setEnabled(false);
        action->setEnabled(false);
        result->setPlainText(text("Выполняется…", "Running…"));
        process->start(python, arguments);
    });
}
void MaintenanceDialog::reject() {
    if (!running_)
        QDialog::reject();
}
} // namespace siem
