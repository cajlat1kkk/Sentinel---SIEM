#include "scanner.h"
#include <QCryptographicHash>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QProcess>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUuid>
#include <QtConcurrent>

namespace siem {
namespace {
bool runExternalClam(const QString &bin, const QStringList &arguments, std::atomic_bool &cancel,
                     QByteArray *outputOut, int *exitCodeOut, QProcess::ExitStatus *statusOut,
                     QString *startErrOut) {
    QProcess p;
    p.setProcessChannelMode(QProcess::MergedChannels);
    p.start(bin, arguments);
    if (!p.waitForStarted(5000)) {
        if (startErrOut)
            *startErrOut = p.errorString();
        return false;
    }
    QElapsedTimer timer;
    timer.start();
    QByteArray buffer;
    while (p.state() != QProcess::NotRunning && !cancel && timer.elapsed() < 1800000) {
        p.waitForFinished(100);
        buffer += p.readAll();
        if (buffer.size() > 4 * 1024 * 1024)
            break;
    }
    if (p.state() != QProcess::NotRunning) {
        p.kill();
        p.waitForFinished(3000);
    }
    buffer += p.readAll();
    if (outputOut)
        *outputOut = buffer;
    if (exitCodeOut)
        *exitCodeOut = p.exitCode();
    if (statusOut)
        *statusOut = p.exitStatus();
    return timer.elapsed() < 1800000 && buffer.size() <= 4 * 1024 * 1024;
}

void collectFoundSignatures(const QByteArray &buffer, QSet<QString> &detected, QList<Finding> &findings) {
    static const QRegularExpression foundRe(QStringLiteral("^(.*): (.+) FOUND\\s*$"));
    for (const auto &line : QString::fromUtf8(buffer).split('\n')) {
        const auto m = foundRe.match(line);
        if (m.hasMatch()) {
            const QString file = m.captured(1);
            if (!detected.contains(file)) {
                findings.append({file, m.captured(2), Scanner::hashFile(file)});
                detected.insert(file);
            }
        }
    }
}
} // namespace

Scanner::Scanner(QObject *p) : QObject(p) {
    connect(&watcher_, &QFutureWatcher<ScanResult>::finished, this,
            [this] { emit finished(watcher_.result()); });
}

Scanner::~Scanner() {
    cancel();
    watcher_.waitForFinished();
}

AvEngine Scanner::parseEngine(const QString &name) {
    const QString k = name.trimmed().toLower();
    if (k == QLatin1String("off") || k == QLatin1String("disabled") || k == QLatin1String("none"))
        return AvEngine::Off;
    if (k == QLatin1String("builtin") || k == QLatin1String("sha256"))
        return AvEngine::Builtin;
    if (k == QLatin1String("clamd") || k == QLatin1String("clamdscan"))
        return AvEngine::Clamd;
    if (k == QLatin1String("clamscan"))
        return AvEngine::Clamscan;
    return AvEngine::Auto;
}

QString Scanner::engineName(AvEngine engine) {
    switch (engine) {
    case AvEngine::Auto:
        return QStringLiteral("auto");
    case AvEngine::Clamd:
        return QStringLiteral("clamd");
    case AvEngine::Clamscan:
        return QStringLiteral("clamscan");
    case AvEngine::Builtin:
        return QStringLiteral("builtin");
    case AvEngine::Off:
        return QStringLiteral("off");
    }
    return QStringLiteral("auto");
}

bool Scanner::start(const QString &path, const QMap<QString, QString> &hashes, bool clam,
                    const QStringList &exclusions) {
    return startWithEngine(path, hashes, clam ? AvEngine::Clamscan : AvEngine::Builtin, exclusions);
}

bool Scanner::startWithEngine(const QString &path, const QMap<QString, QString> &hashes, AvEngine engine,
                              const QStringList &exclusions) {
    if (busy())
        return false;
    cancel_ = false;
    watcher_.setFuture(QtConcurrent::run([this, path, hashes, engine, exclusions] {
        return scanWithEngine(path, hashes, cancel_, engine, exclusions);
    }));
    return true;
}

void Scanner::cancel() {
    cancel_ = true;
}

QString Scanner::hashFile(const QString &path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    QCryptographicHash h(QCryptographicHash::Sha256);
    if (!h.addData(&f))
        return {};
    return QString::fromLatin1(h.result().toHex());
}

ScanResult Scanner::scan(const QString &path, const QMap<QString, QString> &hashes, std::atomic_bool &cancel,
                         bool useClam, const QStringList &exclusions) {
    return scanWithEngine(path, hashes, cancel, useClam ? AvEngine::Clamscan : AvEngine::Builtin, exclusions);
}

ScanResult Scanner::scanWithEngine(const QString &path, const QMap<QString, QString> &hashes,
                                   std::atomic_bool &cancel, AvEngine engine,
                                   const QStringList &exclusions) {
    ScanResult r;
    if (engine == AvEngine::Off) {
        r.engineUsed = QStringLiteral("off");
        r.errors << QStringLiteral("Антивирусный модуль отключён");
        return r;
    }

    QSet<QString> detected;
    const QByteArray eicar = QByteArray::fromBase64(
        "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=");
    auto inspect = [&](const QString &p) {
        if (cancel)
            return;
        QFileInfo info(p);
        for (const auto &excluded : exclusions) {
            const auto prefix = QDir::cleanPath(QFileInfo(excluded).absoluteFilePath());
            if (info.absoluteFilePath() == prefix || info.absoluteFilePath().startsWith(prefix + '/')) {
                ++r.skipped;
                return;
            }
        }
        if (info.isSymLink() || !info.isFile() || info.size() > 256LL * 1024 * 1024) {
            ++r.skipped;
            return;
        }
        QFile f(p);
        if (!f.open(QIODevice::ReadOnly)) {
            ++r.skipped;
            if (r.errors.size() < 100)
                r.errors << p + ": " + f.errorString();
            return;
        }
        QCryptographicHash hash(QCryptographicHash::Sha256);
        QByteArray tail;
        bool test = false;
        qint64 total = 0;
        while (!f.atEnd() && !cancel) {
            auto b = f.read(1024 * 1024);
            if (b.isEmpty() && f.error() != QFileDevice::NoError)
                break;
            total += b.size();
            if (total > 256LL * 1024 * 1024)
                break;
            hash.addData(b);
            auto joined = tail + b;
            if (joined.contains(eicar))
                test = true;
            tail = joined.right(128);
        }
        if (cancel)
            return;
        if (f.error() != QFileDevice::NoError || total > 256LL * 1024 * 1024) {
            ++r.skipped;
            if (r.errors.size() < 100)
                r.errors << p + ": ошибка чтения / лимит размера";
            return;
        }
        ++r.scanned;
        auto sha = QString::fromLatin1(hash.result().toHex());
        auto sig = test ? QString("EICAR-Test-File") : hashes.value(sha);
        if (!sig.isEmpty()) {
            r.findings.append({info.absoluteFilePath(), sig, sha});
            detected.insert(info.absoluteFilePath());
        }
    };

    QFileInfo root(path);
    if (!root.exists()) {
        r.errors << "Путь не существует";
        return r;
    }
    if (root.isSymLink()) {
        r.errors << "Символические ссылки не сканируются";
        return r;
    }
    if (root.isDir()) {
        QDirIterator it(path, QDir::Files | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot,
                        QDirIterator::Subdirectories);
        while (it.hasNext() && !cancel)
            inspect(it.next());
    } else {
        inspect(root.absoluteFilePath());
    }

    r.engineUsed = QStringLiteral("builtin");

    // 1. Lightweight clamd daemon path (0 extra signature RAM in agent process)
    if (!cancel && (engine == AvEngine::Auto || engine == AvEngine::Clamd)) {
        const auto clamdscan = QStandardPaths::findExecutable("clamdscan");
        if (!clamdscan.isEmpty()) {
            QByteArray buffer;
            int exitCode = 2;
            QProcess::ExitStatus exitStatus = QProcess::NormalExit;
            QString startErr;
            const bool withinLimits =
                runExternalClam(clamdscan, {"--infected", "--stdout", "--no-summary", "--", root.absoluteFilePath()},
                                cancel, &buffer, &exitCode, &exitStatus, &startErr);
            if (withinLimits && exitStatus == QProcess::NormalExit && (exitCode == 0 || exitCode == 1)) {
                r.clamUsed = true;
                r.engineUsed = QStringLiteral("clamd");
                collectFoundSignatures(buffer, detected, r.findings);
                r.cancelled = cancel;
                return r;
            }
            // If clamd is not running/installed in Auto or Clamd mode, degrade gracefully to builtin
            // without spawning standalone 1.5 GB clamscan.
        }
    }

    // 2. Standalone clamscan path (explicitly requested via AvEngine::Clamscan / desktop on-demand scan)
    if (!cancel && engine == AvEngine::Clamscan) {
        const auto clam = QStandardPaths::findExecutable("clamscan");
        if (!clam.isEmpty()) {
            QStringList arguments{"--recursive", "--infected", "--stdout", "--max-filesize=256M",
                                  "--alert-exceeds-max=yes", "--follow-dir-symlinks=0",
                                  "--follow-file-symlinks=0"};
            for (const auto &excluded : exclusions) {
                const auto expression =
                    "^" + QRegularExpression::escape(QDir::cleanPath(QFileInfo(excluded).absoluteFilePath())) +
                    "(/|$)";
                arguments << "--exclude=" + expression << "--exclude-dir=" + expression;
            }
            arguments << "--" << root.absoluteFilePath();

            QByteArray buffer;
            int exitCode = 0;
            QProcess::ExitStatus exitStatus = QProcess::NormalExit;
            QString startErr;
            const bool withinLimits =
                runExternalClam(clam, arguments, cancel, &buffer, &exitCode, &exitStatus, &startErr);
            if (!startErr.isEmpty()) {
                r.errors << "ClamAV: " + startErr;
            } else {
                r.clamUsed = true;
                r.engineUsed = QStringLiteral("clamscan");
                if (!withinLimits && buffer.size() > 4 * 1024 * 1024)
                    r.errors << "ClamAV: превышен лимит вывода";
                else if (!withinLimits)
                    r.errors << "ClamAV: превышено время проверки (30 минут)";
                if (!cancel && (exitStatus != QProcess::NormalExit || exitCode > 1))
                    r.errors << "ClamAV: " + QString::fromUtf8(buffer).right(2000);
                collectFoundSignatures(buffer, detected, r.findings);
            }
        }
    }

    r.cancelled = cancel;
    return r;
}

qint64 Scanner::quarantine(Store &store, const Finding &f, const QString &directory, QString *error) {
    const auto fail = [&](const QString &s) {
        *error = s;
        return qint64(0);
    };
    QFileInfo info(f.path);
    if (info.isSymLink() || !info.isFile() || f.sha256.isEmpty() || hashFile(f.path) != f.sha256)
        return fail("Файл изменился после проверки или недоступен. Проверьте его повторно.");
    if (!QDir().mkpath(directory))
        return fail("Не удалось создать карантин");
    QFile::setPermissions(directory, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    auto target =
        QDir(directory).filePath(QUuid::createUuid().toString(QUuid::WithoutBraces) + ".quarantine");
    QFile source(f.path);
    QSaveFile dest(target);
    if (!source.open(QIODevice::ReadOnly) || !dest.open(QIODevice::WriteOnly))
        return fail("Не удалось открыть файл");
    QCryptographicHash hash(QCryptographicHash::Sha256);
    while (!source.atEnd()) {
        auto b = source.read(1024 * 1024);
        if (b.isEmpty() && source.error() != QFileDevice::NoError)
            return fail("Ошибка чтения");
        hash.addData(b);
        if (dest.write(b) != b.size())
            return fail("Ошибка записи карантина");
    }
    if (QString::fromLatin1(hash.result().toHex()) != f.sha256)
        return fail("Файл изменился во время копирования");
    if (!dest.commit())
        return fail(dest.errorString());
    QFile::setPermissions(target, QFile::ReadOwner | QFile::WriteOwner);
    const auto id = store.exec(
        "INSERT INTO quarantine(original,stored,sha256,signature,time,state) VALUES(?,?,?,?,?,'copy')",
        {info.absoluteFilePath(), target, f.sha256, f.signature,
         QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)});
    source.close();
    if (hashFile(f.path) != f.sha256 || !QFile::remove(f.path)) {
        store.audit("quarantine.copy", f.path);
        return fail("Копия сохранена, но исходный файл не удалён. Он ещё не изолирован.");
    }
    store.exec("UPDATE quarantine SET state='isolated' WHERE id=?", {id});
    store.audit("quarantine.isolate", f.path);
    return id;
}

bool Scanner::restore(Store &store, qint64 id, const QString &destination, QString *error) {
    auto list = store.rows("SELECT * FROM quarantine WHERE id=? AND state IN ('isolated','copy')", {id});
    if (list.isEmpty()) {
        *error = "Запись карантина не найдена";
        return false;
    }
    auto r = list.first();
    QFileInfo to(destination);
    if (to.exists() || to.isSymLink()) {
        *error = "Нельзя перезаписать существующий файл";
        return false;
    }
    if (hashFile(r["stored"].toString()) != r["sha256"].toString()) {
        *error = "Контрольная сумма карантина не совпадает";
        return false;
    }
    if (!QFile::copy(r["stored"].toString(), destination)) {
        *error = "Не удалось восстановить файл";
        return false;
    }
    QFile::setPermissions(destination, QFile::ReadOwner | QFile::WriteOwner);
    store.exec("UPDATE quarantine SET state='restored' WHERE id=?", {id});
    store.audit("quarantine.restore", destination);
    return true;
}
} // namespace siem
