#include "window.h"
#include "ui_helpers.h"
#include "chart.h"
#include "core/firewall.h"
#include "fleet/common.h"
#include "language.h"
#include "maintenance_dialog.h"
#include "ngfw_page.h"
#include "theme.h"
#include "visuals.h"
#include <QApplication>
#include <QBoxLayout>
#include <QButtonGroup>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGridLayout>
#include <QHeaderView>
#include <QHostAddress>
#include <QHostInfo>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QPainter>
#include <QPainterPath>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QStandardPaths>
#include <QStyle>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTextDocument>
#include <QtConcurrent>
#ifdef Q_OS_WIN
#include <windows.h>

#include <shellapi.h>
#endif


namespace siem {
using namespace ui_detail;

QWidget *Window::eventsPage(bool alerts) {
    QVBoxLayout *l;
    auto *page = card(&l);
    auto *toolbar = new QHBoxLayout;
    toolbar->addWidget(label(alerts ? QCoreApplication::translate("Window", "Высокий и критический приоритет")
                                    : QCoreApplication::translate("Window", "Журнал событий"),
                             "cardTitle"));
    toolbar->addStretch();
    if (!alerts) {
        auto *filterBar = new QHBoxLayout;
        filterBar->setSpacing(8);
        eventHostFilter_ = new QLineEdit;
        eventHostFilter_->setPlaceholderText(QCoreApplication::translate("Window", "Узел / имя ПК…"));
        eventCodeFilter_ = new QLineEdit;
        eventCodeFilter_->setPlaceholderText(QCoreApplication::translate("Window", "Код события / EventID…"));
        eventUserFilter_ = new QLineEdit;
        eventUserFilter_->setPlaceholderText(QCoreApplication::translate("Window", "Пользователь…"));
        for (auto *f : {eventHostFilter_, eventCodeFilter_, eventUserFilter_}) {
            f->setClearButtonEnabled(true);
            filterBar->addWidget(f);
            connect(f, &QLineEdit::textChanged, this, [this] { searchDebounce_.start(); });
        }
        l->addLayout(filterBar);

        severity_ = new QComboBox;
        severity_->addItem(QCoreApplication::translate("Window", "Все приоритеты"), QString());
        severity_->addItem(severityLabel("critical"), QStringLiteral("critical"));
        severity_->addItem(severityLabel("high"), QStringLiteral("high"));
        severity_->addItem(severityLabel("medium"), QStringLiteral("medium"));
        severity_->addItem(severityLabel("low"), QStringLiteral("low"));
        severity_->addItem(severityLabel("info"), QStringLiteral("info"));
        toolbar->addWidget(severity_);
        connect(severity_, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] {
            eventPage_[0] = 0;
            dirty_ = true;
            refreshData();
        });
        if (collector_) {
            auto *load = button(QCoreApplication::translate("Window", "Импорт журналов"));
            toolbar->addWidget(load);
            connect(load, &QPushButton::clicked, this, &Window::importEvents);
        }
    }
    auto *exportBtn = button(QCoreApplication::translate("Window", "Экспорт страницы CSV"));
    toolbar->addWidget(exportBtn);
    connect(exportBtn, &QPushButton::clicked, this, &Window::exportEvents);
    l->addLayout(toolbar);
    auto *t = table({"ID", QCoreApplication::translate("Window", "Время"),
                     QCoreApplication::translate("Window", "Источник"),
                     QCoreApplication::translate("Window", "Узел"),
                     QCoreApplication::translate("Window", "Приоритет"),
                     QCoreApplication::translate("Window", "Сообщение")});
    t->setColumnWidth(0, 65);
    t->setColumnWidth(1, 170);
    t->setColumnWidth(2, 155);
    t->setColumnWidth(3, 160);
    t->setColumnWidth(4, 145);
    l->addWidget(t, 1);
    const int slot = alerts ? 1 : 0;
    auto *paging = new QHBoxLayout;
    pageLabels_[slot] = label("", "muted");
    previousPage_[slot] = button(QCoreApplication::translate("Window", "← Новее"));
    nextPage_[slot] = button(QCoreApplication::translate("Window", "Старее →"));
    paging->addWidget(pageLabels_[slot]);
    paging->addStretch();
    paging->addWidget(previousPage_[slot]);
    paging->addWidget(nextPage_[slot]);
    l->addLayout(paging);
    connect(previousPage_[slot], &QPushButton::clicked, this, [this, slot] {
        eventPage_[slot] = qMax(0, eventPage_[slot] - 1);
        refreshData();
    });
    connect(nextPage_[slot], &QPushButton::clicked, this, [this, slot] {
        ++eventPage_[slot];
        refreshData();
    });
    if (alerts)
        alerts_ = t;
    else
        events_ = t;
    connect(t, &QTableWidget::cellDoubleClicked, this, [this, t](int, int) { eventDialog(t); });
    return page;
}
void Window::importEvents() {
    if (!collector_) {
        notify(QCoreApplication::translate("Window", "Локальный импорт доступен в режиме базы данных сервера"),
               true);
        return;
    }
    auto path = QFileDialog::getOpenFileName(
        this, QCoreApplication::translate("Window", "Импорт журнала"), {},
        QCoreApplication::translate("Window", "Журналы (*.jsonl *.json *.log *.txt);;Все файлы (*)"));
    if (path.isEmpty())
        return;
    QString error;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    int count = 0;
    try {
        count = collector_->importFile(path, &error);
    } catch (const std::exception &e) {
        error = QString::fromUtf8(e.what());
    }
    QApplication::restoreOverrideCursor();
    notify(error.isEmpty()
               ? QString(QCoreApplication::translate("Window", "Импортировано %1 событий")).arg(count)
               : error,
           !error.isEmpty());
    dirty_ = true;
}
void Window::exportEvents() {
    auto *t = stack_->currentIndex() == 1 ? alerts_ : events_;
    auto path = QFileDialog::getSaveFileName(this, QCoreApplication::translate("Window", "Экспорт событий"),
                                             "events.csv", "CSV (*.csv)");
    if (path.isEmpty())
        return;
    QString out;
    auto quote = [](QString s) {
        if (!s.isEmpty() && QString("=+-@\t\r").contains(s[0]))
            s.prepend('\'');
        s.replace('"', "\"\"");
        return '"' + s + '"';
    };
    for (int row = -1; row < t->rowCount(); ++row) {
        QStringList cells;
        for (int col = 0; col < t->columnCount(); ++col)
            cells << quote(row < 0 ? t->horizontalHeaderItem(col)->text() : t->item(row, col)->text());
        out += cells.join(',') + '\n';
    }
    QString error;
    if (save(path, QByteArray::fromHex("efbbbf") + out.toUtf8(), &error)) {
        if (store_)
            store_->audit("events.export", path);
        notify(QCoreApplication::translate("Window", "Видимые события экспортированы"));
    } else
        notify(error, true);
}
void Window::eventDialog(QTableWidget *t) {
    const auto obj = selectedObject(t);
    if (obj.isEmpty())
        return;
    QDialog d(this);
    d.setWindowTitle(QString(QCoreApplication::translate("Window", "Событие #%1"))
                         .arg(obj.value("id").toInteger()));
    d.resize(780, 560);
    auto *l = new QVBoxLayout(&d);
    auto *text = new QTextEdit;
    text->setReadOnly(true);
    text->setPlainText(QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Indented)));
    l->addWidget(text);
    auto *close = new QDialogButtonBox(QDialogButtonBox::Close);
    l->addWidget(close);
    connect(close, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    d.exec();
}

} // namespace siem
