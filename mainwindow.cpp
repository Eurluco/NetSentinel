#include "mainwindow.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QHeaderView>
#include <QNetworkInterface>
#include <QHostAddress>
#include <QTime>
#include <QSet>
#include <QtGlobal>

static QList<int> parsePortsExpression(const QString &expr) {
    QList<int> result;
    QSet<int> seen;

    for (const QString &rawPart : expr.split(',', Qt::SkipEmptyParts)) {
        QString part = rawPart.trimmed();
        if (part.contains('-')) {
            QStringList bounds = part.split('-', Qt::SkipEmptyParts);
            if (bounds.size() == 2) {
                bool ok1 = false, ok2 = false;
                int a = bounds[0].trimmed().toInt(&ok1);
                int b = bounds[1].trimmed().toInt(&ok2);
                if (ok1 && ok2) {
                    if (a > b) qSwap(a, b);
                    a = qMax(1, a);
                    b = qMin(65535, b);
                    for (int p = a; p <= b; ++p) {
                        if (!seen.contains(p)) {
                            seen.insert(p);
                            result.append(p);
                        }
                    }
                }
            }
        } else {
            bool ok = false;
            int p = part.toInt(&ok);
            if (ok && p >= 1 && p <= 65535 && !seen.contains(p)) {
                seen.insert(p);
                result.append(p);
            }
        }
    }
    return result;
}

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    m_scanner = new NetworkScanner(this);
    setupUi();
    applyDarkTheme();
    populateNetworkInterfaces();

    connect(m_startBtn, &QPushButton::clicked, this, &MainWindow::onStartClicked);
    connect(m_stopBtn, &QPushButton::clicked, this, &MainWindow::onStopClicked);
    connect(m_allPortsBtn, &QPushButton::clicked, this, &MainWindow::onAllPortsClicked);
    connect(m_scanner, &NetworkScanner::resultFound, this, &MainWindow::onResultFound);
    connect(m_scanner, &NetworkScanner::progressUpdated, this, &MainWindow::onProgressUpdated);
    connect(m_scanner, &NetworkScanner::scanFinished, this, &MainWindow::onScanFinished);
    connect(m_scanner, &NetworkScanner::logMessage, this, &MainWindow::appendLog);
}

void MainWindow::setupUi() {
    setWindowTitle("NetSentinel - Auditeur Reseau Local (RFC 1918)");
    resize(1040, 640);

    auto *central = new QWidget(this);
    auto *mainLayout = new QVBoxLayout(central);

    // Barre de configuration
    auto *configLayout = new QHBoxLayout();
    m_interfaceCombo = new QComboBox();
    m_subnetEdit = new QLineEdit("192.168.1");
    m_subnetEdit->setMaximumWidth(135);
    m_subnetEdit->setToolTip("Sous-reseau (ex: 192.168.1) ou IP complete (ex: 10.254.101.189)");

    m_startHostSpin = new QSpinBox();
    m_startHostSpin->setRange(1, 254);
    m_startHostSpin->setValue(1);

    m_endHostSpin = new QSpinBox();
    m_endHostSpin->setRange(1, 254);
    m_endHostSpin->setValue(254);

    m_portsEdit = new QLineEdit("21,22,23,53,80,135,139,443,445,3306,3389,5555,8080");
    m_portsEdit->setMinimumWidth(190);
    m_portsEdit->setToolTip("Ports separes par virgule ou plages avec tiret (ex: 22,80,1-1024)");

    m_allPortsBtn = new QPushButton("Tous (1-65535)");
    m_allPortsBtn->setToolTip("Scanner tous les ports TCP de 1 a 65535");

    m_startBtn = new QPushButton("Lancer Audit");
    m_stopBtn = new QPushButton("Stop");
    m_stopBtn->setEnabled(false);

    configLayout->addWidget(new QLabel("Interface:"));
    configLayout->addWidget(m_interfaceCombo);
    configLayout->addWidget(new QLabel("IP / Reseau:"));
    configLayout->addWidget(m_subnetEdit);
    configLayout->addWidget(new QLabel("De ."));
    configLayout->addWidget(m_startHostSpin);
    configLayout->addWidget(new QLabel("a ."));
    configLayout->addWidget(m_endHostSpin);
    configLayout->addWidget(new QLabel("Ports:"));
    configLayout->addWidget(m_portsEdit);
    configLayout->addWidget(m_allPortsBtn);
    configLayout->addWidget(m_startBtn);
    configLayout->addWidget(m_stopBtn);

    // Tableau des resultats
    m_resultsTable = new QTableWidget(0, 6);
    m_resultsTable->setHorizontalHeaderLabels({"Adresse IP", "Hote", "Port", "Service", "Risque", "Banniere"});
    m_resultsTable->horizontalHeader()->setStretchLastSection(true);
    m_resultsTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_resultsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_resultsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);

    // Progression et console
    m_progressBar = new QProgressBar();
    m_progressBar->setValue(0);

    m_logConsole = new QPlainTextEdit();
    m_logConsole->setReadOnly(true);
    m_logConsole->setMaximumHeight(130);

    mainLayout->addLayout(configLayout);
    mainLayout->addWidget(m_resultsTable);
    mainLayout->addWidget(m_progressBar);
    mainLayout->addWidget(m_logConsole);

    setCentralWidget(central);
}

void MainWindow::applyDarkTheme() {
    setStyleSheet(R"(
        QMainWindow, QWidget { background-color: #0d1117; color: #c9d1d9; font-family: 'Segoe UI', Consolas, sans-serif; font-size: 13px; }
        QLineEdit, QSpinBox, QComboBox, QPlainTextEdit { background-color: #161b22; border: 1px solid #30363d; border-radius: 4px; padding: 4px 6px; color: #e6edf3; }
        QPushButton { background-color: #1f6feb; color: #ffffff; border: none; border-radius: 4px; padding: 6px 12px; font-weight: bold; }
        QPushButton:hover { background-color: #388bfd; }
        QPushButton:disabled { background-color: #21262d; color: #484f58; }
        QTableWidget { background-color: #0d1117; gridline-color: #21262d; border: 1px solid #30363d; }
        QHeaderView::section { background-color: #161b22; color: #58a6ff; padding: 6px; border: 1px solid #30363d; font-weight: bold; }
        QProgressBar { background-color: #161b22; border: 1px solid #30363d; border-radius: 4px; text-align: center; }
        QProgressBar::chunk { background-color: #2ea043; }
    )");
}

void MainWindow::populateNetworkInterfaces() {
    m_interfaceCombo->clear();
    for (const QNetworkInterface &iface : QNetworkInterface::allInterfaces()) {
        if (!(iface.flags() & QNetworkInterface::IsUp) || (iface.flags() & QNetworkInterface::IsLoopBack))
            continue;

        for (const QNetworkAddressEntry &entry : iface.addressEntries()) {
            QHostAddress ip = entry.ip();
            if (ip.protocol() == QAbstractSocket::IPv4Protocol && NetworkScanner::isPrivateOrLoopback(ip)) {
                QString ipStr = ip.toString();
                QString prefix = ipStr.section('.', 0, 2);
                m_interfaceCombo->addItem(QString("%1 (%2)").arg(iface.humanReadableName(), ipStr), prefix);
            }
        }
    }

    if (m_interfaceCombo->count() > 0) {
        m_subnetEdit->setText(m_interfaceCombo->currentData().toString());
    }
    connect(m_interfaceCombo, &QComboBox::currentIndexChanged, this, [this](int idx) {
        m_subnetEdit->setText(m_interfaceCombo->itemData(idx).toString());
    });
}

void MainWindow::onAllPortsClicked() {
    m_portsEdit->setText("1-65535");

    int hostCount = qMax(1, m_endHostSpin->value() - m_startHostSpin->value() + 1);
    long long total = static_cast<long long>(hostCount) * 65535LL;
    appendLog(QString("[INFO] Plage 1-65535 selectionnee (%1 sondes potentielles). Conseil : ciblez 1 seule IP pour un scan complet.")
                  .arg(total));
}

void MainWindow::onStartClicked() {
    m_resultsTable->setRowCount(0);
    m_progressBar->setValue(0);

    QString subnetText = m_subnetEdit->text().trimmed();
    QHostAddress directAddr(subnetText);
    if (directAddr.protocol() == QAbstractSocket::IPv4Protocol) {
        QStringList octets = subnetText.split('.');
        if (octets.size() == 4) {
            bool okLast = false;
            int lastOctet = octets[3].toInt(&okLast);
            if (okLast && lastOctet >= 1 && lastOctet <= 254) {
                subnetText = QString("%1.%2.%3").arg(octets[0], octets[1], octets[2]);
                m_subnetEdit->setText(subnetText);
                m_startHostSpin->setValue(lastOctet);
                m_endHostSpin->setValue(lastOctet);
            }
        }
    }

    QList<int> ports = parsePortsExpression(m_portsEdit->text());
    if (ports.isEmpty()) {
        appendLog("[ERREUR] Aucun port ou plage valide (ex: 22,80,443 ou 1-1024).");
        return;
    }

    int timeoutMs = (ports.size() > 500) ? 90 : 180;

    m_startBtn->setEnabled(false);
    m_stopBtn->setEnabled(true);
    m_scanner->startScan(subnetText, m_startHostSpin->value(), m_endHostSpin->value(), ports, timeoutMs);
}

void MainWindow::onStopClicked() {
    m_scanner->stopScan();
    m_stopBtn->setEnabled(false);
}

void MainWindow::onResultFound(const ScanResult &res) {
    int row = m_resultsTable->rowCount();
    m_resultsTable->insertRow(row);

    m_resultsTable->setItem(row, 0, new QTableWidgetItem(res.ip));
    m_resultsTable->setItem(row, 1, new QTableWidgetItem(res.hostname));
    m_resultsTable->setItem(row, 2, new QTableWidgetItem(QString::number(res.port)));
    m_resultsTable->setItem(row, 3, new QTableWidgetItem(res.service));

    auto *riskItem = new QTableWidgetItem(res.riskLevel);
    if (res.riskLevel == "ELEVE") riskItem->setForeground(QColor("#f85149"));
    else if (res.riskLevel == "MOYEN") riskItem->setForeground(QColor("#58a6ff"));
    else riskItem->setForeground(QColor("#3fb950"));

    m_resultsTable->setItem(row, 4, riskItem);
    m_resultsTable->setItem(row, 5, new QTableWidgetItem(res.banner.isEmpty() ? "-" : res.banner));
}

void MainWindow::onProgressUpdated(int current, int total) {
    m_progressBar->setMaximum(total);
    m_progressBar->setValue(current);
}

void MainWindow::onScanFinished() {
    m_startBtn->setEnabled(true);
    m_stopBtn->setEnabled(false);
    appendLog("[OK] Audit termine.");
}

void MainWindow::appendLog(const QString &text) {
    QString timestamp = QTime::currentTime().toString("HH:mm:ss");
    m_logConsole->appendPlainText(QString("[%1] %2").arg(timestamp, text));
}