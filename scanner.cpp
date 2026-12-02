#include "scanner.h"
#include <QTcpSocket>
#include <QHostInfo>
#include <QtConcurrent>
#include <QFutureWatcher>
#include <QElapsedTimer>
#include <QRegularExpression>
#include <QStringList>
#include <QDataStream>

NetworkScanner::NetworkScanner(QObject *parent) : QObject(parent) {}

bool NetworkScanner::isPrivateOrLoopback(const QHostAddress &addr) {
    if (addr.isLoopback()) return true;
    if (addr.protocol() != QAbstractSocket::IPv4Protocol) return false;

    quint32 ip = addr.toIPv4Address();
    // 10.0.0.0/8
    if ((ip & 0xFF000000) == 0x0A000000) return true;
    // 172.16.0.0/12
    if ((ip & 0xFFF00000) == 0xAC100000) return true;
    // 192.168.0.0/16
    if ((ip & 0xFFFF0000) == 0xC0A80000) return true;

    return false;
}

static QString fallbackServiceByPort(int port) {
    switch (port) {
    case 21:   return "FTP";
    case 22:   return "SSH";
    case 23:   return "Telnet";
    case 53:   return "DNS";
    case 80:   return "HTTP";
    case 135:  return "MS-RPC";
    case 139:  return "NetBIOS";
    case 443:  return "HTTPS";
    case 445:  return "SMB";
    case 3306: return "MySQL / MariaDB";
    case 3389: return "RDP";
    case 5555: return "ADB";
    case 8080: return "HTTP-Alt";
    default:   return "Inconnu";
    }
}

static QString extractServiceFromBanner(const QString &banner, int port, const QByteArray &rawData) {
    if (rawData.contains("CNXN")) {
        return "ADB";
    }

    if (!banner.isEmpty()) {
        const QString lower = banner.toLower();
        const QStringList knownTokens = {
            "ssh", "ftp", "http", "https", "smtp", "esmtp",
            "imap", "pop3", "mysql", "mariadb", "postgresql",
            "redis", "mongodb", "vnc", "rdp", "telnet", "adb", "dns"
        };

        for (const QString &token : knownTokens) {
            if (lower.contains(token)) {
                return token.toUpper();
            }
        }

        const QString firstToken = banner.section(QRegularExpression("[^A-Za-z0-9_.-]+"), 0, 0).trimmed();
        if (!firstToken.isEmpty() && firstToken.size() <= 24) {
            return firstToken.toUpper();
        }
    }

    return fallbackServiceByPort(port);
}

static QString fallbackRiskByPort(int port) {
    switch (port) {
    case 21:
    case 23:
    case 135:
    case 139:
    case 445:
    case 3389:
    case 5555:
        return "ELEVE";
    case 22:
    case 80:
    case 3306:
    case 8080:
        return "MOYEN";
    default:
        return "FAIBLE";
    }
}

static QString cleanBannerText(const QByteArray &rawData) {
    QString cleaned;
    cleaned.reserve(rawData.size());
    for (char c : rawData) {
        uchar uc = static_cast<uchar>(c);
        if (uc >= 32 && uc <= 126) {
            cleaned.append(QChar(uc));
        } else if (uc == '\r' || uc == '\n' || uc == '\t') {
            cleaned.append(QLatin1Char(' '));
        }
    }
    return cleaned.simplified().left(140);
}

QString NetworkScanner::resolveHostname(const QString &ip) {
    QHostInfo info = QHostInfo::fromName(ip);
    if (info.error() == QHostInfo::NoError) {
        QString name = info.hostName();
        if (!name.isEmpty() && name != ip) {
            return name;
        }
    }
    return "-";
}

ScanResult NetworkScanner::probePort(const QString &ip, const QString &hostname, int port, int timeoutMs) {
    ScanResult res{ip, hostname, port, "Inconnu", "", "FAIBLE"};
    QTcpSocket socket;
    socket.connectToHost(ip, static_cast<quint16>(port));

    if (!socket.waitForConnected(timeoutMs)) {
        res.port = -1;
        return res;
    }

    QByteArray rawData;

    // 1. Ecouter si le service s'annonce spontanement des la connexion
    if (socket.waitForReadyRead(90)) {
        rawData = socket.read(512);
    }

    // 2. Sonde ADB CNXN si le port 5555 est silencieux
    if (rawData.isEmpty() && port == 5555) {
        QByteArray payload("host::\0", 7);
        quint32 cmd = 0x4e584e43; // "CNXN"
        quint32 arg0 = 0x01000000;
        quint32 arg1 = 4096;
        quint32 dataLen = static_cast<quint32>(payload.size());
        quint32 crc = 0;
        for (uchar b : payload) {
            crc += b;
        }
        quint32 magic = cmd ^ 0xffffffff;

        QByteArray packet;
        QDataStream ds(&packet, QIODevice::WriteOnly);
        ds.setByteOrder(QDataStream::LittleEndian);
        ds << cmd << arg0 << arg1 << dataLen << crc << magic;
        packet.append(payload);

        socket.write(packet);
        if (socket.waitForBytesWritten(100) && socket.waitForReadyRead(140)) {
            rawData = socket.read(512);
        }
    }

    // 3. Sonde HTTP HEAD legere si toujours silencieux
    if (rawData.isEmpty()) {
        QByteArray probe = QString("HEAD / HTTP/1.0\r\nHost: %1\r\nConnection: close\r\n\r\n")
        .arg(ip)
            .toLatin1();
        socket.write(probe);
        if (socket.waitForBytesWritten(100) && socket.waitForReadyRead(130)) {
            rawData = socket.read(512);
        }
    }

    if (!rawData.isEmpty()) {
        res.banner = cleanBannerText(rawData);
    }

    res.service = extractServiceFromBanner(res.banner, port, rawData);

    // Evaluation du risque : d'abord via la reponse visible, sinon via le numero de port
    const QString sLower = res.service.toLower();
    const QString bLower = res.banner.toLower();
    if (sLower.contains("ftp") || sLower.contains("telnet") || sLower.contains("adb") || bLower.contains("ftp")) {
        res.riskLevel = "ELEVE";
    } else if (sLower.contains("ssh") || sLower.contains("http") || sLower.contains("mysql") || sLower.contains("mariadb")) {
        res.riskLevel = "MOYEN";
    } else if (!res.banner.isEmpty()) {
        res.riskLevel = "FAIBLE";
    } else {
        res.riskLevel = fallbackRiskByPort(port);
    }

    socket.disconnectFromHost();
    return res;
}

void NetworkScanner::startScan(const QString &subnetPrefix,
                               int startHost,
                               int endHost,
                               const QList<int> &ports,
                               int connectTimeoutMs) {
    m_abort = false;

    QStringList validIps;
    for (int h = startHost; h <= endHost; ++h) {
        QString ip = QString("%1.%2").arg(subnetPrefix).arg(h);
        QHostAddress addr(ip);
        if (!isPrivateOrLoopback(addr)) {
            emit logMessage(QString("[BLOQUE] Adresse hors plage privee : %1").arg(ip));
            continue;
        }
        validIps.append(ip);
    }

    if (validIps.isEmpty() || ports.isEmpty()) {
        emit scanFinished();
        return;
    }

    const int totalProbes = validIps.size() * ports.size();
    emit logMessage(QString("[INFO] Audit sur %1 hotes x %2 ports (%3 sondes, timeout %4 ms)...")
                        .arg(validIps.size())
                        .arg(ports.size())
                        .arg(totalProbes)
                        .arg(connectTimeoutMs));

    auto *watcher = new QFutureWatcher<void>(this);
    connect(watcher, &QFutureWatcher<void>::finished, this, [this, watcher]() {
        watcher->deleteLater();
        emit scanFinished();
    });

    QFuture<void> future = QtConcurrent::run([this, validIps, ports, connectTimeoutMs, totalProbes]() {
        QElapsedTimer timer;
        timer.start();
        std::atomic<int> completed{0};

        for (const QString &ip : validIps) {
            if (m_abort) break;

            QString hostName = "-";
            QList<int> portList = ports;

            QtConcurrent::blockingMap(portList, [this, &ip, &hostName, &completed, connectTimeoutMs, totalProbes](int p) {
                if (m_abort) return;

                ScanResult res = probePort(ip, "-", p, connectTimeoutMs);
                if (res.port != -1 && !m_abort) {
                    if (hostName == "-") {
                        hostName = resolveHostname(ip);
                    }
                    res.hostname = hostName;
                    emit resultFound(res);
                }

                int done = ++completed;
                if (done % 15 == 0 || done == totalProbes) {
                    emit progressUpdated(done, totalProbes);
                }
            });
        }

        emit logMessage(QString("[STATS] Scan execute en %1 s.").arg(timer.elapsed() / 1000.0, 0, 'f', 2));
    });

    watcher->setFuture(future);
}

void NetworkScanner::stopScan() {
    m_abort = true;
    emit logMessage("[WARN] Arret demande...");
}