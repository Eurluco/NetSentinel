#ifndef SCANNER_H
#define SCANNER_H

#include <QObject>
#include <QHostAddress>
#include <QString>
#include <QList>
#include <atomic>

struct ScanResult {
    QString ip;
    QString hostname;
    int port;
    QString service;
    QString banner;
    QString riskLevel; // "FAIBLE", "MOYEN", "ELEVE"
};

class NetworkScanner : public QObject {
    Q_OBJECT
public:
    explicit NetworkScanner(QObject *parent = nullptr);

    static bool isPrivateOrLoopback(const QHostAddress &addr);
    static QString identifyService(int port, const QString &banner, QString &riskOut);

    void startScan(const QString &subnetPrefix,
                   int startHost,
                   int endHost,
                   const QList<int> &ports,
                   int connectTimeoutMs = 180);
    void stopScan();

signals:
    void resultFound(const ScanResult &result);
    void progressUpdated(int current, int total);
    void scanFinished();
    void logMessage(const QString &msg);

private:
    std::atomic<bool> m_abort{false};
    QString resolveHostname(const QString &ip);
    ScanResult probePort(const QString &ip, const QString &hostname, int port, int timeoutMs);
};

#endif // SCANNER_H