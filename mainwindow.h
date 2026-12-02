#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QComboBox>
#include <QSpinBox>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QProgressBar>
#include <QPlainTextEdit>
#include "scanner.h"

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

private slots:
    void onStartClicked();
    void onStopClicked();
    void onAllPortsClicked();
    void onResultFound(const ScanResult &res);
    void onProgressUpdated(int current, int total);
    void onScanFinished();
    void appendLog(const QString &text);
    void populateNetworkInterfaces();

private:
    QComboBox *m_interfaceCombo;
    QLineEdit *m_subnetEdit;
    QSpinBox *m_startHostSpin;
    QSpinBox *m_endHostSpin;
    QLineEdit *m_portsEdit;
    QPushButton *m_allPortsBtn;
    QPushButton *m_startBtn;
    QPushButton *m_stopBtn;
    QTableWidget *m_resultsTable;
    QProgressBar *m_progressBar;
    QPlainTextEdit *m_logConsole;

    NetworkScanner *m_scanner;
    void setupUi();
    void applyDarkTheme();
};

#endif // MAINWINDOW_H