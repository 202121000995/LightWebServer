#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QStringList>

class QCheckBox;
class QCloseEvent;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QRadioButton;
class QSpinBox;
class QTimer;
class WebServer;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = 0);
    ~MainWindow();

protected:
    void closeEvent(QCloseEvent *event);

private slots:
    void toggleServer();
    void chooseCertificate();
    void choosePrivateKey();
    void requestLetsEncrypt();
    void requestZeroSsl();
    void checkAutoRenew();
    void certificateRequestFinished(bool success, bool zeroSsl,
                                    const QString &certificatePath,
                                    const QString &privateKeyPath,
                                    const QString &error);
    void appendLog(const QString &message);
    void updateAutoStart(bool enabled);

private:
    void buildUi();
    void loadSettings();
    void saveSettings();
    void setRunningState(bool running);
    bool startChallengeServer();
    void stopChallengeServer();
    void startCertificateRequest(const QString &directoryUrl,
                                 const QStringList &identifiers,
                                 const QString &eabKey = QString(),
                                 const QString &eabHmac = QString(),
                                 bool zeroSsl = false);
    void restartAsHttps();
    void startRedirectServer();
    void stopRedirectServer();
    void updateCertificateStatus();
    QString localIpv4Address() const;
    QString applicationDirectory() const;

    WebServer *m_webServer;
    WebServer *m_challengeServer;
    WebServer *m_redirectServer;
    QLineEdit *m_portEdit;
    QRadioButton *m_httpRadio;
    QRadioButton *m_httpsRadio;
    QPushButton *m_toggleButton;
    QCheckBox *m_autoStartCheck;
    QLabel *m_statusLabel;
    QLabel *m_serverStateIcon;
    QLabel *m_serverStateTitle;
    QLabel *m_serverStateHint;
    QLineEdit *m_domainEdit;
    QLineEdit *m_certificateEdit;
    QLineEdit *m_privateKeyEdit;
    QPushButton *m_certificateButton;
    QPushButton *m_privateKeyButton;
    QPushButton *m_requestCertificateButton;
    QLabel *m_certificateStatus;
    QCheckBox *m_autoRenewCheck;
    QSpinBox *m_renewDaysSpin;
    QPlainTextEdit *m_logEdit;
    QLineEdit *m_eabKeyEdit;
    QLineEdit *m_eabHmacEdit;
    QLineEdit *m_zeroIpEdit;
    QPushButton *m_zeroRequestButton;
    QLabel *m_zeroStatusLabel;
    QCheckBox *m_zeroAutoRenewCheck;
    QSpinBox *m_zeroRenewDaysSpin;
    QTimer *m_renewTimer;
    QString m_letsEncryptCertificatePath;
    QString m_letsEncryptPrivateKeyPath;
    QString m_zeroSslCertificatePath;
    QString m_zeroSslPrivateKeyPath;
    bool m_certificateRequestRunning;
};

#endif
