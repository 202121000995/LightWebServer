#ifndef WEBSERVER_H
#define WEBSERVER_H

#include <QObject>
#include <QPointer>
#include <QSslCertificate>
#include <QSslKey>

class QTcpServer;
class QTcpSocket;

class WebServer : public QObject
{
    Q_OBJECT

public:
    explicit WebServer(const QString &documentRoot, QObject *parent = 0);
    ~WebServer();

    bool start(quint16 port, bool https, const QString &certificateFile = QString(),
               const QString &privateKeyFile = QString());
    bool startRedirect(quint16 port, quint16 httpsPort);
    void stop();

    bool isRunning() const;
    bool usesHttps() const;
    quint16 port() const;

signals:
    void logMessage(const QString &message);

private slots:
    void acceptConnections();

private:
    void attachSocket(QTcpSocket *socket);
    void processRequest(QTcpSocket *socket);
    void sendResponse(QTcpSocket *socket, int status, const QByteArray &reason,
                      const QByteArray &contentType, const QByteArray &body);
    void sendRedirect(QTcpSocket *socket, const QByteArray &host,
                      const QByteArray &requestTarget);
    QByteArray mimeType(const QString &filePath) const;
    QString safeLocalPath(const QByteArray &requestTarget) const;
    void log(const QString &message);

    QTcpServer *m_server;
    QString m_documentRoot;
    bool m_https;
    quint16 m_port;
    quint16 m_redirectHttpsPort;
    bool m_redirect;
    QSslCertificate m_certificate;
    QSslKey m_privateKey;
};

#endif
