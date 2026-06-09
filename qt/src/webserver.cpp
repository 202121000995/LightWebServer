#include "webserver.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QMap>
#include <QSslSocket>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUrl>
#include <QVariant>

class SocketServer : public QTcpServer
{
public:
    explicit SocketServer(QObject *parent = 0)
        : QTcpServer(parent)
    {
    }

protected:
    void incomingConnection(qintptr socketDescriptor)
    {
        QSslSocket *socket = new QSslSocket(this);
        if (!socket->setSocketDescriptor(socketDescriptor)) {
            socket->deleteLater();
            return;
        }
        addPendingConnection(socket);
    }
};

WebServer::WebServer(const QString &documentRoot, QObject *parent)
    : QObject(parent),
      m_server(new SocketServer(this)),
      m_documentRoot(QDir(documentRoot).absolutePath()),
      m_https(false),
      m_port(0),
      m_redirectHttpsPort(443),
      m_redirect(false)
{
    QDir().mkpath(m_documentRoot);
    connect(m_server, SIGNAL(newConnection()), this, SLOT(acceptConnections()));
}

WebServer::~WebServer()
{
    stop();
}

bool WebServer::start(quint16 port, bool https, const QString &certificateFile,
                      const QString &privateKeyFile)
{
    if (m_server->isListening())
        return false;

    m_https = https;
    m_port = port;
    m_redirect = false;

    if (https) {
        QFile certFile(certificateFile);
        QFile keyFile(privateKeyFile);
        if (!certFile.open(QIODevice::ReadOnly) || !keyFile.open(QIODevice::ReadOnly)) {
            log(QStringLiteral("无法读取证书或私钥文件"));
            return false;
        }

        const QList<QSslCertificate> certificates =
            QSslCertificate::fromData(certFile.readAll(), QSsl::Pem);
        if (certificates.isEmpty()) {
            log(QStringLiteral("证书文件格式无效"));
            return false;
        }

        m_certificate = certificates.first();
        m_privateKey = QSslKey(keyFile.readAll(), QSsl::Rsa, QSsl::Pem);
        if (m_privateKey.isNull()) {
            log(QStringLiteral("私钥文件格式无效，仅支持未加密 RSA PEM 私钥"));
            return false;
        }
    }

    if (!m_server->listen(QHostAddress::Any, port)) {
        log(QStringLiteral("启动失败: %1").arg(m_server->errorString()));
        return false;
    }

    log(QStringLiteral("服务器已启动: %1://0.0.0.0:%2/，网站目录: %3")
            .arg(https ? QStringLiteral("https") : QStringLiteral("http"))
            .arg(port)
            .arg(m_documentRoot));
    return true;
}

bool WebServer::startRedirect(quint16 port, quint16 httpsPort)
{
    if (m_server->isListening())
        return false;
    m_https = false;
    m_redirect = true;
    m_port = port;
    m_redirectHttpsPort = httpsPort;
    if (!m_server->listen(QHostAddress::Any, port)) {
        log(QStringLiteral("HTTP 重定向启动失败: %1").arg(m_server->errorString()));
        return false;
    }
    log(QStringLiteral("HTTP→HTTPS 重定向已启动: %1 → %2").arg(port).arg(httpsPort));
    return true;
}

void WebServer::stop()
{
    if (!m_server->isListening())
        return;

    m_server->close();
    const QList<QTcpSocket *> sockets = findChildren<QTcpSocket *>();
    for (int i = 0; i < sockets.size(); ++i)
        sockets.at(i)->disconnectFromHost();
    log(QStringLiteral("服务器已停止"));
}

bool WebServer::isRunning() const
{
    return m_server->isListening();
}

bool WebServer::usesHttps() const
{
    return m_https;
}

quint16 WebServer::port() const
{
    return m_port;
}

void WebServer::acceptConnections()
{
    while (m_server->hasPendingConnections()) {
        QTcpSocket *plainSocket = m_server->nextPendingConnection();
        if (!m_https) {
            attachSocket(plainSocket);
            continue;
        }

        QSslSocket *sslSocket = qobject_cast<QSslSocket *>(plainSocket);
        if (!sslSocket) {
            log(QStringLiteral("无法初始化 TLS 连接"));
            plainSocket->deleteLater();
            continue;
        }

        sslSocket->setLocalCertificate(m_certificate);
        sslSocket->setPrivateKey(m_privateKey);
        sslSocket->setProtocol(QSsl::TlsV1_2OrLater);
        connect(sslSocket, SIGNAL(sslErrors(QList<QSslError>)),
                sslSocket, SLOT(ignoreSslErrors()));
        attachSocket(sslSocket);
        sslSocket->startServerEncryption();
    }
}

void WebServer::attachSocket(QTcpSocket *socket)
{
    socket->setParent(this);
    connect(socket, &QTcpSocket::readyRead, this, [this, socket]() {
        processRequest(socket);
    });
    connect(socket, SIGNAL(disconnected()), socket, SLOT(deleteLater()));
}

void WebServer::processRequest(QTcpSocket *socket)
{
    if (socket->property("requestHandled").toBool())
        return;

    const QByteArray pending = socket->peek(socket->bytesAvailable());
    if (pending.size() > 65536) {
        socket->setProperty("requestHandled", true);
        sendResponse(socket, 431, "Request Header Fields Too Large",
                     "text/plain; charset=utf-8", QByteArray("Request headers too large"));
        return;
    }
    if (!pending.contains("\r\n\r\n") && !pending.contains("\n\n"))
        return;

    socket->setProperty("requestHandled", true);
    const QByteArray requestLine = socket->readLine().trimmed();
    const QList<QByteArray> parts = requestLine.split(' ');
    QByteArray host;
    while (socket->canReadLine()) {
        const QByteArray header = socket->readLine();
        if (header == "\r\n" || header == "\n")
            break;
        if (header.toLower().startsWith("host:"))
            host = header.mid(5).trimmed();
    }

    if (parts.size() < 3 || (parts.at(0) != "GET" && parts.at(0) != "HEAD")) {
        sendResponse(socket, 405, "Method Not Allowed", "text/plain; charset=utf-8",
                     QByteArray("Method Not Allowed"));
        return;
    }

    const QUrl targetUrl = QUrl::fromEncoded(parts.at(1));
    if (m_redirect &&
        !targetUrl.path().startsWith(QStringLiteral("/.well-known/acme-challenge/"))) {
        sendRedirect(socket, host, parts.at(1));
        return;
    }

    const QString localPath = safeLocalPath(parts.at(1));
    if (localPath.isEmpty()) {
        sendResponse(socket, 403, "Forbidden", "text/plain; charset=utf-8",
                     QByteArray("Forbidden"));
        return;
    }

    QFile file(localPath);
    if (!file.open(QIODevice::ReadOnly)) {
        sendResponse(socket, 404, "Not Found", "text/html; charset=utf-8",
                     QByteArray("<h1>404 Not Found</h1>"));
        log(QStringLiteral("%1 %2 - 404")
                .arg(QString::fromLatin1(parts.at(0)),
                     QString::fromUtf8(parts.at(1))));
        return;
    }

    const QByteArray body = parts.at(0) == "HEAD" ? QByteArray() : file.readAll();
    const qint64 contentLength = file.size();
    QByteArray headers = "HTTP/1.1 200 OK\r\n";
    headers += "Content-Type: " + mimeType(localPath) + "\r\n";
    headers += "Content-Length: " + QByteArray::number(contentLength) + "\r\n";
    headers += "Connection: close\r\n\r\n";
    socket->write(headers);
    if (!body.isEmpty())
        socket->write(body);
    socket->disconnectFromHost();

    log(QStringLiteral("%1 %2")
            .arg(QString::fromLatin1(parts.at(0)),
                 QString::fromUtf8(parts.at(1))));
}

void WebServer::sendRedirect(QTcpSocket *socket, const QByteArray &host,
                             const QByteArray &requestTarget)
{
    QByteArray hostName = host;
    const int colon = hostName.indexOf(':');
    if (colon >= 0)
        hostName = hostName.left(colon);
    if (hostName.isEmpty())
        hostName = "localhost";
    QByteArray location = "https://" + hostName;
    if (m_redirectHttpsPort != 443)
        location += ":" + QByteArray::number(m_redirectHttpsPort);
    location += requestTarget;
    QByteArray response = "HTTP/1.1 302 Found\r\nLocation: " + location +
        "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    socket->write(response);
    socket->disconnectFromHost();
}

void WebServer::sendResponse(QTcpSocket *socket, int status, const QByteArray &reason,
                             const QByteArray &contentType, const QByteArray &body)
{
    QByteArray response = "HTTP/1.1 " + QByteArray::number(status) + " " + reason + "\r\n";
    response += "Content-Type: " + contentType + "\r\n";
    response += "Content-Length: " + QByteArray::number(body.size()) + "\r\n";
    response += "Connection: close\r\n\r\n";
    response += body;
    socket->write(response);
    socket->disconnectFromHost();
}

QString WebServer::safeLocalPath(const QByteArray &requestTarget) const
{
    QUrl url = QUrl::fromEncoded(requestTarget);
    QString path = url.path(QUrl::FullyDecoded);
    if (path.isEmpty() || path == QStringLiteral("/"))
        path = QStringLiteral("/index.html");

    path.replace(QLatin1Char('\\'), QLatin1Char('/'));
    const QString relative = QDir::cleanPath(path.mid(1));
    if (relative == QStringLiteral("..") || relative.startsWith(QStringLiteral("../")))
        return QString();

    const QString root = QDir::cleanPath(QDir(m_documentRoot).canonicalPath())
        .replace(QLatin1Char('\\'), QLatin1Char('/'));
    const QFileInfo candidateInfo(QDir(m_documentRoot).filePath(relative));
    const QString canonicalCandidate = candidateInfo.canonicalFilePath();
    const QString cleanCandidate = QDir::cleanPath(
        canonicalCandidate.isEmpty() ? candidateInfo.absoluteFilePath() : canonicalCandidate)
        .replace(QLatin1Char('\\'), QLatin1Char('/'));
    const QString rootPrefix = root + QLatin1Char('/');
    if (root.isEmpty() ||
        (!cleanCandidate.startsWith(rootPrefix, Qt::CaseInsensitive) &&
         cleanCandidate.compare(root, Qt::CaseInsensitive) != 0))
        return QString();

    return cleanCandidate;
}

QByteArray WebServer::mimeType(const QString &filePath) const
{
    static QMap<QString, QByteArray> types;
    if (types.isEmpty()) {
        types.insert(QStringLiteral("html"), "text/html; charset=utf-8");
        types.insert(QStringLiteral("htm"), "text/html; charset=utf-8");
        types.insert(QStringLiteral("css"), "text/css; charset=utf-8");
        types.insert(QStringLiteral("js"), "application/javascript; charset=utf-8");
        types.insert(QStringLiteral("json"), "application/json; charset=utf-8");
        types.insert(QStringLiteral("txt"), "text/plain; charset=utf-8");
        types.insert(QStringLiteral("xml"), "application/xml");
        types.insert(QStringLiteral("svg"), "image/svg+xml");
        types.insert(QStringLiteral("png"), "image/png");
        types.insert(QStringLiteral("jpg"), "image/jpeg");
        types.insert(QStringLiteral("jpeg"), "image/jpeg");
        types.insert(QStringLiteral("gif"), "image/gif");
        types.insert(QStringLiteral("ico"), "image/x-icon");
        types.insert(QStringLiteral("webp"), "image/webp");
        types.insert(QStringLiteral("pdf"), "application/pdf");
        types.insert(QStringLiteral("zip"), "application/zip");
        types.insert(QStringLiteral("woff"), "font/woff");
        types.insert(QStringLiteral("woff2"), "font/woff2");
        types.insert(QStringLiteral("ttf"), "font/ttf");
        types.insert(QStringLiteral("mp3"), "audio/mpeg");
        types.insert(QStringLiteral("mp4"), "video/mp4");
    }

    const QByteArray type = types.value(QFileInfo(filePath).suffix().toLower());
    return type.isEmpty() ? QByteArray("application/octet-stream") : type;
}

void WebServer::log(const QString &message)
{
    emit logMessage(QStringLiteral("[%1] %2")
                        .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")),
                             message));
}
