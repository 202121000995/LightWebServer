#ifndef ACMECLIENT_H
#define ACMECLIENT_H

#include <QObject>
#include <QMap>
#include <QStringList>
#include <QUrl>
#include <functional>

class CryptoUtils;
class QNetworkAccessManager;

class AcmeClient : public QObject
{
    Q_OBJECT

public:
    typedef std::function<bool(const QString &, const QString &, QString *)> ChallengeWriter;

    AcmeClient(const QString &directoryUrl, const QString &storageDirectory,
               const QString &eabKeyId = QString(),
               const QString &eabHmacKey = QString(), QObject *parent = 0);
    ~AcmeClient();

    bool requestCertificate(const QStringList &identifiers,
                            const ChallengeWriter &challengeWriter,
                            QString *certificatePath, QString *privateKeyPath,
                            QString *error);

signals:
    void logMessage(const QString &message);

private:
    struct HttpResult {
        int status;
        QByteArray body;
        QMap<QByteArray, QByteArray> headers;
        QString error;
    };

    HttpResult request(const QByteArray &method, const QUrl &url,
                       const QByteArray &body = QByteArray(),
                       const QByteArray &contentType = QByteArray());
    bool loadDirectory(QString *error);
    bool fetchNonce(QString *error);
    HttpResult signedRequest(const QUrl &url, const QByteArray &payload,
                             bool useJwk, QString *error);
    QByteArray jwk() const;
    QByteArray protectedHeader(const QUrl &url, bool useJwk) const;
    QByteArray externalAccountBinding(QString *error) const;
    bool createAccount(QString *error);
    bool pollAuthorization(const QUrl &url, QString *error);
    bool pollOrder(const QUrl &url, QUrl *certificateUrl, QString *error);
    void log(const QString &message);

    QString m_directoryUrl;
    QString m_storageDirectory;
    QString m_eabKeyId;
    QString m_eabHmacKey;
    QString m_accountUrl;
    QByteArray m_nonce;
    QMap<QString, QUrl> m_directory;
    QNetworkAccessManager *m_network;
    CryptoUtils *m_accountKey;
    CryptoUtils *m_certificateKey;
};

#endif
