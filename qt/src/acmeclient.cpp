#include "acmeclient.h"
#include "cryptoutils.h"

#include <QDateTime>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QThread>
#include <QTimer>

static QByteArray jsonCompact(const QJsonObject &object)
{
    return QJsonDocument(object).toJson(QJsonDocument::Compact);
}

static QJsonObject parseObject(const QByteArray &data, QString *error)
{
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(data, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        if (error) *error = QStringLiteral("服务器返回无效 JSON: %1").arg(parseError.errorString());
        return QJsonObject();
    }
    return document.object();
}

AcmeClient::AcmeClient(const QString &directoryUrl, const QString &storageDirectory,
                       const QString &eabKeyId, const QString &eabHmacKey, QObject *parent)
    : QObject(parent),
      m_directoryUrl(directoryUrl),
      m_storageDirectory(storageDirectory),
      m_eabKeyId(eabKeyId),
      m_eabHmacKey(eabHmacKey),
      m_network(new QNetworkAccessManager(this)),
      m_accountKey(new CryptoUtils),
      m_certificateKey(new CryptoUtils)
{
    QDir().mkpath(m_storageDirectory);
}

AcmeClient::~AcmeClient()
{
    delete m_accountKey;
    delete m_certificateKey;
}

AcmeClient::HttpResult AcmeClient::request(const QByteArray &method, const QUrl &url,
                                           const QByteArray &body,
                                           const QByteArray &contentType)
{
    HttpResult result;
    result.status = 0;

    QNetworkRequest networkRequest(url);
    networkRequest.setRawHeader("User-Agent", "LightWebServer/5.0");
    networkRequest.setRawHeader("Accept", "application/json");
    if (!contentType.isEmpty())
        networkRequest.setHeader(QNetworkRequest::ContentTypeHeader, contentType);

    QNetworkReply *reply = 0;
    if (method == "GET")
        reply = m_network->get(networkRequest);
    else if (method == "HEAD")
        reply = m_network->head(networkRequest);
    else
        reply = m_network->post(networkRequest, body);

    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, SIGNAL(timeout()), &loop, SLOT(quit()));
    QObject::connect(reply, SIGNAL(finished()), &loop, SLOT(quit()));
    timer.start(30000);
    loop.exec();

    if (!timer.isActive()) {
        reply->abort();
        result.error = QStringLiteral("网络请求超时: %1").arg(url.toString());
    } else {
        timer.stop();
        result.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        result.body = reply->readAll();
        const QList<QByteArray> headerNames = reply->rawHeaderList();
        for (int i = 0; i < headerNames.size(); ++i)
            result.headers.insert(headerNames.at(i).toLower(), reply->rawHeader(headerNames.at(i)));
        if (reply->error() != QNetworkReply::NoError && result.status == 0)
            result.error = reply->errorString();
    }
    reply->deleteLater();
    return result;
}

bool AcmeClient::loadDirectory(QString *error)
{
    log(QStringLiteral("获取 ACME 目录..."));
    const HttpResult response = request("GET", QUrl(m_directoryUrl));
    if (!response.error.isEmpty() || response.status / 100 != 2) {
        if (error) *error = response.error.isEmpty()
            ? QStringLiteral("ACME 目录请求失败: HTTP %1").arg(response.status)
            : response.error;
        return false;
    }
    const QJsonObject object = parseObject(response.body, error);
    const QStringList names = QStringList()
        << QStringLiteral("newNonce") << QStringLiteral("newAccount")
        << QStringLiteral("newOrder");
    for (int i = 0; i < names.size(); ++i) {
        const QUrl url(object.value(names.at(i)).toString());
        if (!url.isValid()) {
            if (error) *error = QStringLiteral("ACME 目录缺少 %1").arg(names.at(i));
            return false;
        }
        m_directory.insert(names.at(i), url);
    }
    return true;
}

bool AcmeClient::fetchNonce(QString *error)
{
    const HttpResult response = request("HEAD", m_directory.value(QStringLiteral("newNonce")));
    m_nonce = response.headers.value("replay-nonce");
    if (m_nonce.isEmpty()) {
        if (error) *error = QStringLiteral("ACME 服务器未返回 Replay-Nonce");
        return false;
    }
    return true;
}

QByteArray AcmeClient::jwk() const
{
    QJsonObject object;
    object.insert(QStringLiteral("e"), QString::fromLatin1(
        CryptoUtils::base64Url(m_accountKey->publicExponent())));
    object.insert(QStringLiteral("kty"), QStringLiteral("RSA"));
    object.insert(QStringLiteral("n"), QString::fromLatin1(
        CryptoUtils::base64Url(m_accountKey->publicModulus())));
    return jsonCompact(object);
}

QByteArray AcmeClient::protectedHeader(const QUrl &url, bool useJwk) const
{
    QJsonObject object;
    object.insert(QStringLiteral("alg"), QStringLiteral("RS256"));
    if (useJwk)
        object.insert(QStringLiteral("jwk"), QJsonDocument::fromJson(jwk()).object());
    else
        object.insert(QStringLiteral("kid"), m_accountUrl);
    object.insert(QStringLiteral("nonce"), QString::fromLatin1(m_nonce));
    object.insert(QStringLiteral("url"), url.toString());
    return jsonCompact(object);
}

AcmeClient::HttpResult AcmeClient::signedRequest(const QUrl &url, const QByteArray &payload,
                                                 bool useJwk, QString *error)
{
    HttpResult response;
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (m_nonce.isEmpty() && !fetchNonce(error))
            return response;

        const QByteArray protectedData =
            CryptoUtils::base64Url(protectedHeader(url, useJwk));
        const QByteArray payloadData = CryptoUtils::base64Url(payload);
        const QByteArray signingInput = protectedData + "." + payloadData;
        const QByteArray signature = m_accountKey->signSha256(signingInput, error);
        if (signature.isEmpty())
            return response;

        QJsonObject body;
        body.insert(QStringLiteral("protected"), QString::fromLatin1(protectedData));
        body.insert(QStringLiteral("payload"), QString::fromLatin1(payloadData));
        body.insert(QStringLiteral("signature"),
                    QString::fromLatin1(CryptoUtils::base64Url(signature)));

        response = request("POST", url, jsonCompact(body), "application/jose+json");
        m_nonce = response.headers.value("replay-nonce");
        if (!response.body.contains("badNonce"))
            break;
        m_nonce.clear();
    }
    if (!response.error.isEmpty() && error)
        *error = response.error;
    return response;
}

QByteArray AcmeClient::externalAccountBinding(QString *error) const
{
    QByteArray key = QByteArray::fromBase64(m_eabHmacKey.toLatin1(),
                                            QByteArray::Base64UrlEncoding);
    if (key.isEmpty())
        key = QByteArray::fromBase64(m_eabHmacKey.toLatin1());
    if (key.isEmpty()) {
        if (error) *error = QStringLiteral("EAB HMAC Key 格式无效");
        return QByteArray();
    }

    QJsonObject header;
    header.insert(QStringLiteral("alg"), QStringLiteral("HS256"));
    header.insert(QStringLiteral("kid"), m_eabKeyId);
    header.insert(QStringLiteral("url"),
                  m_directory.value(QStringLiteral("newAccount")).toString());
    const QByteArray protectedData = CryptoUtils::base64Url(jsonCompact(header));
    const QByteArray payloadData = CryptoUtils::base64Url(jwk());
    const QByteArray signature = CryptoUtils::hmacSha256(
        key, protectedData + "." + payloadData);

    QJsonObject result;
    result.insert(QStringLiteral("protected"), QString::fromLatin1(protectedData));
    result.insert(QStringLiteral("payload"), QString::fromLatin1(payloadData));
    result.insert(QStringLiteral("signature"),
                  QString::fromLatin1(CryptoUtils::base64Url(signature)));
    return jsonCompact(result);
}

bool AcmeClient::createAccount(QString *error)
{
    log(QStringLiteral("注册或恢复 ACME 账户..."));
    QJsonObject payload;
    payload.insert(QStringLiteral("termsOfServiceAgreed"), true);
    if (!m_eabKeyId.isEmpty() && !m_eabHmacKey.isEmpty()) {
        const QByteArray binding = externalAccountBinding(error);
        if (binding.isEmpty())
            return false;
        payload.insert(QStringLiteral("externalAccountBinding"),
                       QJsonDocument::fromJson(binding).object());
    }

    const HttpResult response = signedRequest(
        m_directory.value(QStringLiteral("newAccount")), jsonCompact(payload), true, error);
    if (response.status / 100 != 2) {
        if (error) *error = QStringLiteral("账户注册失败 HTTP %1: %2")
            .arg(response.status).arg(QString::fromUtf8(response.body));
        return false;
    }
    m_accountUrl = QString::fromLatin1(response.headers.value("location"));
    if (m_accountUrl.isEmpty()) {
        if (error) *error = QStringLiteral("ACME 账户响应缺少 Location");
        return false;
    }
    return true;
}

bool AcmeClient::pollAuthorization(const QUrl &url, QString *error)
{
    for (int i = 0; i < 30; ++i) {
        QThread::sleep(2);
        const HttpResult response = signedRequest(url, QByteArray(), false, error);
        const QJsonObject object = parseObject(response.body, error);
        const QString status = object.value(QStringLiteral("status")).toString();
        if (status == QStringLiteral("valid"))
            return true;
        if (status == QStringLiteral("invalid")) {
            if (error) *error = QStringLiteral("域名/IP 验证失败: %1")
                .arg(QString::fromUtf8(response.body));
            return false;
        }
    }
    if (error) *error = QStringLiteral("等待 HTTP-01 验证超时");
    return false;
}

bool AcmeClient::pollOrder(const QUrl &url, QUrl *certificateUrl, QString *error)
{
    for (int i = 0; i < 30; ++i) {
        QThread::sleep(3);
        const HttpResult response = signedRequest(url, QByteArray(), false, error);
        const QJsonObject object = parseObject(response.body, error);
        const QString status = object.value(QStringLiteral("status")).toString();
        if (status == QStringLiteral("valid")) {
            *certificateUrl = QUrl(object.value(QStringLiteral("certificate")).toString());
            return certificateUrl->isValid();
        }
        if (status == QStringLiteral("invalid")) {
            if (error) *error = QStringLiteral("证书订单失败: %1")
                .arg(QString::fromUtf8(response.body));
            return false;
        }
    }
    if (error) *error = QStringLiteral("等待证书签发超时");
    return false;
}

bool AcmeClient::requestCertificate(const QStringList &identifiers,
                                    const ChallengeWriter &challengeWriter,
                                    QString *certificatePath, QString *privateKeyPath,
                                    QString *error)
{
    const QString accountBlob = m_storageDirectory + QStringLiteral("/account-key.blob");
    const QString certBlob = m_storageDirectory + QStringLiteral("/server-key.blob");
    if (!m_accountKey->loadOrCreate(accountBlob, error) ||
        !m_certificateKey->loadOrCreate(certBlob, error))
        return false;
    if (!loadDirectory(error) || !fetchNonce(error) || !createAccount(error))
        return false;

    log(QStringLiteral("创建证书订单..."));
    QJsonArray identifiersArray;
    for (int i = 0; i < identifiers.size(); ++i) {
        QHostAddress address;
        QJsonObject identifier;
        identifier.insert(QStringLiteral("type"),
                          address.setAddress(identifiers.at(i))
                              ? QStringLiteral("ip") : QStringLiteral("dns"));
        identifier.insert(QStringLiteral("value"), identifiers.at(i));
        identifiersArray.append(identifier);
    }
    QJsonObject orderPayload;
    orderPayload.insert(QStringLiteral("identifiers"), identifiersArray);
    const HttpResult orderResponse = signedRequest(
        m_directory.value(QStringLiteral("newOrder")),
        jsonCompact(orderPayload), false, error);
    if (orderResponse.status / 100 != 2) {
        if (error) *error = QStringLiteral("创建订单失败 HTTP %1: %2")
            .arg(orderResponse.status).arg(QString::fromUtf8(orderResponse.body));
        return false;
    }
    const QUrl orderUrl(QString::fromLatin1(orderResponse.headers.value("location")));
    const QJsonObject order = parseObject(orderResponse.body, error);
    const QJsonArray authorizations = order.value(QStringLiteral("authorizations")).toArray();
    const QUrl finalizeUrl(order.value(QStringLiteral("finalize")).toString());
    if (!orderUrl.isValid() || !finalizeUrl.isValid() || authorizations.isEmpty()) {
        if (error) *error = QStringLiteral("证书订单响应不完整");
        return false;
    }

    const QByteArray thumbprint = CryptoUtils::base64Url(CryptoUtils::sha256(jwk()));
    for (int i = 0; i < authorizations.size(); ++i) {
        const QUrl authorizationUrl(authorizations.at(i).toString());
        const HttpResult authResponse =
            signedRequest(authorizationUrl, QByteArray(), false, error);
        const QJsonObject authorization = parseObject(authResponse.body, error);
        const QJsonArray challenges = authorization.value(QStringLiteral("challenges")).toArray();
        QJsonObject challenge;
        for (int c = 0; c < challenges.size(); ++c) {
            const QJsonObject candidate = challenges.at(c).toObject();
            if (candidate.value(QStringLiteral("type")).toString() == QStringLiteral("http-01")) {
                challenge = candidate;
                break;
            }
        }
        const QString token = challenge.value(QStringLiteral("token")).toString();
        const QUrl challengeUrl(challenge.value(QStringLiteral("url")).toString());
        if (token.isEmpty() || !challengeUrl.isValid()) {
            if (error) *error = QStringLiteral("服务器未提供 HTTP-01 challenge");
            return false;
        }
        log(QStringLiteral("写入 HTTP-01 验证文件..."));
        if (!challengeWriter(token, token + QStringLiteral(".") +
                             QString::fromLatin1(thumbprint), error))
            return false;
        const HttpResult challengeResponse =
            signedRequest(challengeUrl, QByteArray("{}"), false, error);
        if (challengeResponse.status / 100 != 2) {
            if (error) *error = QStringLiteral("提交 challenge 失败: %1")
                .arg(QString::fromUtf8(challengeResponse.body));
            return false;
        }
        log(QStringLiteral("等待 CA 验证..."));
        if (!pollAuthorization(authorizationUrl, error))
            return false;
    }

    log(QStringLiteral("生成并提交 CSR..."));
    const QByteArray csr = m_certificateKey->createCsr(identifiers, error);
    if (csr.isEmpty())
        return false;
    QJsonObject finalizePayload;
    finalizePayload.insert(QStringLiteral("csr"),
                           QString::fromLatin1(CryptoUtils::base64Url(csr)));
    const HttpResult finalizeResponse =
        signedRequest(finalizeUrl, jsonCompact(finalizePayload), false, error);
    if (finalizeResponse.status / 100 != 2) {
        if (error) *error = QStringLiteral("提交 CSR 失败: %1")
            .arg(QString::fromUtf8(finalizeResponse.body));
        return false;
    }

    log(QStringLiteral("等待证书签发..."));
    QUrl downloadUrl;
    if (!pollOrder(orderUrl, &downloadUrl, error))
        return false;
    const HttpResult certificateResponse =
        signedRequest(downloadUrl, QByteArray(), false, error);
    if (certificateResponse.status / 100 != 2 ||
        !certificateResponse.body.contains("BEGIN CERTIFICATE")) {
        if (error) *error = QStringLiteral("下载证书失败: %1")
            .arg(QString::fromUtf8(certificateResponse.body));
        return false;
    }

    const QString safeName = QString(identifiers.first()).replace(':', '_').replace('/', '_');
    *certificatePath = m_storageDirectory + QStringLiteral("/") + safeName +
        QStringLiteral("-fullchain.pem");
    *privateKeyPath = m_storageDirectory + QStringLiteral("/") + safeName +
        QStringLiteral("-key.pem");
    QFile certificateFile(*certificatePath);
    if (!certificateFile.open(QIODevice::WriteOnly) ||
        certificateFile.write(certificateResponse.body) < 0 ||
        !m_certificateKey->savePrivateKeyPem(*privateKeyPath, error)) {
        if (error && error->isEmpty()) *error = QStringLiteral("保存证书文件失败");
        return false;
    }
    log(QStringLiteral("证书申请成功"));
    return true;
}

void AcmeClient::log(const QString &message)
{
    emit logMessage(QStringLiteral("[%1] %2")
        .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")),
             message));
}
