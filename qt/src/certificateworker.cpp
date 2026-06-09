#include "certificateworker.h"
#include "acmeclient.h"

#include <QFile>

CertificateWorker::CertificateWorker(const QString &directoryUrl,
                                     const QString &storageDirectory,
                                     const QString &challengeDirectory,
                                     const QStringList &identifiers,
                                     const QString &eabKey,
                                     const QString &eabHmac,
                                     bool zeroSsl)
    : m_directoryUrl(directoryUrl),
      m_storageDirectory(storageDirectory),
      m_challengeDirectory(challengeDirectory),
      m_identifiers(identifiers),
      m_eabKey(eabKey),
      m_eabHmac(eabHmac),
      m_zeroSsl(zeroSsl)
{
}

void CertificateWorker::run()
{
    AcmeClient client(m_directoryUrl, m_storageDirectory, m_eabKey, m_eabHmac);
    connect(&client, SIGNAL(logMessage(QString)), this, SIGNAL(logMessage(QString)));

    QString certificatePath;
    QString privateKeyPath;
    QString error;
    const bool success = client.requestCertificate(
        m_identifiers,
        [this](const QString &token, const QString &value, QString *writeError) {
            if (token.contains(QLatin1Char('/')) || token.contains(QLatin1Char('\\'))) {
                if (writeError) *writeError = QStringLiteral("HTTP-01 token 格式无效");
                return false;
            }
            QFile file(m_challengeDirectory + QLatin1Char('/') + token);
            if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) ||
                file.write(value.toUtf8()) < 0) {
                if (writeError) *writeError = QStringLiteral("无法写入 HTTP-01 验证文件");
                return false;
            }
            return true;
        },
        &certificatePath, &privateKeyPath, &error);
    emit completed(success, m_zeroSsl, certificatePath, privateKeyPath, error);
}
