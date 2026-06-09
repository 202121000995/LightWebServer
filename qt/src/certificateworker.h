#ifndef CERTIFICATEWORKER_H
#define CERTIFICATEWORKER_H

#include <QObject>
#include <QStringList>

class CertificateWorker : public QObject
{
    Q_OBJECT

public:
    CertificateWorker(const QString &directoryUrl, const QString &storageDirectory,
                      const QString &challengeDirectory, const QStringList &identifiers,
                      const QString &eabKey, const QString &eabHmac, bool zeroSsl);

public slots:
    void run();

signals:
    void logMessage(const QString &message);
    void completed(bool success, bool zeroSsl, const QString &certificatePath,
                   const QString &privateKeyPath, const QString &error);

private:
    QString m_directoryUrl;
    QString m_storageDirectory;
    QString m_challengeDirectory;
    QStringList m_identifiers;
    QString m_eabKey;
    QString m_eabHmac;
    bool m_zeroSsl;
};

#endif
