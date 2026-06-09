#ifndef CRYPTOUTILS_H
#define CRYPTOUTILS_H

#include <QByteArray>
#include <QString>
#include <QStringList>

class CryptoUtils
{
public:
    CryptoUtils();
    ~CryptoUtils();

    bool loadOrCreate(const QString &blobPath, QString *error);
    QByteArray publicExponent() const;
    QByteArray publicModulus() const;
    QByteArray signSha256(const QByteArray &data, QString *error) const;
    QByteArray createCsr(const QStringList &identifiers, QString *error) const;
    bool savePrivateKeyPem(const QString &path, QString *error) const;

    static QByteArray sha256(const QByteArray &data);
    static QByteArray hmacSha256(const QByteArray &key, const QByteArray &data);
    static QByteArray base64Url(const QByteArray &data);

private:
    class Private;
    Private *d;
};

#endif
