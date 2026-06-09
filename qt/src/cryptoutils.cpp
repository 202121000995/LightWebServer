#include "cryptoutils.h"

#include <QCryptographicHash>
#include <QAbstractSocket>
#include <QFile>
#include <QHostAddress>
#include <algorithm>

#ifdef Q_OS_WIN
#include <qt_windows.h>
#include <wincrypt.h>
#endif

static QByteArray derLength(int length)
{
    if (length < 128)
        return QByteArray(1, static_cast<char>(length));
    QByteArray bytes;
    while (length > 0) {
        bytes.prepend(static_cast<char>(length & 0xff));
        length >>= 8;
    }
    return QByteArray(1, static_cast<char>(0x80 | bytes.size())) + bytes;
}

static QByteArray der(unsigned char tag, const QByteArray &value)
{
    return QByteArray(1, static_cast<char>(tag)) + derLength(value.size()) + value;
}

static QByteArray derSequence(const QByteArray &value) { return der(0x30, value); }
static QByteArray derSet(const QByteArray &value) { return der(0x31, value); }
static QByteArray derNull() { return QByteArray::fromHex("0500"); }

static QByteArray derInteger(QByteArray value)
{
    while (value.size() > 1 && value.at(0) == 0)
        value.remove(0, 1);
    if (value.isEmpty())
        value.append('\0');
    if (static_cast<unsigned char>(value.at(0)) & 0x80)
        value.prepend('\0');
    return der(0x02, value);
}

static QByteArray derOid(const QByteArray &oid)
{
    const QList<QByteArray> parts = oid.split('.');
    if (parts.size() < 2)
        return QByteArray();
    QByteArray body;
    body.append(static_cast<char>(parts.at(0).toInt() * 40 + parts.at(1).toInt()));
    for (int i = 2; i < parts.size(); ++i) {
        quint64 value = parts.at(i).toULongLong();
        QByteArray encoded(1, static_cast<char>(value & 0x7f));
        value >>= 7;
        while (value > 0) {
            encoded.prepend(static_cast<char>(0x80 | (value & 0x7f)));
            value >>= 7;
        }
        body += encoded;
    }
    return der(0x06, body);
}

static QByteArray pem(const QByteArray &label, const QByteArray &derData)
{
    QByteArray result = "-----BEGIN " + label + "-----\r\n";
    const QByteArray encoded = derData.toBase64();
    for (int i = 0; i < encoded.size(); i += 64)
        result += encoded.mid(i, 64) + "\r\n";
    result += "-----END " + label + "-----\r\n";
    return result;
}

static QByteArray reversed(const unsigned char *data, int size)
{
    QByteArray result(size, Qt::Uninitialized);
    for (int i = 0; i < size; ++i)
        result[i] = static_cast<char>(data[size - i - 1]);
    return result;
}

class CryptoUtils::Private
{
public:
#ifdef Q_OS_WIN
    Private() : provider(0), key(0) {}
    HCRYPTPROV provider;
    HCRYPTKEY key;
    QByteArray keyBlob;
#endif
};

CryptoUtils::CryptoUtils() : d(new Private)
{
}

CryptoUtils::~CryptoUtils()
{
#ifdef Q_OS_WIN
    if (d->key)
        CryptDestroyKey(d->key);
    if (d->provider)
        CryptReleaseContext(d->provider, 0);
#endif
    delete d;
}

bool CryptoUtils::loadOrCreate(const QString &blobPath, QString *error)
{
#ifdef Q_OS_WIN
    if (!CryptAcquireContext(&d->provider, 0, MS_ENH_RSA_AES_PROV, PROV_RSA_AES,
                             CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        if (error) *error = QStringLiteral("无法初始化 Windows 加密服务: %1").arg(GetLastError());
        return false;
    }

    QFile existing(blobPath);
    if (existing.open(QIODevice::ReadOnly)) {
        d->keyBlob = existing.readAll();
        if (CryptImportKey(d->provider,
                           reinterpret_cast<const BYTE *>(d->keyBlob.constData()),
                           static_cast<DWORD>(d->keyBlob.size()), 0, 0, &d->key))
            return true;
        d->keyBlob.clear();
    }

    if (!CryptGenKey(d->provider, AT_KEYEXCHANGE,
                     (2048u << 16) | CRYPT_EXPORTABLE, &d->key)) {
        if (error) *error = QStringLiteral("生成 RSA 密钥失败: %1").arg(GetLastError());
        return false;
    }

    DWORD size = 0;
    if (!CryptExportKey(d->key, 0, PRIVATEKEYBLOB, 0, 0, &size)) {
        if (error) *error = QStringLiteral("导出 RSA 密钥失败");
        return false;
    }
    d->keyBlob.resize(static_cast<int>(size));
    if (!CryptExportKey(d->key, 0, PRIVATEKEYBLOB, 0,
                        reinterpret_cast<BYTE *>(d->keyBlob.data()), &size)) {
        if (error) *error = QStringLiteral("导出 RSA 密钥失败");
        return false;
    }

    QFile output(blobPath);
    if (!output.open(QIODevice::WriteOnly) || output.write(d->keyBlob) != d->keyBlob.size()) {
        if (error) *error = QStringLiteral("无法保存 RSA 密钥");
        return false;
    }
    return true;
#else
    Q_UNUSED(blobPath)
    if (error) *error = QStringLiteral("当前平台仅支持测试界面，证书申请请使用 Windows 版本");
    return false;
#endif
}

QByteArray CryptoUtils::publicExponent() const
{
#ifdef Q_OS_WIN
    if (d->keyBlob.size() < 20)
        return QByteArray();
    const unsigned char *p = reinterpret_cast<const unsigned char *>(d->keyBlob.constData());
    const quint32 exponent = *reinterpret_cast<const quint32 *>(p + 16);
    QByteArray result;
    quint32 value = exponent;
    while (value) {
        result.prepend(static_cast<char>(value & 0xff));
        value >>= 8;
    }
    return result;
#else
    return QByteArray();
#endif
}

QByteArray CryptoUtils::publicModulus() const
{
#ifdef Q_OS_WIN
    if (d->keyBlob.size() < 20)
        return QByteArray();
    const unsigned char *p = reinterpret_cast<const unsigned char *>(d->keyBlob.constData());
    const int size = static_cast<int>(*reinterpret_cast<const quint32 *>(p + 12) / 8);
    return reversed(p + 20, size);
#else
    return QByteArray();
#endif
}

QByteArray CryptoUtils::signSha256(const QByteArray &data, QString *error) const
{
#ifdef Q_OS_WIN
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(d->provider, CALG_SHA_256, 0, 0, &hash) ||
        !CryptHashData(hash, reinterpret_cast<const BYTE *>(data.constData()),
                       static_cast<DWORD>(data.size()), 0)) {
        if (hash) CryptDestroyHash(hash);
        if (error) *error = QStringLiteral("SHA-256 计算失败");
        return QByteArray();
    }

    DWORD size = 0;
    CryptSignHash(hash, AT_KEYEXCHANGE, 0, 0, 0, &size);
    QByteArray signature(static_cast<int>(size), Qt::Uninitialized);
    if (!CryptSignHash(hash, AT_KEYEXCHANGE, 0, 0,
                       reinterpret_cast<BYTE *>(signature.data()), &size)) {
        CryptDestroyHash(hash);
        if (error) *error = QStringLiteral("RSA 签名失败: %1").arg(GetLastError());
        return QByteArray();
    }
    CryptDestroyHash(hash);
    std::reverse(signature.begin(), signature.end());
    return signature;
#else
    Q_UNUSED(data)
    if (error) *error = QStringLiteral("当前平台不支持 RSA 签名");
    return QByteArray();
#endif
}

QByteArray CryptoUtils::createCsr(const QStringList &identifiers, QString *error) const
{
    if (identifiers.isEmpty()) {
        if (error) *error = QStringLiteral("证书标识为空");
        return QByteArray();
    }

    const QByteArray rsaPublic = derSequence(
        derInteger(publicModulus()) + derInteger(publicExponent()));
    const QByteArray rsaAlgorithm = derSequence(
        derOid("1.2.840.113549.1.1.1") + derNull());
    const QByteArray subjectPublicKeyInfo = derSequence(
        rsaAlgorithm + der(0x03, QByteArray(1, '\0') + rsaPublic));

    const QByteArray commonName = identifiers.first().toUtf8();
    const QByteArray subject = derSequence(derSet(derSequence(
        derOid("2.5.4.3") + der(0x0c, commonName))));

    QByteArray generalNames;
    for (int i = 0; i < identifiers.size(); ++i) {
        QHostAddress address;
        if (address.setAddress(identifiers.at(i))) {
            if (address.protocol() == QAbstractSocket::IPv4Protocol) {
                const quint32 ip = address.toIPv4Address();
                QByteArray raw;
                raw.append(static_cast<char>((ip >> 24) & 0xff));
                raw.append(static_cast<char>((ip >> 16) & 0xff));
                raw.append(static_cast<char>((ip >> 8) & 0xff));
                raw.append(static_cast<char>(ip & 0xff));
                generalNames += der(0x87, raw);
            }
        } else {
            generalNames += der(0x82, identifiers.at(i).toUtf8());
        }
    }

    const QByteArray sanExtension = derSequence(
        derOid("2.5.29.17") + der(0x04, derSequence(generalNames)));
    const QByteArray extensions = derSequence(sanExtension);
    const QByteArray extensionRequest = derSequence(
        derOid("1.2.840.113549.1.9.14") + derSet(extensions));
    const QByteArray attributes = der(0xa0, extensionRequest);

    const QByteArray requestInfo = derSequence(
        derInteger(QByteArray(1, '\0')) + subject + subjectPublicKeyInfo + attributes);
    const QByteArray signature = signSha256(requestInfo, error);
    if (signature.isEmpty())
        return QByteArray();

    const QByteArray signatureAlgorithm = derSequence(
        derOid("1.2.840.113549.1.1.11") + derNull());
    return derSequence(requestInfo + signatureAlgorithm +
                       der(0x03, QByteArray(1, '\0') + signature));
}

bool CryptoUtils::savePrivateKeyPem(const QString &path, QString *error) const
{
#ifdef Q_OS_WIN
    if (d->keyBlob.size() < 20) {
        if (error) *error = QStringLiteral("RSA 密钥尚未初始化");
        return false;
    }
    const unsigned char *p = reinterpret_cast<const unsigned char *>(d->keyBlob.constData());
    const int modulusSize = static_cast<int>(*reinterpret_cast<const quint32 *>(p + 12) / 8);
    const int primeSize = modulusSize / 2;
    int offset = 20;
    const QByteArray n = reversed(p + offset, modulusSize); offset += modulusSize;
    const QByteArray prime1 = reversed(p + offset, primeSize); offset += primeSize;
    const QByteArray prime2 = reversed(p + offset, primeSize); offset += primeSize;
    const QByteArray exponent1 = reversed(p + offset, primeSize); offset += primeSize;
    const QByteArray exponent2 = reversed(p + offset, primeSize); offset += primeSize;
    const QByteArray coefficient = reversed(p + offset, primeSize); offset += primeSize;
    const QByteArray privateExponent = reversed(p + offset, modulusSize);

    const QByteArray keyDer = derSequence(
        derInteger(QByteArray(1, '\0')) +
        derInteger(n) +
        derInteger(publicExponent()) +
        derInteger(privateExponent) +
        derInteger(prime1) +
        derInteger(prime2) +
        derInteger(exponent1) +
        derInteger(exponent2) +
        derInteger(coefficient));

    QFile output(path);
    if (!output.open(QIODevice::WriteOnly) || output.write(pem("RSA PRIVATE KEY", keyDer)) < 0) {
        if (error) *error = QStringLiteral("无法保存 PEM 私钥");
        return false;
    }
    return true;
#else
    Q_UNUSED(path)
    if (error) *error = QStringLiteral("当前平台不支持导出私钥");
    return false;
#endif
}

QByteArray CryptoUtils::sha256(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
}

QByteArray CryptoUtils::hmacSha256(const QByteArray &key, const QByteArray &data)
{
    QByteArray normalized = key;
    if (normalized.size() > 64)
        normalized = sha256(normalized);
    normalized.append(QByteArray(64 - normalized.size(), '\0'));
    QByteArray inner(64, '\x36');
    QByteArray outer(64, '\x5c');
    for (int i = 0; i < 64; ++i) {
        inner[i] = static_cast<char>(inner.at(i) ^ normalized.at(i));
        outer[i] = static_cast<char>(outer.at(i) ^ normalized.at(i));
    }
    return sha256(outer + sha256(inner + data));
}

QByteArray CryptoUtils::base64Url(const QByteArray &data)
{
    return data.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
}
