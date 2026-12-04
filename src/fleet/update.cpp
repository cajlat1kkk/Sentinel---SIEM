#include "update.h"
#include "common.h"
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QVersionNumber>
#ifdef Q_OS_WIN
#include <windows.h>

#include <bcrypt.h>
#include <wincrypt.h>
#else
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#endif

namespace siem::fleet {
namespace {
bool verifySignature(const QByteArray &key, const QByteArray &message, const QByteArray &signature) {
#ifdef Q_OS_WIN
    DWORD size = 0;
    if (!CryptStringToBinaryA(key.constData(), DWORD(key.size()), CRYPT_STRING_BASE64HEADER, nullptr, &size,
                              nullptr, nullptr))
        return false;
    QByteArray der(int(size), '\0');
    if (!CryptStringToBinaryA(key.constData(), DWORD(key.size()), CRYPT_STRING_BASE64HEADER,
                              reinterpret_cast<BYTE *>(der.data()), &size, nullptr, nullptr))
        return false;
    CERT_PUBLIC_KEY_INFO *info = nullptr;
    DWORD infoSize = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
                             reinterpret_cast<const BYTE *>(der.constData()), size, CRYPT_DECODE_ALLOC_FLAG,
                             nullptr, &info, &infoSize))
        return false;
    BCRYPT_KEY_HANDLE handle = nullptr;
    const bool imported = CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, info, 0, nullptr, &handle);
    LocalFree(info);
    require(imported, QString("Windows public-key import failed: %1").arg(GetLastError()));
    ULONG bits = 0, got = 0;
    const auto hash = QCryptographicHash::hash(message, QCryptographicHash::Sha256);
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
    const auto propertyStatus = BCryptGetProperty(handle, BCRYPT_KEY_STRENGTH,
                                                  reinterpret_cast<PUCHAR>(&bits), sizeof(bits), &got, 0);
    if (propertyStatus != 0 || bits < 2048) {
        BCryptDestroyKey(handle);
        require(false, QString("Windows RSA key length rejected: status %1, bits %2")
                           .arg(quint32(propertyStatus), 0, 16)
                           .arg(bits));
    }
    const auto signatureStatus = BCryptVerifySignature(
        handle, &padding, reinterpret_cast<PUCHAR>(const_cast<char *>(hash.constData())), ULONG(hash.size()),
        reinterpret_cast<PUCHAR>(const_cast<char *>(signature.constData())), ULONG(signature.size()),
        BCRYPT_PAD_PKCS1);
    BCryptDestroyKey(handle);
    require(signatureStatus == 0,
            QString("Windows signature verification failed: %1").arg(quint32(signatureStatus), 0, 16));
    return true;
#else
    auto *bio = BIO_new_mem_buf(key.constData(), int(key.size()));
    if (!bio)
        return false;
    auto *pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey)
        return false;
    auto *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *keyContext = nullptr;
    bool ok = ctx && EVP_PKEY_base_id(pkey) == EVP_PKEY_RSA && EVP_PKEY_bits(pkey) >= 2048 &&
              EVP_DigestVerifyInit(ctx, &keyContext, EVP_sha256(), nullptr, pkey) == 1 &&
              EVP_PKEY_CTX_set_rsa_padding(keyContext, RSA_PKCS1_PADDING) == 1 &&
              EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char *>(signature.constData()),
                               size_t(signature.size()),
                               reinterpret_cast<const unsigned char *>(message.constData()),
                               size_t(message.size())) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
#endif
}
} // namespace

QString nativeReleasePlatform() {
#ifdef Q_OS_WIN
    return "windows-x64";
#else
    return "linux-x64";
#endif
}

QString updatesConfigurationError(const QJsonObject &config) {
    if (config.isEmpty())
        return {};
    const QString dir = config.value("directory").toString().trimmed();
    const QString pub = config.value("public_key").toString().trimmed();
    if (dir.isEmpty() || pub.isEmpty())
        return "updates.directory and updates.public_key are required when updates is configured";
    if (!QDir(dir).exists())
        return "updates.directory does not exist: " + dir;
    try {
        if (readFile(pub, 16384).trimmed().isEmpty())
            return "Empty updates.public_key";
    } catch (const std::exception &e) {
        return QString::fromUtf8(e.what());
    }
    return {};
}

QJsonObject verifyRelease(const QString &manifestPath, const QString &signaturePath,
                          const QString &publicKeyPath, const QString &packagePath,
                          qint64 minimumSequence, const QString &expectedPlatform) {
    const auto bytes = readFile(manifestPath, 65536);
    require(verifySignature(readFile(publicKeyPath, 16384), bytes, readFile(signaturePath, 1024)),
            "Release signature invalid");
    const auto doc = QJsonDocument::fromJson(bytes);
    require(doc.isObject(), "Invalid release manifest");
    const auto m = doc.object();
    for (auto it = m.begin(); it != m.end(); ++it)
        require(QStringList{"version", "sequence", "platform", "sha256", "size", "package", "expires"}
                    .contains(it.key()),
                "Unknown manifest field");
    const auto sequence = m["sequence"].toDouble();
    require(minimumSequence >= 0 && sequence > minimumSequence && sequence <= 9007199254740991.0 &&
                sequence == double(qint64(sequence)),
            "Release sequence is stale or invalid");
    require(!QVersionNumber::fromString(m["version"].toString()).isNull(), "Invalid release version");
    const auto expiry = QDateTime::fromString(m["expires"].toString(), Qt::ISODate);
    require(expiry.isValid() && expiry > QDateTime::currentDateTimeUtc(), "Release manifest expired");
    const QString platform = m["platform"].toString();
    if (expectedPlatform.isEmpty())
        require(platform == "linux-x64" || platform == "windows-x64", "Unsupported release platform");
    else
        require(platform == expectedPlatform, "Package platform mismatch");
    QFile file(packagePath);
    const auto name = QFileInfo(file).fileName();
    require(name == m["package"].toString() && !name.contains('/') && !name.contains('\\'),
            "Package filename mismatch");
    require(file.open(QIODevice::ReadOnly), "Cannot read package");
    require(file.size() > 0 && double(file.size()) == m["size"].toDouble(), "Package size mismatch");
    QCryptographicHash hash(QCryptographicHash::Sha256);
    require(hash.addData(&file), "Package read error");
    require(QString::fromLatin1(hash.result().toHex()) == m["sha256"].toString(),
            "Package SHA-256 mismatch");
    return {{"ok", true},
            {"version", m["version"]},
            {"sequence", m["sequence"]},
            {"platform", platform},
            {"sha256", m["sha256"]},
            {"size", m["size"]},
            {"package", name},
            {"expires", m["expires"]}};
}

} // namespace siem::fleet

