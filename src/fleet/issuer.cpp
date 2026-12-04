#include "issuer.h"
#include "common.h"
#include <QCryptographicHash>
#include <memory>
#include <vector>

#ifdef SIEM_HAVE_OPENSSL
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

namespace siem::fleet {
#ifdef SIEM_HAVE_OPENSSL
namespace {
struct BioFree { void operator()(BIO *b) const { BIO_free(b); } };
struct PkeyFree { void operator()(EVP_PKEY *k) const { EVP_PKEY_free(k); } };
struct X509Free { void operator()(X509 *x) const { X509_free(x); } };
struct BnFree { void operator()(BIGNUM *b) const { BN_free(b); } };
struct Asn1IntFree { void operator()(ASN1_INTEGER *i) const { ASN1_INTEGER_free(i); } };
struct ExtFree { void operator()(X509_EXTENSION *e) const { X509_EXTENSION_free(e); } };
struct NameFree { void operator()(X509_NAME *n) const { X509_NAME_free(n); } };

using BioPtr = std::unique_ptr<BIO, BioFree>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
using X509Ptr = std::unique_ptr<X509, X509Free>;

std::vector<X509Ptr> readCertChain(const QByteArray &pem) {
    std::vector<X509Ptr> out;
    BioPtr bio(BIO_new_mem_buf(pem.constData(), pem.size()));
    if (!bio)
        return out;
    while (true) {
        X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
        if (!cert)
            break;
        out.push_back(std::move(cert));
    }
    return out;
}

PkeyPtr readPrivateKey(const QByteArray &pem) {
    BioPtr bio(BIO_new_mem_buf(pem.constData(), pem.size()));
    if (!bio)
        return nullptr;
    return PkeyPtr(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
}

bool addExt(X509 *cert, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    std::unique_ptr<X509_EXTENSION, ExtFree> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char *>(value)));
    if (!ext)
        return false;
    return X509_add_ext(cert, ext.get(), -1) == 1;
}

QByteArray bioToBytes(BIO *bio) {
    BUF_MEM *mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    return mem && mem->data ? QByteArray(mem->data, int(mem->length)) : QByteArray();
}
} // namespace

QString renewalConfigurationError(const QJsonObject &config) {
    if (!config.value("enabled").toBool(false))
        return {};
    const int beforeDays = config.value("renew_before_days").toInt(30);
    const int validDays = config.value("validity_days").toInt(365);
    if (beforeDays < 1 || beforeDays > 3650 || validDays < 1 || validDays > 3650)
        return "Invalid renewal.renew_before_days or validity_days";
    try {
        const auto caPem = readFile(config.value("issuing_ca_cert").toString());
        const auto keyPem = readFile(config.value("issuing_ca_key").toString());
        const auto chain = readCertChain(caPem);
        const auto key = readPrivateKey(keyPem);
        if (chain.empty() || !key)
            return "Invalid renewal issuing_ca_cert or issuing_ca_key";
        if (X509_check_private_key(chain.front().get(), key.get()) != 1)
            return "renewal.issuing_ca_key does not match issuing_ca_cert";
    } catch (const std::exception &e) {
        return QString::fromUtf8(e.what());
    }
    return {};
}

IssuedIdentity issueClientCertificate(const QJsonObject &config, const QString &commonName) {
    require(config.value("enabled").toBool(false), "Certificate renewal is disabled");
    const QString err = renewalConfigurationError(config);
    require(err.isEmpty(), err);

    const auto caPem = readFile(config.value("issuing_ca_cert").toString());
    const auto keyPem = readFile(config.value("issuing_ca_key").toString());
    auto chain = readCertChain(caPem);
    auto caKey = readPrivateKey(keyPem);
    require(!chain.empty() && caKey, "Invalid issuing CA");
    X509 *ca = chain.front().get();

    PkeyPtr leafKey(EVP_EC_gen("P-256"));
    require(bool(leafKey), "Failed to generate EC key pair");

    X509Ptr cert(X509_new());
    require(bool(cert), "Failed to allocate X509");
    require(X509_set_version(cert.get(), 2) == 1, "Failed to set X509 version");

    unsigned char serialBytes[16];
    require(RAND_bytes(serialBytes, sizeof(serialBytes)) == 1, "RAND_bytes failed");
    serialBytes[0] &= 0x7f;
    serialBytes[0] |= 0x01;
    std::unique_ptr<BIGNUM, BnFree> bn(BN_bin2bn(serialBytes, sizeof(serialBytes), nullptr));
    std::unique_ptr<ASN1_INTEGER, Asn1IntFree> serial(BN_to_ASN1_INTEGER(bn.get(), nullptr));
    require(bool(serial) && X509_set_serialNumber(cert.get(), serial.get()) == 1, "Failed to set serial");

    const int validDays = config.value("validity_days").toInt(365);
    require(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -300) != nullptr, "Failed to set notBefore");
    require(X509_gmtime_adj(X509_getm_notAfter(cert.get()), qint64(validDays) * 86400) != nullptr,
            "Failed to set notAfter");

    const QString cn = commonName.trimmed().left(64);
    require(!cn.isEmpty(), "Common name required");
    std::unique_ptr<X509_NAME, NameFree> subj(X509_NAME_new());
    require(bool(subj), "Failed to allocate X509_NAME");
    const QByteArray cnUtf8 = cn.toUtf8();
    require(X509_NAME_add_entry_by_txt(subj.get(), "CN", MBSTRING_UTF8,
                                       reinterpret_cast<const unsigned char *>(cnUtf8.constData()),
                                       cnUtf8.size(), -1, 0) == 1,
            "Failed to set subject CN");
    require(X509_set_subject_name(cert.get(), subj.get()) == 1, "Failed to set subject");
    require(X509_set_issuer_name(cert.get(), X509_get_subject_name(ca)) == 1, "Failed to set issuer");
    require(X509_set_pubkey(cert.get(), leafKey.get()) == 1, "Failed to set public key");

    require(addExt(cert.get(), ca, NID_basic_constraints, "critical,CA:FALSE"), "Failed basicConstraints");
    require(addExt(cert.get(), ca, NID_key_usage, "critical,digitalSignature"),
            "Failed keyUsage");
    require(addExt(cert.get(), ca, NID_ext_key_usage, "clientAuth"), "Failed extKeyUsage");
    require(addExt(cert.get(), ca, NID_subject_key_identifier, "hash"), "Failed SKI");
    require(addExt(cert.get(), ca, NID_authority_key_identifier, "keyid:always"), "Failed AKI");
    require(X509_sign(cert.get(), caKey.get(), EVP_sha256()) > 0, "Failed to sign certificate");

    const int derLen = i2d_X509(cert.get(), nullptr);
    require(derLen > 0, "Failed to encode DER");
    QByteArray der(derLen, '\0');
    unsigned char *derPtr = reinterpret_cast<unsigned char *>(der.data());
    require(i2d_X509(cert.get(), &derPtr) == derLen, "Failed to write DER");

    BioPtr keyBio(BIO_new(BIO_s_mem()));
    BioPtr certBio(BIO_new(BIO_s_mem()));
    require(PEM_write_bio_PrivateKey(keyBio.get(), leafKey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "Failed to encode private key PEM");
    require(PEM_write_bio_X509(certBio.get(), cert.get()) == 1, "Failed to encode certificate PEM");

    for (const auto &c : chain) {
        // Append intermediate CA certificates (skip self-signed root).
        if (X509_NAME_cmp(X509_get_subject_name(c.get()), X509_get_issuer_name(c.get())) != 0)
            PEM_write_bio_X509(certBio.get(), c.get());
    }

    IssuedIdentity res;
    res.privateKeyPem = bioToBytes(keyBio.get());
    res.certificatePem = bioToBytes(certBio.get());
    res.fingerprint = QString::fromLatin1(QCryptographicHash::hash(der, QCryptographicHash::Sha256).toHex());
    return res;
}
#else
QString renewalConfigurationError(const QJsonObject &config) {
    if (!config.value("enabled").toBool(false))
        return {};
    return "Automatic certificate renewal requires OpenSSL support (Linux server)";
}

IssuedIdentity issueClientCertificate(const QJsonObject &, const QString &) {
    require(false, "Automatic certificate renewal is unsupported on this platform");
    return {};
}
#endif
} // namespace siem::fleet
