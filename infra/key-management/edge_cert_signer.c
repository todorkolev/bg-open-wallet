#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/store.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdio.h>

/* Make only a public, run-scoped certificate. The PKCS#11 key stays in its token. */
int main(int argc, char **argv)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_STORE_CTX *store = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sign = NULL;
    X509 *cert = NULL;
    X509_NAME *subject;
    X509V3_CTX extensions;
    X509_EXTENSION *extension = NULL;
    FILE *output = NULL;
    int result = 1;

    if (argc != 3)
        return 2;
    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL || OSSL_LIB_CTX_load_config(libctx, "/opt/bgow/openssl.cnf") != 1)
        goto done;
    store = OSSL_STORE_open_ex(argv[1], libctx, NULL, NULL, NULL, NULL, NULL, NULL);
    if (store == NULL)
        goto done;
    while (!OSSL_STORE_eof(store)) {
        OSSL_STORE_INFO *item = OSSL_STORE_load(store);
        if (item == NULL)
            break;
        if (OSSL_STORE_INFO_get_type(item) == OSSL_STORE_INFO_PKEY)
            key = OSSL_STORE_INFO_get1_PKEY(item);
        OSSL_STORE_INFO_free(item);
        if (key != NULL)
            break;
    }
    if (key == NULL)
        goto done;
    int store_closed = OSSL_STORE_close(store);
    store = NULL;
    if (store_closed != 1)
        goto done;

    cert = X509_new();
    sign = EVP_MD_CTX_new();
    if (cert == NULL || sign == NULL || X509_set_version(cert, 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(cert), -60) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(cert), 86400) == NULL ||
        X509_set_pubkey(cert, key) != 1)
        goto done;
    subject = X509_get_subject_name(cert);
    if (subject == NULL || X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
            (const unsigned char *)"edge.bgow.test", -1, -1, 0) != 1 ||
        X509_set_issuer_name(cert, subject) != 1)
        goto done;
    X509V3_set_ctx_nodb(&extensions);
    X509V3_set_ctx(&extensions, cert, cert, NULL, NULL, 0);
    extension = X509V3_EXT_conf_nid(NULL, &extensions, NID_subject_alt_name,
                                   "DNS:edge.bgow.test");
    if (extension == NULL || X509_add_ext(cert, extension, -1) != 1)
        goto done;
    X509_EXTENSION_free(extension);
    extension = X509V3_EXT_conf_nid(NULL, &extensions, NID_key_usage,
                                   "digitalSignature");
    if (extension == NULL || X509_add_ext(cert, extension, -1) != 1)
        goto done;
    X509_EXTENSION_free(extension);
    extension = NULL;

    if (EVP_DigestSignInit_ex(sign, NULL, "SHA256", libctx, NULL, key, NULL) != 1 ||
        X509_sign_ctx(cert, sign) <= 0)
        goto done;
    output = fopen(argv[2], "w");
    if (output == NULL || PEM_write_X509(output, cert) != 1)
        goto done;
    if (fclose(output) != 0) {
        output = NULL;
        goto done;
    }
    output = NULL;
    result = 0;
done:
    X509_EXTENSION_free(extension);
    if (output != NULL)
        fclose(output);
    X509_free(cert);
    EVP_MD_CTX_free(sign);
    EVP_PKEY_free(key);
    if (store != NULL)
        OSSL_STORE_close(store);
    OSSL_LIB_CTX_free(libctx);
    return result;
}
