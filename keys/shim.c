/*
 * Thin calls into OpenSSL >= 3.5.
 * Every buffer arrives with its length and is checked here.
 * Return 1 = ok, 0 = signature, key or passphrase rejected, -1 = failure.
 */
#include <string.h>
#include "ossl.h"

#define P384_PRIV 48
#define P384_PUB 97
#define P384_SIG 96

static const char *mldsa_name(int level) {
    return level == 44 ? "ML-DSA-44" : level == 87 ? "ML-DSA-87" : NULL;
}

int bssh_random(unsigned char *out, size_t outlen) {
    if (outlen > 1 << 20 || bssh_mix_physical() < 0) return -1;
    return RAND_priv_bytes(out, (int)outlen) == 1 ? 1 : -1;
}

int bssh_digest(int bits, const unsigned char *in, size_t inlen,
    unsigned char *out, size_t outlen) {
    const EVP_MD *md = bits == 256 ? EVP_sha256() : bits == 512 ? EVP_sha512() : NULL;
    unsigned int n = 0;
    if (md == NULL || outlen != (size_t)bits / 8) return -1;
    return EVP_Digest(in, inlen, out, &n, md, NULL) == 1 ? 1 : -1;
}

static EVP_PKEY *mldsa_from_seed(int level, const unsigned char *seed, size_t seedlen) {
    const char *name = mldsa_name(level);
    EVP_PKEY_CTX *c = NULL;
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];
    if (name == NULL || seedlen != 32) return NULL;
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, (void *)seed, seedlen);
    p[1] = OSSL_PARAM_construct_end();
    c = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    if (c == NULL || EVP_PKEY_fromdata_init(c) <= 0 ||
        EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) <= 0)
        k = NULL;
    EVP_PKEY_CTX_free(c);
    return k;
}

int bssh_mldsa_public(int level, const unsigned char *seed, size_t seedlen,
    unsigned char *pk, size_t pklen) {
    EVP_PKEY *k = mldsa_from_seed(level, seed, seedlen);
    size_t n = 0;
    int ok = k != NULL && EVP_PKEY_get_raw_public_key(k, pk, &(size_t){pklen}) == 1 &&
        EVP_PKEY_get_raw_public_key(k, NULL, &n) == 1 && n == pklen;
    EVP_PKEY_free(k);
    return ok ? 1 : -1;
}

/* Signs msg with the given context string (pure ML-DSA). */
static int pkey_sign(EVP_PKEY *k, const unsigned char *ctx, size_t ctxlen,
    const unsigned char *msg, size_t msglen, unsigned char *sig, size_t siglen) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    OSSL_PARAM p[2];
    size_t n = siglen;
    int ok;
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, ctxlen);
    p[1] = OSSL_PARAM_construct_end();
    ok = m != NULL &&
        EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, k, ctxlen ? p : NULL) == 1 &&
        EVP_DigestSign(m, sig, &n, msg, msglen) == 1 && n == siglen;
    EVP_MD_CTX_free(m);
    return ok ? 1 : -1;
}

static int pkey_verify(EVP_PKEY *k, const unsigned char *ctx, size_t ctxlen,
    const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    OSSL_PARAM p[2];
    int r = -1;
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, ctxlen);
    p[1] = OSSL_PARAM_construct_end();
    if (m != NULL && EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, k, ctxlen ? p : NULL) == 1)
        r = EVP_DigestVerify(m, sig, siglen, msg, msglen) == 1 ? 1 : 0;
    EVP_MD_CTX_free(m);
    return r;
}

int bssh_mldsa_sign(int level, const unsigned char *seed, size_t seedlen,
    const unsigned char *ctx, size_t ctxlen, const unsigned char *msg, size_t msglen,
    unsigned char *sig, size_t siglen) {
    EVP_PKEY *k = mldsa_from_seed(level, seed, seedlen);
    int r = k == NULL || bssh_mix_physical() < 0 ? -1 :
        pkey_sign(k, ctx, ctxlen, msg, msglen, sig, siglen);
    EVP_PKEY_free(k);
    return r;
}

int bssh_mldsa_verify(int level, const unsigned char *pk, size_t pklen,
    const unsigned char *ctx, size_t ctxlen, const unsigned char *msg, size_t msglen,
    const unsigned char *sig, size_t siglen) {
    const char *name = mldsa_name(level);
    EVP_PKEY *k = name ? EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pk, pklen) : NULL;
    int r = k == NULL ? 0 : pkey_verify(k, ctx, ctxlen, msg, msglen, sig, siglen);
    EVP_PKEY_free(k);
    return r;
}

int bssh_ed25519_public(const unsigned char *seed, size_t seedlen,
    unsigned char *pk, size_t pklen) {
    EVP_PKEY *k = seedlen == 32 && pklen == 32 ?
        EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed, seedlen) : NULL;
    size_t n = pklen;
    int ok = k != NULL && EVP_PKEY_get_raw_public_key(k, pk, &n) == 1 && n == 32;
    EVP_PKEY_free(k);
    return ok ? 1 : -1;
}

int bssh_ed25519_sign(const unsigned char *seed, size_t seedlen,
    const unsigned char *msg, size_t msglen, unsigned char *sig, size_t siglen) {
    EVP_PKEY *k = seedlen == 32 && siglen == 64 ?
        EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed, seedlen) : NULL;
    int r = k == NULL ? -1 : pkey_sign(k, NULL, 0, msg, msglen, sig, siglen);
    EVP_PKEY_free(k);
    return r;
}

int bssh_ed25519_verify(const unsigned char *pk, size_t pklen,
    const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen) {
    EVP_PKEY *k = pklen == 32 && siglen == 64 ?
        EVP_PKEY_new_raw_public_key_ex(NULL, "ED25519", NULL, pk, pklen) : NULL;
    int r = k == NULL ? 0 : pkey_verify(k, NULL, 0, msg, msglen, sig, siglen);
    EVP_PKEY_free(k);
    return r;
}

/* An uncompressed point, plus the scalar when priv != NULL. NULL if off the curve. */
static EVP_PKEY *p384_load(const unsigned char *pub, size_t publen, const BIGNUM *priv) {
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    OSSL_PARAM *p = NULL;
    EVP_PKEY_CTX *c = NULL, *chk = NULL;
    EVP_PKEY *k = NULL;
    int sel = priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
    if (publen != P384_PUB || pub[0] != 4 || b == NULL ||
        !OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, "secp384r1", 0) ||
        !OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pub, publen) ||
        (priv && !OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, priv)) ||
        (p = OSSL_PARAM_BLD_to_param(b)) == NULL ||
        (c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) == NULL ||
        EVP_PKEY_fromdata_init(c) <= 0 || EVP_PKEY_fromdata(c, &k, sel, p) <= 0)
        goto fail;
    if ((chk = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL)) == NULL ||
        EVP_PKEY_public_check(chk) != 1 || (priv && EVP_PKEY_pairwise_check(chk) != 1))
        goto fail;
    goto out;
 fail:
    EVP_PKEY_free(k);
    k = NULL;
 out:
    EVP_PKEY_CTX_free(chk); EVP_PKEY_CTX_free(c);
    OSSL_PARAM_free(p); OSSL_PARAM_BLD_free(b);
    return k;
}

int bssh_p384_check_public(const unsigned char *pub, size_t publen) {
    EVP_PKEY *k = p384_load(pub, publen, NULL);
    int ok = k != NULL;
    EVP_PKEY_free(k);
    return ok;
}

int bssh_p384_check_private(const unsigned char *priv, size_t privlen,
    const unsigned char *pub, size_t publen) {
    BIGNUM *d = privlen == P384_PRIV ? BN_bin2bn(priv, (int)privlen, NULL) : NULL;
    EVP_PKEY *k = d ? p384_load(pub, publen, d) : NULL;
    int ok = k != NULL;
    EVP_PKEY_free(k); BN_clear_free(d);
    return ok;
}

int bssh_p384_generate(unsigned char *priv, size_t privlen, unsigned char *pub, size_t publen) {
    EVP_PKEY *k = NULL;
    BIGNUM *d = NULL;
    size_t n = 0;
    int ok = privlen == P384_PRIV && publen == P384_PUB && bssh_mix_physical() >= 0 &&
        (k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384")) != NULL &&
        EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1 &&
        BN_bn2binpad(d, priv, P384_PRIV) == P384_PRIV &&
        EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, pub, publen, &n) == 1 &&
        n == P384_PUB;
    BN_clear_free(d); EVP_PKEY_free(k);
    return ok ? 1 : -1;
}

/* ECDSA with SHA-384. The signature is r || s, 48 bytes each. */
int bssh_p384_sign(const unsigned char *priv, size_t privlen,
    const unsigned char *pub, size_t publen, const unsigned char *msg, size_t msglen,
    unsigned char *sig, size_t siglen) {
    BIGNUM *d = privlen == P384_PRIV ? BN_bin2bn(priv, (int)privlen, NULL) : NULL;
    EVP_PKEY *k = d ? p384_load(pub, publen, d) : NULL;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned char der[128];
    const unsigned char *dp = der;
    size_t n = sizeof der;
    ECDSA_SIG *s = NULL;
    int ok = siglen == P384_SIG && k != NULL && m != NULL && bssh_mix_physical() >= 0 &&
        EVP_DigestSignInit_ex(m, NULL, "SHA384", NULL, NULL, k, NULL) == 1 &&
        EVP_DigestSign(m, der, &n, msg, msglen) == 1 &&
        (s = d2i_ECDSA_SIG(NULL, &dp, (long)n)) != NULL &&
        BN_bn2binpad(ECDSA_SIG_get0_r(s), sig, 48) == 48 &&
        BN_bn2binpad(ECDSA_SIG_get0_s(s), sig + 48, 48) == 48;
    ECDSA_SIG_free(s); EVP_MD_CTX_free(m); EVP_PKEY_free(k); BN_clear_free(d);
    return ok ? 1 : -1;
}

int bssh_p384_verify(const unsigned char *pub, size_t publen,
    const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen) {
    EVP_PKEY *k = siglen == P384_SIG ? p384_load(pub, publen, NULL) : NULL;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    ECDSA_SIG *s = ECDSA_SIG_new();
    BIGNUM *r = NULL, *t = NULL;
    unsigned char *der = NULL;
    int n, ret = 0;
    if (k == NULL || m == NULL || s == NULL) goto out;
    r = BN_bin2bn(sig, 48, NULL);
    t = BN_bin2bn(sig + 48, 48, NULL);
    if (r == NULL || t == NULL || !ECDSA_SIG_set0(s, r, t)) goto out;
    r = t = NULL;
    if ((n = i2d_ECDSA_SIG(s, &der)) <= 0 ||
        EVP_DigestVerifyInit_ex(m, NULL, "SHA384", NULL, NULL, k, NULL) != 1)
        goto out;
    ret = EVP_DigestVerify(m, der, (size_t)n, msg, msglen) == 1;
 out:
    OPENSSL_free(der); BN_free(r); BN_free(t);
    ECDSA_SIG_free(s); EVP_MD_CTX_free(m); EVP_PKEY_free(k);
    return ret;
}

int bssh_bcrypt_pbkdf(const unsigned char *pass, size_t passlen,
    const unsigned char *salt, size_t saltlen, unsigned int rounds,
    unsigned char *key, size_t keylen) {
    return bssh_bcrypt_pbkdf_raw((const char *)pass, passlen, salt, saltlen,
        key, keylen, rounds) == 0 ? 1 : -1;
}

/*
 * AES-256 for private key files. gcm: 12-byte IV, 16-byte tag.
 * ctr: 16-byte IV, no tag. out has the length of in.
 */
int bssh_aes256(int gcm, int encrypt, const unsigned char *key, size_t keylen,
    const unsigned char *iv, size_t ivlen, const unsigned char *in, size_t inlen,
    unsigned char *out, size_t outlen, unsigned char *tag, size_t taglen) {
    EVP_CIPHER_CTX *c = NULL;
    int n = 0, m = 0, r = -1;
    if (keylen != 32 || ivlen != (gcm ? 12u : 16u) || inlen != outlen ||
        inlen > 1 << 20 || taglen != (gcm ? 16u : 0u))
        return -1;
    c = EVP_CIPHER_CTX_new();
    if (c == NULL || EVP_CipherInit_ex(c, gcm ? EVP_aes_256_gcm() : EVP_aes_256_ctr(),
        NULL, key, iv, encrypt ? 1 : 0) != 1)
        goto out;
    if (gcm && !encrypt &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1)
        goto out;
    if (EVP_CipherUpdate(c, out, &n, in, (int)inlen) != 1)
        goto out;
    if (EVP_CipherFinal_ex(c, out + n, &m) != 1) {
        r = 0;
        goto out;
    }
    if ((size_t)(n + m) != outlen ||
        (gcm && encrypt && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1))
        goto out;
    r = 1;
 out:
    if (r != 1) OPENSSL_cleanse(out, outlen);
    EVP_CIPHER_CTX_free(c);
    return r;
}
