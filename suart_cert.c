#include "suart_cert.h"

#include <string.h>
#include <psa/crypto.h>

/* ---- P-256 field arithmetic (point decompression only) ----------------
 *
 * Neither PSA nor the ATECC608 take a compressed point, so we recover Y
 * ourselves: y = (x^3 - 3x + b)^((p+1)/4) mod p, valid since p = 3 mod 4.
 * Inputs are public keys, so nothing here needs to be constant time.
 * Numbers are 8 little-endian 32-bit limbs; products in Montgomery form
 * (R = 2^256), and -p^-1 mod 2^32 = 1 for this p.
 */

typedef uint32_t fe_t[8];

static const fe_t FE_P  = { 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000,
                            0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF };
static const fe_t FE_RR = { 0x00000003, 0x00000000, 0xFFFFFFFF, 0xFFFFFFFB,
                            0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0x00000004 };
static const fe_t FE_B  = { 0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6, 0x651D06B0,
                            0x769886BC, 0xB3EBBD55, 0xAA3A93E7, 0x5AC635D8 };
static const fe_t FE_ONE = { 1, 0, 0, 0, 0, 0, 0, 0 };

/* (p + 1) / 4, big-endian */
static const uint8_t SQRT_EXP[32] = {
    0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static int fe_gte_p(const fe_t a)
{
    for (int i = 7; i >= 0; i--) {
        if (a[i] != FE_P[i])
            return a[i] > FE_P[i];
    }
    return 1;
}

static void fe_sub_p(fe_t a)
{
    uint64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t d = (uint64_t)a[i] - FE_P[i] - borrow;
        a[i] = (uint32_t)d;
        borrow = (d >> 63) & 1;
    }
}

static void fe_add(fe_t r, const fe_t a, const fe_t b)
{
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) {
        c += (uint64_t)a[i] + b[i];
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    if (c || fe_gte_p(r))
        fe_sub_p(r);
}

static void fe_sub(fe_t r, const fe_t a, const fe_t b)
{
    uint64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - borrow;
        r[i] = (uint32_t)d;
        borrow = (d >> 63) & 1;
    }
    if (borrow) {          /* add p back */
        uint64_t c = 0;
        for (int i = 0; i < 8; i++) {
            c += (uint64_t)r[i] + FE_P[i];
            r[i] = (uint32_t)c;
            c >>= 32;
        }
    }
}

/* r = a * b / R mod p (CIOS) */
static void fe_mul(fe_t r, const fe_t a, const fe_t b)
{
    uint32_t t[10] = { 0 };

    for (int i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 8; j++) {
            c += (uint64_t)t[j] + (uint64_t)a[j] * b[i];
            t[j] = (uint32_t)c;
            c >>= 32;
        }
        c += t[8];
        t[8] = (uint32_t)c;
        t[9] = (uint32_t)(c >> 32);

        uint32_t m = t[0];   /* t[0] * (-p^-1 mod 2^32), which is 1 */
        c = (uint64_t)t[0] + (uint64_t)m * FE_P[0];
        c >>= 32;
        for (int j = 1; j < 8; j++) {
            c += (uint64_t)t[j] + (uint64_t)m * FE_P[j];
            t[j - 1] = (uint32_t)c;
            c >>= 32;
        }
        c += t[8];
        t[7] = (uint32_t)c;
        t[8] = t[9] + (uint32_t)(c >> 32);
    }
    memcpy(r, t, sizeof(fe_t));
    if (t[8] || fe_gte_p(r))
        fe_sub_p(r);
}

static void fe_from_be(fe_t r, const uint8_t in[32])
{
    for (int i = 0; i < 8; i++) {
        const uint8_t *p = &in[28 - 4 * i];
        r[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | p[3];
    }
}

static void fe_to_be(uint8_t out[32], const fe_t a)
{
    for (int i = 0; i < 8; i++) {
        uint8_t *p = &out[28 - 4 * i];
        p[0] = (uint8_t)(a[i] >> 24);
        p[1] = (uint8_t)(a[i] >> 16);
        p[2] = (uint8_t)(a[i] >> 8);
        p[3] = (uint8_t)a[i];
    }
}

int suart_point_decompress(const uint8_t in[SUART_PUB_SIZE],
                           uint8_t out[SUART_PUB_RAW_SIZE])
{
    fe_t x, xm, t, rhs, y, bm, x3m;

    if (in[0] != 0x02 && in[0] != 0x03)
        return SUART_ERR_FORMAT;
    fe_from_be(x, &in[1]);
    if (fe_gte_p(x))
        return SUART_ERR_FORMAT;

    /* rhs = x^3 - 3x + b, in Montgomery form */
    fe_mul(xm, x, FE_RR);
    fe_mul(bm, FE_B, FE_RR);
    fe_mul(t, xm, xm);
    fe_mul(x3m, t, xm);
    fe_sub(rhs, x3m, xm);
    fe_sub(rhs, rhs, xm);
    fe_sub(rhs, rhs, xm);
    fe_add(rhs, rhs, bm);

    /* y = rhs^((p+1)/4) */
    fe_mul(y, FE_ONE, FE_RR);           /* 1 in Montgomery form */
    for (int i = 0; i < 256; i++) {
        fe_mul(y, y, y);
        if (SQRT_EXP[i / 8] & (0x80 >> (i % 8)))
            fe_mul(y, y, rhs);
    }

    /* Not a square: x is not on the curve */
    fe_mul(t, y, y);
    if (memcmp(t, rhs, sizeof(fe_t)) != 0)
        return SUART_ERR_FORMAT;

    fe_mul(y, y, FE_ONE);               /* out of Montgomery form */
    if ((y[0] & 1) != (uint32_t)(in[0] & 1)) {
        static const fe_t zero = { 0 };
        if (memcmp(y, zero, sizeof(fe_t)) == 0)
            return SUART_ERR_FORMAT;    /* y = 0 has no odd twin */
        fe_sub(y, zero, y);
    }

    out[0] = 0x04;
    memcpy(&out[1], &in[1], 32);
    fe_to_be(&out[33], y);
    return SUART_OK;
}

int suart_point_compress(const uint8_t in[SUART_PUB_RAW_SIZE],
                         uint8_t out[SUART_PUB_SIZE])
{
    if (in[0] != 0x04)
        return SUART_ERR_FORMAT;
    out[0] = (uint8_t)(0x02 | (in[64] & 1));
    memcpy(&out[1], &in[1], 32);
    return SUART_OK;
}

/* ---- Certificates ----------------------------------------------------- */

int suart_sha256(const uint8_t *in, size_t len, uint8_t hash[SUART_HASH_SIZE])
{
    size_t hlen = 0;
    if (psa_hash_compute(PSA_ALG_SHA_256, in, len, hash, SUART_HASH_SIZE,
                         &hlen) != PSA_SUCCESS || hlen != SUART_HASH_SIZE)
        return SUART_ERR_CRYPTO;
    return SUART_OK;
}

int suart_cert_decode(const uint8_t in[SUART_CERT_SIZE], suart_cert_t *c)
{
    uint8_t raw[SUART_PUB_RAW_SIZE];
    size_t o = 0;

    memcpy(c->serial, &in[o], SUART_SERIAL_SIZE);
    o += SUART_SERIAL_SIZE;
    c->role = in[o++];
    memcpy(c->pubkey, &in[o], SUART_PUB_SIZE);
    o += SUART_PUB_SIZE;
    memcpy(c->sig, &in[o], SUART_SIG_SIZE);

    if (c->role < SUART_ROLE_SUB_CA || c->role > SUART_ROLE_SLAVE)
        return SUART_ERR_FORMAT;
    return suart_point_decompress(c->pubkey, raw);
}

void suart_cert_encode(const suart_cert_t *c, uint8_t out[SUART_CERT_SIZE])
{
    size_t o = 0;

    memcpy(&out[o], c->serial, SUART_SERIAL_SIZE);
    o += SUART_SERIAL_SIZE;
    out[o++] = c->role;
    memcpy(&out[o], c->pubkey, SUART_PUB_SIZE);
    o += SUART_PUB_SIZE;
    memcpy(&out[o], c->sig, SUART_SIG_SIZE);
}

int suart_cert_tbs_hash(const suart_cert_t *c, uint8_t hash[SUART_HASH_SIZE])
{
    uint8_t tbs[SUART_CERT_TBS_SIZE];

    memcpy(tbs, c->serial, SUART_SERIAL_SIZE);
    tbs[SUART_SERIAL_SIZE] = c->role;
    memcpy(&tbs[SUART_SERIAL_SIZE + 1], c->pubkey, SUART_PUB_SIZE);
    return suart_sha256(tbs, sizeof(tbs), hash);
}

static int cert_check(const suart_cert_t *c, const uint8_t issuer[SUART_PUB_RAW_SIZE],
                      suart_verify_fn verify, void *user)
{
    uint8_t hash[SUART_HASH_SIZE];
    int ret = suart_cert_tbs_hash(c, hash);

    if (ret != SUART_OK)
        return ret;
    return verify(user, issuer, hash, c->sig) == 0 ? SUART_OK : SUART_ERR_SIG;
}

int suart_chain_verify(const uint8_t root_pub[SUART_PUB_RAW_SIZE],
                       const uint8_t chain[SUART_CHAIN_SIZE], uint8_t dev_role,
                       suart_verify_fn verify, void *user,
                       suart_chain_info_t *info)
{
    suart_cert_t dev, ca;
    uint8_t ca_pub[SUART_PUB_RAW_SIZE], dev_pub[SUART_PUB_RAW_SIZE];
    int ret;

    if (!root_pub || !chain || !verify ||
        (dev_role != SUART_ROLE_MASTER && dev_role != SUART_ROLE_SLAVE))
        return SUART_ERR_FORMAT;

    if (suart_cert_decode(chain, &dev) != SUART_OK ||
        suart_cert_decode(&chain[SUART_CERT_SIZE], &ca) != SUART_OK ||
        dev.role != dev_role || ca.role != SUART_ROLE_SUB_CA)
        return SUART_ERR_FORMAT;

    ret = cert_check(&ca, root_pub, verify, user);
    if (ret != SUART_OK)
        return ret;

    if (suart_point_decompress(ca.pubkey, ca_pub) != SUART_OK)
        return SUART_ERR_FORMAT;
    ret = cert_check(&dev, ca_pub, verify, user);
    if (ret != SUART_OK)
        return ret;

    if (suart_point_decompress(dev.pubkey, dev_pub) != SUART_OK)
        return SUART_ERR_FORMAT;
    if (info) {
        memcpy(info->dev_serial, dev.serial, SUART_SERIAL_SIZE);
        memcpy(info->ca_serial, ca.serial, SUART_SERIAL_SIZE);
        memcpy(info->dev_pub, dev_pub, SUART_PUB_RAW_SIZE);
    }
    return SUART_OK;
}
