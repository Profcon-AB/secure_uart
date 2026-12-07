#include "suart_crypto_psa.h"

#include <string.h>

#define ECDSA_ALG PSA_ALG_ECDSA(PSA_ALG_SHA_256)

static int eph_gen(void *user, uint8_t pub[SUART_PUB_RAW_SIZE])
{
    suart_psa_backend_t *b = user;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    size_t len = 0;

    if (b->eph != PSA_KEY_ID_NULL) {
        psa_destroy_key(b->eph);
        b->eph = PSA_KEY_ID_NULL;
    }
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    if (psa_generate_key(&attr, &b->eph) != PSA_SUCCESS)
        return -1;
    if (psa_export_public_key(b->eph, pub, SUART_PUB_RAW_SIZE, &len) != PSA_SUCCESS ||
        len != SUART_PUB_RAW_SIZE) {
        psa_destroy_key(b->eph);
        b->eph = PSA_KEY_ID_NULL;
        return -1;
    }
    return 0;
}

static int eph_ecdh(void *user, const uint8_t peer[SUART_PUB_RAW_SIZE], uint8_t z[32])
{
    suart_psa_backend_t *b = user;
    size_t len = 0;

    if (b->eph == PSA_KEY_ID_NULL)
        return -1;
    if (psa_raw_key_agreement(PSA_ALG_ECDH, b->eph, peer, SUART_PUB_RAW_SIZE,
                              z, 32, &len) != PSA_SUCCESS || len != 32)
        return -1;
    return 0;
}

static void eph_clear(void *user)
{
    suart_psa_backend_t *b = user;

    if (b->eph != PSA_KEY_ID_NULL) {
        psa_destroy_key(b->eph);
        b->eph = PSA_KEY_ID_NULL;
    }
}

static int sign(void *user, const uint8_t hash[SUART_HASH_SIZE], uint8_t sig[SUART_SIG_SIZE])
{
    suart_psa_backend_t *b = user;
    size_t len = 0;

    if (psa_sign_hash(b->identity, ECDSA_ALG, hash, SUART_HASH_SIZE,
                      sig, SUART_SIG_SIZE, &len) != PSA_SUCCESS || len != SUART_SIG_SIZE)
        return -1;
    return 0;
}

int suart_psa_verify(void *user, const uint8_t pub[SUART_PUB_RAW_SIZE],
                     const uint8_t hash[SUART_HASH_SIZE],
                     const uint8_t sig[SUART_SIG_SIZE])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id;
    psa_status_t st;

    (void)user;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&attr, ECDSA_ALG);
    if (psa_import_key(&attr, pub, SUART_PUB_RAW_SIZE, &id) != PSA_SUCCESS)
        return -1;
    st = psa_verify_hash(id, ECDSA_ALG, hash, SUART_HASH_SIZE, sig, SUART_SIG_SIZE);
    psa_destroy_key(id);
    return st == PSA_SUCCESS ? 0 : -1;
}

static void identity_attr(psa_key_attributes_t *attr)
{
    psa_set_key_type(attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(attr, 256);
    psa_set_key_usage_flags(attr, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(attr, ECDSA_ALG);
}

int suart_psa_import_identity(const uint8_t priv[32], psa_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

    identity_attr(&attr);
    return psa_import_key(&attr, priv, 32, id) == PSA_SUCCESS ? 0 : -1;
}

int suart_psa_generate_identity(psa_key_id_t *id, uint8_t pub[SUART_PUB_RAW_SIZE])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    size_t len = 0;

    identity_attr(&attr);
    if (psa_generate_key(&attr, id) != PSA_SUCCESS)
        return -1;
    if (psa_export_public_key(*id, pub, SUART_PUB_RAW_SIZE, &len) != PSA_SUCCESS ||
        len != SUART_PUB_RAW_SIZE) {
        psa_destroy_key(*id);
        return -1;
    }
    return 0;
}

void suart_psa_ops_init(suart_comm_ops_t *ops, suart_psa_backend_t *b,
                        psa_key_id_t identity)
{
    memset(ops, 0, sizeof(*ops));
    b->identity = identity;
    b->eph = PSA_KEY_ID_NULL;
    ops->user = b;
    ops->eph_gen = eph_gen;
    ops->eph_ecdh = eph_ecdh;
    ops->eph_clear = eph_clear;
    ops->sign = sign;
    ops->verify = suart_psa_verify;
}
