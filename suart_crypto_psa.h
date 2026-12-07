#ifndef SUART_CRYPTO_PSA_H
#define SUART_CRYPTO_PSA_H

/*
 * Software commissioning backend on the PSA Crypto API: the slave (no
 * secure element), simulators and tests. The identity key is a PSA key
 * pair usable with PSA_ALG_ECDSA(PSA_ALG_SHA_256) and SIGN_HASH; the
 * ephemeral key is a volatile PSA key, destroyed by eph_clear.
 */

#include <psa/crypto.h>

#include "suart_commission.h"

typedef struct {
    psa_key_id_t identity;
    psa_key_id_t eph;
} suart_psa_backend_t;

void suart_psa_ops_init(suart_comm_ops_t *ops, suart_psa_backend_t *b,
                        psa_key_id_t identity);

/* suart_verify_fn on PSA (user unused) */
int suart_psa_verify(void *user, const uint8_t pub[SUART_PUB_RAW_SIZE],
                     const uint8_t hash[SUART_HASH_SIZE],
                     const uint8_t sig[SUART_SIG_SIZE]);

/* Import a raw 32-byte P-256 private key as a volatile identity key. */
int suart_psa_import_identity(const uint8_t priv[32], psa_key_id_t *id);

/* Generate a volatile identity key (tests); pub = 0x04 | X | Y. */
int suart_psa_generate_identity(psa_key_id_t *id, uint8_t pub[SUART_PUB_RAW_SIZE]);

#endif
