#ifndef SUART_CERT_H
#define SUART_CERT_H

/*
 * Flat commissioning certificates (commissioning.md §1), no ASN.1:
 *
 *   serial (8) | role (1) | pubkey (33, SEC1 compressed P-256) | signature (64, r|s)
 *
 * The signature is ECDSA-P256 over SHA-256(serial | role | pubkey), by the
 * issuer: the root CA for a sub-CA cert, the site's sub CA for a device
 * cert. A chain is the device cert followed by its sub-CA cert.
 *
 * Public keys handed to the crypto backend are uncompressed: 0x04 | X | Y
 * (65 bytes), what PSA and (without the 0x04) the ATECC608 take.
 */

#include <stddef.h>
#include <stdint.h>

#define SUART_SERIAL_SIZE   8
#define SUART_PUB_SIZE      33   /* compressed point on the wire */
#define SUART_PUB_RAW_SIZE  65   /* 0x04 | X | Y */
#define SUART_SIG_SIZE      64
#define SUART_HASH_SIZE     32
#define SUART_CERT_TBS_SIZE (SUART_SERIAL_SIZE + 1 + SUART_PUB_SIZE)
#define SUART_CERT_SIZE     (SUART_CERT_TBS_SIZE + SUART_SIG_SIZE)   /* 106 */
#define SUART_CHAIN_SIZE    (2 * SUART_CERT_SIZE)                    /* 212 */

enum {
    SUART_ROLE_INVALID = 0,
    SUART_ROLE_SUB_CA  = 1,
    SUART_ROLE_MASTER  = 2,
    SUART_ROLE_SLAVE   = 3
};

/* Results (negative: errors) */
#define SUART_OK          0
#define SUART_ERR_FORMAT  (-1)   /* bad encoding, role or point */
#define SUART_ERR_SIG     (-2)   /* a signature does not verify */
#define SUART_ERR_CRYPTO  (-3)   /* crypto library / backend failure */

typedef struct {
    uint8_t serial[SUART_SERIAL_SIZE];
    uint8_t role;
    uint8_t pubkey[SUART_PUB_SIZE];
    uint8_t sig[SUART_SIG_SIZE];
} suart_cert_t;

/* ECDSA-P256 verify over a SHA-256 hash: 0 if the signature is valid. */
typedef int (*suart_verify_fn)(void *user, const uint8_t pub[SUART_PUB_RAW_SIZE],
                               const uint8_t hash[SUART_HASH_SIZE],
                               const uint8_t sig[SUART_SIG_SIZE]);

/* Decode (role 1..3 and a valid point required) / encode. */
int  suart_cert_decode(const uint8_t in[SUART_CERT_SIZE], suart_cert_t *c);
void suart_cert_encode(const suart_cert_t *c, uint8_t out[SUART_CERT_SIZE]);

/* SHA-256 over the signed fields (what the issuer signs). */
int suart_cert_tbs_hash(const suart_cert_t *c, uint8_t hash[SUART_HASH_SIZE]);

/* SHA-256 through PSA. */
int suart_sha256(const uint8_t *in, size_t len, uint8_t hash[SUART_HASH_SIZE]);

/* SEC1 point compression; decompression checks the point is on P-256. */
int suart_point_decompress(const uint8_t in[SUART_PUB_SIZE],
                           uint8_t out[SUART_PUB_RAW_SIZE]);
int suart_point_compress(const uint8_t in[SUART_PUB_RAW_SIZE],
                         uint8_t out[SUART_PUB_SIZE]);

typedef struct {
    uint8_t dev_serial[SUART_SERIAL_SIZE];
    uint8_t ca_serial[SUART_SERIAL_SIZE];
    uint8_t dev_pub[SUART_PUB_RAW_SIZE];
} suart_chain_info_t;

/*
 * Verify chain = device cert | sub-CA cert: root -> sub CA (role SUB_CA)
 * -> device (role dev_role). Nothing but root_pub is trusted.
 */
int suart_chain_verify(const uint8_t root_pub[SUART_PUB_RAW_SIZE],
                       const uint8_t chain[SUART_CHAIN_SIZE], uint8_t dev_role,
                       suart_verify_fn verify, void *user,
                       suart_chain_info_t *info);

#endif
