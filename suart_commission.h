#ifndef SUART_COMMISSION_H
#define SUART_COMMISSION_H

/*
 * Commissioning: authenticated ephemeral ECDH that gives a slave its
 * uart_simple key (commissioning.md).
 *
 *   M -> S  HELLO           nonce_M | em_pub | addr | epoch | M_chain
 *   S -> M  RESPONSE        nonce_S | es_pub | S_chain | Sig_S
 *   M -> S  CONFIRM         Sig_M
 *   S -> M  COMMIT_ACK      tag under K_slave  (uart_simple_commit_build)
 *   M -> S  COMMIT_CONFIRM  tag under K_slave
 *
 * Sig_X = ECDSA(identity key, SHA-256(role_X | em_pub | es_pub | nonce_M |
 *                                     nonce_S | addr | epoch LE))
 * K_slave = HKDF-SHA256(Z, salt = nonce_M | nonce_S,
 *                          info = "uart_simple" | addr, 16 bytes)
 *
 * HELLO / RESPONSE / CONFIRM are fragmented into commissioning frames
 * (uart_simple_comm_frame_build), body MSG_TYPE | FRAG_IDX | FRAG_TOTAL |
 * chunk (<= 60 bytes). Transport-agnostic: frames go out through a send
 * callback, and received frames are fed to *_handle().
 *
 * Needs PSA: SHA-256, HKDF-SHA256, AES-CCM (uart_simple) and random.
 * ECDH, ECDSA and the keys behind them are the backend's (suart_comm_ops_t):
 * the ATECC608 on the master, software PSA (suart_crypto_psa.h) elsewhere.
 */

#include <stddef.h>
#include <stdint.h>

#include "suart_cert.h"
#include "uart_simple.h"

#define SUART_COMM_NONCE_SIZE   8
#define SUART_COMM_CHUNK        (UART_SIMPLE_MAX_BODY - UART_SIMPLE_COMM_MIN_BODY) /* 60 */
#define SUART_COMM_HELLO_SIZE   (SUART_COMM_NONCE_SIZE + SUART_PUB_SIZE + 1 + 4 + SUART_CHAIN_SIZE)    /* 258 */
#define SUART_COMM_RESPONSE_SIZE (SUART_COMM_NONCE_SIZE + SUART_PUB_SIZE + SUART_CHAIN_SIZE + SUART_SIG_SIZE) /* 317 */
#define SUART_COMM_CONFIRM_SIZE SUART_SIG_SIZE
#define SUART_COMM_MAX_MSG      SUART_COMM_RESPONSE_SIZE

/* MSG_TYPE */
enum {
    SUART_MSG_HELLO    = 1,
    SUART_MSG_RESPONSE = 2,
    SUART_MSG_CONFIRM  = 3
};

/* Results: >= 0 progress, < 0 error */
#define SUART_COMM_PENDING        0   /* nothing (more) to do yet */
#define SUART_COMM_DONE           1   /* commissioned */
#define SUART_COMM_ERR_ARG        (-1)
#define SUART_COMM_ERR_STATE      (-2)   /* not expected now: ignored */
#define SUART_COMM_ERR_CHAIN      (-3)   /* peer chain does not verify */
#define SUART_COMM_ERR_BLOCKED    (-4)   /* serial refused (allow-list) */
#define SUART_COMM_ERR_SIG        (-5)   /* transcript signature bad */
#define SUART_COMM_ERR_CRYPTO     (-6)
#define SUART_COMM_ERR_AUTH       (-7)   /* COMMIT tag bad */
#define SUART_COMM_ERR_SEND       (-8)
#define SUART_COMM_ERR_FORMAT     (-9)
#define SUART_COMM_ERR_PERSIST    (-10)
#define SUART_COMM_ERR_ABORTED    (-11)  /* slave: button released / T_max */

const char *suart_comm_strerror(int err);

/* Crypto backend */
typedef struct {
    void *user;
    /* New ephemeral P-256 key pair, private half kept in the backend */
    int (*eph_gen)(void *user, uint8_t pub[SUART_PUB_RAW_SIZE]);
    /* Z = x-coordinate of ECDH(ephemeral private key, peer) */
    int (*eph_ecdh)(void *user, const uint8_t peer[SUART_PUB_RAW_SIZE],
                    uint8_t z[32]);
    /* Destroy the ephemeral private key */
    void (*eph_clear)(void *user);
    /* ECDSA-P256 with the static identity key over a SHA-256 hash, r | s */
    int (*sign)(void *user, const uint8_t hash[SUART_HASH_SIZE],
                uint8_t sig[SUART_SIG_SIZE]);
    suart_verify_fn verify;
} suart_comm_ops_t;

typedef int (*suart_send_fn)(void *user, const uint8_t *frame, size_t len);

/* Fragment reassembly */
typedef struct {
    uint8_t  msg;
    uint8_t  next;
    uint8_t  total;
    uint16_t len;
    uint8_t  buf[SUART_COMM_MAX_MSG];
} suart_reasm_t;

/* ---- Master ------------------------------------------------------------ */

typedef struct {
    const suart_comm_ops_t *ops;
    const uint8_t *root_pub;           /* SUART_PUB_RAW_SIZE, trust anchor */
    const uint8_t *chain;              /* own chain, SUART_CHAIN_SIZE */
    suart_send_fn send;
    /* 0 if this device serial (and its sub CA serial) may be commissioned;
     * checked after the chain verifies. NULL: everyone. */
    int (*serial_ok)(void *user, const uint8_t dev[SUART_SERIAL_SIZE],
                     const uint8_t ca[SUART_SERIAL_SIZE]);
    /* Durably store K_slave for addr (and reset its SEQ slot), BEFORE
     * COMMIT_CONFIRM goes out. 0 = ok. */
    int (*commit)(void *user, uint8_t addr, uint32_t epoch,
                  const uint8_t key[UART_SIMPLE_KEY_SIZE],
                  const uint8_t serial[SUART_SERIAL_SIZE]);
    void *user;
} suart_comm_master_cfg_t;

typedef enum {
    SUART_M_IDLE = 0,
    SUART_M_WAIT_RESPONSE,
    SUART_M_WAIT_COMMIT_ACK,
    SUART_M_DONE
} suart_comm_master_state_t;

typedef struct {
    const suart_comm_master_cfg_t *cfg;
    suart_comm_master_state_t state;
    uint8_t  addr;
    uint32_t epoch;
    uint8_t  nonce_m[SUART_COMM_NONCE_SIZE];
    uint8_t  nonce_s[SUART_COMM_NONCE_SIZE];
    uint8_t  em_pub[SUART_PUB_SIZE];
    uint8_t  es_pub[SUART_PUB_SIZE];
    uint8_t  sig_m[SUART_SIG_SIZE];
    uint8_t  key[UART_SIMPLE_KEY_SIZE];
    uint8_t  slave_serial[SUART_SERIAL_SIZE];
    uint8_t  slave_ca_serial[SUART_SERIAL_SIZE];
    suart_reasm_t rx;
} suart_comm_master_t;

/* Start commissioning addr in epoch: new ephemeral key, sends HELLO. */
int suart_comm_master_begin(suart_comm_master_t *m,
                            const suart_comm_master_cfg_t *cfg,
                            uint8_t addr, uint32_t epoch);

/* Retransmit what the peer may have missed (HELLO, CONFIRM or
 * COMMIT_CONFIRM, by state). */
int suart_comm_master_resend(suart_comm_master_t *m);

/*
 * Feed a received frame. Returns SUART_COMM_DONE once COMMIT_ACK verified,
 * K_slave was committed and COMMIT_CONFIRM sent; SUART_COMM_PENDING for
 * anything else that is fine (including frames that are not ours); an
 * error for a message that was rejected (the exchange keeps waiting for a
 * good one: call suart_comm_master_abort() to give up).
 */
int suart_comm_master_handle(suart_comm_master_t *m,
                             const uint8_t *frame, size_t len);

/* Wipe all ephemeral and derived material, back to IDLE. */
void suart_comm_master_abort(suart_comm_master_t *m);

/* ---- Slave ------------------------------------------------------------- */

typedef struct {
    const suart_comm_ops_t *ops;
    const uint8_t *root_pub;           /* SUART_PUB_RAW_SIZE */
    const uint8_t *chain;              /* own chain, SUART_CHAIN_SIZE */
    suart_send_fn send;
    int (*button_held)(void *user);    /* debounced level */
    uint32_t (*now_ms)(void *user);
    uint32_t t_max_ms;                 /* armed-window limit, e.g. 120000 */
    /* Durably store (addr, epoch, key). 0 = ok */
    int (*persist)(void *user, uint8_t addr, uint32_t epoch,
                   const uint8_t key[UART_SIMPLE_KEY_SIZE]);
    void *user;
    /* Re-initialised with the new key on success (fresh_key = 1) */
    uart_simple_slave_t *us;
    uart_simple_persist_fn us_persist;
    void *us_persist_user;
} suart_comm_slave_cfg_t;

typedef enum {
    SUART_S_IDLE = 0,          /* button not held */
    SUART_S_ARMED,             /* held, waiting for HELLO */
    SUART_S_WAIT_CONFIRM,
    SUART_S_WAIT_COMMIT_CONFIRM,
    SUART_S_SUCCESS,           /* committed; until the button is released */
    SUART_S_LOCKED             /* aborted by T_max; until released */
} suart_comm_slave_state_t;

typedef enum {
    SUART_LED_OFF = 0,
    SUART_LED_BLINK,           /* armed */
    SUART_LED_SOLID            /* success */
} suart_comm_led_t;

typedef struct {
    const suart_comm_slave_cfg_t *cfg;
    suart_comm_slave_state_t state;
    uint32_t t_armed;
    uint8_t  addr;
    uint32_t epoch;
    uint8_t  nonce_m[SUART_COMM_NONCE_SIZE];
    uint8_t  nonce_s[SUART_COMM_NONCE_SIZE];
    uint8_t  em_pub[SUART_PUB_SIZE];
    uint8_t  es_pub[SUART_PUB_SIZE];
    uint8_t  master_pub[SUART_PUB_RAW_SIZE];
    uint8_t  pending[UART_SIMPLE_KEY_SIZE];   /* K_slave until committed */
    uint8_t  key[UART_SIMPLE_KEY_SIZE];       /* the one uart_simple uses */
    suart_reasm_t rx;
} suart_comm_slave_t;

void suart_comm_slave_init(suart_comm_slave_t *s,
                           const suart_comm_slave_cfg_t *cfg);

/* Track the button and T_max; call often (and before each frame).
 * Returns what the LED should show. */
suart_comm_led_t suart_comm_slave_poll(suart_comm_slave_t *s);

/*
 * Feed a received frame. Ignored (SUART_COMM_PENDING) unless armed.
 * Returns SUART_COMM_DONE once COMMIT_CONFIRM verified and the new key was
 * persisted and handed to uart_simple; errors are silent on the bus.
 */
int suart_comm_slave_handle(suart_comm_slave_t *s,
                            const uint8_t *frame, size_t len);

#endif
