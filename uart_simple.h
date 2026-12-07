#ifndef UART_SIMPLE_H
#define UART_SIMPLE_H

/*
 * Read-modify-write polling with deferred status authentication.
 *
 *   M -> S  READ                      plaintext, CRC-16
 *   S -> M  STATUS | s                plaintext, CRC-16; slave keeps snapshot s
 *   M -> S  CMD    | c   | TAG        AES-CCM, AAD includes s' (master's copy)
 *   S -> M  ACK    | r   | TAG        AES-CCM, AAD includes s and c
 *
 * READ/STATUS carry no cryptographic overhead. The status is authenticated
 * when the slave verifies the CMD tag against the snapshot it actually sent:
 * a forged/replayed/corrupted STATUS makes the CMD fail, so no command is
 * ever executed on a status the slave did not report.
 *
 * The master must treat the status as PROVISIONAL until a valid ACK, and
 * only then fold it into its global state.
 *
 * Frame:  SOF | ADDR | CTRL | BODY | CRC-16 or TAG
 *         CTRL = TYPE (bits 7..6) | LEN (bits 5..0), LEN = body length
 *
 * ---------------------------------------------------------------------------
 * EPOCH + SEQ (nonce management)
 *
 * Nonce = TYPE | ADDR | EPOCH (4, LE) | SEQ (4, LE) | 0 0 0   (13 bytes)
 * Neither EPOCH nor SEQ is transmitted in CMD/ACK frames.
 *
 * EPOCH is a hardware monotonic counter on the master (ATECC608). SEQ is a
 * per-slave counter in battery-backed RAM. On master boot, if the BBRAM is
 * invalid (VBAT loss, tamper erase, crash mid-update) the master increments
 * the monotonic counter BEFORE sending anything and restarts all SEQs at 0.
 * (EPOCH, SEQ) therefore never repeats, whatever happens to the BBRAM.
 *
 * The slave keeps EPOCH in flash and SEQ in RAM. It accepts a CMD under:
 *     (E,   last_seq+1 .. last_seq+W)   if its SEQ state is valid
 *     (E+k, 1 .. W)                     k = 1..UART_SIMPLE_EPOCH_LOOKAHEAD
 * Moving to a new epoch persists it to flash BEFORE the command executes.
 *
 * After a slave reboot its SEQ state is lost, so it refuses its stored
 * epoch entirely; the master must bump the epoch (all slaves follow
 * automatically). This replaces any SYNC exchange.
 *
 * A slave more than LOOKAHEAD epochs behind needs an ANNOUNCE: a READ with
 * body EPOCH | SEQ, authenticated with a tag. It is accepted only if EPOCH
 * is greater than the slave's stored epoch, and is answered with STATUS.
 *
 * REQUEST (the SIOX enquiry, parameter reads and writes): a READ-type
 * frame with body EPOCH | SEQ | OP | encrypted ARGS and a tag, taking a
 * fresh SEQ like a CMD and accepted under the same rules. The REPLY is an
 * ACK-type frame with encrypted data (at most UART_SIMPLE_MAX_BODY bytes)
 * under its own nonce TYPE at the REQUEST's (EPOCH, SEQ).
 * ---------------------------------------------------------------------------
 *
 *   CMD AAD      = ADDR | CTRL | len(s) | s
 *   ACK AAD      = ADDR | CTRL | len(s) | s | len(c) | c
 *   ANNOUNCE AAD = ADDR | CTRL | EPOCH | SEQ   (no ciphertext, tag only)
 *   REQUEST AAD  = ADDR | CTRL | EPOCH | SEQ | OP      (ARGS encrypted)
 *   REPLY AAD    = ADDR | CTRL | OP
 *
 * Status is NOT confidential (plaintext on the bus). Commands and ACK
 * results are encrypted.
 */

#include <stdint.h>
#include <stddef.h>

#define UART_SIMPLE_SOF             0x7E
#define UART_SIMPLE_KEY_SIZE        16
#define UART_SIMPLE_TAG_SIZE        4     /* CCM: 4, 6, 8, ..., 16 */
#define UART_SIMPLE_CRC_SIZE        2
#define UART_SIMPLE_MAX_BODY        63    /* 6-bit LEN */
#define UART_SIMPLE_SEQ_WINDOW      8     /* tolerated lost CMD frames */
#define UART_SIMPLE_EPOCH_LOOKAHEAD 2     /* epochs a slave follows silently */
#define UART_SIMPLE_ANNOUNCE_BODY   8     /* EPOCH (4) | SEQ (4) */
#define UART_SIMPLE_REQUEST_HDR     9     /* EPOCH (4) | SEQ (4) | OP (1) */
#define UART_SIMPLE_MAX_REQ_ARGS    (UART_SIMPLE_MAX_BODY - UART_SIMPLE_REQUEST_HDR)

/*
 * REQUEST OPs (uart_simple.md §4.8). The library only carries OP, ARGS and
 * the reply data; what they mean is the slave application's. Values and
 * parameter numbers are little-endian.
 *
 *   OP                  ARGS                       REPLY
 *   ENQUIRY             -                          identification text
 *   ENQUIRY_EXT         -                          3 NUL separated lines
 *   RAM_READ            PARAM (2) | COUNT (1)      RESULT | COUNT x VALUE (2)
 *   EEPROM_READ         PARAM (2) | COUNT (1)      RESULT | COUNT x VALUE (2)
 *   RAM_WRITE           PARAM (2) | VALUE (2)      RESULT
 *   EEPROM_WRITE        PARAM (2) | VALUE (2)      RESULT
 *
 * EEPROM_WRITE writes the EEPROM parameter and its RAM copy, as a SIOX
 * memory write does. Values only with RESULT UART_SIMPLE_REQ_OK. An OP the slave doesn't know
 * gets RESULT UART_SIMPLE_REQ_UNSUPPORTED. Text is cut to
 * UART_SIMPLE_MAX_BODY bytes; COUNT is 1..UART_SIMPLE_MAX_READ_COUNT.
 */
#define UART_SIMPLE_OP_ENQUIRY      0
#define UART_SIMPLE_OP_ENQUIRY_EXT  1
#define UART_SIMPLE_OP_RAM_READ     2
#define UART_SIMPLE_OP_EEPROM_READ  3
#define UART_SIMPLE_OP_RAM_WRITE    4
#define UART_SIMPLE_OP_EEPROM_WRITE 5

#define UART_SIMPLE_REQ_OK          0
#define UART_SIMPLE_REQ_REFUSED     1     /* no such parameter, or not writable */
#define UART_SIMPLE_REQ_UNSUPPORTED 2     /* unknown OP or bad ARGS */

#define UART_SIMPLE_MAX_READ_COUNT  ((UART_SIMPLE_MAX_BODY - 1) / 2)   /* 31 */

#define UART_SIMPLE_HDR_SIZE        3     /* SOF, ADDR, CTRL */

/* Commissioning (commissioning.md): TYPE 0 frames to this address, never a
 * slave's own; COMMIT_ACK/COMMIT_CONFIRM get their own nonce TYPEs. */
#define UART_SIMPLE_ADDR_BROADCAST       0xFF
#define UART_SIMPLE_COMM_MIN_BODY        3     /* MSG_TYPE, FRAG_IDX, FRAG_TOTAL */
#define UART_SIMPLE_NONCE_COMMIT_ACK     5
#define UART_SIMPLE_NONCE_COMMIT_CONFIRM 6
#define UART_SIMPLE_COMMIT_FRAME         (UART_SIMPLE_HDR_SIZE + UART_SIMPLE_TAG_SIZE)
#define UART_SIMPLE_MAX_FRAME       (UART_SIMPLE_HDR_SIZE + UART_SIMPLE_MAX_BODY + \
                                     UART_SIMPLE_TAG_SIZE + UART_SIMPLE_CRC_SIZE)

typedef enum {
    UART_SIMPLE_TYPE_READ   = 0,   /* body empty: READ; body 8: ANNOUNCE */
    UART_SIMPLE_TYPE_STATUS = 1,
    UART_SIMPLE_TYPE_CMD    = 2,
    UART_SIMPLE_TYPE_ACK    = 3
} uart_simple_type_t;

/* ACK result (encrypted inside the ACK) */
typedef enum {
    UART_SIMPLE_RES_EXECUTED = 0,
    UART_SIMPLE_RES_STALE    = 1,  /* status changed since READ: not executed */
    UART_SIMPLE_RES_REJECTED = 2   /* application refused the command */
} uart_simple_result_t;

typedef enum {
    UART_SIMPLE_OK = 0,
    UART_SIMPLE_ERR_ARGUMENT,
    UART_SIMPLE_ERR_LENGTH,
    UART_SIMPLE_ERR_BUFFER,
    UART_SIMPLE_ERR_FORMAT,
    UART_SIMPLE_ERR_ADDR,     /* not for us: ignore silently */
    UART_SIMPLE_ERR_CRC,
    UART_SIMPLE_ERR_AUTH,
    UART_SIMPLE_ERR_STATE,    /* step out of order (e.g. CMD without READ) */
    UART_SIMPLE_ERR_STALE,    /* CMD authentic but status changed: send ACK */
    UART_SIMPLE_ERR_SEQ,      /* SEQ exhausted: call uart_simple_epoch_bump() */
    UART_SIMPLE_ERR_EPOCH,    /* monotonic counter failure / exhausted */
    UART_SIMPLE_ERR_PERSIST,  /* slave could not store the new epoch */
    UART_SIMPLE_ERR_CRYPTO
} uart_simple_status_t;

/*
 * Crypto: PSA Crypto API (AES-128-CCM, 4-byte tag). The application must
 * have called psa_crypto_init() before any of these.
 */

/* Wipe secrets (not optimised away). */
void uart_simple_zeroize(void *p, size_t n);

/* Quick dispatch helpers (no checks beyond the header). */
int uart_simple_frame_type(const uint8_t *frame, size_t len);   /* -1 if bad */
int uart_simple_frame_addr(const uint8_t *frame, size_t len);   /* -1 if bad */

/*
 * Whole frame length from its first UART_SIMPLE_HDR_SIZE bytes (SOF, ADDR,
 * CTRL), for splitting a byte stream into frames; -1 if hdr[0] is not SOF.
 * Says nothing about whether the frame is valid.
 */
int uart_simple_frame_len(const uint8_t hdr[UART_SIMPLE_HDR_SIZE]);

/*
 * 1 if the frame is shaped like a REQUEST (a READ-type frame to a slave
 * with at least UART_SIMPLE_REQUEST_HDR body bytes), for a slave's dispatch
 * between uart_simple_slave_handle_read() and
 * uart_simple_slave_handle_request(). Says nothing about whether it is
 * genuine.
 */
int uart_simple_frame_is_request(const uint8_t *frame, size_t len);

/* ---- Master: epoch + persistent SEQ table ---------------------------- */

/* Hardware monotonic counter (e.g. ATECC608 Counter command). */
typedef struct {
    void *user;
    int (*read)(void *user, uint32_t *value);            /* 0 = ok */
    int (*increment)(void *user, uint32_t *new_value);   /* 0 = ok */
} uart_simple_counter_ops_t;

/* Layout of the battery-backed RAM area. */
typedef struct {
    uint32_t magic;
    uint32_t epoch;
    uint32_t n_slaves;
    uint32_t check;
    uint32_t seq[];          /* last used SEQ, one per slave slot */
} uart_simple_bbram_t;

#define UART_SIMPLE_BBRAM_SIZE(n) (sizeof(uart_simple_bbram_t) + (n) * sizeof(uint32_t))

typedef struct {
    const uart_simple_counter_ops_t *ops;
    uart_simple_bbram_t *bb;
    uint32_t epoch;
} uart_simple_epoch_t;

/*
 * Call once at master boot, before any frame is sent. Validates the BBRAM
 * against the monotonic counter; if anything is off, bumps the epoch and
 * clears all SEQs. *bumped (optional) reports whether that happened.
 */
uart_simple_status_t uart_simple_epoch_boot(
    uart_simple_epoch_t *e, const uart_simple_counter_ops_t *ops,
    uart_simple_bbram_t *bb, uint32_t n_slaves, int *bumped);

/*
 * Start a new epoch: all slaves restart at SEQ 1 and follow automatically.
 * Use when a slave has rebooted (it refuses the current epoch) or a SEQ is
 * exhausted. RATE-LIMIT THIS in the application: it consumes the hardware
 * counter, and an attacker who can suppress ACKs could otherwise burn it.
 */
uart_simple_status_t uart_simple_epoch_bump(uart_simple_epoch_t *e);

/* ---- Master: one context per slave ----------------------------------- */

typedef struct {
    const uint8_t *key;
    uint8_t  addr;
    uart_simple_epoch_t *ep;
    uint32_t slot;           /* index into ep->bb->seq[] */

    /* Provisional status from the last STATUS frame */
    uint8_t  status[UART_SIMPLE_MAX_BODY];
    uint8_t  status_len;
    uint8_t  status_valid;

    /* Outstanding command, needed to verify the ACK */
    uint8_t  cmd[UART_SIMPLE_MAX_BODY];
    uint8_t  cmd_len;
    uint32_t cmd_epoch;
    uint32_t cmd_seq;
    uint8_t  cmd_pending;

    /* Outstanding REQUEST, needed to verify its reply */
    uint32_t req_epoch;
    uint32_t req_seq;
    uint8_t  req_op;
    uint8_t  req_pending;
} uart_simple_master_t;

void uart_simple_master_init(uart_simple_master_t *m, const uint8_t *key,
                             uint8_t addr, uart_simple_epoch_t *ep,
                             uint32_t slot);

/* Build a READ frame. Clears any previous provisional status. */
uart_simple_status_t uart_simple_master_build_read(
    uart_simple_master_t *m, uint8_t *dst, size_t *dst_len);

/*
 * Build an ANNOUNCE (READ carrying the current EPOCH and a fresh SEQ) for a
 * slave that is more than UART_SIMPLE_EPOCH_LOOKAHEAD epochs behind. The
 * slave answers with STATUS, so it replaces the READ of that cycle.
 * It does not help a slave that rebooted in the current epoch: bump instead.
 */
uart_simple_status_t uart_simple_master_build_announce(
    uart_simple_master_t *m, uint8_t *dst, size_t *dst_len);

/*
 * Accept a STATUS frame. On success the status is available in m->status
 * as PROVISIONAL: use it to compute this slave's command, but do not fold it
 * into shared master state before uart_simple_master_handle_ack() succeeds.
 */
uart_simple_status_t uart_simple_master_handle_status(
    uart_simple_master_t *m, const uint8_t *frame, size_t len);

/* Build a CMD bound to the provisional status. Consumes one SEQ. */
uart_simple_status_t uart_simple_master_build_cmd(
    uart_simple_master_t *m, const uint8_t *cmd, size_t cmd_len,
    uint8_t *dst, size_t *dst_len);

/*
 * Verify the ACK. On UART_SIMPLE_OK, *result says what the slave did, and
 * m->status is CONFIRMED as the status the slave reported.
 */
uart_simple_status_t uart_simple_master_handle_ack(
    uart_simple_master_t *m, const uint8_t *frame, size_t len,
    uart_simple_result_t *result);

/*
 * Build a REQUEST: op (UART_SIMPLE_OP_*) with up to
 * UART_SIMPLE_MAX_REQ_ARGS bytes of args, sent encrypted. Consumes one
 * SEQ. Needs no READ before it and leaves a READ/CMD cycle's state alone.
 */
uart_simple_status_t uart_simple_master_build_request(
    uart_simple_master_t *m, uint8_t op, const uint8_t *args, size_t args_len,
    uint8_t *dst, size_t *dst_len);

/*
 * Verify the REPLY to the last REQUEST. On UART_SIMPLE_OK, data holds
 * *data_len bytes (at most UART_SIMPLE_MAX_BODY; *data_len is the buffer's
 * size on input) from the slave, authenticated. A reply that fails
 * (UART_SIMPLE_ERR_AUTH, e.g. forged) leaves the REQUEST outstanding, so
 * the genuine one can still come.
 */
uart_simple_status_t uart_simple_master_handle_reply(
    uart_simple_master_t *m, const uint8_t *frame, size_t len,
    uint8_t *data, size_t *data_len);

/* ---- Slave ----------------------------------------------------------- */

/* Store the epoch in non-volatile memory. Must be durable on return. */
typedef int (*uart_simple_persist_fn)(void *user, uint32_t epoch);

typedef struct {
    const uint8_t *key;
    uint8_t  addr;

    uint32_t epoch;          /* mirrors the value in flash */
    uint32_t last_seq;
    uint8_t  seq_valid;      /* 0 after reboot: stored epoch is refused */

    uart_simple_persist_fn persist;
    void *persist_user;

    /* Status snapshot sent in the last STATUS frame */
    uint8_t  snap[UART_SIMPLE_MAX_BODY];
    uint8_t  snap_len;
    uint8_t  snap_valid;

    /* Accepted command awaiting its ACK (with the snapshot it was bound to,
     * so a READ arriving in between cannot change the ACK's AAD) */
    uint8_t  cmd[UART_SIMPLE_MAX_BODY];
    uint8_t  cmd_len;
    uint8_t  ack_snap[UART_SIMPLE_MAX_BODY];
    uint8_t  ack_snap_len;
    uint32_t cmd_epoch;
    uint32_t cmd_seq;
    uint8_t  ack_pending;

    /* Accepted REQUEST awaiting its reply */
    uint32_t req_epoch;
    uint32_t req_seq;
    uint8_t  req_op;
    uint8_t  req_pending;
} uart_simple_slave_t;

/*
 * stored_epoch: the epoch read from flash.
 * fresh_key:    1 right after commissioning with a new key (the master
 *               starts this slave at SEQ 1 in stored_epoch); 0 after any
 *               reboot (stored_epoch is refused until the master bumps).
 */
void uart_simple_slave_init(uart_simple_slave_t *s, const uint8_t *key,
                            uint8_t addr, uint32_t stored_epoch,
                            int fresh_key,
                            uart_simple_persist_fn persist, void *persist_user);

/*
 * Handle a READ (or ANNOUNCE) addressed to us: build STATUS and remember
 * the snapshot.
 */
uart_simple_status_t uart_simple_slave_handle_read(
    uart_simple_slave_t *s, const uint8_t *frame, size_t len,
    const uint8_t *status, size_t status_len,
    uint8_t *dst, size_t *dst_len);

/*
 * Handle a CMD addressed to us.
 *   UART_SIMPLE_OK     authentic and status unchanged: execute cmd_out,
 *                      then call uart_simple_slave_build_ack().
 *   UART_SIMPLE_ERR_STALE  authentic but status changed: do NOT execute,
 *                      call uart_simple_slave_build_ack(.., RES_STALE ..).
 *   anything else      drop silently, send nothing.
 * current_status is the slave's status right now (for the atomic check).
 */
uart_simple_status_t uart_simple_slave_handle_cmd(
    uart_simple_slave_t *s, const uint8_t *frame, size_t len,
    const uint8_t *current_status, size_t current_status_len,
    uint8_t *cmd_out, size_t *cmd_out_len);

/* Build the ACK for the command just handled (exactly once per command). */
uart_simple_status_t uart_simple_slave_build_ack(
    uart_simple_slave_t *s, uart_simple_result_t result,
    uint8_t *dst, size_t *dst_len);

/*
 * Handle a REQUEST addressed to us (uart_simple_frame_is_request()).
 * Accepted under the CMD rules: (E, last_seq+1 .. +W) if the SEQ state is
 * valid, or (E+k, 1 .. W) for k = 1..LOOKAHEAD, entering (and persisting) a
 * new epoch. It consumes its SEQ like a CMD, so it can't be replayed.
 *   UART_SIMPLE_OK  *op and args (*args_len bytes; at least
 *                   UART_SIMPLE_MAX_REQ_ARGS room) say what is asked: do it,
 *                   then call uart_simple_slave_build_reply().
 *   anything else   drop silently, send nothing.
 */
uart_simple_status_t uart_simple_slave_handle_request(
    uart_simple_slave_t *s, const uint8_t *frame, size_t len,
    uint8_t *op, uint8_t *args, size_t *args_len);

/*
 * Build the REPLY to the REQUEST just handled (exactly once per REQUEST):
 * data is cut to UART_SIMPLE_MAX_BODY bytes.
 */
uart_simple_status_t uart_simple_slave_build_reply(
    uart_simple_slave_t *s, const uint8_t *data, size_t data_len,
    uint8_t *dst, size_t *dst_len);

/* ---- Commissioning support (commissioning.md) -------------------------- */

/*
 * Commissioning frame: SOF | 0xFF | CTRL(TYPE 0, LEN) | body | CRC-16, body
 * of UART_SIMPLE_COMM_MIN_BODY..UART_SIMPLE_MAX_BODY bytes. No unicast READ
 * or ANNOUNCE ever goes to 0xFF, so these never reach the normal handlers.
 */
uart_simple_status_t uart_simple_comm_frame_build(
    const uint8_t *body, size_t body_len, uint8_t *dst, size_t *dst_len);

/* Check a commissioning frame; *body points into frame. */
uart_simple_status_t uart_simple_comm_frame_parse(
    const uint8_t *frame, size_t len, const uint8_t **body, size_t *body_len);

/*
 * COMMIT_ACK (confirm = 0, slave -> master, SEQ 0) and COMMIT_CONFIRM
 * (confirm = 1, master -> slave, SEQ 1): SOF | addr | CTRL(ACK, 0) | TAG
 * under the new key, nonce TYPE 5 / 6, AAD = ADDR | CTRL.
 */
uart_simple_status_t uart_simple_commit_build(
    const uint8_t key[UART_SIMPLE_KEY_SIZE], uint8_t addr, uint32_t epoch,
    int confirm, uint8_t *dst, size_t *dst_len);

uart_simple_status_t uart_simple_commit_check(
    const uint8_t key[UART_SIMPLE_KEY_SIZE], uint8_t addr, uint32_t epoch,
    int confirm, const uint8_t *frame, size_t len);

/* A slave got a new key (§4.7): restart its SEQ slot at 0. */
void uart_simple_master_reset_seq(uart_simple_epoch_t *e, uint32_t slot);

#endif
