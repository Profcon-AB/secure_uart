#include "suart_commission.h"

#include <string.h>
#include <psa/crypto.h>

#define HKDF_INFO       "uart_simple"
#define HKDF_INFO_LEN   (sizeof(HKDF_INFO) - 1)
#define TRANSCRIPT_SIZE (1 + 2 * SUART_PUB_SIZE + 2 * SUART_COMM_NONCE_SIZE + 1 + 4)

const char *suart_comm_strerror(int err)
{
    switch (err) {
    case SUART_COMM_PENDING:     return "pending";
    case SUART_COMM_DONE:        return "done";
    case SUART_COMM_ERR_ARG:     return "bad argument";
    case SUART_COMM_ERR_STATE:   return "unexpected message";
    case SUART_COMM_ERR_CHAIN:   return "certificate chain rejected";
    case SUART_COMM_ERR_BLOCKED: return "serial blocked";
    case SUART_COMM_ERR_SIG:     return "transcript signature rejected";
    case SUART_COMM_ERR_CRYPTO:  return "crypto failure";
    case SUART_COMM_ERR_AUTH:    return "commit tag rejected";
    case SUART_COMM_ERR_SEND:    return "send failed";
    case SUART_COMM_ERR_FORMAT:  return "malformed message";
    case SUART_COMM_ERR_PERSIST: return "key not stored";
    case SUART_COMM_ERR_ABORTED: return "aborted";
    default:                     return "?";
    }
}

/* ---- Helpers ------------------------------------------------------------ */

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int send_msg(suart_send_fn send, void *user, uint8_t msg,
                    const uint8_t *data, size_t len)
{
    uint8_t body[UART_SIMPLE_MAX_BODY];
    uint8_t frame[UART_SIMPLE_MAX_FRAME];
    size_t total = (len + SUART_COMM_CHUNK - 1) / SUART_COMM_CHUNK;

    for (size_t i = 0; i < total; i++) {
        size_t off = i * SUART_COMM_CHUNK;
        size_t n = len - off < SUART_COMM_CHUNK ? len - off : SUART_COMM_CHUNK;
        size_t flen = sizeof(frame);

        body[0] = msg;
        body[1] = (uint8_t)i;
        body[2] = (uint8_t)total;
        memcpy(&body[3], &data[off], n);
        if (uart_simple_comm_frame_build(body, 3 + n, frame, &flen) != UART_SIMPLE_OK)
            return SUART_COMM_ERR_FORMAT;
        if (send(user, frame, flen) != 0)
            return SUART_COMM_ERR_SEND;
    }
    return SUART_COMM_PENDING;
}

/*
 * Feed a commissioning frame body. Fragments must come in order; index 0
 * restarts, anything out of sequence drops what was gathered. Returns 1
 * with a complete message of exactly want_len bytes, else 0.
 */
static int reasm_feed(suart_reasm_t *r, const uint8_t *body, size_t bl,
                      uint8_t want_msg, size_t want_len)
{
    uint8_t msg = body[0], idx = body[1], total = body[2];
    size_t n = bl - 3;
    size_t want_total = (want_len + SUART_COMM_CHUNK - 1) / SUART_COMM_CHUNK;

    if (msg != want_msg)
        return 0;
    if (total != want_total || idx >= total) {
        r->total = 0;
        return 0;
    }
    if (idx == 0) {
        r->msg = msg;
        r->total = total;
        r->next = 0;
        r->len = 0;
    } else if (r->total != total || r->msg != msg || r->next != idx) {
        r->total = 0;
        return 0;
    }
    if (r->len + n > want_len || n == 0) {
        r->total = 0;
        return 0;
    }
    memcpy(&r->buf[r->len], &body[3], n);
    r->len = (uint16_t)(r->len + n);
    r->next = (uint8_t)(idx + 1);

    if (r->next < total)
        return 0;
    r->total = 0;
    return r->len == want_len;
}

static int transcript_hash(uint8_t role, const uint8_t em_pub[SUART_PUB_SIZE],
                           const uint8_t es_pub[SUART_PUB_SIZE],
                           const uint8_t nonce_m[SUART_COMM_NONCE_SIZE],
                           const uint8_t nonce_s[SUART_COMM_NONCE_SIZE],
                           uint8_t addr, uint32_t epoch,
                           uint8_t hash[SUART_HASH_SIZE])
{
    uint8_t t[TRANSCRIPT_SIZE];
    size_t o = 0;

    t[o++] = role;
    memcpy(&t[o], em_pub, SUART_PUB_SIZE);
    o += SUART_PUB_SIZE;
    memcpy(&t[o], es_pub, SUART_PUB_SIZE);
    o += SUART_PUB_SIZE;
    memcpy(&t[o], nonce_m, SUART_COMM_NONCE_SIZE);
    o += SUART_COMM_NONCE_SIZE;
    memcpy(&t[o], nonce_s, SUART_COMM_NONCE_SIZE);
    o += SUART_COMM_NONCE_SIZE;
    t[o++] = addr;
    put_le32(&t[o], epoch);
    return suart_sha256(t, sizeof(t), hash) == SUART_OK ? 0 : SUART_COMM_ERR_CRYPTO;
}

static int derive_key(const uint8_t z[32],
                      const uint8_t nonce_m[SUART_COMM_NONCE_SIZE],
                      const uint8_t nonce_s[SUART_COMM_NONCE_SIZE],
                      uint8_t addr, uint8_t key[UART_SIMPLE_KEY_SIZE])
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    uint8_t salt[2 * SUART_COMM_NONCE_SIZE];
    uint8_t info[HKDF_INFO_LEN + 1];
    psa_status_t st;

    memcpy(salt, nonce_m, SUART_COMM_NONCE_SIZE);
    memcpy(&salt[SUART_COMM_NONCE_SIZE], nonce_s, SUART_COMM_NONCE_SIZE);
    memcpy(info, HKDF_INFO, HKDF_INFO_LEN);
    info[HKDF_INFO_LEN] = addr;

    st = psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    if (st == PSA_SUCCESS)
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT,
                                            salt, sizeof(salt));
    if (st == PSA_SUCCESS)
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                            z, 32);
    if (st == PSA_SUCCESS)
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO,
                                            info, sizeof(info));
    if (st == PSA_SUCCESS)
        st = psa_key_derivation_output_bytes(&op, key, UART_SIMPLE_KEY_SIZE);
    psa_key_derivation_abort(&op);
    if (st != PSA_SUCCESS) {
        uart_simple_zeroize(key, UART_SIMPLE_KEY_SIZE);
        return SUART_COMM_ERR_CRYPTO;
    }
    return 0;
}

/* ECDH with the backend's ephemeral key, then K_slave; Z and the
 * ephemeral private key are gone on return either way. */
static int agree(const suart_comm_ops_t *ops,
                 const uint8_t peer_pub[SUART_PUB_SIZE],
                 const uint8_t nonce_m[SUART_COMM_NONCE_SIZE],
                 const uint8_t nonce_s[SUART_COMM_NONCE_SIZE],
                 uint8_t addr, uint8_t key[UART_SIMPLE_KEY_SIZE])
{
    uint8_t peer[SUART_PUB_RAW_SIZE];
    uint8_t z[32];
    int ret;

    if (suart_point_decompress(peer_pub, peer) != SUART_OK) {
        ops->eph_clear(ops->user);
        return SUART_COMM_ERR_FORMAT;
    }
    ret = ops->eph_ecdh(ops->user, peer, z) == 0 ? 0 : SUART_COMM_ERR_CRYPTO;
    ops->eph_clear(ops->user);
    if (ret == 0)
        ret = derive_key(z, nonce_m, nonce_s, addr, key);
    uart_simple_zeroize(z, sizeof(z));
    return ret;
}

static int random_bytes(uint8_t *buf, size_t len)
{
    return psa_generate_random(buf, len) == PSA_SUCCESS ? 0 : SUART_COMM_ERR_CRYPTO;
}

static int eph_new(const suart_comm_ops_t *ops, uint8_t pub[SUART_PUB_SIZE])
{
    uint8_t raw[SUART_PUB_RAW_SIZE];

    if (ops->eph_gen(ops->user, raw) != 0 ||
        suart_point_compress(raw, pub) != SUART_OK) {
        ops->eph_clear(ops->user);
        return SUART_COMM_ERR_CRYPTO;
    }
    return 0;
}

/* Is this a COMMIT frame (ACK type, empty body) for addr? */
static int is_commit_frame(const uint8_t *f, size_t len, uint8_t addr)
{
    return len == UART_SIMPLE_COMMIT_FRAME && f[0] == UART_SIMPLE_SOF &&
           f[1] == addr && f[2] == (UART_SIMPLE_TYPE_ACK << 6);
}

/* ---- Master ------------------------------------------------------------- */

void suart_comm_master_abort(suart_comm_master_t *m)
{
    if (!m)
        return;
    if (m->cfg && m->cfg->ops && m->state != SUART_M_IDLE)
        m->cfg->ops->eph_clear(m->cfg->ops->user);
    const suart_comm_master_cfg_t *cfg = m->cfg;
    uart_simple_zeroize(m, sizeof(*m));
    m->cfg = cfg;
    m->state = SUART_M_IDLE;
}

static int master_send_hello(suart_comm_master_t *m)
{
    uint8_t msg[SUART_COMM_HELLO_SIZE];
    size_t o = 0;

    memcpy(&msg[o], m->nonce_m, SUART_COMM_NONCE_SIZE);
    o += SUART_COMM_NONCE_SIZE;
    memcpy(&msg[o], m->em_pub, SUART_PUB_SIZE);
    o += SUART_PUB_SIZE;
    msg[o++] = m->addr;
    put_le32(&msg[o], m->epoch);
    o += 4;
    memcpy(&msg[o], m->cfg->chain, SUART_CHAIN_SIZE);
    return send_msg(m->cfg->send, m->cfg->user, SUART_MSG_HELLO, msg, sizeof(msg));
}

static int master_send_commit_confirm(suart_comm_master_t *m)
{
    uint8_t f[UART_SIMPLE_COMMIT_FRAME];
    size_t flen = sizeof(f);

    if (uart_simple_commit_build(m->key, m->addr, m->epoch, 1, f, &flen) != UART_SIMPLE_OK)
        return SUART_COMM_ERR_CRYPTO;
    return m->cfg->send(m->cfg->user, f, flen) == 0 ? SUART_COMM_PENDING
                                                    : SUART_COMM_ERR_SEND;
}

int suart_comm_master_begin(suart_comm_master_t *m,
                            const suart_comm_master_cfg_t *cfg,
                            uint8_t addr, uint32_t epoch)
{
    int ret;

    if (!m || !cfg || !cfg->ops || !cfg->root_pub || !cfg->chain ||
        !cfg->send || !cfg->commit || addr == UART_SIMPLE_ADDR_BROADCAST)
        return SUART_COMM_ERR_ARG;

    m->cfg = cfg;
    suart_comm_master_abort(m);
    m->addr = addr;
    m->epoch = epoch;

    ret = random_bytes(m->nonce_m, sizeof(m->nonce_m));
    if (ret == 0)
        ret = eph_new(cfg->ops, m->em_pub);
    if (ret != 0) {
        suart_comm_master_abort(m);
        return ret;
    }
    m->state = SUART_M_WAIT_RESPONSE;

    ret = master_send_hello(m);
    if (ret < 0)
        suart_comm_master_abort(m);
    return ret;
}

int suart_comm_master_resend(suart_comm_master_t *m)
{
    if (!m || !m->cfg)
        return SUART_COMM_ERR_ARG;
    switch (m->state) {
    case SUART_M_WAIT_RESPONSE:
        return master_send_hello(m);
    case SUART_M_WAIT_COMMIT_ACK:
        return send_msg(m->cfg->send, m->cfg->user, SUART_MSG_CONFIRM,
                        m->sig_m, sizeof(m->sig_m));
    case SUART_M_DONE:
        return master_send_commit_confirm(m);
    default:
        return SUART_COMM_ERR_STATE;
    }
}

static int master_on_response(suart_comm_master_t *m, const uint8_t *msg)
{
    const suart_comm_master_cfg_t *cfg = m->cfg;
    const uint8_t *nonce_s = msg;
    const uint8_t *es_pub = &msg[SUART_COMM_NONCE_SIZE];
    const uint8_t *chain = &es_pub[SUART_PUB_SIZE];
    const uint8_t *sig_s = &chain[SUART_CHAIN_SIZE];
    suart_chain_info_t info;
    uint8_t hash[SUART_HASH_SIZE];
    int ret;

    /* 1. chain, 2. allow-list, 3. Sig_S, 4. ECDH */
    if (suart_chain_verify(cfg->root_pub, chain, SUART_ROLE_SLAVE,
                           cfg->ops->verify, cfg->ops->user, &info) != SUART_OK)
        return SUART_COMM_ERR_CHAIN;
    if (cfg->serial_ok && cfg->serial_ok(cfg->user, info.dev_serial, info.ca_serial) != 0)
        return SUART_COMM_ERR_BLOCKED;

    ret = transcript_hash(SUART_ROLE_SLAVE, m->em_pub, es_pub, m->nonce_m,
                          nonce_s, m->addr, m->epoch, hash);
    if (ret != 0)
        return ret;
    if (cfg->ops->verify(cfg->ops->user, info.dev_pub, hash, sig_s) != 0)
        return SUART_COMM_ERR_SIG;

    memcpy(m->nonce_s, nonce_s, SUART_COMM_NONCE_SIZE);
    memcpy(m->es_pub, es_pub, SUART_PUB_SIZE);
    memcpy(m->slave_serial, info.dev_serial, SUART_SERIAL_SIZE);
    memcpy(m->slave_ca_serial, info.ca_serial, SUART_SERIAL_SIZE);

    /* From here on the ephemeral key is spent: any failure ends the run. */
    ret = agree(cfg->ops, es_pub, m->nonce_m, m->nonce_s, m->addr, m->key);
    if (ret == 0) {
        ret = transcript_hash(SUART_ROLE_MASTER, m->em_pub, m->es_pub,
                              m->nonce_m, m->nonce_s, m->addr, m->epoch, hash);
    }
    if (ret == 0 && cfg->ops->sign(cfg->ops->user, hash, m->sig_m) != 0)
        ret = SUART_COMM_ERR_CRYPTO;
    if (ret != 0) {
        suart_comm_master_abort(m);
        return ret;
    }
    m->state = SUART_M_WAIT_COMMIT_ACK;
    return send_msg(cfg->send, cfg->user, SUART_MSG_CONFIRM, m->sig_m, sizeof(m->sig_m));
}

int suart_comm_master_handle(suart_comm_master_t *m,
                             const uint8_t *frame, size_t len)
{
    const uint8_t *body;
    size_t bl;

    if (!m || !m->cfg || !frame)
        return SUART_COMM_ERR_ARG;

    if (m->state == SUART_M_WAIT_COMMIT_ACK || m->state == SUART_M_DONE) {
        if (!is_commit_frame(frame, len, m->addr))
            return SUART_COMM_PENDING;
        if (uart_simple_commit_check(m->key, m->addr, m->epoch, 0, frame, len) != UART_SIMPLE_OK)
            return SUART_COMM_ERR_AUTH;
        if (m->state == SUART_M_WAIT_COMMIT_ACK) {
            /* Durable on our side before the slave is told to commit */
            if (m->cfg->commit(m->cfg->user, m->addr, m->epoch, m->key,
                               m->slave_serial) != 0)
                return SUART_COMM_ERR_PERSIST;
            m->state = SUART_M_DONE;
            int ret = master_send_commit_confirm(m);
            return ret < 0 ? ret : SUART_COMM_DONE;
        }
        /* DONE: the slave missed COMMIT_CONFIRM and acked again */
        return master_send_commit_confirm(m);
    }

    if (m->state != SUART_M_WAIT_RESPONSE)
        return SUART_COMM_PENDING;
    if (uart_simple_comm_frame_parse(frame, len, &body, &bl) != UART_SIMPLE_OK)
        return SUART_COMM_PENDING;
    if (!reasm_feed(&m->rx, body, bl, SUART_MSG_RESPONSE, SUART_COMM_RESPONSE_SIZE))
        return SUART_COMM_PENDING;
    return master_on_response(m, m->rx.buf);
}

/* ---- Slave -------------------------------------------------------------- */

static void slave_wipe(suart_comm_slave_t *s, suart_comm_slave_state_t next)
{
    if (s->state == SUART_S_WAIT_CONFIRM || s->state == SUART_S_WAIT_COMMIT_CONFIRM ||
        s->state == SUART_S_ARMED)
        s->cfg->ops->eph_clear(s->cfg->ops->user);
    uart_simple_zeroize(s->nonce_m, sizeof(s->nonce_m));
    uart_simple_zeroize(s->nonce_s, sizeof(s->nonce_s));
    uart_simple_zeroize(s->em_pub, sizeof(s->em_pub));
    uart_simple_zeroize(s->es_pub, sizeof(s->es_pub));
    uart_simple_zeroize(s->master_pub, sizeof(s->master_pub));
    uart_simple_zeroize(s->pending, sizeof(s->pending));
    uart_simple_zeroize(&s->rx, sizeof(s->rx));
    s->state = next;
}

void suart_comm_slave_init(suart_comm_slave_t *s, const suart_comm_slave_cfg_t *cfg)
{
    memset(s, 0, sizeof(*s));
    s->cfg = cfg;
    s->state = SUART_S_IDLE;
}

suart_comm_led_t suart_comm_slave_poll(suart_comm_slave_t *s)
{
    const suart_comm_slave_cfg_t *cfg = s->cfg;
    int held = cfg->button_held(cfg->user);
    uint32_t now = cfg->now_ms(cfg->user);

    if (!held) {
        /* Releasing is a cancel, not a pause; after success it just ends */
        if (s->state != SUART_S_IDLE)
            slave_wipe(s, SUART_S_IDLE);
        return SUART_LED_OFF;
    }

    switch (s->state) {
    case SUART_S_IDLE:
        s->state = SUART_S_ARMED;
        s->t_armed = now;
        return SUART_LED_BLINK;
    case SUART_S_ARMED:
    case SUART_S_WAIT_CONFIRM:
    case SUART_S_WAIT_COMMIT_CONFIRM:
        if ((uint32_t)(now - s->t_armed) >= cfg->t_max_ms) {
            slave_wipe(s, SUART_S_LOCKED);
            return SUART_LED_OFF;
        }
        return SUART_LED_BLINK;
    case SUART_S_SUCCESS:
        return SUART_LED_SOLID;
    default:
        return SUART_LED_OFF;
    }
}

static int slave_send_commit_ack(suart_comm_slave_t *s)
{
    uint8_t f[UART_SIMPLE_COMMIT_FRAME];
    size_t flen = sizeof(f);

    if (uart_simple_commit_build(s->pending, s->addr, s->epoch, 0, f, &flen) != UART_SIMPLE_OK)
        return SUART_COMM_ERR_CRYPTO;
    return s->cfg->send(s->cfg->user, f, flen) == 0 ? SUART_COMM_PENDING
                                                    : SUART_COMM_ERR_SEND;
}

static int slave_on_hello(suart_comm_slave_t *s, const uint8_t *rx)
{
    const suart_comm_slave_cfg_t *cfg = s->cfg;
    uint8_t msg[SUART_COMM_HELLO_SIZE];   /* rx is s->rx.buf, wiped below */
    memcpy(msg, rx, sizeof(msg));
    const uint8_t *nonce_m = msg;
    const uint8_t *em_pub = &msg[SUART_COMM_NONCE_SIZE];
    uint8_t addr = em_pub[SUART_PUB_SIZE];
    uint32_t epoch = get_le32(&em_pub[SUART_PUB_SIZE + 1]);
    const uint8_t *chain = &em_pub[SUART_PUB_SIZE + 5];
    suart_chain_info_t info;
    uint8_t hash[SUART_HASH_SIZE];
    uint8_t out[SUART_COMM_RESPONSE_SIZE];
    int ret;

    /* A new HELLO restarts whatever was going on */
    slave_wipe(s, SUART_S_ARMED);

    /* Master chain first: nothing is spent or revealed for a bad one */
    if (suart_chain_verify(cfg->root_pub, chain, SUART_ROLE_MASTER,
                           cfg->ops->verify, cfg->ops->user, &info) != SUART_OK)
        return SUART_COMM_ERR_CHAIN;
    if (addr == UART_SIMPLE_ADDR_BROADCAST)
        return SUART_COMM_ERR_FORMAT;

    memcpy(s->nonce_m, nonce_m, SUART_COMM_NONCE_SIZE);
    memcpy(s->em_pub, em_pub, SUART_PUB_SIZE);
    memcpy(s->master_pub, info.dev_pub, SUART_PUB_RAW_SIZE);
    s->addr = addr;
    s->epoch = epoch;

    ret = random_bytes(s->nonce_s, sizeof(s->nonce_s));
    if (ret == 0)
        ret = eph_new(cfg->ops, s->es_pub);
    if (ret == 0)
        ret = agree(cfg->ops, s->em_pub, s->nonce_m, s->nonce_s, s->addr, s->pending);
    if (ret == 0)
        ret = transcript_hash(SUART_ROLE_SLAVE, s->em_pub, s->es_pub, s->nonce_m,
                              s->nonce_s, s->addr, s->epoch, hash);
    size_t o = 0;
    memcpy(&out[o], s->nonce_s, SUART_COMM_NONCE_SIZE);
    o += SUART_COMM_NONCE_SIZE;
    memcpy(&out[o], s->es_pub, SUART_PUB_SIZE);
    o += SUART_PUB_SIZE;
    memcpy(&out[o], cfg->chain, SUART_CHAIN_SIZE);
    o += SUART_CHAIN_SIZE;
    if (ret == 0 && cfg->ops->sign(cfg->ops->user, hash, &out[o]) != 0)
        ret = SUART_COMM_ERR_CRYPTO;
    if (ret != 0) {
        slave_wipe(s, SUART_S_ARMED);
        return ret;
    }

    s->state = SUART_S_WAIT_CONFIRM;
    ret = send_msg(cfg->send, cfg->user, SUART_MSG_RESPONSE, out, sizeof(out));
    if (ret < 0)
        slave_wipe(s, SUART_S_ARMED);
    return ret;
}

static int slave_on_confirm(suart_comm_slave_t *s, const uint8_t *sig_m)
{
    uint8_t hash[SUART_HASH_SIZE];
    int ret = transcript_hash(SUART_ROLE_MASTER, s->em_pub, s->es_pub, s->nonce_m,
                              s->nonce_s, s->addr, s->epoch, hash);

    if (ret == 0 && s->cfg->ops->verify(s->cfg->ops->user, s->master_pub, hash, sig_m) != 0)
        ret = SUART_COMM_ERR_SIG;
    if (ret != 0) {
        slave_wipe(s, SUART_S_ARMED);
        return ret;
    }
    /* Proof we derived the key; nothing persisted yet */
    s->state = SUART_S_WAIT_COMMIT_CONFIRM;
    return slave_send_commit_ack(s);
}

static int slave_on_commit_confirm(suart_comm_slave_t *s, const uint8_t *frame, size_t len)
{
    const suart_comm_slave_cfg_t *cfg = s->cfg;

    if (uart_simple_commit_check(s->pending, s->addr, s->epoch, 1, frame, len) != UART_SIMPLE_OK)
        return SUART_COMM_ERR_AUTH;
    if (cfg->persist(cfg->user, s->addr, s->epoch, s->pending) != 0) {
        slave_wipe(s, SUART_S_ARMED);
        return SUART_COMM_ERR_PERSIST;
    }
    memcpy(s->key, s->pending, UART_SIMPLE_KEY_SIZE);
    if (cfg->us)
        uart_simple_slave_init(cfg->us, s->key, s->addr, s->epoch, 1,
                               cfg->us_persist, cfg->us_persist_user);
    uint8_t addr = s->addr;
    uint32_t epoch = s->epoch;
    slave_wipe(s, SUART_S_SUCCESS);
    s->addr = addr;
    s->epoch = epoch;
    return SUART_COMM_DONE;
}

int suart_comm_slave_handle(suart_comm_slave_t *s, const uint8_t *frame, size_t len)
{
    const uint8_t *body;
    size_t bl;

    if (!s || !s->cfg || !frame)
        return SUART_COMM_ERR_ARG;

    suart_comm_slave_poll(s);
    if (s->state != SUART_S_ARMED && s->state != SUART_S_WAIT_CONFIRM &&
        s->state != SUART_S_WAIT_COMMIT_CONFIRM)
        return SUART_COMM_PENDING;   /* outside an armed window: never parsed */

    if (s->state == SUART_S_WAIT_COMMIT_CONFIRM && is_commit_frame(frame, len, s->addr))
        return slave_on_commit_confirm(s, frame, len);

    if (uart_simple_comm_frame_parse(frame, len, &body, &bl) != UART_SIMPLE_OK)
        return SUART_COMM_PENDING;

    switch (body[0]) {
    case SUART_MSG_HELLO:
        if (!reasm_feed(&s->rx, body, bl, SUART_MSG_HELLO, SUART_COMM_HELLO_SIZE))
            return SUART_COMM_PENDING;
        return slave_on_hello(s, s->rx.buf);
    case SUART_MSG_CONFIRM:
        if (s->state != SUART_S_WAIT_CONFIRM && s->state != SUART_S_WAIT_COMMIT_CONFIRM)
            return SUART_COMM_PENDING;
        if (!reasm_feed(&s->rx, body, bl, SUART_MSG_CONFIRM, SUART_COMM_CONFIRM_SIZE))
            return SUART_COMM_PENDING;
        return slave_on_confirm(s, s->rx.buf);
    default:
        return SUART_COMM_PENDING;
    }
}
