/*
 * Commissioning scenarios (commissioning.md): a master and a slave, both on
 * the software PSA backend, over an in-memory bus that can drop or tamper
 * with frames. Generates its own test PKI (root, two site sub CAs, master,
 * slaves).
 */

#include "suart_commission.h"
#include "suart_crypto_psa.h"
#include "uart_simple.h"

#include <stdio.h>
#include <string.h>
#include <psa/crypto.h>

static int failures;

#define CHECK(name, cond, got)                                                 \
    do {                                                                       \
        int ok_ = (cond);                                                      \
        printf("  [%s] %-52s got=%d\n", ok_ ? "PASS" : "FAIL", name, (int)(got)); \
        if (!ok_)                                                              \
            failures++;                                                        \
    } while (0)

/* ---- Test PKI ---------------------------------------------------------- */

typedef struct {
    psa_key_id_t key;
    uint8_t pub[SUART_PUB_RAW_SIZE];
} ident_t;

static void make_ident(ident_t *id)
{
    if (suart_psa_generate_identity(&id->key, id->pub) != 0) {
        printf("key generation failed\n");
        failures++;
    }
}

static void issue(const ident_t *issuer, const ident_t *subject, uint8_t role,
                  uint8_t serial_tag, uint8_t out[SUART_CERT_SIZE])
{
    suart_cert_t c;
    uint8_t hash[SUART_HASH_SIZE];
    size_t len;

    memset(c.serial, serial_tag, sizeof(c.serial));
    c.role = role;
    suart_point_compress(subject->pub, c.pubkey);
    suart_cert_tbs_hash(&c, hash);
    psa_sign_hash(issuer->key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, sizeof(hash),
                  c.sig, sizeof(c.sig), &len);
    suart_cert_encode(&c, out);
}

static void make_chain(const ident_t *subca, const ident_t *root, uint8_t ca_tag,
                       const ident_t *dev, uint8_t role, uint8_t dev_tag,
                       uint8_t chain[SUART_CHAIN_SIZE])
{
    issue(subca, dev, role, dev_tag, chain);
    issue(root, subca, SUART_ROLE_SUB_CA, ca_tag, &chain[SUART_CERT_SIZE]);
}

static ident_t root, other_root, site_a, site_b, master_id, slave_id;
static uint8_t master_chain[SUART_CHAIN_SIZE], slave_chain[SUART_CHAIN_SIZE];

/* ---- Bus --------------------------------------------------------------- */

#define QMAX 32

typedef struct {
    uint8_t f[QMAX][UART_SIMPLE_MAX_FRAME];
    size_t  len[QMAX];
    int n;
    int sent;               /* frames ever sent this direction */
} queue_t;

static queue_t to_slave, to_master;
static int drop_to_slave = -1, drop_to_master = -1;    /* index in .sent */
static void (*tamper_to_slave)(uint8_t *f, size_t len, int idx);
static void (*tamper_to_master)(uint8_t *f, size_t len, int idx);

static void q_reset(void)
{
    memset(&to_slave, 0, sizeof(to_slave));
    memset(&to_master, 0, sizeof(to_master));
    drop_to_slave = drop_to_master = -1;
    tamper_to_slave = tamper_to_master = NULL;
}

static int q_push(queue_t *q, int drop, void (*tamper)(uint8_t *, size_t, int),
                  const uint8_t *f, size_t len)
{
    int idx = q->sent++;
    if (idx == drop || q->n == QMAX)
        return 0;
    memcpy(q->f[q->n], f, len);
    q->len[q->n] = len;
    if (tamper)
        tamper(q->f[q->n], len, idx);
    q->n++;
    return 0;
}

static int send_to_slave(void *u, const uint8_t *f, size_t len)
{
    (void)u;
    return q_push(&to_slave, drop_to_slave, tamper_to_slave, f, len);
}

static int send_to_master(void *u, const uint8_t *f, size_t len)
{
    (void)u;
    return q_push(&to_master, drop_to_master, tamper_to_master, f, len);
}

/* Fix the CRC of a commissioning frame after tampering */
static uint16_t crc16(const uint8_t *p, size_t n)
{
    uint16_t crc = 0xFFFF;
    while (n--) {
        crc ^= (uint16_t)(*p++) << 8;
        for (int i = 0; i < 8; i++)
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

static void fix_crc(uint8_t *f, size_t len)
{
    uint16_t c = crc16(&f[1], len - 3);
    f[len - 2] = (uint8_t)(c >> 8);
    f[len - 1] = (uint8_t)c;
}

/* ---- Slave side -------------------------------------------------------- */

static int button = 1;
static uint32_t clock_ms;
static int persisted;
static uint8_t persisted_addr, persisted_key[UART_SIMPLE_KEY_SIZE];
static uint32_t persisted_epoch, slave_flash_epoch;

static int button_held(void *u) { (void)u; return button; }
static uint32_t now_ms(void *u) { (void)u; return clock_ms; }

static int slave_persist(void *u, uint8_t addr, uint32_t epoch, const uint8_t *key)
{
    (void)u;
    persisted++;
    persisted_addr = addr;
    persisted_epoch = epoch;
    memcpy(persisted_key, key, UART_SIMPLE_KEY_SIZE);
    return 0;
}

static int us_persist(void *u, uint32_t epoch)
{
    (void)u;
    slave_flash_epoch = epoch;
    return 0;
}

static suart_psa_backend_t s_backend;
static suart_comm_ops_t s_ops;
static uart_simple_slave_t us;
static suart_comm_slave_cfg_t s_cfg;
static suart_comm_slave_t slave;
static int slave_last;     /* last non-pending slave result */

/* ---- Master side ------------------------------------------------------- */

static suart_psa_backend_t m_backend;
static suart_comm_ops_t m_ops;
static suart_comm_master_cfg_t m_cfg;
static suart_comm_master_t master;
static int committed;
static uint8_t committed_key[UART_SIMPLE_KEY_SIZE];
static uint8_t blocked_serial[SUART_SERIAL_SIZE];
static int block_on;

static uint32_t counter_value = 7;
static int ctr_read(void *u, uint32_t *v) { (void)u; *v = counter_value; return 0; }
static int ctr_inc(void *u, uint32_t *v) { (void)u; *v = ++counter_value; return 0; }
static const uart_simple_counter_ops_t ctr = { NULL, ctr_read, ctr_inc };
static uint32_t bb_mem[(UART_SIMPLE_BBRAM_SIZE(4) + 3) / 4];
static uart_simple_epoch_t ep;
#define SLOT 2

static int serial_ok(void *u, const uint8_t *dev, const uint8_t *ca)
{
    (void)u;
    if (!block_on)
        return 0;
    return (memcmp(dev, blocked_serial, SUART_SERIAL_SIZE) == 0 ||
            memcmp(ca, blocked_serial, SUART_SERIAL_SIZE) == 0) ? -1 : 0;
}

static int master_commit(void *u, uint8_t addr, uint32_t epoch, const uint8_t *key,
                         const uint8_t *serial)
{
    (void)u; (void)addr; (void)epoch; (void)serial;
    committed++;
    memcpy(committed_key, key, UART_SIMPLE_KEY_SIZE);
    uart_simple_master_reset_seq(&ep, SLOT);
    return 0;
}

/* Deliver queued frames until the bus is quiet. Returns the master's last
 * non-pending result. */
static int run_bus(void)
{
    int master_last = SUART_COMM_PENDING;

    for (int rounds = 0; rounds < 64 && (to_slave.n || to_master.n); rounds++) {
        queue_t in = to_slave;
        to_slave.n = 0;
        for (int i = 0; i < in.n; i++) {
            int r = suart_comm_slave_handle(&slave, in.f[i], in.len[i]);
            if (r != SUART_COMM_PENDING)
                slave_last = r;
        }
        in = to_master;
        to_master.n = 0;
        for (int i = 0; i < in.n; i++) {
            int r = suart_comm_master_handle(&master, in.f[i], in.len[i]);
            if (r != SUART_COMM_PENDING)
                master_last = r;
        }
    }
    return master_last;
}

static void reset_world(void)
{
    q_reset();
    button = 1;
    clock_ms = 1000;
    persisted = committed = 0;
    slave_last = SUART_COMM_PENDING;
    block_on = 0;
    suart_comm_master_abort(&master);
    s_cfg.chain = slave_chain;
    m_cfg.chain = master_chain;
    m_cfg.root_pub = root.pub;
    s_cfg.root_pub = root.pub;
    suart_comm_slave_init(&slave, &s_cfg);
    suart_comm_slave_poll(&slave);       /* button held: ARMED */
}

/* ---- Tamper hooks ------------------------------------------------------ */

/* HELLO body offsets: frame 3 + body 3 + message offset */
#define HELLO_ADDR_OFF  (3 + 3 + SUART_COMM_NONCE_SIZE + SUART_PUB_SIZE)
static void tamper_hello_addr(uint8_t *f, size_t len, int idx)
{
    if (idx == 0) {
        f[HELLO_ADDR_OFF] ^= 0x01;
        fix_crc(f, len);
    }
}

static void tamper_hello_epoch(uint8_t *f, size_t len, int idx)
{
    if (idx == 0) {
        f[HELLO_ADDR_OFF + 1] ^= 0x01;
        fix_crc(f, len);
    }
}

static void tamper_last_body_byte(uint8_t *f, size_t len)
{
    f[len - 3] ^= 0x80;
    fix_crc(f, len);
}

static void tamper_response_sig(uint8_t *f, size_t len, int idx)
{
    if (f[3] == SUART_MSG_RESPONSE && f[4] == f[5] - 1)  /* last fragment */
        tamper_last_body_byte(f, len);
    (void)idx;
}

static void tamper_confirm_sig(uint8_t *f, size_t len, int idx)
{
    if (f[1] == UART_SIMPLE_ADDR_BROADCAST && f[3] == SUART_MSG_CONFIRM && f[4] == 0)
        tamper_last_body_byte(f, len);
    (void)idx;
}

static void tamper_crc_only(uint8_t *f, size_t len, int idx)
{
    if (idx == 1)
        f[len - 1] ^= 0xFF;
}

/* ---- Scenarios --------------------------------------------------------- */

static void test_points(void)
{
    int ok = 1;

    printf("\nPoint compression:\n");
    for (int i = 0; i < 32 && ok; i++) {
        ident_t t;
        uint8_t c[SUART_PUB_SIZE], d[SUART_PUB_RAW_SIZE];
        make_ident(&t);
        ok = suart_point_compress(t.pub, c) == SUART_OK &&
             suart_point_decompress(c, d) == SUART_OK &&
             memcmp(d, t.pub, sizeof(d)) == 0;
        psa_destroy_key(t.key);
    }
    CHECK("32 random keys round-trip", ok, ok);

    /* About half of all x are not on the curve: some of 0..15 must fail */
    int rejected = 0;
    for (uint8_t x = 0; x < 16; x++) {
        uint8_t c[SUART_PUB_SIZE] = { 0x02 }, d[SUART_PUB_RAW_SIZE];
        c[32] = x;
        if (suart_point_decompress(c, d) != SUART_OK)
            rejected++;
    }
    CHECK("off-curve x rejected", rejected > 0 && rejected < 16, rejected);

    uint8_t bad[SUART_PUB_SIZE], d[SUART_PUB_RAW_SIZE];
    memset(bad, 0xFF, sizeof(bad));
    bad[0] = 0x02;
    CHECK("x >= p rejected", suart_point_decompress(bad, d) == SUART_ERR_FORMAT, 0);
    bad[0] = 0x04;
    CHECK("bad prefix rejected", suart_point_decompress(bad, d) == SUART_ERR_FORMAT, 0);
}

static void test_chains(void)
{
    suart_chain_info_t info;
    uint8_t chain[SUART_CHAIN_SIZE];

    printf("\nCertificate chains:\n");
    CHECK("master chain verifies",
          suart_chain_verify(root.pub, master_chain, SUART_ROLE_MASTER,
                             suart_psa_verify, NULL, &info) == SUART_OK, 0);
    CHECK("  ... serial is the master's", info.dev_serial[0] == 0xA1, info.dev_serial[0]);
    CHECK("  ... sub-CA serial is site A's", info.ca_serial[0] == 0x5A, info.ca_serial[0]);
    CHECK("slave chain is not a master chain",
          suart_chain_verify(root.pub, slave_chain, SUART_ROLE_MASTER,
                             suart_psa_verify, NULL, NULL) == SUART_ERR_FORMAT, 0);
    CHECK("chain from another root rejected",
          suart_chain_verify(other_root.pub, master_chain, SUART_ROLE_MASTER,
                             suart_psa_verify, NULL, NULL) == SUART_ERR_SIG, 0);

    /* Device cert signed by site B but presented with site A's sub-CA cert */
    issue(&site_b, &master_id, SUART_ROLE_MASTER, 0xA1, chain);
    memcpy(&chain[SUART_CERT_SIZE], &master_chain[SUART_CERT_SIZE], SUART_CERT_SIZE);
    CHECK("device cert under the wrong sub CA rejected",
          suart_chain_verify(root.pub, chain, SUART_ROLE_MASTER,
                             suart_psa_verify, NULL, NULL) == SUART_ERR_SIG, 0);

    /* A sub CA cert where the device cert should be (role check) */
    memcpy(chain, &master_chain[SUART_CERT_SIZE], SUART_CERT_SIZE);
    memcpy(&chain[SUART_CERT_SIZE], &master_chain[SUART_CERT_SIZE], SUART_CERT_SIZE);
    CHECK("sub-CA cert as device cert rejected",
          suart_chain_verify(root.pub, chain, SUART_ROLE_MASTER,
                             suart_psa_verify, NULL, NULL) == SUART_ERR_FORMAT, 0);

    memset(chain, 0, sizeof(chain));
    CHECK("all-zero chain rejected (role 0)",
          suart_chain_verify(root.pub, chain, SUART_ROLE_MASTER,
                             suart_psa_verify, NULL, NULL) == SUART_ERR_FORMAT, 0);
}

static void test_happy(void)
{
    printf("\nHappy path (addr 5, epoch %u):\n", (unsigned)ep.epoch);
    reset_world();

    int r = suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    CHECK("HELLO sent", r == SUART_COMM_PENDING, r);
    CHECK("  ... in 5 frames", to_slave.n == 5, to_slave.n);
    r = run_bus();
    CHECK("master DONE", r == SUART_COMM_DONE, r);
    CHECK("slave DONE", slave_last == SUART_COMM_DONE, slave_last);
    CHECK("master committed once", committed == 1, committed);
    CHECK("slave persisted once", persisted == 1, persisted);
    CHECK("  ... addr", persisted_addr == 5, persisted_addr);
    CHECK("  ... epoch", persisted_epoch == ep.epoch, persisted_epoch);
    CHECK("same K_slave on both sides",
          memcmp(committed_key, persisted_key, UART_SIMPLE_KEY_SIZE) == 0, 0);
    CHECK("slave LED solid", suart_comm_slave_poll(&slave) == SUART_LED_SOLID, slave.state);
    button = 0;
    CHECK("released: LED off", suart_comm_slave_poll(&slave) == SUART_LED_OFF, slave.state);

    /* The new key in use: READ / STATUS / CMD / ACK */
    uart_simple_master_t um;
    uint8_t f[UART_SIMPLE_MAX_FRAME], g[UART_SIMPLE_MAX_FRAME], cmd[8];
    size_t fl = sizeof(f), gl = sizeof(g), cl = sizeof(cmd);
    const uint8_t status[2] = { 0x12, 0x34 }, c = 0x55;
    uart_simple_result_t res = UART_SIMPLE_RES_REJECTED;

    uart_simple_master_init(&um, committed_key, 5, &ep, SLOT);
    uart_simple_master_build_read(&um, f, &fl);
    int st = uart_simple_slave_handle_read(&us, f, fl, status, 2, g, &gl);
    if (st == UART_SIMPLE_OK)
        st = uart_simple_master_handle_status(&um, g, gl);
    fl = sizeof(f);
    if (st == UART_SIMPLE_OK)
        st = uart_simple_master_build_cmd(&um, &c, 1, f, &fl);
    if (st == UART_SIMPLE_OK)
        st = uart_simple_slave_handle_cmd(&us, f, fl, status, 2, cmd, &cl);
    CHECK("CMD under K_slave accepted (SEQ 1)", st == UART_SIMPLE_OK && cmd[0] == c, st);
    gl = sizeof(g);
    if (st == UART_SIMPLE_OK)
        st = uart_simple_slave_build_ack(&us, UART_SIMPLE_RES_EXECUTED, g, &gl);
    if (st == UART_SIMPLE_OK)
        st = uart_simple_master_handle_ack(&um, g, gl, &res);
    CHECK("ACK verified", st == UART_SIMPLE_OK && res == UART_SIMPLE_RES_EXECUTED, st);
}

static void test_commit_frames(void)
{
    uint8_t key[UART_SIMPLE_KEY_SIZE] = { 1, 2, 3 };
    uint8_t f[UART_SIMPLE_COMMIT_FRAME];
    size_t fl = sizeof(f);
    uart_simple_master_t um;
    uart_simple_result_t res;

    printf("\nCOMMIT frames:\n");
    uart_simple_commit_build(key, 5, 9, 0, f, &fl);
    CHECK("COMMIT_ACK verifies as COMMIT_ACK",
          uart_simple_commit_check(key, 5, 9, 0, f, fl) == UART_SIMPLE_OK, 0);
    CHECK("COMMIT_ACK is not a COMMIT_CONFIRM",
          uart_simple_commit_check(key, 5, 9, 1, f, fl) == UART_SIMPLE_ERR_AUTH, 0);
    CHECK("other epoch rejected",
          uart_simple_commit_check(key, 5, 10, 0, f, fl) == UART_SIMPLE_ERR_AUTH, 0);

    uart_simple_master_init(&um, key, 5, &ep, SLOT);
    um.cmd_pending = 1;
    um.cmd_epoch = 9;
    um.cmd_seq = 0;
    int st = uart_simple_master_handle_ack(&um, f, fl, &res);
    CHECK("COMMIT_ACK never passes as an ACK", st != UART_SIMPLE_OK, st);
}

static void test_not_armed(void)
{
    printf("\nButton not held:\n");
    reset_world();
    button = 0;
    suart_comm_slave_poll(&slave);
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    int r = run_bus();
    CHECK("slave never answers", to_master.sent == 0, to_master.sent);
    CHECK("master still waiting", r == SUART_COMM_PENDING && master.state == SUART_M_WAIT_RESPONSE, r);
}

static void test_bad_master_chain(void)
{
    printf("\nMaster chain from another root:\n");
    reset_world();
    s_cfg.root_pub = other_root.pub;
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    CHECK("slave drops it silently", slave_last == SUART_COMM_ERR_CHAIN, slave_last);
    CHECK("  ... and sends nothing", to_master.sent == 0, to_master.sent);
}

static void test_slave_as_master(void)
{
    printf("\nA slave chain in HELLO:\n");
    reset_world();
    m_cfg.chain = slave_chain;
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    CHECK("slave refuses a non-master chain", slave_last == SUART_COMM_ERR_CHAIN, slave_last);
    CHECK("  ... and sends nothing", to_master.sent == 0, to_master.sent);
}

static void test_blocked(void)
{
    printf("\nBlocked serials:\n");
    reset_world();
    block_on = 1;
    memset(blocked_serial, 0xB1, sizeof(blocked_serial));   /* the slave */
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    int r = run_bus();
    CHECK("device serial blocked", r == SUART_COMM_ERR_BLOCKED, r);
    CHECK("  ... nothing committed", committed == 0 && persisted == 0, committed);

    reset_world();
    block_on = 1;
    memset(blocked_serial, 0x5B, sizeof(blocked_serial));   /* site B */
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    r = run_bus();
    CHECK("sub-CA serial blocked", r == SUART_COMM_ERR_BLOCKED, r);
}

static void test_tampered(void)
{
    printf("\nTampering:\n");
    reset_world();
    tamper_to_master = tamper_response_sig;
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    int r = run_bus();
    CHECK("tampered Sig_S rejected", r == SUART_COMM_ERR_SIG, r);
    CHECK("  ... no CONFIRM sent", master.state == SUART_M_WAIT_RESPONSE, master.state);

    reset_world();
    tamper_to_slave = tamper_confirm_sig;
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    CHECK("tampered Sig_M rejected", slave_last == SUART_COMM_ERR_SIG, slave_last);
    CHECK("  ... nothing committed", committed == 0 && persisted == 0, committed);

    reset_world();
    tamper_to_slave = tamper_hello_addr;
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    r = run_bus();
    CHECK("relayed with another addr: Sig_S rejected", r == SUART_COMM_ERR_SIG, r);

    reset_world();
    tamper_to_slave = tamper_hello_epoch;
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    r = run_bus();
    CHECK("relayed with another epoch: Sig_S rejected", r == SUART_COMM_ERR_SIG, r);

    reset_world();
    tamper_to_slave = tamper_crc_only;
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    CHECK("bad CRC fragment: HELLO incomplete, no answer", to_master.sent == 0, to_master.sent);
    r = suart_comm_master_resend(&master);
    r = run_bus();
    CHECK("  ... resent HELLO completes", r == SUART_COMM_DONE, r);
}

static void test_button(void)
{
    printf("\nButton:\n");
    reset_world();
    drop_to_slave = 5;      /* the first CONFIRM fragment */
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    CHECK("RESPONSE sent, waiting for CONFIRM", slave.state == SUART_S_WAIT_CONFIRM, slave.state);
    button = 0;
    suart_comm_master_resend(&master);
    int r = run_bus();
    CHECK("released early: CONFIRM ignored", r == SUART_COMM_PENDING && persisted == 0, r);
    CHECK("  ... state discarded", slave.state == SUART_S_IDLE, slave.state);

    reset_world();
    drop_to_slave = 5;
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    clock_ms += 120000;
    CHECK("T_max: aborted", suart_comm_slave_poll(&slave) == SUART_LED_OFF &&
          slave.state == SUART_S_LOCKED, slave.state);
    suart_comm_master_resend(&master);
    r = run_bus();
    CHECK("  ... CONFIRM ignored while still held", persisted == 0, persisted);
    button = 0;
    suart_comm_slave_poll(&slave);
    button = 1;
    CHECK("  ... release and hold re-arms",
          suart_comm_slave_poll(&slave) == SUART_LED_BLINK, slave.state);
}

static void test_losses(void)
{
    printf("\nLost frames:\n");
    reset_world();
    drop_to_slave = 2;      /* HELLO fragment 2 */
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    CHECK("lost HELLO fragment: no answer", to_master.sent == 0, to_master.sent);
    suart_comm_master_resend(&master);
    int r = run_bus();
    CHECK("  ... resend completes", r == SUART_COMM_DONE, r);

    reset_world();
    drop_to_master = 2;     /* RESPONSE fragment 2 */
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    CHECK("lost RESPONSE fragment: master waits", master.state == SUART_M_WAIT_RESPONSE, master.state);
    suart_comm_master_resend(&master);   /* slave restarts with a fresh RESPONSE */
    r = run_bus();
    CHECK("  ... resent HELLO completes", r == SUART_COMM_DONE, r);

    reset_world();
    drop_to_master = 6;     /* COMMIT_ACK */
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    CHECK("lost COMMIT_ACK: master waits", master.state == SUART_M_WAIT_COMMIT_ACK, master.state);
    suart_comm_master_resend(&master);   /* CONFIRM again -> COMMIT_ACK again */
    r = run_bus();
    CHECK("  ... resent CONFIRM completes", r == SUART_COMM_DONE && slave_last == SUART_COMM_DONE, r);

    reset_world();
    drop_to_slave = 7;      /* COMMIT_CONFIRM (5 HELLO + 2 CONFIRM before it) */
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    r = run_bus();
    CHECK("lost COMMIT_CONFIRM: master DONE", r == SUART_COMM_DONE, r);
    CHECK("  ... slave still waiting", slave.state == SUART_S_WAIT_COMMIT_CONFIRM, slave.state);
    suart_comm_master_resend(&master);
    run_bus();
    CHECK("  ... resent COMMIT_CONFIRM completes", slave_last == SUART_COMM_DONE &&
          memcmp(committed_key, persisted_key, UART_SIMPLE_KEY_SIZE) == 0, slave_last);
}

static void test_two_runs_differ(void)
{
    uint8_t first[UART_SIMPLE_KEY_SIZE];

    printf("\nForward secrecy:\n");
    reset_world();
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    run_bus();
    memcpy(first, committed_key, sizeof(first));
    reset_world();
    suart_comm_master_begin(&master, &m_cfg, 5, ep.epoch);
    int r = run_bus();
    CHECK("recommissioning gives a new key", r == SUART_COMM_DONE &&
          memcmp(first, committed_key, sizeof(first)) != 0, r);
}

int main(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("psa_crypto_init failed\n");
        return 1;
    }

    make_ident(&root);
    make_ident(&other_root);
    make_ident(&site_a);
    make_ident(&site_b);
    make_ident(&master_id);
    make_ident(&slave_id);
    make_chain(&site_a, &root, 0x5A, &master_id, SUART_ROLE_MASTER, 0xA1, master_chain);
    make_chain(&site_b, &root, 0x5B, &slave_id, SUART_ROLE_SLAVE, 0xB1, slave_chain);

    uart_simple_epoch_boot(&ep, &ctr, (uart_simple_bbram_t *)bb_mem, 4, NULL);

    suart_psa_ops_init(&m_ops, &m_backend, master_id.key);
    m_cfg = (suart_comm_master_cfg_t){
        .ops = &m_ops, .root_pub = root.pub, .chain = master_chain,
        .send = send_to_slave, .serial_ok = serial_ok, .commit = master_commit,
    };
    suart_psa_ops_init(&s_ops, &s_backend, slave_id.key);
    s_cfg = (suart_comm_slave_cfg_t){
        .ops = &s_ops, .root_pub = root.pub, .chain = slave_chain,
        .send = send_to_master, .button_held = button_held, .now_ms = now_ms,
        .t_max_ms = 120000, .persist = slave_persist,
        .us = &us, .us_persist = us_persist,
    };

    test_points();
    test_chains();
    test_happy();
    test_commit_frames();
    test_not_armed();
    test_bad_master_chain();
    test_slave_as_master();
    test_blocked();
    test_tampered();
    test_button();
    test_losses();
    test_two_runs_differ();

    printf("\n%s (%d failures)\n", failures ? "FAILED" : "ALL PASSED", failures);
    return failures ? 1 : 0;
}
