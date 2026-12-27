/*
 * Minimal ATECC608 driver. Command codes, packet format, CRC and timings are
 * from Microchip's cryptoauthlib (lib/calib/calib_command.h and
 * calib_execution.c); the code is written from scratch.
 *
 * NOT YET RUN AGAINST A REAL CHIP: tested with the simulator in
 * token/host/atecc_sim.c only.
 *
 * SPDX-License-Identifier: MIT
 */
#include "tok/atecc608.h"

#include <string.h>

#include "tok/crypto.h"
#include "tok/port.h"

#define LOG(fmt, ...) tok_log("atecc: " fmt, ##__VA_ARGS__)

#define WORD_SLEEP 0x01
#define WORD_COMMAND 0x03

#define OP_READ 0x02
#define OP_WRITE 0x12
#define OP_NONCE 0x16
#define OP_LOCK 0x17
#define OP_GENKEY 0x40
#define OP_SIGN 0x41
#define OP_ECDH 0x43

#define ZONE_CONFIG 0x00
#define ZONE_READ_32 0x80
#define LOCK_CONFIG_WITH_CRC 0x00
#define LOCK_DATA_NO_CRC 0x81
#define GENKEY_PRIVATE 0x04
#define GENKEY_PUBLIC 0x00
#define NONCE_PASSTHROUGH_MSGDIGBUF 0x43
#define SIGN_EXTERNAL_MSGDIGBUF 0xa0
#define ECDH_CLEAR 0x00

#define CFG_LEN 128
#define CFG_SLOTCONFIG 20
#define CFG_LOCK_VALUE 86
#define CFG_LOCK_CONFIG 87
#define CFG_KEYCONFIG 96
#define UNLOCKED 0x55

/* The slowest command is GenKey/Sign at the slowest clock divider (~0.7 s);
 * the chip's own watchdog ends a wake period after ~1.3 s. */
#define EXEC_TIMEOUT_MS 1200
#define POLL_MS 5

/* SlotConfig (little endian): ReadKey bits 0 = external signatures, 2 = ECDH;
 * bit 7 = IsSecret; WriteConfig 2 = GenKey may replace the key. */
static const uint8_t slot_config[ATECC_KEY_SLOTS][2] = {{0x81, 0x20}, {0x85, 0x20}, {0x84, 0x20}};
/* KeyConfig: Private | PubInfo | KeyType P-256 (4) | Lockable. */
static const uint8_t key_config[2] = {0x33, 0x00};

static uint16_t crc16(const uint8_t *d, size_t n) {
    uint16_t crc = 0;
    while (n--) {
        for (uint8_t bit = 1; bit; bit <<= 1) {
            bool in = (*d & bit) != 0, top = (crc >> 15) != 0;
            crc <<= 1;
            if (in != top)
                crc ^= 0x8005;
        }
        d++;
    }
    return crc;
}

static bool crc_ok(const uint8_t *r, size_t n) {
    uint16_t c = crc16(r, n - 2);
    return r[n - 2] == (uint8_t)c && r[n - 1] == (uint8_t)(c >> 8);
}

static int wake(void) {
    static const uint8_t good[4] = {0x04, 0x11, 0x33, 0x43};
    uint8_t r[4];
    for (int tries = 0; tries < 3; tries++) {
        if (tok_se_wake() == 0 && tok_se_read(r, sizeof(r)) == 0 &&
            memcmp(r, good, sizeof(good)) == 0) {
            return 0;
        }
        /* It may still be awake from before: put it to sleep and try again. */
        uint8_t w = WORD_SLEEP;
        tok_se_write(&w, 1);
        tok_sleep_ms(2);
    }
    return -1;
}

static void go_to_sleep(void) {
    uint8_t w = WORD_SLEEP; /* also clears the RAM buffers in the chip */
    tok_se_write(&w, 1);
}

/* One command while awake. out_len = expected data length; 0 means the
 * answer is a status byte that must be 0. */
static int command(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *data, size_t dlen,
                   uint8_t *out, size_t out_len) {
    uint8_t pkt[1 + 7 + 64], r[64 + 3];
    if (dlen > 64 || out_len > 64)
        return -1;
    pkt[0] = WORD_COMMAND;
    pkt[1] = (uint8_t)(7 + dlen);
    pkt[2] = op;
    pkt[3] = p1;
    pkt[4] = (uint8_t)p2;
    pkt[5] = (uint8_t)(p2 >> 8);
    if (dlen)
        memcpy(pkt + 6, data, dlen);
    uint16_t c = crc16(pkt + 1, 5 + dlen);
    pkt[6 + dlen] = (uint8_t)c;
    pkt[7 + dlen] = (uint8_t)(c >> 8);
    int rc = tok_se_write(pkt, 8 + dlen);
    tc_wipe(pkt, sizeof(pkt));
    if (rc)
        return -2;

    /* The chip does not acknowledge its address while it is busy. */
    size_t want = (out_len ? out_len : 1) + 3;
    for (uint32_t t = 0;; t += POLL_MS) {
        tok_sleep_ms(POLL_MS);
        if (tok_se_read(r, want) == 0)
            break;
        if (t >= EXEC_TIMEOUT_MS) {
            LOG("command 0x%02x: no answer", op);
            return -3;
        }
    }
    if (r[0] == 4 && crc_ok(r, 4)) { /* status answer */
        if (r[1] == 0 && out_len == 0)
            return 0;
        LOG("command 0x%02x: status 0x%02x", op, r[1]);
        return -0x100 - r[1];
    }
    if (out_len == 0 || r[0] != want || !crc_ok(r, want)) {
        LOG("command 0x%02x: bad answer", op);
        return -4;
    }
    memcpy(out, r + 1, out_len);
    tc_wipe(r, sizeof(r));
    return 0;
}

static int read_config(uint8_t cfg[CFG_LEN]) {
    for (int b = 0; b < CFG_LEN / 32; b++) {
        int rc = command(OP_READ, ZONE_CONFIG | ZONE_READ_32, (uint16_t)(b << 3), NULL, 0,
                         cfg + 32 * b, 32);
        if (rc)
            return rc;
    }
    return 0;
}

static void apply_plan(uint8_t cfg[CFG_LEN]) {
    for (int s = 0; s < ATECC_KEY_SLOTS; s++) {
        memcpy(cfg + CFG_SLOTCONFIG + 2 * s, slot_config[s], 2);
        memcpy(cfg + CFG_KEYCONFIG + 2 * s, key_config, 2);
    }
}

static enum atecc_state classify(const uint8_t cfg[CFG_LEN]) {
    if (cfg[CFG_LOCK_CONFIG] == UNLOCKED)
        return ATECC_UNPROVISIONED;
    uint8_t want[CFG_LEN];
    memcpy(want, cfg, CFG_LEN);
    apply_plan(want);
    if (memcmp(want, cfg, CFG_LEN) != 0)
        return ATECC_FOREIGN;
    return cfg[CFG_LOCK_VALUE] == UNLOCKED ? ATECC_HALF_LOCKED : ATECC_READY;
}

const char *atecc_state_name(enum atecc_state s) {
    switch (s) {
    case ATECC_ABSENT:
        return "not fitted";
    case ATECC_UNPROVISIONED:
        return "fitted, not set up yet";
    case ATECC_HALF_LOCKED:
        return "set-up interrupted";
    case ATECC_READY:
        return "ready";
    default:
        return "locked with a different configuration";
    }
}

enum atecc_state atecc_probe(uint8_t serial[ATECC_SERIAL_LEN]) {
    uint8_t cfg[CFG_LEN];
    enum atecc_state st = ATECC_ABSENT;
    tok_se_lock();
    if (wake() == 0) {
        if (read_config(cfg) == 0) {
            st = classify(cfg);
            if (serial) {
                memcpy(serial, cfg, 4);
                memcpy(serial + 4, cfg + 8, 5);
            }
        }
        go_to_sleep();
    }
    tok_se_unlock();
    return st;
}

static int write_word(const uint8_t *cfg, int off) {
    /* address = block << 3 | word in block */
    return command(OP_WRITE, ZONE_CONFIG, (uint16_t)(off / 4), cfg + off, 4, NULL, 0);
}

static int provision_awake(void) {
    uint8_t cfg[CFG_LEN], back[CFG_LEN];
    int rc = read_config(cfg);
    if (rc)
        return rc;
    enum atecc_state st = classify(cfg);
    if (st == ATECC_READY)
        return 0;
    if (st == ATECC_FOREIGN)
        return -10;
    if (st == ATECC_UNPROVISIONED) {
        apply_plan(cfg);
        for (int s = 0; s < ATECC_KEY_SLOTS && !rc; s += 2) {
            rc = write_word(cfg, CFG_SLOTCONFIG + 2 * s);
            if (!rc)
                rc = write_word(cfg, CFG_KEYCONFIG + 2 * s);
        }
        if (!rc)
            rc = read_config(back);
        if (rc)
            return rc;
        if (memcmp(cfg, back, CFG_LEN) != 0) {
            LOG("configuration did not read back as written; nothing was locked");
            return -11;
        }
        /* The chip compares this CRC with its own contents and refuses to
         * lock when they differ. */
        rc = command(OP_LOCK, LOCK_CONFIG_WITH_CRC, crc16(cfg, CFG_LEN), NULL, 0, NULL, 0);
        if (rc)
            return rc;
        LOG("configuration zone locked");
    }
    rc = command(OP_LOCK, LOCK_DATA_NO_CRC, 0, NULL, 0, NULL, 0);
    if (!rc)
        LOG("data zone locked");
    return rc;
}

/* wake + body + sleep, under the bus lock */
#define SESSION(body)                                                                              \
    int rc;                                                                                        \
    tok_se_lock();                                                                                 \
    rc = wake();                                                                                   \
    if (!rc) {                                                                                     \
        rc = (body);                                                                               \
        go_to_sleep();                                                                             \
    }                                                                                              \
    tok_se_unlock();                                                                               \
    return rc

int atecc_provision(void) { SESSION(provision_awake()); }

int atecc_genkey(uint8_t slot, uint8_t pub_xy[64]) {
    SESSION(command(OP_GENKEY, GENKEY_PRIVATE, slot, NULL, 0, pub_xy, 64));
}

int atecc_pubkey(uint8_t slot, uint8_t pub_xy[64]) {
    SESSION(command(OP_GENKEY, GENKEY_PUBLIC, slot, NULL, 0, pub_xy, 64));
}

static int sign_awake(uint8_t slot, const uint8_t hash[32], uint8_t rs[64]) {
    int rc = command(OP_NONCE, NONCE_PASSTHROUGH_MSGDIGBUF, 0, hash, 32, NULL, 0);
    return rc ? rc : command(OP_SIGN, SIGN_EXTERNAL_MSGDIGBUF, slot, NULL, 0, rs, 64);
}

int atecc_sign(uint8_t slot, const uint8_t hash[32], uint8_t rs[64]) {
    SESSION(sign_awake(slot, hash, rs));
}

int atecc_ecdh(uint8_t slot, const uint8_t peer_xy[64], uint8_t secret[32]) {
    SESSION(command(OP_ECDH, ECDH_CLEAR, slot, peer_xy, 64, secret, 32));
}
