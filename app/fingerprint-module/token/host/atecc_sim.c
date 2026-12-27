/*
 * Software ATECC608 behind the tok_se_* hooks, for the host tests. Checks
 * what the driver sends (CRC, lengths, wake state, lock state, slot
 * permissions) as strictly as the documentation describes the chip.
 *
 * Its state is $TOK_ATECC (a file); no such variable = no chip fitted.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tok/crypto.h"
#include "tok/port.h"

struct chip {
    uint8_t cfg[128];
    uint8_t key[16][32];
    uint8_t have[16];
};

static struct chip c;
static bool awake, msg_valid;
static uint8_t msgbuf[32], rsp[80];
static size_t rsp_len;
static int busy; /* reads that still get no acknowledge */

static bool load(void) {
    const char *p = getenv("TOK_ATECC");
    if (!p)
        return false;
    FILE *f = fopen(p, "rb");
    if (f) {
        bool ok = fread(&c, sizeof(c), 1, f) == 1;
        fclose(f);
        return ok;
    }
    /* A new chip: factory values of the bytes that matter. */
    memset(&c, 0, sizeof(c));
    static const uint8_t sn[] = {0x01, 0x23, 0xa1, 0xb2, 0,    0,   0x60,
                                 0x03, 0xc3, 0xd4, 0xe5, 0xf6, 0xee};
    memcpy(c.cfg, sn, sizeof(sn));
    tok_rng(NULL, c.cfg + 8, 4);
    c.cfg[16] = 0xc0;
    for (int s = 0; s < 16; s++) {
        c.cfg[20 + 2 * s] = 0x8f;
        c.cfg[21 + 2 * s] = 0x20;
        c.cfg[96 + 2 * s] = 0x1c;
    }
    c.cfg[86] = c.cfg[87] = 0x55;
    c.cfg[88] = c.cfg[89] = 0xff;
    return true;
}

static void save(void) {
    FILE *f = fopen(getenv("TOK_ATECC"), "wb");
    if (!f || fwrite(&c, sizeof(c), 1, f) != 1)
        abort();
    fclose(f);
}

static uint16_t crc(const uint8_t *d, size_t n) {
    /* Bit-reversed CRC-16/ARC, written differently from the driver. */
    uint16_t r = 0, o = 0;
    for (size_t i = 0; i < n; i++) {
        r ^= d[i];
        for (int b = 0; b < 8; b++)
            r = (r & 1) ? (r >> 1) ^ 0xa001 : r >> 1;
    }
    for (int b = 0; b < 16; b++)
        o |= ((r >> b) & 1) << (15 - b);
    return o;
}

static void answer(const uint8_t *d, size_t n) {
    rsp[0] = (uint8_t)(n + 3);
    memcpy(rsp + 1, d, n);
    uint16_t v = crc(rsp, n + 1);
    rsp[n + 1] = (uint8_t)v;
    rsp[n + 2] = (uint8_t)(v >> 8);
    rsp_len = n + 3;
    busy = 2;
}

static void status(uint8_t s) { answer(&s, 1); }

int tok_se_wake(void) {
    if (!load())
        return -1;
    if (awake)
        return 0; /* a wake pulse means nothing to a chip that is awake */
    static const uint8_t w[4] = {0x04, 0x11, 0x33, 0x43};
    awake = true;
    msg_valid = false;
    memcpy(rsp, w, 4);
    rsp_len = 4;
    busy = 0;
    return 0;
}

int tok_se_read(uint8_t *b, size_t n) {
    if (!awake)
        return -1;
    if (busy) {
        busy--;
        return -1;
    }
    memset(b, 0xff, n);
    memcpy(b, rsp, n < rsp_len ? n : rsp_len);
    return 0;
}

static bool can(int slot, int bit) { return (c.cfg[20 + 2 * slot] >> bit) & 1; }

static void run(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *d, size_t n) {
    bool cfg_locked = c.cfg[87] == 0, data_locked = c.cfg[86] == 0;
    uint8_t out[64], pub[65];
    unsigned slot = p2 & 15;
    switch (op) {
    case 0x02: /* Read */
        if (p1 != 0x80 || (p2 & 7) || (p2 >> 3) > 3 || n)
            return status(0x03);
        return answer(c.cfg + 32 * (p2 >> 3), 32);
    case 0x12: { /* Write, 4 bytes of the configuration zone */
        unsigned off = p2 * 4;
        if (p1 != 0 || n != 4 || p2 > 31)
            return status(0x03);
        if (cfg_locked || off < 16 || off == 84)
            return status(0x0f);
        memcpy(c.cfg + off, d, 4);
        save();
        return status(0);
    }
    case 0x17: /* Lock */
        if (n)
            return status(0x03);
        if (p1 == 0x00) {
            if (cfg_locked || crc(c.cfg, 128) != p2)
                return status(0x0f);
            c.cfg[87] = 0;
        } else if (p1 == 0x81) {
            if (!cfg_locked || data_locked)
                return status(0x0f);
            c.cfg[86] = 0;
        } else {
            return status(0x03);
        }
        save();
        return status(0);
    case 0x40: /* GenKey */
        if (n || p2 > 15 || (p1 != 0x04 && p1 != 0x00))
            return status(0x03);
        if (!cfg_locked || c.cfg[96 + 2 * slot] != 0x33)
            return status(0x0f);
        if (p1 == 0x04) {
            if (!(c.cfg[21 + 2 * slot] & 0x20))
                return status(0x0f);
            tc_p256_generate(c.key[slot]);
            c.have[slot] = 1;
            save();
        }
        if (!c.have[slot] || tc_p256_pubkey(c.key[slot], pub))
            return status(0x0f);
        return answer(pub + 1, 64);
    case 0x16: /* Nonce, pass-through into the message digest buffer */
        if (p1 != 0x43 || p2 || n != 32)
            return status(0x03);
        memcpy(msgbuf, d, 32);
        msg_valid = true;
        return status(0);
    case 0x41: /* Sign, external, message digest buffer */
        if (p1 != 0xa0 || n || p2 > 15)
            return status(0x03);
        if (!data_locked || !msg_valid || !can(slot, 0) || !c.have[slot])
            return status(0x0f);
        msg_valid = false;
        if (tc_p256_sign(c.key[slot], msgbuf, out))
            return status(0x05);
        return answer(out, 64);
    case 0x43: /* ECDH, clear output */
        if (p1 != 0 || n != 64 || p2 > 15)
            return status(0x03);
        if (!data_locked || !can(slot, 2) || !c.have[slot])
            return status(0x0f);
        pub[0] = 4;
        memcpy(pub + 1, d, 64);
        if (tc_p256_ecdh(c.key[slot], pub, 65, out))
            return status(0x05);
        return answer(out, 32);
    default:
        return status(0x03);
    }
}

int tok_se_write(const uint8_t *b, size_t n) {
    if (!awake || n == 0)
        return -1;
    if (b[0] == 0x01 && n == 1) {
        awake = false;
        msg_valid = false;
        return 0;
    }
    if (b[0] != 0x03 || n < 8 || b[1] != n - 1)
        return -1;
    uint16_t v = crc(b + 1, n - 3);
    if (b[n - 2] != (uint8_t)v || b[n - 1] != (uint8_t)(v >> 8)) {
        status(0xff);
        return 0;
    }
    run(b[2], b[3], (uint16_t)(b[4] | b[5] << 8), b + 6, n - 8);
    return 0;
}

void tok_se_lock(void) {}
void tok_se_unlock(void) {}
void tok_sleep_ms(uint32_t ms) { (void)ms; }
