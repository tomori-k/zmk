/*
 * ATECC608 backend: the private keys are generated in the chip and never
 * leave it. See atecc608.h for the slot plan.
 *
 * The chip has no per-user authorisation of its own (that would need a
 * secret shared with the MCU), so it protects against copying the keys, not
 * against someone who takes the chip itself and talks to it.
 *
 * FIDO2 needs HMACs with one secret for all credentials. That secret is
 * ECDH(chip slot 2, a random public point kept in flash): it cannot be
 * recomputed from the flash contents without the chip.
 *
 * SPDX-License-Identifier: MIT
 */
#include <string.h>

#include "tok/atecc608.h"
#include "tok/crypto.h"
#include "tok/ks_backend.h"
#include "tok/port.h"

#define SLOT_MASTER 2
#define POINT_NAME "ks/se_pt"

static uint8_t pub_cache[KS_SLOT_COUNT][65];
static uint8_t master[32];
static bool master_ok;

void ks_se_reset_cache(void) {
    memset(pub_cache, 0, sizeof(pub_cache));
    tc_wipe(master, sizeof(master));
    master_ok = false;
}

static int se_pubkey(enum ks_slot slot, uint8_t pub[65]) {
    uint8_t *c = pub_cache[slot];
    if (c[0] != 0x04) {
        int rc = atecc_pubkey((uint8_t)slot, c + 1);
        if (rc)
            return rc;
        c[0] = 0x04;
    }
    memcpy(pub, c, 65);
    return 0;
}

static bool se_has_key(enum ks_slot slot) {
    uint8_t pub[65];
    return se_pubkey(slot, pub) == 0;
}

static int se_generate(enum ks_slot slot) {
    uint8_t *c = pub_cache[slot];
    c[0] = 0;
    int rc = atecc_genkey((uint8_t)slot, c + 1);
    if (!rc)
        c[0] = 0x04;
    return rc;
}

static int se_sign(enum ks_slot slot, const uint8_t hash[32], uint8_t rs[64]) {
    return atecc_sign((uint8_t)slot, hash, rs);
}

static int se_ecdh(enum ks_slot slot, const uint8_t *peer, size_t peer_len, uint8_t secret[32]) {
    if (peer_len != 65 || peer[0] != 0x04)
        return -1;
    return atecc_ecdh((uint8_t)slot, peer + 1, secret); /* the chip rejects invalid points */
}

/* The chip cannot erase a key, only replace it. */
static int se_erase(enum ks_slot slot) {
    int rc = se_generate(slot);
    pub_cache[slot][0] = 0;
    return rc;
}

static int new_point(uint8_t pt[65]) {
    uint8_t d[32];
    int rc = tc_p256_generate(d);
    if (!rc)
        rc = tc_p256_pubkey(d, pt);
    tc_wipe(d, sizeof(d));
    if (!rc)
        rc = tok_store_write(POINT_NAME, pt, 65);
    return rc;
}

static int se_master_rotate(void) {
    uint8_t xy[64];
    tc_wipe(master, sizeof(master));
    master_ok = false;
    int rc = atecc_genkey(SLOT_MASTER, xy);
    /* The next use makes a new point as well. */
    return rc ? rc : tok_store_delete(POINT_NAME);
}

static int load_master(void) {
    uint8_t pt[65], z[32], xy[64];
    if (master_ok)
        return 0;
    int n = tok_store_read(POINT_NAME, pt, sizeof(pt));
    int rc = 0;
    if (n == 0) {
        /* First use. Make sure there is a key in the slot. */
        if (atecc_pubkey(SLOT_MASTER, xy) != 0)
            rc = atecc_genkey(SLOT_MASTER, xy);
        if (!rc)
            rc = new_point(pt);
    } else if (n != 65) {
        rc = -1;
    }
    if (!rc)
        rc = atecc_ecdh(SLOT_MASTER, pt + 1, z);
    if (!rc)
        rc = tc_sha256((const uint8_t *)"tok-fido-master", 15, z, 32, master);
    tc_wipe(z, sizeof(z));
    master_ok = rc == 0;
    return rc;
}

static int se_master_hmac(const uint8_t *msg, size_t len, uint8_t out[32]) {
    int rc = load_master();
    return rc ? rc : tc_hmac_sha256(master, msg, len, out);
}

const struct ks_backend ks_se_backend = {
    .name = "ATECC608",
    .has_key = se_has_key,
    .generate = se_generate,
    .pubkey = se_pubkey,
    .sign = se_sign,
    .ecdh = se_ecdh,
    .erase = se_erase,
    .master_hmac = se_master_hmac,
    .master_rotate = se_master_rotate,
};
