/*
 * Flash backend: P-256 private keys kept as raw 32-byte scalars in the blob
 * store (internal flash on the device), unencrypted. Anyone who can read the
 * chip's flash gets the keys.
 *
 * SPDX-License-Identifier: MIT
 */
#include "tok/crypto.h"
#include "tok/ks_backend.h"
#include "tok/port.h"

static const char *const slot_names[KS_SLOT_COUNT] = {"ks/9a", "ks/9d"};

static int load_scalar(enum ks_slot slot, uint8_t d[32]) {
    return tok_store_read(slot_names[slot], d, 32) == 32 ? 0 : -1;
}

static bool sw_has_key(enum ks_slot slot) {
    uint8_t d[32];
    bool ok = load_scalar(slot, d) == 0;
    tc_wipe(d, sizeof(d));
    return ok;
}

static int sw_generate(enum ks_slot slot) {
    uint8_t d[32];
    int rc = tc_p256_generate(d);
    if (!rc)
        rc = tok_store_write(slot_names[slot], d, 32);
    tc_wipe(d, sizeof(d));
    return rc;
}

static int sw_pubkey(enum ks_slot slot, uint8_t pub[65]) {
    uint8_t d[32];
    int rc = load_scalar(slot, d);
    if (!rc)
        rc = tc_p256_pubkey(d, pub);
    tc_wipe(d, sizeof(d));
    return rc;
}

static int sw_sign(enum ks_slot slot, const uint8_t hash[32], uint8_t rs[64]) {
    uint8_t d[32];
    int rc = load_scalar(slot, d);
    if (!rc)
        rc = tc_p256_sign(d, hash, rs);
    tc_wipe(d, sizeof(d));
    return rc;
}

static int sw_ecdh(enum ks_slot slot, const uint8_t *peer, size_t peer_len, uint8_t secret[32]) {
    uint8_t d[32];
    int rc = load_scalar(slot, d);
    if (!rc)
        rc = tc_p256_ecdh(d, peer, peer_len, secret);
    tc_wipe(d, sizeof(d));
    return rc;
}

static int sw_erase(enum ks_slot slot) { return tok_store_delete(slot_names[slot]); }

static int sw_master_rotate(void) {
    uint8_t m[32];
    int rc = tok_rng(NULL, m, 32);
    if (!rc)
        rc = tok_store_write("ks/master", m, 32);
    tc_wipe(m, sizeof(m));
    return rc;
}

static int sw_master_hmac(const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint8_t m[32];
    int n = tok_store_read("ks/master", m, 32);
    int rc = 0;
    if (n == 0) { /* first use; a read error must not replace the secret */
        rc = sw_master_rotate();
        if (!rc)
            n = tok_store_read("ks/master", m, 32);
    }
    if (!rc && n != 32)
        rc = -1;
    if (!rc)
        rc = tc_hmac_sha256(m, msg, len, out);
    tc_wipe(m, sizeof(m));
    return rc;
}

const struct ks_backend ks_flash_backend = {
    .name = "flash",
    .has_key = sw_has_key,
    .generate = sw_generate,
    .pubkey = sw_pubkey,
    .sign = sw_sign,
    .ecdh = sw_ecdh,
    .erase = sw_erase,
    .master_hmac = sw_master_hmac,
    .master_rotate = sw_master_rotate,
};
