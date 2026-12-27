/*
 * Keystore front end: backend selection and the parts that are the same for
 * both backends.
 *
 * SPDX-License-Identifier: MIT
 */
#include "tok/keystore.h"

#include <string.h>

#include "tok/atecc608.h"
#include "tok/crypto.h"
#include "tok/der.h"
#include "tok/ks_backend.h"
#include "tok/port.h"

#define LOG(fmt, ...) tok_log("ks: " fmt, ##__VA_ARGS__)

/* Present only while the keys live in a chip: that chip's serial number. */
#define SE_RECORD "ks/se_sn"

static const struct ks_backend *be;

static int bind_se(const uint8_t serial[ATECC_SERIAL_LEN]) {
    int rc = tok_store_write(SE_RECORD, serial, ATECC_SERIAL_LEN);
    if (rc)
        return rc;
    ks_se_reset_cache();
    be = &ks_se_backend;
    return 0;
}

int ks_init(void) {
    uint8_t rec[ATECC_SERIAL_LEN], sn[ATECC_SERIAL_LEN];
    int n = tok_store_read(SE_RECORD, rec, sizeof(rec));
    enum atecc_state st = atecc_probe(sn);

    be = NULL;
    ks_se_reset_cache();
    if (n != 0) { /* the keys are in a chip (or the record is unreadable) */
        if (n == (int)sizeof(rec) && st == ATECC_READY && memcmp(rec, sn, sizeof(sn)) == 0) {
            be = &ks_se_backend;
            LOG("keys are in the ATECC608");
            return 0;
        }
        LOG("the keys are in an ATECC608 that is not available (%s)", atecc_state_name(st));
        return KS_ERR_UNAVAILABLE;
    }

    bool flash_used = false;
    uint8_t m[32];
    for (int s = 0; s < KS_SLOT_COUNT; s++)
        flash_used |= ks_flash_backend.has_key(s);
    flash_used |= tok_store_read("ks/master", m, sizeof(m)) != 0;
    tc_wipe(m, sizeof(m));

    if (st == ATECC_READY && !flash_used) {
        LOG("ATECC608 found, new keys go into the chip");
        return bind_se(sn);
    }
    be = &ks_flash_backend;
    LOG("keys are in the internal flash (ATECC608: %s)", atecc_state_name(st));
    return 0;
}

const char *ks_backend_name(void) { return be ? be->name : "unavailable"; }

const char *ks_se_status(void) { return atecc_state_name(atecc_probe(NULL)); }

int ks_se_provision(void) { return atecc_provision(); }

static int wipe_flash_keys(void) {
    int rc = 0;
    for (int s = 0; s < KS_SLOT_COUNT; s++)
        rc |= ks_flash_backend.erase(s);
    return rc | tok_store_delete("ks/master");
}

int ks_use_se(void) {
    uint8_t sn[ATECC_SERIAL_LEN];
    if (atecc_probe(sn) != ATECC_READY)
        return KS_ERR_UNAVAILABLE;
    if (be == &ks_se_backend)
        return 0;
    int rc = bind_se(sn);
    if (!rc)
        rc = ks_se_backend.master_rotate();
    if (!rc)
        rc = wipe_flash_keys();
    return rc;
}

int ks_use_flash(void) {
    int rc = wipe_flash_keys();
    if (!rc)
        rc = tok_store_delete(SE_RECORD);
    if (rc)
        return rc;
    ks_se_reset_cache();
    be = &ks_flash_backend;
    return 0;
}

#define NEED(slot)                                                                                 \
    do {                                                                                           \
        if (!be)                                                                                   \
            return KS_ERR_UNAVAILABLE;                                                             \
        if ((unsigned)(slot) >= KS_SLOT_COUNT)                                                     \
            return -1;                                                                             \
    } while (0)

bool ks_has_key(enum ks_slot slot) {
    return be && (unsigned)slot < KS_SLOT_COUNT && be->has_key(slot);
}

int ks_generate(enum ks_slot slot) {
    NEED(slot);
    return be->generate(slot);
}

int ks_pubkey(enum ks_slot slot, uint8_t out[65]) {
    NEED(slot);
    return be->pubkey(slot, out);
}

int ks_sign_hash(enum ks_slot slot, const uint8_t hash[32], uint8_t *der, size_t cap,
                 size_t *der_len) {
    uint8_t rs[64];
    NEED(slot);
    int rc = be->sign(slot, hash, rs);
    if (rc)
        return rc;
    *der_len = der_sig_from_raw(rs, der, cap);
    return *der_len ? 0 : -1;
}

int ks_ecdh(enum ks_slot slot, const uint8_t *peer, size_t peer_len, uint8_t secret[32]) {
    NEED(slot);
    return be->ecdh(slot, peer, peer_len, secret);
}

static int cert_sign(void *ctx, const uint8_t hash[32], uint8_t rs[64]) {
    return be->sign(*(const enum ks_slot *)ctx, hash, rs);
}

int ks_selfsign_cert(enum ks_slot slot, const char *subject_cn, uint8_t key_usage, uint8_t *der,
                     size_t cap, size_t *der_len) {
    uint8_t pub[65], serial[16];
    NEED(slot);
    int rc = be->pubkey(slot, pub);
    if (!rc)
        rc = tok_rng(NULL, serial, sizeof(serial));
    if (rc)
        return rc;
    serial[0] = (serial[0] & 0x7f) | 0x01;
    return cert_selfsign(subject_cn, pub, serial, key_usage, cert_sign, &slot, der, cap, der_len);
}

int ks_erase(enum ks_slot slot) {
    NEED(slot);
    return be->erase(slot);
}

int ks_master_hmac(const uint8_t *msg, size_t len, uint8_t out[32]) {
    return be ? be->master_hmac(msg, len, out) : KS_ERR_UNAVAILABLE;
}

int ks_master_rotate(void) { return be ? be->master_rotate() : KS_ERR_UNAVAILABLE; }
