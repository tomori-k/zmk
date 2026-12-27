/*
 * Long-term key slots. At boot the keystore uses an ATECC608 secure element
 * when one is fitted and set up, and the internal flash otherwise.
 *
 * All keys are NIST P-256.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum ks_slot {
    KS_PIV_9A = 0, /* PIV authentication: macOS login signature */
    KS_PIV_9D,     /* PIV key management: ECDH for the login keychain */
    KS_SLOT_COUNT,
};

/* The keys are in a secure element that does not answer (or is not the one
 * they were made in). Nothing may be generated in this state: that would
 * silently replace the user's identity. */
#define KS_ERR_UNAVAILABLE (-100)

/*
 * Chooses the backend. Rules:
 *   - keys already in the chip            -> chip; if it is missing, an error
 *   - keys already in flash               -> flash (see ks_use_se)
 *   - no keys yet, chip fitted and set up -> chip
 *   - no keys yet otherwise               -> flash
 * A chip in factory state is never changed here: see ks_se_provision.
 */
int ks_init(void);
/* "flash", "ATECC608" or "unavailable". */
const char *ks_backend_name(void);
/* State of the secure element as text, probed now. */
const char *ks_se_status(void);

/* IRREVERSIBLE for the chip: writes the slot plan and locks it. */
int ks_se_provision(void);
/* Move to the chip. The flash keys are erased, so the PIV identity and all
 * FIDO2 credentials change; the caller must run piv_regenerate() next. */
int ks_use_se(void);
/* Give up on a missing chip and start over in flash. Same consequences. */
int ks_use_flash(void);

bool ks_has_key(enum ks_slot slot);
int ks_generate(enum ks_slot slot);
/* Uncompressed point 04||X||Y (65 bytes). */
int ks_pubkey(enum ks_slot slot, uint8_t out[65]);
/* ECDSA over a 32-byte hash, DER encoded signature. */
int ks_sign_hash(enum ks_slot slot, const uint8_t hash[32], uint8_t *der, size_t cap,
                 size_t *der_len);
/* ECDH: X coordinate of d * peer. peer is an uncompressed point. */
int ks_ecdh(enum ks_slot slot, const uint8_t *peer, size_t peer_len, uint8_t secret[32]);
/* Self-signed X.509 certificate (DER) for the slot's key. */
int ks_selfsign_cert(enum ks_slot slot, const char *subject_cn, uint8_t key_usage, uint8_t *der,
                     size_t cap, size_t *der_len);
int ks_erase(enum ks_slot slot);

/*
 * HMAC-SHA256 keyed with a device secret. FIDO2 derives non-resident
 * credential keys from it.
 */
int ks_master_hmac(const uint8_t *msg, size_t len, uint8_t out[32]);
/* Replace the device secret with a new random one (FIDO reset). */
int ks_master_rotate(void);
