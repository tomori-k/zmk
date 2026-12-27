/*
 * Where the keystore keeps its keys. keystore.c picks one backend at boot;
 * everything else goes through keystore.h.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "tok/keystore.h"

struct ks_backend {
    const char *name;
    bool (*has_key)(enum ks_slot slot);
    int (*generate)(enum ks_slot slot);
    int (*pubkey)(enum ks_slot slot, uint8_t pub[65]);
    int (*sign)(enum ks_slot slot, const uint8_t hash[32], uint8_t rs[64]);
    int (*ecdh)(enum ks_slot slot, const uint8_t *peer, size_t peer_len, uint8_t secret[32]);
    int (*erase)(enum ks_slot slot);
    int (*master_hmac)(const uint8_t *msg, size_t len, uint8_t out[32]);
    int (*master_rotate)(void);
};

extern const struct ks_backend ks_flash_backend; /* keystore_sw.c */
extern const struct ks_backend ks_se_backend;    /* keystore_se.c */

/* Forget the cached public keys and FIDO2 secret (keystore_se.c). */
void ks_se_reset_cache(void);
