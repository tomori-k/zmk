/*
 * Minimal ATECC608 (A/B/C, I2C) driver: only what the keystore uses.
 *
 * Slot plan (written by atecc_provision, then locked for good):
 *   slot 0  PIV 9A          signs external hashes
 *   slot 1  PIV 9D          ECDH (clear output) and signs (its certificate)
 *   slot 2  FIDO2 master    ECDH only
 * All three are P-256 keys generated inside the chip, never readable, and
 * can be regenerated at any time. The other slots keep the factory settings.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ATECC_SERIAL_LEN 9
#define ATECC_KEY_SLOTS 3

enum atecc_state {
    ATECC_ABSENT = 0,    /* nothing answers */
    ATECC_UNPROVISIONED, /* factory state: configuration zone not locked */
    ATECC_HALF_LOCKED,   /* our configuration is locked, data zone is not yet */
    ATECC_READY,         /* our configuration, both zones locked */
    ATECC_FOREIGN,       /* locked with someone else's configuration */
};

const char *atecc_state_name(enum atecc_state s);

/* serial may be NULL. */
enum atecc_state atecc_probe(uint8_t serial[ATECC_SERIAL_LEN]);

/* IRREVERSIBLE: writes the slot plan and locks both zones. Only ever called
 * from an explicit user command. Continues after an interrupted attempt. */
int atecc_provision(void);

int atecc_genkey(uint8_t slot, uint8_t pub_xy[64]);
int atecc_pubkey(uint8_t slot, uint8_t pub_xy[64]);
int atecc_sign(uint8_t slot, const uint8_t hash[32], uint8_t rs[64]);
int atecc_ecdh(uint8_t slot, const uint8_t peer_xy[64], uint8_t secret[32]);
