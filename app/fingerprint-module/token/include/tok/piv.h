/*
 * PIV applet (NIST SP 800-73-4 subset) for macOS smart-card login.
 * Ported from OpenHanko's piv.c (MIT, Copyright (c) 2026 Zimeng Xiong,
 * Copyright (c) 2026 OpenHanko), standard mode only.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Loads the identity, generating keys and certificates on first use. */
int piv_init(void);
/* Erases both keys and certificates and generates new ones. */
int piv_regenerate(void);
bool piv_has_identity(void);
/* "FPKey #A1B2C3": the name macOS shows; tail of SHA-1 of the 9A public key. */
const char *piv_identity_name(void);

/* A fingerprint matched and the keyboard typed `pin` (ASCII digits, <= 8):
 * only that code is accepted by VERIFY for this match. */
void piv_note_user_presence(const uint8_t *pin, size_t len);
/* No finger enrolled: GENERAL AUTHENTICATE answers 6985 instead of 6982. */
void piv_set_setup_incomplete(bool incomplete);

/* Card power-on/off from the reader: drops PIN state and pending chains. */
void piv_reset_session(void);

/* Diagnostics */
struct piv_stats {
    uint32_t apdus;
    uint32_t verifies;
    int last_verify_pin_len; /* -1: VERIFY without data (status query) */
    uint32_t signatures;
    uint32_t ecdh;
    uint32_t refused;
};
void piv_get_stats(struct piv_stats *out);

/* One APDU in, response (data + SW1 SW2) out. Returns false only on internal error. */
bool piv_handle_apdu(const uint8_t *apdu, size_t apdu_len, uint8_t *response,
                     size_t *response_len, size_t response_cap);
