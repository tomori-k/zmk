/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* port_zephyr.c */
bool token_uv_waiting(void);
void token_uv_matched(void);

/* token_main.c */
bool token_finger_enrolled(void);
int token_piv_apdu(const uint8_t *apdu, size_t len, uint8_t *resp, size_t *resp_len, size_t cap);
void token_piv_card_reset(void);
bool token_ready(void);

/* usb_fido.c */
int token_fido_init(void);

/* usb_ccid.c */
void token_ccid_stats(uint32_t *waits, uint32_t *errors);
