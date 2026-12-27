/*
 * The few crypto primitives the token core needs. Two implementations:
 *   src/crypto_mbedtls.c  Mbed TLS 3.x (ZMK's Zephyr 4.1, XIAO nRF52840)
 *   src/crypto_psa.c      PSA Crypto API (Mbed TLS 4 / Zephyr 4.5, nRF54LM20A)
 *
 * Private keys are raw 32-byte big-endian scalars, points are uncompressed
 * (04||X||Y), signatures are raw r||s. Every int function returns 0 on
 * success.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

int tc_sha1(const uint8_t *msg, size_t len, uint8_t out[20]);
/* SHA-256 over a || b (b may be NULL). */
int tc_sha256(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]);
int tc_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t out[32]);

int tc_p256_generate(uint8_t d[32]);
int tc_p256_pubkey(const uint8_t d[32], uint8_t pub[65]);
/* Deterministic ECDSA (RFC 6979): the nonce never comes from the RNG. */
int tc_p256_sign(const uint8_t d[32], const uint8_t hash[32], uint8_t rs[64]);
/* X coordinate of d * peer; rejects points that are not on the curve. */
int tc_p256_ecdh(const uint8_t d[32], const uint8_t *peer, size_t peer_len, uint8_t secret[32]);

/* memset that the compiler does not remove. */
void tc_wipe(void *p, size_t len);
