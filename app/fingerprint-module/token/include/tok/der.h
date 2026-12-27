/*
 * Hand-written DER for the two structures the token produces.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Longest DER ECDSA-Sig-Value for P-256. */
#define DER_SIG_MAX 72

/* r||s -> ECDSA-Sig-Value. Returns the length, 0 if it does not fit. */
size_t der_sig_from_raw(const uint8_t rs[64], uint8_t *der, size_t cap);

/* Signs a SHA-256 hash with the certificate's own key; raw r||s out. */
typedef int (*cert_sign_fn)(void *ctx, const uint8_t hash[32], uint8_t rs[64]);

#define CERT_KU_DIGITAL_SIGNATURE 0x80
#define CERT_KU_KEY_AGREEMENT 0x08

/* Self-signed X.509 v3 certificate, subject = issuer = CN=<cn>. The key only
 * has to be able to sign, so it can live in a secure element. */
int cert_selfsign(const char *cn, const uint8_t pub[65], const uint8_t serial[16],
                  uint8_t key_usage, cert_sign_fn sign, void *ctx, uint8_t *der, size_t cap,
                  size_t *der_len);
