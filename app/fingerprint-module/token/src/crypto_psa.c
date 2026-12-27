/*
 * tok/crypto.h on the PSA Crypto API.
 *
 * SPDX-License-Identifier: MIT
 */
#include "tok/crypto.h"

#include <psa/crypto.h>

static psa_status_t ready(void) { return psa_crypto_init(); /* idempotent */ }

static int hash1(psa_algorithm_t alg, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
                 uint8_t *out, size_t out_len) {
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    size_t n = 0;
    psa_status_t st = ready();
    if (!st)
        st = psa_hash_setup(&op, alg);
    if (!st)
        st = psa_hash_update(&op, a, alen);
    if (!st && blen)
        st = psa_hash_update(&op, b, blen);
    if (!st)
        st = psa_hash_finish(&op, out, out_len, &n);
    if (st)
        psa_hash_abort(&op);
    return st ? (int)st : (n == out_len ? 0 : -1);
}

int tc_sha1(const uint8_t *msg, size_t len, uint8_t out[20]) {
    return hash1(PSA_ALG_SHA_1, msg, len, NULL, 0, out, 20);
}

int tc_sha256(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]) {
    return hash1(PSA_ALG_SHA_256, a, alen, b, blen, out, 32);
}

int tc_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t out[32]) {
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = 0;
    size_t n = 0;
    psa_set_key_type(&at, PSA_KEY_TYPE_HMAC);
    psa_set_key_algorithm(&at, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_status_t st = ready();
    if (!st)
        st = psa_import_key(&at, key, 32, &id);
    if (!st)
        st = psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), msg, len, out, 32, &n);
    psa_destroy_key(id);
    return st ? (int)st : (n == 32 ? 0 : -1);
}

static psa_status_t import_p256(const uint8_t d[32], psa_algorithm_t alg, psa_key_usage_t usage,
                                psa_key_id_t *id) {
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&at, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&at, 256);
    psa_set_key_algorithm(&at, alg);
    psa_set_key_usage_flags(&at, usage);
    psa_status_t st = ready();
    return st ? st : psa_import_key(&at, d, 32, id);
}

int tc_p256_generate(uint8_t d[32]) {
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = 0;
    size_t n = 0;
    psa_set_key_type(&at, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&at, 256);
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_EXPORT);
    psa_status_t st = ready();
    if (!st)
        st = psa_generate_key(&at, &id);
    if (!st)
        st = psa_export_key(id, d, 32, &n);
    psa_destroy_key(id);
    return st ? (int)st : (n == 32 ? 0 : -1);
}

int tc_p256_pubkey(const uint8_t d[32], uint8_t pub[65]) {
    psa_key_id_t id = 0;
    size_t n = 0;
    psa_status_t st = import_p256(d, PSA_ALG_NONE, PSA_KEY_USAGE_EXPORT, &id);
    if (!st)
        st = psa_export_public_key(id, pub, 65, &n);
    psa_destroy_key(id);
    return st ? (int)st : (n == 65 ? 0 : -1);
}

int tc_p256_sign(const uint8_t d[32], const uint8_t hash[32], uint8_t rs[64]) {
    const psa_algorithm_t alg = PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256);
    psa_key_id_t id = 0;
    size_t n = 0;
    psa_status_t st = import_p256(d, alg, PSA_KEY_USAGE_SIGN_HASH, &id);
    if (!st)
        st = psa_sign_hash(id, alg, hash, 32, rs, 64, &n);
    psa_destroy_key(id);
    return st ? (int)st : (n == 64 ? 0 : -1);
}

int tc_p256_ecdh(const uint8_t d[32], const uint8_t *peer, size_t peer_len, uint8_t secret[32]) {
    psa_key_id_t id = 0;
    size_t n = 0;
    psa_status_t st = import_p256(d, PSA_ALG_ECDH, PSA_KEY_USAGE_DERIVE, &id);
    /* The peer point is validated (on the curve) by the import inside. */
    if (!st)
        st = psa_raw_key_agreement(PSA_ALG_ECDH, id, peer, peer_len, secret, 32, &n);
    psa_destroy_key(id);
    return st ? (int)st : (n == 32 ? 0 : -1);
}

void tc_wipe(void *p, size_t len) {
    volatile uint8_t *v = p;
    while (len--)
        *v++ = 0;
}
