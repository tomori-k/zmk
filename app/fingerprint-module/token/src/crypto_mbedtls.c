/*
 * tok/crypto.h on Mbed TLS 3.x.
 *
 * SPDX-License-Identifier: MIT
 */
#include "tok/crypto.h"

#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"

#include "tok/port.h"

int tc_sha1(const uint8_t *msg, size_t len, uint8_t out[20]) { return mbedtls_sha1(msg, len, out); }

int tc_sha256(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]) {
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    int rc = mbedtls_sha256_starts(&c, 0);
    if (!rc)
        rc = mbedtls_sha256_update(&c, a, alen);
    if (!rc && blen)
        rc = mbedtls_sha256_update(&c, b, blen);
    if (!rc)
        rc = mbedtls_sha256_finish(&c, out);
    mbedtls_sha256_free(&c);
    return rc;
}

int tc_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t out[32]) {
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, 32, msg, len, out);
}

int tc_p256_generate(uint8_t d[32]) {
    mbedtls_ecp_keypair kp;
    size_t n = 0;
    mbedtls_ecp_keypair_init(&kp);
    int rc = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &kp, tok_rng, NULL);
    if (!rc)
        rc = mbedtls_ecp_write_key_ext(&kp, &n, d, 32);
    if (!rc && n != 32)
        rc = -1;
    mbedtls_ecp_keypair_free(&kp);
    return rc;
}

int tc_p256_pubkey(const uint8_t d[32], uint8_t pub[65]) {
    mbedtls_ecp_keypair kp;
    size_t n = 0;
    mbedtls_ecp_keypair_init(&kp);
    int rc = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &kp, d, 32);
    if (!rc)
        rc = mbedtls_ecp_keypair_calc_public(&kp, tok_rng, NULL);
    if (!rc)
        rc = mbedtls_ecp_write_public_key(&kp, MBEDTLS_ECP_PF_UNCOMPRESSED, &n, pub, 65);
    if (!rc && n != 65)
        rc = -1;
    mbedtls_ecp_keypair_free(&kp);
    return rc;
}

int tc_p256_sign(const uint8_t d[32], const uint8_t hash[32], uint8_t rs[64]) {
    mbedtls_ecp_group grp;
    mbedtls_mpi k, r, s;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    int rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (!rc)
        rc = mbedtls_mpi_read_binary(&k, d, 32);
    if (!rc)
        rc = mbedtls_ecp_check_privkey(&grp, &k);
    if (!rc) {
        rc = mbedtls_ecdsa_sign_det_ext(&grp, &r, &s, &k, hash, 32, MBEDTLS_MD_SHA256, tok_rng,
                                        NULL);
    }
    if (!rc)
        rc = mbedtls_mpi_write_binary(&r, rs, 32);
    if (!rc)
        rc = mbedtls_mpi_write_binary(&s, rs + 32, 32);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&k);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

int tc_p256_ecdh(const uint8_t d[32], const uint8_t *peer_bytes, size_t peer_len,
                 uint8_t secret[32]) {
    mbedtls_ecp_group grp;
    mbedtls_mpi k, z;
    mbedtls_ecp_point peer;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&peer);
    int rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (!rc)
        rc = mbedtls_mpi_read_binary(&k, d, 32);
    if (!rc)
        rc = mbedtls_ecp_check_privkey(&grp, &k);
    if (!rc)
        rc = mbedtls_ecp_point_read_binary(&grp, &peer, peer_bytes, peer_len);
    if (!rc)
        rc = mbedtls_ecp_check_pubkey(&grp, &peer);
    if (!rc)
        rc = mbedtls_ecdh_compute_shared(&grp, &z, &peer, &k, tok_rng, NULL);
    if (!rc)
        rc = mbedtls_mpi_write_binary(&z, secret, 32);
    mbedtls_ecp_point_free(&peer);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&k);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

void tc_wipe(void *p, size_t len) { mbedtls_platform_zeroize(p, len); }
