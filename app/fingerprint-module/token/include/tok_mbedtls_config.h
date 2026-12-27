/*
 * mbedTLS 3.6 configuration for the token core. Used both by the Linux test
 * harness and by Zephyr (CONFIG_MBEDTLS_CFG_FILE="tok_mbedtls_config.h").
 * Based on the trimmed configuration in OpenHanko (MIT), P-256 only.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_NO_PLATFORM_ENTROPY

#define MBEDTLS_BIGNUM_C
#define MBEDTLS_OID_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C

#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA224_C
/* SHA-1 only to name keys the way macOS does (kSecAttrApplicationLabel). */
#define MBEDTLS_SHA1_C

#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_PK_WRITE_C

#define MBEDTLS_ECP_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM

/* RFC 6979: the ECDSA nonce never comes from the RNG. Not optional. */
#define MBEDTLS_ECDSA_DETERMINISTIC
#define MBEDTLS_HMAC_DRBG_C

/* Self-signed certificates written on the device. */
#define MBEDTLS_X509_CREATE_C
#define MBEDTLS_X509_CRT_WRITE_C

/* CTAP2 clientPIN / hmac-secret later. */
#define MBEDTLS_AES_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_CIPHER_MODE_CBC

#define MBEDTLS_ERROR_C
