/*
 * DER writers: ECDSA signature and a self-signed certificate. The layout
 * matches what Mbed TLS 3's x509write produced in earlier versions of this
 * firmware (which macOS accepts): CN as UTF8String, UTCTime validity,
 * basicConstraints CA:FALSE, critical keyUsage.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdbool.h>
#include <string.h>

#include "tok/crypto.h"
#include "tok/der.h"

#define CERT_NOT_BEFORE "200101000000Z"
#define CERT_NOT_AFTER "450101000000Z"
#define CN_MAX 64

/* Written front to back; a constructed value reserves its header with
 * w_open() and w_close() fills in the length. */
struct w {
    uint8_t *p;
    size_t cap, len;
    bool bad;
};

static void w_bytes(struct w *w, const void *d, size_t n) {
    if (w->bad || n > w->cap - w->len) {
        w->bad = true;
        return;
    }
    memcpy(w->p + w->len, d, n);
    w->len += n;
}

static void w_u8(struct w *w, uint8_t v) { w_bytes(w, &v, 1); }

/* Returns the offset of the contents. One length byte is reserved; w_close()
 * moves the contents when the length needs more. */
static size_t w_open(struct w *w, uint8_t tag) {
    w_u8(w, tag);
    w_u8(w, 0);
    return w->len;
}

static void w_close(struct w *w, size_t start) {
    if (w->bad)
        return;
    size_t n = w->len - start;
    size_t extra = n < 0x80 ? 0 : (n <= 0xff ? 1 : 2);
    if (extra > w->cap - w->len || n > 0xffff) {
        w->bad = true;
        return;
    }
    memmove(w->p + start + extra, w->p + start, n);
    w->len += extra;
    if (extra == 0) {
        w->p[start - 1] = (uint8_t)n;
    } else if (extra == 1) {
        w->p[start - 1] = 0x81;
        w->p[start] = (uint8_t)n;
    } else {
        w->p[start - 1] = 0x82;
        w->p[start] = (uint8_t)(n >> 8);
        w->p[start + 1] = (uint8_t)n;
    }
}

static void w_tlv(struct w *w, uint8_t tag, const void *d, size_t n) {
    size_t s = w_open(w, tag);
    w_bytes(w, d, n);
    w_close(w, s);
}

/* Unsigned big-endian integer: strip leading zeros, keep it positive. */
static void w_uint(struct w *w, const uint8_t *v, size_t n) {
    while (n > 1 && v[0] == 0) {
        v++;
        n--;
    }
    size_t s = w_open(w, 0x02);
    if (v[0] & 0x80)
        w_u8(w, 0);
    w_bytes(w, v, n);
    w_close(w, s);
}

size_t der_sig_from_raw(const uint8_t rs[64], uint8_t *der, size_t cap) {
    struct w w = {.p = der, .cap = cap};
    size_t s = w_open(&w, 0x30);
    w_uint(&w, rs, 32);
    w_uint(&w, rs + 32, 32);
    w_close(&w, s);
    return w.bad ? 0 : w.len;
}

static void w_name(struct w *w, const char *cn, size_t cn_len) {
    static const uint8_t oid_cn[] = {0x06, 0x03, 0x55, 0x04, 0x03};
    size_t rdn = w_open(w, 0x30), set = w_open(w, 0x31), atv = w_open(w, 0x30);
    w_bytes(w, oid_cn, sizeof(oid_cn));
    w_tlv(w, 0x0c, cn, cn_len);
    w_close(w, atv);
    w_close(w, set);
    w_close(w, rdn);
}

int cert_selfsign(const char *cn, const uint8_t pub[65], const uint8_t serial[16],
                  uint8_t key_usage, cert_sign_fn sign, void *ctx, uint8_t *der, size_t cap,
                  size_t *der_len) {
    static const uint8_t version3[] = {0xa0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t alg_ecdsa_sha256[] = {0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
                                               0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
    static const uint8_t alg_p256[] = {0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                                       0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                                       0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
    static const uint8_t ext_basic_constraints[] = {0x30, 0x09, 0x06, 0x03, 0x55, 0x1d,
                                                    0x13, 0x04, 0x02, 0x30, 0x00};
    static const uint8_t ext_key_usage_head[] = {0x06, 0x03, 0x55, 0x1d,
                                                 0x0f, 0x01, 0x01, 0xff, /* critical */
                                                 0x04, 0x04};
    size_t cn_len = strlen(cn);
    if (cn_len == 0 || cn_len > CN_MAX || key_usage == 0)
        return -1;

    struct w w = {.p = der, .cap = cap};
    size_t cert = w_open(&w, 0x30);
    size_t tbs_at = w.len;
    size_t tbs = w_open(&w, 0x30);
    w_bytes(&w, version3, sizeof(version3));
    w_uint(&w, serial, 16);
    w_bytes(&w, alg_ecdsa_sha256, sizeof(alg_ecdsa_sha256));
    w_name(&w, cn, cn_len);
    size_t validity = w_open(&w, 0x30);
    w_tlv(&w, 0x17, CERT_NOT_BEFORE, sizeof(CERT_NOT_BEFORE) - 1);
    w_tlv(&w, 0x17, CERT_NOT_AFTER, sizeof(CERT_NOT_AFTER) - 1);
    w_close(&w, validity);
    w_name(&w, cn, cn_len);
    size_t spki = w_open(&w, 0x30);
    w_bytes(&w, alg_p256, sizeof(alg_p256));
    size_t bits = w_open(&w, 0x03);
    w_u8(&w, 0);
    w_bytes(&w, pub, 65);
    w_close(&w, bits);
    w_close(&w, spki);
    size_t exts = w_open(&w, 0xa3), seq = w_open(&w, 0x30);
    w_bytes(&w, ext_basic_constraints, sizeof(ext_basic_constraints));
    size_t ku = w_open(&w, 0x30);
    w_bytes(&w, ext_key_usage_head, sizeof(ext_key_usage_head));
    uint8_t unused = 0;
    while (!(key_usage & (1u << unused)))
        unused++;
    const uint8_t ku_bits[] = {0x03, 0x02, unused, key_usage};
    w_bytes(&w, ku_bits, sizeof(ku_bits));
    w_close(&w, ku);
    w_close(&w, seq);
    w_close(&w, exts);
    w_close(&w, tbs);
    if (w.bad)
        return -1;

    uint8_t hash[32], rs[64], sig[DER_SIG_MAX];
    int rc = tc_sha256(der + tbs_at, w.len - tbs_at, NULL, 0, hash);
    if (!rc)
        rc = sign(ctx, hash, rs);
    if (rc)
        return rc;
    size_t sig_len = der_sig_from_raw(rs, sig, sizeof(sig));
    w_bytes(&w, alg_ecdsa_sha256, sizeof(alg_ecdsa_sha256));
    size_t sb = w_open(&w, 0x03);
    w_u8(&w, 0);
    w_bytes(&w, sig, sig_len);
    w_close(&w, sb);
    w_close(&w, cert);
    if (w.bad || sig_len == 0)
        return -1;
    *der_len = w.len;
    return 0;
}
