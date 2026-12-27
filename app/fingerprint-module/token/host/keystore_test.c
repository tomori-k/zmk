/*
 * Tests for the crypto backend, the certificate writer and the choice
 * between the flash and an ATECC608 (simulated, atecc_sim.c).
 *
 * SPDX-License-Identifier: MIT
 */
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tok/atecc608.h"
#include "tok/crypto.h"
#include "tok/der.h"
#include "tok/keystore.h"
#include "tok/piv.h"
#include "tok/port.h"

static int failures;
#define CHECK(cond, ...)                                                                           \
    do {                                                                                           \
        bool ok_ = (cond);                                                                         \
        printf("%s ", ok_ ? "ok  " : "FAIL");                                                      \
        printf(__VA_ARGS__);                                                                       \
        printf("\n");                                                                              \
        failures += !ok_;                                                                          \
    } while (0)

static void hex(const char *s, uint8_t *out) {
    for (; *s; s += 2)
        sscanf(s, "%2hhx", out++);
}

static void test_vectors(void) {
    uint8_t d[32], pub[65], want[65], h[32], rs[64], z[32], out[32];
    /* RFC 6979 A.2.5, P-256 / SHA-256, message "sample" */
    hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", d);
    hex("0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        want);
    CHECK(tc_p256_pubkey(d, pub) == 0 && !memcmp(pub, want, 65), "public key (RFC 6979 A.2.5)");
    tc_sha256((const uint8_t *)"sam", 3, (const uint8_t *)"ple", 3, h);
    hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        want);
    CHECK(tc_p256_sign(d, h, rs) == 0 && !memcmp(rs, want, 64),
          "deterministic ECDSA (RFC 6979 A.2.5)");
    /* RFC 5903 8.1 */
    hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433", d);
    hex("04D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63"
        "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
        pub);
    hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE", want);
    CHECK(tc_p256_ecdh(d, pub, 65, z) == 0 && !memcmp(z, want, 32), "ECDH (RFC 5903 8.1)");
    pub[64] ^= 1;
    CHECK(tc_p256_ecdh(d, pub, 65, z) != 0, "ECDH refuses a point off the curve");
    memset(d, 0, 32);
    CHECK(tc_p256_pubkey(d, pub) != 0, "zero is refused as a private key");
    /* RFC 4231 has no 32-byte key; check against OpenSSL */
    uint8_t key[32], ref[32];
    tok_rng(NULL, key, 32);
    size_t n = 0;
    EVP_PKEY *mk = EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, NULL, key, 32);
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    EVP_DigestSignInit(mc, NULL, EVP_sha256(), NULL, mk);
    n = 32;
    EVP_DigestSign(mc, ref, &n, (const uint8_t *)"hello", 5);
    CHECK(tc_hmac_sha256(key, (const uint8_t *)"hello", 5, out) == 0 && !memcmp(out, ref, 32),
          "HMAC-SHA256 agrees with OpenSSL");
    EVP_MD_CTX_free(mc);
    EVP_PKEY_free(mk);
    uint8_t s1[20];
    hex("a9993e364706816aba3e25717850c26c9cd0d89d", want);
    CHECK(tc_sha1((const uint8_t *)"abc", 3, s1) == 0 && !memcmp(s1, want, 20), "SHA-1");
}

static void test_der(void) {
    /* Every leading-zero / high-bit case must come out as strict DER. */
    int bad = 0;
    for (int i = 0; i < 4096; i++) {
        uint8_t rs[64], der[DER_SIG_MAX];
        tok_rng(NULL, rs, 64);
        for (int h = 0; h < 2; h++) {
            int z = (i >> (h * 3)) & 7;
            memset(rs + 32 * h, 0, z);
            if (z < 32 && (i & 64))
                rs[32 * h + z] |= 0x80;
            rs[32 * h + 31] |= 1;
        }
        size_t n = der_sig_from_raw(rs, der, sizeof(der));
        const unsigned char *p = der;
        ECDSA_SIG *sig = d2i_ECDSA_SIG(NULL, &p, (long)n);
        uint8_t back[64], *re = NULL;
        if (!sig || p != der + n || BN_bn2binpad(ECDSA_SIG_get0_r(sig), back, 32) != 32 ||
            BN_bn2binpad(ECDSA_SIG_get0_s(sig), back + 32, 32) != 32 || memcmp(back, rs, 64) ||
            i2d_ECDSA_SIG(sig, &re) != (int)n || memcmp(re, der, n)) {
            bad++;
        }
        OPENSSL_free(re);
        ECDSA_SIG_free(sig);
    }
    CHECK(bad == 0, "4096 signatures: strict DER, same as OpenSSL's encoding");
}

/* Certificate parses, verifies with its own key, and that key is the slot's. */
static bool cert_ok(enum ks_slot slot, uint8_t ku, uint32_t want_ku) {
    uint8_t der[900], pub[65], pt[65];
    size_t n = 0;
    if (ks_selfsign_cert(slot, "FPKey #ABCDEF", ku, der, sizeof(der), &n))
        return false;
    const unsigned char *p = der;
    X509 *x = d2i_X509(NULL, &p, (long)n);
    if (!x || p != der + n)
        return false;
    EVP_PKEY *k = X509_get0_pubkey(x);
    size_t pn = 0;
    char cn[64] = "";
    X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_commonName, cn, sizeof(cn));
    bool ok = X509_verify(x, k) == 1 && ks_pubkey(slot, pub) == 0 &&
              EVP_PKEY_get_octet_string_param(k, "pub", pt, sizeof(pt), &pn) == 1 && pn == 65 &&
              !memcmp(pt, pub, 65) && !strcmp(cn, "FPKey #ABCDEF") &&
              X509_get_version(x) == X509_VERSION_3 && X509_get_key_usage(x) == want_ku &&
              X509_cmp_current_time(X509_get0_notBefore(x)) < 0 &&
              X509_cmp_current_time(X509_get0_notAfter(x)) > 0 &&
              !(X509_get_extension_flags(x) & (EXFLAG_CA | EXFLAG_INVALID));
    X509_free(x);
    return ok;
}

static bool keys_work(void) {
    uint8_t peer[32], peer_pub[65], pub[65], z1[32], z2[32], m1[32], m2[32];
    if (tc_p256_generate(peer) || tc_p256_pubkey(peer, peer_pub))
        return false;
    if (ks_pubkey(KS_PIV_9D, pub))
        return false;
    if (ks_ecdh(KS_PIV_9D, peer_pub, 65, z1) || tc_p256_ecdh(peer, pub, 65, z2))
        return false;
    if (memcmp(z1, z2, 32))
        return false;
    if (ks_master_hmac((const uint8_t *)"x", 1, m1) || ks_master_hmac((const uint8_t *)"x", 1, m2))
        return false;
    return !memcmp(m1, m2, 32) &&
           cert_ok(KS_PIV_9A, CERT_KU_DIGITAL_SIGNATURE, KU_DIGITAL_SIGNATURE) &&
           cert_ok(KS_PIV_9D, CERT_KU_DIGITAL_SIGNATURE | CERT_KU_KEY_AGREEMENT,
                   KU_DIGITAL_SIGNATURE | KU_KEY_AGREEMENT);
}

static bool backend_is(const char *n) { return !strcmp(ks_backend_name(), n); }

int main(void) {
    char dir[] = "/tmp/ks-test-XXXXXX", chip[64], chip2[64], name[32];
    uint8_t m1[32], m2[32], x[32];
    if (!mkdtemp(dir))
        return 1;
    setenv("TOK_STORE", dir, 1);
    snprintf(chip, sizeof(chip), "%s/chip", dir);
    snprintf(chip2, sizeof(chip2), "%s/chip2", dir);
    unsetenv("TOK_ATECC");

    test_vectors();
    test_der();

    CHECK(ks_init() == 0 && backend_is("flash"), "no chip: flash");
    CHECK(piv_init() == 0 && piv_has_identity(), "identity made in flash");
    CHECK(keys_work(), "flash keys: signature, certificate, ECDH, FIDO2 secret");
    strcpy(name, piv_identity_name());
    ks_master_hmac((const uint8_t *)"x", 1, m1);

    setenv("TOK_ATECC", chip, 1);
    CHECK(ks_init() == 0 && backend_is("flash") && atecc_probe(NULL) == ATECC_UNPROVISIONED,
          "factory-fresh chip: still flash, chip untouched");
    CHECK(ks_use_se() != 0 && backend_is("flash"), "an unprepared chip cannot be selected");
    CHECK(ks_se_provision() == 0 && atecc_probe(NULL) == ATECC_READY, "chip set up and locked");
    CHECK(ks_se_provision() == 0, "setting up twice is harmless");
    CHECK(ks_init() == 0 && backend_is("flash") && piv_init() == 0 &&
              !strcmp(name, piv_identity_name()),
          "ready chip, keys in flash: existing identity is kept");

    CHECK(ks_use_se() == 0 && backend_is("ATECC608") && piv_regenerate() == 0, "moved to the chip");
    CHECK(keys_work(), "chip keys: signature, certificate, ECDH, FIDO2 secret");
    CHECK(tok_store_read("ks/9a", x, 32) == 0 && tok_store_read("ks/9d", x, 32) == 0 &&
              tok_store_read("ks/master", x, 32) == 0,
          "no private key left in flash");
    CHECK(strcmp(name, piv_identity_name()) != 0, "new identity");
    strcpy(name, piv_identity_name());
    ks_master_hmac((const uint8_t *)"x", 1, m2);
    CHECK(memcmp(m1, m2, 32) != 0, "new FIDO2 secret");

    CHECK(ks_init() == 0 && backend_is("ATECC608") && piv_init() == 0 &&
              !strcmp(name, piv_identity_name()),
          "after a restart: chip, same identity");
    ks_master_hmac((const uint8_t *)"x", 1, m1);
    CHECK(memcmp(m1, m2, 32) == 0, "after a restart: same FIDO2 secret");
    CHECK(ks_master_rotate() == 0 && ks_master_hmac((const uint8_t *)"x", 1, m1) == 0 &&
              memcmp(m1, m2, 32) != 0,
          "FIDO2 reset changes the secret");

    unsetenv("TOK_ATECC");
    CHECK(ks_init() == KS_ERR_UNAVAILABLE && backend_is("unavailable"), "chip gone: error");
    CHECK(piv_init() != 0 && !piv_has_identity() && piv_regenerate() != 0 &&
              tok_store_read("ks/9a", x, 32) == 0 &&
              ks_master_hmac((const uint8_t *)"x", 1, m1) != 0,
          "chip gone: nothing is generated in flash");
    setenv("TOK_ATECC", chip2, 1);
    CHECK(ks_se_provision() == 0 && ks_init() == KS_ERR_UNAVAILABLE, "another chip: error");
    setenv("TOK_ATECC", chip, 1);
    CHECK(ks_init() == 0 && piv_init() == 0 && !strcmp(name, piv_identity_name()),
          "original chip back: identity intact");
    CHECK(ks_use_flash() == 0 && piv_regenerate() == 0 && keys_work() && backend_is("flash"),
          "explicit return to flash");

    /* First start with a prepared chip goes straight to the chip. */
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -f %s/ks_* %s/piv_*", dir, dir);
    if (system(cmd))
        return 1;
    CHECK(ks_init() == 0 && backend_is("ATECC608") && piv_init() == 0 && keys_work(),
          "first start with a prepared chip: chip");

    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd))
        return 1;
    printf("%s: %d failure(s)\n", failures ? "FAILED" : "PASSED", failures);
    return failures != 0;
}
