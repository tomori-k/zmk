/*
 * Drives the CTAPHID + CTAP2 code in-process through libfido2 (custom I/O
 * functions instead of a HID device) and checks every response with
 * libfido2's own verification.
 *
 * SPDX-License-Identifier: MIT
 */
#include <fido.h>
#include <fido/es256.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tok/ctap.h"
#include "tok/keystore.h"

/* ---- in-process HID transport ---- */
#define QMAX 512
static uint8_t q[QMAX][64];
static int qh, qt;
static void send_report(const uint8_t r[64]) {
    memcpy(q[qt], r, 64);
    qt = (qt + 1) % QMAX;
}
static void *io_open(const char *path) {
    (void)path;
    return (void *)1;
}
static void io_close(void *h) { (void)h; }
static int io_read(void *h, unsigned char *buf, size_t len, int ms) {
    (void)h;
    (void)ms;
    if (qh == qt)
        return -1;
    size_t n = len < 64 ? len : 64;
    memcpy(buf, q[qh], n);
    qh = (qh + 1) % QMAX;
    return (int)n;
}
static int io_write(void *h, const unsigned char *buf, size_t len) {
    (void)h;
    uint8_t r[64] = {0};
    /* buf[0] is the report id */
    memcpy(r, buf + 1, len - 1 < 64 ? len - 1 : 64);
    ctaphid_handle_report(r);
    return (int)len;
}

static int failures;
#define CHECK(cond, ...)                                                                           \
    do {                                                                                           \
        if (cond) {                                                                                \
            printf("ok   ");                                                                       \
        } else {                                                                                   \
            printf("FAIL ");                                                                       \
            failures++;                                                                            \
        }                                                                                          \
        printf(__VA_ARGS__);                                                                       \
        printf("\n");                                                                              \
    } while (0)

static fido_dev_t *open_dev(void) {
    fido_dev_t *d = fido_dev_new();
    fido_dev_io_t io = {io_open, io_close, io_read, io_write};
    fido_dev_set_io_functions(d, &io);
    int rc = fido_dev_open(d, "virtual");
    if (rc != FIDO_OK) {
        printf("open failed: %s\n", fido_strerr(rc));
        exit(1);
    }
    return d;
}

static unsigned char cdh[32];

static int make(fido_dev_t *d, const char *rp, const char *uid, bool rk, fido_cred_t **out,
                const unsigned char *ex_ptr, size_t ex_len) {
    fido_cred_t *c = fido_cred_new();
    fido_cred_set_type(c, COSE_ES256);
    fido_cred_set_clientdata_hash(c, cdh, sizeof(cdh));
    fido_cred_set_rp(c, rp, "Test RP");
    fido_cred_set_user(c, (const unsigned char *)uid, strlen(uid), uid, "Display", NULL);
    fido_cred_set_rk(c, rk ? FIDO_OPT_TRUE : FIDO_OPT_OMIT);
    fido_cred_set_uv(c, FIDO_OPT_TRUE);
    if (ex_ptr)
        fido_cred_exclude(c, ex_ptr, ex_len);
    int rc = fido_dev_make_cred(d, c, NULL);
    *out = c;
    return rc;
}

static int verify_assert(fido_assert_t *a, size_t idx, const fido_cred_t *c) {
    es256_pk_t *pk = es256_pk_new();
    es256_pk_from_ptr(pk, fido_cred_pubkey_ptr(c), fido_cred_pubkey_len(c));
    int rc = fido_assert_verify(a, idx, COSE_ES256, pk);
    es256_pk_free(&pk);
    return rc;
}

static fido_assert_t *assert_new(const char *rp) {
    fido_assert_t *a = fido_assert_new();
    fido_assert_set_rp(a, rp);
    fido_assert_set_clientdata_hash(a, cdh, sizeof(cdh));
    fido_assert_set_uv(a, FIDO_OPT_TRUE);
    return a;
}

int main(void) {
    fido_init(getenv("FIDO_DEBUG") ? FIDO_DEBUG : 0);
    ctaphid_init(send_report);
    if (ks_init())
        return 1;
    ctap2_init();
    memset(cdh, 0x5a, sizeof(cdh));
    fido_dev_t *d = open_dev();
    int rc;

    CHECK(fido_dev_is_fido2(d), "device answers CTAPHID INIT as FIDO2");
    fido_cbor_info_t *ci = fido_cbor_info_new();
    rc = fido_dev_get_cbor_info(d, ci);
    CHECK(rc == FIDO_OK, "getInfo: %s", fido_strerr(rc));
    char **ver = fido_cbor_info_versions_ptr(ci);
    CHECK(fido_cbor_info_versions_len(ci) == 1 && !strcmp(ver[0], "FIDO_2_0"),
          "versions = FIDO_2_0");
    char **on = fido_cbor_info_options_name_ptr(ci);
    const bool *ov = fido_cbor_info_options_value_ptr(ci);
    bool uv = false, rk = false;
    for (size_t i = 0; i < fido_cbor_info_options_len(ci); i++) {
        if (!strcmp(on[i], "uv"))
            uv = ov[i];
        if (!strcmp(on[i], "rk"))
            rk = ov[i];
    }
    CHECK(uv && rk, "options uv=true rk=true");
    fido_cbor_info_free(&ci);

    /* 1. non-resident credential, self attestation */
    fido_cred_t *c1;
    rc = make(d, "example.com", "alice", false, &c1, NULL, 0);
    CHECK(rc == FIDO_OK, "makeCredential (non-resident): %s", fido_strerr(rc));
    rc = fido_cred_verify_self(c1);
    CHECK(rc == FIDO_OK, "packed self attestation verifies: %s", fido_strerr(rc));
    CHECK(fido_cred_flags(c1) == (0x01 | 0x04 | 0x40), "flags UP|UV|AT (0x%02x)",
          fido_cred_flags(c1));

    /* 2. assertion with allowList */
    fido_assert_t *a = assert_new("example.com");
    fido_assert_allow_cred(a, fido_cred_id_ptr(c1), fido_cred_id_len(c1));
    rc = fido_dev_get_assert(d, a, NULL);
    CHECK(rc == FIDO_OK, "getAssertion with allowList: %s", fido_strerr(rc));
    if (rc == FIDO_OK) {
        CHECK(verify_assert(a, 0, c1) == FIDO_OK, "assertion signature verifies");
        CHECK(fido_assert_flags(a, 0) == 0x05, "assertion flags UP|UV (0x%02x)",
              fido_assert_flags(a, 0));
    }
    uint32_t ctr1 = rc == FIDO_OK ? fido_assert_sigcount(a, 0) : 0;
    fido_assert_free(&a);

    /* 3. same credential is not valid for another RP */
    a = assert_new("evil.example");
    fido_assert_allow_cred(a, fido_cred_id_ptr(c1), fido_cred_id_len(c1));
    rc = fido_dev_get_assert(d, a, NULL);
    CHECK(rc == FIDO_ERR_NO_CREDENTIALS, "credential rejected for another RP: %s", fido_strerr(rc));
    fido_assert_free(&a);

    /* 4. excludeList */
    fido_cred_t *cx;
    rc = make(d, "example.com", "alice", false, &cx, fido_cred_id_ptr(c1), fido_cred_id_len(c1));
    CHECK(rc == FIDO_ERR_CREDENTIAL_EXCLUDED, "excludeList honoured: %s", fido_strerr(rc));
    fido_cred_free(&cx);

    /* 5. two resident credentials for one RP, discovery + getNextAssertion */
    fido_cred_t *r1, *r2;
    rc = make(d, "passkeys.example", "bob", true, &r1, NULL, 0);
    CHECK(rc == FIDO_OK, "makeCredential (resident, bob): %s", fido_strerr(rc));
    rc = make(d, "passkeys.example", "carol", true, &r2, NULL, 0);
    CHECK(rc == FIDO_OK, "makeCredential (resident, carol): %s", fido_strerr(rc));
    a = assert_new("passkeys.example");
    rc = fido_dev_get_assert(d, a, NULL);
    CHECK(rc == FIDO_OK && fido_assert_count(a) == 2, "discovery returns 2 assertions: %s, n=%zu",
          fido_strerr(rc), fido_assert_count(a));
    if (rc == FIDO_OK && fido_assert_count(a) == 2) {
        CHECK(fido_assert_user_id_len(a, 0) == 5 &&
                  !memcmp(fido_assert_user_id_ptr(a, 0), "carol", 5),
              "newest first: carol");
        CHECK(verify_assert(a, 0, r2) == FIDO_OK, "carol's signature verifies");
        CHECK(verify_assert(a, 1, r1) == FIDO_OK, "bob's signature verifies (getNextAssertion)");
        CHECK(fido_assert_user_name(a, 1) && !strcmp(fido_assert_user_name(a, 1), "bob"),
              "user name returned after UV");
        CHECK(fido_assert_sigcount(a, 1) > ctr1, "signature counter increases");
    }
    fido_assert_free(&a);

    /* 6. replacing a resident credential for the same user keeps one entry */
    fido_cred_t *r3;
    rc = make(d, "passkeys.example", "bob", true, &r3, NULL, 0);
    CHECK(rc == FIDO_OK, "re-register bob: %s", fido_strerr(rc));
    a = assert_new("passkeys.example");
    rc = fido_dev_get_assert(d, a, NULL);
    CHECK(rc == FIDO_OK && fido_assert_count(a) == 2,
          "still 2 credentials after re-registering bob");
    if (rc == FIDO_OK && fido_assert_count(a) == 2) {
        CHECK(verify_assert(a, 0, r3) == FIDO_OK, "new bob credential is used");
    }
    fido_assert_free(&a);

    /* 7. no credentials for an unknown RP */
    a = assert_new("nobody.example");
    rc = fido_dev_get_assert(d, a, NULL);
    CHECK(rc == FIDO_ERR_NO_CREDENTIALS, "unknown RP: %s", fido_strerr(rc));
    fido_assert_free(&a);

    /* 8. no finger enrolled: refused */
    setenv("TOK_UV", "none", 1);
    a = assert_new("example.com");
    fido_assert_allow_cred(a, fido_cred_id_ptr(c1), fido_cred_id_len(c1));
    rc = fido_dev_get_assert(d, a, NULL);
    CHECK(rc != FIDO_OK, "no finger enrolled -> refused: %s", fido_strerr(rc));
    fido_assert_free(&a);
    unsetenv("TOK_UV");

    /* 9. reset (within 10 s of start) invalidates everything */
    rc = fido_dev_reset(d);
    CHECK(rc == FIDO_OK, "reset: %s", fido_strerr(rc));
    a = assert_new("example.com");
    fido_assert_allow_cred(a, fido_cred_id_ptr(c1), fido_cred_id_len(c1));
    rc = fido_dev_get_assert(d, a, NULL);
    CHECK(rc == FIDO_ERR_NO_CREDENTIALS, "old credential unusable after reset: %s",
          fido_strerr(rc));
    fido_assert_free(&a);

    fido_cred_free(&c1);
    fido_cred_free(&r1);
    fido_cred_free(&r2);
    fido_cred_free(&r3);
    fido_dev_close(d);
    fido_dev_free(&d);
    printf(failures ? "FIDO2: %d FAILED\n" : "FIDO2: all passed\n", failures);
    return failures ? 1 : 0;
}
