/*
 * CTAP2 authenticator commands (FIDO_2_0 with built-in user verification).
 *
 * - P-256 / ES256 only.
 * - Credential IDs carry their own key: id = ver | flags | nonce(16) | tag(16);
 *   the private key is HMAC(device secret, "key" | nonce | rpIdHash) and the
 *   tag binds the id to the RP. Nothing is stored for non-resident
 *   credentials. Resident credentials store the id and the user entity.
 * - User verification is the fingerprint: every operation that needs the user
 *   waits for a new match (tok_uv_wait), and the result is always UP|UV.
 * - Self attestation ("packed" without x5c): there is no vendor certificate.
 * - No clientPIN: getInfo omits the option, so platforms use the uv option.
 *
 * SPDX-License-Identifier: MIT
 */
#include <string.h>

#include "tok/cbor.h"
#include "tok/crypto.h"
#include "tok/ctap.h"
#include "tok/der.h"
#include "tok/keystore.h"
#include "tok/port.h"

#define LOG(fmt, ...) tok_log("ctap2: " fmt, ##__VA_ARGS__)

/* commands */
#define CMD_MAKE_CREDENTIAL 0x01
#define CMD_GET_ASSERTION 0x02
#define CMD_GET_INFO 0x04
#define CMD_CLIENT_PIN 0x06
#define CMD_RESET 0x07
#define CMD_GET_NEXT_ASSERTION 0x08
#define CMD_SELECTION 0x0b

/* status codes */
#define ST_OK 0x00
#define ST_INVALID_COMMAND 0x01
#define ST_INVALID_PARAMETER 0x02
#define ST_INVALID_LENGTH 0x03
#define ST_CBOR_UNEXPECTED_TYPE 0x11
#define ST_INVALID_CBOR 0x12
#define ST_MISSING_PARAMETER 0x14
#define ST_CREDENTIAL_EXCLUDED 0x19
#define ST_UNSUPPORTED_ALGORITHM 0x26
#define ST_OPERATION_DENIED 0x27
#define ST_KEY_STORE_FULL 0x28
#define ST_INVALID_OPTION 0x2c
#define ST_KEEPALIVE_CANCEL 0x2d
#define ST_NO_CREDENTIALS 0x2e
#define ST_USER_ACTION_TIMEOUT 0x2f
#define ST_NOT_ALLOWED 0x30
#define ST_PIN_NOT_SET 0x35
#define ST_OTHER 0x7f

#define FLAG_UP 0x01
#define FLAG_UV 0x04
#define FLAG_AT 0x40

#define COSE_ES256 (-7)
#define CRED_ID_LEN 34
#define CRED_VER 0x01
#define CRED_FLAG_RK 0x01
#define MAX_RK 16
#define MAX_USER_ID 64
#define MAX_NAME 64
#define UV_TIMEOUT_MS 30000
#define NEXT_ASSERTION_MS 30000
#define RESET_WINDOW_MS 10000

static const uint8_t AAGUID[16] = {0x6f, 0x1a, 0x3c, 0x52, 0x8e, 0x4b, 0x4d, 0x2a,
                                   0x9b, 0x77, 0x0c, 0x5e, 0x21, 0x93, 0xa4, 0x6d};

struct rk_entry {
    uint8_t used;
    uint8_t user_id_len;
    uint8_t cred_id[CRED_ID_LEN];
    uint8_t rp_id_hash[32];
    uint8_t user_id[MAX_USER_ID];
    char user_name[MAX_NAME + 1];
    char display_name[MAX_NAME + 1];
    uint32_t serial; /* creation order, newest first in discovery */
};

static struct {
    bool active;
    uint32_t started;
    uint8_t cdh[32];
    uint8_t rp_hash[32];
    uint8_t flags;
    uint8_t idx[MAX_RK];
    uint8_t count, next;
} next_state;

static struct rk_entry rk_tmp;

/* ---- helpers ------------------------------------------------------------- */

static void rk_name(int i, char out[12]) {
    memcpy(out, "fido/rk", 7);
    out[7] = (char)('0' + i / 10);
    out[8] = (char)('0' + i % 10);
    out[9] = 0;
}

static bool rk_load(int i, struct rk_entry *e) {
    char n[12];
    rk_name(i, n);
    return tok_store_read(n, e, sizeof(*e)) == (int)sizeof(*e) && e->used == 1;
}

static int rk_save(int i, const struct rk_entry *e) {
    char n[12];
    rk_name(i, n);
    return tok_store_write(n, e, sizeof(*e));
}

static uint32_t counter_next(void) {
    uint32_t c = 0;
    if (tok_store_read("fido/ctr", &c, sizeof(c)) != sizeof(c))
        c = 0;
    c++;
    tok_store_write("fido/ctr", &c, sizeof(c));
    return c;
}

static int cred_tag(const uint8_t cred[CRED_ID_LEN], const uint8_t rp_hash[32], uint8_t tag[32]) {
    uint8_t msg[3 + 18 + 32];
    memcpy(msg, "tag", 3);
    memcpy(msg + 3, cred, 18);
    memcpy(msg + 21, rp_hash, 32);
    return ks_master_hmac(msg, sizeof(msg), tag);
}

static bool cred_valid(const uint8_t *cred, size_t len, const uint8_t rp_hash[32]) {
    if (len != CRED_ID_LEN || cred[0] != CRED_VER)
        return false;
    uint8_t tag[32];
    if (cred_tag(cred, rp_hash, tag))
        return false;
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++)
        diff |= tag[i] ^ cred[18 + i];
    return diff == 0;
}

/* Private key of a credential. */
static int cred_key(const uint8_t cred[CRED_ID_LEN], const uint8_t rp_hash[32], uint8_t d[32]) {
    uint8_t msg[3 + 16 + 32];
    memcpy(msg, "key", 3);
    memcpy(msg + 3, cred + 2, 16);
    memcpy(msg + 19, rp_hash, 32);
    return ks_master_hmac(msg, sizeof(msg), d);
}

/* ECDSA-SHA256 over authData || clientDataHash. */
static int sign_assertion(const uint8_t d[32], const uint8_t *auth, size_t auth_len,
                          const uint8_t cdh[32], uint8_t *sig, size_t cap, size_t *sig_len) {
    uint8_t h[32], rs[64];
    int rc = tc_sha256(auth, auth_len, cdh, 32, h);
    if (!rc)
        rc = tc_p256_sign(d, h, rs);
    if (rc)
        return rc;
    *sig_len = der_sig_from_raw(rs, sig, cap);
    return *sig_len ? 0 : -1;
}

static uint8_t wait_user(void) {
    LOG("waiting for a finger");
    int rc = tok_uv_wait(UV_TIMEOUT_MS, ctaphid_keepalive, NULL);
    switch (rc) {
    case 0:
        LOG("finger matched");
        return ST_OK;
    case -1:
        return ST_USER_ACTION_TIMEOUT;
    case -2:
        return ST_KEEPALIVE_CANCEL;
    default:
        return ST_OPERATION_DENIED; /* no finger enrolled */
    }
}

static size_t put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
    return 4;
}

/* COSE_Key for an ES256 public key. */
static size_t cose_key(const uint8_t d[32], uint8_t *out) {
    uint8_t pt[65];
    if (tc_p256_pubkey(d, pt))
        return 0;
    size_t o = 0;
    static const uint8_t hdr[] = {0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01};
    memcpy(out, hdr, sizeof(hdr));
    o += sizeof(hdr);
    out[o++] = 0x21;
    out[o++] = 0x58;
    out[o++] = 0x20;
    memcpy(out + o, pt + 1, 32);
    o += 32;
    out[o++] = 0x22;
    out[o++] = 0x58;
    out[o++] = 0x20;
    memcpy(out + o, pt + 33, 32);
    o += 32;
    return o;
}

/* Parses an options map ("rk", "up", "uv"). -1 means absent. */
static int parse_options(cbor_r *r, int *rk, int *up, int *uv) {
    size_t n;
    if (cbor_read_map(r, &n))
        return ST_CBOR_UNEXPECTED_TYPE;
    for (size_t i = 0; i < n; i++) {
        const char *k;
        size_t kl;
        bool v;
        if (cbor_read_text(r, &k, &kl))
            return ST_CBOR_UNEXPECTED_TYPE;
        if (cbor_type(r) != CBOR_SIMPLE) {
            if (cbor_skip(r))
                return ST_INVALID_CBOR;
            continue;
        }
        if (cbor_read_bool(r, &v))
            return ST_CBOR_UNEXPECTED_TYPE;
        if (cbor_text_eq(k, kl, "rk"))
            *rk = v;
        else if (cbor_text_eq(k, kl, "up"))
            *up = v;
        else if (cbor_text_eq(k, kl, "uv"))
            *uv = v;
    }
    return ST_OK;
}

/* Reads a PublicKeyCredentialDescriptor; *id is NULL for a non public-key type. */
static int parse_descriptor(cbor_r *r, const uint8_t **id, size_t *id_len) {
    size_t n;
    bool pk = false;
    *id = NULL;
    if (cbor_read_map(r, &n))
        return ST_CBOR_UNEXPECTED_TYPE;
    const uint8_t *v = NULL;
    size_t vl = 0;
    for (size_t i = 0; i < n; i++) {
        const char *k;
        size_t kl;
        if (cbor_read_text(r, &k, &kl))
            return ST_CBOR_UNEXPECTED_TYPE;
        if (cbor_text_eq(k, kl, "id")) {
            if (cbor_read_bytes(r, &v, &vl))
                return ST_CBOR_UNEXPECTED_TYPE;
        } else if (cbor_text_eq(k, kl, "type")) {
            const char *t;
            size_t tl;
            if (cbor_read_text(r, &t, &tl))
                return ST_CBOR_UNEXPECTED_TYPE;
            pk = cbor_text_eq(t, tl, "public-key");
        } else if (cbor_skip(r)) {
            return ST_INVALID_CBOR;
        }
    }
    if (!v)
        return ST_MISSING_PARAMETER;
    if (pk) {
        *id = v;
        *id_len = vl;
    }
    return ST_OK;
}

static void copy_text(char *dst, size_t cap, const char *s, size_t len) {
    if (len > cap - 1)
        len = cap - 1;
    memcpy(dst, s, len);
    dst[len] = 0;
}

/* ---- authenticatorGetInfo -------------------------------------------------- */

static size_t get_info(uint8_t *out, size_t cap) {
    cbor_w w;
    out[0] = ST_OK;
    cbor_w_init(&w, out + 1, cap - 1);
    cbor_put_map(&w, 7);
    cbor_put_uint(&w, 0x01); /* versions */
    cbor_put_array(&w, 1);
    cbor_put_text(&w, "FIDO_2_0");
    cbor_put_uint(&w, 0x03); /* aaguid */
    cbor_put_bytes(&w, AAGUID, sizeof(AAGUID));
    cbor_put_uint(&w, 0x04); /* options */
    cbor_put_map(&w, 4);
    cbor_put_text(&w, "rk");
    cbor_put_bool(&w, true);
    cbor_put_text(&w, "up");
    cbor_put_bool(&w, true);
    cbor_put_text(&w, "uv");
    cbor_put_bool(&w, true); /* built-in UV (fingerprint), configured */
    cbor_put_text(&w, "plat");
    cbor_put_bool(&w, false);
    cbor_put_uint(&w, 0x05); /* maxMsgSize */
    cbor_put_uint(&w, 1200);
    cbor_put_uint(&w, 0x07); /* maxCredentialCountInList */
    cbor_put_uint(&w, 8);
    cbor_put_uint(&w, 0x08); /* maxCredentialIdLength */
    cbor_put_uint(&w, CRED_ID_LEN);
    cbor_put_uint(&w, 0x0a); /* algorithms */
    cbor_put_array(&w, 1);
    cbor_put_map(&w, 2);
    cbor_put_text(&w, "alg");
    cbor_put_int(&w, COSE_ES256);
    cbor_put_text(&w, "type");
    cbor_put_text(&w, "public-key");
    if (w.overflow) {
        out[0] = ST_OTHER;
        return 1;
    }
    return 1 + cbor_w_len(&w);
}

/* ---- authenticatorMakeCredential -------------------------------------------- */

static uint8_t make_credential(cbor_r *r, uint8_t *out, size_t cap, size_t *out_len) {
    const uint8_t *cdh = NULL, *user_id = NULL, *pin_auth = NULL;
    size_t cdh_len = 0, user_id_len = 0, pin_auth_len = 0;
    const char *rp_id = NULL, *user_name = NULL, *display_name = NULL;
    size_t rp_id_len = 0, user_name_len = 0, display_name_len = 0;
    bool have_user = false, have_params = false, es256 = false, have_exclude = false;
    bool have_pin_auth = false;
    int rk = -1, up = -1, uv = -1;
    cbor_r exclude = {0};
    size_t n;
    int st;

    if (cbor_read_map(r, &n))
        return ST_CBOR_UNEXPECTED_TYPE;
    for (size_t i = 0; i < n; i++) {
        int64_t key;
        if (cbor_read_int(r, &key))
            return ST_CBOR_UNEXPECTED_TYPE;
        switch (key) {
        case 0x01:
            if (cbor_read_bytes(r, &cdh, &cdh_len))
                return ST_CBOR_UNEXPECTED_TYPE;
            break;
        case 0x02: { /* rp */
            size_t m;
            if (cbor_read_map(r, &m))
                return ST_CBOR_UNEXPECTED_TYPE;
            for (size_t j = 0; j < m; j++) {
                const char *k;
                size_t kl;
                if (cbor_read_text(r, &k, &kl))
                    return ST_CBOR_UNEXPECTED_TYPE;
                if (cbor_text_eq(k, kl, "id")) {
                    if (cbor_read_text(r, &rp_id, &rp_id_len))
                        return ST_CBOR_UNEXPECTED_TYPE;
                } else if (cbor_skip(r)) {
                    return ST_INVALID_CBOR;
                }
            }
            break;
        }
        case 0x03: { /* user */
            size_t m;
            have_user = true;
            if (cbor_read_map(r, &m))
                return ST_CBOR_UNEXPECTED_TYPE;
            for (size_t j = 0; j < m; j++) {
                const char *k;
                size_t kl;
                if (cbor_read_text(r, &k, &kl))
                    return ST_CBOR_UNEXPECTED_TYPE;
                if (cbor_text_eq(k, kl, "id")) {
                    if (cbor_read_bytes(r, &user_id, &user_id_len))
                        return ST_CBOR_UNEXPECTED_TYPE;
                } else if (cbor_text_eq(k, kl, "name") && cbor_type(r) == CBOR_TEXT) {
                    cbor_read_text(r, &user_name, &user_name_len);
                } else if (cbor_text_eq(k, kl, "displayName") && cbor_type(r) == CBOR_TEXT) {
                    cbor_read_text(r, &display_name, &display_name_len);
                } else if (cbor_skip(r)) {
                    return ST_INVALID_CBOR;
                }
            }
            break;
        }
        case 0x04: { /* pubKeyCredParams */
            size_t m;
            have_params = true;
            if (cbor_read_array(r, &m))
                return ST_CBOR_UNEXPECTED_TYPE;
            for (size_t j = 0; j < m; j++) {
                size_t f;
                int64_t alg = 0;
                bool pk = false;
                if (cbor_read_map(r, &f))
                    return ST_CBOR_UNEXPECTED_TYPE;
                for (size_t q = 0; q < f; q++) {
                    const char *k;
                    size_t kl;
                    if (cbor_read_text(r, &k, &kl))
                        return ST_CBOR_UNEXPECTED_TYPE;
                    if (cbor_text_eq(k, kl, "alg")) {
                        if (cbor_read_int(r, &alg))
                            return ST_CBOR_UNEXPECTED_TYPE;
                    } else if (cbor_text_eq(k, kl, "type")) {
                        const char *t;
                        size_t tl;
                        if (cbor_read_text(r, &t, &tl))
                            return ST_CBOR_UNEXPECTED_TYPE;
                        pk = cbor_text_eq(t, tl, "public-key");
                    } else if (cbor_skip(r)) {
                        return ST_INVALID_CBOR;
                    }
                }
                if (pk && alg == COSE_ES256)
                    es256 = true;
            }
            break;
        }
        case 0x05:
            exclude = *r;
            have_exclude = true;
            if (cbor_type(r) != CBOR_ARRAY || cbor_skip(r))
                return ST_CBOR_UNEXPECTED_TYPE;
            break;
        case 0x07:
            st = parse_options(r, &rk, &up, &uv);
            if (st)
                return (uint8_t)st;
            break;
        case 0x08:
            have_pin_auth = true;
            if (cbor_read_bytes(r, &pin_auth, &pin_auth_len))
                return ST_CBOR_UNEXPECTED_TYPE;
            break;
        default: /* extensions, pinUvAuthProtocol, ... */
            if (cbor_skip(r))
                return ST_INVALID_CBOR;
        }
    }
    if (have_pin_auth) {
        /* Zero-length pinAuth: the platform asks the user to pick this
         * authenticator. Without a PIN the answer is PIN_NOT_SET after a touch. */
        if (pin_auth_len == 0) {
            st = wait_user();
            return st ? (uint8_t)st : ST_PIN_NOT_SET;
        }
        return ST_PIN_NOT_SET;
    }
    if (!cdh || !rp_id || !have_user || !user_id || !have_params)
        return ST_MISSING_PARAMETER;
    if (cdh_len != 32)
        return ST_INVALID_LENGTH;
    if (user_id_len > MAX_USER_ID)
        return ST_INVALID_LENGTH;
    if (!es256)
        return ST_UNSUPPORTED_ALGORITHM;
    if (up == 0)
        return ST_INVALID_OPTION;

    uint8_t rp_hash[32];
    if (tc_sha256((const uint8_t *)rp_id, rp_id_len, NULL, 0, rp_hash))
        return ST_OTHER;

    if (have_exclude) {
        size_t m;
        cbor_read_array(&exclude, &m);
        for (size_t j = 0; j < m; j++) {
            const uint8_t *id;
            size_t il;
            st = parse_descriptor(&exclude, &id, &il);
            if (st)
                return (uint8_t)st;
            if (id && cred_valid(id, il, rp_hash)) {
                LOG("makeCredential: excluded credential present");
                st = wait_user();
                return st ? (uint8_t)st : ST_CREDENTIAL_EXCLUDED;
            }
        }
    }

    /* Resident slot: same RP + user id replaces, else the first free one. */
    int slot = -1;
    uint32_t max_serial = 0;
    if (rk == 1) {
        int free_slot = -1;
        for (int i = 0; i < MAX_RK; i++) {
            if (!rk_load(i, &rk_tmp)) {
                if (free_slot < 0)
                    free_slot = i;
                continue;
            }
            if (rk_tmp.serial > max_serial)
                max_serial = rk_tmp.serial;
            if (!memcmp(rk_tmp.rp_id_hash, rp_hash, 32) && rk_tmp.user_id_len == user_id_len &&
                !memcmp(rk_tmp.user_id, user_id, user_id_len)) {
                slot = i;
            }
        }
        if (slot < 0)
            slot = free_slot;
        if (slot < 0)
            return ST_KEY_STORE_FULL;
    }

    st = wait_user();
    if (st)
        return (uint8_t)st;

    uint8_t cred[CRED_ID_LEN], tag[32];
    cred[0] = CRED_VER;
    cred[1] = rk == 1 ? CRED_FLAG_RK : 0;
    if (tok_rng(NULL, cred + 2, 16) || cred_tag(cred, rp_hash, tag))
        return ST_OTHER;
    memcpy(cred + 18, tag, 16);

    uint8_t d[32];
    if (cred_key(cred, rp_hash, d))
        return ST_OTHER;

    if (rk == 1) {
        memset(&rk_tmp, 0, sizeof(rk_tmp));
        rk_tmp.used = 1;
        rk_tmp.user_id_len = (uint8_t)user_id_len;
        memcpy(rk_tmp.cred_id, cred, CRED_ID_LEN);
        memcpy(rk_tmp.rp_id_hash, rp_hash, 32);
        memcpy(rk_tmp.user_id, user_id, user_id_len);
        if (user_name)
            copy_text(rk_tmp.user_name, sizeof(rk_tmp.user_name), user_name, user_name_len);
        if (display_name) {
            copy_text(rk_tmp.display_name, sizeof(rk_tmp.display_name), display_name,
                      display_name_len);
        }
        rk_tmp.serial = max_serial + 1;
        if (rk_save(slot, &rk_tmp)) {
            tc_wipe(d, sizeof(d));
            return ST_KEY_STORE_FULL;
        }
        LOG("stored resident credential in slot %d", slot);
    }

    /* authData */
    static uint8_t auth[32 + 1 + 4 + 16 + 2 + CRED_ID_LEN + 80];
    size_t a = 0;
    memcpy(auth, rp_hash, 32);
    a = 32;
    auth[a++] = FLAG_UP | FLAG_UV | FLAG_AT;
    a += put_be32(auth + a, counter_next());
    memcpy(auth + a, AAGUID, 16);
    a += 16;
    auth[a++] = 0;
    auth[a++] = CRED_ID_LEN;
    memcpy(auth + a, cred, CRED_ID_LEN);
    a += CRED_ID_LEN;
    size_t ck = cose_key(d, auth + a);
    if (!ck) {
        tc_wipe(d, sizeof(d));
        return ST_OTHER;
    }
    a += ck;

    uint8_t sig[80];
    size_t sig_len = 0;
    int rc = sign_assertion(d, auth, a, cdh, sig, sizeof(sig), &sig_len);
    tc_wipe(d, sizeof(d));
    if (rc)
        return ST_OTHER;

    cbor_w w;
    cbor_w_init(&w, out, cap);
    cbor_put_map(&w, 3);
    cbor_put_uint(&w, 0x01);
    cbor_put_text(&w, "packed");
    cbor_put_uint(&w, 0x02);
    cbor_put_bytes(&w, auth, a);
    cbor_put_uint(&w, 0x03);
    cbor_put_map(&w, 2);
    cbor_put_text(&w, "alg");
    cbor_put_int(&w, COSE_ES256);
    cbor_put_text(&w, "sig");
    cbor_put_bytes(&w, sig, sig_len);
    if (w.overflow)
        return ST_OTHER;
    *out_len = cbor_w_len(&w);
    LOG("makeCredential ok (rk=%d)", rk == 1);
    return ST_OK;
}

/* ---- authenticatorGetAssertion / GetNextAssertion ----------------------------- */

static uint8_t build_assertion(const uint8_t cred[CRED_ID_LEN], const uint8_t rp_hash[32],
                               uint8_t flags, const uint8_t cdh[32], const struct rk_entry *user,
                               bool with_names, int count, uint8_t *out, size_t cap,
                               size_t *out_len) {
    uint8_t auth[37];
    memcpy(auth, rp_hash, 32);
    auth[32] = flags;
    put_be32(auth + 33, counter_next());

    uint8_t d[32];
    uint8_t sig[80];
    size_t sig_len = 0;
    int rc = cred_key(cred, rp_hash, d);
    if (!rc)
        rc = sign_assertion(d, auth, sizeof(auth), cdh, sig, sizeof(sig), &sig_len);
    tc_wipe(d, sizeof(d));
    if (rc)
        return ST_OTHER;

    cbor_w w;
    cbor_w_init(&w, out, cap);
    cbor_put_map(&w, 3 + (user ? 1 : 0) + (count > 1 ? 1 : 0));
    cbor_put_uint(&w, 0x01);
    cbor_put_map(&w, 2);
    cbor_put_text(&w, "id");
    cbor_put_bytes(&w, cred, CRED_ID_LEN);
    cbor_put_text(&w, "type");
    cbor_put_text(&w, "public-key");
    cbor_put_uint(&w, 0x02);
    cbor_put_bytes(&w, auth, sizeof(auth));
    cbor_put_uint(&w, 0x03);
    cbor_put_bytes(&w, sig, sig_len);
    if (user) {
        bool name = with_names && user->user_name[0];
        bool dname = with_names && user->display_name[0];
        cbor_put_uint(&w, 0x04);
        cbor_put_map(&w, 1 + name + dname);
        cbor_put_text(&w, "id");
        cbor_put_bytes(&w, user->user_id, user->user_id_len);
        if (name) {
            cbor_put_text(&w, "name");
            cbor_put_text(&w, user->user_name);
        }
        if (dname) {
            cbor_put_text(&w, "displayName");
            cbor_put_text(&w, user->display_name);
        }
    }
    if (count > 1) {
        cbor_put_uint(&w, 0x05);
        cbor_put_uint(&w, (uint64_t)count);
    }
    if (w.overflow)
        return ST_OTHER;
    *out_len = cbor_w_len(&w);
    return ST_OK;
}

static uint8_t get_assertion(cbor_r *r, uint8_t *out, size_t cap, size_t *out_len) {
    const char *rp_id = NULL;
    size_t rp_id_len = 0, cdh_len = 0, pin_auth_len = 0;
    const uint8_t *cdh = NULL, *pin_auth = NULL;
    bool have_allow = false, have_pin_auth = false;
    cbor_r allow = {0};
    int rk = -1, up = -1, uv = -1;
    size_t n;
    int st;

    if (cbor_read_map(r, &n))
        return ST_CBOR_UNEXPECTED_TYPE;
    for (size_t i = 0; i < n; i++) {
        int64_t key;
        if (cbor_read_int(r, &key))
            return ST_CBOR_UNEXPECTED_TYPE;
        switch (key) {
        case 0x01:
            if (cbor_read_text(r, &rp_id, &rp_id_len))
                return ST_CBOR_UNEXPECTED_TYPE;
            break;
        case 0x02:
            if (cbor_read_bytes(r, &cdh, &cdh_len))
                return ST_CBOR_UNEXPECTED_TYPE;
            break;
        case 0x03:
            allow = *r;
            have_allow = true;
            if (cbor_type(r) != CBOR_ARRAY || cbor_skip(r))
                return ST_CBOR_UNEXPECTED_TYPE;
            break;
        case 0x05:
            st = parse_options(r, &rk, &up, &uv);
            if (st)
                return (uint8_t)st;
            break;
        case 0x06:
            have_pin_auth = true;
            if (cbor_read_bytes(r, &pin_auth, &pin_auth_len))
                return ST_CBOR_UNEXPECTED_TYPE;
            break;
        default:
            if (cbor_skip(r))
                return ST_INVALID_CBOR;
        }
    }
    if (have_pin_auth) {
        if (pin_auth_len == 0) {
            st = wait_user();
            return st ? (uint8_t)st : ST_PIN_NOT_SET;
        }
        return ST_PIN_NOT_SET;
    }
    if (!rp_id || !cdh)
        return ST_MISSING_PARAMETER;
    if (cdh_len != 32)
        return ST_INVALID_LENGTH;
    if (rk != -1)
        return ST_INVALID_OPTION; /* "rk" is not valid here */

    uint8_t rp_hash[32];
    if (tc_sha256((const uint8_t *)rp_id, rp_id_len, NULL, 0, rp_hash))
        return ST_OTHER;

    const uint8_t *chosen = NULL;
    uint8_t chosen_buf[CRED_ID_LEN];
    struct rk_entry user;
    bool have_user_entry = false;
    int count = 0;
    next_state.active = false;

    if (have_allow) {
        size_t m;
        cbor_read_array(&allow, &m);
        for (size_t j = 0; j < m && !chosen; j++) {
            const uint8_t *id;
            size_t il;
            st = parse_descriptor(&allow, &id, &il);
            if (st)
                return (uint8_t)st;
            if (id && cred_valid(id, il, rp_hash)) {
                memcpy(chosen_buf, id, CRED_ID_LEN);
                chosen = chosen_buf;
            }
        }
        if (chosen) {
            count = 1;
            /* A resident credential also returns its user id. */
            if (chosen[1] & CRED_FLAG_RK) {
                for (int i = 0; i < MAX_RK; i++) {
                    if (rk_load(i, &user) && !memcmp(user.cred_id, chosen, CRED_ID_LEN)) {
                        have_user_entry = true;
                        break;
                    }
                }
            }
        }
    } else {
        /* Discoverable credentials for this RP, newest first. */
        uint32_t serials[MAX_RK];
        for (int i = 0; i < MAX_RK; i++) {
            if (!rk_load(i, &rk_tmp) || memcmp(rk_tmp.rp_id_hash, rp_hash, 32))
                continue;
            int k = count++;
            while (k > 0 && serials[k - 1] < rk_tmp.serial) {
                serials[k] = serials[k - 1];
                next_state.idx[k] = next_state.idx[k - 1];
                k--;
            }
            serials[k] = rk_tmp.serial;
            next_state.idx[k] = (uint8_t)i;
        }
        if (count) {
            rk_load(next_state.idx[0], &user);
            have_user_entry = true;
            memcpy(chosen_buf, user.cred_id, CRED_ID_LEN);
            chosen = chosen_buf;
        }
    }
    if (!chosen) {
        LOG("getAssertion: no credentials for this RP");
        return ST_NO_CREDENTIALS;
    }

    uint8_t flags = 0;
    if (up != 0 || uv == 1) {
        st = wait_user();
        if (st)
            return (uint8_t)st;
        flags = FLAG_UP | FLAG_UV;
    }

    st = build_assertion(chosen, rp_hash, flags, cdh, have_user_entry ? &user : NULL,
                         !have_allow && (flags & FLAG_UV) && count > 1, have_allow ? 1 : count, out,
                         cap, out_len);
    if (st == ST_OK && !have_allow && count > 1) {
        next_state.active = true;
        next_state.started = tok_now_ms();
        memcpy(next_state.cdh, cdh, 32);
        memcpy(next_state.rp_hash, rp_hash, 32);
        next_state.flags = flags;
        next_state.count = (uint8_t)count;
        next_state.next = 1;
    }
    LOG("getAssertion ok (%d credential(s))", count);
    return (uint8_t)st;
}

static uint8_t get_next_assertion(uint8_t *out, size_t cap, size_t *out_len) {
    if (!next_state.active || next_state.next >= next_state.count ||
        tok_now_ms() - next_state.started > NEXT_ASSERTION_MS) {
        next_state.active = false;
        return ST_NOT_ALLOWED;
    }
    struct rk_entry user;
    if (!rk_load(next_state.idx[next_state.next], &user))
        return ST_NOT_ALLOWED;
    next_state.next++;
    next_state.started = tok_now_ms();
    return build_assertion(user.cred_id, next_state.rp_hash, next_state.flags, next_state.cdh,
                           &user, (next_state.flags & FLAG_UV) != 0, 0, out, cap, out_len);
}

/* ---- authenticatorReset ------------------------------------------------------ */

static uint8_t reset(void) {
    if (tok_now_ms() > RESET_WINDOW_MS)
        return ST_NOT_ALLOWED;
    uint8_t st = wait_user();
    if (st)
        return st;
    for (int i = 0; i < MAX_RK; i++) {
        char n[12];
        rk_name(i, n);
        tok_store_delete(n);
    }
    ks_master_rotate(); /* every non-resident credential becomes unusable */
    next_state.active = false;
    LOG("reset: all FIDO credentials erased");
    return ST_OK;
}

/* ---- entry point ------------------------------------------------------------------ */

int ctap2_init(void) {
    next_state.active = false;
    return 0;
}

size_t ctap2_request(const uint8_t *req, size_t len, uint8_t *resp, size_t cap) {
    cbor_r r = {req + 1, req + len};
    size_t n = 0;
    uint8_t st;
    if (len < 1 || cap < 2) {
        resp[0] = ST_INVALID_LENGTH;
        return 1;
    }
    switch (req[0]) {
    case CMD_GET_INFO:
        return get_info(resp, cap);
    case CMD_MAKE_CREDENTIAL:
        st = make_credential(&r, resp + 1, cap - 1, &n);
        break;
    case CMD_GET_ASSERTION:
        st = get_assertion(&r, resp + 1, cap - 1, &n);
        break;
    case CMD_GET_NEXT_ASSERTION:
        st = get_next_assertion(resp + 1, cap - 1, &n);
        break;
    case CMD_RESET:
        st = reset();
        break;
    case CMD_SELECTION:
        st = wait_user();
        break;
    case CMD_CLIENT_PIN:
    default:
        st = ST_INVALID_COMMAND;
        break;
    }
    if (st != ST_OK) {
        LOG("command 0x%02x -> status 0x%02x", req[0], st);
        n = 0;
    }
    resp[0] = st;
    return 1 + n;
}
