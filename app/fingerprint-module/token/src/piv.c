/*
 * PIV applet for macOS smart-card login, gated by a fingerprint match.
 *
 * Ported from OpenHanko's src/piv.c and src/identity.c
 *   https://github.com/openhanko/openhanko-firmware
 *   MIT License, Copyright (c) 2026 Zimeng Xiong, Copyright (c) 2026 OpenHanko
 * Changes: standard mode only (no private AID / pinpad / CryptoTokenKit
 * driver), keys behind keystore.h instead of PEM in a flash sector, platform
 * calls behind port.h, generic command chaining, VERIFY status query.
 *
 * The flow on macOS (measured by OpenHanko): pivtoken sends the card nothing
 * until a PIN has been typed. So the order is: finger matches -> the keyboard
 * types a PIN -> VERIFY -> GENERAL AUTHENTICATE on 9A (login signature) ->
 * GENERAL AUTHENTICATE on 9D (ECDH, unwraps the login keychain).
 *
 * The PIN is a one-time code: on a match the keyboard types random digits and
 * hands the same digits to piv_note_user_presence().
 *   - The first VERIFY with that code must come within 10 s of the match; it
 *     opens a 15 s session: one 9A signature, any number of 9D ECDH.
 *   - During the session the same code may be VERIFYed again (macOS 26.2
 *     sends one VERIFY per key operation: three for one unlock), without
 *     extending the session.
 *   - Any other digits are refused (6982) without closing the session.
 * macOS screen unlock uses only 9D (two ECDH within ~1 s of VERIFY), so 9D
 * must not outlive the match that authorised it: an earlier version kept a
 * 60 s 9D window and let anyone unlock with any digits within a minute of
 * an unrelated match (found on macOS 26.2 after a sudo).
 *
 * SPDX-License-Identifier: MIT
 */
#include "tok/piv.h"

#include <stdio.h>
#include <string.h>

#include "tok/crypto.h"
#include "tok/der.h"
#include "tok/keystore.h"
#include "tok/port.h"

#define LOG(fmt, ...) tok_log("piv: " fmt, ##__VA_ARGS__)

#define DEVICE_NAME "FPKey"

static const uint8_t PIV_AID[] = {0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00};

static const uint8_t DISCOVERY_OBJECT[] = {
    0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
    /* PIN usage policy: application PIN, global PIN not used */
    0x5f, 0x2f, 0x02, 0x40, 0x00};
static const uint8_t CCC_OBJECT[] = {0x53, 0x24, 0xf0, 0x15, 0xa0, 0x00, 0x00, 0x01, 0x16, 0xff,
                                     0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
                                     0x00, 0x00, 0x00, 0x00, 0xf1, 0x01, 0x21, 0xf2, 0x01, 0x21,
                                     0xf3, 0x00, 0xf4, 0x01, 0x00, 0xf5, 0x01, 0x10};
static uint8_t CHUID_OBJECT[] = {
    0x53, 0x3b, 0x30, 0x19, 0xd4, 0xe7, 0x39, 0xda, 0x73, 0x9c, 0xed, 0x39, 0xce, 0x73, 0x9d, 0x83,
    0x68, 0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xc8, 0x42, 0x10, 0xc3, 0xeb, 0x34, 0x10, 0x01,
    0x30, 0x19, 0xd4, 0xe7, 0x39, 0xda, 0x73, 0x9c, 0xed, 0x39, 0xce, 0x73, 0x9d, 0x83, 0x68, 0x35,
    0x08, 0x32, 0x30, 0x34, 0x35, 0x30, 0x31, 0x30, 0x31, 0x3e, 0x00, 0xfe, 0x00};
#define CHUID_GUID_OFFSET 31
static const uint8_t KEY_HISTORY_OBJECT[] = {0x53, 0x09, 0xc1, 0x01, 0x00, 0xc2,
                                             0x01, 0x00, 0xc3, 0x01, 0x00};

static const char *const cert_names[KS_SLOT_COUNT] = {"piv/c9a", "piv/c9d"};

#define CERT_MAX 900
static uint8_t cert_der[KS_SLOT_COUNT][CERT_MAX];
static size_t cert_len[KS_SLOT_COUNT];
static char identity_name[32] = DEVICE_NAME;

static uint8_t pending_response[1200];
static size_t pending_response_len;
static size_t pending_response_off;
static uint8_t object_scratch[1100];
static uint8_t chained_data[1100];
static size_t chained_len;
static uint8_t chained_ins, chained_p1, chained_p2;
static uint8_t chained_apdu[8 + sizeof(chained_data)];

static uint32_t pin_verified_until; /* = end of the session */
static uint32_t match_until;        /* a match not yet used by a VERIFY */
static uint8_t code[8];             /* digits typed for the current match */
static size_t code_len;
static uint32_t session_until; /* 9D allowed; 9A once (sig_available) */
static bool sig_available;
static bool setup_incomplete;
static struct piv_stats stats = {.last_verify_pin_len = -2};

#define MATCH_WINDOW_MS 10000u   /* match -> VERIFY (the keyboard types the PIN) */
#define SESSION_WINDOW_MS 15000u /* VERIFY -> 9A signature / 9D ECDH */
#define PIN_VERIFIED_WINDOW_MS SESSION_WINDOW_MS

static bool window_open(uint32_t deadline, uint32_t window) {
    return deadline != 0 && (uint32_t)(deadline - tok_now_ms()) <= window;
}

void piv_set_setup_incomplete(bool incomplete) { setup_incomplete = incomplete; }

void piv_note_user_presence(const uint8_t *pin, size_t len) {
    uint32_t now = tok_now_ms();
    if (len > sizeof(code))
        len = sizeof(code);
    memcpy(code, pin, len);
    code_len = len;
    match_until = (now + MATCH_WINDOW_MS) | 1;
    /* A new match starts over: the previous session ends here. */
    session_until = pin_verified_until = 0;
    sig_available = false;
    LOG("user presence accepted");
}

/* Card power cycle / reset from the reader. The fingerprint session and its
 * code deliberately survive: macOS may reconnect between the operations of
 * one unlock and VERIFY again with the same code. */
void piv_reset_session(void) {
    chained_len = 0;
    pending_response_len = pending_response_off = 0;
}

void piv_get_stats(struct piv_stats *out) { *out = stats; }

bool piv_has_identity(void) { return cert_len[KS_PIV_9A] && cert_len[KS_PIV_9D]; }

const char *piv_identity_name(void) { return identity_name; }

/* ---- identity ---------------------------------------------------------- */

static void derive_name(void) {
    uint8_t pub[65], digest[20];
    if (ks_pubkey(KS_PIV_9A, pub) != 0)
        return;
    /* SHA-1 of the raw point is how macOS derives kSecAttrApplicationLabel,
     * the hash sc_auth pairs against, so this matches `sc_auth identities`. */
    if (tc_sha1(pub, sizeof(pub), digest))
        return;
    snprintf(identity_name, sizeof(identity_name), "%s #%02X%02X%02X", DEVICE_NAME, digest[17],
             digest[18], digest[19]);
}

static int generate_slot(enum ks_slot slot) {
    int rc = ks_generate(slot);
    if (rc)
        return rc;
    if (slot == KS_PIV_9A)
        derive_name();
    size_t n = 0;
    /* 9D also carries keyAgreement: hosts (OpenSC at least) only offer ECDH
     * on a key whose certificate allows it. */
    uint8_t ku = CERT_KU_DIGITAL_SIGNATURE;
    if (slot == KS_PIV_9D)
        ku |= CERT_KU_KEY_AGREEMENT;
    rc = ks_selfsign_cert(slot, identity_name, ku, cert_der[slot], CERT_MAX, &n);
    if (rc)
        return rc;
    rc = tok_store_write(cert_names[slot], cert_der[slot], n);
    if (rc)
        return rc;
    cert_len[slot] = n;
    return 0;
}

static void init_chuid(void) {
    uint8_t id[32], hash[32];
    size_t n = tok_device_id(id, sizeof(id));
    if (tc_sha256(id, n, NULL, 0, hash))
        return;
    memcpy(CHUID_OBJECT + CHUID_GUID_OFFSET, hash, 16);
    CHUID_OBJECT[CHUID_GUID_OFFSET + 6] = (CHUID_OBJECT[CHUID_GUID_OFFSET + 6] & 0x0f) | 0x40;
    CHUID_OBJECT[CHUID_GUID_OFFSET + 8] = (CHUID_OBJECT[CHUID_GUID_OFFSET + 8] & 0x3f) | 0x80;
}

int piv_init(void) {
    init_chuid();
    memset(cert_len, 0, sizeof(cert_len));
    if (strcmp(ks_backend_name(), "unavailable") == 0) {
        /* Do not make a new identity: the old one is still in the chip. */
        LOG("the secure element with the keys is missing");
        return KS_ERR_UNAVAILABLE;
    }
    bool complete = true;
    for (int s = 0; s < KS_SLOT_COUNT; s++) {
        int n = tok_store_read(cert_names[s], cert_der[s], CERT_MAX);
        cert_len[s] = (n > 0 && n <= CERT_MAX) ? (size_t)n : 0;
        if (!cert_len[s] || !ks_has_key(s))
            complete = false;
    }
    if (!complete) {
        LOG("no identity yet, generating P-256 keys for 9A and 9D");
        return piv_regenerate();
    }
    derive_name();
    LOG("identity \"%s\" (9a cert %u bytes, 9d cert %u bytes)", identity_name,
        (unsigned)cert_len[0], (unsigned)cert_len[1]);
    return 0;
}

int piv_regenerate(void) {
    if (strcmp(ks_backend_name(), "unavailable") == 0)
        return KS_ERR_UNAVAILABLE;
    for (int s = 0; s < KS_SLOT_COUNT; s++) {
        cert_len[s] = 0;
        tok_store_delete(cert_names[s]);
        ks_erase(s);
    }
    for (int s = 0; s < KS_SLOT_COUNT; s++) {
        int rc = generate_slot(s);
        if (rc) {
            LOG("generating slot %s failed: -0x%04x", s ? "9d" : "9a", (unsigned)-rc);
            return rc;
        }
    }
    piv_reset_session();
    LOG("generated identity \"%s\"", identity_name);
    return 0;
}

/* ---- APDU helpers -------------------------------------------------------- */

static bool append_sw(uint8_t *r, size_t *rl, size_t cap, uint16_t sw) {
    if (*rl + 2 > cap)
        return false;
    r[(*rl)++] = (uint8_t)(sw >> 8);
    r[(*rl)++] = (uint8_t)sw;
    return true;
}

static bool respond_data(const uint8_t *d, size_t n, uint8_t *r, size_t *rl, size_t cap) {
    if (n + 2 > cap)
        return false;
    memcpy(r, d, n);
    *rl = n;
    return append_sw(r, rl, cap, 0x9000);
}

static size_t encode_len(uint8_t *out, size_t len) {
    if (len < 0x80) {
        out[0] = (uint8_t)len;
        return 1;
    }
    if (len <= 0xff) {
        out[0] = 0x81;
        out[1] = (uint8_t)len;
        return 2;
    }
    out[0] = 0x82;
    out[1] = (uint8_t)(len >> 8);
    out[2] = (uint8_t)len;
    return 3;
}

static size_t encoded_len_size(size_t len) { return len < 0x80 ? 1 : (len <= 0xff ? 2 : 3); }

/* Le of a short or extended APDU; default when absent. */
static size_t apdu_le(const uint8_t *a, size_t n, size_t dflt) {
    if (n == 4)
        return dflt;
    if (n == 5)
        return a[4] == 0 ? 256 : a[4];
    if (a[4] == 0 && n >= 7) { /* extended */
        if (n == 7) {
            size_t le = ((size_t)a[5] << 8) | a[6];
            return le ? le : 65536;
        }
        size_t lc = ((size_t)a[5] << 8) | a[6];
        if (n >= 7 + lc + 2) {
            size_t le = ((size_t)a[7 + lc] << 8) | a[8 + lc];
            return le ? le : 65536;
        }
        return dflt;
    }
    uint8_t lc = a[4];
    if (n > 5u + lc)
        return a[5 + lc] == 0 ? 256 : a[5 + lc];
    return dflt;
}

static bool read_lc_data(const uint8_t *a, size_t n, const uint8_t **d, size_t *dl) {
    if (n <= 5)
        return false;
    if (a[4] == 0x00) {
        if (n < 7)
            return false;
        size_t lc = ((size_t)a[5] << 8) | a[6];
        if (n < 7 + lc)
            return false;
        *d = a + 7;
        *dl = lc;
        return true;
    }
    uint8_t lc = a[4];
    if (n < 5u + lc)
        return false;
    *d = a + 5;
    *dl = lc;
    return true;
}

static bool respond_maybe_chunked(const uint8_t *d, size_t n, const uint8_t *a, size_t al,
                                  uint8_t *r, size_t *rl, size_t cap) {
    size_t le = apdu_le(a, al, cap - 2);
    if (le > cap - 2)
        le = cap - 2;
    if (le >= n)
        return respond_data(d, n, r, rl, cap);
    if (n > sizeof(pending_response))
        return false;
    memcpy(pending_response, d, n);
    pending_response_len = n;
    pending_response_off = le;
    memcpy(r, d, le);
    *rl = le;
    size_t remain = n - le;
    return append_sw(r, rl, cap, (uint16_t)(0x6100 | (remain > 255 ? 0 : remain)));
}

static bool handle_get_response(const uint8_t *a, size_t al, uint8_t *r, size_t *rl, size_t cap) {
    if (pending_response_off >= pending_response_len) {
        pending_response_len = pending_response_off = 0;
        return append_sw(r, rl, cap, 0x6a86);
    }
    size_t le = apdu_le(a, al, cap - 2);
    size_t remain = pending_response_len - pending_response_off;
    size_t take = remain < le ? remain : le;
    if (take > cap - 2)
        take = cap - 2;
    memcpy(r, pending_response + pending_response_off, take);
    pending_response_off += take;
    *rl = take;
    remain = pending_response_len - pending_response_off;
    if (!remain) {
        pending_response_len = pending_response_off = 0;
        return append_sw(r, rl, cap, 0x9000);
    }
    return append_sw(r, rl, cap, (uint16_t)(0x6100 | (remain > 255 ? 0 : remain)));
}

static bool tlv_read_len(const uint8_t *b, size_t bl, size_t *off, size_t *len) {
    if (*off >= bl)
        return false;
    uint8_t c = b[(*off)++];
    if (!(c & 0x80)) {
        *len = c;
        return true;
    }
    size_t k = c & 0x7f;
    if (k == 0 || k > 2 || *off + k > bl)
        return false;
    size_t v = 0;
    for (size_t i = 0; i < k; i++)
        v = (v << 8) | b[(*off)++];
    *len = v;
    return true;
}

static bool tlv_find_one(const uint8_t *b, size_t bl, uint8_t tag, const uint8_t **v, size_t *vl) {
    size_t off = 0;
    while (off < bl) {
        uint8_t t = b[off++];
        size_t len = 0;
        if (!tlv_read_len(b, bl, &off, &len) || off + len > bl)
            return false;
        if (t == tag) {
            *v = b + off;
            *vl = len;
            return true;
        }
        off += len;
    }
    return false;
}

/* ---- commands -------------------------------------------------------------- */

static bool handle_select(const uint8_t *a, size_t al, uint8_t *r, size_t *rl, size_t cap) {
    const uint8_t *d = NULL;
    size_t dl = 0;
    if (!read_lc_data(a, al, &d, &dl))
        return append_sw(r, rl, cap, 0x6700);
    /* Accept the PIV AID with or without the version suffix (partial select). */
    if (dl < sizeof(PIV_AID) || memcmp(d, PIV_AID, sizeof(PIV_AID)) != 0) {
        return append_sw(r, rl, cap, 0x6a82);
    }
    static const uint8_t fci[] = {0x61, 0x19, 0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x79,
                                  0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
                                  /* supported algorithms: ECC P-256, then the "end" object id */
                                  0xac, 0x06, 0x80, 0x01, 0x11, 0x06, 0x01, 0x00};
    pending_response_len = pending_response_off = 0;
    return respond_data(fci, sizeof(fci), r, rl, cap);
}

static bool respond_certificate(enum ks_slot s, const uint8_t *a, size_t al, uint8_t *r, size_t *rl,
                                size_t cap) {
    size_t n = cert_len[s];
    if (!n)
        return append_sw(r, rl, cap, 0x6a82);
    size_t inner = 1 + encoded_len_size(n) + n + 3 + 2;
    if (1 + encoded_len_size(inner) + inner > sizeof(object_scratch)) {
        return append_sw(r, rl, cap, 0x6f00);
    }
    size_t off = 0;
    object_scratch[off++] = 0x53;
    off += encode_len(object_scratch + off, inner);
    object_scratch[off++] = 0x70;
    off += encode_len(object_scratch + off, n);
    memcpy(object_scratch + off, cert_der[s], n);
    off += n;
    object_scratch[off++] = 0x71; /* CertInfo: uncompressed */
    object_scratch[off++] = 0x01;
    object_scratch[off++] = 0x00;
    object_scratch[off++] = 0xfe; /* error detection code */
    object_scratch[off++] = 0x00;
    return respond_maybe_chunked(object_scratch, off, a, al, r, rl, cap);
}

static bool handle_get_data(const uint8_t *a, size_t al, uint8_t *r, size_t *rl, size_t cap) {
    const uint8_t *d = NULL;
    size_t dl = 0;
    if (a[2] != 0x3f || a[3] != 0xff)
        return append_sw(r, rl, cap, 0x6a86);
    if (!read_lc_data(a, al, &d, &dl))
        return append_sw(r, rl, cap, 0x6700);
    if (dl == 3 && d[0] == 0x5c && d[1] == 0x01 && d[2] == 0x7e) {
        return respond_maybe_chunked(DISCOVERY_OBJECT, sizeof(DISCOVERY_OBJECT), a, al, r, rl, cap);
    }
    if (dl != 5 || d[0] != 0x5c || d[1] != 0x03 || d[2] != 0x5f || d[3] != 0xc1) {
        return append_sw(r, rl, cap, 0x6a82);
    }
    switch (d[4]) {
    case 0x07:
        return respond_maybe_chunked(CCC_OBJECT, sizeof(CCC_OBJECT), a, al, r, rl, cap);
    case 0x02:
        return respond_maybe_chunked(CHUID_OBJECT, sizeof(CHUID_OBJECT), a, al, r, rl, cap);
    case 0x05:
        return respond_certificate(KS_PIV_9A, a, al, r, rl, cap);
    case 0x0b:
        return respond_certificate(KS_PIV_9D, a, al, r, rl, cap);
    case 0x0c:
        return respond_maybe_chunked(KEY_HISTORY_OBJECT, sizeof(KEY_HISTORY_OBJECT), a, al, r, rl,
                                     cap);
    default:
        return append_sw(r, rl, cap, 0x6a82);
    }
}

static bool handle_verify(const uint8_t *a, size_t al, uint8_t *r, size_t *rl, size_t cap) {
    if (a[3] != 0x80)
        return append_sw(r, rl, cap, 0x6a88);
    stats.verifies++;
    if (a[2] == 0xff) { /* reset security status: PIN state only, the session stays */
        pin_verified_until = 0;
        return append_sw(r, rl, cap, 0x9000);
    }
    const uint8_t *d = NULL;
    size_t dl = 0;
    if (!read_lc_data(a, al, &d, &dl)) {
        /* No data: status query. */
        stats.last_verify_pin_len = -1;
        LOG("VERIFY status query");
        if (window_open(pin_verified_until, PIN_VERIFIED_WINDOW_MS)) {
            return append_sw(r, rl, cap, 0x9000);
        }
        return append_sw(r, rl, cap, 0x63c3);
    }
    /* Count the digits before the 0xFF padding. Logged so the first Mac test
     * shows whether an empty PIN box reaches the card at all. */
    size_t digits = 0;
    while (digits < dl && d[digits] != 0xff)
        digits++;
    stats.last_verify_pin_len = (int)digits;
    bool code_ok = code_len > 0 && digits == code_len && memcmp(d, code, code_len) == 0;
    bool in_session = window_open(session_until, SESSION_WINDOW_MS);
    if (code_ok && in_session) {
        LOG("VERIFY: same code again within the session, accepted");
        pin_verified_until = session_until; /* no extension */
        return append_sw(r, rl, cap, 0x9000);
    }
    if (code_ok && window_open(match_until, MATCH_WINDOW_MS)) {
        LOG("VERIFY: code of the latest match accepted, session open");
        match_until = 0;
        session_until = pin_verified_until = (tok_now_ms() + SESSION_WINDOW_MS) | 1;
        sig_available = true;
        return append_sw(r, rl, cap, 0x9000);
    }
    /* Wrong digits, or a code whose match/session has expired. An open
     * session is left alone. */
    LOG("VERIFY (%u digits) refused: not the code of a fresh match", (unsigned)digits);
    stats.refused++;
    return append_sw(r, rl, cap, 0x6982);
}

static bool respond_dynamic_auth(const uint8_t *p, size_t pl, uint8_t *r, size_t *rl, size_t cap) {
    size_t off = 0;
    if (pl + 8 > cap)
        return false;
    r[off++] = 0x7c;
    off += encode_len(r + off, 1 + encoded_len_size(pl) + pl);
    r[off++] = 0x82;
    off += encode_len(r + off, pl);
    memcpy(r + off, p, pl);
    off += pl;
    *rl = off;
    return append_sw(r, rl, cap, 0x9000);
}

static bool handle_general_authenticate(const uint8_t *a, size_t al, uint8_t *r, size_t *rl,
                                        size_t cap) {
    uint8_t keyref = a[3], alg = a[2];
    if (keyref != 0x9a && keyref != 0x9d)
        return append_sw(r, rl, cap, 0x6a86);
    if (alg != 0x11) {
        LOG("slot %02x refused: algorithm %02x is not P-256", keyref, alg);
        return append_sw(r, rl, cap, 0x6a86);
    }
    if (setup_incomplete) {
        LOG("refused: no fingerprint enrolled");
        stats.refused++;
        return append_sw(r, rl, cap, 0x6985);
    }
    if (!window_open(pin_verified_until, PIN_VERIFIED_WINDOW_MS)) {
        pin_verified_until = 0;
        stats.refused++;
        return append_sw(r, rl, cap, 0x6982);
    }
    const uint8_t *d = NULL;
    size_t dl = 0;
    if (!read_lc_data(a, al, &d, &dl))
        return append_sw(r, rl, cap, 0x6700);
    size_t off = 0, outer = 0;
    if (dl < 2 || d[off++] != 0x7c)
        return append_sw(r, rl, cap, 0x6a80);
    if (!tlv_read_len(d, dl, &off, &outer) || off + outer > dl) {
        return append_sw(r, rl, cap, 0x6a80);
    }
    const uint8_t *chal = NULL, *peer = NULL;
    size_t chal_len = 0, peer_len = 0;
    bool key_agreement = tlv_find_one(d + off, outer, 0x85, &peer, &peer_len);
    if (!key_agreement && !tlv_find_one(d + off, outer, 0x81, &chal, &chal_len)) {
        return append_sw(r, rl, cap, 0x6a80);
    }
    enum ks_slot slot = keyref == 0x9d ? KS_PIV_9D : KS_PIV_9A;

    if (key_agreement) {
        if (!window_open(session_until, SESSION_WINDOW_MS)) {
            LOG("slot %02x ECDH refused: session expired", keyref);
            stats.refused++;
            return append_sw(r, rl, cap, 0x6982);
        }
        uint8_t secret[32];
        int rc = ks_ecdh(slot, peer, peer_len, secret);
        if (rc) {
            LOG("slot %02x ECDH failed: -0x%04x", keyref, (unsigned)-rc);
            return append_sw(r, rl, cap, 0x6a80);
        }
        stats.ecdh++;
        LOG("slot %02x ECDH ok", keyref);
        bool ok = respond_dynamic_auth(secret, sizeof(secret), r, rl, cap);
        memset(secret, 0, sizeof(secret));
        return ok;
    }

    /* Each 9A signature costs one fingerprint match. */
    if (slot == KS_PIV_9A) {
        if (!sig_available || !window_open(session_until, SESSION_WINDOW_MS)) {
            LOG("slot 9a refused: no fresh fingerprint for this signature");
            stats.refused++;
            return append_sw(r, rl, cap, 0x6982);
        }
        sig_available = false;
    } else if (!window_open(session_until, SESSION_WINDOW_MS)) {
        stats.refused++;
        return append_sw(r, rl, cap, 0x6982);
    }

    uint8_t hash[32];
    if (chal_len == 32) {
        memcpy(hash, chal, 32);
    } else if (chal_len > 32) {
        /* Longer input than the curve: ECDSA uses the leftmost bits. */
        memcpy(hash, chal, 32);
    } else {
        /* Shorter (e.g. SHA-1 digest): left-pad with zeros. */
        memset(hash, 0, 32);
        memcpy(hash + 32 - chal_len, chal, chal_len);
    }
    uint8_t sig[80];
    size_t sig_len = 0;
    int rc = ks_sign_hash(slot, hash, sig, sizeof(sig), &sig_len);
    if (rc) {
        LOG("sign failed: -0x%04x", (unsigned)-rc);
        return append_sw(r, rl, cap, 0x6f00);
    }
    stats.signatures++;
    LOG("signed with slot %02x", keyref);
    return respond_dynamic_auth(sig, sig_len, r, rl, cap);
}

bool piv_handle_apdu(const uint8_t *apdu, size_t apdu_len, uint8_t *r, size_t *rl, size_t cap) {
    *rl = 0;
    stats.apdus++;
    if (apdu_len < 4)
        return append_sw(r, rl, cap, 0x6700);
    uint8_t cla = apdu[0], ins = apdu[1];

    /* Command chaining (CLA bit 0x10): collect, answer 9000, run on the last. */
    if (cla & 0x10) {
        const uint8_t *d = NULL;
        size_t dl = 0;
        if (chained_len && (ins != chained_ins || apdu[2] != chained_p1 || apdu[3] != chained_p2)) {
            chained_len = 0;
        }
        if (!read_lc_data(apdu, apdu_len, &d, &dl) || chained_len + dl > sizeof(chained_data)) {
            chained_len = 0;
            return append_sw(r, rl, cap, 0x6700);
        }
        memcpy(chained_data + chained_len, d, dl);
        chained_len += dl;
        chained_ins = ins;
        chained_p1 = apdu[2];
        chained_p2 = apdu[3];
        return append_sw(r, rl, cap, 0x9000);
    }
    if (chained_len) {
        if (ins == chained_ins && apdu[2] == chained_p1 && apdu[3] == chained_p2) {
            const uint8_t *d = NULL;
            size_t dl = 0;
            if (!read_lc_data(apdu, apdu_len, &d, &dl) || chained_len + dl > sizeof(chained_data)) {
                chained_len = 0;
                return append_sw(r, rl, cap, 0x6700);
            }
            memcpy(chained_data + chained_len, d, dl);
            chained_len += dl;
            chained_apdu[0] = cla;
            chained_apdu[1] = ins;
            chained_apdu[2] = apdu[2];
            chained_apdu[3] = apdu[3];
            chained_apdu[4] = 0x00;
            chained_apdu[5] = (uint8_t)(chained_len >> 8);
            chained_apdu[6] = (uint8_t)chained_len;
            memcpy(chained_apdu + 7, chained_data, chained_len);
            apdu = chained_apdu;
            apdu_len = 7 + chained_len;
        }
        chained_len = 0;
    }

    bool ok;
    switch (ins) {
    case 0xa4:
        ok = handle_select(apdu, apdu_len, r, rl, cap);
        break;
    case 0xc0:
        ok = handle_get_response(apdu, apdu_len, r, rl, cap);
        break;
    case 0xcb:
        ok = handle_get_data(apdu, apdu_len, r, rl, cap);
        break;
    case 0x20:
        ok = handle_verify(apdu, apdu_len, r, rl, cap);
        break;
    case 0x87:
        ok = handle_general_authenticate(apdu, apdu_len, r, rl, cap);
        break;
    default:
        ok = append_sw(r, rl, cap, 0x6d00);
        break;
    }
    uint16_t sw = *rl >= 2 ? (uint16_t)((r[*rl - 2] << 8) | r[*rl - 1]) : 0;
    LOG("apdu %02x %02x %02x %02x len=%u -> sw=%04x", cla, ins, apdu[2], apdu[3],
        (unsigned)apdu_len, sw);
    return ok;
}
