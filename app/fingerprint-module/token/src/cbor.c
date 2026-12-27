/*
 * SPDX-License-Identifier: MIT
 */
#include "tok/cbor.h"

#include <string.h>

#define MAX_DEPTH 8

static int head(cbor_r *r, uint8_t *major, uint64_t *val) {
    if (r->p >= r->end)
        return -1;
    uint8_t b = *r->p++;
    *major = b >> 5;
    uint8_t ai = b & 0x1f;
    if (ai < 24) {
        *val = ai;
        return 0;
    }
    size_t n = ai == 24 ? 1 : ai == 25 ? 2 : ai == 26 ? 4 : ai == 27 ? 8 : 0;
    if (!n || (size_t)(r->end - r->p) < n)
        return -1; /* indefinite lengths rejected */
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++)
        v = (v << 8) | *r->p++;
    *val = v;
    return 0;
}

int cbor_type(const cbor_r *r) { return r->p < r->end ? (*r->p >> 5) : -1; }

int cbor_read_uint(cbor_r *r, uint64_t *v) {
    uint8_t m;
    cbor_r s = *r;
    if (head(&s, &m, v) || m != CBOR_UINT)
        return -1;
    *r = s;
    return 0;
}

int cbor_read_int(cbor_r *r, int64_t *v) {
    uint8_t m;
    uint64_t u;
    cbor_r s = *r;
    if (head(&s, &m, &u))
        return -1;
    if (u > INT64_MAX)
        return -1;
    if (m == CBOR_UINT)
        *v = (int64_t)u;
    else if (m == CBOR_NEGINT)
        *v = -1 - (int64_t)u;
    else
        return -1;
    *r = s;
    return 0;
}

static int read_str(cbor_r *r, uint8_t want, const uint8_t **v, size_t *len) {
    uint8_t m;
    uint64_t u;
    cbor_r s = *r;
    if (head(&s, &m, &u) || m != want || u > (uint64_t)(s.end - s.p))
        return -1;
    *v = s.p;
    *len = (size_t)u;
    s.p += u;
    *r = s;
    return 0;
}

int cbor_read_bytes(cbor_r *r, const uint8_t **v, size_t *len) {
    return read_str(r, CBOR_BYTES, v, len);
}

int cbor_read_text(cbor_r *r, const char **v, size_t *len) {
    return read_str(r, CBOR_TEXT, (const uint8_t **)v, len);
}

int cbor_read_bool(cbor_r *r, bool *v) {
    if (r->p >= r->end)
        return -1;
    if (*r->p == 0xf5)
        *v = true;
    else if (*r->p == 0xf4)
        *v = false;
    else
        return -1;
    r->p++;
    return 0;
}

static int read_container(cbor_r *r, uint8_t want, size_t *n) {
    uint8_t m;
    uint64_t u;
    cbor_r s = *r;
    if (head(&s, &m, &u) || m != want || u > 1024)
        return -1;
    *n = (size_t)u;
    *r = s;
    return 0;
}

int cbor_read_array(cbor_r *r, size_t *n) { return read_container(r, CBOR_ARRAY, n); }
int cbor_read_map(cbor_r *r, size_t *n) { return read_container(r, CBOR_MAP, n); }

static int skip(cbor_r *r, int depth) {
    if (depth > MAX_DEPTH)
        return -1;
    uint8_t m;
    uint64_t u;
    if (head(r, &m, &u))
        return -1;
    switch (m) {
    case CBOR_UINT:
    case CBOR_NEGINT:
    case CBOR_SIMPLE:
        return 0;
    case CBOR_BYTES:
    case CBOR_TEXT:
        if (u > (uint64_t)(r->end - r->p))
            return -1;
        r->p += u;
        return 0;
    case CBOR_ARRAY:
    case CBOR_MAP: {
        if (u > 1024)
            return -1;
        uint64_t items = m == CBOR_MAP ? u * 2 : u;
        for (uint64_t i = 0; i < items; i++) {
            if (skip(r, depth + 1))
                return -1;
        }
        return 0;
    }
    case CBOR_TAG:
        return skip(r, depth + 1);
    }
    return -1;
}

int cbor_skip(cbor_r *r) {
    cbor_r s = *r;
    if (skip(&s, 0))
        return -1;
    *r = s;
    return 0;
}

bool cbor_text_eq(const char *s, size_t len, const char *lit) {
    return strlen(lit) == len && memcmp(s, lit, len) == 0;
}

void cbor_w_init(cbor_w *w, uint8_t *buf, size_t cap) {
    w->p = w->start = buf;
    w->end = buf + cap;
    w->overflow = false;
}

size_t cbor_w_len(const cbor_w *w) { return (size_t)(w->p - w->start); }

static void put(cbor_w *w, const uint8_t *b, size_t n) {
    if (w->overflow || (size_t)(w->end - w->p) < n) {
        w->overflow = true;
        return;
    }
    memcpy(w->p, b, n);
    w->p += n;
}

static void put_head(cbor_w *w, uint8_t major, uint64_t v) {
    uint8_t b[9];
    size_t n;
    major <<= 5;
    if (v < 24) {
        b[0] = major | (uint8_t)v;
        n = 1;
    } else if (v <= 0xff) {
        b[0] = major | 24;
        b[1] = (uint8_t)v;
        n = 2;
    } else if (v <= 0xffff) {
        b[0] = major | 25;
        b[1] = (uint8_t)(v >> 8);
        b[2] = (uint8_t)v;
        n = 3;
    } else if (v <= 0xffffffffu) {
        b[0] = major | 26;
        for (int i = 0; i < 4; i++)
            b[1 + i] = (uint8_t)(v >> (24 - 8 * i));
        n = 5;
    } else {
        b[0] = major | 27;
        for (int i = 0; i < 8; i++)
            b[1 + i] = (uint8_t)(v >> (56 - 8 * i));
        n = 9;
    }
    put(w, b, n);
}

void cbor_put_uint(cbor_w *w, uint64_t v) { put_head(w, CBOR_UINT, v); }
void cbor_put_int(cbor_w *w, int64_t v) {
    if (v >= 0)
        put_head(w, CBOR_UINT, (uint64_t)v);
    else
        put_head(w, CBOR_NEGINT, (uint64_t)(-1 - v));
}
void cbor_put_bytes(cbor_w *w, const uint8_t *v, size_t len) {
    put_head(w, CBOR_BYTES, len);
    put(w, v, len);
}
void cbor_put_textn(cbor_w *w, const char *s, size_t len) {
    put_head(w, CBOR_TEXT, len);
    put(w, (const uint8_t *)s, len);
}
void cbor_put_text(cbor_w *w, const char *s) { cbor_put_textn(w, s, strlen(s)); }
void cbor_put_bool(cbor_w *w, bool v) {
    uint8_t b = v ? 0xf5 : 0xf4;
    put(w, &b, 1);
}
void cbor_put_array(cbor_w *w, size_t n) { put_head(w, CBOR_ARRAY, n); }
void cbor_put_map(cbor_w *w, size_t n) { put_head(w, CBOR_MAP, n); }
void cbor_put_raw(cbor_w *w, const uint8_t *v, size_t len) { put(w, v, len); }
