/*
 * Minimal CBOR reader/writer for CTAP2 (definite lengths only, as CTAP2
 * canonical CBOR requires).
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    CBOR_UINT = 0,
    CBOR_NEGINT = 1,
    CBOR_BYTES = 2,
    CBOR_TEXT = 3,
    CBOR_ARRAY = 4,
    CBOR_MAP = 5,
    CBOR_TAG = 6,
    CBOR_SIMPLE = 7,
};

typedef struct {
    const uint8_t *p, *end;
} cbor_r;

int cbor_type(const cbor_r *r); /* major type of the next item, -1 at end */
int cbor_read_int(cbor_r *r, int64_t *v);
int cbor_read_uint(cbor_r *r, uint64_t *v);
int cbor_read_bytes(cbor_r *r, const uint8_t **v, size_t *len); /* byte string */
int cbor_read_text(cbor_r *r, const char **v, size_t *len);
int cbor_read_bool(cbor_r *r, bool *v);
int cbor_read_array(cbor_r *r, size_t *n);
int cbor_read_map(cbor_r *r, size_t *n);
int cbor_skip(cbor_r *r);
bool cbor_text_eq(const char *s, size_t len, const char *lit);

typedef struct {
    uint8_t *p, *start, *end;
    bool overflow;
} cbor_w;

void cbor_w_init(cbor_w *w, uint8_t *buf, size_t cap);
size_t cbor_w_len(const cbor_w *w);
void cbor_put_uint(cbor_w *w, uint64_t v);
void cbor_put_int(cbor_w *w, int64_t v);
void cbor_put_bytes(cbor_w *w, const uint8_t *v, size_t len);
void cbor_put_text(cbor_w *w, const char *s);
void cbor_put_textn(cbor_w *w, const char *s, size_t len);
void cbor_put_bool(cbor_w *w, bool v);
void cbor_put_array(cbor_w *w, size_t n);
void cbor_put_map(cbor_w *w, size_t n);
void cbor_put_raw(cbor_w *w, const uint8_t *v, size_t len);
