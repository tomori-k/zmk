/*
 * Linux implementation of port.h for the test harnesses. Blobs are files in
 * $TOK_STORE (default ./tok-store). UV: tok_uv_wait() succeeds at once when
 * $TOK_UV=auto (default), times out when TOK_UV=deny.
 *
 * SPDX-License-Identifier: MIT
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "tok/port.h"

static const char *store_dir(void) {
    const char *d = getenv("TOK_STORE");
    return d ? d : "tok-store";
}

static void path_for(const char *name, char *out, size_t cap) {
    char flat[64];
    size_t i;
    for (i = 0; name[i] && i < sizeof(flat) - 1; i++)
        flat[i] = name[i] == '/' ? '_' : name[i];
    flat[i] = 0;
    mkdir(store_dir(), 0700);
    snprintf(out, cap, "%s/%s", store_dir(), flat);
}

int tok_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    while (len) {
        ssize_t n = getrandom(out, len, 0);
        if (n < 0)
            return -1;
        out += n;
        len -= (size_t)n;
    }
    return 0;
}

/* Milliseconds since the process started (the device counts from boot). */
uint32_t tok_now_ms(void) {
    static uint64_t start;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
    if (!start)
        start = now - 1;
    return (uint32_t)(now - start);
}

size_t tok_device_id(uint8_t *out, size_t cap) {
    static const uint8_t id[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
    size_t n = cap < sizeof(id) ? cap : sizeof(id);
    memcpy(out, id, n);
    return n;
}

int tok_store_read(const char *name, void *buf, size_t cap) {
    char p[256];
    path_for(name, p, sizeof(p));
    FILE *f = fopen(p, "rb");
    if (!f)
        return 0;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) {
        fclose(f);
        return -1;
    }
    if ((size_t)n <= cap && fread(buf, 1, (size_t)n, f) != (size_t)n)
        n = -1;
    fclose(f);
    return (int)n;
}

int tok_store_write(const char *name, const void *buf, size_t len) {
    char p[256];
    path_for(name, p, sizeof(p));
    FILE *f = fopen(p, "wb");
    if (!f)
        return -1;
    size_t w = fwrite(buf, 1, len, f);
    fclose(f);
    return w == len ? 0 : -1;
}

int tok_store_delete(const char *name) {
    char p[256];
    path_for(name, p, sizeof(p));
    if (unlink(p) && errno != ENOENT)
        return -1;
    return 0;
}

void tok_log(const char *fmt, ...) {
    if (getenv("TOK_QUIET"))
        return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[tok] ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

void tok_hexdump(const char *label, const uint8_t *buf, size_t len) {
    if (getenv("TOK_QUIET"))
        return;
    fprintf(stderr, "[tok] %s (%zu):", label, len);
    for (size_t i = 0; i < len; i++)
        fprintf(stderr, " %02x", buf[i]);
    fprintf(stderr, "\n");
}

int tok_uv_wait(uint32_t timeout_ms, bool (*keepalive)(void *ctx), void *ctx) {
    const char *mode = getenv("TOK_UV");
    if (mode && strcmp(mode, "deny") == 0) {
        uint32_t start = tok_now_ms();
        while (tok_now_ms() - start < timeout_ms) {
            if (keepalive && !keepalive(ctx))
                return -2;
            usleep(100000);
        }
        return -1;
    }
    if (mode && strcmp(mode, "none") == 0)
        return -3;
    if (keepalive)
        keepalive(ctx); /* exercise the keepalive path once */
    return 0;
}
