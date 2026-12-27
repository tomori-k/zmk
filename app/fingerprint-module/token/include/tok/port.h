/*
 * Platform hooks the token core needs. Implemented once for Zephyr
 * (drivers/token/port_zephyr.c) and once for the Linux test
 * harness (token/host/port_host.c).
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Random bytes from a true RNG (Mbed TLS f_rng signature). Returns 0 on success. */
int tok_rng(void *ctx, unsigned char *out, size_t len);

/* Milliseconds since boot. Wraps after ~49 days; compare with subtraction. */
uint32_t tok_now_ms(void);

/* Stable per-device identifier (at least 8 bytes). Returns its length. */
size_t tok_device_id(uint8_t *out, size_t cap);

/*
 * Small persistent blob store, addressed by short names ("piv/c9a", ...).
 * read: returns the stored length (may be larger than cap: then nothing is
 * copied), 0 when absent, <0 on error.
 */
int tok_store_read(const char *name, void *buf, size_t cap);
int tok_store_write(const char *name, const void *buf, size_t len);
int tok_store_delete(const char *name);

void tok_log(const char *fmt, ...);
void tok_hexdump(const char *label, const uint8_t *buf, size_t len);

/*
 * User verification (the fingerprint).
 *
 * tok_uv_wait blocks until a match newer than the call happens, the timeout
 * runs out, or keepalive() returns false (host cancelled). keepalive is called
 * roughly every 100 ms while waiting. Returns 0 on a match, -1 timeout,
 * -2 cancelled, -3 no finger enrolled.
 */
int tok_uv_wait(uint32_t timeout_ms, bool (*keepalive)(void *ctx), void *ctx);

/*
 * I2C to an optional ATECC608. All return 0 on success; boards without the
 * bus return -1. tok_se_wake() holds SDA low for at least 60 us, then waits
 * the 1.5 ms the chip needs. A read or write fails when the chip does not
 * acknowledge.
 */
int tok_se_wake(void);
int tok_se_write(const uint8_t *buf, size_t len);
int tok_se_read(uint8_t *buf, size_t len);
/* Serialises whole wake..sleep sequences between threads. */
void tok_se_lock(void);
void tok_se_unlock(void);
void tok_sleep_ms(uint32_t ms);
