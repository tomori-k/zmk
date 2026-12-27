/*
 * Zephyr implementation of the token core's platform hooks (token/include/tok/port.h).
 *
 * Storage: Zephyr settings (NVS in the internal-flash storage partition),
 * keys "tok/<name>". Unencrypted for now.
 *
 * Secure element: an optional "microchip,atecc608-tok" node on an I2C bus.
 *
 * SPDX-License-Identifier: MIT
 */
#include <zephyr/kernel.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/dt-bindings/i2c/i2c.h>
#include <zephyr/drivers/hwinfo.h>
#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>
#include <zephyr/settings/settings.h>
#include <stdio.h>
#include <string.h>

#include "tok/port.h"
#include "token_internal.h"

LOG_MODULE_REGISTER(token, CONFIG_ZMK_TOKEN_LOG_LEVEL);

int tok_rng(void *ctx, unsigned char *out, size_t len) {
    ARG_UNUSED(ctx);
    return sys_csrand_get(out, len) ? -1 : 0;
}

uint32_t tok_now_ms(void) { return k_uptime_get_32(); }

size_t tok_device_id(uint8_t *out, size_t cap) {
    ssize_t n = hwinfo_get_device_id(out, cap);
    if (n <= 0) {
        memset(out, 0x42, MIN(cap, 8));
        return MIN(cap, 8);
    }
    return (size_t)n;
}

/* ---- blob store over settings ---- */

static K_MUTEX_DEFINE(store_lock);

struct load_ctx {
    void *buf;
    size_t cap;
    int len;
};

static int load_cb(const char *key, size_t len, settings_read_cb read_cb, void *cb_arg,
                   void *param) {
    struct load_ctx *c = param;
    /* Only the exact key, not children. */
    if (key && key[0] != '\0') {
        return 0;
    }
    c->len = (int)len;
    if (len <= c->cap) {
        ssize_t r = read_cb(cb_arg, c->buf, len);
        if (r < 0) {
            c->len = (int)r;
        }
    }
    return 1;
}

static void full_key(const char *name, char *out, size_t cap) {
    snprintf(out, cap, "tok/%s", name);
}

int tok_store_read(const char *name, void *buf, size_t cap) {
    char key[40];
    struct load_ctx c = {.buf = buf, .cap = cap, .len = 0};
    full_key(name, key, sizeof(key));
    k_mutex_lock(&store_lock, K_FOREVER);
    int rc = settings_load_subtree_direct(key, load_cb, &c);
    k_mutex_unlock(&store_lock);
    if (rc) {
        return rc;
    }
    return c.len;
}

int tok_store_write(const char *name, const void *buf, size_t len) {
    char key[40];
    full_key(name, key, sizeof(key));
    k_mutex_lock(&store_lock, K_FOREVER);
    int rc = settings_save_one(key, buf, len);
    k_mutex_unlock(&store_lock);
    return rc;
}

int tok_store_delete(const char *name) {
    char key[40];
    full_key(name, key, sizeof(key));
    k_mutex_lock(&store_lock, K_FOREVER);
    int rc = settings_delete(key);
    k_mutex_unlock(&store_lock);
    return rc;
}

/* ---- secure element ---- */

#define SE_NODE DT_COMPAT_GET_ANY_STATUS_OKAY(microchip_atecc608_tok)

static K_MUTEX_DEFINE(se_lock);

#if DT_NODE_EXISTS(SE_NODE)
BUILD_ASSERT(DT_PROP_OR(DT_BUS(SE_NODE), clock_frequency, I2C_BITRATE_STANDARD) <=
                 I2C_BITRATE_STANDARD,
             "the ATECC608 wake pulse needs a bus of 100 kHz or less");

static const struct i2c_dt_spec se_bus = I2C_DT_SPEC_GET(SE_NODE);

int tok_se_wake(void) {
    if (!i2c_is_ready_dt(&se_bus)) {
        return -1;
    }
    /* Nobody answers at address 0. Its zero bits hold SDA low long enough to
     * wake the chip, so the NACK is expected. */
    uint8_t zero = 0;
    (void)i2c_write(se_bus.bus, &zero, 1, 0x00);
    k_usleep(1500);
    return 0;
}

int tok_se_write(const uint8_t *buf, size_t len) {
    return i2c_write_dt(&se_bus, buf, len) ? -1 : 0;
}

int tok_se_read(uint8_t *buf, size_t len) { return i2c_read_dt(&se_bus, buf, len) ? -1 : 0; }
#else
int tok_se_wake(void) { return -1; }
int tok_se_write(const uint8_t *buf, size_t len) { return -1; }
int tok_se_read(uint8_t *buf, size_t len) { return -1; }
#endif

void tok_se_lock(void) { k_mutex_lock(&se_lock, K_FOREVER); }
void tok_se_unlock(void) { k_mutex_unlock(&se_lock); }
void tok_sleep_ms(uint32_t ms) { k_msleep(ms); }

/* ---- log ---- */

void tok_log(const char *fmt, ...) {
    char line[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    LOG_INF("%s", line);
}

void tok_hexdump(const char *label, const uint8_t *buf, size_t len) {
    LOG_HEXDUMP_DBG(buf, len, label);
}

/* ---- user verification (fingerprint) ---- */

static K_SEM_DEFINE(uv_sem, 0, 1);
static atomic_t uv_waiting;

bool token_uv_waiting(void) { return atomic_get(&uv_waiting) != 0; }

void token_uv_matched(void) { k_sem_give(&uv_sem); }

int tok_uv_wait(uint32_t timeout_ms, bool (*keepalive)(void *ctx), void *ctx) {
    if (!token_finger_enrolled()) {
        return -3;
    }
    k_sem_reset(&uv_sem); /* only a match after this call counts */
    atomic_set(&uv_waiting, 1);
    int64_t deadline = k_uptime_get() + timeout_ms;
    int rc = -1;
    while (k_uptime_get() < deadline) {
        if (keepalive && !keepalive(ctx)) {
            rc = -2;
            break;
        }
        if (k_sem_take(&uv_sem, K_MSEC(100)) == 0) {
            rc = 0;
            break;
        }
    }
    atomic_set(&uv_waiting, 0);
    return rc;
}
