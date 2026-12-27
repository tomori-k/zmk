/*
 * Runs the token core on an emulated Cortex-M with the Zephyr crypto
 * configuration of the keyboard, with keys in the "flash" backend (kept in RAM
 * here), and reports the stack each worker thread needs. The crypto itself is
 * tested more deeply by token/host; this checks the target configuration.
 *
 * SPDX-License-Identifier: MIT
 */
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <stdio.h>
#include <string.h>

#include "tok/crypto.h"
#include "tok/ctap.h"
#include "tok/keystore.h"
#include "tok/piv.h"
#include "tok/port.h"

static int failures;
#define CHECK(cond, name)                                                                          \
    do {                                                                                           \
        bool ok_ = (cond);                                                                         \
        printk("%s %s\n", ok_ ? "ok  " : "FAIL", name);                                            \
        failures += !ok_;                                                                          \
    } while (0)

/* ---- port: RAM store, no secure element, finger always matches ---- */

static struct {
    char name[24];
    uint16_t len;
    uint8_t data[1200];
} store[24];

static int find(const char *name) {
    for (int i = 0; i < ARRAY_SIZE(store); i++) {
        if (strcmp(store[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

int tok_store_read(const char *name, void *buf, size_t cap) {
    int i = find(name);
    if (i < 0) {
        return 0;
    }
    if (store[i].len <= cap) {
        memcpy(buf, store[i].data, store[i].len);
    }
    return store[i].len;
}

int tok_store_write(const char *name, const void *buf, size_t len) {
    int i = find(name);
    if (i < 0) {
        i = find("");
    }
    if (i < 0 || len > sizeof(store[i].data)) {
        return -1;
    }
    strcpy(store[i].name, name);
    memcpy(store[i].data, buf, len);
    store[i].len = len;
    return 0;
}

int tok_store_delete(const char *name) {
    int i = find(name);
    if (i >= 0) {
        store[i].name[0] = '\0';
    }
    return 0;
}

int tok_rng(void *ctx, unsigned char *out, size_t len) { return sys_csrand_get(out, len); }
uint32_t tok_now_ms(void) { return k_uptime_get_32(); }
size_t tok_device_id(uint8_t *out, size_t cap) {
    memset(out, 0x42, MIN(cap, 8));
    return MIN(cap, 8);
}
void tok_log(const char *fmt, ...) {}
void tok_hexdump(const char *label, const uint8_t *buf, size_t len) {}
int tok_uv_wait(uint32_t timeout_ms, bool (*keepalive)(void *ctx), void *ctx) { return 0; }
int tok_se_wake(void) { return -1; }
int tok_se_write(const uint8_t *buf, size_t len) { return -1; }
int tok_se_read(uint8_t *buf, size_t len) { return -1; }
void tok_se_lock(void) {}
void tok_se_unlock(void) {}
void tok_sleep_ms(uint32_t ms) { k_msleep(ms); }

/* ---- tests ---- */

static void hex(const char *s, uint8_t *out) { hex2bin(s, strlen(s), out, strlen(s) / 2); }

static void piv_thread(void *a, void *b, void *c) {
    uint8_t d[32], h[32], rs[64], want[64], z[32], pub[65];
    hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", d);
    hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        want);
    tc_sha256((const uint8_t *)"sample", 6, NULL, 0, h);
    CHECK(tc_p256_sign(d, h, rs) == 0 && !memcmp(rs, want, 64), "deterministic ECDSA (RFC 6979)");
    hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433", d);
    hex("04D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63"
        "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
        pub);
    hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE", want);
    CHECK(tc_p256_ecdh(d, pub, 65, z) == 0 && !memcmp(z, want, 32), "ECDH (RFC 5903)");
    uint8_t s1[20];
    hex("a9993e364706816aba3e25717850c26c9cd0d89d", want);
    CHECK(tc_sha1((const uint8_t *)"abc", 3, s1) == 0 && !memcmp(s1, want, 20), "SHA-1");

    CHECK(ks_init() == 0 && !strcmp(ks_backend_name(), "flash"), "no chip: keys in flash");
    CHECK(piv_init() == 0, "first start makes the PIV keys and certificates");
    printk("     identity \"%s\"\n", piv_identity_name());

    static const uint8_t select[] = {0x00, 0xa4, 0x04, 0x00, 0x09, 0xa0, 0x00, 0x00,
                                     0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x00};
    static const uint8_t verify[] = {0x00, 0x20, 0x00, 0x80, 0x08, '1', '2',
                                     '3',  '4',  '5',  '6',  0xff, 0xff};
    static uint8_t apdu[64], resp[2048];
    size_t n = 0;
    piv_note_user_presence((const uint8_t *)"123456", 6);
    CHECK(piv_handle_apdu(select, sizeof(select), resp, &n, sizeof(resp)) && resp[n - 2] == 0x90,
          "SELECT PIV");
    CHECK(piv_handle_apdu(verify, sizeof(verify), resp, &n, sizeof(resp)) && resp[n - 2] == 0x90,
          "VERIFY with the one-time code");
    static const uint8_t head[] = {0x00, 0x87, 0x11, 0x9a, 38, 0x7c, 36, 0x82, 0x00, 0x81, 0x20};
    memcpy(apdu, head, sizeof(head));
    memcpy(apdu + sizeof(head), h, 32);
    apdu[sizeof(head) + 32] = 0;
    CHECK(piv_handle_apdu(apdu, sizeof(head) + 33, resp, &n, sizeof(resp)) && n > 70 &&
              resp[n - 2] == 0x90,
          "sign with the login key (9A)");
}

static void fido_thread(void *a, void *b, void *c) {
    static uint8_t resp[2048];
    uint8_t req[160];
    size_t n = 0;
    static const uint8_t mc1[] = {0x01, 0xa5, 0x01, 0x58, 0x20};
    static const uint8_t mc2[] = {
        0x02, 0xa1, 0x62, 'i',  'd',  0x67, 'x',  '.',  't',  'e', 's',  't', '1',  0x03, 0xa2,
        0x62, 'i',  'd',  0x41, 0x01, 0x64, 'n',  'a',  'm',  'e', 0x61, 'a', 0x04, 0x81, 0xa2,
        0x63, 'a',  'l',  'g',  0x26, 0x64, 't',  'y',  'p',  'e', 0x6a, 'p', 'u',  'b',  'l',
        'i',  'c',  '-',  'k',  'e',  'y',  0x07, 0xa1, 0x62, 'r', 'k',  0xf5};
    ctap2_init();
    memcpy(req, mc1, sizeof(mc1));
    memset(req + 5, 0x11, 32);
    memcpy(req + 37, mc2, sizeof(mc2));
    n = ctap2_request(req, 37 + sizeof(mc2), resp, sizeof(resp));
    printk("     status 0x%02x, %u bytes\n", resp[0], (unsigned)n);
    CHECK(n > 100 && resp[0] == 0, "FIDO2 makeCredential (passkey)");
    static const uint8_t ga[] = {0x02, 0xa2, 0x01, 0x67, 'x',  '.',  't',
                                 'e',  's',  't',  '1',  0x02, 0x58, 0x20};
    memcpy(req, ga, sizeof(ga));
    memset(req + sizeof(ga), 0x11, 32);
    n = ctap2_request(req, sizeof(ga) + 32, resp, sizeof(resp));
    CHECK(n > 100 && resp[0] == 0, "FIDO2 getAssertion");
}

/* The sizes of CONFIG_ZMK_TOKEN_{CCID,FIDO}_STACK_SIZE */
K_THREAD_STACK_DEFINE(stack, 8192);
static struct k_thread thread;

static void run(const char *name, k_thread_entry_t fn) {
    size_t unused = 0;
    k_thread_create(&thread, stack, K_THREAD_STACK_SIZEOF(stack), fn, NULL, NULL, NULL,
                    K_PRIO_PREEMPT(8), 0, K_NO_WAIT);
    k_thread_join(&thread, K_FOREVER);
    k_thread_stack_space_get(&thread, &unused);
    printk("     %s stack: %u of %u bytes used\n", name,
           (unsigned)(K_THREAD_STACK_SIZEOF(stack) - unused),
           (unsigned)K_THREAD_STACK_SIZEOF(stack));
    CHECK(unused > 1024, "at least 1 KB of stack left");
}

int main(void) {
    run("PIV", piv_thread);
    run("FIDO2", fido_thread);
    printk(failures ? "TARGET TEST FAILED (%d)\n" : "TARGET TEST PASSED\n", failures);
    return 0;
}
