/*
 * Virtual PIV card for pcscd's vpcd driver (vsmartcard). Lets OpenSC,
 * pkcs11-tool and openssl talk to the PIV applet on Linux.
 *
 *   vpcd_card [host] [port]      (default localhost 35963)
 *   kill -USR1 <pid>             simulates a fingerprint match; the "typed"
 *                                code is $TOK_TEST_PIN (default 123456)
 *
 * SPDX-License-Identifier: MIT
 */
#include <arpa/inet.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "tok/keystore.h"
#include "tok/piv.h"
#include "tok/port.h"

static volatile sig_atomic_t presence;
static void on_usr1(int sig) {
    (void)sig;
    presence = 1;
}

static int read_full(int fd, uint8_t *b, size_t n) {
    while (n) {
        ssize_t k = read(fd, b, n);
        if (k <= 0)
            return -1;
        b += k;
        n -= (size_t)k;
    }
    return 0;
}

static int send_msg(int fd, const uint8_t *b, size_t n) {
    uint8_t h[2] = {(uint8_t)(n >> 8), (uint8_t)n};
    if (write(fd, h, 2) != 2)
        return -1;
    if (n && write(fd, b, n) != (ssize_t)n)
        return -1;
    return 0;
}

/* T=1 ATR with historical bytes "FPKey PIV" style, same shape as OpenHanko's. */
static const uint8_t ATR[] = {0x3b, 0x80, 0x01, 0x01};

int main(int argc, char **argv) {
    const char *host = argc > 1 ? argv[1] : "127.0.0.1";
    const char *port = argc > 2 ? argv[2] : "35963";
    signal(SIGUSR1, on_usr1);
    if (ks_init() != 0 || piv_init() != 0) {
        fprintf(stderr, "piv_init failed\n");
        return 1;
    }
    printf("identity: %s\n", piv_identity_name());
    fflush(stdout);

    struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *ai;
    if (getaddrinfo(host, port, &hints, &ai))
        return 1;
    int fd = -1;
    for (int tries = 0; tries < 50; tries++) {
        fd = socket(ai->ai_family, SOCK_STREAM, 0);
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
        usleep(200000);
    }
    if (fd < 0) {
        fprintf(stderr, "cannot connect to vpcd at %s:%s\n", host, port);
        return 1;
    }
    static uint8_t in[70000], out[4096];
    for (;;) {
        uint8_t h[2];
        if (read_full(fd, h, 2))
            break;
        size_t n = ((size_t)h[0] << 8) | h[1];
        if (read_full(fd, in, n))
            break;
        if (presence) {
            const char *pin = getenv("TOK_TEST_PIN") ? getenv("TOK_TEST_PIN") : "123456";
            presence = 0;
            piv_note_user_presence((const uint8_t *)pin, strlen(pin));
        }
        if (n == 1) {
            switch (in[0]) {
            case 0x00: /* power off */
            case 0x01: /* power on */
            case 0x02: /* reset */
                piv_reset_session();
                break;
            case 0x04:
                send_msg(fd, ATR, sizeof(ATR));
                break;
            }
            continue;
        }
        size_t rl = 0;
        if (!piv_handle_apdu(in, n, out, &rl, sizeof(out))) {
            out[0] = 0x6f;
            out[1] = 0x00;
            rl = 2;
        }
        send_msg(fd, out, rl);
    }
    return 0;
}
