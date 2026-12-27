/*
 * CTAPHID framing (FIDO CTAP 2.1, section 11.2).
 *
 * SPDX-License-Identifier: MIT
 */
#include <string.h>

#include "tok/ctap.h"
#include "tok/port.h"

#define LOG(fmt, ...) tok_log("ctaphid: " fmt, ##__VA_ARGS__)

#define CMD_PING 0x81
#define CMD_MSG 0x83
#define CMD_LOCK 0x84
#define CMD_INIT 0x86
#define CMD_WINK 0x88
#define CMD_CBOR 0x90
#define CMD_CANCEL 0x91
#define CMD_KEEPALIVE 0xbb
#define CMD_ERROR 0xbf

#define ERR_INVALID_CMD 0x01
#define ERR_INVALID_PAR 0x02
#define ERR_INVALID_LEN 0x03
#define ERR_INVALID_SEQ 0x04
#define ERR_MSG_TIMEOUT 0x05
#define ERR_CHANNEL_BUSY 0x06
#define ERR_INVALID_CHANNEL 0x0b
#define ERR_OTHER 0x7f

#define CAP_WINK 0x01
#define CAP_CBOR 0x04
#define CAP_NMSG 0x08

#define BROADCAST 0xffffffffu
#define MAX_MSG 1200
#define MSG_TIMEOUT_MS 500

static ctaphid_send_fn send_report;
static uint32_t next_cid = 1;

/* Message being assembled */
static uint32_t rx_cid;
static uint8_t rx_cmd;
static uint16_t rx_len, rx_got;
static uint8_t rx_seq;
static uint32_t rx_last_ms;
static bool rx_active;
static uint8_t rx_buf[MAX_MSG];
static uint8_t tx_buf[MAX_MSG];

/* Request being processed (possibly blocked on the fingerprint) */
static volatile uint32_t busy_cid;
static volatile bool busy;
static volatile bool cancelled;
static volatile bool waiting_user;

static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void send_msg(uint32_t cid, uint8_t cmd, const uint8_t *data, size_t len) {
    uint8_t r[CTAPHID_REPORT_SIZE];
    size_t off = 0;
    uint8_t seq = 0;
    memset(r, 0, sizeof(r));
    wr32(r, cid);
    r[4] = cmd;
    r[5] = (uint8_t)(len >> 8);
    r[6] = (uint8_t)len;
    size_t n = len < 57 ? len : 57;
    if (n)
        memcpy(r + 7, data, n);
    off = n;
    send_report(r);
    while (off < len) {
        memset(r, 0, sizeof(r));
        wr32(r, cid);
        r[4] = seq++;
        n = len - off < 59 ? len - off : 59;
        memcpy(r + 5, data + off, n);
        off += n;
        send_report(r);
    }
}

static void send_error(uint32_t cid, uint8_t code) { send_msg(cid, CMD_ERROR, &code, 1); }

void ctaphid_init(ctaphid_send_fn send) {
    send_report = send;
    rx_active = false;
    busy = false;
}

bool ctap_waiting_for_user(void) { return waiting_user; }

bool ctaphid_check_cancel(const uint8_t report[CTAPHID_REPORT_SIZE]) {
    if (!busy)
        return false;
    if (report[4] == CMD_CANCEL && rd32(report) == busy_cid) {
        cancelled = true;
        return true;
    }
    return false;
}

/* Called by ctap2 (through tok_uv_wait) about every 100 ms while it waits for
 * a finger: tell the host we are waiting for the user, and stop if it
 * cancelled. */
bool ctaphid_keepalive(void *ctx) {
    (void)ctx;
    static uint32_t last;
    waiting_user = true;
    if (cancelled)
        return false;
    uint32_t now = tok_now_ms();
    if (now - last >= 90) {
        last = now;
        uint8_t status = 0x02; /* UPNEEDED */
        send_msg(busy_cid, CMD_KEEPALIVE, &status, 1);
    }
    return true;
}

static void process(uint32_t cid, uint8_t cmd, const uint8_t *data, size_t len) {
    switch (cmd) {
    case CMD_INIT: {
        if (len != 8) {
            send_error(cid, ERR_INVALID_LEN);
            return;
        }
        uint8_t resp[17];
        memcpy(resp, data, 8);
        uint32_t newcid = cid;
        if (cid == BROADCAST) {
            newcid = next_cid++;
            if (next_cid == BROADCAST || next_cid == 0)
                next_cid = 1;
        }
        wr32(resp + 8, newcid);
        resp[12] = 2; /* CTAPHID protocol version */
        resp[13] = 0; /* device version major */
        resp[14] = 1; /* minor */
        resp[15] = 0; /* build */
        resp[16] = CAP_WINK | CAP_CBOR | CAP_NMSG;
        send_msg(cid, CMD_INIT, resp, sizeof(resp));
        return;
    }
    case CMD_PING:
        send_msg(cid, CMD_PING, data, len);
        return;
    case CMD_WINK:
        send_msg(cid, CMD_WINK, NULL, 0);
        return;
    case CMD_CANCEL:
        return; /* nothing in progress: no response */
    case CMD_CBOR: {
        if (len < 1) {
            send_error(cid, ERR_INVALID_LEN);
            return;
        }
        busy_cid = cid;
        cancelled = false;
        busy = true;
        size_t n = ctap2_request(data, len, tx_buf, sizeof(tx_buf));
        busy = false;
        waiting_user = false;
        send_msg(cid, CMD_CBOR, tx_buf, n);
        return;
    }
    case CMD_MSG: /* no U2F/CTAP1 (NMSG capability) */
    default:
        send_error(cid, ERR_INVALID_CMD);
        return;
    }
}

void ctaphid_handle_report(const uint8_t r[CTAPHID_REPORT_SIZE]) {
    uint32_t cid = rd32(r);
    uint32_t now = tok_now_ms();
    if (rx_active && now - rx_last_ms > MSG_TIMEOUT_MS) {
        send_error(rx_cid, ERR_MSG_TIMEOUT);
        rx_active = false;
    }
    if (cid == 0) {
        send_error(cid, ERR_INVALID_CHANNEL);
        return;
    }
    if (r[4] & 0x80) { /* initialization packet */
        uint8_t cmd = r[4];
        uint16_t len = (uint16_t)((r[5] << 8) | r[6]);
        if (rx_active && cid != rx_cid) {
            if (cmd != CMD_INIT) {
                send_error(cid, ERR_CHANNEL_BUSY);
                return;
            }
        }
        if (cid == BROADCAST && cmd != CMD_INIT) {
            send_error(cid, ERR_INVALID_CHANNEL);
            return;
        }
        if (len > MAX_MSG) {
            send_error(cid, ERR_INVALID_LEN);
            return;
        }
        /* An INIT on the channel being assembled aborts that message. */
        rx_cid = cid;
        rx_cmd = cmd;
        rx_len = len;
        rx_got = len < 57 ? len : 57;
        memcpy(rx_buf, r + 7, rx_got);
        rx_seq = 0;
        rx_last_ms = now;
        rx_active = rx_got < rx_len;
        if (!rx_active)
            process(cid, cmd, rx_buf, rx_len);
        return;
    }
    /* continuation packet */
    if (!rx_active || cid != rx_cid)
        return; /* spurious: ignore */
    if (r[4] != rx_seq) {
        rx_active = false;
        send_error(cid, ERR_INVALID_SEQ);
        return;
    }
    rx_seq++;
    size_t n = rx_len - rx_got < 59 ? rx_len - rx_got : 59;
    memcpy(rx_buf + rx_got, r + 5, n);
    rx_got += (uint16_t)n;
    rx_last_ms = now;
    if (rx_got >= rx_len) {
        rx_active = false;
        process(cid, rx_cmd, rx_buf, rx_len);
    }
}
